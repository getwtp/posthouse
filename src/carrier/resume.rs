//! The reattach handshake: `RESUME` in, `RESUMED` out (draft 02 §7).
//!
//! Both halves exchange their per-stream state *before* either retransmits, so
//! that neither side guesses what the other already has. The relay answers with
//! the streams it still holds, each with the two offsets the client needs — what
//! the relay received from it, and what the relay sent to it — and omits every
//! stream it no longer has, which is how a budget eviction and an unknown id look
//! the same on the wire (§7.4).
//!
//! Nothing here decides policy about *what* is retained: the session's budgets
//! did that when the carrier was lost. This module only reconciles two tables.

use std::sync::atomic::Ordering;

use wtp::code::*;
use wtp::wire::resume::{self, StreamState};

use super::{Conn, Fatal};
use crate::codec;
use crate::sched::Item;
use crate::session::{retention_window_reason, OpenStream, Rebind};

/// How long the relay waits for a fenced carrier to close before it gives up on
/// the answer. It is already being closed by its own task, so this is a hang
/// guard, not a deadline to work to.
const FENCE: std::time::Duration = std::time::Duration::from_secs(2);

impl Conn {
    /// §7.2, §7.4: the client's half of the handshake, and the answer.
    pub(crate) async fn on_resume(&mut self, payload: &[u8]) -> Result<(), Fatal> {
        if !self.stream_resume {
            return Err(Fatal::new(
                PROTOCOL_VIOLATION,
                "RESUME without stream-resume",
            ));
        }
        if self.resume_seen {
            // §7.4: once per carrier.
            return Err(Fatal::new(PROTOCOL_VIOLATION, "second RESUME"));
        }
        self.resume_seen = true;
        let entries = codec::resume_entries(payload).map_err(Fatal::from)?;
        // §7.1: what the rest of this same message is judged against.
        self.resume_named = Some(entries.iter().map(|entry| entry.stream).collect());
        let session = self.session.clone().expect("attached");
        let limits = OpenStream {
            max_streams: self.limits.max_streams as usize,
            send_window: self.limits.init_stream_window,
            recv_window: self.cfg.init_stream_window,
        };

        // §7.5: a carrier that is still alive and holds any of these streams is
        // fenced before a byte is retransmitted, so two carriers can never write
        // one stream. The fenced carrier closes without `GOAWAY` and answers when
        // it has, and only then does anything move.
        let named = self.resume_named.clone().unwrap_or_default();
        for wait in session.fence(self.id, &named) {
            let _ = tokio::time::timeout(FENCE, wait).await;
        }

        let duplicate = resume::duplicate_stream(&entries);
        let mut answer: Vec<StreamState> = Vec::new();
        for entry in &entries {
            // §7.4: a stream named twice in one frame is that stream's fault.
            if Some(entry.stream) == duplicate {
                self.refuse_stream(entry.stream, "stream named twice").await;
                session.end_stream(entry.stream);
                continue;
            }
            let Some(slot) = session.retained_stream(entry.stream) else {
                // Absent from `RESUMED`: the client resets it locally, and an id
                // this relay never had looks exactly the same.
                continue;
            };
            let (sent, consumed) = {
                let ledger = slot.ledger.lock().expect("ledger");
                (ledger.sent(), ledger.consumed())
            };
            if entry.recv_offset > sent {
                // §7.4: it cannot have received what was never sent.
                self.refuse(entry.stream, PROTOCOL_VIOLATION, "resume past sent")
                    .await;
                session.end_stream(entry.stream);
                continue;
            }
            if entry.recv_offset < consumed {
                // §7.4: the bytes it asks for are gone. A relay limit, and the
                // code says so rather than blaming the peer.
                self.refuse(entry.stream, INTERNAL, "replay buffer released")
                    .await;
                session.end_stream(entry.stream);
                continue;
            }
            match session.rebind(entry.stream, self.id, &limits) {
                Rebind::Ok(slot) => {
                    self.rejoin(entry, &slot);
                    self.streams.fetch_add(1, Ordering::Relaxed);
                    self.ledgers.insert(entry.stream, slot.ledger.clone());
                    slot.route.bind(self.id, self.carrier_tx.clone());
                    let ledger = slot.ledger.lock().expect("ledger");
                    answer.push(StreamState {
                        stream: entry.stream,
                        recv_offset: ledger.recv(),
                        sent_offset: ledger.sent(),
                        flags: ledger.flags(),
                        code: ledger.code(),
                    });
                }
                Rebind::Full => {
                    self.refuse(entry.stream, STREAM_LIMIT, "carrier stream limit")
                        .await;
                    session.end_stream(entry.stream);
                }
                Rebind::OverRetained { retained, window } => {
                    // §7.4: more unacknowledged bytes than the window it would
                    // resume into. A retention limit on this stream, not a peer
                    // fault, so the code and the reason both say so.
                    self.refuse(
                        entry.stream,
                        INTERNAL,
                        &retention_window_reason(retained, window),
                    )
                    .await;
                    session.end_stream(entry.stream);
                }
                Rebind::Unknown => {}
            }
        }

        // §7.4: a stream the client did not name is one it has forgotten, and one
        // this relay drops. Saying nothing about it is the whole message.
        for id in session.unbound_ids() {
            session.end_stream(id);
        }

        // The answer goes out before any retransmitted byte: the client is not
        // allowed to interpret the data until it knows where the streams stand.
        let frame = codec::resumed(&answer).map_err(Fatal::from)?;
        self.write(frame).await;
        // The retransmission is queued behind the answer, so the client may
        // interpret it. Writing it now rather than waiting for the next stream
        // event is what makes a resume look like a pause and not a stall.
        self.pump().await;
        Ok(())
    }

    /// Puts a resumed stream back in this carrier's rotation with the metadata its
    /// `CONNECT` gave it, and queues what the client is missing.
    fn rejoin(&mut self, entry: &StreamState, slot: &crate::session::StreamSlot) {
        let meta = slot.meta.lock().expect("meta").clone();
        self.sched.open(
            entry.stream,
            meta.weight,
            meta.parent,
            meta.dest,
            slot.send_window.clone(),
            slot.gate.clone(),
        );
        let ledger = slot.ledger.lock().expect("ledger");
        // §7.4: only bytes at or above the offset the client reported, and
        // split at the sent mark. Below it they are a retransmission of bytes the
        // window it resumed into is already charged for, so writing them must not
        // spend that window twice. Above it they are bytes a dead carrier accepted
        // and never wrote: they are the stream's next bytes, and they spend the
        // window like any other new bytes — which is why a replay that carried
        // them as one piece could put more on the wire than the peer granted.
        let sent = ledger.sent();
        for (chunk, end) in ledger.replay_from(entry.recv_offset).unwrap_or_default() {
            let start = end - chunk.len() as u32;
            if end <= sent {
                self.sched.push(entry.stream, Item::Replay(chunk, end));
            } else if start >= sent {
                self.sched.push(entry.stream, Item::Data(chunk));
            } else {
                let cut = (sent - start) as usize;
                self.sched
                    .push(entry.stream, Item::Replay(chunk.slice(..cut), sent));
                self.sched
                    .push(entry.stream, Item::Data(chunk.slice(cut..)));
            }
        }
        // A half-close the client may have missed is repeated; the client's own
        // `FIN` is already known to the origin socket, so nothing is replayed
        // towards it.
        //
        // §7.4: an end is re-derived from the stream's own state, not from what a
        // carrier happened to write. A `FIN` queued on the carrier that died went
        // with its scheduler, and the origin socket that ended will never say so
        // again — so `FIN_SENT` is the wrong question and "the origin ended" is
        // the right one. It is queued behind the bytes above, so a client that
        // missed the end gets it after them.
        if ledger.owes_fin() {
            self.sched.push(entry.stream, Item::Fin);
        }
    }
}
