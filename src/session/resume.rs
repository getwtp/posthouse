//! Resumption state on the session side: the streams a carrier loss leaves behind
//! and the budgets that bound them (draft 02 §7.4, §8.4).
//!
//! A stream that was pinned to a carrier which went away is not ended with it.
//! It keeps its id, its offsets and its socket, it waits for a `RESUME` that
//! claims it, and the session holds it under a count and a byte budget — oldest
//! first when either is reached, because a peer must not be able to make the
//! relay hold state for streams it will never come back for.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use super::{
    CarrierId, Inner, OpenStream, RecvLedger, Retained, Session, StreamCtl, StreamId, StreamSlot,
};
use crate::window::Window;

/// A stream with no carrier: kept for a `RESUME` rather than lost with the
/// carrier it was pinned to (§7.5). Carrier ids start at 1, so zero is free to
/// mean "none".
pub const UNBOUND: CarrierId = 0;

/// What a `RESUME` entry gets when it names a stream.
pub enum Rebind {
    /// The stream is this carrier's now, with what is left of this carrier's
    /// window after the bytes it already retains.
    Ok(StreamSlot),
    /// The session does not hold it: it is absent from `RESUMED` and the client
    /// resets it locally (§7.4).
    Unknown,
    /// The carrier is already at its negotiated stream limit. A resume cannot
    /// exceed it any more than a `CONNECT` can.
    Full,
    /// The stream retains more unacknowledged bytes than the window it would
    /// resume into (§7.4). Neither side may hold a second window's worth to make
    /// room for it, so the stream ends here — a retention limit, `INTERNAL`, and
    /// only that stream's.
    OverRetained { retained: u32, window: u32 },
}

impl Session {
    /// §3.5: whether this session negotiated `stream-resume`, which is what makes
    /// `RESUME`/`RESUMED` legal and what keeps bytes around to replay.
    pub fn stream_resume(&self) -> bool {
        self.inner.lock().expect("session").stream_resume
    }

    /// The streams this session holds with no carrier: exactly what a `RESUME`
    /// can claim, in id order.
    pub fn unbound_ids(&self) -> Vec<StreamId> {
        let inner = self.inner.lock().expect("session");
        let mut ids: Vec<StreamId> = inner
            .streams
            .iter()
            .filter(|(_, slot)| slot.carrier == UNBOUND)
            .map(|(id, _)| *id)
            .collect();
        ids.sort_unstable();
        ids
    }

    pub fn unbound_count(&self) -> usize {
        self.unbound_ids().len()
    }

    /// §8.4: the bytes this session is holding for streams it may still resume.
    pub fn buffered_bytes(&self) -> usize {
        let inner = self.inner.lock().expect("session");
        inner
            .streams
            .values()
            .filter(|slot| slot.carrier == UNBOUND)
            .map(|slot| slot.ledger.lock().expect("ledger").buffered())
            .sum()
    }

    /// The slot of a stream this relay still holds, without changing who owns it.
    pub fn retained_stream(&self, id: StreamId) -> Option<StreamSlot> {
        self.inner
            .lock()
            .expect("session")
            .streams
            .get(&id)
            .filter(|slot| slot.carrier == UNBOUND)
            .cloned()
    }

    /// §7.5, §9.4: a resumed stream moves to `carrier` and takes that carrier's
    /// windows. The stream keeps its id and its offsets; only where its bytes go
    /// changes.
    ///
    /// §7.4: what it retains is in flight, and is charged to the window it
    /// resumes into exactly as new data is — so what it holds after this is its
    /// *total* send window, never a fresh window on top of the credit the lost
    /// one already spent. The retained bytes are the ledger's in-flight count,
    /// and the headroom left for new bytes is that window minus them: a
    /// retransmission is bytes already counted here, so it does not spend the
    /// headroom again.
    pub fn rebind(&self, id: StreamId, carrier: CarrierId, limits: &OpenStream) -> Rebind {
        let mut inner = self.inner.lock().expect("session");
        let full = inner
            .carriers
            .get(&carrier)
            .map(|slot| slot.streams.load(Ordering::Relaxed) >= limits.max_streams)
            .unwrap_or(true);
        match inner.streams.get(&id) {
            Some(slot) if slot.carrier == UNBOUND => {}
            _ => return Rebind::Unknown,
        }
        if full {
            return Rebind::Full;
        }
        let slot = inner.streams.get_mut(&id).expect("checked");
        let retained = slot.ledger.lock().expect("ledger").in_flight();
        if retained > limits.send_window {
            return Rebind::OverRetained {
                retained,
                window: limits.send_window,
            };
        }
        slot.carrier = carrier;
        slot.send_window = Arc::new(Window::new(limits.send_window - retained));
        *slot.recv.lock().expect("ledger") = RecvLedger {
            remaining: limits.recv_window,
            consumed: 0,
        };
        let slot = slot.clone();
        if let Some(entry) = inner.carriers.get(&carrier) {
            entry.streams.fetch_add(1, Ordering::Relaxed);
        }
        Rebind::Ok(slot)
    }

    /// §7.1: a client that sends no `RESUME` retains nothing. The streams waiting
    /// for one are ended here rather than kept until the grace window, and the
    /// carrier that skipped the handshake proceeds as if they were never there.
    pub fn drop_unbound(&self, why: u16) -> Vec<StreamId> {
        let mut inner = self.inner.lock().expect("session");
        let mut ids = Vec::new();
        for (id, slot) in self.trim_to(&mut inner, 0, 0) {
            ids.push(id);
            inner.retained.insert(
                id,
                Retained {
                    kind: slot.kind,
                    client_fin: slot.recv_fin.load(Ordering::Relaxed),
                    reset: Some(why),
                    buffered: 0,
                },
            );
        }
        ids
    }

    /// §3.5: the pacing group a stream settled on follows it to its next carrier.
    pub fn note_dialed(&self, carrier: CarrierId, id: StreamId, dest: String) {
        let inner = self.inner.lock().expect("session");
        if let Some(slot) = inner.streams.get(&id) {
            if slot.carrier == carrier {
                slot.meta.lock().expect("meta").dest = dest;
            }
        }
    }

    /// §7.5: the carriers that hold any of `ids` — every one of them but the
    /// carrier asking — are asked to close now, without `GOAWAY`, and answer when
    /// they have. The caller waits for those answers before it retransmits, which
    /// is what keeps two carriers from writing one stream.
    pub fn fence(
        &self,
        keep: CarrierId,
        ids: &[StreamId],
    ) -> Vec<tokio::sync::oneshot::Receiver<()>> {
        let inner = self.inner.lock().expect("session");
        let mut doomed: Vec<CarrierId> = Vec::new();
        for id in ids {
            if let Some(slot) = inner.streams.get(id) {
                if slot.carrier != keep
                    && slot.carrier != UNBOUND
                    && !doomed.contains(&slot.carrier)
                {
                    doomed.push(slot.carrier);
                }
            }
        }
        let mut waits = Vec::new();
        for carrier in doomed {
            if let Some(entry) = inner.carriers.get(&carrier) {
                let (tx, rx) = tokio::sync::oneshot::channel();
                if entry.fence.send(tx).is_ok() {
                    waits.push(rx);
                }
            }
        }
        waits
    }

    /// §8.4's budgets, over the streams a resume could still claim: count, then
    /// bytes, oldest first.
    pub(super) fn trim(&self, inner: &mut Inner) -> Vec<(StreamId, StreamSlot)> {
        let cap_bytes = self.cfg.retained_byte_cap();
        self.trim_to(inner, self.cfg.retained_streams, cap_bytes)
    }

    /// Ends unbound streams until at most `count` are held in at most `bytes`, and
    /// hands back what it took out. The table is what the budget is about, so the
    /// entries leave it here, under the lock: a stream task woken by the reset
    /// below must not be able to end the same stream twice.
    ///
    /// §8.4's budget is one budget over everything the session keeps for a
    /// resume: the live streams waiting for a carrier *and* the records of the
    /// streams that are already gone. Bounding each table separately would make
    /// the documented maximum twice what the relay may hold, and a record the
    /// eviction itself created would push the count back over it. Ids are
    /// monotonic (§8.5), so the oldest entry is the lowest id in either table.
    fn trim_to(
        &self,
        inner: &mut Inner,
        count: usize,
        bytes: usize,
    ) -> Vec<(StreamId, StreamSlot)> {
        let mut unbound: Vec<(StreamId, usize)> = inner
            .streams
            .iter()
            .filter(|(_, slot)| slot.carrier == UNBOUND)
            .map(|(id, slot)| (*id, slot.ledger.lock().expect("ledger").buffered()))
            .collect();
        unbound.sort_unstable();
        let records: Vec<StreamId> = inner.retained.ids();
        let mut held = unbound.len() + records.len();
        let mut held_bytes: usize =
            inner.retained.bytes() + unbound.iter().map(|(_, size)| *size).sum::<usize>();
        let mut evicted = Vec::new();
        let mut next_unbound = 0usize;
        let mut next_record = 0usize;
        while held > count || held_bytes > bytes {
            let oldest_stream = unbound.get(next_unbound).map(|(id, _)| *id);
            let oldest_record = records.get(next_record).copied();
            let take_record = match (oldest_stream, oldest_record) {
                (Some(stream), Some(record)) => record < stream,
                (None, Some(_)) => true,
                (Some(_), None) => false,
                (None, None) => break,
            };
            if take_record {
                let id = records[next_record];
                next_record += 1;
                if let Some(entry) = inner.retained.take(id) {
                    held -= 1;
                    held_bytes = held_bytes.saturating_sub(entry.buffered);
                }
                continue;
            }
            let (id, size) = unbound[next_unbound];
            next_unbound += 1;
            let Some(slot) = inner.streams.remove(&id) else {
                continue;
            };
            held -= 1;
            held_bytes = held_bytes.saturating_sub(size);
            slot.route.close();
            let _ = slot.ctl.send(StreamCtl::Reset);
            evicted.push((id, slot));
        }
        evicted
    }
}
