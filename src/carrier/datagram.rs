//! The datagram side of a carrier's frame dispatch: one `DATAGRAM` frame in, one
//! association's socket task, or nothing at all (draft 02 §5, §6.5).
//!
//! A datagram never waits for credit, is never retried and never faults a
//! session: the only refusals it can earn are a `RESET` on the association it
//! names — for the wrong stream kind, for being over the peer's rate — and the
//! rest is a drop.

use tokio_tungstenite::tungstenite::Bytes;
use wtp::code::*;
use wtp::frame as wf;

use super::{Conn, Fatal};
use crate::codec;
use crate::session::{Lookup, StreamCtl, StreamKind};

impl Conn {
    /// §5.2, §6.5: one datagram from the datagram channel, for one UDP
    /// association. Boundaries are the frames', and nothing here charges a
    /// window, waits for credit or reports loss.
    pub(crate) async fn on_datagram(&mut self, bytes: &[u8]) -> Result<(), Fatal> {
        // One frame per datagram, and a datagram that is not one is treated as
        // lost: there is nothing to reset that would be the right thing, and a
        // best-effort channel may not fail a session over one datagram.
        let Ok(frames) = codec::decode_message(bytes, self.cfg.max_frame) else {
            return Ok(());
        };
        let [frame] = frames.as_slice() else {
            return Ok(());
        };
        if frame.kind != wf::DATAGRAM {
            return Ok(());
        }
        let id = frame.stream;
        let payload = frame.payload;
        // §5.2, §11.1: larger than what this relay said it accepts is dropped,
        // never split and never an error.
        if payload.len() > self.limits.accept_datagram {
            return Ok(());
        }
        let session = self.session.clone().expect("attached");
        let slot = match session.lookup(self.id, id) {
            // A datagram in flight behind its own `FIN` is normal on a
            // best-effort channel, and draft 01's rule for a closed id is to
            // ignore it rather than fault.
            Lookup::Missing => return Ok(()),
            Lookup::Misbound => {
                session.end_stream(id);
                self.refuse(id, PROTOCOL_VIOLATION, "wrong carrier").await;
                return Ok(());
            }
            Lookup::Pinned(slot) => slot,
        };
        // §5.3: the carrier check came first at the frame, so this is the
        // stream-type check — a TCP stream is a live stream sent the wrong kind
        // of data.
        if slot.kind != StreamKind::Udp {
            self.refuse_stream(id, "DATAGRAM on a TCP stream").await;
            return Ok(());
        }
        // §13: over its rate. The datagram is dropped and the association pays:
        // reset with `THROTTLED` and a retry hint, so a client knows the
        // association was refused rather than silently lossy.
        if !session.allow_datagram(&slot) {
            self.sched.close(id);
            let _ = slot.ctl.send(StreamCtl::Reset);
            let reason = format!("retry-after={} datagram rate", self.cfg.udp_retry_after);
            self.refuse(id, THROTTLED, &reason).await;
            return Ok(());
        }
        // Handed over, never waited on: an association's socket task can only be
        // as slow as UDP itself, and the carrier must never park on one stream.
        if slot
            .ctl
            .send(StreamCtl::Datagram(Bytes::copy_from_slice(payload)))
            .is_err()
        {
            session.end_stream(id);
        }
        Ok(())
    }
}
