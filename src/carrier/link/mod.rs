//! A carrier's transport, and the only thing that differs between a WebSocket
//! carrier and a WebTransport one (draft 02 §3.5.1).
//!
//! Everything above this — the handshake, frame dispatch, the stream table, the
//! scheduler and forwarding — is one implementation for both carriers. A link
//! hands up whole frames, writes stream-0 frames on the carrier's control
//! channel, and writes one WTP stream's frames on that stream's own WebTransport
//! stream, which is what keeps one stalled stream from stalling its neighbours.

mod ws;
mod wt;

pub use ws::WsLink;
pub use wt::WtLink;

use std::sync::Arc;

use tokio::sync::Notify;
use tokio_tungstenite::tungstenite::Bytes;
use wtp::frame;
use wtp::wire::caps;
use wtp::Error;

/// A frame header is at most twelve bytes: kind, flags, and two five-byte
/// varints. Anything shorter than that cannot prove a frame is malformed.
const MAX_HEADER: usize = 12;

/// What a carrier's transport delivered.
pub enum Inbound {
    /// One or more whole stream-0 frames: the carrier's control channel.
    Control(Bytes),
    /// One or more whole frames for one WTP stream, read from that stream's own
    /// WebTransport stream (§3.5.1).
    Stream(u32, Bytes),
    /// A client-opened per-stream stream arrived and is parked. The carrier
    /// adopts it when the stream is one of its own; when the `CONNECT` is still
    /// on its way it stays parked until it is.
    Bind(u32),
    /// One WebTransport datagram: one whole `DATAGRAM` frame, boundary intact
    /// (§5.2). Unreliable by nature, so it is delivered as it arrives and never
    /// held for a stream.
    Datagram(Bytes),
    /// The transport failed: `ERROR` with this code, then close.
    Fault(u16, String),
    /// The transport ended.
    Closed,
}

/// One carrier's transport: a WebSocket, or one WebTransport connection.
pub enum Link {
    Ws(WsLink),
    Wt(WtLink),
}

impl Link {
    /// §3.5.1's value for this transport, which the session checks against the
    /// carriers the peer said it would attach.
    pub fn kind(&self) -> u8 {
        match self {
            Link::Ws(_) => caps::CARRIER_WS,
            Link::Wt(_) => caps::CARRIER_WEBTRANSPORT,
        }
    }

    pub async fn recv(&mut self) -> Inbound {
        match self {
            Link::Ws(link) => link.recv().await,
            Link::Wt(link) => link.recv().await,
        }
    }

    /// Queues one stream-0 frame. Not flushed: a burst costs one write.
    pub async fn write_control(&mut self, frame: Bytes) -> bool {
        match self {
            Link::Ws(link) => link.write_control(frame).await,
            Link::Wt(link) => link.write_control(frame).await,
        }
    }

    pub async fn flush(&mut self) -> bool {
        match self {
            Link::Ws(link) => link.flush().await,
            Link::Wt(link) => link.flush().await,
        }
    }

    /// §5.3, §11.1: the largest datagram this carrier can really carry, or
    /// `None` when it carries none at all. A `ws` carrier always answers `None`:
    /// a WebSocket retransmits everything, so a datagram on it would be a lie.
    pub fn datagram_limit(&self) -> Option<usize> {
        match self {
            Link::Ws(_) => None,
            Link::Wt(link) => link.datagram_limit(),
        }
    }

    /// One whole `DATAGRAM` frame, sent unreliably and immediately. `false` when
    /// the carrier cannot take it, which the caller treats as a drop: a datagram
    /// is never queued, retried or split.
    pub fn write_datagram(&mut self, frame: Bytes) -> bool {
        match self {
            Link::Ws(_) => false,
            Link::Wt(link) => link.write_datagram(frame),
        }
    }

    /// The signal a stalled stream's writer raises when it has room again, or
    /// `None` on a carrier where every stream shares one channel and is always
    /// servable.
    pub fn drained_signal(&self) -> Option<Arc<Notify>> {
        match self {
            Link::Ws(_) => None,
            Link::Wt(link) => Some(link.drained_signal()),
        }
    }

    /// Whether this stream has somewhere to go right now. A stream whose
    /// WebTransport stream has not arrived yet, or whose writer queue is full
    /// because the client stopped reading it, is not servable — and the
    /// scheduler moves on to its neighbours instead of waiting (§3.5.1).
    pub fn can_write(&self, id: u32) -> bool {
        match self {
            Link::Ws(link) => link.can_write(id),
            Link::Wt(link) => link.can_write(id),
        }
    }

    /// Queues one stream's bytes. `false` when the client stopped reading this
    /// stream: the scheduler keeps them and serves a neighbour instead, which is
    /// what keeps one stalled stream from becoming a stalled carrier.
    pub async fn write_data(&mut self, id: u32, frame: Bytes) -> bool {
        match self {
            Link::Ws(link) => link.write_ctl(id, frame).await,
            Link::Wt(link) => link.write_data(id, frame),
        }
    }

    /// Queues one stream's own control frame — credit, end of stream, refusal —
    /// which is never dropped while the stream is alive.
    pub async fn write_ctl(&mut self, id: u32, frame: Bytes) -> bool {
        match self {
            Link::Ws(link) => link.write_ctl(id, frame).await,
            Link::Wt(link) => link.write_ctl(id, frame),
        }
    }

    /// The end of one direction of a stream: nothing more will be written to it.
    pub fn finish_stream(&mut self, id: u32) {
        match self {
            Link::Ws(link) => link.finish_stream(id),
            Link::Wt(link) => link.finish_stream(id),
        }
    }

    /// The stream is over: drop whatever the carrier still holds for it.
    pub fn forget_stream(&mut self, id: u32) {
        match self {
            Link::Ws(link) => link.forget_stream(id),
            Link::Wt(link) => link.forget_stream(id),
        }
    }

    /// The stream ended here and the client has to be told on that stream's own
    /// WebTransport stream, which may not have arrived yet: a refusal is
    /// routinely written before the client opens the stream it belongs to.
    pub fn retire(&mut self, id: u32) {
        if let Link::Wt(link) = self {
            link.retire(id);
        }
    }

    /// Adopts a parked per-stream stream. `false` when none is parked for it,
    /// which is the normal case for a stream the client has not opened yet.
    pub fn attach(&mut self, id: u32) -> bool {
        match self {
            Link::Ws(_) => false,
            Link::Wt(link) => link.attach(id),
        }
    }

    /// Refuses a parked per-stream stream: the client opened a WebTransport
    /// stream this carrier cannot serve.
    pub fn refuse(&mut self, id: u32, code: u16) {
        if let Link::Wt(link) = self {
            link.refuse(id, code);
        }
    }

    pub async fn close(&mut self) {
        match self {
            Link::Ws(link) => link.close().await,
            Link::Wt(link) => link.close().await,
        }
    }
}

/// Whole frames out of a byte stream whose chunk boundaries mean nothing: a
/// WebTransport read returns what QUIC had, not what the sender wrote.
///
/// Returns every frame that is complete so far and keeps the rest. A parse error
/// with a full header in hand is a real one; the same error in the last few bytes
/// only means the frame has not arrived yet.
pub fn whole_frames(buf: &mut Vec<u8>, max_frame: usize) -> Result<Option<Bytes>, Error> {
    let mut offset = 0usize;
    while offset < buf.len() {
        match frame::parse_frame(&buf[offset..], max_frame) {
            Ok(Some((_, used))) => offset += used,
            Ok(None) => break,
            Err(err) => {
                if buf.len() - offset < MAX_HEADER {
                    break;
                }
                return Err(err);
            }
        }
    }
    if offset == 0 {
        return Ok(None);
    }
    let out = Bytes::copy_from_slice(&buf[..offset]);
    buf.drain(..offset);
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wtp::frame as wf;

    fn frame_of(kind: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        wf::put_frame(&mut out, kind, 0, stream, payload);
        out
    }

    #[test]
    fn frames_come_out_however_the_reads_split_them() {
        let mut message = frame_of(wf::DATA, 3, &[7u8; 40]);
        message.extend_from_slice(&frame_of(wf::FIN, 3, &[]));

        let mut buf = Vec::new();
        let mut got: Vec<u8> = Vec::new();
        for byte in &message {
            buf.push(*byte);
            if let Some(whole) = whole_frames(&mut buf, 65_536).expect("parse") {
                got.extend_from_slice(&whole);
            }
            assert!(
                buf.len() < message.len(),
                "a whole frame never stays behind"
            );
        }
        assert_eq!(got, message, "the bytes are the frames, unchanged");
        assert!(buf.is_empty());
    }

    #[test]
    fn a_bad_frame_is_an_error_once_its_header_is_here() {
        let mut buf = frame_of(wf::DATA, 1, &[0u8; 8]);
        // A varint that never ends: past a full header's worth of bytes, that is
        // a malformed frame rather than one still arriving.
        buf.extend_from_slice(&[
            0x04, 0x00, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
        ]);
        let err = whole_frames(&mut buf, 65_536).expect_err("malformed header");
        assert_eq!(err.code, wtp::code::PROTOCOL_VIOLATION);
    }
}
