//! The tasks a WebTransport carrier runs beside its state machine: one that
//! accepts the client's streams, one reader per stream, and one writer per
//! stream.

use std::collections::VecDeque;
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot, Notify};
use tokio_tungstenite::tungstenite::Bytes;
use wtp::code::PROTOCOL_VIOLATION;
use wtp::frame::PREFACE;
use wtransport::{Connection, RecvStream, SendStream, VarInt};

use super::staging::{Arrived, Parked};
use super::Inbound;
use crate::carrier::link::whole_frames;

/// One read from a stream: larger than a maximum frame, so a busy stream costs
/// about one read per frame.
const READ_BUF: usize = 32 * 1024;

/// The control stream is the client's first bidirectional stream; every stream
/// after it carries one WTP stream (§3.5.1).
pub async fn accept_streams(
    connection: Connection,
    inbound: mpsc::Sender<Inbound>,
    arrived: mpsc::Sender<Arrived>,
    control: oneshot::Sender<SendStream>,
    max_frame: usize,
) {
    let Ok((send, recv)) = connection.accept_bi().await else {
        return;
    };
    if control.send(send).is_err() {
        return;
    }
    tokio::spawn(frame_reader(recv, inbound, max_frame, None));
    while let Ok((send, recv)) = connection.accept_bi().await {
        tokio::spawn(sink_head(send, recv, arrived.clone()));
    }
}

/// Reads the datagram channel: every QUIC datagram is one whole `DATAGRAM`
/// frame, so nothing is reassembled and nothing is held (§5.2). A datagram that
/// arrives while the carrier is busy waits in the carrier's inbound queue; past
/// that it is dropped, which is what best-effort means.
pub async fn datagram_reader(connection: Connection, inbound: mpsc::Sender<Inbound>) {
    loop {
        match connection.receive_datagram().await {
            Ok(datagram) => {
                if inbound
                    .send(Inbound::Datagram(datagram.payload()))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            // The connection ended or the channel errored: the control reader
            // reports the close, and this task only stops.
            Err(_) => return,
        }
    }
}

/// Reads the WTP stream id that opens a per-stream stream and parks the stream;
/// the frames after it belong to the reader the carrier spawns on adoption.
async fn sink_head(send: SendStream, mut recv: RecvStream, arrived: mpsc::Sender<Arrived>) {
    let mut value: u64 = 0;
    let mut shift = 0;
    let mut byte = [0u8; 1];
    for _ in 0..5 {
        match recv.read(&mut byte).await {
            Ok(Some(1)) => {}
            _ => break,
        }
        value |= u64::from(byte[0] & 0x7f) << shift;
        shift += 7;
        if byte[0] & 0x80 == 0 {
            if let Ok(id) = u32::try_from(value) {
                if id != 0 {
                    let parked = Parked { send, recv };
                    let _ = arrived.send(Arrived { id, parked }).await;
                    return;
                }
            }
            break;
        }
    }
    // A stream that does not open with a stream id cannot be served at all.
    reject(Parked { send, recv }, PROTOCOL_VIOLATION);
}

pub fn reject(mut parked: Parked, code: u16) {
    let code = VarInt::from_u32(u32::from(code));
    let _ = parked.send.reset(code);
    parked.recv.stop(code);
}

/// Reads one stream and hands up whole frames. With `stream` set the bytes are
/// one WTP stream's frames; without it they are the control channel, whose first
/// bytes are the preface.
pub async fn frame_reader(
    mut recv: RecvStream,
    inbound: mpsc::Sender<Inbound>,
    max_frame: usize,
    stream: Option<u32>,
) {
    let control = stream.is_none();
    let mut preface = control;
    let mut buf: Vec<u8> = Vec::with_capacity(READ_BUF);
    let mut chunk = vec![0u8; READ_BUF];
    loop {
        let n = match recv.read(&mut chunk).await {
            Ok(Some(n)) if n > 0 => n,
            _ => break,
        };
        buf.extend_from_slice(&chunk[..n]);
        if preface {
            if buf.len() < PREFACE.len() {
                continue;
            }
            if &buf[..PREFACE.len()] != PREFACE {
                let _ = inbound
                    .send(Inbound::Fault(PROTOCOL_VIOLATION, "bad preface".into()))
                    .await;
                return;
            }
            buf.drain(..PREFACE.len());
            preface = false;
        }
        match whole_frames(&mut buf, max_frame) {
            Ok(Some(bytes)) => {
                let event = match stream {
                    Some(id) => Inbound::Stream(id, bytes),
                    None => Inbound::Control(bytes),
                };
                if inbound.send(event).await.is_err() {
                    return;
                }
            }
            Ok(None) => {}
            // Bytes that are not frames cannot be dispatched at all. On the
            // control channel that is the carrier; on one stream it is that
            // stream, and §8.3 keeps the carrier and the session alive.
            Err(err) => {
                if control {
                    let _ = inbound
                        .send(Inbound::Fault(err.code, err.message.to_string()))
                        .await;
                }
                return;
            }
        }
    }
    if control {
        let _ = inbound.send(Inbound::Closed).await;
    }
}

/// Writes one stream's frames in order. It parks on that QUIC stream's own flow
/// control when the client stops reading, and nothing above it waits.
pub async fn stream_writer(
    mut send: SendStream,
    mut data: mpsc::Receiver<Bytes>,
    mut ctl: mpsc::UnboundedReceiver<Bytes>,
    stop: Arc<Notify>,
    drained: Arc<Notify>,
) {
    let mut control_open = true;
    loop {
        tokio::select! {
            biased;
            frame = ctl.recv(), if control_open => match frame {
                Some(frame) => {
                    // Control frames go first so a grant is never delayed by data,
                    // but a `FIN` is not a grant: it ends the stream, and it must
                    // not overtake the bytes the scheduler already handed over, or
                    // the client sees data after the end of its stream. Everything
                    // queued here was queued before the `FIN`, so draining first
                    // restores the order the scheduler kept.
                    if frame.first() == Some(&wtp::frame::FIN) {
                        while let Ok(pending) = data.try_recv() {
                            if send.write_all(&pending).await.is_err() {
                                return;
                            }
                            drained.notify_one();
                        }
                    }
                    if send.write_all(&frame).await.is_err() {
                        return;
                    }
                }
                None => control_open = false,
            },
            frame = data.recv() => match frame {
                Some(frame) => {
                    if send.write_all(&frame).await.is_err() {
                        return;
                    }
                    // A slot is free again: the carrier may have a stream it
                    // could not serve a moment ago.
                    drained.notify_one();
                }
                None => {
                    let _ = send.finish().await;
                    return;
                }
            },
            _ = stop.notified() => {
                let _ = send.reset(VarInt::from_u32(u32::from(PROTOCOL_VIOLATION)));
                return;
            }
        }
    }
}

/// The last thing a finished stream says: whatever was owed to it, then the end
/// of the stream.
pub async fn final_writer(mut send: SendStream, frames: VecDeque<Bytes>, recv: RecvStream) {
    for frame in frames {
        if send.write_all(&frame).await.is_err() {
            return;
        }
    }
    let _ = send.finish().await;
    recv.stop(VarInt::from_u32(0));
}
