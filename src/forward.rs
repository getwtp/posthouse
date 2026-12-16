//! One stream's forwarding: dial the origin, carry bytes both ways under the
//! windows, end it the way the peer or the socket ended it.
//!
//! The relay never parses what it forwards. A `CONNECT` pins a stream to the
//! carrier it arrived on (§8.3), so everything here talks to that carrier's
//! sender and no other.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Bytes;
use wtp::code::*;

use crate::address;
use crate::codec;
use crate::config::{Config, CHUNK};
use crate::pool::{Pool, Reusable};
use crate::session::{CarrierId, Session, StreamCtl, StreamId, StreamSlot};
use crate::window::Window;

/// What a `CONNECT` asked for: an address the client already resolved, or a name
/// the relay has to resolve and judge.
pub enum Target {
    Literal(IpAddr),
    Name(String),
}

pub struct Stream {
    pub id: StreamId,
    pub carrier: CarrierId,
    pub target: Target,
    pub port: u16,
    pub session: Arc<Session>,
    pub carrier_tx: mpsc::Sender<Bytes>,
    /// The carrier's frame buffers, so a frame is encoded into a warm block.
    pub frames: Arc<Pool>,
    pub carrier_window: Arc<Window>,
    pub slot: StreamSlot,
    pub ctl: mpsc::Receiver<StreamCtl>,
    pub cfg: Arc<Config>,
}

/// A refusal that becomes a `RESET` on this stream: the code and the reason that
/// travels with it.
struct Refusal {
    code: u16,
    reason: String,
}

impl Refusal {
    fn new(code: u16, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }
}

impl From<std::io::Error> for Refusal {
    fn from(err: std::io::Error) -> Self {
        Self::new(socket_code(&err), err.to_string())
    }
}

pub async fn run(stream: Stream) {
    let id = stream.id;
    let tx = stream.carrier_tx.clone();
    let session = stream.session.clone();
    match dial(&stream).await {
        Ok(socket) => forward(stream, socket).await,
        Err(refusal) => {
            send(&tx, codec::reset(id, refusal.code, &refusal.reason)).await;
        }
    }
    session.end_stream(id);
}

async fn dial(stream: &Stream) -> Result<TcpStream, Refusal> {
    let addr = match &stream.target {
        Target::Literal(ip) => SocketAddr::new(*ip, stream.port),
        Target::Name(host) => resolve(host, stream.port, stream.cfg.allow_private).await?,
    };
    match tokio::time::timeout(stream.cfg.connect_timeout, TcpStream::connect(addr)).await {
        Ok(Ok(socket)) => {
            let _ = socket.set_nodelay(true);
            Ok(socket)
        }
        Ok(Err(err)) => Err(err.into()),
        Err(_) => Err(Refusal::new(DEST_TIMEOUT, "connect timeout")),
    }
}

/// Resolves a name and judges every address before a socket exists, so the
/// address that gets dialled is one the gate allowed — including when the socket
/// would have fallen back to a second address.
async fn resolve(host: &str, port: u16, allow_private: bool) -> Result<SocketAddr, Refusal> {
    let addrs: Vec<SocketAddr> = match tokio::net::lookup_host((host, port)).await {
        Ok(list) => list.collect(),
        Err(err) => return Err(Refusal::new(DNS_FAILURE, err.to_string())),
    };
    if addrs.is_empty() {
        return Err(Refusal::new(DNS_FAILURE, "no address"));
    }
    let mut refused: Option<&'static str> = None;
    for addr in addrs {
        if allow_private {
            return Ok(addr);
        }
        match address::block_reason_ip(addr.ip()) {
            Some(reason) => refused = refused.or(Some(reason)),
            None => return Ok(addr),
        }
    }
    Err(Refusal::new(
        BLOCKED_BY_POLICY,
        refused.unwrap_or("no address"),
    ))
}

async fn forward(mut stream: Stream, socket: TcpStream) {
    let (mut reader, mut writer) = socket.into_split();
    let mut buf = vec![0u8; CHUNK];
    let mut fin_sent = false;
    let mut client_fin = false;

    loop {
        let outcome = tokio::select! {
            biased;
            ctl = stream.ctl.recv() => match ctl {
                None => break,
                Some(StreamCtl::Data(bytes)) => {
                    stream.session.add_bytes_in(bytes.len() as u64);
                    match writer.write_all(&bytes).await {
                        Ok(()) => Outcome::Continue,
                        Err(err) => Outcome::Reset(err.into()),
                    }
                }
                Some(StreamCtl::Fin) => {
                    client_fin = true;
                    let _ = writer.shutdown().await;
                    if fin_sent { break }
                    Outcome::Continue
                }
                Some(StreamCtl::Reset) => break,
            },
            read = reader.read(&mut buf), if !fin_sent => match read {
                Ok(0) => {
                    if send(&stream.carrier_tx, codec::fin(stream.id)).await {
                        fin_sent = true;
                    }
                    if client_fin { break }
                    Outcome::Continue
                }
                Ok(n) => Outcome::Data(n),
                Err(err) => Outcome::Reset(err.into()),
            },
        };

        match outcome {
            Outcome::Continue => {}
            Outcome::Reset(refusal) => {
                send(
                    &stream.carrier_tx,
                    codec::reset(stream.id, refusal.code, &refusal.reason),
                )
                .await;
                break;
            }
            Outcome::Data(n) => {
                let max = stream.cfg.max_frame.min(CHUNK as u32);
                let mut offset = 0usize;
                while offset < n {
                    let want = ((n - offset) as u32).min(max).max(1);
                    let take =
                        take_credit(&stream.slot.send_window, &stream.carrier_window, want).await;
                    let take = take.min(want) as usize;
                    if take == 0 {
                        break;
                    }
                    let mut frame = stream.frames.take();
                    codec::data_into(&mut frame, stream.id, &buf[offset..offset + take], false);
                    let ok = send_frame(&stream.carrier_tx, frame).await;
                    if !ok {
                        break;
                    }
                    stream.session.add_bytes_out(take as u64);
                    stream
                        .slot
                        .bytes_out
                        .fetch_add(take as u64, std::sync::atomic::Ordering::Relaxed);
                    offset += take;
                }
                if offset < n {
                    break;
                }
            }
        }
    }

    let _ = writer.shutdown().await;
}

enum Outcome {
    Continue,
    Data(usize),
    Reset(Refusal),
}

/// Waits for credit on both ledgers and takes the same number of bytes from each,
/// giving back whatever the smaller ledger could not cover.
async fn take_credit(stream: &Arc<Window>, carrier: &Arc<Window>, want: u32) -> u32 {
    let taken = stream.reserve(want).await;
    let usable = carrier.reserve(taken).await;
    if usable < taken {
        stream.grant(taken - usable);
    }
    usable
}

/// `false` when the carrier is gone, which is this stream's cue to stop.
async fn send(tx: &mpsc::Sender<Bytes>, frame: Vec<u8>) -> bool {
    tx.send(Bytes::from(frame)).await.is_ok()
}

/// The same for a frame encoded into a pooled buffer: the sink owns it from
/// here, and it returns to the pool when the sink is done with it.
async fn send_frame(tx: &mpsc::Sender<Bytes>, frame: Reusable) -> bool {
    tx.send(Bytes::from_owner(frame)).await.is_ok()
}

fn socket_code(err: &std::io::Error) -> u16 {
    match err.kind() {
        std::io::ErrorKind::ConnectionRefused => DEST_REFUSED,
        std::io::ErrorKind::TimedOut => DEST_TIMEOUT,
        std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::InvalidInput => DEST_INVALID,
        _ => DEST_UNREACHABLE,
    }
}
