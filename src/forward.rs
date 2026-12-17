//! One stream's forwarding: dial the origin, carry bytes both ways under the
//! windows, end it the way the peer or the socket ended it.
//!
//! The relay never parses what it forwards. A `CONNECT` pins a stream to the
//! carrier it arrived on (§8.3), so everything here talks to that carrier's
//! sender and no other.
//!
//! Outbound bytes are not frames yet: they go to the carrier's scheduler, which
//! decides which stream's bytes go out next (§3.5) and encodes them. This task
//! waits for room in its own bounded queue and never blocks the carrier.
//!
//! It reaches its carrier through the stream's route, not through a channel it
//! was born with, because a carrier can go away and a `RESUME` can put the stream
//! on another one (draft 02 §7.5). While it has no carrier the task waits here
//! with one chunk in hand, and the bytes it already handed over are in the
//! stream's replay buffer.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Bytes;
use wtp::code::*;

use crate::address;
use crate::config::{Config, CHUNK};
use crate::sched::Gate;
use crate::session::{
    retention_reason, CarrierId, CarrierMsg, Eviction, Session, StreamCtl, StreamId, StreamSlot,
};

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
    pub carrier_tx: mpsc::Sender<CarrierMsg>,
    /// This stream's bounded outbound queue.
    pub gate: Arc<Gate>,
    pub slot: StreamSlot,
    pub ctl: mpsc::UnboundedReceiver<StreamCtl>,
    pub cfg: Arc<Config>,
    /// §3.5: this session negotiated `stream-resume`, so what is read here is
    /// held in the stream's replay buffer until the client confirms it.
    pub resume: bool,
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
    let route = stream.slot.route.clone();
    let session = stream.session.clone();
    match dial(&stream).await {
        Ok(socket) => forward(stream, socket).await,
        Err(refusal) => {
            route
                .send(CarrierMsg::Reset {
                    id,
                    code: refusal.code,
                    reason: refusal.reason,
                })
                .await;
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
    // The pacing group is the resolved destination, not the name that was asked
    // for: two names for one address share one budget.
    if let Ok(peer) = socket.peer_addr() {
        stream
            .slot
            .route
            .send(CarrierMsg::Dialed {
                id: stream.id,
                dest: peer.to_string(),
            })
            .await;
    }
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
                        Ok(()) => {
                            // The window the client is owed follows what this
                            // socket took, never what merely arrived. Credit for
                            // a carrier that is gone is worth nothing, so this is
                            // the one message that is dropped rather than waited
                            // on: a resumed stream takes the new carrier's windows
                            // anyway (§9.4).
                            let taken = bytes.len() as u32;
                            stream
                                .slot
                                .route
                                .send_or_drop(CarrierMsg::Consumed {
                                    id: stream.id,
                                    bytes: taken,
                                })
                                .await;
                            Outcome::Continue
                        }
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
                // A TCP stream is never handed a datagram: §6.5 refuses one at
                // the carrier, where the stream's protocol is known.
                Some(StreamCtl::Datagram(_)) => Outcome::Continue,
            },
            read = reader.read(&mut buf), if !fin_sent => match read {
                Ok(0) => Outcome::Eof,
                Ok(n) => Outcome::Data(n),
                Err(err) => Outcome::Reset(err.into()),
            },
        };

        match outcome {
            Outcome::Continue => {}
            Outcome::Reset(refusal) => {
                let _ = stream
                    .slot
                    .route
                    .send(CarrierMsg::Reset {
                        id: stream.id,
                        code: refusal.code,
                        reason: refusal.reason,
                    })
                    .await;
                break;
            }
            Outcome::Eof => {
                // §7.4: the end of this stream is its state before it is a
                // frame. Recorded here rather than when a carrier writes the
                // `FIN`, so a `FIN` queued on a carrier that dies first is not
                // the only thing that knew the origin had ended.
                if stream.resume {
                    stream.slot.ledger.lock().expect("ledger").origin_ended();
                }
                // A `FIN` with no carrier to carry it waits for one: the stream
                // ended during the gap, and §7.4 delivers that as its end state
                // rather than as a lost stream.
                let sent = stream
                    .slot
                    .route
                    .send(CarrierMsg::Fin { id: stream.id })
                    .await;
                if !sent {
                    break;
                }
                fin_sent = true;
                if client_fin {
                    break;
                }
            }
            Outcome::Data(n) => {
                // Room in this stream's own queue before handing the bytes over:
                // the queue is the bound on what one stream costs the relay, and
                // a client that stops reading parks this task here with at most
                // one chunk in hand.
                stream.gate.room().await;
                let bytes = Bytes::copy_from_slice(&buf[..n]);
                // §7.2: the bytes join the replay buffer only once a carrier has
                // taken them. A chunk this task is still holding through a gap is
                // its own to deliver when a route comes back, and recording it
                // first would have the resume hand it over twice.
                let sent = stream
                    .slot
                    .route
                    .send(CarrierMsg::Data {
                        id: stream.id,
                        bytes: bytes.clone(),
                    })
                    .await;
                if !sent {
                    break;
                }
                if stream.resume {
                    let mut held = bytes;
                    let mut ended = false;
                    loop {
                        // The guard is dropped before the arms below await: a
                        // lock held across a carrier write is a parked stream
                        // holding the ledger its task needs.
                        let stored = stream
                            .slot
                            .ledger
                            .lock()
                            .expect("ledger")
                            .read_from_origin(held);
                        match stored {
                            Ok(()) => break,
                            Err(bytes) => {
                                held = bytes;
                                // §7.4, §8.4: the session is at its retention
                                // cap. Its remedy is that the stream holding the
                                // most bytes is ended and freed — this one when
                                // it is that stream — rather than the session
                                // growing past the documented number.
                                match stream.session.evict_for_retention(stream.id) {
                                    Eviction::Stream(victim, slot) => {
                                        slot.route
                                            .send_or_drop(CarrierMsg::Reset {
                                                id: victim,
                                                code: INTERNAL,
                                                reason: retention_reason(
                                                    stream.cfg.session_retained_cap,
                                                ),
                                            })
                                            .await;
                                    }
                                    Eviction::Requesting | Eviction::Nothing => {
                                        stream.slot.ledger.lock().expect("ledger").clear();
                                        let reason =
                                            retention_reason(stream.cfg.session_retained_cap);
                                        stream
                                            .slot
                                            .route
                                            .send(CarrierMsg::Reset {
                                                id: stream.id,
                                                code: INTERNAL,
                                                reason,
                                            })
                                            .await;
                                        ended = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    if ended {
                        break;
                    }
                }
            }
        }
    }

    let _ = writer.shutdown().await;
}

enum Outcome {
    Continue,
    Eof,
    Data(usize),
    Reset(Refusal),
}

fn socket_code(err: &std::io::Error) -> u16 {
    match err.kind() {
        std::io::ErrorKind::ConnectionRefused => DEST_REFUSED,
        std::io::ErrorKind::TimedOut => DEST_TIMEOUT,
        std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::InvalidInput => DEST_INVALID,
        _ => DEST_UNREACHABLE,
    }
}
