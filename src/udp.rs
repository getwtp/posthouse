//! One UDP association: a connected socket to one destination, carrying
//! datagrams both ways between it and one stream (draft 02 §6.1, §6.5).
//!
//! Nothing here is windowed, scheduled or retransmitted. A datagram arrives, is
//! forwarded, and is forgotten — the only state this task keeps is the socket,
//! the destination, and how much traffic the relay is willing to send back.
//!
//! A connected socket is what makes this not a reflector: the kernel drops
//! anything from an address that is not the one the association was dialled to,
//! so the relay never forwards a reply to a source it did not choose (§13).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Bytes;
use wtp::code::*;

use crate::address;
use crate::config::Config;
use crate::forward::Target;
use crate::rate::Bucket;
use crate::session::{CarrierId, CarrierMsg, Session, StreamCtl, StreamId, StreamSlot};

pub struct Association {
    pub id: StreamId,
    pub carrier: CarrierId,
    pub target: Target,
    pub port: u16,
    pub session: Arc<Session>,
    pub carrier_tx: mpsc::Sender<CarrierMsg>,
    pub slot: StreamSlot,
    pub ctl: mpsc::UnboundedReceiver<StreamCtl>,
    pub cfg: Arc<Config>,
}

/// A refusal that becomes a `RESET` on this stream (§6.4).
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

pub async fn run(association: Association) {
    let id = association.id;
    let tx = association.carrier_tx.clone();
    let session = association.session.clone();
    match dial(&association).await {
        Ok((socket, peer)) => forward(association, socket, peer).await,
        Err(refusal) => {
            // §5: the association never reached its destination, so the line
            // about its `CONNECT` reports the refusal rather than an `ok`.
            session.note_dial_refusal(id, &refusal.reason);
            let _ = tx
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

/// Opens the connected socket. Every check a TCP dial gets happens before it
/// exists, and the bind is the destination's family so a v6 peer is not dialled
/// from a v4 socket (§6.3).
async fn dial(association: &Association) -> Result<(UdpSocket, SocketAddr), Refusal> {
    let addr = match &association.target {
        Target::Literal(ip) => SocketAddr::new(*ip, association.port),
        Target::Name(host) => {
            resolve(host, association.port, association.cfg.allow_private).await?
        }
    };
    let local: SocketAddr = match addr.ip() {
        IpAddr::V4(_) => "0.0.0.0:0".parse().expect("v4 wildcard"),
        IpAddr::V6(_) => "[::]:0".parse().expect("v6 wildcard"),
    };
    let socket = UdpSocket::bind(local).await?;
    // A connected socket is the whole of the "no unconnected listener" rule: the
    // kernel refuses anything that is not this destination, whichever side the
    // datagram would be going to.
    socket.connect(addr).await?;
    let peer = socket.peer_addr().unwrap_or(addr);
    Ok((socket, peer))
}

/// The same judgement the TCP path makes, on the same tables: every address the
/// name resolves to is checked, and the one that is dialled is one that passed.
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

async fn forward(mut association: Association, socket: UdpSocket, peer: SocketAddr) {
    // The resolved destination, not the name that was asked for: the same pacing
    // group the TCP path reports.
    let _ = association
        .carrier_tx
        .send(CarrierMsg::Dialed {
            id: association.id,
            dest: peer.to_string(),
        })
        .await;

    // §5.2: one datagram, one buffer, nothing joined. Reading one byte past the
    // accepted size is how an oversize datagram is recognised without the kernel
    // silently truncating one that fits: a read that fills the buffer is dropped
    // whole, exactly as §5.2 says it must be.
    let accept = association.cfg.max_datagram as usize;
    let mut buf = vec![0u8; accept.max(1) + 1];
    let mut egress = Bucket::new(association.cfg.udp_out_rate, association.cfg.udp_out_burst);
    let silent = association.cfg.udp_idle_timeout;
    let idle = tokio::time::sleep(silent);
    tokio::pin!(idle);

    let ended = loop {
        tokio::select! {
            biased;
            ctl = association.ctl.recv() => match ctl {
                // §6.5: FIN ends the association. There is no half-close on UDP,
                // so either direction ending it is the whole of it.
                None | Some(StreamCtl::Fin) | Some(StreamCtl::Reset) => break None,
                Some(StreamCtl::Datagram(bytes)) => {
                    idle.as_mut().reset(tokio::time::Instant::now() + silent);
                    association
                        .session
                        .add_bytes_in(association.id, bytes.len() as u64);
                    if let Err(err) = socket.send(&bytes).await {
                        // The destination is gone in a way the socket knows
                        // about; a datagram itself is never an error.
                        if err.kind() != std::io::ErrorKind::WouldBlock {
                            continue;
                        }
                        break Some(Refusal::new(DEST_UNREACHABLE, "send failed"));
                    }
                }
                // A `DATA` frame never reaches this task: §6.5 refuses it at the
                // carrier, where the stream is.
                Some(StreamCtl::Data(_)) => {}
            },
            read = socket.recv(&mut buf) => match read {
                Ok(n) => {
                    idle.as_mut().reset(tokio::time::Instant::now() + silent);
                    if n > accept {
                        continue;
                    }
                    // §13: what a fast origin may make this relay do is bounded
                    // per association. Over the rate the datagram is dropped —
                    // a reply is best effort, and a loss is not an error.
                    if !egress.take() {
                        continue;
                    }
                    let bytes = Bytes::copy_from_slice(&buf[..n]);
                    if association
                        .carrier_tx
                        .send(CarrierMsg::Datagram {
                            id: association.id,
                            bytes,
                        })
                        .await
                        .is_err()
                    {
                        break None;
                    }
                }
                // A connected socket reports an ICMP unreachable as an error on
                // the next read. It is not a datagram, so it is not an error the
                // peer is told about: the association keeps its socket, which is
                // what a lost datagram means here.
                Err(_) => continue,
            },
            // §6.5: silent in both directions for the idle timeout.
            () = &mut idle => break Some(Refusal::new(DEST_TIMEOUT, "udp idle timeout")),
        }
    };

    if let Some(refusal) = ended {
        association
            .session
            .note_dial_refusal(association.id, &refusal.reason);
        let _ = association
            .carrier_tx
            .send(CarrierMsg::Reset {
                id: association.id,
                code: refusal.code,
                reason: refusal.reason,
            })
            .await;
    }
}

fn socket_code(err: &std::io::Error) -> u16 {
    match err.kind() {
        std::io::ErrorKind::ConnectionRefused => DEST_REFUSED,
        std::io::ErrorKind::TimedOut => DEST_TIMEOUT,
        std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::InvalidInput => DEST_INVALID,
        _ => DEST_UNREACHABLE,
    }
}
