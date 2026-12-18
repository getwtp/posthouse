//! The listener: one TCP socket per carrier, a WebSocket upgrade that requires
//! the `wayfarer-transport` subprotocol, and the per-IP carrier cap the Node
//! relay enforces before it upgrades anything.
//!
//! Both carriers share one [`Shared`] — the policy, the session table, the
//! per-address cap and the carrier id sequence — because a session may hold a
//! WebSocket carrier and a WebTransport carrier at once (§8.1).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use crate::carrier::link::{Link, WsLink};
use crate::carrier::{CarrierChannel, Conn};
use crate::client::{self, ClientAddress};
use crate::config::{Config, CARRIER_QUEUE};
use crate::pool::Pool;
use crate::session::{CarrierSlot, Sessions};

pub struct Shared {
    pub cfg: Arc<Config>,
    pub sessions: Arc<Sessions>,
    carriers: Mutex<HashMap<IpAddr, usize>>,
    next_carrier: AtomicU64,
    /// Trusted peers whose forwarded chain named no client, counted and logged
    /// one line at a time: a deployment that falls back on every carrier
    /// believes it has per-client identity and does not.
    proxy_fallbacks: AtomicU64,
}

impl Shared {
    pub fn new(cfg: Config) -> Arc<Self> {
        let cfg = Arc::new(cfg);
        let sessions = Sessions::new(cfg.clone());
        Arc::new(Self {
            cfg,
            sessions,
            carriers: Mutex::new(HashMap::new()),
            next_carrier: AtomicU64::new(1),
            proxy_fallbacks: AtomicU64::new(0),
        })
    }

    /// A carrier id for a new attachment, unique for this relay's lifetime.
    pub fn carrier_id(&self) -> u64 {
        self.next_carrier.fetch_add(1, Ordering::Relaxed)
    }

    /// Takes one carrier slot for `ip`, or `None` when that address already
    /// holds its cap. The [`Permit`] gives the slot back as it drops, whichever
    /// way the carrier ended.
    ///
    /// `ip` here is the peer the socket came from, before the handshake has said
    /// who the client is: the cap is applied where a socket is accepted, and §0
    /// changes the identity a session is bound to, not when a carrier is
    /// admitted. Behind a proxy that means this cap still counts the proxy.
    pub fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<Permit> {
        let mut carriers = self.carriers.lock().expect("carriers");
        let count = carriers.entry(ip).or_insert(0);
        if *count >= self.cfg.max_connections_per_ip {
            return None;
        }
        *count += 1;
        Some(Permit {
            shared: Arc::clone(self),
            ip,
        })
    }

    /// How many carriers were attributed to their peer because a trusted proxy
    /// forwarded no address this relay could read (§0: counted, not guessed).
    pub fn proxy_fallbacks(&self) -> u64 {
        self.proxy_fallbacks.load(Ordering::Relaxed)
    }

    fn note_fallback(&self, peer: IpAddr) {
        let seen = self.proxy_fallbacks.fetch_add(1, Ordering::Relaxed) + 1;
        eprintln!(
            "posthouse: trusted proxy {peer} forwarded no address this relay can read; \
             attributing the carrier to the peer (fallbacks={seen})"
        );
    }

    fn released(&self, ip: IpAddr) {
        let mut carriers = self.carriers.lock().expect("carriers");
        if let Some(count) = carriers.get_mut(&ip) {
            *count -= 1;
            if *count == 0 {
                carriers.remove(&ip);
            }
        }
    }
}

/// One address's carrier slot, held for as long as a carrier lives.
pub struct Permit {
    shared: Arc<Shared>,
    ip: IpAddr,
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.shared.released(self.ip);
    }
}

pub async fn serve_ws(shared: Arc<Shared>, listener: TcpListener) {
    loop {
        let Ok((socket, peer)) = listener.accept().await else {
            continue;
        };
        let ip = peer.ip();
        let Some(permit) = shared.admit(ip) else {
            reject_too_many(socket).await;
            continue;
        };
        let shared = Arc::clone(&shared);
        tokio::spawn(async move { handle_ws(shared, socket, ip, permit).await });
    }
}

async fn handle_ws(shared: Arc<Shared>, socket: TcpStream, peer: IpAddr, permit: Permit) {
    let _permit = permit;
    // The Node reference's `ws` server sets `TCP_NODELAY` on every socket it
    // accepts, and this relay's control frames are small enough for Nagle to
    // hold them on a path that already has RTT. It costs nothing measurable on
    // the coupling bench (34.57 s with, 34.83 s without), so this is parity, not
    // a fix: the Windows gap that run showed was the bench sampling the relay
    // through a PowerShell spawn (`bench/README.md`).
    let _ = socket.set_nodelay(true);
    // §2: the transport's message bound is a policy number, not a library
    // default. Everything below this decodes with `max_frame`, but a message is
    // accumulated here first, so the only thing standing between a peer and
    // 64 MiB of resident buffer per carrier is this.
    let config = WebSocketConfig::default()
        .max_message_size(Some(shared.cfg.ws_message_limit()))
        .max_frame_size(Some(shared.cfg.ws_message_limit()));
    // §0: the identity is settled by the handshake, because that is the first
    // place a proxy's forwarded address exists. Until then the peer is the
    // client, and the peer it stays unless this deployment named it as a proxy.
    let identity: Arc<Mutex<Option<ClientAddress>>> = Arc::new(Mutex::new(None));
    let upgrade = {
        let shared = Arc::clone(&shared);
        let identity = Arc::clone(&identity);
        move |req: &Request, response: Response| on_upgrade(req, response, peer, &shared, &identity)
    };
    let Ok(ws) =
        tokio_tungstenite::accept_hdr_async_with_config(socket, upgrade, Some(config)).await
    else {
        return;
    };
    let ip = identity
        .lock()
        .expect("client address")
        .map_or(peer, ClientAddress::ip);
    run_carrier(shared, ip, Link::Ws(WsLink::new(ws))).await;
}

/// Builds one carrier and drives it to its end. Every transport ends up here.
pub async fn run_carrier(shared: Arc<Shared>, ip: IpAddr, link: Link) {
    let (tx, rx) = mpsc::channel(CARRIER_QUEUE);
    // §7.5: only the carrier the session holds a slot for can be fenced, so the
    // channel exists from the start and the slot carries its sender.
    let (fence_tx, fence_rx) = mpsc::unbounded_channel();
    let slot = CarrierSlot::with_fence(tx.clone(), fence_tx.clone());
    let conn = Conn::new(
        shared.carrier_id(),
        shared.cfg.clone(),
        shared.sessions.clone(),
        ip,
        link,
        CarrierChannel {
            rx,
            tx,
            last_stream: slot.last_stream,
            streams: slot.streams,
            frames: Pool::new(),
            fence: fence_rx,
            fence_tx,
        },
    );
    conn.run().await;
}

/// The subprotocol the WTP WebSocket carrier speaks (draft 02 §3.5.1).
const SUBPROTOCOL: &str = "wayfarer-transport";

fn on_upgrade(
    req: &Request,
    mut response: Response,
    peer: IpAddr,
    shared: &Shared,
    identity: &Mutex<Option<ClientAddress>>,
) -> Result<Response, ErrorResponse> {
    let offered = req
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|value| value.to_str().ok())
        .map(|list| list.split(',').any(|item| item.trim() == SUBPROTOCOL))
        .unwrap_or(false);
    if !offered {
        let mut refusal = ErrorResponse::new(Some("wayfarer-transport required".to_string()));
        *refusal.status_mut() = tokio_tungstenite::tungstenite::http::StatusCode::BAD_REQUEST;
        return Err(refusal);
    }
    // §0: who this carrier's session will be bound to. The forwarded chain is
    // read only when the peer is a trusted proxy, and a value that is not text is
    // malformed rather than absent; client::resolve decides both.
    let mut values = Vec::new();
    let mut readable = true;
    for value in req.headers().get_all(client::FORWARDED) {
        match value.to_str() {
            Ok(text) => values.push(text),
            Err(_) => readable = false,
        }
    }
    let forwarded = if readable { Some(&values[..]) } else { None };
    let address = client::resolve(peer, forwarded, &shared.cfg.trusted_proxies);
    if matches!(address, ClientAddress::Fallback(_)) {
        shared.note_fallback(peer);
    }
    if shared.cfg.debug_headers {
        // TEMPORARY, for the section-0 outside proof only: name the peer and the
        // headers, then the address derived from them. Header values are capped
        // so one peer cannot make one log line into a page.
        let mut headers = String::new();
        for (name, value) in req.headers() {
            headers.push_str(&format!(
                "{}: {}, ",
                name,
                value.to_str().unwrap_or("<not text>")
            ));
            if headers.len() > 512 {
                headers.push_str("...");
                break;
            }
        }
        let by = match address {
            ClientAddress::Forwarded(_) => "forwarded",
            ClientAddress::Fallback(_) => "fallback",
            ClientAddress::Peer(_) => "peer",
        };
        eprintln!(
            "posthouse debug-headers peer={peer} client={} by={by} header={} headers=[{}]",
            address.ip(),
            if address.forwarded() {
                client::FORWARDED
            } else {
                "-"
            },
            headers.trim_end_matches(", "),
        );
    }
    *identity.lock().expect("client address") = Some(address);
    response.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    Ok(response)
}

async fn reject_too_many(mut socket: TcpStream) {
    let _ = socket
        .write_all(b"HTTP/1.1 429 Too Many Requests\r\nconnection: close\r\n\r\n")
        .await;
    let _ = socket.shutdown().await;
}
