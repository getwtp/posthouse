//! The listener: one TCP socket per carrier, a WebSocket upgrade that requires
//! the `wayfarer-transport` subprotocol, and the per-IP carrier cap the Node
//! relay enforces before it upgrades anything.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::HeaderValue;

use crate::carrier::{CarrierChannel, Conn};
use crate::config::{Config, CARRIER_QUEUE};
use crate::pool::Pool;
use crate::session::Sessions;

pub struct Server {
    cfg: Arc<Config>,
    sessions: Arc<Sessions>,
    carriers: Mutex<HashMap<IpAddr, usize>>,
    next_carrier: Mutex<u64>,
}

impl Server {
    pub fn new(cfg: Config) -> Arc<Self> {
        let cfg = Arc::new(cfg);
        let sessions = Sessions::new(cfg.clone());
        Arc::new(Self {
            cfg,
            sessions,
            carriers: Mutex::new(HashMap::new()),
            next_carrier: Mutex::new(1),
        })
    }

    pub fn sessions(&self) -> &Arc<Sessions> {
        &self.sessions
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener) {
        loop {
            let Ok((socket, peer)) = listener.accept().await else {
                continue;
            };
            let ip = peer.ip();
            if self.over_cap(ip) {
                reject_too_many(socket).await;
                continue;
            }
            let server = Arc::clone(&self);
            tokio::spawn(async move { server.handle(socket, ip).await });
        }
    }

    fn over_cap(&self, ip: IpAddr) -> bool {
        let mut carriers = self.carriers.lock().expect("carriers");
        let count = carriers.entry(ip).or_insert(0);
        if *count >= self.cfg.max_connections_per_ip {
            true
        } else {
            *count += 1;
            false
        }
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

    fn carrier_id(&self) -> u64 {
        let mut next = self.next_carrier.lock().expect("carrier id");
        let id = *next;
        *next += 1;
        id
    }

    async fn handle(self: Arc<Self>, socket: TcpStream, ip: IpAddr) {
        let Ok(ws) = tokio_tungstenite::accept_hdr_async(socket, on_upgrade).await else {
            self.released(ip);
            return;
        };
        let (tx, rx) = mpsc::channel(CARRIER_QUEUE);
        let slot = crate::session::CarrierSlot::new(tx.clone());
        let conn = Conn::new(
            self.carrier_id(),
            self.cfg.clone(),
            self.sessions.clone(),
            ip,
            ws,
            CarrierChannel {
                rx,
                tx,
                last_stream: slot.last_stream,
                streams: slot.streams,
                frames: Pool::new(),
            },
        );
        conn.run().await;
        self.released(ip);
    }
}

/// The subprotocol the WTP WebSocket carrier speaks (draft 02 §3.5.1).
const SUBPROTOCOL: &str = "wayfarer-transport";

fn on_upgrade(req: &Request, mut response: Response) -> Result<Response, ErrorResponse> {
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
