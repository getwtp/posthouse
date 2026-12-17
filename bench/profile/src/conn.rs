//! One carrier, either transport, seen by the harness as the same three moves:
//! open it, exchange `HELLO` on it, then service it while the streams do the
//! work.

use std::sync::Arc;
use std::time::{Duration, Instant};

use wtp::{Client, ConnectOpts, StreamId};

use crate::ws::Ws;
use crate::wt::{self, ClientEndpoint};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Carrier {
    Ws,
    Wt,
}

impl Carrier {
    pub fn name(self) -> &'static str {
        match self {
            Carrier::Ws => "ws",
            Carrier::Wt => "wt",
        }
    }
}

pub enum Conn {
    Ws(Ws),
    Wt(wt::Wt),
}

/// What a run needs to open the next carrier: the address, and for
/// WebTransport the pinned certificate and the shared QUIC endpoint.
#[derive(Clone)]
pub struct Factory {
    pub carrier: Carrier,
    pub ws_url: String,
    pub wt_url: String,
    pub endpoint: Option<Arc<ClientEndpoint>>,
}

impl Factory {
    pub async fn open(&self) -> Result<Conn, String> {
        match self.carrier {
            Carrier::Ws => Ok(Conn::Ws(Ws::upgrade(&self.ws_url).await?)),
            Carrier::Wt => {
                let Some(endpoint) = self.endpoint.as_ref() else {
                    return Err("webtransport needs --cert-hash and --wt-url".into());
                };
                Ok(Conn::Wt(wt::Wt::connect(endpoint, &self.wt_url).await?))
            }
        }
    }
}

impl Conn {
    pub fn client(&mut self) -> &mut Client {
        match self {
            Conn::Ws(ws) => &mut ws.client,
            Conn::Wt(wt) => &mut wt.client,
        }
    }

    /// Sends what the client queued, then waits up to `wait` for inbound bytes.
    /// `Ok(false)` is an idle wait, not a failure: a read loop paces itself on
    /// it, and a reader that treated it as an error could never measure an idle
    /// connection.
    pub async fn service(&mut self, wait: Duration) -> Result<bool, String> {
        match self {
            Conn::Ws(ws) => {
                ws.send().await?;
                ws.recv(wait).await
            }
            Conn::Wt(wt) => {
                wt.send().await?;
                wt.recv(wait).await
            }
        }
    }

    /// §4.1: both `HELLO`s crossing. Returns the version the session settled on.
    pub async fn handshake(&mut self, timeout: Duration) -> Result<u16, String> {
        let end = Instant::now() + timeout;
        loop {
            if self.client().is_ready() {
                return Ok(self.client().selected_version().unwrap_or(0));
            }
            if Instant::now() >= end {
                return Err(format!("handshake exceeded {timeout:?}"));
            }
            self.service(Duration::from_millis(50)).await?;
            if std::env::var("WTP_PROFILE_DEBUG").is_ok() {
                let c = self.client();
                eprintln!(
                    "handshake ready={} version={:?} error={:?}",
                    c.is_ready(),
                    c.selected_version(),
                    c.connection_error_detail()
                        .map(|e| (e.code, e.reason.clone()))
                );
            }
        }
    }

    /// Holds the per-stream stream back behind its `CONNECT` on a carrier that
    /// has one (posthouse#13's ordering); a WebSocket carrier has none.
    pub fn delay_streams(&mut self, delay: Duration) {
        if let Conn::Wt(wt) = self {
            wt.delay_streams(delay);
        }
    }

    pub async fn open(&mut self, host: &str, port: u16) -> Result<StreamId, String> {
        self.client()
            .open(host, port, ConnectOpts::default())
            .map_err(|err| format!("open stream: {err}"))
    }

    pub async fn close(self) {
        match self {
            Conn::Ws(ws) => ws.close().await,
            Conn::Wt(wt) => wt.close().await,
        }
    }
}
