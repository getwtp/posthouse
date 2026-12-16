//! The WebTransport endpoint: one QUIC connection is one carrier (§8.2), and it
//! serves the same session model, the same frames and the same policy as the
//! WebSocket carrier. Nothing below this module knows which transport it is on.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use wtransport::endpoint::endpoint_side::Server as ServerSide;
use wtransport::endpoint::IncomingSession;
use wtransport::{Endpoint, Identity, ServerConfig};

use crate::carrier::link::{Link, WtLink};
use crate::server::{run_carrier, Permit, Shared};

/// How long a connection may say nothing before QUIC gives up on it. WTP has its
/// own idle timeout on top; this one only reaps a peer that vanished.
const IDLE: Duration = Duration::from_secs(120);

/// Keeps an idle carrier alive between `PING`s, so a quiet session is not reaped
/// by the peer's own idle timeout.
const KEEP_ALIVE: Duration = Duration::from_secs(15);

/// Binds the endpoint so a caller can print the address it got, which is how a
/// harness starts it on port 0.
pub fn bind(bind: SocketAddr, identity: Identity) -> std::io::Result<Endpoint<ServerSide>> {
    let config = ServerConfig::builder()
        .with_bind_address(bind)
        .with_identity(identity)
        .max_idle_timeout(Some(IDLE))
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err.to_string()))?
        .keep_alive_interval(Some(KEEP_ALIVE))
        .build();
    Endpoint::server(config)
}

pub async fn serve(shared: Arc<Shared>, endpoint: Endpoint<ServerSide>) {
    loop {
        let incoming = endpoint.accept().await;
        let ip = incoming.remote_address().ip();
        let Some(permit) = shared.admit(ip) else {
            incoming.refuse();
            continue;
        };
        let shared = Arc::clone(&shared);
        tokio::spawn(async move { handle(shared, incoming, ip, permit).await });
    }
}

async fn handle(shared: Arc<Shared>, incoming: IncomingSession, ip: IpAddr, permit: Permit) {
    let _permit = permit;
    let Ok(request) = incoming.await else {
        return;
    };
    let Ok(connection) = request.accept().await else {
        return;
    };
    let link = WtLink::new(
        connection,
        shared.cfg.max_frame as usize,
        shared.cfg.max_streams as usize,
    );
    run_carrier(shared, ip, Link::Wt(link)).await;
}
