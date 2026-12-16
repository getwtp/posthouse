//! Relay policy. Wire-negotiated values live in `HELLO`; everything here is the
//! relay's own choice and is never negotiated (draft 02 §13).

use std::time::Duration;

/// Largest `DATA` payload the relay puts in one frame. Also the read buffer for
/// an origin socket, so one stream holds at most this many bytes in the hot path.
pub const CHUNK: usize = 64 * 1024;

/// Frames queued for one carrier's writer. With [`CHUNK`] payloads this is the
/// carrier's outbound ceiling.
pub const CARRIER_QUEUE: usize = 128;

/// Frame buffers one carrier keeps for reuse (`pool::Pool`). With [`CHUNK`]
/// payloads this is the warm working set a carrier recycles instead of asking
/// the allocator for a new block per frame.
pub const FRAME_POOL: usize = 64;

/// Inbound `DATA` frames queued for one stream's socket writer before the
/// carrier stops reading. With [`CHUNK`] these are exactly one receive window,
/// so a stream can never hold more than the credit it was granted.
pub const STREAM_QUEUE: usize = 4;

/// Bytes one carrier may write into the WebSocket ahead of the socket's own
/// drain. This is the bound that keeps a bulk stream from owning the pipe: with
/// it, a small response waits for this many bytes rather than for every byte
/// queued ahead of it. Measured in `bench/README.md`.
pub const BURST_BYTES: usize = 1 << 20;

#[derive(Debug, Clone)]
pub struct Config {
    /// Destination ports a `CONNECT` may name. `None` allows every port.
    pub allow_ports: Option<Vec<u16>>,
    /// Whether destinations inside private, loopback or link-local ranges may
    /// be dialled. Off in production; on for a local test harness.
    pub allow_private: bool,
    /// Streams one carrier may hold at once (the `HELLO` value this relay sends).
    pub max_streams: u32,
    /// Per-stream credit this relay grants, in bytes.
    pub init_stream_window: u32,
    /// Per-carrier credit this relay grants, in bytes.
    pub init_session_window: u32,
    /// Largest frame payload this relay accepts.
    pub max_frame: u32,
    /// How long one origin dial may take.
    pub connect_timeout: Duration,
    /// Silent carrier lifetime before `GOAWAY`/`THROTTLED` and close.
    pub idle_timeout: Duration,
    /// Live carriers one source address may hold.
    pub max_connections_per_ip: usize,
    /// Bytes one session may move before `THROTTLED`. `0` disables the quota.
    pub session_byte_limit: u64,
    /// The newest protocol version this build speaks (§2.2).
    pub max_version: u16,
    /// Carriers one session may hold at once (§8.1).
    pub max_carriers_per_session: usize,
    /// How long a session outlives its last carrier waiting for a reattach (§8.4).
    pub session_grace: Duration,
    /// Live sessions the relay will hold. Bounds the token table.
    pub max_sessions: usize,
    /// Bytes one carrier writes ahead of the socket's drain (draft 02 §9).
    pub burst_bytes: usize,
    /// Whether this relay schedules by `weight` and `parent` (§3.5).
    pub priority: bool,
    /// Whether this relay serves a WebTransport carrier (§3.5.1 value 3). Set
    /// when the endpoint is listening and never assumed: advertising the carrier
    /// is a promise to accept an attach on it.
    pub webtransport: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            allow_ports: Some(vec![443, 80]),
            allow_private: false,
            max_streams: 256,
            init_stream_window: 262_144,
            init_session_window: 8_388_608,
            max_frame: 65_536,
            connect_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            max_connections_per_ip: 32,
            session_byte_limit: 0,
            max_version: wtp::VERSION_MAX,
            max_carriers_per_session: 4,
            session_grace: Duration::from_secs(30),
            max_sessions: 4096,
            burst_bytes: BURST_BYTES,
            priority: true,
            webtransport: false,
        }
    }
}

impl Config {
    /// Port policy: the allowlist when one is set, everything otherwise.
    pub fn port_allowed(&self, port: u16) -> bool {
        match &self.allow_ports {
            None => true,
            Some(ports) => ports.contains(&port),
        }
    }
}
