//! The production Wayfarer relay: a native server state machine over the `wtp`
//! wire codec.
//!
//! It speaks draft 01 and draft 02 over a WebSocket carrier and over a
//! WebTransport carrier, enforces the same destination and quota policy as the
//! Node reference in `relay/src/`, and holds bounded memory per session.
//! Priorities and per-destination pacing are implemented in `sched` and
//! advertised as `priority = 1`. UDP associations and `DATAGRAM` (A3) live in
//! `udp` and are advertised only on a carrier that really carries them —
//! `carrier = 4`, `datagram-reliability` and a non-zero `max_datagram` — which
//! in practice means the WebTransport carrier. Session and stream resumption
//! (`resume`, `replay`, `route`, `retain`) carry a stream across a lost carrier
//! when both sides advertise it.
//!
//! The wire belongs to `wtp`: every frame this crate writes or reads goes through
//! `wtp::frame` and `wtp::wire`, so the relay cannot drift from the vectors the
//! rest of the project tests against.

#![deny(clippy::all)]

pub mod address;
#[cfg(feature = "alloc-stats")]
pub mod alloc;
pub mod carrier;
pub mod cli;
pub mod client;
pub mod codec;
pub mod config;
pub mod deny;
pub mod forward;
pub mod host;
pub mod negotiate;
pub mod policy;
pub mod pool;
pub mod rate;
pub mod replay;
pub mod retain;
pub mod route;
pub mod sched;
pub mod server;
pub mod session;
pub mod ticket;
pub mod udp;
pub mod usage;
pub mod usage_log;
pub mod webtransport;
pub mod window;

pub use config::Config;
pub use server::{serve_ws, Permit, Shared};
