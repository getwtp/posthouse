//! The production Wayfarer relay: a native server state machine over the `wtp`
//! wire codec.
//!
//! It speaks draft 01 and draft 02 over one WebSocket carrier, enforces the same
//! destination and quota policy as the Node reference in `relay/src/`, and holds
//! bounded memory per session. WebTransport, datagrams, priorities, pacing,
//! resumption and multipath are later milestones and are neither implemented nor
//! advertised here.
//!
//! The wire belongs to `wtp`: every frame this crate writes or reads goes through
//! `wtp::frame` and `wtp::wire`, so the relay cannot drift from the vectors the
//! rest of the project tests against.

#![deny(clippy::all)]

pub mod address;
pub mod carrier;
pub mod codec;
pub mod config;
pub mod forward;
pub mod negotiate;
pub mod pool;
pub mod server;
pub mod session;
pub mod window;

pub use config::Config;
pub use server::Server;
