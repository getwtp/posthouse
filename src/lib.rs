//! The production Wayfarer relay: a native server state machine over the `wtp`
//! wire codec.
//!
//! It speaks draft 01 and draft 02 over a WebSocket carrier and over a
//! WebTransport carrier, enforces the same destination and quota policy as the
//! Node reference in `relay/src/`, and holds bounded memory per session.
//! Priorities and per-destination pacing are implemented in `sched` and
//! advertised as `priority = 1`; datagrams (A3), resumption and multipath (A5)
//! are later milestones and are neither implemented nor advertised here.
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
pub mod sched;
pub mod server;
pub mod session;
pub mod webtransport;
pub mod window;

pub use config::Config;
pub use server::{serve_ws, Permit, Shared};
