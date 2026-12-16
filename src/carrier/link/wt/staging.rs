//! The streams a carrier has not matched to their own transport stream yet.
//!
//! A `CONNECT` and the WebTransport stream that belongs to it travel on
//! different QUIC streams, so either can arrive first (§3.5.1). This holds both
//! halves, bounded: a client cannot make the relay remember streams it never
//! finishes.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use tokio::sync::{mpsc, Notify};
use tokio_tungstenite::tungstenite::Bytes;
use wtransport::{RecvStream, SendStream};

/// Frames one stream may have queued for its own writer before the carrier stops
/// serving it: one WTP stream window at `CHUNK` frames. A client that stops
/// reading one stream therefore costs that stream's credit and no more.
pub const STREAM_QUEUE: usize = 4;

/// Frames held for one stream whose transport stream has not arrived yet. A
/// refusal, a `WINDOW` or a `FIN`; never data, which the scheduler keeps.
pub const WAITING: usize = 4;

/// Where one adopted stream's frames go, and how to abandon it.
///
/// Two queues, because dropping the wrong frame wedges a stream: data is
/// bounded, so a client that stops reading costs its own credit and nothing
/// else, and the stream's own control frames — `WINDOW`, `FIN`, `RESET` — have
/// their own queue that never blocks a carrier task and is never full. A
/// `WINDOW` that shares the data queue can be refused exactly when the client
/// has stopped reading, which starves the stream for good.
pub struct Sink {
    pub data: mpsc::Sender<Bytes>,
    pub ctl: mpsc::UnboundedSender<Bytes>,
    pub stop: Arc<Notify>,
}

/// A per-stream stream the client opened, before the carrier decides about it.
pub struct Parked {
    pub send: SendStream,
    pub recv: RecvStream,
}

pub struct Arrived {
    pub id: u32,
    pub parked: Parked,
}

#[derive(Default)]
pub struct Staging {
    /// Streams the client opened, waiting for the carrier's decision.
    parked: HashMap<u32, Parked>,
    /// Stream-scoped frames for a stream this carrier has no writer for yet.
    waiting: HashMap<u32, VecDeque<Bytes>>,
    /// Streams this carrier is done with, whose transport stream has not
    /// arrived: what is waiting for them goes out when it does.
    retired: Vec<u32>,
}

impl Staging {
    /// Parks an opened stream. `sink` says whether the carrier already has a
    /// writer for this id, which makes a second stream for it a refusal.
    pub fn park(&mut self, arrived: Arrived, max: usize, sink: bool) -> Result<(), Parked> {
        let id = arrived.id;
        if sink || self.parked.contains_key(&id) || self.parked.len() >= max {
            return Err(arrived.parked);
        }
        self.parked.insert(id, arrived.parked);
        Ok(())
    }

    pub fn take(&mut self, id: u32) -> Option<Parked> {
        self.parked.remove(&id)
    }

    /// Marks a stream as over. Returns the parked stream when it is already
    /// here, so the caller can deliver what it was owed and close it.
    pub fn retire(&mut self, id: u32, max: usize) -> Option<Parked> {
        if let Some(parked) = self.parked.remove(&id) {
            self.retired.retain(|other| *other != id);
            return Some(parked);
        }
        if self.retired.len() >= max {
            // The oldest marker keeps nothing for long: a client that opens
            // streams it never finishes cannot cost the carrier more than this.
            let oldest = self.retired.remove(0);
            self.waiting.remove(&oldest);
        }
        if !self.retired.contains(&id) {
            self.retired.push(id);
        }
        None
    }

    pub fn is_retired(&self, id: u32) -> bool {
        self.retired.contains(&id)
    }

    /// Holds one frame for a stream that has no writer yet.
    pub fn hold(&mut self, id: u32, frame: Bytes, max: usize) -> bool {
        if !self.waiting.contains_key(&id) && self.waiting.len() >= max {
            return false;
        }
        let entry = self.waiting.entry(id).or_default();
        if entry.len() >= WAITING {
            return false;
        }
        entry.push_back(frame);
        true
    }

    /// Takes what was held for a stream, and the marker that said it is over:
    /// the frames are on their way out on the stream itself.
    pub fn take_held(&mut self, id: u32) -> VecDeque<Bytes> {
        self.retired.retain(|other| *other != id);
        self.waiting.remove(&id).unwrap_or_default()
    }

    /// Drops the frames held for one stream. The marker that says it is over
    /// stays: the stream may still arrive, and must be answered.
    pub fn drop_frames(&mut self, id: u32) -> VecDeque<Bytes> {
        self.waiting.remove(&id).unwrap_or_default()
    }

    /// Forgets everything this carrier staged for one stream.
    pub fn forget(&mut self, id: u32) {
        self.waiting.remove(&id);
        self.retired.retain(|other| *other != id);
    }
}
