//! Retained streams: what a session keeps of the streams whose carrier went
//! away, bounded in count and in bytes (draft 02 §8.4).
//!
//! A session outlives its carriers for a grace window, so a client that
//! reattaches inside it still has a session to reattach to. What that costs the
//! relay has to be bounded, or a peer that opens streams and drops its carrier
//! makes the relay hold state for streams it will never ask about again: the
//! count cap and the byte cap here are that bound, and the oldest entry goes
//! first when either is reached.
//!
//! The byte cap is not arbitrary. A sender cannot have more bytes outstanding
//! for a stream than the credit its peer granted (§7.4, §9.4), so one stream
//! can retain at most one stream window's worth; the ceiling for a session is
//! therefore `streams × init_stream_window`, and the effective cap is that or
//! the relay's own number, whichever is smaller.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::session::{StreamId, StreamKind};

/// The bytes one session may hold for a resumption, across every stream it
/// serves: the memory bound that resumption costs, and the one number a peer's
/// `WINDOW` cannot push through (posthouse#28).
///
/// It is a cap on what is *retained*, not on what may be granted. A client may
/// legitimately grant up to 2^31−1 on a stream or on the session window (§7.4,
/// §9.3), and what it grants is exactly what the relay may have to hold until
/// the client confirms it — so the bound that means anything is the retained
/// bytes themselves, not the credit that asks for them.
///
/// The budget is one counter, reserved before a chunk joins a replay buffer and
/// released when the client confirms it or the stream goes away, so a session
/// can approach the cap but never pass it. What happens at the cap is the
/// session's remedy: the stream holding the most bytes is ended with
/// `RESET`/`INTERNAL` and its bytes are freed, and the stream told so is the one
/// that lost, not a peer left guessing.
#[derive(Debug)]
pub struct Budget {
    cap: usize,
    used: AtomicUsize,
}

impl Budget {
    pub fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            cap,
            used: AtomicUsize::new(0),
        })
    }

    /// Reserves `bytes` of retention. `false` when the session has no room for
    /// them, and nothing is reserved in that case.
    pub fn reserve(&self, bytes: usize) -> bool {
        let mut used = self.used.load(Ordering::Relaxed);
        loop {
            let Some(next) = used.checked_add(bytes) else {
                return false;
            };
            if next > self.cap {
                return false;
            }
            match self
                .used
                .compare_exchange_weak(used, next, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return true,
                Err(now) => used = now,
            }
        }
    }

    /// Gives `bytes` back: the client confirmed them, or the stream they were
    /// held for is gone.
    pub fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut used = self.used.load(Ordering::Relaxed);
        loop {
            let next = used.saturating_sub(bytes);
            match self
                .used
                .compare_exchange_weak(used, next, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return,
                Err(now) => used = now,
            }
        }
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    pub fn cap(&self) -> usize {
        self.cap
    }
}

/// What is known about a stream that has no carrier left: enough to answer a
/// later `RESUME` (§7.2), and no more. No socket, no task, no queue.
#[derive(Clone, Copy, Debug)]
pub struct Retained {
    pub kind: StreamKind,
    /// The client's `FIN` had arrived, so the origin only ever needed the rest.
    pub client_fin: bool,
    /// How the stream ended while it was still attached, if it did.
    pub reset: Option<u16>,
    /// Bytes still held for a retransmission. Zero for a stream that ended;
    /// this is what the byte cap is spent on.
    pub buffered: usize,
}

/// The retained-stream table of one session, oldest first by id — ids are
/// monotonic for a session (§8.5), so the lowest id is the oldest stream.
pub struct Retention {
    entries: BTreeMap<StreamId, Retained>,
    bytes: usize,
    max_streams: usize,
    max_bytes: usize,
    evicted: u64,
}

impl Retention {
    pub fn new(max_streams: usize, max_bytes: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            bytes: 0,
            max_streams,
            max_bytes,
            evicted: 0,
        }
    }

    /// §8.4's byte cap, sized by what the negotiated windows could ever put
    /// there: `streams × init_stream_window`, or the relay's own cap when that
    /// is smaller. A cap above the window-derived ceiling would be a cap that
    /// cannot bind; a cap below it is the relay choosing to forget streams
    /// sooner than the protocol would force it to.
    pub fn byte_cap(configured: usize, max_streams: usize, init_stream_window: u32) -> usize {
        let ceiling = max_streams.saturating_mul(init_stream_window as usize);
        configured.min(ceiling)
    }

    /// Keeps one stream, evicting the oldest until both budgets hold. The
    /// evicted ids are returned because a resume must not report them as
    /// surviving (§7.4: an eviction and an unknown id look the same on purpose).
    pub fn insert(&mut self, id: StreamId, entry: Retained) -> Vec<StreamId> {
        if let Some(previous) = self.entries.remove(&id) {
            self.bytes = self.bytes.saturating_sub(previous.buffered);
        }
        self.bytes = self.bytes.saturating_add(entry.buffered);
        self.entries.insert(id, entry);
        let mut evicted = Vec::new();
        while self.entries.len() > self.max_streams.max(1) || self.bytes > self.max_bytes {
            let Some((oldest, entry)) = self.entries.pop_first() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(entry.buffered);
            self.evicted += 1;
            evicted.push(oldest);
        }
        evicted
    }

    /// Takes one entry back: a resume that survived, or a stream that ended
    /// while it was retained.
    pub fn take(&mut self, id: StreamId) -> Option<Retained> {
        let entry = self.entries.remove(&id)?;
        self.bytes = self.bytes.saturating_sub(entry.buffered);
        Some(entry)
    }

    pub fn get(&self, id: StreamId) -> Option<&Retained> {
        self.entries.get(&id)
    }

    /// Forgets everything: the session ended, so nothing it kept is answerable.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.bytes = 0;
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// How many streams the budgets have forced out. Reported by the tests that
    /// pin the bound, and never on the wire: an evicted stream is an absent one.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    pub fn ids(&self) -> Vec<StreamId> {
        self.entries.keys().copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{Retained, Retention};
    use crate::session::StreamKind;

    fn entry(buffered: usize) -> Retained {
        Retained {
            kind: StreamKind::Tcp,
            client_fin: false,
            reset: None,
            buffered,
        }
    }

    #[test]
    fn the_oldest_stream_goes_first_when_the_count_cap_is_reached() {
        let mut retained = Retention::new(2, 1 << 20);
        assert!(retained.insert(1, entry(0)).is_empty());
        assert!(retained.insert(3, entry(0)).is_empty());
        // §8.5: ids are monotonic, so the lowest id is the oldest stream, and it
        // is the one a budget evicts.
        assert_eq!(retained.insert(5, entry(0)), vec![1]);
        assert_eq!(retained.ids(), vec![3, 5]);
        assert_eq!(retained.len(), 2);
        assert_eq!(retained.evicted(), 1);
    }

    #[test]
    fn the_byte_cap_evicts_until_it_holds_and_reports_what_went() {
        let mut retained = Retention::new(64, 100);
        assert!(retained.insert(1, entry(60)).is_empty());
        // 120 bytes against a 100-byte budget: the oldest entry pays, and the
        // table is under its cap again.
        assert_eq!(retained.insert(3, entry(60)), vec![1]);
        assert_eq!(retained.bytes(), 60);
        // Exactly at the cap is inside it.
        assert!(retained.insert(5, entry(40)).is_empty());
        assert_eq!(retained.bytes(), 100);
        assert!(retained.bytes() <= retained.max_bytes());
        // Taking an entry back gives its bytes back.
        assert!(retained.take(5).is_some());
        assert_eq!(retained.bytes(), 60);
        assert_eq!(retained.len(), 1);
        assert_eq!(retained.evicted(), 1);
    }

    #[test]
    fn the_byte_cap_is_what_the_windows_could_ever_retain() {
        // 256 streams × a 256 KiB stream window is the most a session could have
        // outstanding, so a larger configured cap is clamped to it.
        assert_eq!(Retention::byte_cap(1 << 30, 256, 262_144), 64 << 20);
        // A smaller configured cap is the relay's own decision and is kept.
        assert_eq!(Retention::byte_cap(1 << 23, 256, 262_144), 1 << 23);
        // Windows of zero (before negotiation) cannot clamp a cap to nothing.
        assert_eq!(Retention::byte_cap(1 << 23, 256, 0), 0);
    }

    #[test]
    fn reinserting_a_stream_replaces_it_rather_than_double_counting() {
        let mut retained = Retention::new(8, 1000);
        retained.insert(1, entry(100));
        retained.insert(1, entry(30));
        assert_eq!(retained.len(), 1);
        assert_eq!(retained.bytes(), 30);
    }
}
