//! Which stream's bytes go out next on one carrier (draft 02 §3.5).
//!
//! The controller: destinations first, so the streams heading to one resolved
//! `(address, port)` share one budget instead of each taking a full share of the
//! carrier; then the streams within a destination, each earning `weight` bytes of
//! service per round. A stream that names a live parent is never served while the
//! parent still has bytes to send.
//!
//! Every queue here is bounded. A stream task charges its bytes against
//! [`QUEUE_BYTES`] as it hands them over and then waits for [`Gate`] room, so
//! priority cannot turn into memory: the most a client that stops reading can
//! cost is its own queue. The charge starts where the bytes leave the stream
//! task and not where this carrier dispatches them, because between the two
//! sits a channel of [`crate::config::CARRIER_QUEUE`] messages that can hold an
//! entire one-stream queue many times over (posthouse#39).
//!
//! What this does not do: it never parses the bytes and never puts two streams on
//! one socket. A pacing group is an accounting unit, not a connection.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::sync::Notify;
use tokio_tungstenite::tungstenite::Bytes;
use wtp::wire::connect::DEFAULT_WEIGHT;

use crate::config::CHUNK;
use crate::window::Window;

/// One item for a stream's queue: bytes, or the end of the stream behind them.
#[derive(Debug)]
pub enum Item {
    /// Bytes the origin has handed over now, which no carrier has carried yet.
    Data(Queued),
    /// Bytes a carrier already carried and this side still retains: a §7.4
    /// retransmission. They are charged to the stream's window already — the
    /// window it resumed into was opened with them subtracted — so serving them
    /// spends the carrier's credit and the stream's fairness share, never the
    /// stream window again. The second field is the offset just past this
    /// piece's last byte, which is what tells the ledger how far the sent mark
    /// has really moved: a retransmission of bytes no carrier had carried yet
    /// moves it, one of bytes already counted does not.
    Replay(Queued, u32),
    Fin,
}

impl Item {
    /// A carrier has taken this item out of its channel and into its queue: from
    /// here the rotation owns it, so it is no longer beyond a carrier's reach.
    fn arrived(&mut self) {
        match self {
            Item::Data(queued) | Item::Replay(queued, _) => queued.arrived(),
            Item::Fin => {}
        }
    }
}

/// One stream's place in the rotation.
struct StreamSched {
    id: u32,
    weight: u32,
    parent: Option<u32>,
    dest: String,
    window: Arc<Window>,
    gate: Arc<Gate>,
    queue: VecDeque<Item>,
    deficit: i64,
}

/// The rotation's view of one destination.
#[derive(Default)]
struct Dest {
    streams: Vec<u32>,
    cursor: usize,
}

/// What the carrier should write next.
#[derive(Debug)]
pub enum Emit {
    /// New bytes: they advance the stream's sent mark and its window is charged.
    Data(u32, Bytes),
    /// A retransmission, with the offset just past its last byte: the sent mark
    /// ends there and nowhere further.
    Replay(u32, Bytes, u32),
    Fin(u32),
}

/// Bytes one stream's queue may hold. Bounded per stream, so a client that never
/// reads costs one queue, not the carrier's memory. Four chunks is one stream
/// receive window ([`crate::config::CHUNK`] × 4 = the default
/// `init_stream_window`), which is the most a sender may have outstanding for a
/// stream without credit anyway — a queue larger than the window would be memory
/// the protocol never asks this relay to hold.
pub const QUEUE_BYTES: usize = 4 * CHUNK;

/// Bytes of service one unit of `weight` earns per round. Small enough that a
/// round over many streams stays near the carrier's burst window, large enough
/// that a weight-16 stream's turn is a useful frame.
pub const QUANTUM: u32 = 1024;

/// A stream's queue bound, with a waker for the stream task that filled it.
#[derive(Debug, Default)]
pub struct Gate {
    /// Bytes this stream has queued that no carrier has written yet.
    queued: AtomicUsize,
    /// The high-water mark of [`Gate::queued`] over this stream's life.
    queued_high: AtomicUsize,
    /// Of those, the bytes a carrier has been handed and has not yet dispatched
    /// into its rotation — the window between the stream task letting go and the
    /// carrier's message loop looking. Nothing enforces anything on this number;
    /// it is the number a bound enforced at dispatch would have let grow, and the
    /// tests that pin the bound read it to show the window is accounted for.
    transit: AtomicUsize,
    /// The high-water mark of [`Gate::transit`].
    ///
    /// A high-water mark rather than a reading, because the window is a race: the
    /// channel is drained within microseconds of a message arriving, so sampling
    /// it from outside shows zero on a relay that is leaking megabytes through it.
    /// What a bound at dispatch let through is the peak and not any sample.
    transit_high: AtomicUsize,
    notify: Notify,
}

impl Gate {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Bytes this stream has queued and no carrier has written.
    pub fn queued(&self) -> usize {
        self.queued.load(Ordering::Relaxed)
    }

    /// The most this stream ever had queued at once.
    pub fn queued_high(&self) -> usize {
        self.queued_high.load(Ordering::Relaxed)
    }

    /// Of [`Gate::queued`], the bytes still in a carrier's channel.
    pub fn transit(&self) -> usize {
        self.transit.load(Ordering::Relaxed)
    }

    /// The most this stream ever had in a carrier's channel at once.
    pub fn transit_high(&self) -> usize {
        self.transit_high.load(Ordering::Relaxed)
    }

    /// Waits until this stream may hand `bytes` more over: the bound is on what
    /// it has queued, wherever along the path those bytes are.
    pub async fn room(&self, bytes: usize) {
        loop {
            if self.queued() + bytes <= QUEUE_BYTES {
                return;
            }
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // Register before re-checking, or a drain that lands between the two
            // is lost and the producer parks for good.
            notified.as_mut().enable();
            if self.queued() + bytes <= QUEUE_BYTES {
                return;
            }
            notified.await;
        }
    }

    /// Takes the room [`Gate::room`] waited for, for bytes a carrier is about to
    /// be handed. From here the bytes are charged until a carrier writes them or
    /// something drops them, whichever comes first.
    pub fn take(self: &Arc<Self>, bytes: Bytes) -> Queued {
        let mut queued = self.held(bytes);
        queued.transit = true;
        let now = self.transit.fetch_add(queued.charged, Ordering::Relaxed) + queued.charged;
        self.transit_high.fetch_max(now, Ordering::Relaxed);
        queued
    }

    /// An entry for bytes this side is queueing rather than handing to a carrier:
    /// a resume replaying what it already retains. Charged the same way, so one
    /// bound covers everything the stream has queued.
    fn held(self: &Arc<Self>, bytes: Bytes) -> Queued {
        let charged = bytes.len();
        let now = self.queued.fetch_add(charged, Ordering::Relaxed) + charged;
        self.queued_high.fetch_max(now, Ordering::Relaxed);
        Queued {
            bytes,
            gate: Arc::clone(self),
            charged,
            transit: false,
        }
    }

    fn released(&self, bytes: usize) {
        // Saturating, not wrapping: a release without a charge would otherwise
        // leave the counter near `usize::MAX` and park this stream for good,
        // which is a worse failure than a bound that reads low.
        let _ = self
            .queued
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |queued| {
                Some(queued.saturating_sub(bytes))
            });
        self.notify.notify_waiters();
    }

    fn arrived(&self, bytes: usize) {
        let _ = self
            .transit
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |transit| {
                Some(transit.saturating_sub(bytes))
            });
    }
}

/// Bytes a stream has queued that no carrier has written yet, holding its share
/// of [`QUEUE_BYTES`] until it goes away.
///
/// The charge is a guard rather than a pair of calls on purpose. Bytes can stop
/// travelling at four points — written by a carrier, dropped with its stream,
/// dropped with a carrier's closed channel, dropped by a carrier that outlived a
/// rotation entry — and a bound whose release has to be remembered at every one
/// of them is a bound that leaks a charge the first time a path is added and
/// parks a producer for good. Whichever path drops the entry gives the room back.
#[derive(Debug)]
pub struct Queued {
    bytes: Bytes,
    gate: Arc<Gate>,
    /// What this entry holds against the bound; `bytes.len()` until a partial
    /// write splits it.
    charged: usize,
    /// In a carrier's channel and not yet in its rotation.
    transit: bool,
}

impl Queued {
    pub fn bytes(&self) -> &Bytes {
        &self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The carrier has it: what is left of it is in a queue the rotation reads.
    fn arrived(&mut self) {
        if self.transit {
            self.transit = false;
            self.gate.arrived(self.charged);
        }
    }

    /// Splits the first `at` bytes off. The piece leaves the queue — and gives
    /// its share back as it drops — while the rest keeps its place and what is
    /// left of the charge.
    fn split(mut self, at: usize) -> (Bytes, Queued) {
        let piece = self.bytes.slice(..at);
        let rest = Queued {
            bytes: self.bytes.slice(at..),
            gate: Arc::clone(&self.gate),
            charged: self.charged - at,
            transit: false,
        };
        self.charged = at;
        self.transit = false;
        (piece, rest)
    }
}

impl Drop for Queued {
    fn drop(&mut self) {
        self.gate.arrived(self.charged);
        self.gate.released(self.charged);
    }
}

#[derive(Default)]
pub struct Scheduler {
    streams: HashMap<u32, StreamSched>,
    dests: HashMap<String, Dest>,
    ring: Vec<String>,
    cursor: usize,
    /// The stream whose round is still being spent. Its turn lasts until its
    /// deficit is gone, which is what makes the shares follow the weights.
    current: Option<u32>,
}

impl Scheduler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a stream's scheduling metadata when its `CONNECT` is accepted.
    pub fn open(
        &mut self,
        id: u32,
        weight: u8,
        parent: Option<u32>,
        dest: String,
        window: Arc<Window>,
        gate: Arc<Gate>,
    ) {
        let weight = u32::from(if weight == 0 { DEFAULT_WEIGHT } else { weight });
        self.streams.insert(
            id,
            StreamSched {
                id,
                weight,
                parent,
                dest: dest.clone(),
                window,
                gate,
                queue: VecDeque::new(),
                deficit: 0,
            },
        );
        if !self.dests.contains_key(&dest) {
            self.dests.insert(dest.clone(), Dest::default());
            self.ring.push(dest);
        }
    }

    /// Queues one item for a stream; `false` when the stream is not open, in
    /// which case the item — and the queue room it holds — is dropped with it.
    pub fn push(&mut self, id: u32, mut item: Item) -> bool {
        let Some(stream) = self.streams.get_mut(&id) else {
            return false;
        };
        item.arrived();
        stream.queue.push_back(item);
        let dest_key = stream.dest.clone();
        if let Some(dest) = self.dests.get_mut(&dest_key) {
            if !dest.streams.contains(&id) {
                dest.streams.push(id);
            }
        }
        true
    }

    /// Queues bytes this carrier already holds bytes of: a resume replaying what
    /// the session retained, which has no stream task handing it over and waiting
    /// for room. Charged to the same bound — a resume that could put more in the
    /// queue than a producer could would be the same hole through another door.
    pub fn push_held(&mut self, id: u32, bytes: Bytes, end: Option<u32>) -> bool {
        let Some(stream) = self.streams.get(&id) else {
            return false;
        };
        let queued = stream.gate.held(bytes);
        match end {
            Some(end) => self.push(id, Item::Replay(queued, end)),
            None => self.push(id, Item::Data(queued)),
        }
    }

    /// Grants credit to a stream the session has already forgotten: a stream
    /// that has sent its last byte is out of the session table, but its bytes
    /// are still queued here, and the client's `WINDOW` for them is still owed.
    pub fn grant(&mut self, id: u32, bytes: u32) {
        if let Some(stream) = self.streams.get(&id) {
            stream.window.grant(bytes);
        }
    }

    /// The credit a queued stream still has, so a `WINDOW` for it is judged
    /// against the same ceiling as any other stream's (draft 01 §7).
    pub fn available(&self, id: u32) -> Option<u32> {
        self.streams
            .get(&id)
            .map(|stream| stream.window.available())
    }

    /// Moves a stream to the pacing group its socket settled on: the resolved
    /// `(address, port)`, not the name the client asked for.
    pub fn rebind(&mut self, id: u32, dest: String) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        let old = std::mem::replace(&mut stream.dest, dest.clone());
        if let Some(previous) = self.dests.get_mut(&old) {
            previous.streams.retain(|other| *other != id);
            if previous.streams.is_empty() {
                self.dests.remove(&old);
                self.ring.retain(|key| key != &old);
                if self.cursor >= self.ring.len() {
                    self.cursor = 0;
                }
            }
        }
        if !self.dests.contains_key(&dest) {
            self.dests.insert(dest.clone(), Dest::default());
            self.ring.push(dest.clone());
        }
        if let Some(group) = self.dests.get_mut(&dest) {
            if !group.streams.contains(&id) {
                group.streams.push(id);
            }
        }
    }

    /// Drops a stream: its queue goes with it, and its destination forgets it.
    pub fn close(&mut self, id: u32) {
        let Some(stream) = self.streams.remove(&id) else {
            return;
        };
        if let Some(dest) = self.dests.get_mut(&stream.dest) {
            dest.streams.retain(|other| *other != id);
            if dest.cursor >= dest.streams.len() {
                dest.cursor = 0;
            }
            if dest.streams.is_empty() {
                self.dests.remove(&stream.dest);
                self.ring.retain(|key| key != &stream.dest);
                if self.cursor >= self.ring.len() {
                    self.cursor = 0;
                }
            }
        }
    }

    /// The next thing to write, or `None` when nothing can be served now: every
    /// queue is empty, or the credit on one of the ledgers is spent, or no stream
    /// with bytes has anywhere to put them.
    ///
    /// `ready` says whether a stream's channel can take a frame right now. On a
    /// carrier with one channel per stream that is the difference between a
    /// stalled stream and a stalled carrier: an unready stream is passed over
    /// without spending its share, so its neighbours keep theirs (§3.5.1).
    pub fn next(
        &mut self,
        carrier_window: &Window,
        max_frame: u32,
        ready: &dyn Fn(u32) -> bool,
    ) -> Option<Emit> {
        if carrier_window.available() == 0 {
            return None;
        }
        loop {
            if let Some(id) = self.current {
                let spending = self
                    .streams
                    .get(&id)
                    .map(|stream| stream.deficit > 0)
                    .unwrap_or(false);
                if spending && self.servable(id) && ready(id) {
                    if let Some(emit) = self.serve(id, carrier_window, max_frame) {
                        return Some(emit);
                    }
                }
                self.current = None;
            }
            let id = self.turn(ready)?;
            self.current = Some(id);
        }
    }

    /// One turn of the rotation: the next stream in it whose turn starts now,
    /// with its weight's worth of service added to its deficit.
    fn turn(&mut self, ready: &dyn Fn(u32) -> bool) -> Option<u32> {
        for _ in 0..self.ring.len() {
            let key = self.ring.get(self.cursor)?.clone();
            self.cursor = (self.cursor + 1) % self.ring.len().max(1);
            let Some(candidates) = self.rotation(&key) else {
                continue;
            };
            for id in candidates {
                if !self.servable(id) || !ready(id) {
                    continue;
                }
                let Some(stream) = self.streams.get_mut(&id) else {
                    continue;
                };
                stream.deficit += i64::from(stream.weight) * i64::from(QUANTUM);
                return Some(id);
            }
        }
        None
    }

    /// One destination's streams in rotation order, starting after the last one
    /// served there.
    fn rotation(&mut self, key: &str) -> Option<Vec<u32>> {
        let dest = self.dests.get_mut(key)?;
        if dest.streams.is_empty() {
            return None;
        }
        let len = dest.streams.len();
        let start = dest.cursor % len;
        dest.cursor = (start + 1) % len;
        let mut order = Vec::with_capacity(len);
        for step in 0..len {
            order.push(dest.streams[(start + step) % len]);
        }
        Some(order)
    }

    /// A stream can send when its queue's head is bytes, its own credit is
    /// positive, and no live parent still has bytes to send.
    fn servable(&self, id: u32) -> bool {
        let Some(stream) = self.streams.get(&id) else {
            return false;
        };
        let replay = match stream.queue.front() {
            Some(Item::Data(_)) => false,
            // A retransmission is already charged to the stream's window, so an
            // empty one is no reason to hold it back (§7.4).
            Some(Item::Replay(..)) => true,
            _ => return false,
        };
        if !replay && stream.window.available() == 0 {
            return false;
        }
        match stream.parent {
            Some(parent) => match self.streams.get(&parent) {
                Some(live) => live.queue.is_empty(),
                None => true,
            },
            None => true,
        }
    }

    /// Writes at most one frame for `id`: the head of its queue, bounded by its
    /// deficit, its own credit, the carrier's credit and the frame size.
    fn serve(&mut self, id: u32, carrier_window: &Window, max_frame: u32) -> Option<Emit> {
        let stream = self.streams.get_mut(&id)?;
        let (want, replay) = match stream.queue.front() {
            Some(Item::Data(chunk)) => (u32::try_from(chunk.len()).unwrap_or(u32::MAX), None),
            Some(Item::Replay(chunk, end)) => {
                (u32::try_from(chunk.len()).unwrap_or(u32::MAX), Some(*end))
            }
            _ => return None,
        };
        let mut allowed = want
            .min(max_frame)
            .min(u32::try_from(stream.deficit.max(0)).unwrap_or(0))
            .min(carrier_window.available());
        if replay.is_none() {
            allowed = allowed.min(stream.window.available());
        }
        if allowed == 0 {
            return None;
        }
        // Both ledgers are charged the same number of bytes: whatever the smaller
        // one could not cover goes back to the stream's window. A retransmission
        // is charged to the carrier only — the stream's window paid for it when
        // those bytes were first sent, and the resume kept them charged (§7.4).
        let taken = if replay.is_some() {
            carrier_window.try_take(allowed)
        } else {
            let asked = stream.window.try_take(allowed);
            let taken = carrier_window.try_take(asked);
            if taken < asked {
                stream.window.grant(asked - taken);
            }
            taken
        };
        if taken == 0 {
            return None;
        }
        stream.deficit -= i64::from(taken);
        let (queued, end) = match stream.queue.pop_front() {
            Some(Item::Data(queued)) => (queued, None),
            Some(Item::Replay(queued, end)) => (queued, Some(end)),
            _ => return None,
        };
        let (piece, end) = if taken as usize >= queued.len() {
            // The whole item left the queue: the entry drops as this returns, so
            // the producer it was charged for is woken once the carrier has it.
            let piece = queued.bytes().clone();
            (piece, end)
        } else {
            let (piece, rest) = queued.split(taken as usize);
            let cut = (rest.len()) as u32;
            stream.queue.push_front(match end {
                Some(end) => Item::Replay(rest, end),
                None => Item::Data(rest),
            });
            (piece, end.map(|end| end - cut))
        };
        Some(match end {
            Some(end) => Emit::Replay(id, piece, end),
            None => Emit::Data(id, piece),
        })
    }

    /// One `Fin` whose bytes have all been written, in rotation order so a busy
    /// stream cannot starve another's end of stream. A stream whose channel
    /// cannot take it now keeps its place in the queue.
    pub fn take_fin(&mut self, ready: &dyn Fn(u32) -> bool) -> Option<u32> {
        let id = self
            .streams
            .values()
            .find(|s| matches!(s.queue.front(), Some(Item::Fin)) && ready(s.id))
            .map(|s| s.id)?;
        let stream = self.streams.get_mut(&id)?;
        stream.queue.pop_front();
        Some(id)
    }

    /// Drops every stream this scheduler served, giving each producer back the
    /// queue room it was waiting for. A scheduler dies with its carrier; a stream
    /// that outlives the carrier through a resume must not be left parked on a
    /// queue nobody will ever drain.
    pub fn discard(&mut self) {
        for id in self
            .streams
            .values()
            .map(|stream| stream.id)
            .collect::<Vec<u32>>()
        {
            self.close(id);
        }
    }

    /// Items still queued across every stream, for tests and for the soak's
    /// memory assertions.
    pub fn queued(&self) -> usize {
        self.streams.values().map(|s| s.queue.len()).sum()
    }

    pub fn is_open(&self, id: u32) -> bool {
        self.streams.contains_key(&id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sched_with(ids: &[(u32, u8, Option<u32>)]) -> (Scheduler, Arc<Window>) {
        let mut sched = Scheduler::new();
        for (id, weight, parent) in ids {
            sched.open(
                *id,
                *weight,
                *parent,
                "127.0.0.1:443".to_string(),
                Arc::new(Window::new(1 << 24)),
                Gate::new(),
            );
        }
        (sched, Arc::new(Window::new(1 << 30)))
    }

    fn push(sched: &mut Scheduler, id: u32, len: usize) {
        assert!(sched.push_held(id, Bytes::from(vec![7u8; len]), None));
    }

    /// A carrier with one channel for every stream always has somewhere to put
    /// the next frame.
    fn always(_id: u32) -> bool {
        true
    }

    /// Service follows weight: the totals have the ratio, not the intent.
    #[test]
    fn service_follows_weight() {
        let (mut sched, window) = sched_with(&[(1, 1, None), (2, 8, None)]);
        for _ in 0..4096 {
            push(&mut sched, 1, 64);
            push(&mut sched, 2, 64);
        }
        let mut served = HashMap::new();
        for _ in 0..400 {
            if let Some(Emit::Data(id, bytes)) = sched.next(&window, 64, &always) {
                *served.entry(id).or_insert(0usize) += bytes.len();
            }
        }
        let one = *served.get(&1).unwrap_or(&0);
        let eight = *served.get(&2).unwrap_or(&0);
        assert!(
            eight > one * 5,
            "weight 8 got {eight} bytes and weight 1 got {one}"
        );
    }

    /// A child waits for its live parent's bytes to empty, then is served.
    #[test]
    fn a_child_waits_for_its_live_parent() {
        let (mut sched, window) = sched_with(&[(1, 16, None), (2, 255, Some(1))]);
        push(&mut sched, 2, 64);
        push(&mut sched, 1, 64);
        match sched.next(&window, 64, &always) {
            Some(Emit::Data(id, _)) => assert_eq!(id, 1, "the parent goes first"),
            other => panic!("expected the parent's bytes, got {other:?}"),
        }
        let mut child = false;
        for _ in 0..4 {
            if let Some(Emit::Data(id, _)) = sched.next(&window, 64, &always) {
                child |= id == 2;
            }
        }
        assert!(
            child,
            "the child is served once the parent has nothing queued"
        );
    }

    /// Destinations share the carrier rather than one origin taking all of it:
    /// one stream to A and eight streams to B still serves A every round.
    #[test]
    fn destinations_share_the_carrier() {
        let mut sched = Scheduler::new();
        let window = Arc::new(Window::new(1 << 30));
        sched.open(
            1,
            16,
            None,
            "10.0.0.1:443".to_string(),
            Arc::new(Window::new(1 << 24)),
            Gate::new(),
        );
        for id in 2..10 {
            sched.open(
                id,
                16,
                None,
                "10.0.0.2:443".to_string(),
                Arc::new(Window::new(1 << 24)),
                Gate::new(),
            );
            push(&mut sched, id, 64);
        }
        push(&mut sched, 1, 64);
        let mut served_a = 0;
        let mut served_b = 0;
        for _ in 0..200 {
            match sched.next(&window, 64, &always) {
                Some(Emit::Data(1, _)) => served_a += 1,
                Some(Emit::Data(_, _)) => served_b += 1,
                _ => {}
            }
            // Keep both destinations fed, as two origins would.
            push(&mut sched, 1, 64);
            push(&mut sched, 2, 64);
        }
        assert!(
            served_a * 2 >= served_b,
            "one stream to A got {served_a} frames, eight streams to B got {served_b}"
        );
    }

    /// A stream with nowhere to put its bytes right now is passed over without
    /// spending its share, so its neighbours keep being served: one stalled
    /// stream, not a stalled carrier (§3.5.1).
    #[test]
    fn a_stream_that_cannot_be_written_does_not_hold_up_its_neighbours() {
        let (mut sched, window) = sched_with(&[(1, 16, None), (2, 16, None)]);
        push(&mut sched, 1, 64);
        push(&mut sched, 2, 64);
        let stalled = |id: u32| id != 1;
        let mut served_one = 0;
        let mut served_two = 0;
        for _ in 0..64 {
            push(&mut sched, 2, 64);
            match sched.next(&window, 64, &stalled) {
                Some(Emit::Data(1, _)) => served_one += 1,
                Some(Emit::Data(2, _)) => served_two += 1,
                _ => {}
            }
        }
        assert_eq!(served_one, 0, "a stalled stream is never served");
        assert!(served_two > 0, "its neighbour still is");
    }

    /// Credit that arrives after the session has forgotten a stream still counts:
    /// the origin side has ended, the carrier still holds the bytes, and the
    /// client's `WINDOW` is the only thing that releases them.
    #[test]
    fn late_credit_releases_bytes_the_session_no_longer_knows_about() {
        let mut sched = Scheduler::new();
        let carrier = Arc::new(Window::new(1 << 20));
        let stream = Arc::new(Window::new(16_384));
        sched.open(
            1,
            16,
            None,
            "127.0.0.1:443".to_string(),
            stream.clone(),
            Gate::new(),
        );
        push(&mut sched, 1, 32_768);

        let mut served = 0;
        while let Some(Emit::Data(_, bytes)) = sched.next(&carrier, 16_384, &always) {
            served += bytes.len();
        }
        assert_eq!(served, 16_384, "only the granted window is served");

        sched.grant(1, 16_384);
        let mut more = 0;
        while let Some(Emit::Data(_, bytes)) = sched.next(&carrier, 16_384, &always) {
            more += bytes.len();
        }
        assert_eq!(more, 16_384, "the late grant releases the rest");

        sched.close(1);
        sched.grant(1, 16_384);
        assert!(!sched.is_open(1), "a released stream takes no more credit");
    }

    /// The queue bound is a bound on what a stream has queued, charged as the
    /// bytes leave the stream task: the producer parks with a full queue even
    /// though no carrier has taken any of it (posthouse#39).
    #[tokio::test]
    async fn a_full_queue_stops_the_stream_task() {
        let gate = Gate::new();
        let mut charged = Vec::new();
        for _ in 0..QUEUE_BYTES / CHUNK {
            charged.push(gate.take(Bytes::from(vec![7u8; CHUNK])));
        }
        assert_eq!(gate.queued(), QUEUE_BYTES);
        let waiter = {
            let gate = gate.clone();
            tokio::spawn(async move { gate.room(CHUNK).await })
        };
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished(), "a full queue parks the producer");
        charged.pop();
        tokio::time::timeout(std::time::Duration::from_millis(200), waiter)
            .await
            .expect("the producer is let back in")
            .expect("join");
    }

    /// A charge that is queued and never served gives the room back: the bytes
    /// whose carrier went away must not leave the stream task parked on a queue
    /// nobody will ever read.
    #[tokio::test]
    async fn a_charge_that_is_dropped_undispatched_returns_its_room() {
        let gate = Gate::new();
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tx.send(gate.take(Bytes::from(vec![7u8; CHUNK]))).await.ok();
        assert_eq!(gate.transit(), CHUNK, "the channel holds it, not a carrier");
        drop(rx);
        assert_eq!(
            gate.queued(),
            0,
            "a channel dropped with its carrier frees it"
        );
        assert_eq!(gate.transit(), 0);
        tokio::time::timeout(std::time::Duration::from_millis(200), gate.room(CHUNK))
            .await
            .expect("the stream task can hand over again");
    }

    /// §7.5: a stream that outlives its carrier must not be left parked on a
    /// queue the dead carrier will never drain.
    #[tokio::test]
    async fn discarding_a_scheduler_gives_its_streams_their_room_back() {
        let gate = Gate::new();
        let mut sched = Scheduler::new();
        sched.open(
            1,
            DEFAULT_WEIGHT,
            None,
            "127.0.0.1:443".to_string(),
            Arc::new(Window::new(1 << 16)),
            gate.clone(),
        );
        for _ in 0..QUEUE_BYTES / CHUNK {
            assert!(sched.push(1, Item::Data(gate.take(Bytes::from(vec![7u8; CHUNK])))));
        }
        assert_eq!(gate.queued(), QUEUE_BYTES);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), gate.room(CHUNK))
                .await
                .is_err(),
            "the producer is parked while the queue is full"
        );
        sched.discard();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), gate.room(CHUNK))
                .await
                .is_ok(),
            "the stream can carry on after its carrier is gone"
        );
    }
}
