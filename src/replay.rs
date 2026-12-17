//! The relay's half of stream resumption: per-stream byte offsets and the bytes
//! it has to be able to send again (draft 02 §7.2, §7.4).
//!
//! Two offsets per stream, both counted from the start of the stream and never
//! renumbered (§8.5):
//!
//! - `recv` — bytes the client sent, in order;
//! - `sent` — the high-water mark of bytes this relay has put on a carrier.
//!
//! The buffer holds every byte from `consumed` (what the client's `WINDOW` has
//! confirmed it took) to `read` (everything the origin socket has handed over,
//! written or not). That range is exactly what a resume may be asked for, and it
//! is what makes the retransmission in §7.4 possible without touching the origin
//! socket again.
//!
//! Its size is not a policy choice, but it is bounded twice. Per stream, a sender
//! cannot put more on the wire than the peer granted credit for, and the peer
//! grants credit as it consumes, so `sent - consumed` is at most the credit the
//! peer granted — up to the draft's 2^31−1 ceiling; `read - sent` is what the
//! stream's own queue holds, bounded by the gate. Across the session, every byte
//! in every buffer is reserved against one [`Budget`] — the documented 96 MiB —
//! so one stream's grant can bring the session to that cap but not past it
//! (posthouse#28, §7.4, §8.4).

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use tokio_tungstenite::tungstenite::Bytes;

use crate::retain::Budget;

/// §7.2's entry flags.
pub const FIN_RECEIVED: u8 = 0x01;
pub const FIN_SENT: u8 = 0x02;
pub const RESET: u8 = 0x04;

/// What one stream's resume entry has to say, from this side's point of view.
#[derive(Debug)]
pub struct Ledger {
    /// Bytes received from the client, in order.
    recv: u32,
    /// Highest byte of this stream ever written to a carrier.
    sent: u32,
    /// Bytes the client has confirmed consuming, and so will not be sent again.
    consumed: u32,
    /// Bytes read from the origin and held for a possible retransmission,
    /// covering `[consumed, read)`.
    buffer: VecDeque<Bytes>,
    fin_recv: bool,
    fin_sent: bool,
    /// The origin socket ended, whether or not the `FIN` that says so ever left
    /// this relay. The frame is queued on whichever carrier is bound, and a
    /// carrier that dies first takes its queue with it (§7.4).
    origin_end: bool,
    reset: Option<u16>,
    /// Bytes this ledger has reserved from the budget and not yet given back:
    /// what is buffered here, plus chunks the origin has read that no carrier has
    /// taken yet. A stream that ends owing the budget for a chunk still in its
    /// forwarding task's hand must give that back too.
    reserved: usize,
    /// What this buffer's bytes are reserved against: the session's retention
    /// budget. Shared by every ledger of one session.
    budget: Arc<Budget>,
}

impl Ledger {
    pub fn new(budget: Arc<Budget>) -> Self {
        Self {
            recv: 0,
            sent: 0,
            consumed: 0,
            buffer: VecDeque::new(),
            fin_recv: false,
            fin_sent: false,
            origin_end: false,
            reset: None,
            reserved: 0,
            budget,
        }
    }

    /// Bytes read from the origin so far: the end of what this side holds.
    pub fn read(&self) -> u32 {
        self.consumed + self.buffered() as u32
    }

    pub fn buffered(&self) -> usize {
        self.buffer.iter().map(Bytes::len).sum()
    }

    pub fn recv(&self) -> u32 {
        self.recv
    }

    pub fn sent(&self) -> u32 {
        self.sent
    }

    pub fn consumed(&self) -> u32 {
        self.consumed
    }

    /// §7.4: the bytes this side has handed to a carrier that the peer has not
    /// released with `WINDOW` — retained bytes, and in flight. This is the number
    /// a resume is bounded by, and the one the window it resumes into is charged
    /// for: a carrier dying does not acknowledge anything, so nothing here
    /// shrinks when one does.
    ///
    /// `consumed` is only moved by a `WINDOW`, and `sent` never runs past `read`,
    /// so the count is the buffer minus whatever the origin has read and no
    /// carrier has taken.
    pub fn in_flight(&self) -> u32 {
        self.sent.saturating_sub(self.consumed)
    }

    pub fn reset_code(&self) -> Option<u16> {
        self.reset
    }

    /// A `DATA` frame from the client, charged to the stream's receive offset.
    pub fn received(&mut self, len: u32) {
        self.recv = self.recv.saturating_add(len);
    }

    /// Reserves session retention for bytes the origin has just read, before any
    /// carrier can take them. `false` when the session has no room for them — the
    /// caller makes room by ending the stream that holds the most (or this one,
    /// when it is that stream). The bytes are in the caller's hand until a
    /// carrier replaces them with a queue entry.
    pub fn reserve(&mut self, len: usize) -> bool {
        if !self.budget.reserve(len) {
            return false;
        }
        self.reserved += len;
        true
    }

    /// A carrier took these bytes: they go into the buffer, which is what a
    /// resume can be told about, from the same step that queues them on the
    /// carrier. Recording them any later leaves a chunk a carrier has written that
    /// the buffer cannot answer for; recording them before the handover leaves a
    /// chunk in the buffer that is also still in the forwarding task's hand, and
    /// a resume would deliver it twice.
    pub fn hold(&mut self, bytes: Bytes) {
        if bytes.is_empty() {
            return;
        }
        self.buffer.push_back(bytes);
    }

    /// The same two steps in one, for callers that hold the bytes anyway.
    pub fn read_from_origin(&mut self, bytes: Bytes) -> Result<(), Bytes> {
        if bytes.is_empty() {
            return Ok(());
        }
        if !self.reserve(bytes.len()) {
            return Err(bytes);
        }
        self.hold(bytes);
        Ok(())
    }

    /// Drops what is held for a retransmission and gives the session its budget
    /// back: a stream that has ended, been reset or been evicted will never be
    /// asked to replay, so keeping its bytes is memory held for no answer.
    pub fn clear(&mut self) {
        self.budget.release(self.reserved);
        self.reserved = 0;
        self.buffer.clear();
    }

    /// One frame of new bytes written to a carrier: the sent mark moves by its
    /// length. The bytes were in the buffer before the frame could be written
    /// (the carrier holds them as it queues them), so the mark never runs past
    /// what a resume can be told about.
    pub fn written(&mut self, len: u32) {
        self.sent = self.sent.saturating_add(len).min(self.read());
    }

    /// One retransmission written to a carrier. Its bytes are already in the
    /// buffer, and the ones above the mark are bytes no carrier had carried yet:
    /// the mark ends where this piece ends. A retransmission below the mark moves
    /// nothing, which is what keeps a replay from claiming to have sent bytes it
    /// did not.
    pub fn resent_to(&mut self, end: u32) {
        self.sent = self.sent.max(end).min(self.read());
    }

    /// §7.4: the client consumed these bytes, so they never go out again. Returns
    /// the number actually released, which is what the session's budget gets
    /// back — zero once the buffer is already empty.
    pub fn consumed_credit(&mut self, len: u32) -> u32 {
        let len = len.min(self.buffered() as u32);
        let mut left = len as usize;
        while left > 0 {
            let Some(front) = self.buffer.front_mut() else {
                break;
            };
            if front.len() <= left {
                left -= front.len();
                self.buffer.pop_front();
            } else {
                *front = front.slice(left..);
                left = 0;
            }
        }
        self.consumed = self.consumed.saturating_add(len);
        self.reserved = self.reserved.saturating_sub(len as usize);
        self.budget.release(len as usize);
        len
    }

    pub fn client_fin(&mut self) {
        self.fin_recv = true;
    }

    pub fn relay_fin(&mut self) {
        self.fin_sent = true;
    }

    /// The origin socket ended. This is the stream's state, recorded before the
    /// `FIN` is handed to a carrier, so that an end the client never received is
    /// still known to a resume after the frame and its carrier are gone.
    pub fn origin_ended(&mut self) {
        self.origin_end = true;
    }

    /// §7.4: whether this side owes the client the end of the stream — its `FIN`
    /// is already out, or the origin ended and no carrier carried it.
    pub fn owes_fin(&self) -> bool {
        self.fin_sent || self.origin_end
    }

    /// A stream that was reset never replays, so what it held is given back
    /// here rather than at the end of the carrier that still holds the ledger.
    pub fn reset(&mut self, code: u16) {
        self.reset = Some(code);
        self.clear();
    }

    /// What a resume may still need: everything from `offset` to the end of the
    /// buffer. `None` when the bytes are gone — either the client claims more
    /// than this side ever sent, or less than it has already given up on
    /// (§7.4).
    ///
    /// The answer runs to `read`, not to `sent`, because the scheduler that held
    /// the difference died with the carrier: bytes a carrier accepted and had not
    /// written yet are only in the buffer by the time a resume asks, and a replay
    /// that stopped at the sent mark would drop them. The chunk the forwarding
    /// task still holds is *not* in the buffer — it is held before a carrier
    /// takes it — so it is delivered by that task and by nothing here. Each
    /// piece carries the offset it ends at, which is what moves the sent mark for
    /// the bytes beyond it.
    ///
    /// The pieces are slices of the buffer's own blocks, not copies of them. A
    /// retransmission is at most what the session is already charged for, so
    /// copying it would let one resume hold twice the session's retention cap for
    /// as long as the client does not read — the cap would bound the buffer and
    /// not the process. Slicing keeps it to the one copy the budget counts; a
    /// queued frame pins a block the buffer has already given up, which costs
    /// nothing and frees itself when the frame is written.
    pub fn replay_from(&self, offset: u32) -> Option<Vec<(Bytes, u32)>> {
        if offset > self.sent || offset < self.consumed {
            return None;
        }
        let mut skip = (offset - self.consumed) as usize;
        let mut left = (self.read() - offset) as usize;
        let mut at = offset;
        let mut out: Vec<(Bytes, u32)> = Vec::new();
        for chunk in &self.buffer {
            if left == 0 {
                break;
            }
            if skip >= chunk.len() {
                skip -= chunk.len();
                continue;
            }
            let mut piece = if skip == 0 {
                chunk.clone()
            } else {
                let sliced = chunk.slice(skip..);
                skip = 0;
                sliced
            };
            if piece.len() > left {
                piece = piece.slice(..left);
            }
            left -= piece.len();
            at += piece.len() as u32;
            out.push((piece, at));
        }
        Some(out)
    }

    /// §7.2's flags for this stream, as the relay would report them.
    pub fn flags(&self) -> u8 {
        let mut flags = 0;
        if self.fin_recv {
            flags |= FIN_RECEIVED;
        }
        if self.fin_sent {
            flags |= FIN_SENT;
        }
        if self.reset.is_some() {
            flags |= RESET;
        }
        flags
    }

    pub fn code(&self) -> u16 {
        self.reset.unwrap_or(0)
    }
}

impl Drop for Ledger {
    fn drop(&mut self) {
        self.budget.release(self.reserved);
    }
}

/// The ledgers a carrier serves, by stream: the carrier advances `sent` and
/// trims on `WINDOW` in its own hot path, without reaching into the session
/// table for every frame.
#[derive(Default)]
pub struct Ledgers {
    by_stream: BTreeMap<u32, std::sync::Arc<std::sync::Mutex<Ledger>>>,
}

impl Ledgers {
    pub fn insert(&mut self, id: u32, ledger: std::sync::Arc<std::sync::Mutex<Ledger>>) {
        self.by_stream.insert(id, ledger);
    }

    pub fn remove(&mut self, id: u32) {
        self.by_stream.remove(&id);
    }

    pub fn with(&self, id: u32, f: impl FnOnce(&mut Ledger)) {
        if let Some(ledger) = self.by_stream.get(&id) {
            f(&mut ledger.lock().expect("ledger"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(n: usize, fill: u8) -> Bytes {
        Bytes::from(vec![fill; n])
    }

    #[test]
    fn the_buffer_gives_back_exactly_the_bytes_at_and_above_an_offset() {
        let mut ledger = Ledger::new(Budget::new(usize::MAX));
        ledger.read_from_origin(bytes(3, b'a')).expect("room");
        ledger.read_from_origin(bytes(3, b'b')).expect("room");
        ledger.written(6);
        assert_eq!(ledger.buffered(), 6);
        // Everything from 0 is everything held.
        let all: Vec<Bytes> = ledger
            .replay_from(0)
            .expect("held")
            .into_iter()
            .map(|(piece, _)| piece)
            .collect();
        assert_eq!(all.concat(), b"aaabbb".to_vec()[..]);
        // From the middle of a chunk: the offset is a byte offset, not a chunk
        // offset, so the first chunk is split rather than skipped.
        let half: Vec<Bytes> = ledger
            .replay_from(4)
            .expect("held")
            .into_iter()
            .map(|(piece, _)| piece)
            .collect();
        assert_eq!(half.concat(), b"bb".to_vec()[..]);
    }

    #[test]
    fn credit_advances_the_offset_the_client_confirms_and_nothing_below_it_is_sent_again() {
        let mut ledger = Ledger::new(Budget::new(usize::MAX));
        ledger.read_from_origin(bytes(4, b'x')).expect("room");
        ledger.written(4);
        assert_eq!(ledger.sent(), 4);
        ledger.consumed_credit(4);
        assert_eq!(ledger.consumed(), 4);
        assert_eq!(ledger.buffered(), 0);
        // The bytes are gone, so an offset inside them cannot be served: §7.4's
        // relay limit, not the peer's fault.
        assert!(ledger.replay_from(0).is_none());
        assert!(ledger.replay_from(4).is_some());
    }

    /// §7.4's retransmission is a view of bytes the session already holds, not a
    /// second copy of them: the pieces handed to the scheduler are the buffer's
    /// own blocks, so a resume cannot make the process hold twice its retention
    /// cap while a client refuses to read.
    #[test]
    fn a_retransmission_shares_the_buffer_rather_than_copying_it() {
        let budget = Budget::new(1024);
        let mut ledger = Ledger::new(budget.clone());
        let held = bytes(32, b's');
        let start = held.as_ptr();
        ledger.read_from_origin(held.clone()).expect("room");
        ledger.written(32);

        let whole = ledger.replay_from(0).expect("held");
        assert_eq!(whole.len(), 1);
        assert_eq!(
            whole[0].0.as_ptr(),
            start,
            "the frame that goes out is the buffer's own block"
        );
        // A replay from the middle is a slice of the same block, not a new one.
        let half = ledger.replay_from(16).expect("held");
        assert_eq!(half.len(), 1);
        assert_eq!(half[0].0.as_ptr(), unsafe { start.add(16) });
        assert_eq!(half[0].0.len(), 16);
        assert_eq!(half[0].1, 32, "the piece says where it ends");
        assert_eq!(
            budget.used(),
            32,
            "sharing does not charge the budget twice"
        );
    }

    #[test]
    fn an_offset_above_what_was_ever_sent_is_impossible() {
        let mut ledger = Ledger::new(Budget::new(usize::MAX));
        ledger.read_from_origin(bytes(8, b'y')).expect("room");
        ledger.written(4);
        // 5 is above the high-water mark: §7.4's protocol fault.
        assert!(ledger.replay_from(5).is_none());
    }

    /// §7.4: a retransmission of bytes already counted moves the mark nowhere,
    /// and one of bytes that were queued but never written moves it to where the
    /// piece ends — no further, or a resume would be told about bytes no
    /// carrier ever carried.
    #[test]
    fn a_retransmission_moves_the_sent_mark_to_no_more_than_its_own_end() {
        let mut ledger = Ledger::new(Budget::new(usize::MAX));
        ledger.read_from_origin(bytes(4, b'z')).expect("room");
        // Two chunks were read; only the first reached a carrier.
        ledger.read_from_origin(bytes(4, b'w')).expect("room");
        ledger.written(4);
        assert_eq!(ledger.sent(), 4);

        // The client reports it got nothing: everything held goes out again, and
        // the eight bytes are now on a carrier, so the mark is eight.
        let pieces = ledger.replay_from(0).expect("held");
        let last = pieces.last().expect("pieces").1;
        assert_eq!(last, 8);
        ledger.resent_to(last);
        assert_eq!(ledger.sent(), 8);

        // A second replay of the same bytes, from an offset inside them, is a
        // retransmission of bytes already counted and moves nothing.
        let again = ledger.replay_from(4).expect("held");
        ledger.resent_to(again.last().expect("pieces").1);
        assert_eq!(ledger.sent(), 8);
    }

    /// §7.4: a chunk reserved for a carrier that never takes it is still paid
    /// for — the forwarding task holds those bytes until a carrier replaces
    /// them with a queue entry — and the budget is given back when the stream
    /// ends either way.
    #[test]
    fn a_reservation_that_never_reaches_a_carrier_is_still_given_back() {
        let budget = Budget::new(64);
        let mut ledger = Ledger::new(budget.clone());
        assert!(ledger.reserve(32));
        assert_eq!(budget.used(), 32);
        // The stream ends before a carrier takes the chunk: the reservation goes
        // back even though the buffer never saw it.
        ledger.clear();
        assert_eq!(budget.used(), 0);
        assert_eq!(ledger.buffered(), 0);
    }

    /// The session's budget is what the buffer is bounded by, and it is given back
    /// exactly when the bytes stop being held: on confirmation, on clear, and when
    /// the ledger itself goes.
    #[test]
    fn the_buffer_reserves_from_the_session_budget_and_gives_it_back() {
        let budget = Budget::new(10);
        let mut ledger = Ledger::new(budget.clone());
        assert!(ledger.read_from_origin(bytes(6, b'a')).is_ok());
        assert_eq!(budget.used(), 6);
        // Four more fit exactly; the next byte does not, and is handed back
        // rather than held.
        assert!(ledger.read_from_origin(bytes(4, b'b')).is_ok());
        assert_eq!(budget.used(), 10);
        let returned = ledger
            .read_from_origin(bytes(1, b'c'))
            .expect_err("the budget is full");
        assert_eq!(returned.len(), 1);
        assert_eq!(ledger.buffered(), 10);
        // The client confirming the first chunk frees exactly those bytes.
        assert_eq!(ledger.consumed_credit(6), 6);
        assert_eq!(budget.used(), 4);
        assert!(ledger.read_from_origin(returned).is_ok());
        assert_eq!(budget.used(), 5);
        // A cleared ledger frees what it held, and so does dropping one.
        ledger.clear();
        assert_eq!(budget.used(), 0);
        assert!(ledger.read_from_origin(bytes(3, b'd')).is_ok());
        assert_eq!(budget.used(), 3);
        drop(ledger);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn read_is_what_is_held_rather_than_what_was_written() {
        let mut ledger = Ledger::new(Budget::new(usize::MAX));
        ledger.read_from_origin(bytes(10, b'q')).expect("room");
        // Nothing written yet: the bytes are held, not sent, and the end of the
        // stream as the relay knows it is still 10.
        assert_eq!(ledger.sent(), 0);
        assert_eq!(ledger.read(), 10);
        ledger.written(4);
        assert_eq!(ledger.sent(), 4);
        assert_eq!(ledger.read(), 10);
    }
}
