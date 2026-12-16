//! Reusable frame buffers.
//!
//! The hot path is one 64 KiB `DATA` frame per origin read, and every frame is
//! copied twice between the origin socket and the WebSocket: once into the frame
//! buffer and once by the WebSocket sink into its own write buffer. Both copies
//! are cheap; what was not cheap was that each one landed in a freshly allocated
//! block, which on Windows means committing and zeroing sixteen pages for every
//! frame. A buffer that is handed out again, still resident, costs a copy and
//! nothing else.
//!
//! So frame buffers come from a small free list per carrier and go back to it
//! when the sink drops the message that borrowed them. Nothing else is pooled:
//! the origin read buffer lives for the stream's whole life and needs no list.

use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex};

use crate::config::{CHUNK, FRAME_POOL};

/// Room for one frame's header and payload. A `DATA` header is at most ten
/// bytes, so a frame never outgrows this.
const FRAME_CAPACITY: usize = CHUNK + 16;

pub struct Pool {
    free: Mutex<Vec<Vec<u8>>>,
    depth: usize,
}

impl Pool {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            free: Mutex::new(Vec::new()),
            depth: FRAME_POOL,
        })
    }

    /// A buffer sized for one frame: warm when the free list has one, fresh
    /// otherwise.
    pub fn take(self: &Arc<Self>) -> Reusable {
        let buf = match self.free.lock().expect("frame pool").pop() {
            Some(buf) => buf,
            None => Vec::with_capacity(FRAME_CAPACITY),
        };
        Reusable {
            pool: Arc::clone(self),
            buf,
        }
    }

    fn put(&self, mut buf: Vec<u8>) {
        if buf.capacity() < FRAME_CAPACITY {
            return;
        }
        // Empty, so a caller never inherits the last frame's bytes. The capacity
        // is what is being recycled; the contents never are.
        buf.clear();
        let mut free = self.free.lock().expect("frame pool");
        if free.len() < self.depth {
            free.push(buf);
        }
    }
}

/// One pooled frame buffer. Derefs to the `Vec` a frame is encoded into, and
/// returns the block to the pool when the last owner drops it.
pub struct Reusable {
    pool: Arc<Pool>,
    buf: Vec<u8>,
}

impl Deref for Reusable {
    type Target = Vec<u8>;

    fn deref(&self) -> &Vec<u8> {
        &self.buf
    }
}

impl DerefMut for Reusable {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        &mut self.buf
    }
}

impl std::fmt::Debug for Reusable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Reusable({} bytes)", self.buf.len())
    }
}

impl AsRef<[u8]> for Reusable {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for Reusable {
    fn drop(&mut self) {
        self.pool.put(std::mem::take(&mut self.buf));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn take_reuses_the_same_block() {
        let pool = Pool::new();
        let mut first = pool.take();
        first.extend_from_slice(b"a frame the next buffer must not inherit");
        let address = first.as_ptr();
        drop(first);
        let second = pool.take();
        assert_eq!(second.as_ptr(), address, "the block was not reused");
        assert_eq!(second.len(), 0, "a recycled buffer starts empty");
    }

    #[test]
    fn the_free_list_is_bounded() {
        let pool = Pool::new();
        let held: Vec<Reusable> = (0..FRAME_POOL * 2).map(|_| pool.take()).collect();
        let addresses: Vec<*const u8> = held.iter().map(|b| b.as_ptr()).collect();
        drop(held);
        assert_eq!(pool.free.lock().expect("pool").len(), FRAME_POOL);
        let again: Vec<*const u8> = (0..FRAME_POOL).map(|_| pool.take().as_ptr()).collect();
        for address in &again {
            assert!(
                addresses.contains(address),
                "the pool handed out a new block"
            );
        }
    }

    #[test]
    fn a_frame_borrows_the_pool_until_its_last_owner_drops() {
        use tokio_tungstenite::tungstenite::Bytes;

        let pool = Pool::new();
        let mut frame = pool.take();
        frame.extend_from_slice(&[1u8, 2, 3]);
        let bytes = Bytes::from_owner(frame);
        assert_eq!(bytes.as_ref(), &[1u8, 2, 3]);
        drop(bytes);
        assert_eq!(pool.free.lock().expect("pool").len(), 1);
    }
}
