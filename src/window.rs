//! A byte ledger with a waker: the shape both flow-control windows need.
//!
//! One carrier's stream-0 window and one stream's window are the same object, so
//! a `WINDOW` frame is a `grant` on whichever ledger it names, and a sender
//! awaiting credit is a task parked on this ledger's notification.

use std::sync::Mutex;

use tokio::sync::Notify;

#[derive(Debug)]
pub struct Window {
    left: Mutex<u32>,
    notify: Notify,
}

impl Window {
    pub fn new(initial: u32) -> Self {
        Self {
            left: Mutex::new(initial),
            notify: Notify::new(),
        }
    }

    /// `WINDOW` credit, or a `HELLO`'s starting value.
    pub fn grant(&self, increment: u32) {
        if increment == 0 {
            return;
        }
        {
            let mut left = self.left.lock().expect("window");
            *left = left.saturating_add(increment);
        }
        self.notify.notify_waiters();
    }

    pub fn available(&self) -> u32 {
        *self.left.lock().expect("window")
    }

    /// Takes at most `want` bytes of credit, zero if none is available.
    pub fn try_take(&self, want: u32) -> u32 {
        let mut left = self.left.lock().expect("window");
        let take = (*left).min(want);
        *left -= take;
        take
    }

    /// Waits until at least one byte of credit exists and takes at most `want`.
    pub async fn reserve(&self, want: u32) -> u32 {
        if want == 0 {
            return 0;
        }
        loop {
            // The common case is credit in hand: no future, no waker, one lock.
            let take = self.try_take(want);
            if take > 0 {
                return take;
            }
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // Register before the re-check, or a grant that lands between them is
            // lost and the task parks for ever.
            notified.as_mut().enable();
            let take = self.try_take(want);
            if take > 0 {
                return take;
            }
            notified.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reserve_takes_what_is_left_and_waits_for_more() {
        let w = Window::new(10);
        assert_eq!(w.reserve(4).await, 4);
        assert_eq!(w.reserve(100).await, 6);
        assert_eq!(w.available(), 0);
        w.grant(3);
        assert_eq!(w.reserve(100).await, 3);
    }

    #[tokio::test]
    async fn a_grant_wakes_a_waiting_reserve() {
        let w = std::sync::Arc::new(Window::new(0));
        let waiter = {
            let w = w.clone();
            tokio::spawn(async move { w.reserve(8).await })
        };
        tokio::task::yield_now().await;
        w.grant(5);
        assert_eq!(waiter.await.expect("join"), 5);
    }
}
