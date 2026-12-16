//! Datagram rate policy: a token bucket, one per association direction and one
//! per session (draft 02 §6.3, §13).
//!
//! Datagrams are outside every window (§9.2), so this is the only thing bounding
//! how many of them a peer can make the relay handle. A bucket is refilled by
//! the clock and never by a frame: an idle association earns its burst back, and
//! nothing a peer sends can raise its own rate.

use std::time::Instant;

/// A burst-and-rate limit for one direction of one association, or for a whole
/// session's inbound datagrams.
#[derive(Debug)]
pub struct Bucket {
    /// Tokens per second, and the most that can ever accumulate.
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl Bucket {
    pub fn new(rate: u32, burst: u32) -> Self {
        let burst = burst.max(1) as f64;
        Self {
            rate: rate as f64,
            burst,
            tokens: burst,
            last: Instant::now(),
        }
    }

    /// Takes one datagram's worth of tokens. `false` means the sender is over
    /// its rate and this datagram is the one that has to go.
    pub fn take(&mut self) -> bool {
        self.refill(Instant::now());
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
    }
}

#[cfg(test)]
mod tests {
    use super::Bucket;
    use std::time::{Duration, Instant};

    fn bucket(rate: u32, burst: u32) -> Bucket {
        Bucket::new(rate, burst)
    }

    #[test]
    fn a_burst_is_spent_once_and_then_the_rate_is_what_is_left() {
        let mut bucket = bucket(10, 4);
        for _ in 0..4 {
            assert!(bucket.take(), "the burst is the allowance");
        }
        assert!(
            !bucket.take(),
            "a fifth datagram inside the burst is over it"
        );

        // Ten a second is one every hundred milliseconds: nine tenths of one is
        // not a whole datagram, a whole one is.
        bucket.last = Instant::now() - Duration::from_millis(90);
        assert!(!bucket.take());
        bucket.last = Instant::now() - Duration::from_millis(110);
        assert!(bucket.take());
    }

    #[test]
    fn an_idle_bucket_refills_to_its_burst_and_no_further() {
        let mut bucket = bucket(10, 4);
        bucket.last = Instant::now() - Duration::from_secs(3600);
        for _ in 0..4 {
            assert!(bucket.take());
        }
        assert!(!bucket.take(), "an hour idle is still a burst of four");
    }
}
