//! The remedy, measured: at the cap the stream holding the most bytes is the one
//! that loses, it is told so on the wire, and its bytes are actually freed.
//!
//! A cap that keeps the number under the ceiling by refusing everything bounds
//! nothing; an eviction that leaves the bytes resident bounds nothing either.
//! This binary holds one test under a counting allocator so both halves are
//! measured: the survivor's bytes arrive byte-identical, the evicted stream gets
//! `RESET`/`INTERNAL` with the cap's name, and the process's live allocation
//! falls by the size of what was evicted.

mod support;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use posthouse::Config;
use support::{caps, connect, source, start, window, Carrier, Frame};
use wtp::code::INTERNAL;
use wtp::frame;

/// The documented per-session retention bound (`SESSION_RETAINED_CAP`).
const CAP: usize = 96 * 1024 * 1024;

/// What the first stream is allowed to retain before the second one arrives: two
/// MiB of headroom under the cap, so the second stream's own bytes are what
/// crosses it.
const HOG: usize = CAP - (2 << 20);

/// The second stream's payload: larger than the headroom, so it must cross the
/// cap and be the transfer that proves the survivor keeps going.
const SURVIVOR: usize = 4 << 20;

static LIVE: AtomicI64 = AtomicI64::new(0);
static PEAK: AtomicU64 = AtomicU64::new(0);

struct Probe;

impl Probe {
    fn live() -> u64 {
        LIVE.load(Ordering::SeqCst).max(0) as u64
    }

    fn peak() -> u64 {
        PEAK.load(Ordering::SeqCst)
    }

    fn grow(bytes: usize) {
        let live = LIVE.fetch_add(bytes as i64, Ordering::SeqCst) + bytes as i64;
        PEAK.fetch_max(live.max(0) as u64, Ordering::SeqCst);
    }

    fn shrink(bytes: usize) {
        LIVE.fetch_sub(bytes as i64, Ordering::SeqCst);
    }
}

unsafe impl GlobalAlloc for Probe {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        Probe::grow(layout.size());
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        Probe::grow(layout.size());
        System.alloc_zeroed(layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if new_size >= layout.size() {
            Probe::grow(new_size - layout.size());
        } else {
            Probe::shrink(layout.size() - new_size);
        }
        System.realloc(ptr, layout, new_size)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        Probe::shrink(layout.size());
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static ALLOC: Probe = Probe;

fn harness() -> Config {
    Config {
        allow_private: true,
        allow_ports: None,
        ..Config::default()
    }
}

/// A TCP origin that writes `total` deterministic bytes and then holds the
/// connection open, so only the client's confirmation can release them.
async fn flood(total: usize) -> u16 {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind flood");
    let port = listener.local_addr().expect("flood address").port();
    tokio::spawn(async move {
        let block: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        while let Ok((mut socket, _)) = listener.accept().await {
            let block = block.clone();
            tokio::spawn(async move {
                let mut written = 0usize;
                while written < total {
                    let take = block.len().min(total - written);
                    if socket.write_all(&block[..take]).await.is_err() {
                        return;
                    }
                    written += take;
                }
                let _ = tokio::io::copy(&mut socket, &mut tokio::io::sink()).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn the_largest_stream_is_the_one_evicted_and_told_so() {
    let payload: Vec<u8> = (0..SURVIVOR).map(|i| (i % 251) as u8).collect();
    let relay = start(harness()).await;
    let hog = flood(HOG).await;
    let survivor = source(payload.clone()).await;

    let mut carrier = Carrier::open(relay.addr).await;
    carrier.hello(&[], &caps(true)).await;
    carrier.send(&connect(1, hog)).await;
    carrier.send(&window(1, 1 << 30)).await;
    carrier.send(&window(0, 1 << 30)).await;

    // The hog fills the session to just under its cap — no confirmation, which
    // is what makes those bytes retained.
    let mut hog_delivered = 0usize;
    while hog_delivered < HOG {
        for frame in carrier.read().await {
            if frame.kind == frame::DATA && frame.stream == 1 {
                hog_delivered += frame.payload.len();
            }
        }
    }
    let live_before = Probe::live();
    assert!(
        live_before >= (HOG as u64) - (16 << 20),
        "the hog's bytes are resident before the second stream arrives: {live_before}"
    );

    // A second stream with two MiB of headroom left: its bytes cross the cap, and
    // the largest stream — the hog — is the one that pays.
    carrier.send(&connect(2, survivor)).await;
    carrier.send(&window(2, SURVIVOR as u32)).await;

    let mut got = Vec::new();
    let mut reset: Option<Frame> = None;
    while reset.is_none() || got.len() < SURVIVOR {
        let frames: Vec<Frame> = carrier.read().await;
        assert!(!frames.is_empty(), "the carrier closed mid-transfer");
        for frame in frames {
            match frame.kind {
                frame::DATA if frame.stream == 2 => got.extend_from_slice(&frame.payload),
                frame::RESET if frame.stream == 1 => reset = Some(frame),
                frame::RESET if frame.stream == 2 => {
                    panic!("the survivor was the stream that lost: {frame:?}")
                }
                frame::ERROR => panic!("the carrier failed: {frame:?}"),
                _ => {}
            }
            if reset.is_some() && got.len() >= SURVIVOR {
                break;
            }
        }
    }

    let reset = reset.expect("the stream holding the most bytes is ended");
    let reason = String::from_utf8_lossy(&reset.payload[2..]).to_string();
    assert_eq!(
        reset.code(),
        INTERNAL,
        "an eviction for retention is a relay limit, not a peer fault"
    );
    assert!(
        reason.contains("session retention cap"),
        "the stream that lost is told why: {reason}"
    );
    assert_eq!(
        got.len(),
        payload.len(),
        "the survivor's payload arrives whole"
    );
    assert!(got == payload, "byte-identical, not just the right length");

    // What was evicted is gone from the process, not merely from a counter.
    let live_after = Probe::live();
    eprintln!(
        "eviction: {HOG} retained before, {live_before} live; after the eviction          {live_after} live, peak {}",
        Probe::peak()
    );
    assert!(
        live_before.saturating_sub(live_after) >= (64 << 20),
        "the eviction freed the hog's bytes: {live_before} live before, {live_after} \
         after; peak {}",
        Probe::peak()
    );
}
