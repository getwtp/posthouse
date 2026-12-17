//! A grant is conformance; what it costs is retention (posthouse#28).
//!
//! A client may legitimately grant up to 2^31−1 on a stream window and on the
//! session window, and the replay buffer holds every byte the origin delivers
//! until the client confirms it — so a grant cannot be the memory bound. What
//! bounds memory is the session's retained bytes: the documented 96 MiB, and the
//! stream holding the most is ended with `RESET`/`INTERNAL` when the next chunk
//! has no room, rather than the session growing past it.
//!
//! This binary holds one test and nothing else runs in it, so the counting
//! allocator measures this transfer and not a neighbour's. The number asserted is
//! the process's own live allocation, not a counter the relay keeps about itself:
//! a counter can say 96 MiB while the bytes it counts are still resident twice.

mod support;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use posthouse::Config;
use support::{caps, connect, echo, start, window, Carrier, Frame};
use wtp::code::INTERNAL;
use wtp::frame;

/// The documented per-session retention bound (README, "Bounded memory, as
/// numbers"): `SESSION_RETAINED_CAP`.
const CAP: u64 = 96 * 1024 * 1024;

/// What the relay may hold besides retained bytes at this shape: one carrier's
/// outbound queue (8 MiB), its frame pool (4 MiB), the socket buffers and this
/// test's own decoded carrier messages. Named so the assertion is about
/// retention and not about the whole process.
const IN_FLIGHT: u64 = 16 * 1024 * 1024;

/// What the origin offers: more than the cap, so a relay without one would
/// retain all of it.
const OFFERED: usize = 160 * 1024 * 1024;

static LIVE: AtomicI64 = AtomicI64::new(0);
static PEAK: AtomicU64 = AtomicU64::new(0);

struct Probe;

impl Probe {
    /// Starts the peak at what is already live, so the figure below is the
    /// transfer's own high-water mark and not the harness's.
    fn reset_peak() {
        PEAK.store(LIVE.load(Ordering::SeqCst).max(0) as u64, Ordering::SeqCst);
    }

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

/// A TCP origin that writes `total` deterministic bytes as fast as the socket
/// takes them and then holds the connection open. The stream never ends, so
/// nothing but the client's confirmation can release what the relay retains.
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

/// A 1 GiB grant on both windows, no confirmation: the shape that measured +391.8
/// MiB of RSS for 400 MiB delivered. The relay reaches its cap, ends the stream
/// that is holding the bytes, and its live allocation stays at the cap.
#[tokio::test]
async fn a_1_gib_grant_cannot_push_retained_memory_past_the_documented_cap() {
    let relay = start(harness()).await;
    let origin = flood(OFFERED).await;
    let witness = echo().await;

    let mut carrier = Carrier::open(relay.addr).await;
    carrier.hello(&[], &caps(true)).await;
    carrier.send(&connect(1, origin)).await;
    // Both grants are conforming (§7.4 gives a stream the 2^31−1 ceiling, §9.3
    // the session window), and both are what let the relay hold bytes it cannot
    // write: the stream window for the ledger, the session window for the wire.
    carrier.send(&window(1, 1 << 30)).await;
    carrier.send(&window(0, 1 << 30)).await;

    Probe::reset_peak();
    let baseline = Probe::live();

    let mut delivered = 0u64;
    let mut reset: Option<Frame> = None;
    while reset.is_none() && delivered < OFFERED as u64 {
        let frames = carrier.read().await;
        assert!(
            !frames.is_empty(),
            "the carrier closed before the stream was ended: {delivered} bytes delivered"
        );
        for frame in frames {
            match frame.kind {
                frame::DATA if frame.stream == 1 => {
                    delivered += frame.payload.len() as u64;
                }
                frame::RESET if frame.stream == 1 => reset = Some(frame),
                frame::ERROR => panic!("the carrier failed instead of the stream: {frame:?}"),
                _ => {}
            }
        }
    }

    let Some(reset) = reset else {
        panic!(
            "{delivered} bytes delivered on a 1 GiB grant and the stream was never ended:              the session retained them all"
        );
    };
    let reason = String::from_utf8_lossy(&reset.payload[2..]).to_string();
    let peak = Probe::peak() - baseline;
    eprintln!(
        "1 GiB grant: {delivered} bytes delivered, retained at the cap, live allocation          peaked at {peak} bytes (cap {CAP}, carrier in-flight {IN_FLIGHT})"
    );

    // The remedy, named on the wire: a relay limit, so `INTERNAL` (as
    // `RESUME`'s released replay buffer is), with the cap's name in the reason.
    assert_eq!(
        reset.code(),
        INTERNAL,
        "an eviction for retention is a relay limit, not a peer fault"
    );
    assert!(
        reason.contains("session retention cap"),
        "the refusal names what it refused for: {reason}"
    );
    // The stream really did reach the cap: a relay that refused the very first
    // chunk would pass the assertion below and bound nothing.
    assert!(
        delivered >= CAP - (8 << 20),
        "the stream reached the cap before it was ended: {delivered} bytes delivered"
    );
    assert!(
        delivered <= CAP + IN_FLIGHT,
        "the stream was ended at the cap: {delivered} bytes delivered against a \
         {CAP}-byte cap"
    );
    assert!(
        peak <= CAP + IN_FLIGHT,
        "live allocation peaked at {peak} bytes for a {delivered}-byte transfer; the \
         session cap is {CAP} and the carrier's own in-flight buffers are {IN_FLIGHT}"
    );

    // A stream refusal, not a carrier failure: the session is still serving.
    carrier.send(&connect(2, witness)).await;
    carrier.send(&window(2, 64 << 10)).await;
    carrier.send(&support::data(2, &[0x5a; 1024])).await;
    let mut echoed = Vec::new();
    while echoed.len() < 1024 {
        for frame in carrier.read().await {
            if frame.kind == frame::DATA && frame.stream == 2 {
                echoed.extend_from_slice(&frame.payload);
                carrier.send(&window(2, frame.payload.len() as u32)).await;
            }
        }
    }
    assert_eq!(
        echoed,
        vec![0x5a; 1024],
        "the session survives the eviction"
    );
}
