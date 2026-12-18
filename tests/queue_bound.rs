//! The per-stream queue bound is a bound on what a stream may have queued, not
//! on what one carrier happens to have dispatched (posthouse#39).
//!
//! `Gate::room` was checked against a counter the carrier raised when it moved a
//! chunk out of its channel into its rotation. Between those two steps sits a
//! channel of `CARRIER_QUEUE` messages that no carrier has looked at, so a fast
//! origin with a client that never credits could put 32 queues' worth of bytes
//! there — 128 messages of 64 KiB against a documented 4 × 64 KiB queue — and the
//! session's retention cap was reached by bytes sitting in a channel rather than
//! by bytes a carrier held. The charge now starts where the bytes leave the
//! stream task, which is the only point before that channel.
//!
//! What is asserted at the wire: the session's retained bytes, and how much of
//! what the streams queued is still in a carrier's channel (`queued_totals`).
//! What is asserted as a check on the accounting itself: the process's own live
//! allocation, because a counter can say one queue while the bytes it counts are
//! resident somewhere the counter does not describe.
//!
//! Nothing here paces the origin. `flood` writes as fast as the socket takes the
//! bytes and the client grants nothing, so the relay is the only thing that ends
//! the transfer.

mod support;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use posthouse::config::CHUNK;
use posthouse::sched::QUEUE_BYTES;
use posthouse::Config;
use support::{caps, connect, start, window, Carrier};
use wtp::frame;

/// What the relay may hold besides the streams' queues at this shape: one
/// carrier's frame pool (4 MiB), the socket buffers either side and this test's
/// own decoded carrier messages. Named so the allocation assertion is about the
/// queues and not about the whole process.
const IN_FLIGHT: usize = 16 << 20;

/// The session retention cap for this shape. Small enough that the accounting
/// this test exists for reaches it with these streams, which is what makes the
/// failure legible; the accounting does not depend on the number, and the
/// default 96 MiB is reached by the same shape with more streams.
const CAP: usize = 8 << 20;

/// Streams on the one carrier. Enough that the carrier's message loop has work
/// to do and the shared channel between the producers and that loop is the thing
/// that can run ahead of it, and few enough that their queues together — each
/// `QUEUE_BYTES` plus the one chunk its task may hold — stay well under the cap,
/// which is what makes reaching the cap the failure.
const STREAMS: usize = 16;

/// More than the cap and many times one queue: what each origin offers.
const OFFERED: usize = 64 << 20;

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

/// The two tests measure the process's own live allocation, so they take turns
/// rather than reading each other's transfer.
async fn turn() -> tokio::sync::MutexGuard<'static, ()> {
    static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    TURN.lock().await
}

fn harness() -> Config {
    Config {
        allow_private: true,
        allow_ports: None,
        session_retained_cap: CAP,
        ..Config::default()
    }
}

struct Origin {
    port: u16,
    /// What the origins have handed their sockets, so a test can show that they
    /// were not the ones holding back.
    written: Arc<AtomicUsize>,
}

/// TCP origins that write `total` deterministic bytes each as fast as the socket
/// takes them and then hold the connection open — nothing is paced, and nothing
/// ends, so the only thing that can stop the relay reading is its own bound.
async fn flood(total: usize) -> Origin {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind flood");
    let port = listener.local_addr().expect("flood address").port();
    let written = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&written);
    tokio::spawn(async move {
        let block: Vec<u8> = (0..CHUNK).map(|i| (i % 251) as u8).collect();
        while let Ok((mut socket, _)) = listener.accept().await {
            let block = block.clone();
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let mut sent = 0usize;
                while sent < total {
                    let take = block.len().min(total - sent);
                    if socket.write_all(&block[..take]).await.is_err() {
                        return;
                    }
                    sent += take;
                    counter.fetch_add(take, Ordering::Relaxed);
                }
                let _ = tokio::io::copy(&mut socket, &mut tokio::io::sink()).await;
            });
        }
    });
    Origin { port, written }
}

/// The control: a client that reads and confirms moves far more than one queue,
/// so the bound below is a bound and not a refusal of everything.
#[tokio::test]
async fn a_crediting_client_moves_more_than_a_queue() {
    let _turn = turn().await;
    let relay = start(harness()).await;
    let origin = flood(OFFERED).await;

    let mut carrier = Carrier::open(relay.addr).await;
    // One mebibyte of stream credit, a session window for the carrier, and a
    // confirmation for every byte read — §7's shape, not the worst case.
    carrier.hello_with(&[], &caps(true), 1 << 20, 8 << 20).await;
    carrier.send(&connect(1, origin.port)).await;

    let target = 4 << 20;
    let mut delivered = 0usize;
    let mut queued_high = 0usize;
    while delivered < target {
        for frame in carrier.read().await {
            if frame.kind == frame::DATA && frame.stream == 1 {
                delivered += frame.payload.len();
                carrier.send(&window(1, frame.payload.len() as u32)).await;
            }
        }
        queued_high = queued_high.max(relay.shared.sessions.queued_totals().0);
    }
    assert!(
        delivered >= target,
        "a crediting client was held at {delivered} bytes of {target}"
    );
    assert!(
        queued_high <= QUEUE_BYTES,
        "a stream that is being read keeps inside its queue: {queued_high} > {QUEUE_BYTES}"
    );
    assert!(
        relay.shared.sessions.retained_live_total() < CAP,
        "a confirmed transfer is not retained against the session cap"
    );
}

/// A client that grants nothing cannot fill the session's retention cap: what
/// each stream queues is one queue, and the bytes ahead of a carrier's dispatch
/// are charged inside that one queue rather than on top of it.
#[tokio::test]
async fn a_non_crediting_client_cannot_fill_the_session_cap() {
    let _turn = turn().await;
    let relay = start(harness()).await;
    let origin = flood(OFFERED).await;

    let mut carrier = Carrier::open(relay.addr).await;
    // Nothing granted on either window: the client never reads, which is the
    // worst case this relay's queue bound exists for.
    carrier.hello_with(&[], &caps(true), 0, 0).await;
    let ids: Vec<u32> = (0..STREAMS as u32).map(|n| n * 2 + 1).collect();
    for id in &ids {
        carrier.send(&connect(*id, origin.port)).await;
    }

    Probe::reset_peak();
    let baseline = Probe::live();

    let mut reset = None;
    let mut queued_high = 0usize;
    let mut transit_high = 0usize;
    let mut held_high = 0usize;
    // A second of sampling, while every origin writes as fast as it can: the
    // accounting this test replaces needed about `CAP` of bytes ahead of the
    // carrier's loop before the first RESET, and fast origins supply that in
    // milliseconds.
    for _ in 0..20 {
        for frame in carrier.read_quiet(Duration::from_millis(50)).await {
            if frame.kind == frame::RESET {
                reset = Some(frame);
            }
        }
        let (queued, transit) = relay.shared.sessions.queued_totals();
        queued_high = queued_high.max(queued);
        transit_high = transit_high.max(transit);
        held_high = held_high.max(relay.shared.sessions.retained_live_total());
    }
    let peak = Probe::peak() - baseline;
    let written = origin.written.load(Ordering::Relaxed);
    let bound = STREAMS * QUEUE_BYTES;
    let drain = STREAMS * CHUNK;
    let allowance = bound + IN_FLIGHT;
    eprintln!(
        "non-crediting client, {STREAMS} streams: origins wrote {written} bytes, session \
         held {held_high} (cap {CAP}), queued {queued_high} of {bound}, of which \
         {transit_high} was in the carrier's channel, live allocation peaked at {peak} \
         bytes (allowance {allowance})"
    );

    // The origins were not the ones being slow, and they got a whole queue's
    // worth each in: without this the numbers below could be small because
    // nothing happened.
    assert!(
        written >= bound,
        "{STREAMS} origins that are not paced wrote {written} bytes between them, less \
         than one queue each of {QUEUE_BYTES}"
    );
    // The cap is not reachable this way: 25 queues' worth would have to be filled
    // by data no carrier had taken, which is exactly what used to happen.
    assert!(
        reset.is_none(),
        "a session at a {CAP}-byte cap was ended for retention by a client that never \
         credited: {:?}",
        reset.map(|frame| String::from_utf8_lossy(&frame.payload[2..]).to_string())
    );
    assert!(
        transit_high <= bound,
        "bytes in a carrier's channel that no carrier had dispatched reached \
         {transit_high}, past the {STREAMS}-queue bound of {bound}"
    );
    assert!(
        queued_high <= bound,
        "the {STREAMS} streams queued {queued_high} bytes against a {bound}-byte bound"
    );
    assert!(
        held_high <= bound + drain,
        "the session held {held_high} bytes of retention for {STREAMS} streams whose \
         queues are {bound} and whose tasks hold at most one {CHUNK}-byte chunk each"
    );
    assert!(
        peak <= allowance as u64,
        "live allocation peaked at {peak} bytes for {STREAMS} streams that may queue \
         {bound} and one carrier's buffers of at most {IN_FLIGHT}"
    );

    // The streams are parked, not broken: credit releases them, and what arrives
    // keeps its place in each stream rather than having been dropped for the cap.
    for id in &ids {
        carrier.send(&window(*id, 1 << 20)).await;
    }
    carrier.send(&window(0, 1 << 20)).await;
    let mut after = 0usize;
    for _ in 0..4 {
        for frame in carrier.read().await {
            if frame.kind == frame::DATA {
                after += frame.payload.len();
            }
        }
    }
    assert!(
        after > 0,
        "the parked streams deliver nothing once credited"
    );
}
