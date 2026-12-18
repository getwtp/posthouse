//! §7.4: retained bytes are in flight, and count against the stream's window
//! (posthouse#34).
//!
//! The relay may hold at most one window's worth of unacknowledged bytes for a
//! stream, however many times its carrier is lost. Retained bytes are what this
//! side handed to a carrier and the peer has not released with `WINDOW`, and a
//! carrier dying does not acknowledge them — so they are still in flight when
//! the stream resumes and are charged to the window it resumes into.
//!
//! These tests drive the wire. `RESUMED`'s `sent_offset` is the relay's own
//! count of what it has sent; a client that grants no `WINDOW` has released
//! nothing, so `sent_offset` *is* the retained byte count the peer sees, and the
//! high-water mark over a run of resumes is the number the rule bounds.

mod support;

use std::collections::BTreeMap;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

use posthouse::Config;
use support::{caps, connect, ping, resume, resumed, start, window, Carrier, Frame, State};
use wtp::frame;

/// The stream window these carriers grant. One window per stream is the whole
/// bound, and a small one keeps twenty-five of them cheap to run.
const WINDOW: u32 = 32 * 1024;

/// How many times the carrier is lost and reattached. posthouse#34 was measured
/// here: 24 resumes left 25 windows retained.
const RESUMES: usize = 24;

fn config() -> Config {
    Config {
        allow_private: true,
        allow_ports: None,
        ..Config::default()
    }
}

/// An origin that never finishes: it writes a deterministic sequence of bytes,
/// `per_write` at a time every `every`, so a stream stays live however many
/// windows of it the relay is holding. It has to be endless — a stream whose
/// origin ended during the gap is reported with its end state and is not
/// resumable at all (§7.4), which is a different case from this one.
///
/// The pacing is here for a steady shape, not to keep the session's cap out of
/// the way: it used to be, and a bound only the pacing held is what posthouse#39
/// was. These tests also pass with the delay at zero; `tests/queue_bound.rs` is
/// the one that pins the accounting with a fast origin and no pacing at all.
async fn endless(seed: u64, per_write: usize, every: Duration) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let port = listener.local_addr().expect("origin address").port();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut block = vec![0u8; per_write];
                let mut at: u64 = 0;
                loop {
                    for (offset, byte) in block.iter_mut().enumerate() {
                        *byte = sequence(at + offset as u64, seed);
                    }
                    if socket.write_all(&block).await.is_err() {
                        break;
                    }
                    at += block.len() as u64;
                    tokio::time::sleep(every).await;
                }
            });
        }
    });
    port
}

fn sequence(index: u64, seed: u64) -> u8 {
    ((index.wrapping_add(seed).wrapping_mul(7)) % 251) as u8
}

/// An origin that says its piece once and then only answers: after the burst,
/// a byte goes back only when one arrives. What a stream from it retains is
/// therefore what the client has not confirmed, and nothing else.
///
/// An origin that keeps producing does not settle: the relay writes as fast as
/// the credit it holds allows, so a client that confirms as it reads is always
/// some way behind the sent mark, and how far behind is a property of whichever
/// stream the rotation was serving next — not of the retention rule.
async fn burst(seed: u64, once: usize) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind burst");
    let port = listener.local_addr().expect("burst address").port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = socket.into_split();
                let block: Vec<u8> = (0..once).map(|i| sequence(i as u64, seed)).collect();
                if writer.write_all(&block).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    port
}

/// The first `len` bytes that origin writes, so a resumed transfer is compared
/// rather than counted.
fn expected(seed: u64, len: usize) -> Vec<u8> {
    (0..len as u64).map(|i| sequence(i, seed)).collect()
}

/// Everything one carrier wrote while it was up, before it was lost.
struct Seen {
    data: BTreeMap<u32, usize>,
    answer: Option<Vec<State>>,
    frames: Vec<Frame>,
}

impl Seen {
    fn received(&self, stream: u32) -> usize {
        self.data.get(&stream).copied().unwrap_or(0)
    }

    /// What the relay says it has sent for `stream` — with nothing acknowledged,
    /// the bytes it retains.
    fn sent(&self, stream: u32) -> u32 {
        self.answer
            .as_ref()
            .and_then(|entries| entries.iter().find(|entry| entry.stream == stream))
            .map(|entry| entry.sent_offset)
            .unwrap_or_else(|| panic!("stream {stream} was not resumed: {:?}", self.answer))
    }

    fn resumed(&self, stream: u32) -> bool {
        self.answer
            .as_ref()
            .is_some_and(|entries| entries.iter().any(|entry| entry.stream == stream))
    }

    fn resets(&self) -> Vec<&Frame> {
        self.frames
            .iter()
            .filter(|f| f.kind == frame::RESET)
            .collect()
    }
}

/// Reads until the carrier goes quiet, counting each stream's data and crediting
/// nothing — a peer that reads honestly and acknowledges none of it.
async fn read_quietly(carrier: &mut Carrier) -> Seen {
    let frames = carrier.read_quiet(Duration::from_millis(300)).await;
    let mut data: BTreeMap<u32, usize> = BTreeMap::new();
    for frame in &frames {
        if frame.kind == frame::DATA {
            *data.entry(frame.stream).or_default() += frame.payload.len();
        }
    }
    Seen {
        data,
        answer: frames.iter().find_map(resumed),
        frames,
    }
}

/// The same read, crediting the relay for exactly what arrived on `stream` and
/// filing those bytes in `got` — a client that reads and confirms, which is what
/// must keep working across a resume.
async fn read_crediting(carrier: &mut Carrier, stream: u32, got: &mut Vec<u8>) -> Seen {
    let seen = read_quietly(carrier).await;
    let mut credit = 0u32;
    for frame in &seen.frames {
        if frame.kind == frame::DATA && frame.stream == stream {
            credit += frame.payload.len() as u32;
            got.extend_from_slice(&frame.payload);
        }
    }
    if credit > 0 {
        carrier.send(&window(stream, credit)).await;
        carrier.send(&window(0, credit)).await;
    }
    seen
}

/// The boundary: N resumes must not raise the retained high-water mark.
///
/// A peer that reads every byte and grants no credit is the worst case the
/// one-window bound exists for: nothing is acknowledged, so everything the relay
/// sent is still in flight. Under posthouse#34 every resume armed a fresh window
/// and the relay retained another window's worth; here the mark stays at one.
#[tokio::test]
async fn resumes_do_not_raise_the_retained_high_water_mark() {
    let port = endless(0, 4096, Duration::from_millis(20)).await;
    let relay = start(config()).await;

    let mut carrier = Carrier::open(relay.addr).await;
    let mut token = carrier
        .hello_with(&[], &caps(true), WINDOW, 8 << 20)
        .await
        .session;
    carrier.send(&connect(1, port)).await;

    // The positive control this test needs: the first carrier fills the window
    // and stops. A relay that sent nothing at all would otherwise pass "the mark
    // did not grow".
    let first = read_quietly(&mut carrier).await;
    let mut received = first.received(1);
    assert_eq!(
        received as u32, WINDOW,
        "the first carrier fills the stream window and stops there"
    );
    carrier.lose().await;

    let mut marks = vec![received as u32];
    for round in 1..=RESUMES {
        let mut next = Carrier::open(relay.addr).await;
        token = next
            .hello_with(&token, &caps(true), WINDOW, 8 << 20)
            .await
            .session;
        next.send(&resume(&[(1, received as u32, 0, 0, 0)])).await;
        let seen = read_quietly(&mut next).await;
        assert!(
            seen.resets().is_empty(),
            "resume {round}: a stream inside its window is not refused: {:?}",
            seen.frames
        );
        assert!(
            seen.resumed(1),
            "resume {round}: the stream survived rather than being ended"
        );
        received += seen.received(1);
        marks.push(seen.sent(1));
        next.lose().await;
    }

    eprintln!(
        "retained high-water mark by resume count (after {RESUMES} resumes, \
         window {WINDOW} B): {marks:?}"
    );
    let high = *marks.iter().max().expect("marks");
    assert_eq!(
        high, WINDOW,
        "retained bytes must not grow with the number of resumes: {marks:?}"
    );

    // The bound is backpressure, not a stall: one window of credit releases the
    // stream and it flows again, exactly as before the resumes.
    let mut last = Carrier::open(relay.addr).await;
    last.hello_with(&token, &caps(true), WINDOW, 8 << 20).await;
    last.send(&resume(&[(1, received as u32, 0, 0, 0)])).await;
    let before = read_quietly(&mut last).await;
    assert!(before.resets().is_empty(), "{:?}", before.frames);
    last.send(&window(1, WINDOW)).await;
    let mut got = Vec::new();
    let after = read_crediting(&mut last, 1, &mut got).await;
    assert!(
        after.received(1) > 0,
        "a window of credit released the stream: it is still alive after {RESUMES} resumes"
    );
}

/// §7.4: a stream that arrives at a resume retaining more than the window it
/// would resume into is a fault on that stream — `RESET` with `INTERNAL`, a
/// retention limit and not a peer fault — and it is the stream that ends, not
/// the carrier or the session.
#[tokio::test]
async fn a_stream_retaining_more_than_its_window_is_ended_alone() {
    let port = endless(0, 8192, Duration::from_millis(10)).await;
    let quiet = burst(9, 65_536).await;
    let relay = start(config()).await;

    let mut carrier = Carrier::open(relay.addr).await;
    let token = carrier
        .hello_with(&[], &caps(true), 262_144, 8 << 20)
        .await
        .session;
    // Two streams on one carrier: stream 1 is never credited, so it retains a
    // full 256 KiB window; stream 3 is credited as it arrives and retains
    // almost nothing. Stream 3's origin says one burst and then waits, so
    // "almost nothing" is a fact about the client's confirmation and not about
    // how much of the rotation the other stream was taking.
    carrier.send(&connect(1, port)).await;
    carrier.send(&connect(3, quiet)).await;
    let mut credited: Vec<u8> = Vec::new();
    let mut held = 0usize;
    for _ in 0..12 {
        let seen = read_crediting(&mut carrier, 3, &mut credited).await;
        held += seen.received(1);
        if credited.len() >= 32_768 && held >= 200_000 {
            break;
        }
    }
    assert!(
        held >= 200_000,
        "the quiet stream filled its window: {held} B retained"
    );
    assert!(
        credited.len() >= 32_768,
        "the crediting stream carried bytes: {}",
        credited.len()
    );
    carrier.lose().await;

    // The recovery carrier grants 64 KiB, which stream 1's retained bytes cannot
    // fit into, while stream 3 fits with room to spare.
    let mut next = Carrier::open(relay.addr).await;
    next.hello_with(&token, &caps(true), 65_536, 8 << 20).await;
    next.send(&resume(&[
        (1, held as u32, 0, 0, 0),
        (3, credited.len() as u32, 0, 0, 0),
    ]))
    .await;
    let seen = read_quietly(&mut next).await;

    let answer = seen.answer.clone().expect("RESUMED");
    assert!(
        answer.iter().all(|entry| entry.stream != 1),
        "the over-retained stream is not resumed: {answer:?}"
    );
    assert!(
        seen.resumed(3),
        "the stream that fits its window is resumed: {answer:?}"
    );
    let refusal = seen
        .resets()
        .into_iter()
        .find(|f| f.stream == 1)
        .cloned()
        .unwrap_or_else(|| panic!("no RESET for the over-retained stream: {:?}", seen.frames));
    assert_eq!(
        refusal.code(),
        wtp::code::INTERNAL,
        "a retention limit is INTERNAL, not a peer fault"
    );
    let reason = String::from_utf8_lossy(&refusal.payload[2..]).to_string();
    assert!(
        reason.contains("retention"),
        "the reason says it is a retention limit: {reason}"
    );
    assert!(
        seen.frames.iter().all(|f| f.kind != frame::ERROR),
        "one stream's retention limit is not a carrier fault: {:?}",
        seen.frames
    );

    // The carrier kept serving: the surviving stream continues on it, and a
    // `PING` is still answered on the same carrier.
    // Credit for the window plus a byte for the origin to send back: the stream
    // that survived is served on its new carrier, in both directions.
    next.send(&window(3, 65_536)).await;
    next.send(&support::data(3, &[0x5a; 256])).await;
    let mut more = Vec::new();
    let after = read_crediting(&mut next, 3, &mut more).await;
    assert!(
        after.received(3) > 0,
        "the surviving stream was served after its neighbour ended: {:?}",
        after.frames
    );
    next.send(&ping(b"alive")).await;
    let frames = next.read_quiet(Duration::from_millis(300)).await;
    assert!(
        frames.iter().any(|f| f.kind == frame::PONG),
        "the carrier still answers: {frames:?}"
    );
}

/// The gate with nothing injected: a client that reads and credits resumes many
/// times and gets every byte once. A relay that bounded retention by refusing
/// resumed streams would pass the boundary test above and fail here.
#[tokio::test]
async fn a_crediting_reader_resumes_again_and_again_byte_identically() {
    let port = endless(11, 4096, Duration::from_millis(20)).await;
    let relay = start(config()).await;

    let mut carrier = Carrier::open(relay.addr).await;
    let mut token = carrier
        .hello_with(&[], &caps(true), WINDOW, 8 << 20)
        .await
        .session;
    carrier.send(&connect(1, port)).await;

    let mut got: Vec<u8> = Vec::new();
    for (round, target) in (100_000..=600_000).step_by(100_000).enumerate() {
        while got.len() < target {
            let seen = read_crediting(&mut carrier, 1, &mut got).await;
            assert!(seen.resets().is_empty(), "round {round}: {:?}", seen.frames);
            assert!(
                seen.received(1) > 0,
                "the transfer stalled at {} bytes in round {round}",
                got.len()
            );
        }
        carrier.lose().await;

        let mut next = Carrier::open(relay.addr).await;
        token = next
            .hello_with(&token, &caps(true), WINDOW, 8 << 20)
            .await
            .session;
        next.send(&resume(&[(1, got.len() as u32, 0, 0, 0)])).await;
        let seen = read_crediting(&mut next, 1, &mut got).await;
        assert!(
            seen.resets().is_empty(),
            "round {round}: a stream inside its window is not refused: {:?}",
            seen.frames
        );
        assert!(
            seen.resumed(1),
            "round {round}: the stream was resumed: {:?}",
            seen.answer
        );
        carrier = next;
    }

    assert!(
        got == expected(11, got.len()),
        "every byte arrived once, in order, across six carrier changes ({} bytes)",
        got.len()
    );
}
