//! Stream resumption (draft 02 §7): the gate the milestone is judged by.
//!
//! A carrier is dropped in the middle of a transfer and the stream is resumed on
//! a new one. What these tests assert is the whole point of the feature: the
//! bytes arrive once, in order, and identical — and everything that cannot be
//! resumed fails closed instead of quietly overlapping or hanging.

mod support;

use support::{caps, connect, resume, resume_and_read, resumed, source, start, window, Carrier};
use wtp::frame;

use posthouse::Config;

fn config() -> Config {
    Config {
        allow_private: true,
        allow_ports: None,
        ..Config::default()
    }
}

/// A deterministic megabyte, so a resume can be compared rather than counted.
fn payload() -> Vec<u8> {
    (0..1_048_576u32)
        .map(|i| (i.wrapping_mul(7) % 251) as u8)
        .collect()
}

/// Reads one message and files its stream data, crediting the relay for exactly
/// what arrived. The client speaks the wire, so it credits the wire — no
/// convenience hides the `WINDOW` a real client would send.
async fn read_into(carrier: &mut Carrier, got: &mut Vec<u8>) -> bool {
    let mut credit = 0u32;
    let mut finished = false;
    for frame in carrier.read().await {
        match frame.kind {
            frame::DATA if frame.stream == 1 => {
                credit += frame.payload.len() as u32;
                got.extend_from_slice(&frame.payload);
            }
            frame::FIN if frame.stream == 1 => finished = true,
            _ => {}
        }
    }
    if credit > 0 {
        carrier.send(&window(1, credit)).await;
        carrier.send(&window(0, credit)).await;
    }
    finished
}

/// The gate: a carrier lost mid-transfer, resumed, byte-identical.
#[tokio::test]
async fn a_carrier_dropped_mid_transfer_resumes_byte_identically() {
    let bytes = payload();
    let port = source(bytes.clone()).await;
    let relay = start(config()).await;

    let mut a = Carrier::open(relay.addr).await;
    let hello = a.hello(&[], &caps(true)).await;
    let token = hello.session.clone();
    assert!(
        hello
            .caps
            .iter()
            .any(|c| c.id == wtp::wire::caps::STREAM_RESUME),
        "the relay serves the handshake"
    );
    a.send(&connect(1, port)).await;

    let mut got: Vec<u8> = Vec::new();
    while got.len() < 300_000 {
        assert!(!read_into(&mut a, &mut got).await, "finished too early");
    }
    let before_drop = got.len();
    a.lose().await;

    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(true)).await;
    // §7.2: what this side has received, what it has sent (nothing: the client
    // only asked for bytes), and the half-close state. The relay may answer and
    // retransmit in one breath, so the answer is read with the bytes it carries.
    let (answer, _) = resume_and_read(&mut b, &[(1, before_drop as u32, 0, 0, 0)], &mut got).await;
    assert_eq!(answer.len(), 1, "the stream survived: {answer:?}");
    let entry = answer[0];
    assert_eq!(entry.stream, 1);
    // This direction carried no client bytes, so the relay's own received offset
    // is zero — the number that matters here is what it sent, which must cover
    // everything this side has.
    assert_eq!(entry.recv_offset, 0);
    assert!(
        entry.sent_offset as usize >= before_drop,
        "it cannot have sent less than the client received: {entry:?}"
    );

    // From here the bytes must continue at exactly the offset the client
    // reported: nothing re-sent below it, nothing skipped above it.
    while got.len() < bytes.len() {
        read_into(&mut b, &mut got).await;
    }
    assert_eq!(
        got, bytes,
        "the transfer is byte-identical across the carrier change"
    );
}

/// §7.4: an offset above what the relay ever sent is that stream's fault, not the
/// carrier's and not a reason to resume.
#[tokio::test]
async fn an_offset_beyond_what_was_sent_is_a_stream_fault() {
    let bytes = payload();
    let port = source(bytes).await;
    let relay = start(config()).await;

    let mut a = Carrier::open(relay.addr).await;
    let token = a.hello(&[], &caps(true)).await.session;
    a.send(&connect(1, port)).await;
    let mut got = Vec::new();
    read_into(&mut a, &mut got).await;
    a.lose().await;

    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(true)).await;
    b.send(&resume(&[(1, 4_000_000, 0, 0, 0)])).await;
    let frames = b.read_until(frame::RESUMED).await;
    let reset = frames
        .iter()
        .find(|f| f.kind == frame::RESET && f.stream == 1)
        .unwrap_or_else(|| panic!("no reset for the impossible offset: {frames:?}"));
    assert_eq!(reset.code(), wtp::code::PROTOCOL_VIOLATION);
    let answer = frames.iter().find_map(resumed).expect("RESUMED");
    assert!(
        answer.is_empty(),
        "a stream that failed is not resumed: {answer:?}"
    );
}

/// §7.4: the replay buffer is bounded, and bytes the client already confirmed it
/// consumed are gone. Asking for them is a relay limit, and the code says so.
#[tokio::test]
async fn an_offset_below_what_was_released_is_a_relay_limit() {
    let bytes = payload();
    let port = source(bytes).await;
    let relay = start(config()).await;

    let mut a = Carrier::open(relay.addr).await;
    let token = a.hello(&[], &caps(true)).await.session;
    a.send(&connect(1, port)).await;
    let mut got = Vec::new();
    while got.len() < 500_000 {
        read_into(&mut a, &mut got).await;
    }
    // Everything read was credited back as it arrived, so the relay released it
    // and its replay buffer starts well above zero: an offset inside what is gone
    // cannot be served.
    a.lose().await;

    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(true)).await;
    b.send(&resume(&[(1, 10_000, 0, 0, 0)])).await;
    let frames = b.read_until(frame::RESUMED).await;
    let reset = frames
        .iter()
        .find(|f| f.kind == frame::RESET && f.stream == 1)
        .unwrap_or_else(|| panic!("no reset for the released offset: {frames:?}"));
    assert_eq!(reset.code(), wtp::code::INTERNAL);
    assert!(frames.iter().find_map(resumed).expect("RESUMED").is_empty());
}

/// §8.4, §7.4: a budget eviction and an unknown id are the same message — the
/// stream is absent, and the client resets it locally.
#[tokio::test]
async fn a_stream_the_budget_evicted_is_absent_from_resumed() {
    let bytes = payload();
    let first = source(bytes.clone()).await;
    let second = source(bytes).await;
    let relay = start(Config {
        allow_private: true,
        allow_ports: None,
        retained_streams: 1,
        // The count budget is what this test is about, so the byte cap is set
        // above what the buffers can reach.
        retained_bytes: 64 << 20,
        ..Config::default()
    })
    .await;

    let mut a = Carrier::open(relay.addr).await;
    let token = a.hello(&[], &caps(true)).await.session;
    a.send(&connect(1, first)).await;
    a.send(&connect(3, second)).await;
    let mut held = 0usize;
    while held < 40_000 {
        for frame in a.read().await {
            if frame.kind == frame::DATA {
                held += frame.payload.len();
            }
        }
    }
    a.lose().await;

    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(true)).await;
    b.send(&resume(&[(1, 0, 0, 0, 0), (3, 0, 0, 0, 0)])).await;
    let frames = b.read_until(frame::RESUMED).await;
    let answer = frames.iter().find_map(resumed).expect("RESUMED");
    let ids: Vec<u32> = answer.iter().map(|entry| entry.stream).collect();
    assert_eq!(
        ids,
        vec![3],
        "the oldest stream paid for the budget; the other is resumed"
    );
}

/// §7.5: a carrier that is still alive when its streams move is closed, not
/// drained — and closed without `GOAWAY`, whose implicit reset would kill the
/// streams that just moved.
#[tokio::test]
async fn a_live_carrier_is_fenced_when_its_streams_move() {
    let bytes = payload();
    let port = source(bytes.clone()).await;
    let relay = start(config()).await;

    let mut a = Carrier::open(relay.addr).await;
    let token = a.hello(&[], &caps(true)).await.session;
    a.send(&connect(1, port)).await;
    let mut got = Vec::new();
    while got.len() < 200_000 {
        read_into(&mut a, &mut got).await;
    }
    let moved_at = got.len();

    // The same session, on a second carrier, claiming the stream the first one is
    // still serving.
    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(true)).await;
    let (answer, _) = resume_and_read(&mut b, &[(1, moved_at as u32, 0, 0, 0)], &mut got).await;
    assert_eq!(answer.len(), 1, "the stream moved: {answer:?}");

    // §7.5: it is closed rather than drained. Whatever it had already handed to
    // the transport arrives — it cannot be recalled — but it never sends the
    // `GOAWAY` whose implicit reset would kill the streams that just moved, and
    // then it is gone.
    let mut closed = false;
    for _ in 0..64 {
        let frames = a.read().await;
        assert!(
            frames.iter().all(|f| f.kind != frame::GOAWAY),
            "a fenced carrier is closed, not drained"
        );
        if frames.is_empty() {
            closed = true;
            break;
        }
    }
    assert!(closed, "the fenced carrier was closed");

    while got.len() < bytes.len() {
        read_into(&mut b, &mut got).await;
    }
    assert_eq!(
        got, bytes,
        "the stream continued on the new carrier exactly"
    );
}

/// §8.4's memory bound: the relay holds at most the session's byte cap for a
/// resume, however much was in flight when the carrier died — and what the cap
/// forced out is gone rather than growing.
#[tokio::test]
async fn what_is_held_for_a_resume_stays_under_the_session_cap() {
    let bytes = payload();
    let port = source(bytes).await;
    // Two megabytes against eight streams that will hold a megabyte each: the
    // budget has to give streams up rather than grow.
    let cap = 2 << 20;
    let relay = start(Config {
        allow_private: true,
        allow_ports: None,
        retained_bytes: cap,
        retained_streams: 64,
        ..Config::default()
    })
    .await;

    let mut a = Carrier::open(relay.addr).await;
    let token = a.hello(&[], &caps(true)).await.session;
    let ids: Vec<u32> = (1..=8).map(|n| n * 2 - 1).collect();
    for id in &ids {
        a.send(&connect(*id, port)).await;
    }
    // Read without crediting: what the relay holds for a resume is the bytes the
    // client has not confirmed, so a reader that never confirms is the worst case
    // the budget exists for. The relay stops at eight stream windows — 2 MiB —
    // because that is all the credit it was ever given.
    let mut seen = 0usize;
    while seen < 1_500_000 {
        for frame in a.read().await {
            if frame.kind == frame::DATA {
                seen += frame.payload.len();
            }
        }
    }
    a.lose().await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let (_, held) = relay.shared.sessions.retained_totals();
    assert!(
        held <= cap,
        "the session cap is what bounds it: {held} > {cap} (after {seen} bytes in flight)"
    );

    // What the cap could not afford is gone: the answer names fewer streams than
    // asked for, and every one it names is one the relay really kept.
    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(true)).await;
    let asked: Vec<(u32, u32, u32, u8, u16)> = ids.iter().map(|id| (*id, 0, 0, 0, 0)).collect();
    b.send(&resume(&asked)).await;
    let frames = b.read_until(frame::RESUMED).await;
    let answer = frames.iter().find_map(resumed).expect("RESUMED");
    assert!(!answer.is_empty(), "the budget kept something to resume");
    assert!(
        answer.len() < ids.len(),
        "the budget gave streams up rather than growing: {}",
        answer.len()
    );
    assert!(
        answer.iter().all(|entry| entry.sent_offset > 0),
        "everything it kept still has its bytes: {answer:?}"
    );
    // The newest stream is the last one a budget would give up, and it reads on
    // from where it was rather than from the start.
    let newest = answer
        .iter()
        .find(|entry| entry.stream == ids[ids.len() - 1])
        .unwrap_or_else(|| panic!("the newest stream survived: {answer:?}"));
    assert!(newest.sent_offset >= 65536, "it kept what was in flight");
}
