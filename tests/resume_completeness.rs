//! Relay-side resumption completeness (draft 02 §7.4, §7.5, §8.4, §8.5).
//!
//! The rules these tests pin are the ones that make a resume safe to call
//! shippable: a stream the retention budget dropped is absent from `RESUMED`
//! rather than reported with invented state, the budgets bound every table that
//! can hold a stream and not just the obvious one, `RESUMED` is the answer as
//! sent at write time, a resumed stream takes the *new* carrier's window, and an
//! expired session is an expiry (a well-formed `HELLO` and an empty `RESUMED`)
//! rather than an outage. The last test is §8.5's used id judged after the
//! handshake: a stream fault, never a carrier one.

mod support;

use std::time::Duration;

use posthouse::Config;
use support::{
    caps, connect, data, fin, ping, reset, resume, source, start, window, Carrier, Frame,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use wtp::frame;
use wtp::wire::caps::STREAM_RESUME;

fn config() -> Config {
    Config {
        allow_private: true,
        allow_ports: None,
        ..Config::default()
    }
}

/// A deterministic megabyte, so a resumed stream can be compared rather than
/// counted.
fn payload() -> Vec<u8> {
    (0..1_048_576u32)
        .map(|i| (i.wrapping_mul(7) % 251) as u8)
        .collect()
}

/// Everything the relay writes until `stop` matches one frame, or it goes
/// quiet. A refusal that ends a stream writes no frame of its own, so quiet is a
/// valid outcome.
async fn until(carrier: &mut Carrier, mut stop: impl FnMut(&Frame) -> bool) -> Vec<Frame> {
    let mut seen = Vec::new();
    for _ in 0..64 {
        let Ok(frames) = tokio::time::timeout(Duration::from_secs(2), carrier.read()).await else {
            break;
        };
        if frames.is_empty() {
            break;
        }
        let hit = frames.iter().any(&mut stop);
        seen.extend(frames);
        if hit {
            break;
        }
    }
    seen
}

/// Reads and files stream data, crediting exactly what arrived — a real client's
/// `WINDOW`, so the relay releases what it no longer needs to replay.
async fn read_into(carrier: &mut Carrier, stream: u32, got: &mut Vec<u8>) -> bool {
    let mut credit = 0u32;
    let mut finished = false;
    for frame in carrier.read().await {
        match frame.kind {
            frame::DATA if frame.stream == stream => {
                credit += frame.payload.len() as u32;
                got.extend_from_slice(&frame.payload);
            }
            frame::FIN if frame.stream == stream => finished = true,
            _ => {}
        }
    }
    if credit > 0 {
        carrier.send(&window(stream, credit)).await;
        carrier.send(&window(0, credit)).await;
    }
    finished
}

/// §8.4, §7.4: the count budget's boundary. 64 streams is the budget; the 65th
/// makes the oldest one go, and the client learns that only by its absence from
/// `RESUMED` — never by an entry with state the relay no longer holds.
#[tokio::test]
async fn a_stream_over_the_count_budget_is_omitted_never_fabricated() {
    let port = support::echo().await;
    let relay = start(config()).await;

    let mut a = Carrier::open(relay.addr).await;
    let hello = a.hello(&[], &caps(true)).await;
    assert!(
        hello.caps.iter().any(|c| c.id == STREAM_RESUME),
        "the relay serves the handshake"
    );
    let token = hello.session;

    // 65 streams: one over the default budget of 64. The PING is a fence, so the
    // carrier is lost only after every CONNECT has been dispatched.
    let ids: Vec<u32> = (0..65).map(|n| n * 2 + 1).collect();
    let mut frames: Vec<Vec<u8>> = ids.iter().map(|id| connect(*id, port)).collect();
    frames.push(ping(b"fence"));
    let sent: Vec<&[u8]> = frames.iter().map(|frame| frame.as_slice()).collect();
    a.send_coalesced(&sent).await;
    let seen = until(&mut a, |f| f.kind == frame::PONG).await;
    assert!(
        seen.iter().any(|f| f.kind == frame::PONG),
        "all 65 CONNECTs were dispatched before the carrier was lost"
    );
    a.lose().await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // §8.4's "maximum retained count" is the whole retained state of the
    // session: the live streams waiting for a resume and the records left by
    // the ones a budget already took, not one budget each.
    let (count, _) = relay.shared.sessions.retained_totals();
    assert_eq!(
        count, 64,
        "the count budget bounds the retained table as a whole"
    );

    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(true)).await;
    let asked: Vec<(u32, u32, u32, u8, u16)> = ids.iter().map(|id| (*id, 0, 0, 0, 0)).collect();
    b.send(&resume(&asked)).await;
    let frames = until(&mut b, |f| f.kind == frame::RESUMED).await;
    let answer = frames
        .iter()
        .find_map(support::resumed)
        .unwrap_or_else(|| panic!("no RESUMED: {frames:?}"));
    let got: Vec<u32> = answer.iter().map(|entry| entry.stream).collect();

    assert_eq!(got.len(), 64, "exactly the budget survives: {got:?}");
    assert!(
        !got.contains(&1),
        "the oldest stream paid for the boundary: {got:?}"
    );
    assert_eq!(got.first().copied(), Some(3));
    assert_eq!(got.last().copied(), Some(129));
    assert!(
        answer.iter().all(|entry| entry.stream != 1),
        "an evicted stream is absent, never present with fabricated offsets"
    );
}

/// §8.4, §7.4: the byte cap's boundary. A stream whose replay buffer sits
/// exactly at the cap is kept; one byte over it is dropped, and the client learns
/// that only by its absence from `RESUMED`.
#[tokio::test]
async fn the_byte_cap_keeps_what_fits_and_drops_what_does_not() {
    // The whole payload is read from the origin and none of it is confirmed, so
    // the replay buffer holds exactly this many bytes.
    let size = 200_000usize;
    let bytes = payload()[..size].to_vec();

    // At the cap: it fits, and it is resumed.
    let port = source(bytes.clone()).await;
    let relay = start(Config {
        allow_private: true,
        allow_ports: None,
        retained_bytes: size,
        retained_streams: 64,
        ..Config::default()
    })
    .await;
    let mut a = Carrier::open(relay.addr).await;
    let token = a.hello(&[], &caps(true)).await.session;
    a.send(&connect(1, port)).await;
    let mut seen = 0usize;
    while seen < size {
        for frame in a.read().await {
            if frame.kind == frame::DATA {
                seen += frame.payload.len();
            }
        }
    }
    a.lose().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        relay.shared.sessions.retained_totals(),
        (1, size),
        "exactly at the cap the stream is kept, with no record beside it"
    );
    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(true)).await;
    b.send(&resume(&[(1, 0, 0, 0, 0)])).await;
    let frames = until(&mut b, |f| f.kind == frame::RESUMED).await;
    let answer = frames.iter().find_map(support::resumed).expect("RESUMED");
    assert_eq!(answer.len(), 1, "at the cap it survives: {answer:?}");

    // One byte over: the same stream no longer fits, so it is absent — never
    // present with state the relay has given up.
    let port = source(bytes).await;
    let relay = start(Config {
        allow_private: true,
        allow_ports: None,
        retained_bytes: size - 1,
        retained_streams: 64,
        ..Config::default()
    })
    .await;
    let mut a = Carrier::open(relay.addr).await;
    let token = a.hello(&[], &caps(true)).await.session;
    a.send(&connect(1, port)).await;
    let mut seen = 0usize;
    while seen < size {
        for frame in a.read().await {
            if frame.kind == frame::DATA {
                seen += frame.payload.len();
            }
        }
    }
    a.lose().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        relay.shared.sessions.retained_totals(),
        (0, 0),
        "one byte over the cap drops the stream and leaves no record behind"
    );
    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(true)).await;
    b.send(&resume(&[(1, 0, 0, 0, 0)])).await;
    let frames = until(&mut b, |f| f.kind == frame::RESUMED).await;
    let answer = frames.iter().find_map(support::resumed).expect("RESUMED");
    assert!(
        answer.is_empty(),
        "the evicted stream is omitted: {answer:?}"
    );
}

/// A TCP origin that writes `payload` and then keeps its socket open, so the
/// only end of stream a stream can see is the client's own `FIN`.
async fn held_source(payload: Vec<u8>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let port = listener.local_addr().expect("origin address").port();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let payload = payload.clone();
            tokio::spawn(async move {
                let _ = socket.write_all(&payload).await;
                let mut sink = [0u8; 1024];
                while let Ok(n) = socket.read(&mut sink).await {
                    if n == 0 {
                        // The relay half-closed the client's direction. Keep the
                        // socket (and so the origin's own end) open, or the
                        // stream would end before the gap this test is about.
                        std::future::pending::<()>().await;
                    }
                }
            });
        }
    });
    port
}

/// §7.4: `RESUMED` is the answer as sent. The client's half-close was settled
/// while the stream was still attached, so the relay holds that end state when it
/// writes the frame and reports it — the stream is present with its flags, not
/// omitted and not reported running.
#[tokio::test]
async fn resumed_reports_an_end_the_relay_holds_when_it_writes_the_frame() {
    let size = 16_384usize;
    let bytes = payload()[..size].to_vec();
    let port = held_source(bytes.clone()).await;
    let relay = start(config()).await;

    let mut a = Carrier::open(relay.addr).await;
    let token = a.hello(&[], &caps(true)).await.session;
    a.send(&connect(1, port)).await;
    let mut got = Vec::new();
    while got.len() < size {
        let mut credit = 0u32;
        for frame in a.read().await {
            if frame.kind == frame::DATA && frame.stream == 1 {
                credit += frame.payload.len() as u32;
                got.extend_from_slice(&frame.payload);
            }
        }
        if credit > 0 {
            a.send(&window(1, credit)).await;
            a.send(&window(0, credit)).await;
        }
    }
    assert_eq!(got, bytes, "the whole stream arrived before the gap");
    // The client's own half-close lands before the carrier is lost.
    a.send(&fin(1)).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    a.lose().await;

    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(true)).await;
    b.send(&resume(&[(1, size as u32, size as u32, 0x03, 0)]))
        .await;
    let frames = until(&mut b, |f| f.kind == frame::RESUMED).await;
    let answer = frames
        .iter()
        .find_map(support::resumed)
        .unwrap_or_else(|| panic!("no RESUMED: {frames:?}"));
    let entry = answer
        .iter()
        .find(|entry| entry.stream == 1)
        .unwrap_or_else(|| panic!("an ended stream is present, with its end state: {answer:?}"));
    assert_eq!(
        entry.flags & 0x01,
        0x01,
        "the client's half-close is the end state the relay held: {entry:?}"
    );
    assert_eq!(
        entry.flags & 0x02,
        0,
        "the origin has not closed, so the relay has sent no FIN: {entry:?}"
    );
    assert_eq!(entry.sent_offset, size as u32, "offsets are frozen");
    assert_eq!(entry.recv_offset, 0);
}

/// §7.1, §7.4: a `RESET` that reaches the relay after `RESUMED` was written is
/// the ordinary stream-fault path. `RESUMED` reports the stream as running — the
/// answer as sent — and the `RESET` ends it with no frame of its own.
#[tokio::test]
async fn a_reset_after_resumed_is_reported_running_then_ends_the_stream() {
    let port = source(payload()).await;
    let relay = start(config()).await;

    let mut a = Carrier::open(relay.addr).await;
    let token = a.hello(&[], &caps(true)).await.session;
    a.send(&connect(1, port)).await;
    let mut got = Vec::new();
    while got.len() < 100_000 {
        read_into(&mut a, 1, &mut got).await;
    }
    let offset = got.len() as u32;
    a.lose().await;

    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(true)).await;
    // Coalesced after the `RESUME`, so the relay writes `RESUMED` before it
    // reaches the `RESET`: the frame is answered as the relay saw the stream.
    b.send_coalesced(&[&resume(&[(1, offset, 0, 0, 0)]), &reset(1, 0)])
        .await;
    let frames = until(&mut b, |f| f.kind == frame::RESUMED).await;
    let answer = frames
        .iter()
        .find_map(support::resumed)
        .unwrap_or_else(|| panic!("no RESUMED: {frames:?}"));
    let entry = answer
        .iter()
        .find(|entry| entry.stream == 1)
        .unwrap_or_else(|| {
            panic!("the stream was running when the answer was written: {answer:?}")
        });
    assert_eq!(
        entry.flags, 0,
        "no end state yet when the frame was written: {entry:?}"
    );

    b.send(&data(1, &[0xcd; 16])).await;
    let frames = until(&mut b, |f| f.kind == frame::RESET && f.stream == 1).await;
    let resets: Vec<&Frame> = frames
        .iter()
        .filter(|f| f.kind == frame::RESET && f.stream == 1)
        .collect();
    assert_eq!(
        resets.len(),
        1,
        "the peer's RESET was answered with nothing: {frames:?}"
    );
    assert_eq!(resets[0].code(), wtp::code::INVALID_STREAM);
    assert!(
        frames.iter().all(|f| f.kind != frame::ERROR),
        "a stream fault is never a carrier one: {frames:?}"
    );
}

/// §7.4, §9.4: a stream resumed onto a carrier starts with that carrier's
/// `init_stream_window`, not the one it was lost on — and what it holds after
/// `RESUMED` is its *total* send window, never additional credit on top of what
/// either side already holds. Asserted on the wire: the bytes the client already
/// had plus the bytes this carrier writes are exactly the new window, so a
/// stream that retained a window on the lost carrier does not get a second one
/// behind it.
#[tokio::test]
async fn a_resumed_stream_takes_the_new_carriers_stream_window() {
    let lost_window = 32_768u32;
    let new_window = 65_536u32;
    let port = source(payload()).await;
    let relay = start(config()).await;

    let mut a = Carrier::open(relay.addr).await;
    let token = a
        .hello_with(&[], &caps(true), lost_window, 8_388_608)
        .await
        .session;
    a.send(&connect(1, port)).await;
    let mut got = Vec::new();
    while got.len() < 20_000 {
        for frame in a.read().await {
            if frame.kind == frame::DATA && frame.stream == 1 {
                got.extend_from_slice(&frame.payload);
            }
        }
    }
    let offset = got.len() as u32;
    a.lose().await;

    let mut b = Carrier::open(relay.addr).await;
    b.hello_with(&token, &caps(true), new_window, 8_388_608)
        .await;
    b.send(&resume(&[(1, offset, 0, 0, 0)])).await;

    // No credit is granted, so what arrives is bounded only by the window the
    // new carrier's `HELLO` set.
    let frames = b.read_quiet(Duration::from_millis(300)).await;
    let answer = frames
        .iter()
        .find_map(support::resumed)
        .unwrap_or_else(|| panic!("no RESUMED: {frames:?}"));
    assert_eq!(answer.len(), 1, "the stream survived: {answer:?}");
    let sent: usize = frames
        .iter()
        .filter(|f| f.kind == frame::DATA && f.stream == 1)
        .map(|f| f.payload.len())
        .sum();
    // Nothing was credited, so the stream retains everything it was ever sent:
    // what the client had when the carrier died plus what this one writes is the
    // new window, and the retained bytes are inside it rather than beside it.
    assert_eq!(
        sent + offset as usize,
        new_window as usize,
        "the stream's total is the new carrier's window {new_window}, not the lost one's          {lost_window} plus it (had {offset}, wrote {sent})"
    );

    // A single byte of credit releases exactly one byte: the bound is the window
    // this carrier set, not a stall.
    b.send(&window(1, 1)).await;
    let more = b.read_quiet(Duration::from_millis(300)).await;
    let sent_more: usize = more
        .iter()
        .filter(|f| f.kind == frame::DATA || (f.kind == frame::FIN && f.stream == 1))
        .map(|f| f.payload.len().max(1))
        .sum();
    assert_eq!(sent_more, 1, "one byte of credit, one byte on the wire");
}

/// §8.4, §7.4: an expired session is an expiry, not an outage. The `HELLO` is
/// well formed, `RESUMED` carries `count = 0`, and every named stream is dead —
/// absent from the answer, and `INVALID_STREAM` if anything still refers to it.
#[tokio::test]
async fn an_expired_session_answers_an_empty_resumed_rather_than_an_outage() {
    let port = support::echo().await;
    let relay = start(Config {
        allow_private: true,
        allow_ports: None,
        session_grace: Duration::from_millis(120),
        ..Config::default()
    })
    .await;

    let mut a = Carrier::open(relay.addr).await;
    let hello = a.hello(&[], &caps(true)).await;
    let token = hello.session;
    a.send_coalesced(&[&connect(1, port), &connect(3, port), &ping(b"fence")])
        .await;
    let seen = until(&mut a, |f| f.kind == frame::PONG).await;
    assert!(seen.iter().any(|f| f.kind == frame::PONG));
    a.lose().await;

    // Well past the grace window: the session is gone, so the token grants no
    // old state and says nothing about which of invalid, expired or replayed it
    // was (§8.4, fail closed).
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        relay.shared.sessions.len(),
        0,
        "the session expired with its grace window"
    );

    let mut b = Carrier::open(relay.addr).await;
    let fresh = b.hello(&token, &caps(true)).await;
    assert_eq!(fresh.version, 2, "the HELLO is well formed");
    assert!(
        !fresh.session.is_empty() && fresh.session != token,
        "a fresh session, with a fresh token and no oracle"
    );
    assert!(
        fresh.caps.iter().any(|c| c.id == STREAM_RESUME),
        "the handshake is still offered"
    );

    b.send(&resume(&[(1, 0, 0, 0, 0), (3, 0, 0, 0, 0)])).await;
    let frames = until(&mut b, |f| f.kind == frame::RESUMED).await;
    let answer = frames
        .iter()
        .find_map(support::resumed)
        .unwrap_or_else(|| panic!("no RESUMED: {frames:?}"));
    assert!(answer.is_empty(), "count = 0: {answer:?}");
    assert!(
        frames.iter().all(|f| f.kind != frame::ERROR),
        "an expiry is not a carrier fault: {frames:?}"
    );
    // §7.4 says the omission *is* the answer: the relay writes no RESET for a
    // stream it does not have, and the client resets it locally.
    assert!(
        frames.iter().all(|f| f.kind != frame::RESET),
        "the absent case is the omission, not a wire refusal: {frames:?}"
    );

    // The streams really are dead: a frame naming one is INVALID_STREAM.
    b.send(&data(3, &[0u8; 8])).await;
    let frames = until(&mut b, |f| f.kind == frame::RESET && f.stream == 3).await;
    let refusal = frames
        .iter()
        .find(|f| f.kind == frame::RESET && f.stream == 3)
        .unwrap_or_else(|| panic!("no INVALID_STREAM for a dead stream: {frames:?}"));
    assert_eq!(refusal.code(), wtp::code::INVALID_STREAM);

    // And the carrier is alive: a new stream opens and carries bytes.
    b.send(&connect(5, port)).await;
    b.send(&data(5, b"after the expiry")).await;
    let frames = until(&mut b, |f| {
        f.kind == frame::DATA && f.stream == 5 && f.payload == b"after the expiry"
    })
    .await;
    assert!(
        frames
            .iter()
            .any(|f| f.kind == frame::DATA && f.stream == 5 && f.payload == b"after the expiry"),
        "the carrier carries new streams after the expiry: {frames:?}"
    );
}

/// §8.5, §7.4: an id the session has already used is `INVALID_STREAM` for that
/// stream, after the handshake as well as inside the window. It is a stream
/// fault: the carrier survives and a fresh id still works.
#[tokio::test]
async fn a_connect_on_a_used_id_is_a_stream_fault_after_the_window() {
    let port = support::echo().await;
    let relay = start(config()).await;

    let mut a = Carrier::open(relay.addr).await;
    let token = a.hello(&[], &caps(true)).await.session;
    a.send(&connect(1, port)).await;
    a.send(&ping(b"fence")).await;
    let seen = until(&mut a, |f| f.kind == frame::PONG).await;
    assert!(seen.iter().any(|f| f.kind == frame::PONG));
    a.lose().await;

    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(true)).await;
    b.send(&resume(&[(1, 0, 0, 0, 0)])).await;
    let frames = until(&mut b, |f| f.kind == frame::RESUMED).await;
    assert!(
        frames.iter().any(|f| f.kind == frame::RESUMED),
        "the handshake answered: {frames:?}"
    );

    // After `RESUMED`, not inside the window: §8.5's "an id at or below the
    // session's highest used is INVALID_STREAM" is the stream's fault.
    b.send(&connect(1, port)).await;
    let frames = until(&mut b, |f| f.kind == frame::RESET && f.stream == 1).await;
    let refusal = frames
        .iter()
        .find(|f| f.kind == frame::RESET && f.stream == 1)
        .unwrap_or_else(|| panic!("the used id was not refused: {frames:?}"));
    assert_eq!(refusal.code(), wtp::code::INVALID_STREAM);
    assert!(
        frames.iter().all(|f| f.kind != frame::ERROR),
        "a used id is a stream fault, never a carrier one: {frames:?}"
    );

    // The carrier and the session survive it.
    b.send(&connect(3, port)).await;
    b.send(&data(3, b"still here")).await;
    let frames = until(&mut b, |f| {
        f.kind == frame::DATA && f.stream == 3 && f.payload == b"still here"
    })
    .await;
    assert!(
        frames
            .iter()
            .any(|f| f.kind == frame::DATA && f.stream == 3 && f.payload == b"still here"),
        "a fresh id carries bytes after the refusal: {frames:?}"
    );
}
