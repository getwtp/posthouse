//! Draft 02 §7.1's remedies inside the `RESUME` window.
//!
//! A `RESUME` names streams, and the relay answers with `RESUMED`. Frames the
//! same message carries reached the relay before that answer was written, and
//! §7.1 says what happens to each class of them: `PING` and `WINDOW` are
//! processed, a peer's `RESET` is honoured, a `CONNECT` is judged by its id, and
//! a `DATA` for a stream the `RESUME` named is refused with
//! `PROTOCOL_VIOLATION` and never processed. These tests drive the wire, so the
//! answer is the frames the relay actually writes.

mod support;

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use support::{caps, connect, data, ping, reset, resume, start, window, Carrier, Frame, Relay};
use wtp::frame;
use wtp::wire::caps::STREAM_RESUME;

use posthouse::Config;

fn config() -> Config {
    Config {
        allow_private: true,
        allow_ports: None,
        ..Config::default()
    }
}

/// A deterministic payload, so a resumed stream can be compared rather than
/// counted.
fn payload() -> Vec<u8> {
    (0..1_048_576u32)
        .map(|i| (i.wrapping_mul(7) % 251) as u8)
        .collect()
}

/// Reads one message and files its stream data, crediting the relay for exactly
/// what arrived — what a real client's `WINDOW` does, and what lets the relay
/// release the bytes it no longer needs for a replay.
async fn read_into(carrier: &mut Carrier, got: &mut Vec<u8>) {
    let mut credit = 0u32;
    for frame in carrier.read().await {
        if frame.kind == frame::DATA && frame.stream == 1 {
            credit += frame.payload.len() as u32;
            got.extend_from_slice(&frame.payload);
        }
    }
    if credit > 0 {
        carrier.send(&window(1, credit)).await;
        carrier.send(&window(0, credit)).await;
    }
}

/// A relay and a carrier serving one stream, up to the moment the carrier is
/// lost: the token to reattach with and the offset the client has confirmed.
async fn interrupted(relay: &Relay, port: u16, want: usize) -> (Vec<u8>, u32) {
    let mut a = Carrier::open(relay.addr).await;
    let hello = a.hello(&[], &caps(true)).await;
    assert!(
        hello.caps.iter().any(|c| c.id == STREAM_RESUME),
        "the relay serves the handshake"
    );
    let token = hello.session;
    a.send(&connect(1, port)).await;
    let mut got = Vec::new();
    while got.len() < want {
        read_into(&mut a, &mut got).await;
    }
    let offset = got.len() as u32;
    a.lose().await;
    (token, offset)
}

/// Everything the relay writes until `stop` matches one frame, or it goes
/// quiet. Quiet is a valid outcome: a frame the relay refused produces no
/// answer at all.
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

/// What the relay wrote, without the payload bytes: a failed assertion says which
/// frames answered, not a megabyte of data frames.
fn summary(frames: &[Frame]) -> Vec<String> {
    frames
        .iter()
        .map(|f| {
            format!(
                "kind={:#04x} stream={} len={}",
                f.kind,
                f.stream,
                f.payload.len()
            )
        })
        .collect()
}

/// A TCP origin that writes `payload`, keeps its socket open and reports every
/// byte the relay delivers to it. The report is how "not processed" is asserted
/// below: a `DATA` the relay refuses must never reach this socket.
async fn watched_source(payload: Vec<u8>) -> (u16, mpsc::UnboundedReceiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let port = listener.local_addr().expect("origin address").port();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let payload = payload.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let (mut read, mut write) = tokio::io::split(socket);
                let _ = write.write_all(&payload).await;
                let mut buf = [0u8; 4096];
                loop {
                    match read.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx.send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                    }
                }
                // The write half is kept open for as long as the stream lives,
                // so the relay's side sees no end of stream across the resume.
                drop(write);
            });
        }
    });
    (port, rx)
}

/// §7.1: a `DATA` for a stream the `RESUME` names reached the carrier before
/// `RESUMED` was written, so it is `RESET` with `PROTOCOL_VIOLATION` and is not
/// processed — the bytes never reach the stream.
#[tokio::test]
async fn data_for_a_resumed_stream_before_resumed_is_refused() {
    let marker = [0xab_u8; 64];
    let (port, mut origin) = watched_source(payload()).await;
    let relay = start(config()).await;
    let (token, offset) = interrupted(&relay, port, 100_000).await;

    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(true)).await;
    b.send_coalesced(&[&resume(&[(1, offset, 0, 0, 0)]), &data(1, &marker)])
        .await;

    let frames = until(&mut b, |f| f.kind == frame::RESET && f.stream == 1).await;
    let resumed = frames
        .iter()
        .find(|f| f.kind == frame::RESUMED)
        .unwrap_or_else(|| panic!("no RESUMED before the refusal: {:?}", summary(&frames)));
    assert!(
        support::resumed(resumed)
            .expect("decode RESUMED")
            .iter()
            .any(|entry| entry.stream == 1),
        "the stream was resumed and then refused, not refused as unknown"
    );
    let refusal = frames
        .iter()
        .find(|f| f.kind == frame::RESET && f.stream == 1)
        .expect("the DATA was refused");
    assert_eq!(
        refusal.code(),
        wtp::code::PROTOCOL_VIOLATION,
        "a DATA in the window is a protocol violation"
    );

    // "Not processed": nothing was applied to the stream, so the origin saw none
    // of the marker. A DATA the relay had processed would be here.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut applied = Vec::new();
    while let Ok(chunk) = origin.try_recv() {
        applied.extend_from_slice(&chunk);
    }
    assert!(
        applied.is_empty(),
        "no bytes reached the stream: {applied:?} (marker {marker:?})"
    );
}

/// §7.1: `PING` is processed normally in the window — liveness never waits on a
/// handshake.
#[tokio::test]
async fn a_ping_in_the_resume_window_is_answered() {
    let port = source_port().await;
    let relay = start(config()).await;
    let (token, offset) = interrupted(&relay, port, 100_000).await;

    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(true)).await;
    let payload = [0x11, 0x22, 0x33];
    b.send_coalesced(&[&resume(&[(1, offset, 0, 0, 0)]), &ping(&payload)])
        .await;

    let frames = until(&mut b, |f| f.kind == frame::PONG).await;
    let pong = frames
        .iter()
        .find(|f| f.kind == frame::PONG)
        .unwrap_or_else(|| panic!("no PONG for a PING in the window: {:?}", summary(&frames)));
    assert_eq!(pong.payload, payload, "the PING's payload came back");
    assert!(
        frames.iter().all(|f| f.kind != frame::RESET),
        "nothing in the window was refused for being there: {:?}",
        summary(&frames)
    );
}

/// §7.1: `WINDOW` is applied in the window, because credit is monotonic and
/// applying it early cannot move an offset. A session `WINDOW` that takes the
/// carrier's window past its ceiling is §9.3's `FLOW_CONTROL_ERROR` — which the
/// relay can only answer if it read the increment rather than refusing the frame.
#[tokio::test]
async fn a_window_in_the_resume_window_reaches_the_ledger() {
    let port = source_port().await;
    let relay = start(config()).await;
    let (token, offset) = interrupted(&relay, port, 100_000).await;

    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(true)).await;
    b.send_coalesced(&[&resume(&[(1, offset, 0, 0, 0)]), &window(0, 0x7fff_ffff)])
        .await;

    let frames = until(&mut b, |f| f.kind == frame::ERROR || f.kind == frame::RESET).await;
    let error = frames
        .iter()
        .find(|f| f.kind == frame::ERROR)
        .unwrap_or_else(|| {
            panic!(
                "no ERROR for an over-ceiling WINDOW: {:?}",
                summary(&frames)
            )
        });
    assert_eq!(
        error.code(),
        wtp::code::FLOW_CONTROL_ERROR,
        "the increment was applied to the session window"
    );
    assert!(
        frames.iter().all(|f| f.kind != frame::RESET),
        "a WINDOW is not a protocol violation: {:?}",
        summary(&frames)
    );
}

/// §7.1: a `RESET` naming a stream the `RESUME` listed is honoured on arrival.
/// It arrives after `RESUMED` was written here, so `RESUMED` reports the stream
/// running and the end takes the ordinary stream-fault path: the peer's `RESET`
/// is answered with nothing, and the stream is gone.
#[tokio::test]
async fn a_reset_in_the_resume_window_ends_the_stream() {
    let (port, mut origin) = watched_source(payload()).await;
    let relay = start(config()).await;
    let (token, offset) = interrupted(&relay, port, 100_000).await;

    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(true)).await;
    b.send_coalesced(&[&resume(&[(1, offset, 0, 0, 0)]), &reset(1, 0)])
        .await;
    let frames = until(&mut b, |f| f.kind == frame::RESUMED).await;
    assert!(
        frames.iter().any(|f| f.kind == frame::RESUMED),
        "the handshake was answered: {:?}",
        summary(&frames)
    );

    // A `RESET` from the peer is answered with nothing; a `DATA` now reaches a
    // stream that the honoured `RESET` ended, so the answer to it is the only
    // `RESET` this carrier writes, and it is `INVALID_STREAM`.
    b.send(&data(1, &[0xcd; 16])).await;
    let frames = until(&mut b, |f| f.kind == frame::RESET && f.stream == 1).await;
    let resets: Vec<&Frame> = frames
        .iter()
        .filter(|f| f.kind == frame::RESET && f.stream == 1)
        .collect();
    assert_eq!(
        resets.len(),
        1,
        "the peer's RESET was answered with nothing: {:?}",
        summary(&frames)
    );
    assert_eq!(
        resets[0].code(),
        wtp::code::INVALID_STREAM,
        "the stream ended when the RESET arrived"
    );
    assert!(
        frames.iter().all(|f| f.kind != frame::ERROR),
        "a honoured RESET is not a carrier fault: {:?}",
        summary(&frames)
    );

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        origin.try_recv().is_err(),
        "no bytes are applied after the stream ended"
    );
}

/// §7.1: a `CONNECT` in the window is judged by its id. An id the `RESUME` named
/// is `INVALID_STREAM` under §8.5; any other id is `PROTOCOL_VIOLATION` under
/// §7.4's "new streams wait".
#[tokio::test]
async fn a_connect_in_the_resume_window_is_judged_by_its_id() {
    let port = source_port().await;
    let relay = start(config()).await;
    let (token, offset) = interrupted(&relay, port, 100_000).await;

    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(true)).await;
    b.send_coalesced(&[
        &resume(&[(1, offset, 0, 0, 0)]),
        // The id the RESUME named, then a fresh one.
        &connect(1, port),
        &connect(3, port),
    ])
    .await;

    let frames = until(&mut b, |f| f.kind == frame::RESET && f.stream == 3).await;
    let reused = frames
        .iter()
        .find(|f| f.kind == frame::RESET && f.stream == 1)
        .unwrap_or_else(|| {
            panic!(
                "the resumed id's CONNECT was not judged: {:?}",
                summary(&frames)
            )
        });
    assert_eq!(
        reused.code(),
        wtp::code::INVALID_STREAM,
        "an id the session has used is INVALID_STREAM"
    );
    let fresh = frames
        .iter()
        .find(|f| f.kind == frame::RESET && f.stream == 3)
        .expect("the fresh id's CONNECT was refused");
    assert_eq!(
        fresh.code(),
        wtp::code::PROTOCOL_VIOLATION,
        "a new stream waits for RESUMED"
    );
    assert!(
        frames.iter().all(|f| f.kind != frame::ERROR),
        "refusing a CONNECT is a stream fault, never a carrier one: {:?}",
        summary(&frames)
    );
}

/// A plain `source` origin for the tests that only need the stream to exist.
async fn source_port() -> u16 {
    support::source(payload()).await
}
