//! The end of a stream across a resume (draft 02 §7.4): a `FIN` the origin has
//! already delivered must reach the client after `RESUMED` even though no byte
//! of it was ever written, and a stream the drop caught mid-read must go on
//! reading its origin on the new carrier.
//!
//! `stream_resume.rs` asserts the bytes and never the stream's end, which is how
//! a resume that lost the `FIN` and one that stopped reading could both pass.

mod support;

use std::time::Duration;

use posthouse::Config;
use support::{caps, connect, resume_and_read, source, start, window, Carrier};
use wtp::frame;

/// How long "the relay has nothing more to say" is allowed to be. A relay that
/// is waiting on the client never writes, so this is the only way to tell a
/// park from a stall.
const QUIET: Duration = Duration::from_millis(1000);

fn config(stream_resume: bool) -> Config {
    Config {
        allow_private: true,
        allow_ports: None,
        stream_resume,
        ..Config::default()
    }
}

/// A deterministic payload, so a resume can be compared rather than counted.
fn payload(n: usize) -> Vec<u8> {
    (0..n as u32)
        .map(|i| (i.wrapping_mul(7) % 251) as u8)
        .collect()
}

/// Reads until the relay is quiet, filing stream 1's bytes and crediting exactly
/// what arrived. `true` means the stream's end arrived with them.
async fn drain(carrier: &mut Carrier, got: &mut Vec<u8>) -> bool {
    loop {
        let frames = carrier.read_quiet(QUIET).await;
        if frames.is_empty() {
            return false;
        }
        let mut credit = 0u32;
        let mut finished = false;
        for frame in frames {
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
        if finished {
            return true;
        }
    }
}

/// §7.4: the end of a stream is state the relay holds, not a frame it happened
/// to write. Here the origin delivers its whole payload and ends *before* the
/// carrier is lost, but the client's window is spent, so the relay never wrote
/// the `FIN` — it was queued behind bytes the client had not yet been credited
/// for, and went with the carrier. The end still has to arrive.
#[tokio::test]
async fn an_end_the_origin_delivered_before_the_drop_reaches_the_client_after_resumed() {
    // More than one stream window (262144 B), less than the relay can read
    // ahead of what it has written, so the whole payload is in its hands and the
    // origin's socket has already ended when the carrier goes.
    let bytes = payload(300 * 1024);
    let port = source(bytes.clone()).await;
    let relay = start(config(true)).await;

    let mut a = Carrier::open(relay.addr).await;
    let hello = a.hello(&[], &caps(true)).await;
    let token = hello.session.clone();
    a.send(&connect(1, port)).await;

    // Spend the whole stream window this carrier's `HELLO` granted and credit
    // none of it back: the relay cannot write another byte, so it cannot write
    // the `FIN` either, and the client's offset at the seam is the window's end.
    let mut got: Vec<u8> = Vec::new();
    while got.len() < hello.init_stream_window as usize {
        let frames = a.read_quiet(QUIET).await;
        if frames.is_empty() {
            panic!(
                "the relay wrote {} of its own {} B window and stopped",
                got.len(),
                hello.init_stream_window
            );
        }
        for frame in frames {
            if frame.kind == frame::DATA && frame.stream == 1 {
                got.extend_from_slice(&frame.payload);
            }
            assert!(
                frame.kind != frame::FIN,
                "the FIN must be behind the bytes, not ahead of them"
            );
        }
    }
    let before_drop = got.len();
    // The relay has read the payload and met the end of the origin by now: it
    // could not have written the whole window without reading past it.
    tokio::time::sleep(Duration::from_millis(200)).await;
    a.lose().await;

    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(true)).await;
    let (answer, finished) =
        resume_and_read(&mut b, &[(1, before_drop as u32, 0, 0, 0)], &mut got).await;
    assert_eq!(answer.len(), 1, "the stream survived the drop: {answer:?}");
    let entry = answer[0];
    assert_eq!(entry.stream, 1);
    assert_eq!(
        entry.sent_offset as usize, before_drop,
        "nothing was written past the window the client had: {entry:?}"
    );
    assert!(!finished, "no FIN could have been written before the drop");

    // §7.4, §9.1: this client consumed every byte it received and credited
    // none of it, and the credit it *did* grant went to a carrier that is gone —
    // which is worth nothing. Everything it holds is charged to the new carrier's
    // window, so it releases what it consumed here rather than assuming a second
    // window behind the first.
    b.send(&window(1, before_drop as u32)).await;

    // The rest of the payload, and its end, both have to arrive here.
    let ended = finished || drain(&mut b, &mut got).await;
    assert_eq!(
        got.len(),
        bytes.len(),
        "the byte count reaches the origin's full payload: {} of {} B in hand",
        got.len(),
        bytes.len()
    );
    assert_eq!(got, bytes, "the bytes are the origin's, exactly once");
    assert!(
        ended,
        "the stream ended after RESUMED: the origin delivered its end before the drop"
    );
}

/// §7.4: the pump that read the origin went with the carrier it wrote to. A
/// stream the drop caught mid-read must be attached to the new carrier and go on
/// reading, not resume where the old one died — the origin had more to say.
#[tokio::test]
async fn a_stream_the_drop_caught_mid_read_keeps_reading_its_origin() {
    let bytes = payload(1_048_576);
    let port = source(bytes.clone()).await;
    let relay = start(config(true)).await;

    let mut a = Carrier::open(relay.addr).await;
    let hello = a.hello(&[], &caps(true)).await;
    let token = hello.session.clone();
    a.send(&connect(1, port)).await;

    // Same window discipline: the client reads its window and credits nothing,
    // so the relay is parked with the origin half-read when the carrier goes.
    let mut got: Vec<u8> = Vec::new();
    while got.len() < hello.init_stream_window as usize {
        let frames = a.read_quiet(QUIET).await;
        if frames.is_empty() {
            panic!("the relay wrote {} B and stopped", got.len());
        }
        for frame in frames {
            if frame.kind == frame::DATA && frame.stream == 1 {
                got.extend_from_slice(&frame.payload);
            }
        }
    }
    let before_drop = got.len();
    a.lose().await;

    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(true)).await;
    let (answer, _) = resume_and_read(&mut b, &[(1, before_drop as u32, 0, 0, 0)], &mut got).await;
    assert_eq!(answer.len(), 1, "the stream survived the drop: {answer:?}");
    assert!(
        answer[0].sent_offset < bytes.len() as u32,
        "the drop caught the origin half-read, which is the case this test is: {answer:?}"
    );

    // §7.4, §9.1: the client read its whole window and credited none of it,
    // so what the relay retains is charged to the new carrier's window and this
    // is the release that gives the stream a window to go on reading into.
    b.send(&window(1, before_drop as u32)).await;

    let ended = drain(&mut b, &mut got).await;
    assert_eq!(
        got.len(),
        bytes.len(),
        "the stream kept reading its origin after RESUMED: {} of {} B in hand",
        got.len(),
        bytes.len()
    );
    assert_eq!(got, bytes, "the transfer is byte-identical across the seam");
    assert!(ended, "the rest of the stream ends where the origin ended");
}

/// A session that never resumes behaves exactly as it does today: a resumed
/// stream's end is state kept for a `RESUME`, and nothing else changes.
#[tokio::test]
async fn a_relay_without_stream_resume_still_ends_a_plain_stream() {
    let bytes = payload(1_048_576);
    let port = source(bytes.clone()).await;
    let relay = start(config(false)).await;

    let mut a = Carrier::open(relay.addr).await;
    let hello = a.hello(&[], &caps(true)).await;
    assert!(
        !hello
            .caps
            .iter()
            .any(|c| c.id == wtp::wire::caps::STREAM_RESUME),
        "stream-resume off is not advertised"
    );
    a.send(&connect(1, port)).await;

    let mut got: Vec<u8> = Vec::new();
    let ended = drain(&mut a, &mut got).await;
    assert_eq!(got, bytes, "the transfer is the origin's, exactly");
    assert!(ended, "the stream ends with a FIN, as it always has");
}

/// The same case with the pump parked where a drop leaves it when the client is
/// keeping up: one chunk in hand and no carrier under it. Nothing read before
/// the seam may be lost, and nothing after it may be unreachable.
#[tokio::test]
async fn a_pump_parked_between_carriers_delivers_the_chunk_it_holds_after_resumed() {
    let bytes = payload(1_048_576);
    let port = source(bytes.clone()).await;
    let relay = start(config(true)).await;

    let mut a = Carrier::open(relay.addr).await;
    let token = a.hello(&[], &caps(true)).await.session;
    a.send(&connect(1, port)).await;

    // Read and credit as a client that is keeping up does, then stop: the relay
    // reads on from the origin, hands the chunk to a route with no carrier left
    // and parks there instead of ending.
    let mut got: Vec<u8> = Vec::new();
    while got.len() < 300_000 {
        let frames = a.read_quiet(QUIET).await;
        assert!(!frames.is_empty(), "the relay stopped at {} B", got.len());
        let mut credit = 0u32;
        for frame in frames {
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
    let before_drop = got.len();
    a.lose().await;

    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(true)).await;
    let (answer, _) = resume_and_read(&mut b, &[(1, before_drop as u32, 0, 0, 0)], &mut got).await;
    assert_eq!(answer.len(), 1, "the stream survived the drop: {answer:?}");

    let ended = drain(&mut b, &mut got).await;
    assert_eq!(
        got.len(),
        bytes.len(),
        "{} of {} B in hand after RESUMED",
        got.len(),
        bytes.len()
    );
    assert_eq!(got, bytes);
    assert!(ended, "the stream ends where the origin ended");
}
