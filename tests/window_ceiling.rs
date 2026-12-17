//! The window ceiling is every stream's, not only stream 0's (posthouse#28,
//! draft 01 §7, draft 02 §9.3).
//!
//! §7: "If the sum of a window and its increments would exceed 2^31−1, the
//! receiver MUST `RESET` the stream with `FLOW_CONTROL_ERROR`." Stream 0 cannot
//! be reset, so draft 02 §9.3 makes the same overflow a carrier fault there. It
//! was enforced only in that arm: a `WINDOW` for stream 1 raised its window from
//! 256 KiB to 4 GiB, and because the replay buffer keeps every byte the origin
//! delivers until the client confirms it, the relay's memory followed what the
//! origin sent — 400 MiB delivered was +391.8 MiB of RSS.

mod support;

use std::time::Duration;

use posthouse::Config;
use support::{caps, connect, data, echo, source, start, window, Carrier};
use wtp::code::FLOW_CONTROL_ERROR;
use wtp::frame;

/// posthouse#28's frame as a value: a `WINDOW` that would take a stream from its
/// 256 KiB start past 2^31−1.
const PAST_THE_CEILING: u32 = 0xffff_ffff;

fn over_limit() -> Config {
    Config {
        allow_private: true,
        allow_ports: None,
        ..Config::default()
    }
}

/// Accumulates one stream's `DATA` payloads until `want` bytes have arrived,
/// granting back the credit each one is charged, which is what a client that is
/// reading does.
async fn drain(carrier: &mut Carrier, stream: u32, want: usize) -> Vec<u8> {
    let mut got = Vec::new();
    while got.len() < want {
        let frames = carrier.read().await;
        if frames.is_empty() {
            break;
        }
        for frame in frames {
            if frame.kind == frame::DATA && frame.stream == stream {
                got.extend_from_slice(&frame.payload);
                carrier
                    .send(&window(stream, frame.payload.len() as u32))
                    .await;
            }
        }
    }
    got
}

/// A grant past the ceiling resets that stream and nothing else: the carrier
/// stays up, and a second stream on it keeps carrying bytes.
#[tokio::test]
async fn a_window_past_the_ceiling_is_that_stream_s_fault() {
    let relay = start(over_limit()).await;
    let origin = echo().await;

    let mut carrier = Carrier::open(relay.addr).await;
    carrier.hello(&[], &caps(true)).await;
    carrier.send(&connect(1, origin)).await;
    carrier.send(&data(1, &[0x33; 1024])).await;
    assert_eq!(
        drain(&mut carrier, 1, 1024).await,
        vec![0x33; 1024],
        "the stream is flowing before the grant"
    );

    carrier.send(&window(1, PAST_THE_CEILING)).await;
    let answer = carrier.read_quiet(Duration::from_secs(1)).await;
    let refusal = answer
        .iter()
        .find(|f| f.kind == frame::RESET && f.stream == 1)
        .unwrap_or_else(|| panic!("no RESET for the stream: {answer:?}"));
    assert_eq!(
        refusal.code(),
        FLOW_CONTROL_ERROR,
        "a window past 2^31-1 is a flow-control error"
    );
    assert!(
        answer.iter().all(|f| f.kind != frame::ERROR),
        "the carrier is not a casualty of one stream's grant: {answer:?}"
    );

    // The carrier and the session are still serving: another stream on the same
    // carrier carries its own bytes both ways.
    carrier.send(&connect(2, origin)).await;
    carrier.send(&data(2, &[0x44; 1024])).await;
    assert_eq!(
        drain(&mut carrier, 2, 1024).await,
        vec![0x44; 1024],
        "a second stream on the same carrier is unaffected"
    );
}

/// The positive control: a grant that stays under the ceiling is still credit.
/// Without this a relay that refused every `WINDOW` for a stream would pass the
/// test above.
#[tokio::test]
async fn a_window_below_the_ceiling_still_moves_bytes() {
    // More than the 256 KiB one stream window holds, so the transfer can only
    // finish if the grant below is honoured.
    let payload: Vec<u8> = (0..768 * 1024).map(|i| (i % 251) as u8).collect();
    let relay = start(over_limit()).await;
    let origin = source(payload.clone()).await;

    let mut carrier = Carrier::open(relay.addr).await;
    carrier.hello(&[], &caps(true)).await;
    carrier.send(&connect(1, origin)).await;

    // The grant arrives with credit already in hand (the 256 KiB start), which
    // is the case that used to be checked only for stream 0.
    carrier.send(&window(1, 4 << 20)).await;
    let got = drain(&mut carrier, 1, payload.len()).await;
    assert_eq!(
        got.len(),
        payload.len(),
        "the transfer completes on a grant under the ceiling"
    );
    assert!(got == payload, "byte-identical, not just the right length");
}
