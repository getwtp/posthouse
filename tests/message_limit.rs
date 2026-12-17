//! §2's carrier message bound, at the transport (draft 01 §2): a message above
//! the limit this relay chose is refused before any frame in it is decoded, and
//! a message at that limit is read.
//!
//! The point of both halves together is that the second is a bound we set and not
//! a default we inherited: with the library's own limit a 2 MiB+ message would
//! have been decoded and answered frame by frame, which is exactly what the first
//! test would otherwise be unable to tell from a relay that refuses everything.

mod support;

use std::time::Duration;

use posthouse::Config;
use support::{caps, start, Carrier};
use wtp::frame;

/// One message of whole `PING` frames, each with `payload` bytes: every frame in
/// it is valid and within `max_frame`, so what the relay does with the message is
/// about the message's size and not about its content.
fn pings(frames: usize, payload: usize) -> Vec<u8> {
    let fill = vec![0x2au8; payload];
    let mut message = Vec::new();
    for _ in 0..frames {
        frame::put_frame(&mut message, frame::PING, 0, 0, &fill);
    }
    message
}

/// The relay's number, pinned here rather than recomputed from the config the
/// test is checking: 32 frames' worth with a one-mebibyte floor.
#[test]
fn the_message_limit_is_thirty_two_frames_or_a_mebibyte() {
    let default = Config::default();
    assert_eq!(default.ws_message_limit(), 2 << 20);
    let small = Config {
        max_frame: 4096,
        ..Config::default()
    };
    assert_eq!(
        small.ws_message_limit(),
        1 << 20,
        "the floor holds below 32 KiB frames"
    );
}

/// Positive control: a message the relay is willing to read is decoded, and every
/// frame in it is answered.
#[tokio::test]
async fn a_message_at_the_limit_is_read() {
    let cfg = Config {
        allow_private: true,
        allow_ports: None,
        ..Config::default()
    };
    let limit = cfg.ws_message_limit();
    let message = pings(32, 65_500);
    assert!(
        message.len() <= limit,
        "this message is inside the limit: {} > {limit}",
        message.len()
    );

    let relay = start(cfg).await;
    let mut a = Carrier::open(relay.addr).await;
    a.hello(&[], &caps(true)).await;
    a.send(&message).await;

    let seen = a.read_quiet(Duration::from_secs(2)).await;
    let answers = seen.iter().filter(|f| f.kind == frame::PONG).count();
    assert_eq!(
        answers, 32,
        "every frame in the message was decoded and answered"
    );
    assert!(
        !a.closed().await,
        "the carrier survives a message it accepted"
    );
}

/// The bound: one message above it, all of it valid frames, is refused at the
/// transport. Not one of those `PING`s is answered, which is what tells a
/// transport bound from a decode that refused a frame inside it.
#[tokio::test]
async fn a_message_above_the_limit_is_refused_before_any_frame_is_decoded() {
    let cfg = Config {
        allow_private: true,
        allow_ports: None,
        ..Config::default()
    };
    let limit = cfg.ws_message_limit();
    let mut message = pings(32, 65_500);
    message.extend_from_slice(&pings(1, 2_000));
    assert!(
        message.len() > limit,
        "this message is over the limit: {} <= {limit}",
        message.len()
    );

    let relay = start(cfg).await;
    let mut a = Carrier::open(relay.addr).await;
    a.hello(&[], &caps(true)).await;
    a.send(&message).await;

    let seen = a.read_quiet(Duration::from_secs(2)).await;
    assert!(
        seen.iter().all(|f| f.kind != frame::PONG),
        "no frame of an over-limit message is decoded: {} answers",
        seen.iter().filter(|f| f.kind == frame::PONG).count()
    );
    assert!(
        a.closed().await,
        "the carrier is closed by the refusal, not left idle"
    );
}
