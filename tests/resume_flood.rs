//! A `RESUME` whose count the payload cannot hold is that carrier's fault and
//! nothing else's (posthouse#27, draft 02 §7.3).
//!
//! The nine bytes `0f 00 00 05 ff ff ff ff 0f` are a `RESUME` naming
//! `0xffff_ffff` entries and carrying none. Before the bound, the count reached
//! `Vec::with_capacity` — 68,719,476,720 bytes — and the allocation-failure
//! handler aborted the process, so the relay died for every session on it.
//!
//! Two halves, and the second is the one that matters. The carrier that sent the
//! frame gets `ERROR`/`PROTOCOL_VIOLATION` and is closed; a stream on another
//! session keeps echoing bytes across the event, and a fresh carrier handshakes
//! afterwards — the relay is still serving, and it was serving throughout.

mod support;

use std::time::Duration;

use posthouse::Config;
use support::{caps, connect, data, echo, start, Carrier};
use wtp::code::PROTOCOL_VIOLATION;
use wtp::frame;

/// posthouse#27's frame, byte for byte.
const NINE_BYTES: [u8; 9] = [0x0f, 0x00, 0x00, 0x05, 0xff, 0xff, 0xff, 0xff, 0x0f];

/// Accumulates one stream's `DATA` payloads until `want` bytes have arrived.
async fn take_bytes(carrier: &mut Carrier, stream: u32, want: usize) -> Vec<u8> {
    let mut got = Vec::new();
    while got.len() < want {
        let frames = carrier.read().await;
        if frames.is_empty() {
            break;
        }
        for frame in frames {
            if frame.kind == frame::DATA && frame.stream == stream {
                got.extend_from_slice(&frame.payload);
            }
        }
    }
    got
}

#[tokio::test]
async fn the_nine_byte_resume_ends_its_carrier_and_nothing_else() {
    let cfg = Config {
        allow_private: true,
        allow_ports: None,
        ..Config::default()
    };
    let relay = start(cfg).await;
    let port = echo().await;

    // A witness in its own session, with a stream already mid-transfer.
    let mut witness = Carrier::open(relay.addr).await;
    witness.hello(&[], &caps(true)).await;
    witness.send(&connect(1, port)).await;
    witness.send(&data(1, &[0xa5; 4096])).await;
    assert_eq!(
        take_bytes(&mut witness, 1, 4096).await,
        vec![0xa5; 4096],
        "the witness stream is flowing before the attack"
    );

    // The attack: an ordinary v2 `HELLO` that negotiated `stream-resume`, then
    // the nine bytes.
    let mut attacker = Carrier::open(relay.addr).await;
    attacker.hello(&[], &caps(true)).await;
    attacker.send(&NINE_BYTES).await;

    let answer = attacker.read_quiet(Duration::from_secs(2)).await;
    let fault = answer.iter().find(|f| f.kind == frame::ERROR);
    let fault = fault.unwrap_or_else(|| panic!("no ERROR for the nine bytes: {answer:?}"));
    assert_eq!(
        fault.code(),
        PROTOCOL_VIOLATION,
        "a count the payload cannot hold is a protocol violation"
    );
    assert!(
        attacker.closed().await,
        "the carrier that sent the frame is closed by the refusal"
    );

    // The relay is still serving: the witness's next bytes are echoed back, and
    // its carrier was never closed under it.
    witness.send(&data(1, &[0x5a; 2048])).await;
    assert_eq!(
        take_bytes(&mut witness, 1, 2048).await,
        vec![0x5a; 2048],
        "the witness session still carries its stream after the fault"
    );

    // And a session that starts after the attack is served normally.
    let mut after = Carrier::open(relay.addr).await;
    let hello = after.hello(&[], &caps(true)).await;
    assert_eq!(
        hello.version, 2,
        "a session opened after the fault is served"
    );
    assert!(
        hello
            .caps
            .iter()
            .any(|cap| cap.id == wtp::wire::caps::STREAM_RESUME),
        "and it still negotiates stream-resume: {hello:?}"
    );
}
