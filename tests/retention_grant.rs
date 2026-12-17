//! The positive control for the session retention cap: a grant that stays under
//! it is still credit and still moves bytes.
//!
//! Without this, a relay that refused every `WINDOW` — or ended every stream at
//! the first chunk it could not hold — would pass the cap test and bound nothing
//! worth having. 384 KiB is above the one-window default, so the transfer can
//! only finish if the grant is honoured.

mod support;

use posthouse::Config;
use support::{caps, connect, source, start, window, Carrier};
use wtp::frame;

fn harness() -> Config {
    Config {
        allow_private: true,
        allow_ports: None,
        ..Config::default()
    }
}

/// 1.5 MiB, six times what one 256 KiB window holds, so the grant is the reason
/// the transfer completes rather than a coincidence of buffering.
const PAYLOAD: usize = 1536 * 1024;

#[tokio::test]
async fn a_384_kib_grant_still_works_normally() {
    let payload: Vec<u8> = (0..PAYLOAD).map(|i| (i % 251) as u8).collect();
    let relay = start(harness()).await;
    let origin = source(payload.clone()).await;

    let mut carrier = Carrier::open(relay.addr).await;
    carrier.hello(&[], &caps(true)).await;
    carrier.send(&connect(1, origin)).await;
    carrier.send(&window(1, 384 * 1024)).await;

    let mut got = Vec::new();
    let mut ended = false;
    while !ended {
        for frame in carrier.read().await {
            match frame.kind {
                frame::DATA if frame.stream == 1 => {
                    got.extend_from_slice(&frame.payload);
                    // A client that reads confirms what it consumed, which is
                    // what §7 asks and what keeps this at one window.
                    carrier.send(&window(1, frame.payload.len() as u32)).await;
                }
                frame::RESET => panic!("the stream was reset: {frame:?}"),
                frame::FIN if frame.stream == 1 => ended = true,
                _ => {}
            }
        }
    }

    assert_eq!(
        got.len(),
        payload.len(),
        "a 384 KiB grant carries the whole payload"
    );
    assert!(got == payload, "byte-identical, not just the right length");
}
