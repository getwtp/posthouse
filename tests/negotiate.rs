//! Negotiation and framing decisions, against the same cases `relay/test/*.test.mjs`
//! pins on the Node side.

use posthouse::codec;
use posthouse::negotiate::{
    advertised_carriers, check_caps, offer_encoding, select_version, server_caps, session_caps_key,
    Caps,
};
use wtp::code;
use wtp::wire::caps::{
    Cap, Encoding, CARRIER, CARRIER_WS, DATAGRAM_RELIABILITY, PRIORITY, RESOLVE, SESSION_RESUME,
};
use wtp::wire::VERSION_V2;

/// What this relay answers when it serves every carrier: WebSocket, WebTransport
/// and that connection's datagram channel, and it schedules.
fn caps(version: u16) -> Caps {
    Caps {
        version,
        priority: true,
        webtransport: true,
        datagrams: true,
        datagram_channel: true,
        session_resume: true,
        stream_resume: true,
    }
}

#[test]
fn version_selection_is_the_highest_the_server_speaks_at_most_the_clients() {
    assert_eq!(select_version(2, 2).expect("v2"), 2);
    assert_eq!(select_version(1, 2).expect("v1 client"), 1);
    assert_eq!(select_version(3, 2).expect("newer client"), 2);
    assert_eq!(select_version(2, 1).expect("v1-only relay"), 1);
    let err = select_version(0, 2).expect_err("version 0");
    assert_eq!(err.code, code::UNSUPPORTED_VERSION);
}

#[test]
fn a_version_offering_hello_is_always_v1_encoded() {
    // §3.4: a client's first HELLO cannot know the version yet, so its caps are
    // plain v1 TLVs; only a carrier carrying a session token uses v2.
    assert_eq!(offer_encoding(2, true), Encoding::V1);
    assert_eq!(offer_encoding(2, false), Encoding::V2);
    assert_eq!(offer_encoding(1, false), Encoding::V1);
}

#[test]
fn the_server_advertises_ws_and_the_capabilities_it_actually_serves() {
    let v1 = server_caps(caps(1));
    assert!(v1
        .iter()
        .any(|c| c.id == CARRIER && c.value == [CARRIER_WS]));
    assert!(v1.iter().any(|c| c.id == RESOLVE));
    assert!(!v1.iter().any(|c| c.id == SESSION_RESUME));

    let v2 = server_caps(Caps {
        datagrams: false,
        datagram_channel: false,
        ..caps(VERSION_V2)
    });
    assert!(v2.iter().any(|c| c.id == SESSION_RESUME));
    // `stream-resume` rides with `session-resume` when this relay keeps the
    // bytes a resume needs; without the handshake it would be a promise it drops.
    assert!(v2.iter().any(|c| c.id == wtp::wire::caps::STREAM_RESUME));
    // Datagrams are a promise about one carrier, so a relay not serving one
    // must not make it.
    assert!(!v2.iter().any(|c| c.id == DATAGRAM_RELIABILITY));
    // §3.5: `priority = 1` is advertised only because this build schedules.
    assert!(v2.iter().any(|c| c.id == PRIORITY && c.value == [1]));
    assert!(v1.iter().any(|c| c.id == PRIORITY && c.value == [1]));
    // A relay told not to schedule says so instead of claiming it does.
    assert!(!server_caps(Caps {
        priority: false,
        webtransport: false,
        datagrams: false,
        datagram_channel: false,
        ..caps(VERSION_V2)
    })
    .iter()
    .any(|c| c.id == PRIORITY));
}

/// §3.5.1: a v1 peer sees no WebTransport, and a relay serving one says so on
/// every v2 carrier — the same union, because `carrier` is session-scoped.
#[test]
fn webtransport_is_offered_to_v2_peers_only_and_only_when_served() {
    let webtransport = |caps: &[Cap]| {
        caps.iter()
            .any(|c| c.id == CARRIER && c.value == [wtp::wire::caps::CARRIER_WEBTRANSPORT])
    };
    // A v1 peer is offered ws and nothing else, whatever this relay serves.
    assert!(!webtransport(&server_caps(caps(1))));
    assert!(!webtransport(&server_caps(Caps {
        priority: false,
        ..caps(1)
    })));
    // A v2 peer is offered it only when the endpoint is up.
    assert!(webtransport(&server_caps(Caps {
        datagrams: false,
        datagram_channel: false,
        ..caps(VERSION_V2)
    })));
    assert!(!webtransport(&server_caps(Caps {
        webtransport: false,
        datagrams: false,
        datagram_channel: false,
        ..caps(VERSION_V2)
    })));
}

/// §3.5.1, §3.5.2: value 4 and `datagram-reliability` describe one carrier's
/// datagram channel, so they appear together, only for version 2, and only when
/// that channel is really there.
#[test]
fn the_datagram_capabilities_travel_together_and_only_when_served() {
    let datagrams = |caps: &[Cap]| {
        let channel = caps.iter().any(|c| {
            c.id == CARRIER && c.value == [wtp::wire::caps::CARRIER_WEBTRANSPORT_DATAGRAM]
        });
        let reliability = caps.iter().any(|c| c.id == DATAGRAM_RELIABILITY);
        assert_eq!(
            channel, reliability,
            "value 4 and datagram-reliability pair"
        );
        channel
    };
    assert!(datagrams(&server_caps(caps(VERSION_V2))));
    assert!(!datagrams(&server_caps(Caps {
        datagrams: false,
        datagram_channel: false,
        ..caps(VERSION_V2)
    })));
    // A v1 peer has no capability values at all beyond the v1 ones.
    assert!(!datagrams(&server_caps(caps(1))));

    // §3.5: `datagram-reliability` describes the carrier whose HELLO carried it,
    // so it never rides on a carrier that cannot carry a datagram.
    let ws_answer = server_caps(Caps {
        datagram_channel: false,
        ..caps(VERSION_V2)
    });
    assert!(ws_answer
        .iter()
        .any(|c| c.id == CARRIER && c.value == [wtp::wire::caps::CARRIER_WEBTRANSPORT_DATAGRAM]));
    assert!(!ws_answer.iter().any(|c| c.id == DATAGRAM_RELIABILITY));
}

#[test]
fn session_resume_is_advertised_only_by_a_relay_that_keeps_sessions() {
    // §3.5.2: with the feature off the relay ends a session with its last
    // carrier, so a token would buy nothing and the capability would be a lie.
    assert!(!server_caps(Caps {
        session_resume: false,
        ..caps(VERSION_V2)
    })
    .iter()
    .any(|c| c.id == SESSION_RESUME));
    assert!(server_caps(caps(VERSION_V2))
        .iter()
        .any(|c| c.id == SESSION_RESUME));
    // It is a session capability in version 2 only: a v1 peer is one
    // connection, one session, one carrier (§2.3).
    assert!(!server_caps(caps(1)).iter().any(|c| c.id == SESSION_RESUME));
}

#[test]
fn stream_resume_is_advertised_only_with_session_resume_and_only_when_served() {
    // §3.5.2: `stream-resume` without `session-resume` is meaningless, so the
    // relay never offers the pair the other way round.
    let with_session = server_caps(Caps {
        stream_resume: false,
        ..caps(VERSION_V2)
    });
    assert!(with_session.iter().any(|c| c.id == SESSION_RESUME));
    assert!(!with_session
        .iter()
        .any(|c| c.id == wtp::wire::caps::STREAM_RESUME));

    let both = server_caps(caps(VERSION_V2));
    assert!(both.iter().any(|c| c.id == wtp::wire::caps::STREAM_RESUME));

    let no_session = server_caps(Caps {
        session_resume: false,
        ..caps(VERSION_V2)
    });
    assert!(!no_session
        .iter()
        .any(|c| c.id == wtp::wire::caps::STREAM_RESUME));
    // A v1 peer is offered neither.
    assert!(!server_caps(caps(1))
        .iter()
        .any(|c| c.id == wtp::wire::caps::STREAM_RESUME));
}

#[test]
fn an_unknown_required_capability_ends_the_handshake() {
    let fatal = vec![Cap::new(0x7f, true, &[])];
    let err = check_caps(&fatal).expect_err("required unknown");
    assert_eq!(err.code, code::NO_COMMON_CAPABILITY);

    let optional = vec![Cap::new(0x7e, false, &[0xbe, 0xef])];
    check_caps(&optional).expect("an optional unknown is skipped");

    // A known id whose value is unreadable is unknown for §3.3's purposes.
    let bad_value = vec![Cap::new(CARRIER, true, &[9])];
    assert_eq!(
        check_caps(&bad_value).expect_err("carrier 9").code,
        code::NO_COMMON_CAPABILITY
    );
}

#[test]
fn session_scoped_caps_have_to_agree_across_carriers() {
    let first = vec![
        Cap::new(CARRIER, false, &[CARRIER_WS]),
        Cap::new(PRIORITY, false, &[1]),
    ];
    let same = vec![
        Cap::new(PRIORITY, false, &[1]),
        Cap::new(CARRIER, false, &[CARRIER_WS]),
    ];
    let differs = vec![
        Cap::new(CARRIER, false, &[CARRIER_WS]),
        Cap::new(PRIORITY, false, &[0]),
    ];
    assert_eq!(session_caps_key(&first), session_caps_key(&same));
    assert_ne!(session_caps_key(&first), session_caps_key(&differs));
    // A repeated carrier value is a union, not a difference.
    let union = vec![
        Cap::new(CARRIER, false, &[CARRIER_WS]),
        Cap::new(CARRIER, false, &[3]),
    ];
    assert_eq!(advertised_carriers(&union), vec![1, 3]);
}

#[test]
fn the_frames_the_relay_writes_decode_the_way_the_vectors_say() {
    let reset = codec::reset(1, code::BLOCKED_BY_POLICY, "");
    assert_eq!(reset, vec![0x06, 0x00, 0x01, 0x03, 0x04, 0x01, 0x00]);

    let window = codec::window(7, 65536);
    assert_eq!(window, vec![0x04, 0x00, 0x07, 0x04, 0x00, 0x00, 0x01, 0x00]);

    let error = codec::error(code::THROTTLED, "retry-after=60");
    let frames = codec::decode_message(&error, 65_536).expect("decode");
    assert_eq!(frames[0].kind, wtp::frame::ERROR);
    assert_eq!(&frames[0].payload[..2], &[0x03, 0x01]);

    let frames = codec::decode_message(&reset, 65_536).expect("decode");
    let (code_value, reason) = codec::decode_reset(frames[0].payload);
    assert_eq!(code_value, code::BLOCKED_BY_POLICY);
    assert_eq!(reason, "");
}
