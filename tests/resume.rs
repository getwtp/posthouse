//! Session resumption (draft 02 §8.4): a token presented on a new carrier
//! restores the session it came from — or, when it cannot, gives the client a
//! fresh session and no way to tell why.
//!
//! Every case here runs over real carriers against a real relay: the token is
//! read off the wire, the old carrier is dropped the way a lost network drops
//! one, and what the new carrier is allowed to do is what the test asserts.

mod support;

use std::time::Duration;

use support::{caps, connect, data, start, Carrier};
use wtp::frame;
use wtp::wire::caps::{SESSION_RESUME, STREAM_RESUME};
use wtp::wire::resume;

use posthouse::Config;

/// §8.4: the token from a `HELLO` attaches the next carrier to the same session,
/// so the id space continues where it was — an id already spent is spent.
#[tokio::test]
async fn a_token_reattaches_the_same_session_inside_the_grace_window() {
    let port = support::echo().await;
    let relay = start(Config {
        allow_private: true,
        allow_ports: None,
        ..Config::default()
    })
    .await;

    let mut a = Carrier::open(relay.addr).await;
    let hello = a.hello(&[], &caps(false)).await;
    assert_eq!(hello.version, 2);
    assert!(
        hello.caps.iter().any(|c| c.id == SESSION_RESUME),
        "a relay that keeps sessions advertises it"
    );
    assert!(
        hello.caps.iter().any(|c| c.id == STREAM_RESUME),
        "the relay serves the handshake, whatever this client offered"
    );
    // This client offered no `stream-resume`, so the session never negotiated it:
    // §7.4 makes a RESUME on it a fault, which the last test in this file pins.
    let token = hello.session.clone();
    assert_eq!(token.len(), 16, "the token is the session field");

    a.send(&connect(1, port)).await;
    a.send(&data(1, b"first")).await;
    let frames = a.read_until(frame::DATA).await;
    assert!(frames
        .iter()
        .any(|f| f.kind == frame::DATA && f.stream == 1));
    a.lose().await;

    let mut b = Carrier::open(relay.addr).await;
    let again = b.hello(&token, &caps(false)).await;
    assert_eq!(again.version, 2);
    assert_ne!(again.session, token, "every HELLO rotates the token");
    assert_eq!(relay.shared.sessions.len(), 1, "the session was restored");

    // §8.5: id 1 belongs to the session this carrier just joined, so a second
    // CONNECT on it is an invalid stream rather than a new one. It is that
    // stream's fault — the carrier and the session survive it — where a fresh
    // session would simply have opened the id.
    b.send(&connect(1, port)).await;
    let frames = b.read_until(frame::RESET).await;
    let reset = frames
        .iter()
        .find(|f| f.kind == frame::RESET && f.stream == 1)
        .expect("the used id is refused as a stream");
    assert_eq!(reset.code(), wtp::code::INVALID_STREAM);
    assert!(
        frames.iter().all(|f| f.kind != frame::ERROR),
        "a used id is not a carrier fault: {frames:?}"
    );

    // The session still works: a fresh id opens on the same carrier.
    b.send(&connect(3, port)).await;
    b.send(&data(3, b"second")).await;
    let frames = b.read_until(frame::DATA).await;
    assert!(
        frames
            .iter()
            .any(|f| f.kind == frame::DATA && f.stream == 3),
        "the carrier and session survived the refusal: {frames:?}"
    );
}

/// §8.4: the quota is the session's, not the carrier's, so bytes spent before the
/// drop are still spent after it.
#[tokio::test]
async fn the_session_quota_survives_the_carrier_that_spent_it() {
    let port = support::echo().await;
    let relay = start(Config {
        allow_private: true,
        allow_ports: None,
        // Both the arrival and the delivery of a byte are charged (the carrier
        // counts what came in, the stream task what the origin took), so this
        // limit is reached by 2500 bytes on the wire.
        session_byte_limit: 5_000,
        ..Config::default()
    })
    .await;

    let mut a = Carrier::open(relay.addr).await;
    let token = a.hello(&[], &caps(false)).await.session;
    a.send(&connect(1, port)).await;
    a.send(&data(1, &[b'x'; 2500])).await;
    a.read_until(frame::DATA).await;
    a.lose().await;

    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(false)).await;
    b.send(&connect(3, port)).await;
    b.send(&data(3, &[b'y'; 1000])).await;
    let frames = b.read_until(frame::ERROR).await;
    let error = frames
        .iter()
        .find(|f| f.kind == frame::ERROR)
        .expect("the session quota is gone");
    assert_eq!(
        error.code(),
        wtp::code::THROTTLED,
        "a fresh session would have carried these bytes"
    );
}

/// §8.4: a replayed token is worth nothing. The carrier that presented it gets a
/// normal `HELLO` and a fresh session — no error that would say "that token was
/// already used" — and the session it pointed at is untouched.
#[tokio::test]
async fn a_replayed_token_opens_a_fresh_session_and_grants_no_old_state() {
    let port = support::echo().await;
    let relay = start(Config {
        allow_private: true,
        allow_ports: None,
        ..Config::default()
    })
    .await;

    let mut a = Carrier::open(relay.addr).await;
    let first = a.hello(&[], &caps(false)).await.session;
    a.send(&connect(1, port)).await;
    a.send(&data(1, b"one")).await;
    a.read_until(frame::DATA).await;

    let mut b = Carrier::open(relay.addr).await;
    b.hello(&first, &caps(false)).await;

    // The same token again: the first attach rotated it away, so this is a
    // stranger, not a second carrier.
    let mut c = Carrier::open(relay.addr).await;
    let fresh = c.hello(&first, &caps(false)).await;
    assert_eq!(fresh.version, 2, "a bad token is not an error (§8.4)");
    assert!(
        !fresh.session.is_empty(),
        "the fresh session gets its own token"
    );
    assert_eq!(relay.shared.sessions.len(), 2);

    // In the fresh session id 1 was never used, so it opens. That is the whole
    // observable difference — and the only one the client is given.
    c.send(&connect(1, port)).await;
    c.send(&data(1, b"two")).await;
    let frames = c.read_until(frame::DATA).await;
    assert!(
        frames
            .iter()
            .any(|f| f.kind == frame::DATA && f.stream == 1),
        "the fresh session opened stream 1: {frames:?}"
    );
}

/// §8.4: retention is bounded in time. Past the grace window the session is gone
/// and its token is a stranger's.
#[tokio::test]
async fn an_expired_token_opens_a_fresh_session() {
    let port = support::echo().await;
    let relay = start(Config {
        allow_private: true,
        allow_ports: None,
        session_grace: Duration::from_millis(100),
        ..Config::default()
    })
    .await;

    let mut a = Carrier::open(relay.addr).await;
    let token = a.hello(&[], &caps(false)).await.session;
    a.send(&connect(1, port)).await;
    a.send(&data(1, b"before")).await;
    a.read_until(frame::DATA).await;
    a.lose().await;

    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(relay.shared.sessions.len(), 0, "the grace window ended it");

    let mut b = Carrier::open(relay.addr).await;
    b.hello(&token, &caps(false)).await;
    b.send(&connect(1, port)).await;
    b.send(&data(1, b"after")).await;
    let frames = b.read_until(frame::DATA).await;
    assert!(
        frames
            .iter()
            .any(|f| f.kind == frame::DATA && f.stream == 1),
        "an expired token bought a fresh session: {frames:?}"
    );
}

/// §3.5.2: the capability is a promise. A relay told not to keep sessions says
/// so, issues no token, and ends a session with its last carrier.
#[tokio::test]
async fn session_resume_off_advertises_nothing_and_issues_no_token() {
    let port = support::echo().await;
    let relay = start(Config {
        allow_private: true,
        allow_ports: None,
        session_resume: false,
        ..Config::default()
    })
    .await;

    let mut a = Carrier::open(relay.addr).await;
    let hello = a.hello(&[], &caps(false)).await;
    assert_eq!(hello.version, 2);
    assert!(!hello.caps.iter().any(|c| c.id == SESSION_RESUME));
    assert!(hello.session.is_empty(), "no token without the capability");

    a.send(&connect(1, port)).await;
    a.send(&data(1, b"x")).await;
    a.read_until(frame::DATA).await;
    a.lose().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        relay.shared.sessions.len(),
        0,
        "no grace window when there is nothing to reattach to"
    );
}

/// §7.4: `RESUME` on a session that did not negotiate `stream-resume` is a
/// connection fault, and that is what a session-only build must answer.
#[tokio::test]
async fn resume_without_stream_resume_is_a_connection_fault() {
    let relay = start(Config {
        allow_private: true,
        allow_ports: None,
        ..Config::default()
    })
    .await;

    let mut a = Carrier::open(relay.addr).await;
    a.hello(&[], &caps(false)).await;
    let mut frame_bytes = Vec::new();
    frame::put_frame(
        &mut frame_bytes,
        frame::RESUME,
        0,
        0,
        &resume::encode(&[]).expect("empty resume"),
    );
    a.send(&frame_bytes).await;
    let frames = a.read_until(frame::ERROR).await;
    let error = frames
        .iter()
        .find(|f| f.kind == frame::ERROR)
        .expect("RESUME without the capability ends the carrier");
    assert_eq!(error.code(), wtp::code::PROTOCOL_VIOLATION);
}
