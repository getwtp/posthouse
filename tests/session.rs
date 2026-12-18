//! What a session keeps when its carrier goes away, and the budgets that stop it
//! keeping more than it promised (draft 02 §8.4).
//!
//! These drive the session directly rather than over a socket: the bound is a
//! number in the session, and a test that watched it through four carriers and a
//! grace window would be measuring the clock instead.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use tokio::sync::mpsc;

use posthouse::config::Config;
use posthouse::route::Route;
use posthouse::session::{CarrierSlot, Meta, OpenStream, Sessions, StreamCtl, StreamKind};
use wtp::wire::caps::{Cap, CARRIER, CARRIER_WS, SESSION_RESUME, STREAM_RESUME};

fn caps() -> Vec<Cap> {
    vec![Cap::new(CARRIER, false, &[CARRIER_WS])]
}

fn limits() -> OpenStream {
    OpenStream {
        max_streams: 256,
        send_window: 262_144,
        recv_window: 262_144,
    }
}

fn route(carrier: u64) -> std::sync::Arc<Route> {
    let (tx, _rx) = mpsc::channel(4);
    Route::new(carrier, tx)
}

fn meta() -> Meta {
    Meta {
        weight: 16,
        parent: None,
        dest: "127.0.0.1:443".to_string(),
    }
}

fn ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
}

/// §8.4: the retained table is bounded in count, and the oldest stream goes
/// first — ids are monotonic, so the lowest id is the oldest.
#[tokio::test]
async fn a_lost_carrier_retains_its_streams_up_to_its_budget() {
    let cfg = Arc::new(Config {
        retained_streams: 2,
        ..Config::default()
    });
    let sessions = Sessions::new(cfg);
    let (tx, _rx) = mpsc::channel(8);
    let session = sessions
        .attach(
            &[],
            2,
            &caps(),
            1,
            CarrierSlot::new(tx),
            ip(),
            CARRIER_WS,
            None,
        )
        .expect("attach");
    let mut control = Vec::new();
    for id in [1u32, 3, 5, 7] {
        let opened = session
            .open_stream(1, id, &limits(), StreamKind::Tcp, meta(), route(1))
            .ok()
            .expect("stream opens");
        control.push(opened.ctl);
    }
    assert_eq!(session.stream_count(), 4);

    sessions.detach(&session, 1);

    // Nothing is live, and the two streams the budget allows are kept.
    assert_eq!(session.stream_count(), 0);
    assert_eq!(session.retained_count(), 2);
    assert_eq!(session.retained_ids(), vec![5, 7]);
    let kept = session.retained(7).expect("kept");
    assert_eq!(kept.kind, StreamKind::Tcp);
}

/// §8.4: a retained stream is not a live one. Its origin socket is released when
/// its carrier goes, so a record in the table never keeps a task and a socket
/// alive for a stream nobody can resume.
#[tokio::test]
async fn a_retained_stream_gives_its_socket_back() {
    let cfg = Arc::new(Config::default());
    let sessions = Sessions::new(cfg);
    let (tx, _rx) = mpsc::channel(8);
    let session = sessions
        .attach(
            &[],
            2,
            &caps(),
            1,
            CarrierSlot::new(tx),
            ip(),
            CARRIER_WS,
            None,
        )
        .expect("attach");
    let mut opened = session
        .open_stream(1, 3, &limits(), StreamKind::Tcp, meta(), route(1))
        .ok()
        .expect("stream opens");

    sessions.detach(&session, 1);

    assert!(
        matches!(opened.ctl.recv().await, Some(StreamCtl::Reset)),
        "the stream task is told to end"
    );
    assert_eq!(session.retained_ids(), vec![3]);
}

/// §3.5.2: with `session-resume` off there is no retained table at all — a
/// session is its carriers.
#[tokio::test]
async fn a_session_told_not_to_keep_state_end_streams_with_their_carrier() {
    let cfg = Arc::new(Config {
        session_resume: false,
        ..Config::default()
    });
    let sessions = Sessions::new(cfg);
    let (tx, _rx) = mpsc::channel(8);
    let session = sessions
        .attach(
            &[],
            2,
            &caps(),
            1,
            CarrierSlot::new(tx),
            ip(),
            CARRIER_WS,
            None,
        )
        .expect("attach");
    let _opened = session
        .open_stream(1, 3, &limits(), StreamKind::Tcp, meta(), route(1))
        .ok()
        .expect("stream opens");

    sessions.detach(&session, 1);

    assert_eq!(session.retained_count(), 0);
    assert_eq!(sessions.len(), 0, "no grace window to wait in");
}

/// §8.4: a second lost carrier shares the first one's budget instead of starting
/// a fresh one. Two detaches of two streams each, at a cap of two, must leave two
/// entries — not two live slots plus two records of the ones the budget took.
#[tokio::test]
async fn a_second_lost_carrier_shares_the_first_one_s_budget() {
    let cfg = Arc::new(Config {
        retained_streams: 2,
        ..Config::default()
    });
    let sessions = Sessions::new(cfg);
    let caps = vec![
        Cap::new(CARRIER, false, &[CARRIER_WS]),
        Cap::new(SESSION_RESUME, false, &[]),
        Cap::new(STREAM_RESUME, false, &[]),
    ];
    let (tx, _rx) = mpsc::channel(8);
    let session = sessions
        .attach(
            &[],
            2,
            &caps,
            1,
            CarrierSlot::new(tx),
            ip(),
            CARRIER_WS,
            None,
        )
        .expect("attach");
    let mut control = Vec::new();
    for id in [1u32, 3] {
        control.push(
            session
                .open_stream(1, id, &limits(), StreamKind::Tcp, meta(), route(1))
                .ok()
                .expect("stream opens")
                .ctl,
        );
    }
    sessions.detach(&session, 1);
    assert_eq!(session.unbound_ids(), vec![1, 3]);
    assert_eq!(session.retained_count(), 2);

    // A second carrier, the same session, two more streams; losing it adds two
    // more entries to a table that is already full.
    let token = session.token().expect("a token to reattach with");
    let (tx, _rx) = mpsc::channel(8);
    let again = sessions
        .attach(
            &token,
            2,
            &caps,
            3,
            CarrierSlot::new(tx),
            ip(),
            CARRIER_WS,
            None,
        )
        .expect("reattach");
    assert!(Arc::ptr_eq(&session, &again), "the same session");
    for id in [5u32, 7] {
        again
            .open_stream(3, id, &limits(), StreamKind::Tcp, meta(), route(3))
            .ok()
            .expect("stream opens");
    }
    sessions.detach(&again, 3);

    assert_eq!(
        again.retained_count(),
        2,
        "the budget is the session's, not one per carrier loss"
    );
    assert_eq!(again.unbound_ids(), vec![5, 7], "the older streams paid");
    assert_eq!(sessions.len(), 1);
}

/// §8.4's byte cap is the windows' ceiling or the relay's number, whichever is
/// smaller: a retained stream cannot hold more than the credit it was granted.
#[test]
fn the_retained_byte_cap_cannot_exceed_what_the_windows_allow() {
    let generous = Config {
        retained_bytes: 1 << 30,
        retained_streams: 256,
        init_stream_window: 262_144,
        ..Config::default()
    };
    assert_eq!(generous.retained_byte_cap(), 256 * 262_144);

    let modest = Config {
        retained_bytes: 1 << 23,
        ..Config::default()
    };
    assert_eq!(modest.retained_byte_cap(), 1 << 23);
}
