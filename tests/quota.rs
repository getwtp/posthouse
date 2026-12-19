//! §3's wall: the bytes one session may move inbound, and the two places the
//! number can come from.
//!
//! The design says the relay owns the ceiling and does not depend on the front's
//! ledger for it. These drive a real carrier against a real relay, so what is
//! asserted is the wire: an `ERROR`/`THROTTLED` with the session quota named, and
//! bytes still flowing for a session that has not spent its class's number.

mod support;

use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use support::{caps, connect_named, data, echo, start, Carrier, Frame};
use wtp::code;
use wtp::frame;

use posthouse::config::Config;
use posthouse::ticket::Key;

const KID: &str = "k1";
const KEY: &[u8] = b"posthouse test ticket key, long enough for HMAC";
const ACCOUNT: &str = "acct-cccccccccccccccccccccccc";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// The front's half of the ticket format, written here rather than imported: a
/// test that minted with the relay's own code would agree with itself.
fn ticket(account: &str, class: &str) -> String {
    let signed = format!("v1.{KID}.{account}.{class}.{}", now() + 600);
    let mut mac = Hmac::<Sha256>::new_from_slice(KEY).expect("HMAC takes any key length");
    mac.update(signed.as_bytes());
    format!(
        "{signed}.{}",
        posthouse::ticket::b64url_encode(&mac.finalize().into_bytes())
    )
}

fn key_file() -> std::path::PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "posthouse-quota-{}-{}.key",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::write(&path, KEY).expect("write key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    path
}

fn cfg(limit: u64) -> Config {
    let mut cfg = Config {
        allow_private: true,
        allow_ports: None,
        session_byte_limit: limit,
        ..Config::default()
    };
    let path = key_file();
    cfg.tickets
        .push(Key::read(KID, path.to_str().expect("path")).expect("key"));
    cfg
}

/// The `reason` on a carrier-level `ERROR`: two bytes of code, one of length, the
/// text (draft 01 §4.4).
fn reason_of(frame: &Frame) -> String {
    let len = frame.payload.get(2).copied().unwrap_or(0) as usize;
    let end = 3 + len;
    String::from_utf8_lossy(&frame.payload[3..end.min(frame.payload.len())]).to_string()
}

async fn connect_and_flood(carrier: &mut Carrier, origin: u16, total: usize, chunk: usize) {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    carrier
        .send(&connect_named(1, "127.0.0.1", Some([127, 0, 0, 1]), origin))
        .await;
    let _ = ip;
    let payload = vec![0x5a; chunk];
    let mut sent = 0;
    while sent < total {
        carrier.send(&data(1, &payload)).await;
        sent += chunk;
    }
}

/// The process-wide number is the one a session without a class gets, and a
/// session that spends it ends on the wire's own error rather than a timeout.
#[tokio::test]
async fn a_session_spends_its_byte_quota_and_the_carrier_is_throttled_not_dropped() {
    let relay = start(cfg(4096)).await;
    let origin = echo().await;
    let mut carrier = Carrier::open(relay.addr).await;
    carrier.hello(&[], &caps(false)).await;
    connect_and_flood(&mut carrier, origin, 8192, 1024).await;

    let frames = carrier.read_until(frame::ERROR).await;
    let error = frames
        .iter()
        .find(|f| f.kind == frame::ERROR)
        .unwrap_or_else(|| panic!("no ERROR after the quota: {frames:?}"));
    assert_eq!(
        error.code(),
        code::THROTTLED,
        "the wire's own throttle code"
    );
    assert!(
        reason_of(error).contains("session quota exceeded"),
        "the reason names the quota and the retry: {:?}",
        reason_of(error)
    );
}

/// The quota counts what the session carried, once.
///
/// The forward path used to count each byte a second time as it wrote them to
/// the origin, so a class's published `session_bytes` meant half of itself and
/// every rollup reported double. This sends a little over half the limit, waits
/// for the echo that proves those bytes reached the origin (and so were counted
/// there too), and then sends one more frame: with the second count in place the
/// third frame's arrival takes the session past its limit and it is throttled;
/// with one count it is still well inside, and the session carries on.
#[tokio::test]
async fn a_session_s_bytes_are_counted_once_so_its_quota_means_what_it_says() {
    let limit = 64 * 1024;
    let relay = start(cfg(limit)).await;
    let origin = echo().await;
    let mut carrier = Carrier::open(relay.addr).await;
    carrier.hello(&[], &caps(false)).await;

    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = ip;
    carrier
        .send(&connect_named(1, "127.0.0.1", Some([127, 0, 0, 1]), origin))
        .await;
    // 33_000 of a 65_536 limit: past the halfway mark, so a second count of the
    // same bytes crosses it.
    carrier.send(&data(1, &vec![0x5a; 33_000])).await;
    let echoed = carrier.read_until(frame::DATA).await;
    assert!(
        echoed
            .iter()
            .any(|f| f.kind == frame::DATA && f.payload.len() > 1000),
        "the origin never echoed the first frame, so nothing was forwarded: {echoed:?}"
    );

    carrier.send(&data(1, b"one more")).await;
    let frames = carrier
        .read_quiet(std::time::Duration::from_millis(800))
        .await;
    assert!(
        frames.iter().all(|f| f.kind != frame::ERROR),
        "a session just over halfway through its quota was throttled, so its bytes are counted twice: {frames:?}"
    );
    assert!(
        frames.iter().any(|f| f.kind == frame::DATA),
        "the stream is still carrying bytes: {frames:?}"
    );
}

/// A ticket's class supplies the session's number, and it replaces the
/// process-wide default rather than being the smaller of the two: the same 8 KiB
/// that ended the session above is nothing to a `free` session.
#[tokio::test]
async fn a_ticket_s_takes_its_class_s_byte_quota_over_the_process_default() {
    let relay = start(cfg(4096)).await;
    let origin = echo().await;

    // The class's own number, from the table this binary enforces.
    let class = posthouse::config::quota_class("free").expect("the free class");
    assert_eq!(class.session_bytes, 512 * 1024 * 1024);

    let mut carrier = Carrier::open(relay.addr).await;
    let answer = carrier
        .hello_ticket(&[], &ticket(ACCOUNT, "free"), &caps(false))
        .await;
    assert_eq!(
        answer.max_streams, class.streams,
        "the class's streams, admitted by its ticket"
    );

    // The same traffic that ended the anonymous session; the echo proves the
    // stream is alive rather than merely un-refused.
    connect_and_flood(&mut carrier, origin, 32768, 1024).await;
    carrier.send(&data(1, b"still here")).await;
    let frames = carrier
        .read_quiet(std::time::Duration::from_millis(600))
        .await;
    assert!(
        frames.iter().all(|f| f.kind != frame::ERROR),
        "a class's quota is not the process default: {frames:?}"
    );
    assert!(
        frames
            .iter()
            .any(|f| f.kind == frame::DATA && f.stream == 1),
        "the stream carried the bytes back: {frames:?}"
    );
}
