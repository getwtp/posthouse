//! The signed 60 s rollup, end to end: a real carrier carries real bytes and the
//! front this relay posts to is a socket the test owns.
//!
//! What is asserted is the front's side of the contract — the exact bytes on the
//! wire, the signature over them recomputed here with `hmac` rather than with
//! `usage.rs`'s signer, and the counters the traffic should have produced. The
//! refusals are the other half: a front that is down must cost a retry and a log
//! line, never a refused carrier, and the queue that holds windows while it is
//! down must have a bound.

mod support;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use support::{caps, connect_named, data, echo, start, Carrier};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use posthouse::config::Config;
use posthouse::ticket::Key;
use posthouse::usage::{self, Meter, Target};

const KID: &str = "k1";
const KEY: &[u8] = b"posthouse test ticket key, long enough for HMAC";
const ACCOUNT: &str = "acct-dddddddddddddddddddddddd";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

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
        "posthouse-usage-{}-{}.key",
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

/// A front: every POST it receives, answered with `status`. The status can be
/// changed mid-test, which is how "down, then up" is one server.
#[derive(Clone)]
struct Front {
    url: String,
    posts: Arc<Mutex<Vec<(String, String)>>>,
    status: Arc<AtomicUsize>,
}

async fn front(status: usize) -> Front {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind front");
    let port = listener.local_addr().expect("front address").port();
    let posts = Arc::new(Mutex::new(Vec::new()));
    let answer = Arc::new(AtomicUsize::new(status));
    let sink = Arc::clone(&posts);
    let statuses = Arc::clone(&answer);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let sink = Arc::clone(&sink);
            let statuses = Arc::clone(&statuses);
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut chunk = [0u8; 1024];
                // Head, then the body the header declared.
                let body_start = loop {
                    let Ok(read) = socket.read(&mut chunk).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    request.extend_from_slice(&chunk[..read]);
                    if let Some(index) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        break index + 4;
                    }
                };
                let head = String::from_utf8_lossy(&request[..body_start]).to_string();
                let length: usize = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse().ok())?
                    })
                    .unwrap_or(0);
                while request.len() < body_start + length {
                    let Ok(read) = socket.read(&mut chunk).await else {
                        return;
                    };
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&chunk[..read]);
                }
                let body = String::from_utf8_lossy(&request[body_start..]).to_string();
                sink.lock().expect("posts").push((head, body));
                let status = statuses.load(Ordering::Relaxed);
                let _ = socket
                    .write_all(
                        format!(
                            "HTTP/1.1 {status} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    Front {
        url: format!("http://127.0.0.1:{port}/api/usage"),
        posts,
        status: answer,
    }
}

/// The signature the *front* computes: `v1.<kid>.<b64url(hmac(key,
/// "rollup.v1.<kid>." + body))>`, from the bytes on the wire.
fn verify(head: &str, body: &str) -> Result<(), String> {
    let signature = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("x-wayfarer-signature")
                .then(|| value.trim().to_string())
        })
        .ok_or("no x-wayfarer-signature header")?;
    let mut fields = signature.split('.');
    let (version, kid, tag) = (fields.next(), fields.next(), fields.next());
    if (version, kid) != (Some("v1"), Some(KID)) {
        return Err(format!("signature shape: {signature}"));
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(KEY).expect("MAC");
    mac.update(format!("rollup.v1.{KID}.{body}").as_bytes());
    let expected = posthouse::ticket::b64url_encode(&mac.finalize().into_bytes());
    if Some(expected.as_str()) != tag {
        return Err(format!("signature is {tag:?}, expected {expected:?}"));
    }
    Ok(())
}

fn json_u64(body: &str, key: &str) -> u64 {
    let needle = format!("\"{key}\":");
    let rest = &body[body
        .find(&needle)
        .unwrap_or_else(|| panic!("no {key} in {body}"))
        + needle.len()..];
    rest.chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap_or_else(|_| panic!("{key} is not a number in {body}"))
}

/// A relay with the meter wired to `target`, and a ticket so the session has an
/// account to count against.
async fn relay(target: Target, interval: Duration) -> (support::Relay, Arc<Meter>) {
    let meter = Arc::new(Meter::new());
    let mut cfg = Config {
        allow_private: true,
        allow_ports: None,
        usage: Some(Arc::clone(&meter)),
        usage_url: Some("http://127.0.0.1/".to_string()),
        ..Config::default()
    };
    let path = key_file();
    cfg.tickets
        .push(Key::read(KID, path.to_str().expect("path")).expect("key"));
    let relay = start(cfg).await;
    tokio::spawn(usage::report(Arc::clone(&meter), target, interval));
    (relay, meter)
}

/// Carries `bytes` through a real stream to a real echo origin on a ticketed
/// session, which is what the counters are supposed to see.
async fn carry(relay: &support::Relay, origin: u16, bytes: usize) {
    let mut carrier = Carrier::open(relay.addr).await;
    carrier
        .hello_ticket(&[], &ticket(ACCOUNT, "free"), &caps(false))
        .await;
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = ip;
    carrier
        .send(&connect_named(1, "127.0.0.1", Some([127, 0, 0, 1]), origin))
        .await;
    let payload = vec![0x7e; 1024];
    for _ in 0..(bytes / payload.len()).max(1) {
        carrier.send(&data(1, &payload)).await;
    }
    // Wait for the echo, so the bytes are counted in both directions before the
    // window closes.
    let _ = carrier.read_quiet(Duration::from_millis(300)).await;
}

async fn wait_for(front: &Front, count: usize, within: Duration) -> Vec<(String, String)> {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        let posts = front.posts.lock().expect("posts").clone();
        if posts.len() >= count || tokio::time::Instant::now() > deadline {
            return posts;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn a_window_of_real_traffic_arrives_signed_and_counted() {
    let front = front(200).await;
    let target = Target::parse(&front.url, KID, KEY.to_vec()).expect("target");
    let (relay, meter) = relay(target, Duration::from_millis(150)).await;
    let origin = echo().await;

    carry(&relay, origin, 4096).await;
    let posts = wait_for(&front, 1, Duration::from_secs(5)).await;
    assert!(!posts.is_empty(), "no rollup arrived within five seconds");
    let (head, body) = &posts[0];
    verify(head, body).expect("the front's own signature formula");

    assert!(
        body.contains(&format!("\"account_id\":\"{ACCOUNT}\"")),
        "{body}"
    );
    assert!(json_u64(body, "bytes_in") >= 4096, "bytes_in: {body}");
    assert!(json_u64(body, "bytes_out") >= 4096, "bytes_out: {body}");
    assert_eq!(json_u64(body, "connects"), 1, "{body}");
    let start = json_u64(body, "window_start");
    let end = json_u64(body, "window_end");
    assert!(
        end > start && end - start <= 5,
        "a window, not a day: {start}..{end}"
    );

    // The counters moved out of the process: nothing is left to double-count in
    // the next window.
    assert_eq!(
        meter.drain(0, 1).len(),
        0,
        "the window was drained by the reporter"
    );
}

#[tokio::test]
async fn a_front_that_is_down_costs_a_retry_and_never_a_refused_carrier() {
    let front = front(500).await;
    let target = Target::parse(&front.url, KID, KEY.to_vec()).expect("target");
    let (relay, _meter) = relay(target, Duration::from_millis(120)).await;
    let origin = echo().await;

    // The front is refusing every post, and the carrier is served anyway: the
    // echo comes back, which is the whole point of "admission never waits".
    carry(&relay, origin, 2048).await;
    let failing = wait_for(&front, 1, Duration::from_secs(3)).await;
    assert!(!failing.is_empty(), "the reporter did not try at all");

    // And a second carrier is still admitted and still carries bytes while the
    // front is failing.
    let mut carrier = Carrier::open(relay.addr).await;
    carrier
        .hello_ticket(&[], &ticket(ACCOUNT, "free"), &caps(false))
        .await;
    carrier
        .send(&connect_named(3, "127.0.0.1", Some([127, 0, 0, 1]), origin))
        .await;
    carrier.send(&data(3, b"alive")).await;
    let frames = carrier.read_quiet(Duration::from_secs(2)).await;
    assert!(
        frames.iter().any(|f| f.kind == wtp::frame::DATA),
        "the relay served a carrier while the front refused its rollup: {frames:?}"
    );

    // Backoff: with a 120 ms window and a failing front, the attempts are spaced,
    // not one per window for the whole test.
    let before = front.posts.lock().expect("posts").len();
    tokio::time::sleep(Duration::from_millis(900)).await;
    let after = front.posts.lock().expect("posts").len();
    assert!(
        after - before <= 3,
        "retries were not backed off: {} attempts in 900 ms",
        after - before
    );

    // The front comes back and the held window lands, signed, without a restart.
    front.status.store(200, Ordering::Relaxed);
    let posted = wait_for(&front, before + 1, Duration::from_secs(8)).await;
    assert!(
        posted.len() > before,
        "the queued window was never posted after the front recovered"
    );
    let (head, body) = posted.last().expect("a post");
    verify(head, body).expect("the front's own signature formula");
}
