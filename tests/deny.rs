//! §4 of the accounts design (`specs/accounts-and-quotas.md` in the Hollis
//! drive): the deny list, driven over the wire against a real relay.
//!
//! Three things have to be true at once, and each is a test here:
//!
//! - a carrier presenting a valid ticket for a listed account is **refused at
//!   admission**, in the protocol's own words (`ERROR`/`BLOCKED_BY_POLICY`), not
//!   left silent and not turned into the fresh unauthenticated session a bad
//!   ticket gets;
//! - the **file is the trigger**: an edit takes effect on the next `HELLO` with
//!   no restart and no signal, in both directions;
//! - a **session already admitted keeps its streams**. The denial is at
//!   admission, so a suspension ends a session at its ticket's expiry or its
//!   session cap — never by cutting a live carrier, which today would drop its
//!   streams without a `RESET`.
//!
//! Every case is a `HELLO` on a real WebSocket carrier against a relay listening
//! on a port the OS picked, and the origin is a real TCP echo, so "admitted"
//! means bytes went somewhere and came back.

mod support;

use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use support::{caps, start, Carrier};
use wtp::{code, frame};

use posthouse::config::quota_class;
use posthouse::deny::Deny;
use posthouse::policy::PolicyCard;
use posthouse::ticket::Key;
use posthouse::Config;

const KID: &str = "k1";
const KEY: &[u8] = b"posthouse test ticket key, long enough for HMAC";
const ACCOUNT: &str = "acct-aaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER: &str = "acct-bbbbbbbbbbbbbbbbbbbbbbbb";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// The front's half of the ticket format, written here from the spec rather than
/// from `ticket.rs`: what these tests exercise is the format and the admission
/// check, not the verifier's own copy of itself.
fn mint(account: &str, expires: u64) -> String {
    let signed = format!("v1.{KID}.{account}.free.{expires}");
    let mut mac = Hmac::<Sha256>::new_from_slice(KEY).expect("HMAC takes any key length");
    mac.update(signed.as_bytes());
    let tag = mac.finalize().into_bytes();
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut signature = String::new();
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for byte in tag {
        accumulator = (accumulator << 8) | byte as u32;
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            signature.push(ALPHABET[((accumulator >> bits) & 0x3f) as usize] as char);
            accumulator &= (1 << bits) - 1;
        }
    }
    if bits > 0 {
        signature.push(ALPHABET[((accumulator << (6 - bits)) & 0x3f) as usize] as char);
    }
    format!("{signed}.{signature}")
}

fn key_file() -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("posthouse-deny-key-{}-{n}.key", std::process::id()));
    std::fs::write(&path, KEY).expect("write key file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
    }
    path
}

fn deny_file(text: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "posthouse-deny-list-{}-{n}.txt",
        std::process::id()
    ));
    std::fs::write(&path, text).expect("write deny file");
    path
}

/// A relay that verifies tickets and reads a deny list.
fn config(deny: &std::path::Path) -> Config {
    let key = key_file();
    let mut cfg = Config {
        allow_private: true,
        allow_ports: None,
        ..Config::default()
    };
    cfg.tickets
        .push(Key::read(KID, key.to_str().expect("utf-8 path")).expect("a key file"));
    cfg.deny = Some(std::sync::Arc::new(
        Deny::read(deny.to_str().expect("utf-8 path")).expect("a deny file"),
    ));
    cfg
}

/// The reason string an `ERROR` carries: three header bytes, then the rest.
fn reason_of(error: &support::Frame) -> String {
    String::from_utf8_lossy(&error.payload[3..]).to_string()
}

/// One `CONNECT` to the echo origin: stream 1 is open, and nothing has moved on
/// it yet.
async fn open_stream(carrier: &mut Carrier, origin: u16) {
    carrier.send(&support::connect(1, origin)).await;
}

/// One `CONNECT` to the echo origin, one `DATA`, and the echo back: this is the
/// difference between a session that was admitted and a `HELLO` that was
/// answered.
async fn echoes(carrier: &mut Carrier, origin: u16, text: &[u8]) {
    open_stream(carrier, origin).await;
    carries(carrier, text).await;
}

/// Bytes down the stream that is already open, and the echo back — what a live
/// session does when nothing is wrong with it.
async fn carries(carrier: &mut Carrier, text: &[u8]) {
    carrier.send(&support::data(1, text)).await;
    let mut got = Vec::new();
    for _ in 0..8 {
        for frame in carrier.read().await {
            if frame.kind == frame::DATA && frame.stream == 1 {
                got.extend_from_slice(&frame.payload);
            }
        }
        if got.len() >= text.len() {
            break;
        }
    }
    assert_eq!(got, text, "the session carried its bytes and got them back");
}

/// A listed account is refused at admission, and the refusal is the protocol's
/// own `ERROR` — not silence, and not the fresh unauthenticated session a bad
/// ticket gets. The control is in the same test, at the same moment: the other
/// account's carrier is admitted and carries bytes.
#[tokio::test]
async fn a_listed_account_is_refused_and_another_is_admitted_in_the_same_moment() {
    let deny = deny_file(&format!("# suspended\n{OTHER}\n"));
    let cfg = config(&deny);
    let card = PolicyCard::build(&cfg).json().clone();
    assert_eq!(
        card["tickets"]["deny"]["policy"], "file",
        "the card publishes that a deny list is enforced: {card}"
    );
    let relay = start(cfg).await;
    let origin = support::echo().await;

    let at = now();
    let mut listed = Carrier::open(relay.addr).await;
    let frames = listed
        .offer_raw(&mint(OTHER, now() + 600), &caps(false))
        .await;
    let error = frames
        .iter()
        .find(|f| f.kind == frame::ERROR)
        .unwrap_or_else(|| panic!("a listed account gets an ERROR, not a HELLO: {frames:?}"));
    assert_eq!(
        error.code(),
        code::BLOCKED_BY_POLICY,
        "the wire's own policy code"
    );
    assert!(
        reason_of(error).contains("deny list"),
        "the reason names the list: {:?}",
        reason_of(error)
    );

    let mut admitted = Carrier::open(relay.addr).await;
    let reply = admitted
        .hello_ticket(&[], &mint(ACCOUNT, now() + 600), &caps(false))
        .await;
    assert_eq!(
        reply.max_streams,
        quota_class("free").expect("free is a class").streams,
        "the other account's carrier is admitted under its class"
    );
    echoes(
        &mut admitted,
        origin,
        b"the deny list is not a closed relay",
    )
    .await;

    assert_eq!(
        now() - at,
        0,
        "both carriers landed in the same second, so this is one moment and not two"
    );
    assert_eq!(
        relay.shared.sessions.account_carriers(OTHER),
        0,
        "the refused account never reached a session"
    );
    assert_eq!(relay.shared.sessions.account_carriers(ACCOUNT), 1);
    let _ = std::fs::remove_file(deny);
}

/// The file is the trigger, in both directions: an id added after the relay is
/// running is refused on the next `HELLO`, and an id removed is admitted again.
/// No restart, no signal, no new protocol.
#[tokio::test]
async fn the_list_is_re_read_when_the_file_changes() {
    let deny = deny_file("# nothing suspended yet\n");
    let relay = start(config(&deny)).await;
    let origin = support::echo().await;

    // Before: both accounts are admitted.
    for account in [ACCOUNT, OTHER] {
        let mut carrier = Carrier::open(relay.addr).await;
        carrier
            .hello_ticket(&[], &mint(account, now() + 600), &caps(false))
            .await;
        echoes(&mut carrier, origin, b"before").await;
    }

    // Suspend ACCOUNT by writing the list — nothing else happens to the relay.
    std::fs::write(&deny, format!("{ACCOUNT}\n")).expect("write the new list");

    let mut refused = Carrier::open(relay.addr).await;
    let frames = refused
        .offer_raw(&mint(ACCOUNT, now() + 600), &caps(false))
        .await;
    assert!(
        frames
            .iter()
            .any(|f| f.kind == frame::ERROR && f.code() == code::BLOCKED_BY_POLICY),
        "the id written while the relay was running is refused: {frames:?}"
    );
    // The control: the other account is still admitted, in the same minute.
    let mut still = Carrier::open(relay.addr).await;
    still
        .hello_ticket(&[], &mint(OTHER, now() + 600), &caps(false))
        .await;
    echoes(&mut still, origin, b"still").await;

    // Lift it by writing an empty list — again, nothing restarts.
    std::fs::write(&deny, "# lifted\n").expect("write the lifted list");
    let mut lifted = Carrier::open(relay.addr).await;
    lifted
        .hello_ticket(&[], &mint(ACCOUNT, now() + 600), &caps(false))
        .await;
    echoes(&mut lifted, origin, b"lifted").await;
    let _ = std::fs::remove_file(deny);
}

/// A session already admitted is not cut. Listing its account stops the *next*
/// carrier and nothing else: the carried stream keeps working, which is the
/// promise §4 makes and the reason the immediate kill is deliberately unbuilt.
#[tokio::test]
async fn a_live_session_keeps_its_streams_when_its_account_is_listed() {
    let deny = deny_file("# nothing suspended yet\n");
    let relay = start(config(&deny)).await;
    let origin = support::echo().await;

    let mut live = Carrier::open(relay.addr).await;
    live.hello_ticket(&[], &mint(ACCOUNT, now() + 600), &caps(false))
        .await;
    open_stream(&mut live, origin).await;
    carries(&mut live, b"open stream before the suspension").await;

    let listed_at = Instant::now();
    std::fs::write(&deny, format!("{ACCOUNT}\n")).expect("write the new list");

    // The next carrier for the same account, with a ticket that is still valid,
    // is refused.
    let mut next = Carrier::open(relay.addr).await;
    let frames = next
        .offer_raw(&mint(ACCOUNT, now() + 600), &caps(false))
        .await;
    assert!(
        frames
            .iter()
            .any(|f| f.kind == frame::ERROR && f.code() == code::BLOCKED_BY_POLICY),
        "a new carrier is refused: {frames:?}"
    );

    // The live one is untouched: the same stream still carries both ways.
    carries(&mut live, b"the same stream, after the suspension").await;
    assert!(
        listed_at.elapsed() < std::time::Duration::from_secs(60),
        "the stream above ran inside the same minute the account was listed"
    );
    assert_eq!(
        relay.shared.sessions.account_carriers(ACCOUNT),
        1,
        "the admitted carrier is still counted, not fenced"
    );
    let _ = std::fs::remove_file(deny);
}

/// A relay with no `--deny-file` admits every ticket it can verify: the flag is
/// the mechanism, and its absence is not a list that happens to be empty.
#[tokio::test]
async fn a_relay_with_no_list_admits_a_ticket_it_can_verify() {
    let key = key_file();
    let mut cfg = Config {
        allow_private: true,
        allow_ports: None,
        ..Config::default()
    };
    cfg.tickets
        .push(Key::read(KID, key.to_str().expect("utf-8 path")).expect("a key file"));
    let card = PolicyCard::build(&cfg).json().clone();
    assert_eq!(
        card["tickets"]["deny"]["policy"], "off",
        "the control for the card above: no list is published as off"
    );
    assert_eq!(card["tickets"]["deny"]["source"], "default");
    let relay = start(cfg).await;
    let origin = support::echo().await;
    let mut carrier = Carrier::open(relay.addr).await;
    carrier
        .hello_ticket(&[], &mint(OTHER, now() + 600), &caps(false))
        .await;
    echoes(&mut carrier, origin, b"no list, nothing denied").await;
}
