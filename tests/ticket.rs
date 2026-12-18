//! The signed account ticket (accounts-and-quotas.md §1), driven over the wire.
//!
//! The relay mints nothing: a ticket is made by the front, and these tests mint
//! one the way the front does — HMAC-SHA256 over the fields before the
//! signature, base64url, unpadded — rather than with any code from `ticket.rs`,
//! so what is checked is the format and not a copy of the verifier.
//!
//! Every case here is a `HELLO` on a real carrier against a real relay. What a
//! refusal looks like is the point: a ticket that does not verify is not an
//! error, it is the fresh unauthenticated session a bad session token gets, and
//! the only way to see that on the wire is to watch what the session is allowed
//! to do afterwards.
//!
//! Nothing in this file compiles against the parent commit — the mechanism is
//! absent there — so the gate red on the parent is a build failure. Each
//! assertion below would also fail against a build that verified nothing: a
//! class's stream number, the per-account counter and the refusal of the third
//! carrier are all observed on the wire, not inferred from a flag.

mod support;

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use support::{caps, start, Carrier};
use wtp::frame;

use posthouse::config::quota_class;
use posthouse::policy::PolicyCard;
use posthouse::ticket::Key;
use posthouse::Config;

const KID: &str = "k1";
const KEY: &[u8] = b"posthouse test ticket key, long enough for HMAC";
const ACCOUNT: &str = "acct-aaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER: &str = "acct-bbbbbbbbbbbbbbbbbbbbbbbb";

/// The front's half of the format, written here from the spec:
/// `v1.<kid>.<account>.<class>.<exp>.<base64url(hmac_sha256(key, fields))>`.
fn mint(kid: &str, secret: &[u8], account: &str, class: &str, expires: u64) -> String {
    let signed = format!("v1.{kid}.{account}.{class}.{expires}");
    format!("{signed}.{}", sign(secret, &signed))
}

fn sign(secret: &[u8], signed: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC takes any key length");
    mac.update(signed.as_bytes());
    let tag = mac.finalize().into_bytes();
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for byte in tag {
        accumulator = (accumulator << 8) | byte as u32;
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            out.push(ALPHABET[((accumulator >> bits) & 0x3f) as usize] as char);
            accumulator &= (1 << bits) - 1;
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((accumulator << (6 - bits)) & 0x3f) as usize] as char);
    }
    out
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// One key file on disk, mode 0600 where the platform has modes.
fn key_file(secret: &[u8]) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("posthouse-ticket-{}-{n}.key", std::process::id()));
    std::fs::write(&path, secret).expect("write key file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
    }
    path
}

/// A relay that verifies tickets, and the config it was started with so the
/// card can be read without a second process.
fn ticket_config(path: &Path) -> Config {
    let mut cfg = Config {
        allow_private: true,
        allow_ports: None,
        ..Config::default()
    };
    cfg.tickets
        .push(Key::read(KID, path.to_str().expect("utf-8 path")).expect("a key file"));
    cfg
}

fn stream_ceiling() -> u32 {
    quota_class("free")
        .expect("free is a class this build knows")
        .streams
}

/// A carrier that presented a ticket at the echo origin and read the echo back:
/// the proof that this session is a working session, not merely a HELLO.
async fn echoes(carrier: &mut Carrier, port: u16) {
    carrier.send(&support::connect(1, port)).await;
    carrier
        .send(&support::data(1, b"hello through the relay"))
        .await;
    let mut got = Vec::new();
    for _ in 0..8 {
        for frame in carrier.read().await {
            if frame.kind == frame::DATA && frame.stream == 1 {
                got.extend_from_slice(&frame.payload);
            }
        }
        if got.len() >= 23 {
            break;
        }
    }
    assert_eq!(
        got, b"hello through the relay",
        "a ticket-bound session carries bytes"
    );
}

/// §1: a ticket the front minted is accepted, and the session it admits carries
/// the account and the class. The class's stream number arrives on the wire (a
/// class that never reached the session could not change what the carrier
/// enforces), the per-account counter names the account, and the card publishes
/// both — a card that reports what this binary does.
#[tokio::test]
async fn a_valid_ticket_binds_the_session_to_its_account_and_class() {
    let path = key_file(KEY);
    let cfg = ticket_config(&path);
    let card = PolicyCard::build(&cfg).json().clone();
    let relay = start(cfg).await;
    let port = support::echo().await;

    assert_eq!(card["tickets"]["verify"], "on", "{card}");
    assert_eq!(card["tickets"]["keys"], serde_json::json!([KID]));
    let class = &card["tickets"]["classes"]["free"];
    assert_eq!(
        class["streams_per_carrier"],
        serde_json::json!(stream_ceiling()),
        "the card publishes the class's stream number"
    );
    assert_eq!(
        class["carriers_per_account"],
        serde_json::json!(quota_class("free").unwrap().carriers),
        "the card publishes the class's carrier number"
    );

    let mut a = Carrier::open(relay.addr).await;
    let reply = a
        .hello_ticket(
            &[],
            &mint(KID, KEY, ACCOUNT, "free", now() + 600),
            &caps(false),
        )
        .await;
    assert_eq!(
        reply.max_streams,
        stream_ceiling(),
        "the class's stream number is what the carrier announced"
    );
    assert_eq!(
        relay.shared.sessions.account_carriers(ACCOUNT),
        1,
        "the session was counted against its account"
    );
    echoes(&mut a, port).await;

    // The control for the number above: a peer with no ticket gets the relay's
    // own ceiling, so the 8 came from the class and not from the config.
    let mut stranger = Carrier::open(relay.addr).await;
    let plain = stranger.hello(&[], &caps(false)).await;
    assert_eq!(
        plain.max_streams,
        Config::default().max_streams,
        "an unauthenticated carrier is not clamped by a class"
    );
    assert_eq!(relay.shared.sessions.account_carriers(ACCOUNT), 1);
}

/// §1: the signature decides, not the shape. One field edited leaves a ticket
/// that parses, has a signature of the right length, and is refused — and
/// "refused" is a fresh unauthenticated session, not an error.
#[tokio::test]
async fn a_ticket_with_one_field_edited_is_an_unauthenticated_session() {
    let path = key_file(KEY);
    let relay = start(ticket_config(&path)).await;
    let expires = now() + 600;
    let good = mint(KID, KEY, ACCOUNT, "free", expires);
    let (signed, signature) = good.rsplit_once('.').expect("a signature");

    let edits = [
        // another account, which is the one an attacker wants
        signed.replace(ACCOUNT, OTHER),
        // another class, which is the one that would buy more
        signed.replace(".free.", ".paid."),
        // a later expiry
        signed.replace(&expires.to_string(), &(expires + 6_000).to_string()),
    ];
    for signed in edits {
        let ticket = format!("{signed}.{signature}");
        let mut a = Carrier::open(relay.addr).await;
        let reply = a.hello_ticket(&[], &ticket, &caps(false)).await;
        assert_eq!(
            reply.max_streams,
            Config::default().max_streams,
            "{ticket} was admitted as an account"
        );
        assert!(
            !reply.session.is_empty(),
            "a refusal is still a session, not an error"
        );
    }
    // The control that keeps this test honest: the same relay, the same key,
    // the unedited ticket — admitted. A relay that ignored every ticket would
    // pass every assertion above and fail this one.
    let mut accepted = Carrier::open(relay.addr).await;
    let reply = accepted.hello_ticket(&[], &good, &caps(false)).await;
    assert_eq!(
        reply.max_streams,
        stream_ceiling(),
        "an unedited ticket is still admitted"
    );
    assert_eq!(relay.shared.sessions.account_carriers(ACCOUNT), 1);
    assert_eq!(relay.shared.sessions.account_carriers(OTHER), 0);
}

fn signed_for(account: &str, expires: u64) -> String {
    let signed = format!("v1.{KID}.{account}.free.{expires}");
    format!("{signed}.{}", sign(KEY, &signed))
}

/// §1: expiry, the key's identity and the key's bytes are three ways to fail and
/// one way to be refused.
#[tokio::test]
async fn an_expired_an_unknown_kid_and_a_foreign_key_are_all_strangers() {
    let path = key_file(KEY);
    let relay = start(ticket_config(&path)).await;
    let tickets = [
        mint(KID, KEY, ACCOUNT, "free", now() - 1),
        mint("k9", KEY, ACCOUNT, "free", now() + 600),
        mint(
            KID,
            b"a different key, also long enough for HMAC",
            ACCOUNT,
            "free",
            now() + 600,
        ),
    ];
    for ticket in tickets {
        let mut a = Carrier::open(relay.addr).await;
        let reply = a.hello_ticket(&[], &ticket, &caps(false)).await;
        assert_eq!(
            reply.max_streams,
            Config::default().max_streams,
            "{ticket} was admitted as an account"
        );
    }
    assert_eq!(
        relay.shared.sessions.account_carriers(ACCOUNT),
        0,
        "no refusal counted a carrier"
    );

    // The positive control: the same account, the key this relay holds, an
    // expiry in the future — admitted, so the four refusals above were refusals
    // and not a relay that admits nobody.
    let mut good = Carrier::open(relay.addr).await;
    let reply = good
        .hello_ticket(&[], &signed_for(ACCOUNT, now() + 600), &caps(false))
        .await;
    assert_eq!(reply.max_streams, stream_ceiling());
    assert_eq!(relay.shared.sessions.account_carriers(ACCOUNT), 1);
}

/// §1, the compatibility half: a peer that sends nothing in the `token` field
/// behaves exactly as it did before accounts existed, on a relay that verifies
/// tickets. That is the whole reason the ticket rides an existing slot.
#[tokio::test]
async fn a_peer_that_sends_no_ticket_behaves_exactly_as_before() {
    let path = key_file(KEY);
    let relay = start(ticket_config(&path)).await;
    let port = support::echo().await;

    let mut a = Carrier::open(relay.addr).await;
    let reply = a.hello(&[], &caps(false)).await;
    assert_eq!(reply.version, 2);
    assert_eq!(reply.max_streams, Config::default().max_streams);
    assert!(
        !reply.session.is_empty(),
        "a tokenless peer still gets a session token where session-resume is advertised"
    );
    echoes(&mut a, port).await;
    assert_eq!(relay.shared.sessions.account_carriers(ACCOUNT), 0);
    assert_eq!(relay.shared.sessions.len(), 1);
}

/// §1, §3: the carrier cap is per account. Three carriers from three different
/// addresses under the same account are the class's number plus one, and the
/// third is refused — which no per-address counter can do, because each of those
/// addresses holds one carrier and the per-address cap is 32.
#[tokio::test]
async fn the_per_account_carrier_cap_counts_an_account_across_addresses() {
    let path = key_file(KEY);
    let cfg = ticket_config(&path);
    let cap = quota_class("free").expect("free").carriers;
    // The addresses this test needs, and the proof they are not the cap: the
    // per-address limit is far above one carrier each.
    assert!(cfg.max_connections_per_ip > 1);
    let relay = start(cfg).await;

    let mut held = Vec::new();
    for n in 0..cap {
        let address = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1 + n as u8));
        let mut carrier = Carrier::open_from(relay.addr, address).await;
        let reply = carrier
            .hello_ticket(
                &[],
                &mint(KID, KEY, ACCOUNT, "free", now() + 600),
                &caps(false),
            )
            .await;
        assert_eq!(
            reply.max_streams,
            stream_ceiling(),
            "carrier {n} from {address} was admitted under the class"
        );
        held.push(carrier);
    }
    assert_eq!(relay.shared.sessions.account_carriers(ACCOUNT), cap);

    // One more, from a fourth address, with the same account: refused.
    let mut extra = Carrier::open_from(relay.addr, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9))).await;
    let frames = extra
        .offer_raw(&mint(KID, KEY, ACCOUNT, "free", now() + 600), &caps(false))
        .await;
    let error = frames
        .iter()
        .find(|frame| frame.kind == frame::ERROR)
        .unwrap_or_else(|| panic!("the {cap}th carrier was admitted: {frames:?}"));
    assert_eq!(
        error.code(),
        wtp::code::THROTTLED,
        "the refusal is the quota's, not a protocol fault"
    );
    assert_eq!(relay.shared.sessions.account_carriers(ACCOUNT), cap);

    // The control: a different account is not affected by the first one's cap,
    // so the number above is a per-account count and not a ceiling on the relay.
    let mut other = Carrier::open_from(relay.addr, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10))).await;
    let reply = other
        .hello_ticket(
            &[],
            &mint(KID, KEY, OTHER, "free", now() + 600),
            &caps(false),
        )
        .await;
    assert_eq!(reply.max_streams, stream_ceiling());
    assert_eq!(relay.shared.sessions.account_carriers(OTHER), 1);

    // A carrier that leaves gives its slot back: the count is live carriers, not
    // a lifetime total, and a client can reconnect after closing a tab.
    held.pop();
    let deadline = Instant::now() + Duration::from_secs(5);
    while relay.shared.sessions.account_carriers(ACCOUNT) == cap {
        assert!(Instant::now() < deadline, "a closed carrier kept its slot");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(relay.shared.sessions.account_carriers(ACCOUNT), cap - 1);
}

/// §1: the key file is the deployment's minting secret, and a file another
/// account can read is refused at startup rather than used.
#[cfg(unix)]
#[test]
fn a_ticket_key_readable_by_another_account_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let path = key_file(KEY);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let error = Key::read(KID, path.to_str().expect("utf-8 path")).unwrap_err();
    assert!(error.contains("chmod 600"), "{error}");
}

/// §1: the front and the relay sign the same bytes. The string below is minted
/// by `test/ticket.test.mjs` in getwtp/demo-proxy from the same key and fields;
/// if either side's encoding moves, one of the two vectors fails.
#[test]
fn the_front_and_the_relay_agree_on_the_bytes() {
    const VECTOR: &str = "v1.k1.acct-1.free.1700000600.IU0Y0wHP61hfdF0qEOFGKS-sdaF02B_LP2uluSN9wXI";
    assert_eq!(
        mint(
            "k1",
            b"a shared test vector key, 32 bytes!",
            "acct-1",
            "free",
            1_700_000_600
        ),
        VECTOR
    );
}
