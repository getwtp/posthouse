//! The destination-name policy (draft 02 §6.3, §13): which hosts a `CONNECT`
//! may ask for, judged before anything is resolved or dialled.
//!
//! Every refusal here is asserted through the wire — the `RESET` code, the
//! `reason` that names the list, and the session still answering `PING` — and
//! every admission is asserted by bytes coming back from a real origin, so a
//! test cannot pass because the relay stopped serving altogether.

mod support;

use posthouse::config::Config;
use posthouse::host::{self, HostPolicy, Refusal};
use support::{caps, connect_named, data, ping, start, Carrier, Frame};
use wtp::frame;

/// An echo origin the admitted cases dial through the `ip` option, so no test
/// depends on a resolver.
fn entries(list: &[&str]) -> Vec<String> {
    list.iter().map(|entry| entry.to_string()).collect()
}

fn cfg(allow: &[&str], deny: &[&str]) -> Config {
    Config {
        allow_private: true,
        allow_ports: None,
        hosts: HostPolicy::new(&entries(allow), &entries(deny)).expect("policy"),
        ..Config::default()
    }
}

/// The `reason` on a `RESET`: a one-byte length and the text (draft 01 §4.4).
fn reason_of(frame: &Frame) -> String {
    let len = frame.payload.get(2).copied().unwrap_or(0) as usize;
    let end = 3 + len;
    String::from_utf8_lossy(&frame.payload[3..end.min(frame.payload.len())]).to_string()
}

/// Opens a carrier with no stream-resume, so §7.1 asks nothing before a
/// `CONNECT` and this file is about the name policy alone.
async fn carrier(cfg: Config) -> (support::Relay, Carrier) {
    let relay = start(cfg).await;
    let mut carrier = Carrier::open(relay.addr).await;
    carrier.hello(&[], &caps(false)).await;
    (relay, carrier)
}

/// A `CONNECT` the policy refuses: the code and the reason that names the list,
/// on a session that still answers `PING` afterwards.
async fn refused(cfg: Config, host: &str, ip: Option<[u8; 4]>, port: u16) -> (u16, String) {
    let (_relay, mut carrier) = carrier(cfg).await;
    carrier.send(&connect_named(1, host, ip, port)).await;
    let frames = carrier.read_until(frame::RESET).await;
    let reset = frames
        .iter()
        .find(|f| f.kind == frame::RESET && f.stream == 1)
        .unwrap_or_else(|| panic!("no RESET for {host}: {frames:?}"));
    let (code, reason) = (reset.code(), reason_of(reset));
    // §6.4: a refusal is one stream and never the session.
    carrier.send(&ping(b"alive")).await;
    let after = carrier.read_until(frame::PONG).await;
    assert!(
        after.iter().any(|f| f.kind == frame::PONG),
        "the session survives a refusal: {after:?}"
    );
    (code, reason)
}

/// A `CONNECT` the policy admits, proved by an echo: the name is what the
/// policy judged and the `ip` option is what the relay dialled (§6.2).
async fn admitted(cfg: Config, host: &str, port: u16) {
    let (_relay, mut carrier) = carrier(cfg).await;
    carrier
        .send(&connect_named(1, host, Some([127, 0, 0, 1]), port))
        .await;
    carrier.send(&data(1, b"through")).await;
    let frames = carrier.read_until(frame::DATA).await;
    let echo = frames
        .iter()
        .find(|f| f.kind == frame::DATA && f.stream == 1)
        .unwrap_or_else(|| panic!("{host} was refused instead of dialled: {frames:?}"));
    assert_eq!(echo.payload, b"through");
}

/// A suffix match is on a label boundary: the entry admits its own domain and
/// what sits under it, never a name that merely ends with the same letters.
#[tokio::test]
async fn a_suffix_entry_admits_its_own_domain_and_nothing_that_merely_ends_with_it() {
    let port = support::echo().await;
    admitted(cfg(&["example.com"], &[]), "sub.example.com", port).await;

    let (code, reason) = refused(
        cfg(&["example.com"], &[]),
        "notexample.com",
        Some([127, 0, 0, 1]),
        port,
    )
    .await;
    assert_eq!(code, wtp::code::BLOCKED_BY_POLICY);
    assert_eq!(reason, "host not in allow-hosts");
}

/// The `ip` option chooses the address of a name the policy admitted; it is not
/// a destination of its own, so it cannot carry a refused name to a real host.
#[tokio::test]
async fn an_ip_option_cannot_carry_a_name_the_policy_refused() {
    let port = support::echo().await;
    let (code, reason) = refused(
        cfg(&["example.invalid"], &[]),
        "evil.example",
        Some([127, 0, 0, 1]),
        port,
    )
    .await;
    assert_eq!(code, wtp::code::BLOCKED_BY_POLICY);
    assert_eq!(reason, "host not in allow-hosts");
}

/// Case is folded and one trailing dot is tolerated, on either side: an entry
/// saved as `Example.INValid.` matches a request for `SUB.example.invalid`.
#[tokio::test]
async fn case_and_one_trailing_dot_do_not_change_the_match() {
    let port = support::echo().await;
    admitted(cfg(&["Example.INValid."], &[]), "sub.example.invalid", port).await;
    admitted(cfg(&["example.invalid"], &[]), "Sub.Example.INVALID.", port).await;
}

/// A blocked destination is never reachable by also being allowed.
#[tokio::test]
async fn the_denylist_wins_over_the_allowlist() {
    let port = support::echo().await;
    let both = cfg(&["example.invalid"], &["secret.example.invalid"]);
    let (code, reason) = refused(both, "secret.example.invalid", Some([127, 0, 0, 1]), port).await;
    assert_eq!(code, wtp::code::BLOCKED_BY_POLICY);
    assert_eq!(reason, "blocked by deny-hosts");

    admitted(
        cfg(&["example.invalid"], &["secret.example.invalid"]),
        "other.example.invalid",
        port,
    )
    .await;
}

/// `*.example.invalid` is the subdomains and not the apex, so an operator who
/// wants the apex as well writes both entries.
#[tokio::test]
async fn a_wildcard_entry_admits_subdomains_and_not_the_apex() {
    let port = support::echo().await;
    admitted(cfg(&["*.example.invalid"], &[]), "a.example.invalid", port).await;
    let (code, reason) = refused(
        cfg(&["*.example.invalid"], &[]),
        "example.invalid",
        Some([127, 0, 0, 1]),
        port,
    )
    .await;
    assert_eq!(code, wtp::code::BLOCKED_BY_POLICY);
    assert_eq!(reason, "host not in allow-hosts");
}

/// The name policy is not a substitute for the port policy: an admitted name
/// still has to name a port this relay dials.
#[tokio::test]
async fn an_admitted_name_still_has_to_pass_the_port_policy() {
    let port = support::echo().await;
    let mut config = cfg(&["example.invalid"], &[]);
    config.allow_ports = Some(vec![443]);
    let (code, reason) = refused(config, "sub.example.invalid", Some([127, 0, 0, 1]), port).await;
    assert_eq!(code, wtp::code::BLOCKED_BY_POLICY);
    assert!(
        reason.starts_with("port "),
        "the refusal is the port's, not the name's: {reason}"
    );
}

/// An allowlist admits the names it matches and nothing else, so a destination
/// with no name to match is refused rather than let through.
#[tokio::test]
async fn an_address_literal_is_refused_when_an_allowlist_is_set() {
    let port = support::echo().await;
    let (code, reason) = refused(
        cfg(&["example.invalid"], &[]),
        "127.0.0.1",
        Some([127, 0, 0, 1]),
        port,
    )
    .await;
    assert_eq!(code, wtp::code::BLOCKED_BY_POLICY);
    assert_eq!(reason, "host not in allow-hosts");
}

/// The empty allowlist is today's relay, unchanged: any public host on an
/// allowed port.
#[tokio::test]
async fn with_no_allowlist_the_relay_carries_any_public_host_as_before() {
    let port = support::echo().await;
    admitted(cfg(&[], &[]), "anything.example", port).await;
}

/// A denylist stands on its own: an operator can block names without closing
/// the relay to every other one.
#[tokio::test]
async fn a_denylist_alone_refuses_its_names_on_an_open_relay() {
    let port = support::echo().await;
    let (code, reason) = refused(
        cfg(&[], &["example.invalid"]),
        "secret.example.invalid",
        Some([127, 0, 0, 1]),
        port,
    )
    .await;
    assert_eq!(code, wtp::code::BLOCKED_BY_POLICY);
    assert_eq!(reason, "blocked by deny-hosts");

    admitted(cfg(&[], &["example.invalid"]), "other.example", port).await;
}

/// A policy the relay cannot honour stops it instead of being skipped: a typo
/// must not start a relay with a list wider than the operator wrote.
#[test]
fn a_policy_that_cannot_be_read_never_starts_a_relay_with_a_narrower_one() {
    for bad in [
        "",
        "  ",
        "*",
        "*.*",
        "example.*.com",
        "1.2.3.4",
        "::1",
        "a b",
        "..",
        ".",
        "exämple.com",
    ] {
        let allow = HostPolicy::new(&entries(&[bad]), &[]);
        let deny = HostPolicy::new(&[], &entries(&[bad]));
        assert!(
            allow.is_err(),
            "--allow-hosts={bad:?} must not be read as an allowlist"
        );
        assert!(
            deny.is_err(),
            "--deny-hosts={bad:?} must not be read as a denylist"
        );
    }
}

/// A list written with commas or with line breaks is the same list.
#[test]
fn a_list_is_split_on_commas_or_whitespace() {
    let split = host::split_list("a.example,b.example\nc.example  # comment\n\nd.example");
    assert_eq!(split, ["a.example", "b.example", "c.example", "d.example"]);
}

/// The log line is built from the client's bytes, so a name carrying a newline
/// must not become a second line: this is the redaction rule the rest of the
/// relay follows — the destination is recorded, nothing it forwards is.
#[test]
fn a_hostile_name_cannot_forge_a_log_line() {
    let line = host::refusal_line(
        "evil.example\nposthouse listening on 0.0.0.0:443",
        443,
        Refusal::NotAllowed,
    );
    assert_eq!(line.lines().count(), 1, "{line}");
    assert!(line.starts_with("posthouse refused host=\"evil.example\\u{a}posthouse"));
    assert!(line.ends_with("port=443 policy=allow-hosts"), "{line}");

    let long = host::refusal_line(&"a".repeat(1000), 80, Refusal::Denied);
    assert!(
        long.len() < 200,
        "a client cannot make the log line unbounded: {long}"
    );
    assert!(long.contains("policy=deny-hosts"));
}
