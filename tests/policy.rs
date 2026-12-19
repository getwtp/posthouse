// The policy card (draft 02 §13; docs/design/009-policy-card.md in getwtp/wayfarer):
// the schema, the unset/off distinction, the endpoint, a bind failure that stops
// the relay, and the flag/file precedence in both orders.
//
// The card is a promise a stranger can check, so these tests read it the way a
// stranger does: over HTTP, from a process that was started with a configuration.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use posthouse::config::Config;
use posthouse::policy::{Declaration, PolicyCard};
use serde_json::{json, Value};

fn keys(value: &Value, expected: &[&str], where_: &str) {
    let mut actual: Vec<&str> = value
        .as_object()
        .unwrap_or_else(|| panic!("{where_} is an object"))
        .keys()
        .map(String::as_str)
        .collect();
    actual.sort_unstable();
    let mut expected = expected.to_vec();
    expected.sort_unstable();
    assert_eq!(actual, expected, "{where_} has the documented members");
}

fn assert_source(entry: &Value, where_: &str) {
    let source = entry["source"].as_str().unwrap();
    assert!(
        source == "default" || source == "configured",
        "{where_}.source is default or configured"
    );
}

fn assert_number(entry: &Value, where_: &str) {
    assert!(entry["value"].is_u64(), "{where_}.value is a u32");
    assert_source(entry, where_);
}

fn assert_declared(entry: &Value, where_: &str) {
    assert!(entry["value"].is_string(), "{where_}.value is a string");
    let source = entry["source"].as_str().unwrap();
    assert!(
        source == "configured" || source == "unset",
        "{where_}.source is configured or unset"
    );
    if source == "unset" {
        assert_eq!(entry["value"], "unset", "{where_} reports unset");
    }
}

fn assert_ports(entry: &Value, where_: &str, off: bool) {
    keys(entry, &["policy", "allowed", "source"], where_);
    let policy = entry["policy"].as_str().unwrap();
    if off {
        assert_eq!(policy, "off");
        assert!(entry["allowed"].is_null());
    } else {
        assert!(policy == "list" || policy == "any", "{where_}.policy");
        if policy == "list" {
            assert!(entry["allowed"]
                .as_array()
                .is_some_and(|list| !list.is_empty()));
        } else {
            assert!(entry["allowed"].is_null());
        }
    }
    assert_source(entry, where_);
}

fn assert_schema(card: &Value) {
    keys(
        card,
        &[
            "schema",
            "relay",
            "ports",
            "hosts",
            "private_ranges",
            "client_address",
            "tickets",
            "limits",
            "datagrams",
            "retention",
            "logging",
            "operator",
        ],
        "card",
    );
    assert_eq!(card["schema"], 1);

    keys(&card["relay"], &["software", "version", "commit"], "relay");
    assert_eq!(card["relay"]["software"], "posthouse");
    assert!(!card["relay"]["version"].as_str().unwrap().is_empty());
    let commit = card["relay"]["commit"].as_str().unwrap();
    assert!(
        commit == "unset" || (commit.len() == 40 && commit.chars().all(|c| c.is_ascii_hexdigit())),
        "commit is a sha or unset"
    );

    assert_ports(&card["ports"]["tcp"], "ports.tcp", false);
    let udp_off = card["ports"]["udp"]["policy"] == "off";
    assert_ports(&card["ports"]["udp"], "ports.udp", udp_off);

    keys(
        &card["hosts"],
        &["policy", "allow", "deny", "source"],
        "hosts",
    );
    let policy = card["hosts"]["policy"].as_str().unwrap();
    assert!(policy == "allowlist" || policy == "open");
    if policy == "open" {
        assert!(card["hosts"]["allow"].is_null());
    } else {
        assert!(card["hosts"]["allow"]
            .as_array()
            .is_some_and(|list| !list.is_empty()));
    }
    assert!(card["hosts"]["deny"].is_array());
    assert_source(&card["hosts"], "hosts");

    keys(
        &card["private_ranges"],
        &["policy", "source"],
        "private_ranges",
    );
    let private = card["private_ranges"]["policy"].as_str().unwrap();
    assert!(private == "refused" || private == "allowed");
    assert_source(&card["private_ranges"], "private_ranges");

    keys(
        &card["client_address"],
        &["policy", "trusted", "header", "source"],
        "client_address",
    );
    let client = card["client_address"]["policy"].as_str().unwrap();
    assert!(client == "peer" || client == "trusted-proxy");
    assert!(card["client_address"]["trusted"].is_array());
    assert_source(&card["client_address"], "client_address");
    if client == "peer" {
        assert_eq!(card["client_address"]["trusted"], json!([]));
        assert!(card["client_address"]["header"].is_null());
    } else {
        assert!(card["client_address"]["header"] == "x-forwarded-for");
        assert!(!card["client_address"]["trusted"]
            .as_array()
            .unwrap()
            .is_empty());
    }

    keys(
        &card["tickets"],
        &["verify", "keys", "classes", "deny", "source"],
        "tickets",
    );
    // §4: whether a suspension can reach this relay, published beside the
    // classes it applies to.
    keys(
        &card["tickets"]["deny"],
        &["policy", "source"],
        "tickets.deny",
    );
    let deny = card["tickets"]["deny"]["policy"].as_str().unwrap();
    assert!(deny == "file" || deny == "off");
    let verify = card["tickets"]["verify"].as_str().unwrap();
    assert!(verify == "on" || verify == "off");
    assert_source(&card["tickets"], "tickets");
    if verify == "off" {
        // §1: a relay with no key reads no ticket, and publishes no class table
        // it would not enforce.
        assert_eq!(card["tickets"]["keys"], json!([]));
        assert!(card["tickets"]["classes"].is_null());
    } else {
        assert!(!card["tickets"]["keys"].as_array().unwrap().is_empty());
        assert!(!card["tickets"]["classes"].as_object().unwrap().is_empty());
    }

    keys(
        &card["limits"],
        &[
            "connections_per_ip",
            "carriers_per_session",
            "streams_per_carrier",
            "stream_window_bytes",
            "session_window_bytes",
            "session_byte_limit",
        ],
        "limits",
    );
    for field in [
        "connections_per_ip",
        "carriers_per_session",
        "streams_per_carrier",
        "stream_window_bytes",
        "session_window_bytes",
    ] {
        assert_number(&card["limits"][field], &format!("limits.{field}"));
    }
    if card["limits"]["session_byte_limit"]["value"] == "off" {
        assert_source(
            &card["limits"]["session_byte_limit"],
            "limits.session_byte_limit",
        );
    } else {
        assert_number(
            &card["limits"]["session_byte_limit"],
            "limits.session_byte_limit",
        );
    }

    keys(
        &card["datagrams"],
        &["policy", "source", "limits"],
        "datagrams",
    );
    let datagrams = card["datagrams"]["policy"].as_str().unwrap();
    assert!(datagrams == "on" || datagrams == "off");
    assert_source(&card["datagrams"], "datagrams");
    if datagrams == "off" {
        assert!(card["datagrams"]["limits"].is_null());
    } else {
        keys(
            &card["datagrams"]["limits"],
            &[
                "max_datagram_bytes",
                "associations_per_session",
                "in_rate_per_s",
                "in_burst",
                "session_rate_per_s",
                "session_burst",
                "out_rate_per_s",
                "out_burst",
                "idle_timeout_ms",
            ],
            "datagrams.limits",
        );
        for field in card["datagrams"]["limits"].as_object().unwrap().keys() {
            assert_number(
                &card["datagrams"]["limits"][field],
                &format!("datagrams.limits.{field}"),
            );
        }
    }

    keys(
        &card["retention"],
        &["session_grace_ms", "retained_streams", "retained_bytes"],
        "retention",
    );
    for field in ["session_grace_ms", "retained_streams", "retained_bytes"] {
        assert_number(&card["retention"][field], &format!("retention.{field}"));
    }

    keys(
        &card["logging"],
        &["destinations", "usage", "retention"],
        "logging",
    );
    let destinations = card["logging"]["destinations"]["value"].as_str().unwrap();
    assert!(destinations == "on" || destinations == "off");
    assert_source(&card["logging"]["destinations"], "logging.destinations");

    // §5: the usage line is a choice, so it is `off` by default and says so.
    let usage = &card["logging"]["usage"];
    keys(usage, &["value", "source", "dir"], "logging.usage");
    let writing = usage["value"].as_str().unwrap();
    assert!(writing == "on" || writing == "off");
    assert_source(usage, "logging.usage");
    if writing == "off" {
        assert!(usage["dir"].is_null(), "a line that is off has no file");
    } else {
        assert!(usage["dir"].is_string(), "a line that is on names its file");
    }
    // §5's central rule: the retention published is the one the pruner enforces,
    // and it is the same number in both places, never "unset" — a relay that
    // writes nothing keeps nothing, and a relay that writes keeps exactly the
    // window its pruner deletes at.
    let retention = &card["logging"]["retention"];
    assert!(retention["value"].is_string());
    if writing == "off" {
        assert_eq!(retention["value"], "none");
        assert_source(retention, "logging.retention");
    } else {
        assert_eq!(retention["value"], posthouse::usage_log::label());
        assert_eq!(retention["source"], "enforced");
    }

    keys(&card["operator"], &["name", "abuse", "notes"], "operator");
    for field in ["name", "abuse", "notes"] {
        assert_declared(&card["operator"][field], &format!("operator.{field}"));
    }
}

#[test]
fn the_card_matches_the_documented_schema_with_defaults_marked_as_defaults() {
    let card = PolicyCard::build(&Config::default());
    assert_schema(card.json());

    let value = card.json();
    assert_eq!(value["ports"]["tcp"]["policy"], "list");
    assert_eq!(value["ports"]["tcp"]["allowed"], json!([443, 80]));
    assert_eq!(value["ports"]["tcp"]["source"], "default");
    assert_eq!(value["hosts"]["policy"], "open");
    assert_eq!(value["private_ranges"]["policy"], "refused");
    assert_eq!(value["datagrams"]["policy"], "off");
    assert_eq!(value["limits"]["session_byte_limit"]["value"], "off");
    assert_eq!(value["limits"]["connections_per_ip"]["value"], 32);
    assert_eq!(value["retention"]["retained_streams"]["value"], 64);
    assert_eq!(value["logging"]["destinations"]["value"], "on");
    assert_eq!(value["logging"]["usage"]["value"], "off");
    assert_eq!(value["logging"]["usage"]["source"], "default");
    assert_eq!(value["logging"]["retention"]["value"], "none");
}

#[test]
fn a_value_the_operator_did_not_set_is_unset_never_a_default() {
    let card = PolicyCard::build(&Config::default());
    let value = card.json();
    for field in ["name", "abuse", "notes"] {
        assert_eq!(value["operator"][field]["value"], "unset");
        assert_eq!(value["operator"][field]["source"], "unset");
    }
    // Retention is the one logging value no operator declares: the relay's
    // pruner owns it, so the card answers `none` for a relay that writes no
    // line. `unset` was the old answer and was a promise no code kept.
    assert_eq!(value["logging"]["retention"]["value"], "none");
    assert_eq!(value["logging"]["retention"]["source"], "default");
}

#[test]
fn the_card_reflects_the_configuration_it_was_built_from() {
    let config = Config {
        allow_ports: Some(vec![443]),
        hosts: posthouse::host::HostPolicy::new(
            &["example.com".into(), "*.gov.uk".into()],
            &["evil.example".into()],
        )
        .unwrap(),
        max_streams: 12,
        max_connections_per_ip: 7,
        max_carriers_per_session: 2,
        session_byte_limit: 1_048_576,
        session_grace: Duration::from_millis(1_500),
        retained_streams: 9,
        retained_bytes: 65_536,
        webtransport: true,
        log_destinations: false,
        declaration: Declaration::parse(
            r#"{"operator":{"name":"Example <Operator>","abuse":"abuse@example.com"}}"#,
        )
        .unwrap(),
        sources: posthouse::policy::Sources {
            ports: true,
            hosts: true,
            connections_per_ip: true,
            streams_per_carrier: true,
            session_byte_limit: true,
            session_grace_ms: true,
            retained_streams: true,
            retained_bytes: true,
            datagrams: true,
            logging_destinations: true,
            ..Default::default()
        },
        ..Config::default()
    };

    let card = PolicyCard::build(&config);
    assert_schema(card.json());
    let value = card.json();
    assert_eq!(value["ports"]["tcp"]["allowed"], json!([443]));
    assert_eq!(value["ports"]["tcp"]["source"], "configured");
    assert_eq!(value["hosts"]["allow"], json!(["example.com", "*.gov.uk"]));
    assert_eq!(value["hosts"]["deny"], json!(["evil.example"]));
    assert_eq!(value["hosts"]["policy"], "allowlist");
    assert_eq!(value["hosts"]["source"], "configured");
    assert_eq!(value["limits"]["streams_per_carrier"]["value"], 12);
    assert_eq!(
        value["limits"]["streams_per_carrier"]["source"],
        "configured"
    );
    assert_eq!(value["limits"]["connections_per_ip"]["value"], 7);
    assert_eq!(value["limits"]["session_byte_limit"]["value"], 1_048_576);
    assert_eq!(value["retention"]["session_grace_ms"]["value"], 1_500);
    assert_eq!(value["retention"]["retained_streams"]["value"], 9);
    assert_eq!(value["datagrams"]["policy"], "on");
    assert_eq!(
        value["datagrams"]["limits"]["max_datagram_bytes"]["value"],
        1200
    );
    assert_eq!(value["logging"]["destinations"]["value"], "off");
    assert_eq!(value["logging"]["retention"]["value"], "none");
    assert_eq!(value["operator"]["name"]["value"], "Example <Operator>");
    assert_eq!(value["operator"]["abuse"]["value"], "abuse@example.com");

    // The same facts in the page a browser reads, with the operator's bytes
    // escaped rather than trusted.
    let html = card.html();
    assert!(html.starts_with("<!doctype html>"));
    assert!(html.contains("Example &lt;Operator&gt;"));
    assert!(html.contains("abuse@example.com"));
    assert!(html.contains("example.com"));
    assert!(!html.contains("<script"));
}

#[test]
fn a_policy_file_that_cannot_be_read_or_understood_is_an_error() {
    let declaration = Declaration::parse(
        r#"{"operator":{"name":"Example","abuse":"abuse@example.com"},"logging":{"destinations":"off"}}"#,
    )
    .unwrap();
    assert_eq!(
        declaration.operator.abuse.as_deref(),
        Some("abuse@example.com")
    );
    assert_eq!(declaration.logging.destinations, Some(false));

    // §5: a retention a file can name is a retention no code deletes at, so the
    // key is refused by name rather than accepted and outvoted.
    let refused = Declaration::parse(r#"{"logging":{"retention":"30 days"}}"#).unwrap_err();
    assert!(
        refused.contains("logging.retention") && refused.contains("enforced"),
        "the refusal says retention is enforced now: {refused}"
    );
    assert!(
        refused.contains(&posthouse::usage_log::label()),
        "the refusal names the number the pruner deletes at: {refused}"
    );

    assert!(Declaration::parse(r#"{"operatr":{}}"#)
        .unwrap_err()
        .contains("unknown key"));
    assert!(Declaration::parse(r#"{"operator":{"abuse":42}}"#)
        .unwrap_err()
        .contains("string"));
    assert!(
        Declaration::parse(r#"{"logging":{"destinations":"sometimes"}}"#)
            .unwrap_err()
            .contains("on")
    );
    assert!(Declaration::parse("not json")
        .unwrap_err()
        .contains("not JSON"));
}

// --- the endpoint, driven the way a stranger drives it -----------------------

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn get(port: u16, path: &str, accept: &str) -> Option<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nhost: 127.0.0.1\r\naccept: {accept}\r\nconnection: close\r\n\r\n"
    )
    .ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    Some(response)
}

fn head(port: u16, method: &str, path: &str) -> Option<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n\r\n"
    )
    .ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    Some(response)
}

fn body(response: &str) -> &str {
    response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or("")
}

fn wait_for_card(port: u16) -> Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(response) = get(port, "/policy", "application/json") {
            if response.starts_with("HTTP/1.1 200") {
                return serde_json::from_str(body(&response)).expect("card is JSON");
            }
        }
        if Instant::now() > deadline {
            panic!("policy card on :{port} never answered");
        }
        sleep(Duration::from_millis(50));
    }
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn policy_file(contents: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "posthouse-policy-{}-{}.json",
        std::process::id(),
        free_port()
    ));
    fs::write(&path, contents).unwrap();
    path
}

fn spawn_policy(port: u16, extra: &[&str]) -> Running {
    let child = Command::new(env!("CARGO_BIN_EXE_posthouse"))
        .args([
            "--host=127.0.0.1",
            "--port=0",
            &format!("--policy-port={port}"),
        ])
        .args(extra)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("posthouse starts");
    Running(child)
}

/// §1 of the accounts design: a relay started with a ticket key publishes that it
/// verifies tickets and what each class's numbers are, over HTTP, from the
/// binary — a card that reports what the process does rather than what the flag
/// said.
#[test]
fn a_relay_with_a_ticket_key_publishes_what_it_verifies() {
    let port = free_port();
    let key = std::env::temp_dir().join(format!(
        "posthouse-ticket-card-{}-{}.key",
        std::process::id(),
        port
    ));
    fs::write(&key, b"a card test ticket key, longer than 32 bytes").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let _relay = spawn_policy(port, &[&format!("--ticket-key=k1:{}", key.display())]);

    let card = wait_for_card(port);
    assert_schema(&card);
    assert_eq!(card["tickets"]["verify"], "on");
    assert_eq!(card["tickets"]["keys"], json!(["k1"]));
    assert_eq!(card["tickets"]["source"], "configured");
    let class = posthouse::config::quota_class("free").expect("free");
    assert_eq!(
        card["tickets"]["classes"]["free"]["carriers_per_account"],
        json!(class.carriers)
    );
    assert_eq!(
        card["tickets"]["classes"]["free"]["streams_per_carrier"],
        json!(class.streams)
    );
    assert_eq!(
        card["tickets"]["classes"]["free"]["session_bytes"],
        json!(class.session_bytes)
    );

    // Without the flag the same binary says it verifies nothing — the two cards
    // differ because the process differs, not because the page is written twice.
    let plain = PolicyCard::build(&Config::default());
    assert_eq!(plain.json()["tickets"]["verify"], "off");
    assert!(plain.json()["tickets"]["classes"].is_null());
    assert!(plain.html().contains("HELLO token field is not read"));
    // §4: no `--deny-file` means no deny list, and the card says that rather
    // than publishing a list nobody reads.
    assert_eq!(plain.json()["tickets"]["deny"]["policy"], "off");
    assert_eq!(plain.json()["tickets"]["deny"]["source"], "default");
}

#[test]
fn the_endpoint_serves_the_card_and_nothing_about_a_connection() {
    let port = free_port();
    let file = policy_file(
        r#"{"operator":{"name":"Endpoint Operator","abuse":"abuse@endpoint.example"}}"#,
    );
    let _relay = spawn_policy(port, &[&format!("--policy-file={}", file.display())]);

    let card = wait_for_card(port);
    assert_schema(&card);
    assert_eq!(card["operator"]["name"]["value"], "Endpoint Operator");
    assert_eq!(card["operator"]["abuse"]["value"], "abuse@endpoint.example");
    // No `--log-usage` on this relay, so the card says what is true of it: the
    // line is off and nothing is kept.
    assert_eq!(card["logging"]["usage"]["value"], "off");
    assert_eq!(card["logging"]["retention"]["value"], "none");

    let json = get(port, "/policy", "application/json").unwrap();
    assert!(json.starts_with("HTTP/1.1 200"));
    assert!(json.contains("content-type: application/json"));
    assert!(json.contains("cache-control: no-store"));
    assert!(json.contains("access-control-allow-origin: *"));
    // The body is the whole document, and no more: eleven members, no counters.
    for absent in [
        "\"sessions\"",
        "\"carriers\"",
        "\"bytes\"",
        "\"uptime\"",
        "\"remote\"",
    ] {
        assert!(!body(&json).contains(absent), "{absent} is not on the card");
    }

    let html = get(port, "/policy", "text/html,application/xhtml+xml").unwrap();
    assert!(html.starts_with("HTTP/1.1 200"));
    assert!(html.contains("content-type: text/html"));
    assert!(html.contains("abuse@endpoint.example"));
    assert!(html.contains("Endpoint Operator"));
    // The logging section names both halves, so a reader can tell a relay that
    // keeps a line from one that does not without reading the JSON.
    assert!(html.contains("Usage line"));
    assert!(html.contains("Retention"));

    let head_only = head(port, "HEAD", "/policy").unwrap();
    assert!(head_only.starts_with("HTTP/1.1 200"));
    assert_eq!(body(&head_only), "");

    let post = head(port, "POST", "/policy").unwrap();
    assert!(post.starts_with("HTTP/1.1 405"));
    assert!(post.to_ascii_lowercase().contains("allow: get, head"));

    // Every path that could report connection state is not there at all.
    for path in [
        "/",
        "/stats",
        "/sessions",
        "/debug",
        "/connections",
        "/policy/extra",
    ] {
        let response = get(port, path, "application/json").unwrap();
        assert!(
            response.starts_with("HTTP/1.1 404"),
            "{path} serves nothing"
        );
    }

    let _ = fs::remove_file(file);
}

#[test]
fn a_policy_port_that_cannot_bind_fails_startup_before_the_relay_serves() {
    let holder = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = holder.local_addr().unwrap().port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_posthouse"))
        .args([
            "--host=127.0.0.1",
            "--port=0",
            &format!("--policy-port={port}"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("posthouse starts");

    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("the relay kept running with its policy port taken");
        }
        sleep(Duration::from_millis(50));
    };
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert_eq!(
        status.code(),
        Some(2),
        "a policy that cannot bind stops the relay"
    );
    assert!(
        stderr.contains("--policy-port") && stderr.contains("cannot bind"),
        "the failure names the policy port: {stderr}"
    );
    drop(holder);
}

#[test]
fn the_flag_wins_over_the_policy_file_in_both_orders() {
    let file = policy_file(
        r#"{"operator":{"name":"File Operator","abuse":"abuse@file.example"},"logging":{"destinations":"off"}}"#,
    );

    // The file alone: logging is off, so its retention is none.
    let alone_port = free_port();
    let alone = spawn_policy(alone_port, &[&format!("--policy-file={}", file.display())]);
    let card = wait_for_card(alone_port);
    assert_eq!(card["logging"]["destinations"]["value"], "off");
    assert_eq!(card["logging"]["destinations"]["source"], "configured");
    assert_eq!(card["logging"]["retention"]["value"], "none");
    assert_eq!(card["operator"]["abuse"]["value"], "abuse@file.example");
    drop(alone);

    for order in ["before", "after"] {
        let port = free_port();
        let path = format!("--policy-file={}", file.display());
        let flag = "--log-destinations=on";
        let extra: Vec<&str> = if order == "before" {
            vec![flag, &path]
        } else {
            vec![&path, flag]
        };
        let _relay = spawn_policy(port, &extra);
        let card = wait_for_card(port);
        assert_eq!(
            card["logging"]["destinations"]["value"], "on",
            "the flag {order} the file"
        );
        assert_eq!(card["logging"]["destinations"]["source"], "configured");
        // No `--log-usage`, so no line and no retention, whatever the file says
        // about destinations.
        assert_eq!(card["logging"]["retention"]["value"], "none");
    }

    let _ = fs::remove_file(file);
}

// --- §0: the client address the card is asked about --------------------------

/// A stranger reading the card can tell whether a per-address limit on this
/// deployment counts one client or the proxy in front of all of them. The flag is
/// read back from the card, never from the command line we passed: the card is
/// what the binary reports about itself.
#[test]
fn the_card_publishes_the_peers_it_believes_for_the_client_address() {
    let port = free_port();
    let _relay = spawn_policy(
        port,
        &["--trusted-proxy=10.60.1.2", "--trusted-proxy=fd00::/8"],
    );
    let card = wait_for_card(port);
    assert_schema(&card);
    assert_eq!(card["client_address"]["policy"], "trusted-proxy");
    assert_eq!(
        card["client_address"]["trusted"],
        json!(["10.60.1.2/32", "fd00::/8"])
    );
    assert_eq!(card["client_address"]["header"], "x-forwarded-for");
    assert_eq!(card["client_address"]["source"], "configured");

    let html = get(port, "/policy", "text/html").unwrap();
    assert!(html.contains("10.60.1.2/32"), "the page names the peers");
    assert!(html.contains("x-forwarded-for"));
}

/// Without the flag the card says so: the peer is the client, which behind a
/// proxy is one bucket for every visitor. The absence is published as a default
/// value, not as silence.
#[test]
fn a_relay_without_a_trust_list_publishes_the_peer_as_the_client_address() {
    let port = free_port();
    let _relay = spawn_policy(port, &[]);
    let card = wait_for_card(port);
    assert_eq!(card["client_address"]["policy"], "peer");
    assert_eq!(card["client_address"]["trusted"], json!([]));
    assert!(card["client_address"]["header"].is_null());
    assert_eq!(card["client_address"]["source"], "default");
}

/// A trust entry that is not an address stops the relay before it binds, the way
/// every other unparseable value does: a trust list read loosely is a trust list
/// that believes somebody the operator did not name.
#[test]
fn a_trust_entry_that_is_not_an_address_refuses_to_start() {
    for bad in ["10.60.1.2/33", "proxy.example", "10.60.1", "10.60.1.2/x"] {
        let port = free_port();
        let child = Command::new(env!("CARGO_BIN_EXE_posthouse"))
            .args([
                "--host=127.0.0.1",
                "--port=0",
                &format!("--policy-port={port}"),
                &format!("--trusted-proxy={bad}"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .expect("posthouse runs");
        assert_eq!(
            child.status.code(),
            Some(2),
            "--trusted-proxy={bad} must be refused"
        );
        let stderr = String::from_utf8_lossy(&child.stderr);
        assert!(
            stderr.contains("--trusted-proxy"),
            "the refusal names the flag: {stderr}"
        );
    }
}
