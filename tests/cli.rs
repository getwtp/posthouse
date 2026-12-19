// posthouse#42: a flag this relay does not understand used to be dropped, so a
// mistyped `--allow-hosts` started an open proxy and a mistyped `--policy-port`
// published no card, both while looking configured.
//
// Every case here launches the real binary and reads its exit code and stderr,
// because the defect was that a real process started. `env!("CARGO_BIN_EXE_...")`
// is the binary cargo built for this test run, so these are the bytes a person
// runs.

use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

fn posthouse() -> Command {
    Command::new(env!("CARGO_BIN_EXE_posthouse"))
}

fn run(args: &[&str]) -> Output {
    let child = posthouse()
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn posthouse");
    settle(child, Duration::from_secs(10))
}

/// Wait for an exit, but never wait forever: a relay that accepted the command
/// line stays up, and a case that hangs is not a case that reports a failure.
fn settle(mut child: Child, deadline: Duration) -> Output {
    let started = Instant::now();
    while child.try_wait().expect("wait for posthouse").is_none() {
        if started.elapsed() > deadline {
            child.kill().ok();
            let output = child.wait_with_output().expect("collect posthouse");
            panic!(
                "posthouse was still running after {deadline:?}: it accepted a command line \
                 it should have refused (stdout: {:?}, stderr: {:?})",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    child.wait_with_output().expect("collect posthouse")
}

/// A port, freed immediately: this repository's tests run as parallel binaries,
/// and a held reservation collides with another case's free port. `settle`'s
/// deadline is what proves a relay did not start, not an occupied port.
fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a port");
    listener.local_addr().expect("local address").port()
}

fn refusals(output: &Output) -> (i32, String) {
    (
        output.status.code().expect("an exit code"),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

fn assert_refused(output: &Output, names: &[&str]) {
    let (code, stderr) = refusals(output);
    assert_eq!(code, 2, "expected exit 2, got {code}: {stderr}");
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("listening"),
        "the relay started anyway: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    for name in names {
        assert!(
            stderr.contains(name),
            "stderr does not name {name}: {stderr}"
        );
    }
}

#[test]
fn a_misspelled_allow_hosts_flag_stops_the_relay_before_it_binds() {
    // The whole point: `--allow-host` (one character short) must not start an
    // open proxy. A relay that ignored the argument would run for as long as the
    // deadline, which `settle` fails rather than waits on.
    let output = run(&["--port=0", "--allow-host=a.example"]);
    assert_refused(&output, &["--allow-host"]);
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("Usage: posthouse"),
        "an unknown flag hands the operator the flag list"
    );
}

#[test]
fn a_misspelled_policy_port_flag_stops_the_relay() {
    let output = run(&["--port=0", "--polciy-port=8788"]);
    assert_refused(&output, &["--polciy-port"]);
}

#[test]
fn a_value_that_does_not_parse_names_its_flag() {
    // Each of these used to be `.parse().ok()`: a bad number was silently the
    // default, which is a policy nobody chose.
    for (flag, value) in [
        ("--max-streams", "twelve"),
        ("--idle-ms", "60s"),
        ("--port", "65536"),
        ("--ports", "443,http"),
        ("--session-resume", "yes"),
        ("--log-destinations", "1"),
        ("--host", "localhost"),
        ("--policy-port", "eight"),
    ] {
        let (name, arg) = match flag
            .strip_prefix("--")
            .and_then(|rest| rest.split_once('='))
        {
            Some((name, embedded)) => (name, format!("--{name}={embedded}")),
            None => (flag.trim_start_matches("--"), format!("{flag}={value}")),
        };
        let output = run(&[&arg]);
        assert_refused(&output, &[&format!("--{name}")]);
    }
}

#[test]
fn a_flag_that_takes_no_value_refuses_one() {
    let output = run(&["--allow-private=yes"]);
    assert_refused(&output, &["--allow-private"]);
}

#[test]
fn a_flag_with_no_value_at_all_is_refused() {
    let output = run(&["--max-streams"]);
    assert_refused(&output, &["--max-streams"]);
}

#[test]
fn a_bare_argument_is_refused() {
    // The old loop kept a bare positional; nothing reads one now, so it is a
    // mistake rather than a silently unused token.
    let output = run(&["--port=0", "8081"]);
    assert_refused(&output, &["8081"]);
}

#[test]
fn a_repeated_flag_is_refused() {
    let output = run(&["--port=0", "--port=8081"]);
    assert_refused(&output, &["--port"]);
}

#[test]
fn an_inline_list_and_a_list_file_are_mutually_exclusive() {
    let output = run(&[
        "--port=0",
        "--allow-hosts=a.example",
        "--allow-hosts-file=nonexistent-hosts.txt",
    ]);
    assert_refused(
        &output,
        &["--allow-hosts", "--allow-hosts-file", "one list"],
    );
}

#[test]
fn a_policy_file_without_a_policy_port_is_refused() {
    // It used to warn and carry on, so the operator's declared posture was
    // never published while the relay looked configured.
    let file = std::env::temp_dir().join(format!(
        "posthouse-policy-{}-{}.json",
        std::process::id(),
        free_port()
    ));
    std::fs::write(&file, r#"{"operator": {"name": "someone"}}"#).expect("write the declaration");
    let output = run(&["--port=0", &format!("--policy-file={}", file.display())]);
    let _ = std::fs::remove_file(&file);
    assert_refused(&output, &["--policy-file", "--policy-port"]);
}

#[test]
fn a_certificate_without_its_key_is_refused() {
    let output = run(&["--port=0", "--wt-port=0", "--wt-cert=cert.pem"]);
    assert_refused(&output, &["--wt-cert", "--wt-key"]);
}

/// §1 of the accounts design: a key file the relay cannot use is a deployment
/// that believes it verifies tickets, so it stops before it binds.
#[test]
fn a_ticket_key_that_is_not_a_key_stops_the_relay() {
    let output = run(&["--port=0", "--ticket-key=k1:/nonexistent/ticket.key"]);
    assert_refused(&output, &["--ticket-key=k1:/nonexistent/ticket.key"]);

    // Short key material is refused too, in the words that say why.
    let path = std::env::temp_dir().join(format!("posthouse-short-key-{}.key", std::process::id()));
    std::fs::write(&path, b"short").expect("write key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    let output = run(&["--port=0", &format!("--ticket-key=k1:{}", path.display())]);
    assert_refused(&output, &["--ticket-key=k1", "at least 32 bytes"]);

    // A kid given twice is a rotation an operator has already got wrong.
    let output = run(&[
        "--port=0",
        &format!("--ticket-key=k1:{}", path.display()),
        &format!("--ticket-key=k1:{}", path.display()),
    ]);
    assert_refused(&output, &["--ticket-key=k1", "more than once"]);
}

/// §4: a deny list is checked when a ticket verifies, so without a ticket key it
/// could never be consulted. A relay that accepted the flag and denied nobody
/// would be a suspension that does not suspend, so the combination stops the
/// relay instead.
#[test]
fn a_deny_file_without_a_ticket_key_is_refused() {
    let path = std::env::temp_dir().join(format!("posthouse-deny-cli-{}.txt", std::process::id()));
    std::fs::write(
        &path, "acct-1
",
    )
    .expect("write deny file");
    let output = run(&["--port=0", &format!("--deny-file={}", path.display())]);
    assert_refused(&output, &["--deny-file", "--ticket-key"]);
    let _ = std::fs::remove_file(path);
}

/// A deny file this build cannot read stops the relay before it binds: the same
/// rule the destination lists follow, and the reason a typo cannot silently deny
/// nobody.
#[test]
fn a_deny_file_that_is_missing_or_unreadable_stops_the_relay() {
    let key = std::env::temp_dir().join(format!("posthouse-deny-cli-{}.key", std::process::id()));
    std::fs::write(&key, b"a cli test ticket key, longer than 32 bytes").expect("write key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
    }
    let output = run(&[
        "--port=0",
        &format!("--ticket-key=k1:{}", key.display()),
        &format!("--deny-file={}", "/nonexistent/deny.txt"),
    ]);
    assert_refused(&output, &["--deny-file=/nonexistent/deny.txt"]);
    let _ = std::fs::remove_file(key);
}

#[test]
fn help_prints_usage_and_exits_zero() {
    for help in ["--help", "-h"] {
        let output = run(&[help]);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(0), "{help} must exit 0");
        assert!(stdout.contains("Usage: posthouse"), "{help}: {stdout}");
        for flag in [
            "--allow-hosts=",
            "--allow-private",
            "--policy-port=",
            "--log-destinations=",
            "--wt-port=",
        ] {
            assert!(stdout.contains(flag), "{help} does not list {flag}");
        }
        assert!(
            !stdout.contains("listening"),
            "{help} started a relay instead of printing usage"
        );
    }
}

/// Start a relay on port 0 and read its policy line, then stop it.
fn policy_line(args: &[&str]) -> String {
    let mut child = posthouse()
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn posthouse");
    let stdout = child.stdout.take().expect("stdout");
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Duration::from_secs(20);
    let found = loop {
        match receiver.recv_timeout(deadline) {
            Ok(line) if line.starts_with("posthouse policy ports=") => break line,
            Ok(_) => continue,
            Err(err) => panic!("no policy line: {err}"),
        }
    };
    child.kill().ok();
    child.wait().ok();
    found
}

#[test]
fn the_policy_line_names_every_safety_setting() {
    let line = policy_line(&[
        "--port=0",
        "--allow-private",
        "--ports=443,80",
        "--allow-hosts=app.example,assets.example",
        "--deny-hosts=bad.example",
        "--max-streams=256",
        "--max-conn-per-ip=16",
        "--max-sessions=1000",
        "--idle-ms=60000",
        "--grace-ms=5000",
        "--retained-streams=8",
        "--retained-bytes=1048576",
        "--udp-ports=443",
        "--max-datagram=1200",
        "--max-udp=64",
        "--udp-rate=100",
        "--udp-session-rate=200",
        "--udp-out-rate=300",
        "--udp-idle-ms=30000",
        "--log-destinations=off",
    ]);
    for expected in [
        "ports=443,80",
        "private=true",
        "allow_hosts=app.example,assets.example",
        "deny_hosts=bad.example",
        "policy_card=off",
        "log_destinations=off",
        "max_streams=256",
        "max_conn_per_ip=16",
        "max_sessions=1000",
        "idle_ms=60000",
        "session_resume=on",
        "stream_resume=on",
        "grace_ms=5000",
        "retained_streams=8",
        "retained_bytes=1048576",
        "webtransport=off",
        "udp_ports=443",
        "max_datagram=1200",
        "max_udp=64",
        "udp_rate=100",
        "udp_session_rate=200",
        "udp_out_rate=300",
        "udp_idle_ms=30000",
    ] {
        assert!(
            line.contains(expected),
            "the policy line omits {expected}: {line}"
        );
    }
}

#[test]
fn the_policy_line_says_open_proxy_in_those_words() {
    let line = policy_line(&["--port=0"]);
    assert!(line.contains("allow_hosts=any"), "{line}");
    assert!(line.contains("open proxy"), "{line}");
}

#[test]
fn a_policy_card_address_appears_in_the_policy_line() {
    let line = policy_line(&["--port=0", "--policy-port=0"]);
    assert!(
        line.contains("policy_card=127.0.0.1:") && !line.contains("policy_card=off"),
        "the card's port is bound, so the line must name it: {line}"
    );
}
