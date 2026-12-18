//! `posthouse [--port=N] [--host=ADDR] [--allow-private] [--ports=443,80|any]
//!         [--wt-port=N] [--udp-ports=443|any] [--max-datagram=1200]
//!         [--session-resume=off] [--stream-resume=off]
//!         [--retained-streams=N] [--retained-bytes=N] …`
//!
//! The listener prints the address it bound, so a harness can start it on port 0
//! and read the real number back. With `--wt-port` it also serves WebTransport
//! and prints the certificate digest a client pins.

use std::net::SocketAddr;
use std::time::Duration;

use posthouse::webtransport;

/// A policy the relay cannot honour stops it, rather than being skipped: a
/// relay that started with a list other than the one asked for is the failure
/// this exists to prevent.
fn die(message: &str) -> ! {
    eprintln!("posthouse: {message}");
    std::process::exit(2);
}

#[cfg(feature = "alloc-stats")]
#[global_allocator]
static ALLOCATOR: posthouse::alloc::Counting = posthouse::alloc::Counting;
use posthouse::{Config, Shared};
use tokio::net::TcpListener;
use wtransport::endpoint::endpoint_side::Server as ServerSide;
use wtransport::tls::Sha256DigestFmt;
use wtransport::{Endpoint, Identity};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| -> Option<String> {
        args.iter()
            .find_map(|a| a.strip_prefix(&format!("--{name}=")).map(str::to_string))
    };
    let has = |name: &str| args.iter().any(|a| a == &format!("--{name}"));

    // A list from `--name=a,b` or from `--name-file` (one per line, `#` starts
    // a comment). Two sources for one list is a mistake, not a union, and every
    // entry is checked before the relay starts: a policy typo that quietly
    // widened the list would be a policy the operator did not ask for.
    let entries = |name: &str| -> Vec<String> {
        let inline = flag(name).map(|value| posthouse::host::split_list(&value));
        let from_file = flag(&format!("{name}-file")).map(|path| {
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|err| die(&format!("--{name}-file={path}: {err}")));
            posthouse::host::split_list(&text)
        });
        match (inline, from_file) {
            (Some(_), Some(_)) => die(&format!(
                "--{name} and --{name}-file are one list: pass one"
            )),
            (Some(list), None) | (None, Some(list)) => list,
            (None, None) => Vec::new(),
        }
    };

    let mut cfg = Config::default();
    if has("allow-private") {
        cfg.allow_private = true;
    }
    if let Some(ports) = flag("ports") {
        cfg.allow_ports = if ports == "any" {
            None
        } else {
            Some(ports.split(',').filter_map(|p| p.parse().ok()).collect())
        };
    }
    // §6.3, §13: which destinations this relay serves by name. Absent, it
    // serves any public host on an allowed port, and the line below says so —
    // an operator who forgot the flag must not have to infer it. `any` is the
    // explicit spelling of that, the way `--ports=any` is.
    let any_hosts = |name: &str| flag(name).is_some_and(|v| v.trim().eq_ignore_ascii_case("any"));
    if any_hosts("deny-hosts") {
        die("--deny-hosts=any would deny every destination: run no relay instead");
    }
    let allow_entries = if any_hosts("allow-hosts") {
        Vec::new()
    } else {
        entries("allow-hosts")
    };
    let deny_entries = entries("deny-hosts");
    cfg.hosts = match posthouse::host::HostPolicy::new(&allow_entries, &deny_entries) {
        Ok(policy) => policy,
        Err(err) => die(&err),
    };
    if let Some(value) = flag("max-streams").and_then(|v| v.parse().ok()) {
        cfg.max_streams = value;
    }
    if let Some(value) = flag("idle-ms").and_then(|v| v.parse().ok()) {
        cfg.idle_timeout = Duration::from_millis(value);
    }
    if let Some(value) = flag("grace-ms").and_then(|v| v.parse().ok()) {
        cfg.session_grace = Duration::from_millis(value);
    }
    // A5's retention budgets: what a session keeps for a reattach, and for how
    // long. `--session-resume=off` turns the capability and the grace window
    // off together, so a relay never advertises a session it would not keep.
    if flag("session-resume").as_deref() == Some("off") {
        cfg.session_resume = false;
    }
    if flag("stream-resume").as_deref() == Some("off") {
        cfg.stream_resume = false;
    }
    if let Some(value) = flag("retained-streams").and_then(|v| v.parse().ok()) {
        cfg.retained_streams = value;
    }
    if let Some(value) = flag("retained-bytes").and_then(|v| v.parse().ok()) {
        cfg.retained_bytes = value;
    }
    if let Some(value) = flag("max-conn-per-ip").and_then(|v| v.parse().ok()) {
        cfg.max_connections_per_ip = value;
    }
    // The session table's ceiling, raised by a load harness that has to hold
    // more sessions than a default deployment is sized for.
    if let Some(value) = flag("max-sessions").and_then(|v| v.parse().ok()) {
        cfg.max_sessions = value;
    }
    // A3's policy knobs, so the gate can drive the bounds instead of trusting
    // them: the UDP port allowlist, the accepted datagram size, the association
    // cap, the rates and the idle timeout.
    if let Some(ports) = flag("udp-ports") {
        cfg.udp_ports = if ports == "any" {
            None
        } else {
            Some(ports.split(',').filter_map(|p| p.parse().ok()).collect())
        };
    }
    if let Some(value) = flag("max-datagram").and_then(|v| v.parse().ok()) {
        cfg.max_datagram = value;
    }
    if let Some(value) = flag("max-udp").and_then(|v| v.parse().ok()) {
        cfg.max_udp_associations = value;
    }
    if let Some(value) = flag("udp-rate").and_then(|v| v.parse().ok()) {
        cfg.udp_in_rate = value;
        cfg.udp_in_burst = value;
    }
    if let Some(value) = flag("udp-session-rate").and_then(|v| v.parse().ok()) {
        cfg.udp_session_rate = value;
        cfg.udp_session_burst = value;
    }
    if let Some(value) = flag("udp-out-rate").and_then(|v| v.parse().ok()) {
        cfg.udp_out_rate = value;
        cfg.udp_out_burst = value;
    }
    if let Some(value) = flag("udp-idle-ms").and_then(|v| v.parse().ok()) {
        cfg.udp_idle_timeout = Duration::from_millis(value);
    }
    let port: u16 = flag("port").and_then(|v| v.parse().ok()).unwrap_or(8081);
    let host = flag("host").unwrap_or_else(|| "127.0.0.1".to_string());
    let threads: usize = flag("threads").and_then(|v| v.parse().ok()).unwrap_or(0);
    let wt_port: Option<u16> = flag("wt-port").and_then(|v| v.parse().ok());
    let wt_cert = flag("wt-cert");
    let wt_key = flag("wt-key");
    cfg.webtransport = wt_port.is_some();

    // Which values the operator chose, so the policy card publishes a default as
    // a default rather than as a decision.
    cfg.sources.ports = flag("ports").is_some();
    cfg.sources.udp_ports = flag("udp-ports").is_some();
    cfg.sources.hosts = flag("allow-hosts").is_some()
        || flag("allow-hosts-file").is_some()
        || flag("deny-hosts").is_some()
        || flag("deny-hosts-file").is_some();
    cfg.sources.private_ranges = has("allow-private");
    cfg.sources.connections_per_ip = flag("max-conn-per-ip").is_some();
    cfg.sources.streams_per_carrier = flag("max-streams").is_some();
    cfg.sources.session_grace_ms = flag("grace-ms").is_some();
    cfg.sources.retained_streams = flag("retained-streams").is_some();
    cfg.sources.retained_bytes = flag("retained-bytes").is_some();
    cfg.sources.datagrams = flag("udp-ports").is_some()
        || flag("max-datagram").is_some()
        || flag("max-udp").is_some()
        || flag("udp-rate").is_some()
        || flag("udp-session-rate").is_some()
        || flag("udp-out-rate").is_some()
        || flag("udp-idle-ms").is_some();

    // The policy card (draft 02 §13, docs/design/009-policy-card.md in
    // getwtp/wayfarer). The file supplies only what the software cannot know;
    // the flag is what the relay enforces and wins over the file whichever
    // order the two appear in.
    if let Some(path) = flag("policy-file") {
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| die(&format!("--policy-file={path}: {err}")));
        cfg.declaration =
            posthouse::policy::Declaration::parse(&text).unwrap_or_else(|err| die(&err));
    }
    let policy_port: Option<u16> = flag("policy-port").map(|value| {
        value
            .parse()
            .unwrap_or_else(|_| die(&format!("--policy-port={value}: expected a port number")))
    });
    if policy_port.is_none() && flag("policy-file").is_some() {
        eprintln!("posthouse: --policy-file has no effect without --policy-port");
    }
    let policy_host = flag("policy-host").unwrap_or_else(|| "127.0.0.1".to_string());
    let declared_logging = cfg.declaration.logging.destinations;
    let log_flag = flag("log-destinations");
    cfg.log_destinations = match log_flag.as_deref() {
        Some("on") => true,
        Some("off") => false,
        Some(other) => die(&format!("--log-destinations={other}: expected on or off")),
        None => declared_logging.unwrap_or(true),
    };
    cfg.sources.logging_destinations = log_flag.is_some() || declared_logging.is_some();

    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder.enable_all();
    if threads > 0 {
        builder.worker_threads(threads);
    }
    let runtime = builder.build().expect("runtime");

    runtime.block_on(async move {
        let addr: SocketAddr = format!("{host}:{port}").parse().expect("address");
        // The card's listener is bound before the carrier listener serves
        // anything: an operator who asked for a published policy hears that it
        // is not published, rather than running a relay whose card is missing.
        let policy = match policy_port {
            None => None,
            Some(policy_port) => {
                let policy_addr: SocketAddr = format!("{policy_host}:{policy_port}")
                    .parse()
                    .unwrap_or_else(|err| die(&format!("--policy-host={policy_host}: {err}")));
                let listener = TcpListener::bind(policy_addr).await.unwrap_or_else(|err| {
                    die(&format!("--policy-port={policy_port}: cannot bind {policy_addr}: {err}"))
                });
                let bound = listener.local_addr().expect("policy address");
                let card = std::sync::Arc::new(posthouse::policy::PolicyCard::build(&cfg));
                Some((listener, bound, card))
            }
        };
        let listener = TcpListener::bind(addr).await.expect("bind");
        let bound = listener.local_addr().expect("local address");
        println!("posthouse listening on {bound}");
        if let Some((_, card_addr, _)) = &policy {
            println!("posthouse policy card on http://{card_addr}/policy (read-only, no account)");
        }
        println!(
            "posthouse policy ports={} private={} max_streams={} idle_ms={} udp_ports={} max_datagram={} max_udp={} udp_rate={} udp_out_rate={} udp_idle_ms={}",
            match &cfg.allow_ports {
                None => "any".to_string(),
                Some(ports) => ports
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
            },
            cfg.allow_private,
            cfg.max_streams,
            cfg.idle_timeout.as_millis(),
            match &cfg.udp_ports {
                None => "any".to_string(),
                Some(ports) => ports
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
            },
            cfg.max_datagram,
            cfg.max_udp_associations,
            cfg.udp_in_rate,
            cfg.udp_out_rate,
            cfg.udp_idle_timeout.as_millis()
        );
        // §13: the host policy is stated, never inferred. An operator who left
        // the list off is running an open proxy, and this is the line that
        // tells them so.
        if cfg.hosts.is_open() {
            println!(
                "posthouse policy allow_hosts=any deny_hosts={} — no host allowlist: this relay carries any public host on an allowed port (an open proxy)",
                cfg.hosts.deny_len()
            );
        } else {
            println!(
                "posthouse policy allow_hosts={} deny_hosts={}",
                allow_entries.join(","),
                cfg.hosts.deny_len()
            );
        }

        #[cfg(feature = "alloc-stats")]
        tokio::spawn(async {
            use std::sync::atomic::Ordering;
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;
                println!(
                    "allocations={} bytes={}",
                    posthouse::alloc::ALLOCATIONS.load(Ordering::Relaxed),
                    posthouse::alloc::BYTES.load(Ordering::Relaxed)
                );
            }
        });

        let shared = Shared::new(cfg);
        if let Some((policy_listener, _, card)) = policy {
            tokio::spawn(async move { posthouse::policy::serve(policy_listener, card).await });
        }
        if let Some(wt_port) = wt_port {
            let identity = match (wt_cert, wt_key) {
                (Some(cert), Some(key)) => Identity::load_pemfiles(cert, key)
                    .await
                    .expect("webtransport certificate"),
                _ => Identity::self_signed(["localhost", "127.0.0.1"])
                    .expect("self-signed certificate"),
            };
            let digest = identity.certificate_chain().as_slice()[0]
                .hash()
                .fmt(Sha256DigestFmt::DottedHex);
            let wt_bind: SocketAddr = format!("{host}:{wt_port}").parse().expect("address");
            let endpoint: Endpoint<ServerSide> =
                webtransport::bind(wt_bind, identity).expect("webtransport bind");
            let wt_bound = endpoint.local_addr().expect("webtransport address");
            println!("posthouse webtransport on {wt_bound} cert-sha256={digest}");
            let wt_shared = shared.clone();
            tokio::spawn(async move { webtransport::serve(wt_shared, endpoint).await });
        }

        use std::io::Write;
        std::io::stdout().flush().ok();
        posthouse::serve_ws(shared, listener).await;
    });
}
