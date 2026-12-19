//! `posthouse [--flag=value ...]`: see `--help`, or `cli::usage`.
//!
//! The listener prints the address it bound, so a harness can start it on port 0
//! and read the real number back. With `--wt-port` it also serves WebTransport
//! and prints the certificate digest a client pins.
//!
//! Every flag is checked before a socket is bound: a mistyped `--allow-hosts` is
//! an open proxy, and a mistyped `--policy-port` is a deployment that publishes
//! no card while looking configured, so the command line is refused rather than
//! sampled for the parts this build happens to understand.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::time::Duration;

use posthouse::cli::{self, Failure, Options};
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

/// One destination-name list, from `--name=` or `--name-file=`, never both: two
/// sources for one list is a mistake, not a union.
struct List {
    entries: Vec<String>,
    /// `--name=any`: the gate is off on purpose, and the policy line says so.
    any: bool,
}

fn list(opts: &Options, name: &str, file: &str) -> List {
    let inline = opts.text(name);
    let path = opts.text(file);
    if inline.is_some() && path.is_some() {
        die(&format!("--{name} and --{file} are one list: pass one"));
    }
    if let Some(value) = inline {
        if value.trim().eq_ignore_ascii_case("any") {
            return List {
                entries: Vec::new(),
                any: true,
            };
        }
        return List {
            entries: posthouse::host::split_list(value),
            any: false,
        };
    }
    let entries = path.map_or_else(Vec::new, |path| {
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|err| die(&format!("--{file}={path}: {err}")));
        posthouse::host::split_list(&text)
    });
    List {
        entries,
        any: false,
    }
}

fn main() {
    let opts = match cli::parse(std::env::args().skip(1)) {
        Ok(opts) => opts,
        Err(Failure::Help) => {
            print!("{}", cli::usage());
            return;
        }
        Err(failure) => {
            eprintln!("posthouse: {failure}");
            eprintln!();
            eprint!("{}", cli::usage());
            std::process::exit(2);
        }
    };

    let mut cfg = Config::default();
    if opts.present("allow-private") {
        cfg.allow_private = true;
    }
    if let Some(ports) = opts.ports("ports") {
        cfg.allow_ports = ports;
    }
    // §6.3, §13: which destinations this relay serves by name. Absent, it
    // serves any public host on an allowed port, and the policy line says so —
    // an operator who forgot the flag must not have to infer it. `any` is the
    // explicit spelling of that, the way `--ports=any` is.
    let allow = list(&opts, "allow-hosts", "allow-hosts-file");
    let deny = list(&opts, "deny-hosts", "deny-hosts-file");
    if deny.any {
        die("--deny-hosts=any would deny every destination: run no relay instead");
    }
    cfg.hosts = match posthouse::host::HostPolicy::new(&allow.entries, &deny.entries) {
        Ok(policy) => policy,
        Err(err) => die(&err),
    };
    if let Some(value) = opts.u32("max-streams") {
        cfg.max_streams = value;
    }
    if let Some(value) = opts.u64("idle-ms") {
        cfg.idle_timeout = Duration::from_millis(value);
    }
    if let Some(value) = opts.u64("grace-ms") {
        cfg.session_grace = Duration::from_millis(value);
    }
    // A5's retention budgets: what a session keeps for a reattach, and for how
    // long. `--session-resume=off` turns the capability and the grace window
    // off together, so a relay never advertises a session it would not keep.
    if opts.switch("session-resume") == Some(false) {
        cfg.session_resume = false;
    }
    if opts.switch("stream-resume") == Some(false) {
        cfg.stream_resume = false;
    }
    if let Some(value) = opts.usize("retained-streams") {
        cfg.retained_streams = value;
    }
    if let Some(value) = opts.usize("retained-bytes") {
        cfg.retained_bytes = value;
    }
    if let Some(value) = opts.usize("max-conn-per-ip") {
        cfg.max_connections_per_ip = value;
    }
    // The session table's ceiling, raised by a load harness that has to hold
    // more sessions than a default deployment is sized for.
    if let Some(value) = opts.usize("max-sessions") {
        cfg.max_sessions = value;
    }
    // §0 of the accounts design (accounts-and-quotas.md):
    // the peers whose forwarded client address this relay believes. Absent, the
    // peer is the client, which behind a TLS proxy is one bucket for the world.
    cfg.trusted_proxies = opts.nets("trusted-proxy");
    // §1: the account ticket this relay verifies locally. Absent, the `HELLO`
    // token field is not read at all — the relay a client meets today — and the
    // card says so. A key file that cannot be read, is short, or is readable by
    // another account stops the relay: a deployment that believes it verifies
    // and does not is worse than one that never tried.
    let key_files = opts.key_files("ticket-key");
    // A kid given twice is a rotation the operator has already got wrong, and it
    // is answered before any file is read so the message names that and not
    // whichever file happens to be short.
    for (index, (kid, _)) in key_files.iter().enumerate() {
        if key_files[..index].iter().any(|(seen, _)| seen == kid) {
            die(&format!(
                "--ticket-key={kid}: that kid is given more than once"
            ));
        }
    }
    for (kid, path) in key_files {
        let key = posthouse::ticket::Key::read(kid, path).unwrap_or_else(|err| die(&err));
        cfg.tickets.push(key);
    }
    // §4: the deny list. Read here so a file that cannot be read stops the relay
    // before it binds — an operator who configured a list and got a relay that
    // denies nobody has a suspension that does not suspend. Without a ticket key
    // no ticket verifies, so the list could never be consulted: that combination
    // stops the relay rather than being accepted and ignored.
    if let Some(path) = opts.text("deny-file") {
        if cfg.tickets.is_empty() {
            die("--deny-file needs a --ticket-key: the list is checked when a ticket verifies, and without a key no ticket verifies");
        }
        cfg.deny = Some(std::sync::Arc::new(
            posthouse::deny::Deny::read(path).unwrap_or_else(|err| die(&err)),
        ));
    }
    // §3's wall, for a session with no class: a ticket's class supplies its own
    // number (`--ticket-key` deployments), and this is the relay-wide default a
    // deployment without classes can state. `0` is off, which is what every
    // deployment ran before §3 existed.
    if let Some(value) = opts.u64("session-byte-limit") {
        cfg.session_byte_limit = value;
    }
    // A3's policy knobs, so the gate can drive the bounds instead of trusting
    // them: the UDP port allowlist, the accepted datagram size, the association
    // cap, the rates and the idle timeout.
    if let Some(ports) = opts.ports("udp-ports") {
        cfg.udp_ports = ports;
    }
    if let Some(value) = opts.u16("max-datagram") {
        cfg.max_datagram = value;
    }
    if let Some(value) = opts.usize("max-udp") {
        cfg.max_udp_associations = value;
    }
    if let Some(value) = opts.u32("udp-rate") {
        cfg.udp_in_rate = value;
        cfg.udp_in_burst = value;
    }
    if let Some(value) = opts.u32("udp-session-rate") {
        cfg.udp_session_rate = value;
        cfg.udp_session_burst = value;
    }
    if let Some(value) = opts.u32("udp-out-rate") {
        cfg.udp_out_rate = value;
        cfg.udp_out_burst = value;
    }
    if let Some(value) = opts.u64("udp-idle-ms") {
        cfg.udp_idle_timeout = Duration::from_millis(value);
    }
    let port: u16 = opts.u16("port").unwrap_or(8081);
    let host = opts.text("host").unwrap_or("127.0.0.1").to_string();
    let threads: usize = opts.usize("threads").unwrap_or(0);
    let wt_port: Option<u16> = opts.u16("wt-port");
    let wt_cert = opts.text("wt-cert");
    let wt_key = opts.text("wt-key");
    cfg.webtransport = wt_port.is_some();

    // Which values the operator chose, so the policy card publishes a default as
    // a default rather than as a decision.
    cfg.sources.ports = opts.present("ports");
    cfg.sources.udp_ports = opts.present("udp-ports");
    cfg.sources.hosts = opts.present("allow-hosts")
        || opts.present("allow-hosts-file")
        || opts.present("deny-hosts")
        || opts.present("deny-hosts-file");
    cfg.sources.private_ranges = opts.present("allow-private");
    cfg.sources.trusted_proxies = opts.present("trusted-proxy");
    cfg.sources.ticket_keys = opts.present("ticket-key");
    cfg.sources.ticket_deny = opts.present("deny-file");
    cfg.sources.session_byte_limit = opts.present("session-byte-limit");
    cfg.sources.connections_per_ip = opts.present("max-conn-per-ip");
    cfg.sources.streams_per_carrier = opts.present("max-streams");
    cfg.sources.session_grace_ms = opts.present("grace-ms");
    cfg.sources.retained_streams = opts.present("retained-streams");
    cfg.sources.retained_bytes = opts.present("retained-bytes");
    cfg.sources.datagrams = opts.present("udp-ports")
        || opts.present("max-datagram")
        || opts.present("max-udp")
        || opts.present("udp-rate")
        || opts.present("udp-session-rate")
        || opts.present("udp-out-rate")
        || opts.present("udp-idle-ms");

    // §3: the rollup. A usage counter with nowhere to go is a counter that costs
    // an allocation per frame for nothing, so the flag turns the counters on; a
    // URL with no key to sign it with is refused, because an unsigned rollup is
    // one the front is right to drop.
    let usage_target = match opts.text("usage-url") {
        None => None,
        Some(url) => {
            let Some(key) = cfg.tickets.first() else {
                die("--usage-url needs a --ticket-key: a rollup is signed with the key a ticket is signed with");
            };
            let target = posthouse::usage::Target::parse(url, key.kid(), key.secret().to_vec())
                .unwrap_or_else(|err| die(&err));
            cfg.usage_url = Some(url.to_string());
            cfg.usage = Some(std::sync::Arc::new(posthouse::usage::Meter::new()));
            Some(target)
        }
    };

    // A certificate this relay would not use, and a declaration it would never
    // publish, are the same failure as a misspelled flag: the operator believes
    // they configured something and nothing says otherwise.
    if wt_cert.is_some() != wt_key.is_some() {
        die("--wt-cert and --wt-key are one certificate: pass both or neither");
    }
    if wt_cert.is_some() && wt_port.is_none() {
        die("--wt-cert and --wt-key belong to --wt-port: without it the certificate is unused");
    }
    // The policy card (draft 02 §13, docs/design/009-policy-card.md in
    // getwtp/wayfarer). The file supplies only what the software cannot know;
    // the flag is what the relay enforces and wins over the file whichever
    // order the two appear in.
    if let Some(path) = opts.text("policy-file") {
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|err| die(&format!("--policy-file={path}: {err}")));
        cfg.declaration =
            posthouse::policy::Declaration::parse(&text).unwrap_or_else(|err| die(&err));
    }
    let policy_port: Option<u16> = opts.u16("policy-port");
    if policy_port.is_none() && opts.present("policy-file") {
        die("--policy-file names what the card publishes: it is unused without --policy-port");
    }
    let policy_host = opts.text("policy-host").unwrap_or("127.0.0.1").to_string();
    let declared_logging = cfg.declaration.logging.destinations;
    let log_flag = opts.switch("log-destinations");
    cfg.log_destinations = log_flag.unwrap_or_else(|| declared_logging.unwrap_or(true));
    cfg.sources.logging_destinations = log_flag.is_some() || declared_logging.is_some();

    // §5: the reporting line. Off unless asked for, and the directory is not
    // optional when it is asked for: a line with nowhere to go is a promise the
    // card would then publish and nothing keeps. Two flags rather than one
    // because `--log-destinations` writes to stderr, where the retention is the
    // journal's and not this relay's — folding them would make the card's number
    // cover lines nothing here prunes.
    let log_usage = opts.present("log-usage");
    let usage_log_dir = opts.text("usage-log-dir");
    match (log_usage, usage_log_dir) {
        (true, None) => die(
            "--log-usage needs --usage-log-dir=DIR: the line has to be kept somewhere the pruner can delete it from",
        ),
        (false, Some(_)) => die("--usage-log-dir is unused without --log-usage"),
        (false, None) => {}
        (true, Some(dir)) => {
            cfg.usage_log = Some(
                posthouse::usage_log::Log::open(dir)
                    .unwrap_or_else(|err| die(&format!("--usage-log-dir={dir}: {err}"))),
            );
            cfg.usage_log_dir = Some(dir.to_string());
            cfg.sources.log_usage = true;
        }
    }

    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder.enable_all();
    if threads > 0 {
        builder.worker_threads(threads);
    }
    let runtime = builder.build().expect("runtime");

    runtime.block_on(async move {
        let addr: SocketAddr = format!("{host}:{port}")
            .parse()
            .unwrap_or_else(|err| die(&format!("--host={host} --port={port}: {err}")));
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
                    die(&format!(
                        "--policy-port={policy_port}: cannot bind {policy_addr}: {err}"
                    ))
                });
                let bound = listener.local_addr().expect("policy address");
                let card = std::sync::Arc::new(posthouse::policy::PolicyCard::build(&cfg));
                Some((listener, bound, card))
            }
        };
        let listener = TcpListener::bind(addr).await.unwrap_or_else(|err| {
            die(&format!(
                "--host={host} --port={port}: cannot bind {addr}: {err}"
            ))
        });
        let bound = listener.local_addr().expect("local address");
        println!("posthouse listening on {bound}");
        // §13: the host policy is stated, never inferred. An operator who left
        // the list off is running an open proxy, and this line says so in those
        // words instead of leaving it to be read off the flags.
        println!(
            "{}",
            policy_line(
                &cfg,
                &allow.entries,
                &deny.entries,
                policy.as_ref().map(|(_, addr, _)| *addr)
            )
        );
        if let Some((_, card_addr, _)) = &policy {
            println!("posthouse policy card on http://{card_addr}/policy (read-only, no account)");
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

        // §3: the reporter is spawned before the listener, so a window that
        // closes in the first minute has somewhere to go. It never blocks a
        // carrier: a failed post is a log line and a retry.
        if let (Some(target), Some(meter)) =
            (usage_target, cfg.usage.as_ref().map(std::sync::Arc::clone))
        {
            println!(
                "posthouse usage rollup to {} every {} s (signed kid {})",
                target.host,
                posthouse::usage::WINDOW.as_secs(),
                target.kid
            );
            tokio::spawn(posthouse::usage::report(
                meter,
                target,
                posthouse::usage::WINDOW,
            ));
        }
        let shared = Shared::new(cfg);
        if let Some((policy_listener, _, card)) = policy {
            tokio::spawn(async move { posthouse::policy::serve(policy_listener, card).await });
        }
        if let Some(wt_port) = wt_port {
            let identity = match (wt_cert, wt_key) {
                (Some(cert), Some(key)) => Identity::load_pemfiles(cert, key)
                    .await
                    .unwrap_or_else(|err| die(&format!("--wt-cert={cert}: {err}"))),
                _ => Identity::self_signed(["localhost", "127.0.0.1"])
                    .expect("self-signed certificate"),
            };
            let digest = identity.certificate_chain().as_slice()[0]
                .hash()
                .fmt(Sha256DigestFmt::DottedHex);
            let wt_bind: SocketAddr = format!("{host}:{wt_port}")
                .parse()
                .unwrap_or_else(|err| die(&format!("--host={host} --wt-port={wt_port}: {err}")));
            let endpoint: Endpoint<ServerSide> = webtransport::bind(wt_bind, identity)
                .unwrap_or_else(|err| die(&format!("--wt-port={wt_port}: cannot bind: {err}")));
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

/// The effective policy in one line: every setting that decides what this relay
/// dials, keeps, limits or logs. An operator who mistyped a flag would otherwise
/// have to infer the deployment from what they think they typed.
fn policy_line(
    cfg: &Config,
    allow: &[String],
    deny: &[String],
    card: Option<SocketAddr>,
) -> String {
    let ports = |list: &Option<Vec<u16>>| match list {
        None => "any".to_string(),
        Some(ports) => ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(","),
    };
    let names = |list: &[String], open: &str| {
        if list.is_empty() {
            open.to_string()
        } else {
            list.join(",")
        }
    };
    let on_off = |value: bool| if value { "on" } else { "off" };
    let trusted = |list: &[posthouse::client::Net]| {
        if list.is_empty() {
            "none".to_string()
        } else {
            list.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        }
    };
    let mut line = String::from("posthouse policy");
    let _ = write!(
        line,
        " ports={} private={} allow_hosts={} deny_hosts={} policy_card={} log_destinations={} log_usage={}",
        ports(&cfg.allow_ports),
        cfg.allow_private,
        names(allow, "any"),
        names(deny, "none"),
        card.map_or_else(|| "off".to_string(), |addr| addr.to_string()),
        on_off(cfg.log_destinations),
        match &cfg.usage_log_dir {
            Some(dir) => format!("{dir} ({} days)", posthouse::usage_log::RETENTION_DAYS),
            None => "off".to_string(),
        },
    );
    let _ = write!(
        line,
        " max_streams={} max_conn_per_ip={} max_sessions={} idle_ms={}",
        cfg.max_streams,
        cfg.max_connections_per_ip,
        cfg.max_sessions,
        cfg.idle_timeout.as_millis(),
    );
    let _ = write!(
        line,
        " session_resume={} stream_resume={} grace_ms={} retained_streams={} retained_bytes={}",
        on_off(cfg.session_resume),
        on_off(cfg.stream_resume),
        cfg.session_grace.as_millis(),
        cfg.retained_streams,
        cfg.retained_bytes,
    );
    let _ = write!(
        line,
        " trusted_proxies={} webtransport={} udp_ports={} max_datagram={} max_udp={} udp_rate={} \
         udp_session_rate={} udp_out_rate={} udp_idle_ms={}",
        trusted(&cfg.trusted_proxies),
        on_off(cfg.webtransport),
        ports(&cfg.udp_ports),
        cfg.max_datagram,
        cfg.max_udp_associations,
        cfg.udp_in_rate,
        cfg.udp_session_rate,
        cfg.udp_out_rate,
        cfg.udp_idle_timeout.as_millis(),
    );
    // §3: the two numbers a deployment gets from outside the flags it already
    // prints — the wall for a session with no class, and where usage goes. Said
    // here because neither is on the card: the card publishes policy a client is
    // held to, and these are the operator's own bookkeeping.
    let _ = write!(
        line,
        " session_byte_limit={} usage={}",
        cfg.session_byte_limit,
        cfg.usage_url
            .as_deref()
            .map_or_else(|| "off".to_string(), |url| url.to_string()),
    );
    if cfg.hosts.is_open() {
        line.push_str(
            " — no host allowlist: this relay carries any public host on an allowed port \
             (an open proxy)",
        );
    }
    line
}
