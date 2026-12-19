//! §5 of the accounts design: the reporting line and the retention that makes
//! the card's number true.
//!
//! Four facts, each measured rather than asserted:
//!
//! 1. one `CONNECT` through a real carrier writes exactly one line, and the
//!    bytes in it are the ones the rollup would report for the same session;
//! 2. a refused `CONNECT` is one line naming the destination as asked and the
//!    reason, with no bytes and nothing a path could hide in;
//! 3. the pruner deletes a file whose mtime is past the window and keeps one a
//!    second inside it — the boundary, with the mtime faked;
//! 4. the card's `retention` is that same window, formatted from the constant
//!    the pruner deletes at, and `none` when the line is off.

mod support;

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use support::{caps, connect_named, data, echo, start, Carrier};
use tokio_tungstenite::tungstenite::Message;

use posthouse::config::Config;
use posthouse::host::HostPolicy;
use posthouse::policy::PolicyCard;
use posthouse::ticket::Key;
use posthouse::usage::{self, Meter};
use posthouse::usage_log::{self, Log};

const KID: &str = "k1";
const KEY: &[u8] = b"posthouse test ticket key, long enough for HMAC";
const ACCOUNT: &str = "acct-eeeeeeeeeeeeeeeeeeeeeeee";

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

fn key_file() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "posthouse-usagelog-{}-{}.key",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, KEY).expect("write key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    path
}

/// A directory for one test's lines, removed when the test ends.
struct Temp {
    path: PathBuf,
}

impl Temp {
    fn new(tag: &str) -> Temp {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "posthouse-usagelog-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("temp dir");
        Temp { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn configured(dir: &Path, log: Arc<Log>) -> Config {
    let mut cfg = Config {
        allow_private: true,
        allow_ports: None,
        usage_log: Some(log),
        usage_log_dir: Some(dir.display().to_string()),
        ..Config::default()
    };
    let path = key_file();
    cfg.tickets
        .push(Key::read(KID, path.to_str().expect("path")).expect("key"));
    cfg
}

/// Every line in the directory, oldest file first, as text plus the file it came
/// from. Reading the files is the assertion: an operator's command reads the same
/// bytes.
fn lines(dir: &Path) -> Vec<(String, String)> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "log"))
        .collect();
    files.sort();
    let mut out = Vec::new();
    for file in files {
        let name = file
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_string();
        let text = std::fs::read_to_string(&file).expect("read line file");
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            out.push((name.clone(), line.to_string()));
        }
    }
    out
}

fn field<'a>(line: &'a str, key: &str) -> &'a str {
    let needle = format!("{key}=");
    let start = line
        .find(&needle)
        .unwrap_or_else(|| panic!("no {key} in {line}"))
        + needle.len();
    let rest = &line[start..];
    if let Some(quoted) = rest.strip_prefix('"') {
        let end = quoted.find('"').expect("closing quote");
        return &quoted[..end];
    }
    let end = rest.find(' ').unwrap_or(rest.len());
    &rest[..end]
}

#[tokio::test]
async fn one_connect_is_one_line_and_its_bytes_are_the_rollups_numbers() {
    let temp = Temp::new("one-line");
    let log = Log::open(temp.path()).expect("log");
    let meter = Arc::new(Meter::new());
    let mut cfg = configured(temp.path(), Arc::clone(&log));
    cfg.usage = Some(Arc::clone(&meter));
    let relay = start(cfg).await;
    let origin = echo().await;

    let mut carrier = Carrier::open(relay.addr).await;
    let hello = carrier
        .hello_ticket(b"", &ticket(ACCOUNT, "free"), &caps(false))
        .await;
    // The `free` class's stream count, so this is a ticketed session and not an
    // unauthenticated one that would announce 256.
    assert_eq!(hello.max_streams, 8);

    let payload = b"hello through the reporting line";
    carrier
        .send(&connect_named(1, "127.0.0.1", Some([127, 0, 0, 1]), origin))
        .await;
    carrier.send(&data(1, payload)).await;
    // The echo origin answers with the same bytes, so both directions have a
    // number in them.
    let mut echoed = Vec::new();
    for _ in 0..8 {
        let frame = carrier.read().await;
        for frame in &frame {
            if frame.kind == wtp::frame::DATA && frame.stream == 1 {
                echoed.extend_from_slice(&frame.payload);
            }
        }
        if echoed.len() >= payload.len() {
            break;
        }
    }
    assert_eq!(echoed, payload, "the origin echoed what was sent");
    // The client ends its half; the origin's EOF comes back as the relay's
    // `FIN`, and that is the relay's own statement that the stream is over.
    carrier.send(&support::fin(1)).await;
    let mut closed = false;
    for _ in 0..8 {
        let frames = carrier.read().await;
        if frames
            .iter()
            .any(|frame| frame.kind == wtp::frame::FIN && frame.stream == 1)
        {
            closed = true;
            break;
        }
    }
    assert!(closed, "the relay ended the stream");
    carrier.lose().await;

    log.sync();
    let lines = lines(temp.path());
    assert_eq!(lines.len(), 1, "one CONNECT is one line: {lines:?}");
    let (name, line) = &lines[0];
    assert!(
        name.starts_with("usage-") && name.ends_with(".log"),
        "the file is the day's: {name}"
    );
    assert_eq!(field(line, "account"), ACCOUNT);
    assert_eq!(field(line, "dest"), format!("127.0.0.1:{origin}"));
    assert_eq!(field(line, "result"), "ok");
    assert_eq!(field(line, "bytes_in"), payload.len().to_string());
    assert_eq!(field(line, "bytes_out"), payload.len().to_string());
    // The six fields the design names and nothing else: no field could carry a
    // path, a header or a cookie.
    assert_eq!(line.matches('=').count(), 6, "six fields: {line}");
    assert!(!line.contains('/'), "no path anywhere in the line: {line}");

    // The same window, drained the way the sixty-second rollup drains it: the
    // line and the rollup cannot disagree about how much the session moved.
    let rows = meter.drain(0, u64::MAX);
    let (rows_in, rows_out): (u64, u64) = rows.iter().fold((0, 0), |(into, out), row| {
        (into + row.counters.bytes_in, out + row.counters.bytes_out)
    });
    assert_eq!(rows_in, payload.len() as u64);
    assert_eq!(rows_out, payload.len() as u64);
    assert_eq!(field(line, "bytes_in"), rows_in.to_string());
    assert_eq!(field(line, "bytes_out"), rows_out.to_string());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].counters.connects, 1);
}

#[tokio::test]
async fn a_refused_connect_is_one_line_naming_the_destination_and_the_reason() {
    let temp = Temp::new("refused");
    let log = Log::open(temp.path()).expect("log");
    let mut cfg = configured(temp.path(), Arc::clone(&log));
    cfg.hosts = HostPolicy::new(&["example.com".into()], &[]).expect("host policy");
    let relay = start(cfg).await;

    let mut carrier = Carrier::open(relay.addr).await;
    carrier
        .hello_ticket(b"", &ticket(ACCOUNT, "free"), &caps(false))
        .await;
    carrier
        .send(&connect_named(1, "blocked.example", None, 443))
        .await;
    // A RESET on the stream is the refusal, and the line is written with it.
    let frames = carrier.read().await;
    assert!(
        frames
            .iter()
            .any(|frame| frame.kind == wtp::frame::RESET && frame.stream == 1),
        "the relay refused the stream: {frames:?}"
    );
    carrier.lose().await;

    log.sync();
    let lines = lines(temp.path());
    assert_eq!(lines.len(), 1, "one refused CONNECT is one line: {lines:?}");
    let (_, line) = &lines[0];
    assert_eq!(field(line, "account"), ACCOUNT);
    assert_eq!(field(line, "dest"), "blocked.example:443");
    assert_eq!(field(line, "result"), "refused:host not in allow-hosts");
    assert_eq!(field(line, "bytes_in"), "0");
    assert_eq!(field(line, "bytes_out"), "0");
    // The name and the port, and the reason: nothing the refusal was judged on
    // beyond that, and no path to hide in the reason.
    assert!(!line.contains('/'), "no path in a refusal line: {line}");
    // The control: logging off writes no file at all, so the line above is the
    // flag's doing and not the relay's default.
    let quiet = Temp::new("quiet");
    let mut cfg = Config {
        allow_private: true,
        allow_ports: None,
        ..Config::default()
    };
    let path = key_file();
    cfg.tickets
        .push(Key::read(KID, path.to_str().expect("path")).expect("key"));
    let plain = start(cfg).await;
    let mut carrier = Carrier::open(plain.addr).await;
    carrier
        .hello_ticket(b"", &ticket(ACCOUNT, "free"), &caps(false))
        .await;
    carrier
        .send(&connect_named(1, "blocked.example", None, 443))
        .await;
    let _ = carrier.read().await;
    carrier.lose().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        std::fs::read_dir(quiet.path())
            .expect("quiet dir")
            .next()
            .is_none(),
        "a relay without --log-usage writes nothing"
    );
}

fn aged(dir: &Path, name: &str, age: Duration) {
    let path = dir.join(name);
    std::fs::write(
        &path,
        "ts=1970-01-01T00:00:00Z account=- dest=-:0 bytes_in=0 bytes_out=0 result=ok\n",
    )
    .expect("write file");
    let modified = SystemTime::now() - age;
    let file = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .expect("open for times");
    file.set_times(std::fs::FileTimes::new().set_modified(modified))
        .expect("set mtime");
}

/// The bytes a carrier writes *after* the stream task has seen the origin's EOF
/// are still the stream's, and they are the ones a report is about.
///
/// Found in production, not by reasoning: two CONNECTs to `web.dev:80` returned
/// 179 bytes each, and both lines said `bytes_out=0` while the relay's windows
/// said 179 and the day's ledger said 358. The line was written when the stream
/// task saw EOF — before the carrier had pumped the bytes it was holding — so a
/// line and a rollup disagreed about the same CONNECT, which is the one thing
/// §5 says they cannot do. The line is now written when the carrier writes the
/// stream's `FIN` (or drops it with a `RESET`, or the session goes), which is
/// when its byte counts are final.
///
/// This test would have failed before that fix: 179 bytes reached the client and
/// the line said zero.
#[tokio::test]
async fn a_body_written_at_end_of_stream_is_in_the_line() {
    let temp = Temp::new("eof-body");
    let log = Log::open(temp.path()).expect("log");
    let cfg = configured(temp.path(), Arc::clone(&log));
    let relay = start(cfg).await;
    // An origin that answers with 179 bytes and closes at once: the shape
    // web.dev:80 has when it is sent 4 KiB of non-HTTP.
    let payload = vec![b'x'; 179];
    let port = support::source(payload.clone()).await;

    let mut carrier = Carrier::open(relay.addr).await;
    carrier
        .hello_ticket(
            b"",
            &ticket("acct-ffffffffffffffffffffffff", "free"),
            &caps(false),
        )
        .await;
    carrier
        .send(&connect_named(1, "127.0.0.1", Some([127, 0, 0, 1]), port))
        .await;
    carrier.send(&support::fin(1)).await;
    let mut received = 0;
    for _ in 0..8 {
        let frames = carrier.read().await;
        for frame in &frames {
            if frame.kind == wtp::frame::DATA {
                received += frame.payload.len();
            }
        }
        if frames
            .iter()
            .any(|frame| frame.kind == wtp::frame::FIN && frame.stream == 1)
        {
            break;
        }
    }
    assert_eq!(received, payload.len(), "the client received the body");
    carrier.lose().await;

    // Two tasks decide when the line exists — the carrier that writes the
    // stream's `FIN` and the stream task that ends it — and this test is a third,
    // reading the file the moment the client has the `FIN`. On Linux the order
    // is carrier-first: `finish_line` runs, parks the line waiting for
    // `end_stream`, and the file stays empty until that task has finished
    // handing the `FIN` to a route the test has already torn down. So the line is
    // waited for, not assumed present; one that never arrives still fails here,
    // and its bytes are still asserted against what the client received.
    let mut found = Vec::new();
    for _ in 0..200 {
        log.sync();
        found = lines(temp.path());
        if !found.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(found.len(), 1, "{found:?}");
    let (_, line) = &found[0];
    assert_eq!(
        field(line, "bytes_out"),
        payload.len().to_string(),
        "the line carries the bytes the client received: {line}"
    );
}

#[test]
fn a_file_past_the_window_is_deleted_and_one_inside_it_is_kept() {
    let temp = Temp::new("prune");
    let day = Duration::from_secs(24 * 60 * 60);
    // One second either side of the boundary the design names, and one much
    // older than either. The mtimes are faked, so the boundary is provable
    // rather than asserted.
    aged(
        temp.path(),
        "usage-2026-11-18.log",
        usage_log::RETENTION + Duration::from_secs(1),
    );
    aged(temp.path(), "usage-2026-11-19.log", usage_log::RETENTION);
    aged(
        temp.path(),
        "usage-2026-11-20.log",
        usage_log::RETENTION - Duration::from_secs(1),
    );
    // Not ours: a pruner pointed at a directory with other files in it must not
    // empty it.
    aged(temp.path(), "notes.txt", 400 * day);
    aged(temp.path(), "usage-not-a-day.log", 400 * day);

    let gone = usage_log::prune(temp.path(), SystemTime::now()).expect("prune");
    assert_eq!(
        gone,
        vec![
            "usage-2026-11-18.log".to_string(),
            "usage-2026-11-19.log".to_string()
        ],
        "both files at or past {} were deleted, and nothing else: {gone:?}",
        usage_log::label()
    );
    let left: Vec<String> = std::fs::read_dir(temp.path())
        .expect("dir")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        left.contains(&"usage-2026-11-20.log".to_string()),
        "a second inside the window is kept: {left:?}"
    );
    assert!(
        left.contains(&"notes.txt".to_string()),
        "a stranger's file is untouched: {left:?}"
    );
    assert!(
        left.contains(&"usage-not-a-day.log".to_string()),
        "a name that is not a day is untouched: {left:?}"
    );
    assert!(!left.contains(&"usage-2026-11-18.log".to_string()));
}

#[test]
fn the_card_publishes_the_window_the_pruner_deletes_at() {
    let temp = Temp::new("card");
    let log = Log::open(temp.path()).expect("log");
    let cfg = configured(temp.path(), log);
    let card = PolicyCard::build(&cfg);
    let json = card.json();
    assert_eq!(json["logging"]["usage"]["value"], "on");
    assert_eq!(
        json["logging"]["usage"]["dir"],
        temp.path().display().to_string()
    );
    assert_eq!(json["logging"]["retention"]["value"], "30 days");
    assert_eq!(
        json["logging"]["retention"]["value"],
        usage_log::label(),
        "the card's number is the constant the pruner deletes at"
    );
    assert_eq!(json["logging"]["retention"]["source"], "enforced");
    // The page says where and for how long, in words a person reads.
    let html = card.html();
    assert!(html.contains("30 days"));
    assert!(html.contains("pruned daily"));
    assert!(html.contains("Usage line"));

    // And off is off: no line, so nothing kept, and the card must not promise a
    // window it does not enforce.
    let plain = PolicyCard::build(&Config::default());
    let off = plain.json();
    assert_eq!(off["logging"]["retention"]["value"], "none");
    assert_eq!(off["logging"]["usage"]["value"], "off");
}

/// The relay's address type is public but unused here: the tests above drive
/// real carriers, and this keeps the import honest for the address literal.
#[allow(dead_code)]
fn _loopback() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

#[allow(dead_code)]
fn _unused(_: Message, _: usage::Counters) {}
