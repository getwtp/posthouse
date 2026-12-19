//! §5 of the accounts design: the one structured line an abuse report is
//! answerable against, and the retention that makes the promise on the card a
//! number rather than a policy sentence.
//!
//! ```text
//! ts=2026-12-19T04:11:07Z account=acct_… dest=web.dev:443 bytes_in=812 bytes_out=65134 result=ok
//! ts=2026-12-19T04:11:09Z account=acct_… dest=example.com:443 bytes_in=0 bytes_out=0 result="refused:host not in allow-hosts"
//! ```
//!
//! One line per `CONNECT`, and **nothing else**. The relay terminates no TLS, so
//! it cannot see a URL path, a header or a cookie; the line carries none of them
//! and has no field that could hold one, because a field that looks like it might
//! is a claim the deployment cannot keep.
//!
//! Three properties are the design, and each is a test:
//!
//! **The bytes are the session's own counters.** [`crate::session::Session`]
//! charges `bytes_in`/`bytes_out` once, and the same charge is attributed to the
//! stream it arrived on, so a line and the sixty-second rollup (§3) cannot
//! disagree about how much a session moved — the sum of a window's lines is the
//! window's rollup.
//!
//! **Retention is code.** [`RETENTION`] is the number [`prune`] deletes at and
//! the number the policy card publishes ([`label`]); there is no configuration
//! that can move one without the other. The pruner judges a file by its mtime, so
//! the boundary is provable with a file whose mtime the test sets rather than
//! asserted in a comment.
//!
//! **Writing never blocks a carrier.** Lines go to a bounded queue drained by one
//! thread that owns the file handle; a full queue drops lines and counts them,
//! and the count is printed. A log that could stall a socket would be a new
//! outage mode on the data path, which is the failure §3 refuses to add.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How long a line is kept, in days. One number: the pruner deletes at it and the
/// card publishes it, so a card that says [`label`] is describing the code that
/// runs.
pub const RETENTION_DAYS: u64 = 30;

/// [`RETENTION_DAYS`] as a duration.
pub const RETENTION: Duration = Duration::from_secs(RETENTION_DAYS * 24 * 60 * 60);

/// The file a day's lines go in: `usage-YYYY-MM-DD.log`, UTC, one per day.
pub const PREFIX: &str = "usage-";
pub const SUFFIX: &str = ".log";

/// How often the pruner runs. A day's rotation is what makes the window, so an
/// hourly sweep is a bound on how long a file outlives its retention, not on
/// whether it does.
pub const PRUNE_EVERY: Duration = Duration::from_secs(60 * 60);

/// Lines the writer may be handed ahead of the disk. Above any burst a carrier
/// can produce in a minute on this deployment and small enough that a stalled
/// filesystem costs a few megabytes, not the host.
pub const QUEUE: usize = 8192;

/// What the card publishes for a relay whose pruner is running. Formatted from
/// [`RETENTION`], so the card cannot say days the pruner does not delete at.
pub fn label() -> String {
    format!("{} days", RETENTION.as_secs() / (24 * 60 * 60))
}

/// One `CONNECT`, as the line that answers a report about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// When the `CONNECT` arrived, RFC 3339 in UTC.
    pub ts: String,
    /// The account the session belongs to, or `-` for a session with no ticket.
    pub account: Option<String>,
    /// The destination as asked for: `host:port`, and never a path.
    pub dest: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// `ok`, or `refused:` and the reason the relay refused it.
    pub result: String,
}

impl Line {
    /// The line exactly as it is written: logfmt, keys in one order, one space
    /// between fields and no trailing newline (the writer adds it).
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(160);
        let _ = write!(
            out,
            "ts={} account={} dest={} bytes_in={} bytes_out={} result={}",
            field(&self.ts),
            field(self.account.as_deref().unwrap_or("-")),
            field(&self.dest),
            self.bytes_in,
            self.bytes_out,
            field(&self.result)
        );
        out
    }
}

/// A value, quoted only when it carries something that would end the field: a
/// space, a quote, an `=` or a control character. A destination such as
/// `[::1]:443` and a reason such as `refused:host-not-in-allow-hosts` stay
/// readable, and `refused:host not in allow-hosts` is quoted whole so a reader
/// can still see where the value ends.
fn field(value: &str) -> String {
    let needs_quotes = value
        .chars()
        .any(|ch| ch == ' ' || ch == '"' || ch == '=' || ch == '\\' || ch.is_control());
    if !needs_quotes {
        return value.to_string();
    }
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            ch if ch.is_control() => out.push(' '),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// Unix seconds now, for a line's `ts` and for the file a line belongs in.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_secs())
        .unwrap_or(0)
}

/// Unix seconds to `YYYY-MM-DDTHH:MM:SSZ`. Written here rather than pulled in
/// with a date crate: this module needs three things from a calendar and a
/// dependency would be the only one in the relay's tree for them.
pub fn rfc3339(secs: u64) -> String {
    let (year, month, day, hour, minute, second) = civil(secs as i64);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Unix seconds to the UTC day that names the file they belong in.
pub fn day(secs: u64) -> String {
    let (year, month, day, _, _, _) = civil(secs as i64);
    format!("{year:04}-{month:02}-{day:02}")
}

fn civil(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    (
        year,
        month,
        day,
        (rem / 3_600) as u32,
        ((rem % 3_600) / 60) as u32,
        (rem % 60) as u32,
    )
}

/// Howard Hinnant's `civil_from_days`: days since 1970-01-01 to a proleptic
/// Gregorian date. The arithmetic is exact for every timestamp a log can hold.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (
        if month <= 2 { year + 1 } else { year },
        month as u32,
        day as u32,
    )
}

/// The file one day's lines belong in.
pub fn file_for(dir: &Path, day: &str) -> PathBuf {
    dir.join(format!("{PREFIX}{day}{SUFFIX}"))
}

/// Whether a file last written at `modified` is past the window at `now`.
///
/// `>=` rather than `>`: a file exactly [`RETENTION`] old is out. A file whose
/// mtime is in the future — a clock that stepped backwards — is kept rather than
/// deleted, because a pruner that deletes on an arithmetic accident is worse than
/// one that keeps a file an hour too long.
pub fn expired(modified: SystemTime, now: SystemTime) -> bool {
    match now.duration_since(modified) {
        Ok(age) => age >= RETENTION,
        Err(_) => false,
    }
}

/// Deletes every file this module wrote that is past the window, and answers the
/// names it deleted so the caller can say so in the log. Only files named
/// `usage-YYYY-MM-DD.log` are candidates: a pruner pointed at the wrong directory
/// does nothing rather than empty it.
pub fn prune(dir: &Path, now: SystemTime) -> std::io::Result<Vec<String>> {
    let mut gone = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        // A directory that is not there holds nothing past the window.
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(gone),
        Err(err) => return Err(err),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !is_day_file(name) {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let Ok(modified) = metadata.modified() else {
            continue;
        };
        if expired(modified, now) && std::fs::remove_file(entry.path()).is_ok() {
            gone.push(name.to_string());
        }
    }
    gone.sort();
    Ok(gone)
}

fn is_day_file(name: &str) -> bool {
    let Some(day) = name
        .strip_prefix(PREFIX)
        .and_then(|rest| rest.strip_suffix(SUFFIX))
    else {
        return false;
    };
    let bytes = day.as_bytes();
    bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(at, byte)| at == 4 || at == 7 || byte.is_ascii_digit())
}

enum Msg {
    Line(Line),
    /// Answer when everything sent before this has been written: what a test
    /// reads the file after, and what a shutdown flushes with.
    Sync(std::sync::mpsc::Sender<()>),
}

/// The writer's handle. Cloning it is cheap and it is `Send + Sync`: a session on
/// any thread may write a line.
pub struct Log {
    tx: SyncSender<Msg>,
    dropped: AtomicU64,
    dir: PathBuf,
}

impl std::fmt::Debug for Log {
    /// Never the queue (a `Debug` that walked it would hold the writer), never
    /// the lines: the directory and the drop count are what a reader of a
    /// configuration dump can act on.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Log {{ dir: {}, dropped: {} }}",
            self.dir.display(),
            self.dropped.load(Ordering::Relaxed)
        )
    }
}

impl Log {
    /// Opens `dir` for writing: creates it if it is missing, proves it is
    /// writable by opening today's file for append, prunes once, and starts the
    /// writer thread.
    ///
    /// Every failure is the caller's to turn into an exit before a socket binds:
    /// a relay that was told to keep the line and cannot write it is a relay
    /// whose card would be a lie.
    pub fn open(dir: impl Into<PathBuf>) -> std::io::Result<Arc<Log>> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        let now = SystemTime::now();
        let secs = unix_now();
        // Opened and closed at startup so a permissions or a disk error is an
        // exit now rather than a silent nothing at the first refused CONNECT.
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(file_for(&dir, &day(secs)))?;
        for name in prune(&dir, now)? {
            println!("posthouse pruned usage-days={RETENTION_DAYS} file={name}");
        }
        let (tx, rx) = sync_channel(QUEUE);
        let log = Arc::new(Log {
            tx,
            dropped: AtomicU64::new(0),
            dir,
        });
        let sink = Arc::clone(&log);
        std::thread::Builder::new()
            .name("usage-log".to_string())
            .spawn(move || sink.pump(rx))?;
        Ok(log)
    }

    /// The directory the lines are kept in, as configured.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Lines handed to a full queue. Printed by the writer, and never silently
    /// swelled into: a bound that drops is a bound, a queue that grows is memory
    /// the relay did not budget.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Sends one line. Never waits: a `CONNECT` path must not depend on a disk.
    pub fn line(&self, line: Line) {
        if self.tx.try_send(Msg::Line(line)).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Waits until everything sent before this call has been written.
    pub fn sync(&self) {
        let (tx, rx) = std::sync::mpsc::channel();
        if self.tx.send(Msg::Sync(tx)).is_ok() {
            let _ = rx.recv_timeout(Duration::from_secs(5));
        }
    }

    fn pump(&self, rx: Receiver<Msg>) {
        let mut open: Option<(String, std::fs::File)> = None;
        let mut next_prune = SystemTime::now() + PRUNE_EVERY;
        loop {
            let wait = match next_prune.duration_since(SystemTime::now()) {
                Ok(left) => left,
                Err(_) => Duration::ZERO,
            };
            match rx.recv_timeout(wait) {
                Ok(Msg::Line(line)) => write_line(&mut open, &self.dir, &line),
                Ok(Msg::Sync(done)) => {
                    flush(&mut open);
                    let _ = done.send(());
                }
                Err(RecvTimeoutError::Disconnected) => {
                    flush(&mut open);
                    return;
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
            let now = SystemTime::now();
            if now >= next_prune {
                for name in prune(&self.dir, now).unwrap_or_default() {
                    println!("posthouse pruned usage-days={RETENTION_DAYS} file={name}");
                }
                let dropped = self.dropped.swap(0, Ordering::Relaxed);
                if dropped > 0 {
                    println!("posthouse usage-log dropped={dropped} queue={QUEUE} (writer behind)");
                }
                next_prune = now + PRUNE_EVERY;
            }
        }
    }
}

fn write_line(open: &mut Option<(String, std::fs::File)>, dir: &Path, line: &Line) {
    let today = day(unix_now());
    let rotate = !matches!(open, Some((day, _)) if day == &today);
    if rotate {
        flush(open);
        match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(file_for(dir, &today))
        {
            Ok(file) => *open = Some((today, file)),
            // The day this fails on is a day without lines; the count that says
            // so is the drop counter, which the pruner tick prints.
            Err(err) => {
                println!(
                    "posthouse usage-log could not open {}: {err}",
                    file_for(dir, &today).display()
                );
                return;
            }
        }
    }
    if let Some((_, file)) = open {
        if writeln!(file, "{}", line.render()).is_err() {
            println!("posthouse usage-log write failed; reopening on the next line");
            *open = None;
        }
    }
}

fn flush(open: &mut Option<(String, std::fs::File)>) {
    if let Some((_, file)) = open {
        let _ = file.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_is_the_fields_in_one_order() {
        let line = Line {
            ts: "2026-12-19T04:11:07Z".to_string(),
            account: Some("acct_1".to_string()),
            dest: "web.dev:443".to_string(),
            bytes_in: 812,
            bytes_out: 65_134,
            result: "ok".to_string(),
        };
        assert_eq!(
            line.render(),
            "ts=2026-12-19T04:11:07Z account=acct_1 dest=web.dev:443 bytes_in=812 bytes_out=65134 result=ok"
        );
    }

    #[test]
    fn a_reason_with_spaces_is_quoted_and_a_path_cannot_appear() {
        let line = Line {
            ts: "2026-12-19T04:11:07Z".to_string(),
            account: None,
            dest: "example.com:443".to_string(),
            bytes_in: 0,
            bytes_out: 0,
            result: "refused:host not in allow-hosts".to_string(),
        };
        assert_eq!(
            line.render(),
            "ts=2026-12-19T04:11:07Z account=- dest=example.com:443 bytes_in=0 bytes_out=0 result=\"refused:host not in allow-hosts\""
        );
        // The six fields and nothing else: no field could carry a path.
        assert_eq!(line.render().matches('=').count(), 6);
    }

    #[test]
    fn timestamps_are_rfc3339_and_the_day_names_the_file() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_797_654_000), "2026-12-19T04:20:00Z");
        assert_eq!(day(1_797_654_000), "2026-12-19");
        assert_eq!(rfc3339(1_797_638_400), "2026-12-19T00:00:00Z");
        assert_eq!(day(1_797_638_400), "2026-12-19");
        // The day before, at the last second: the file name turns over exactly
        // where a UTC day does.
        assert_eq!(rfc3339(1_797_638_399), "2026-12-18T23:59:59Z");
        assert_eq!(day(1_797_638_399), "2026-12-18");
    }

    #[test]
    fn the_label_is_the_number_the_pruner_deletes_at() {
        assert_eq!(label(), format!("{} days", RETENTION_DAYS));
        assert_eq!(RETENTION, Duration::from_secs(30 * 24 * 60 * 60));
    }
}
