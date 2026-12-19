//! §4 of the accounts design (`specs/accounts-and-quotas.md` in the Hollis
//! drive): the account deny list, as a file this relay re-reads.
//!
//! ```text
//! /etc/posthouse/deny.txt
//! acct_9f2c01d4a7b3e655
//! acct_1b77c0de4f5a6b21
//! ```
//!
//! The front is the only place an account can be suspended, and a relay that
//! could not see that decision would keep admitting a ticket the front had
//! already stopped minting for — a ten-minute ticket bought just before the
//! suspension outliving the suspension itself. So the front produces this list
//! and the relay reads it, which keeps one source of truth instead of two lists
//! that drift.
//!
//! Three properties are the design, and each is a test in `tests/deny.rs`:
//!
//! - **Checked when a ticket verifies.** A carrier presenting a valid ticket for
//!   a listed account is refused on the wire, in the protocol's own words.
//! - **Re-read when the file changes.** No signal, no restart, no new protocol:
//!   the file's own metadata is the trigger, so `mv` of a new list over the old
//!   one takes effect on the next `HELLO`.
//! - **Never a live session cut.** The check is at admission, so a session that
//!   is already carrying streams keeps them until its ticket's expiry or its
//!   session cap. The only mechanism that reaches a live carrier today drops its
//!   streams without a `RESET` (`src/session/mod.rs`), and a silent cut is worse
//!   than the tail a suspension leaves.
//!
//! What this is not: a revocation channel for anything but accounts. It holds
//! account ids and nothing else, it is read once per admission and never written,
//! and a line this build cannot read stops the relay rather than quietly denying
//! nobody.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

/// The list as loaded, and the metadata of the file it came from. Kept under one
/// mutex so a reload cannot publish half a list.
#[derive(Debug)]
struct Loaded {
    /// (modified, length) of the file the ids were read from. `None` never
    /// happens for a loaded list; it is the initial value before a first read.
    stamp: Option<(SystemTime, u64)>,
    ids: HashSet<String>,
    /// The last failure reported, so a file that stays unreadable costs one line
    /// rather than one line per admission. Cleared by a good read.
    reported: Option<String>,
}

/// The deny list a deployment configured with `--deny-file`.
#[derive(Debug)]
pub struct Deny {
    path: PathBuf,
    /// What the error message and the log line call this list.
    named: String,
    state: Mutex<Loaded>,
}

impl Deny {
    /// Reads the file once, at startup. A path that is not a readable file, or a
    /// line that is not an account id, stops the relay: an operator who
    /// configured a deny list must not end up with a relay that silently denies
    /// nobody. Later changes are picked up by [`Deny::contains`].
    pub fn read(path: &str) -> Result<Self, String> {
        let named = format!("--deny-file={path}");
        let meta = std::fs::metadata(path).map_err(|err| format!("{named}: {err}"))?;
        if !meta.is_file() {
            return Err(format!("{named}: not a file"));
        }
        let text = std::fs::read_to_string(path).map_err(|err| format!("{named}: {err}"))?;
        let ids = parse(&text, &named)?;
        Ok(Self {
            path: PathBuf::from(path),
            named,
            state: Mutex::new(Loaded {
                stamp: stamp_of(&meta),
                ids,
                reported: None,
            }),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// How many accounts were listed the last time the file was read. Read
    /// through the same cache as admission, so a caller that asks after a change
    /// sees the list the relay would enforce.
    pub fn len(&self) -> usize {
        self.refresh();
        self.state.lock().expect("deny list").ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether `account` is on the list. One `stat` per call — an admission
    /// happens once per carrier, not once per frame — and a reload only when the
    /// file's metadata changed since the list in hand was read.
    pub fn contains(&self, account: &str) -> bool {
        self.refresh();
        self.state.lock().expect("deny list").ids.contains(account)
    }

    /// Re-reads the file if its metadata moved. A read that fails keeps the list
    /// already in hand: a file caught mid-`cp` would otherwise stop denying
    /// everyone, which is the one failure this list exists to prevent.
    fn refresh(&self) {
        let meta = match std::fs::metadata(&self.path) {
            Ok(meta) if meta.is_file() => meta,
            Ok(_) => {
                self.failed(format!("{}: not a file", self.named));
                return;
            }
            Err(err) => {
                self.failed(format!("{}: {err}", self.named));
                return;
            }
        };
        let stamp = stamp_of(&meta);
        if self.state.lock().expect("deny list").stamp == stamp {
            return;
        }
        match std::fs::read_to_string(&self.path) {
            Ok(text) => match parse(&text, &self.named) {
                Ok(ids) => {
                    let mut state = self.state.lock().expect("deny list");
                    state.ids = ids;
                    state.stamp = stamp;
                    state.reported = None;
                }
                Err(err) => self.failed(err),
            },
            Err(err) => self.failed(format!("{}: {err}", self.named)),
        }
    }

    /// Notes a failure, adopting the stamp so a broken file is not re-parsed on
    /// every admission, and logging it once. The list in hand keeps enforcing.
    fn failed(&self, message: String) {
        let mut state = self.state.lock().expect("deny list");
        let stamp = std::fs::metadata(&self.path)
            .ok()
            .map(|meta| stamp_of(&meta));
        state.stamp = stamp.flatten().or(state.stamp);
        if state.reported.as_deref() != Some(message.as_str()) {
            eprintln!(
                "posthouse: {message}; the deny list already loaded ({}) keeps applying",
                state.ids.len()
            );
            state.reported = Some(message);
        }
    }
}

/// What the file's identity is for the purpose of "has it changed": its
/// modification time and its length. A rewrite that keeps one and moves the
/// other is caught by either half.
fn stamp_of(meta: &std::fs::Metadata) -> Option<(SystemTime, u64)> {
    meta.modified().ok().map(|modified| (modified, meta.len()))
}

/// One account id per line, blank lines and `#` comments ignored. A line this
/// build cannot read is an error rather than a skipped entry — a deny file whose
/// typo silently denies nobody is the failure the file exists to make
/// impossible.
fn parse(text: &str, named: &str) -> Result<HashSet<String>, String> {
    let mut ids = HashSet::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !crate::ticket::name_ok(line) {
            return Err(format!(
                "{named}: line {}: '{}' is not an account id (1 to 64 of A-Z, a-z, 0-9, '-' or '_')",
                index + 1,
                line.chars().take(32).collect::<String>()
            ));
        }
        ids.insert(line.to_string());
    }
    Ok(ids)
}

/// The line a refusal writes to the relay's own log: which account, and why. It
/// carries no destination and no page content, because there is neither at a
/// `HELLO` — and an account id is the one thing an operator has to answer a
/// report with.
pub fn refusal_line(account: &str) -> String {
    format!("posthouse refused account={account} reason=deny-list")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(name: &str, text: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("posthouse-deny-{}-{n}-{name}", std::process::id()));
        std::fs::write(&path, text).expect("write deny file");
        path
    }

    #[test]
    fn a_comment_and_a_blank_line_are_not_entries() {
        let path = write(
            "comments",
            "# suspended on 2026-12-18\n\nacct_9f2c\nacct_1b77\n\n",
        );
        let deny = Deny::read(path.to_str().unwrap()).expect("a readable list");
        assert_eq!(deny.len(), 2);
        assert!(deny.contains("acct_9f2c"));
        assert!(!deny.contains("acct_0000"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_line_that_is_not_an_account_id_stops_the_relay() {
        let path = write("bad", "acct_9f2c\nperson@example.com\n");
        let err = Deny::read(path.to_str().unwrap()).expect_err("a bad line is refused");
        assert!(err.contains("line 2"), "{err}");
        assert!(err.contains("--deny-file="), "{err}");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_missing_file_stops_the_relay() {
        let err = Deny::read("/nonexistent/deny.txt").expect_err("a missing file is refused");
        assert!(
            err.starts_with("--deny-file=/nonexistent/deny.txt"),
            "{err}"
        );
    }

    /// The file is the trigger, not a signal: rewriting it while the relay runs
    /// changes the answer, in both directions.
    #[test]
    fn a_rewritten_file_changes_the_answer_without_a_restart() {
        let path = write("rewrite", "acct_9f2c\n");
        let deny = Deny::read(path.to_str().unwrap()).expect("a readable list");
        assert!(deny.contains("acct_9f2c"));
        assert!(!deny.contains("acct_1b77"));

        std::fs::write(&path, "acct_1b77\n").expect("rewrite");
        assert!(
            !deny.contains("acct_9f2c"),
            "the removed id stops being denied"
        );
        assert!(
            deny.contains("acct_1b77"),
            "the added id starts being denied"
        );

        std::fs::write(&path, "# lifted\n").expect("empty the list");
        assert_eq!(deny.len(), 0, "an emptied file denies nobody");
        let _ = std::fs::remove_file(path);
    }

    /// A file that disappears mid-flight keeps the list it had: the alternative
    /// is a missing file un-denying every suspended account at once.
    #[test]
    fn a_file_that_disappears_keeps_the_list_it_had() {
        let path = write("vanish", "acct_9f2c\n");
        let deny = Deny::read(path.to_str().unwrap()).expect("a readable list");
        std::fs::remove_file(&path).expect("remove");
        assert!(
            deny.contains("acct_9f2c"),
            "the last good list still applies"
        );
    }

    #[test]
    fn the_refusal_line_names_the_account_and_the_reason() {
        assert_eq!(
            refusal_line("acct_9f2c"),
            "posthouse refused account=acct_9f2c reason=deny-list"
        );
    }
}
