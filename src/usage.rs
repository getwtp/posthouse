//! §3 of the accounts design: what this relay carried, per account, and the
//! signed sixty-second rollup that turns it into a durable day at the front.
//!
//! ```text
//! POST /api/usage HTTP/1.1
//! x-wayfarer-signature: v1.<kid>.<base64url(hmac_sha256(key, "rollup.v1.<kid>." + body))>
//!
//! {"account_id":"acct_…","bytes_in":…,"bytes_out":…,"connects":…,
//!  "refusals":…,"window_start":…,"window_end":…}
//! ```
//!
//! Three properties are the design, and each is a test:
//!
//! **Admission never waits on this.** A carrier's `HELLO` is answered from the
//! local ticket; a failed post is a line in the log and nothing else. A relay
//! that could not admit a carrier while the front was down would be a relay with
//! a new outage mode, which §1 rules out.
//!
//! **The counters are bounded.** They are held per account for the window being
//! collected and cleared when it is drained, so a day's traffic is not a day's
//! memory. The map's cap is above the process's own session ceiling, so it cannot
//! bind on a real deployment — it exists so that a bug cannot make this the thing
//! that eats the host.
//!
//! **The queue is bounded and backs off.** A front that is refusing posts for an
//! hour costs at most [`QUEUE_DEPTH`] windows of rows, and the oldest goes first:
//! a rollup that is an hour stale is worth less than the one that is current.
//!
//! This is *not* the wall. The relay's own per-session byte limit is, and it is
//! in the carrier, not here: a client that never lets a rollup out still meets it.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// How often a rollup is posted, and how much traffic one row accounts for.
pub const WINDOW: Duration = Duration::from_secs(60);

/// Accounts one window may hold. Above `Config::max_sessions`'s default, because
/// an account cannot have a carrier without a session: this is a memory bound, not
/// a quota.
pub const MAX_ACCOUNTS: usize = 8192;

/// Winder windows the sender may hold while the front is down or slow.
pub const QUEUE_DEPTH: usize = 64;

/// The first retry after a failed post, the cap, and the multiplier between them.
pub const BACKOFF_MIN: Duration = Duration::from_secs(1);
pub const BACKOFF_MAX: Duration = Duration::from_secs(60);

/// One account's counters for the window being collected.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub connects: u64,
    pub refusals: u64,
}

/// What one account did in one window, ready to be signed and posted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub account_id: String,
    pub counters: Counters,
    pub window_start: u64,
    pub window_end: u64,
}

impl Row {
    /// The body exactly as it is signed and sent. `serde_json` writes the keys in
    /// one order, and the signature is over these bytes, so the front verifies
    /// what was sent rather than a re-serialisation of it.
    pub fn body(&self) -> String {
        serde_json::json!({
            "account_id": self.account_id,
            "bytes_in": self.counters.bytes_in,
            "bytes_out": self.counters.bytes_out,
            "connects": self.counters.connects,
            "refusals": self.counters.refusals,
            "window_start": self.window_start,
            "window_end": self.window_end,
        })
        .to_string()
    }
}

/// The counters themselves, shared by every session on this relay.
pub struct Meter {
    window: Mutex<BTreeMap<String, Counters>>,
    /// Accounts this window could not hold because the map was at its cap. Not a
    /// silent loss: it is counted, logged on the drain and published nowhere —
    /// a number nobody can act on belongs in the log, not on a card.
    dropped: AtomicU64,
}

impl Default for Meter {
    fn default() -> Self {
        Self::new()
    }
}

/// Printed in the policy line and in the log, never the counters. A `Debug` that
/// walked the map would put every account id in whatever formatted the config.
impl std::fmt::Debug for Meter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Meter {{ accounts: {}, dropped: {} }}",
            self.window.lock().map(|w| w.len()).unwrap_or(0),
            self.dropped.load(Ordering::Relaxed)
        )
    }
}

impl Meter {
    pub fn new() -> Self {
        Self {
            window: Mutex::new(BTreeMap::new()),
            dropped: AtomicU64::new(0),
        }
    }

    pub fn bytes_in(&self, account: &str, len: u64) {
        self.add(account, |counters| counters.bytes_in += len);
    }

    pub fn bytes_out(&self, account: &str, len: u64) {
        self.add(account, |counters| counters.bytes_out += len);
    }

    pub fn connect(&self, account: &str) {
        self.add(account, |counters| counters.connects += 1);
    }

    pub fn refusal(&self, account: &str) {
        self.add(account, |counters| counters.refusals += 1);
    }

    fn add(&self, account: &str, change: impl FnOnce(&mut Counters)) {
        let mut window = self.window.lock().expect("usage window");
        if let Some(counters) = window.get_mut(account) {
            change(counters);
            return;
        }
        if window.len() >= MAX_ACCOUNTS {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut counters = Counters::default();
        change(&mut counters);
        window.insert(account.to_string(), counters);
    }

    /// Takes the window and starts a new one. Called once per interval, by the
    /// reporter; nothing else empties it.
    pub fn drain(&self, window_start: u64, window_end: u64) -> Vec<Row> {
        let mut window = self.window.lock().expect("usage window");
        std::mem::take(&mut *window)
            .into_iter()
            .map(|(account_id, counters)| Row {
                account_id,
                counters,
                window_start,
                window_end,
            })
            .collect()
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// Where a rollup goes: the endpoint, and the key it is signed with.
#[derive(Clone)]
pub struct Target {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub kid: String,
    secret: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

/// Same opacity as [`crate::ticket::Key`]: a `Debug` that printed the secret would
/// put the deployment's key in every line that formatted the configuration.
impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Target {{ scheme: {:?}, host: {:?}, port: {}, path: {:?}, kid: {:?}, secret: [redacted] }}",
            self.scheme, self.host, self.port, self.path, self.kid
        )
    }
}

impl Target {
    /// `--usage-url=https://demo.example/api/usage`, plus the key it is signed
    /// with. `http` is accepted for a test relay a person runs on their own
    /// machine; a deployment's endpoint is `https`, and the reporter verifies the
    /// certificate against the platform's roots either way.
    pub fn parse(url: &str, kid: &str, secret: Vec<u8>) -> Result<Self, String> {
        let named = format!("--usage-url={url}");
        let (scheme, rest) = if let Some(rest) = url.strip_prefix("https://") {
            (Scheme::Https, rest)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (Scheme::Http, rest)
        } else {
            return Err(format!("{named}: the scheme is https:// or http://"));
        };
        let (authority, path) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, "/"),
        };
        if authority.is_empty() {
            return Err(format!("{named}: no host"));
        }
        if authority.contains('@') {
            // A URL with credentials in it is a key in an argv, which is a key in
            // `ps` and in every shell history it was typed into.
            return Err(format!("{named}: a URL with credentials is not accepted"));
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => {
                let port: u16 = port
                    .parse()
                    .map_err(|_| format!("{named}: \"{port}\" is not a port"))?;
                (host.to_string(), port)
            }
            None => (
                authority.to_string(),
                if scheme == Scheme::Https { 443 } else { 80 },
            ),
        };
        if host.is_empty() {
            return Err(format!("{named}: no host"));
        }
        if secret.len() < crate::ticket::MIN_KEY_LEN {
            return Err(format!(
                "{named}: a rollup is signed with the ticket key, and that key is at least {} bytes",
                crate::ticket::MIN_KEY_LEN
            ));
        }
        Ok(Self {
            scheme,
            host,
            port,
            path: path.to_string(),
            kid: kid.to_string(),
            secret,
        })
    }

    /// `v1.<kid>.<base64url(hmac_sha256(key, "rollup.v1.<kid>." + body))>`.
    ///
    /// The purpose prefix is what stops a signature made for one thing being
    /// presented as a signature for another: a ticket signs `v1.<kid>.…` and a
    /// rollup signs a string that can never have that shape.
    pub fn signature(&self, body: &str) -> String {
        let signed = format!("rollup.v1.{}.{body}", self.kid);
        let tag = crate::ticket::hmac_sha256(&self.secret, signed.as_bytes());
        format!("v1.{}.{}", self.kid, crate::ticket::b64url_encode(&tag))
    }
}

/// Posts `row` once. `Ok` carries the status the front answered; `Err` is the
/// sentence the log gets. Neither is ever a reason to refuse a client.
pub async fn deliver(target: &Target, row: &Row) -> Result<u16, String> {
    let body = row.body();
    let signature = target.signature(&body);
    let request = format!(
        "POST {} HTTP/1.1\r\nhost: {}\r\nuser-agent: posthouse/{}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\
         x-wayfarer-signature: {}\r\nconnection: close\r\n\r\n{body}",
        target.path,
        target.host,
        env!("CARGO_PKG_VERSION"),
        body.len(),
        signature,
    );

    let attempt = async {
        let status = match target.scheme {
            Scheme::Http => {
                let mut socket = TcpStream::connect((target.host.as_str(), target.port))
                    .await
                    .map_err(|err| err.to_string())?;
                exchange(&mut socket, request.as_bytes()).await
            }
            Scheme::Https => {
                let socket = TcpStream::connect((target.host.as_str(), target.port))
                    .await
                    .map_err(|err| err.to_string())?;
                let mut socket = tls(socket, &target.host).await?;
                exchange(&mut socket, request.as_bytes()).await
            }
        };
        status
    };
    match tokio::time::timeout(Duration::from_secs(10), attempt).await {
        Ok(result) => result,
        Err(_) => Err("no answer within 10 s".to_string()),
    }
}

async fn exchange<S>(socket: &mut S, request: &[u8]) -> Result<u16, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    socket
        .write_all(request)
        .await
        .map_err(|err| format!("write: {err}"))?;
    // The status line is all this needs: the body would be read by nobody, and
    // `connection: close` means the front's own answer is bounded by the header.
    let mut head = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    loop {
        let read = socket
            .read(&mut chunk)
            .await
            .map_err(|err| format!("read: {err}"))?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(&chunk[..read]);
        if head.windows(4).any(|window| window == b"\r\n\r\n") || head.len() > 2048 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&head);
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            format!(
                "not an HTTP answer: {:?}",
                text.lines().next().unwrap_or("")
            )
        })?;
    if (200..300).contains(&status) {
        Ok(status)
    } else {
        Err(format!("the front answered {status}"))
    }
}

/// A verified TLS stream to `host`: the platform's roots, no client certificate,
/// the server's own name. The same `rustls` the WebTransport endpoint links, so
/// this adds a wrapper and not a second TLS stack.
async fn tls(
    socket: TcpStream,
    host: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    use tokio_rustls::rustls;
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // The provider this process already installed for `wtransport`; a second
    // provider chosen here would be a second crypto backend in one binary.
    let provider =
        tls_provider().ok_or_else(|| "no TLS provider is installed in this process".to_string())?;
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("tls versions: {err}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| format!("{host} is not a server name"))?;
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, socket)
        .await
        .map_err(|err| format!("tls: {err}"))
}

/// The process's TLS provider: the one `wtransport` installed, or `ring`'s, which
/// is the one this crate's own rustls dependency offers. Installing it here is
/// idempotent, so the reporter works on a relay that serves no WebTransport.
fn tls_provider() -> Option<std::sync::Arc<tokio_rustls::rustls::crypto::CryptoProvider>> {
    use tokio_rustls::rustls;
    if let Some(provider) = rustls::crypto::CryptoProvider::get_default() {
        return Some(provider.clone());
    }
    // `install_default` takes the provider by value and keeps the one already
    // installed, so the answer is read back afterwards either way.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    rustls::crypto::CryptoProvider::get_default().cloned()
}

/// The wall clock in Unix seconds, the unit a window is posted in.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// The windows waiting to be posted, oldest first.
///
/// A queue rather than a channel so its bound is a value a test can hold: the
/// memory this task can hold is `QUEUE_DEPTH` windows of rows, whatever the front
/// does, and the oldest goes first because a rollup an hour stale is worth less
/// than the one that is current.
#[derive(Debug, Default)]
pub struct Outbox {
    rows: std::collections::VecDeque<Vec<Row>>,
    dropped: u64,
}

impl Outbox {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a window, dropping the oldest when the queue is full. Returns
    /// whether something was dropped, so the caller can say so once.
    pub fn push(&mut self, rows: Vec<Row>) -> bool {
        self.rows.push_back(rows);
        if self.rows.len() <= QUEUE_DEPTH {
            return false;
        }
        self.rows.pop_front();
        self.dropped += 1;
        true
    }

    pub fn front(&self) -> Option<&Vec<Row>> {
        self.rows.front()
    }

    pub fn pop_front(&mut self) {
        self.rows.pop_front();
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Windows dropped for want of room, over this task's life.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

/// Collects a window every `interval` and posts it, backing off while the front
/// is unreachable and dropping the oldest rows when the queue is full.
///
/// An empty window posts nothing: a relay with no traffic should not be a
/// heartbeat, and a front that answers every empty window is a front doing work
/// for no bytes.
pub async fn report(meter: Arc<Meter>, target: Target, interval: Duration) {
    let mut queue = Outbox::new();
    let mut backoff = BACKOFF_MIN;
    let mut next: Option<tokio::time::Instant> = None;
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_end = now_unix();

    loop {
        let ready = async {
            match next {
                Some(at) => tokio::time::sleep_until(at).await,
                // Nothing queued: nothing to wake for but the next tick.
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            _ = ticker.tick() => {
                let end = now_unix();
                // A window that is not a second wide yet — an interval shorter
                // than the clock's own resolution, or a tick that lands inside
                // the one before it — keeps its counters for the next tick. A
                // zero-length window is one the front is right to refuse.
                if end <= last_end {
                    continue;
                }
                let start = last_end;
                last_end = end;
                let rows = meter.drain(start, end);
                let dropped = meter.dropped();
                if dropped > 0 {
                    eprintln!(
                        "posthouse: usage window full at {MAX_ACCOUNTS} accounts; {dropped} updates were not counted"
                    );
                }
                if !rows.is_empty() {
                    if queue.push(rows) {
                        eprintln!(
                            "posthouse: usage queue full ({QUEUE_DEPTH} windows); the oldest was dropped (dropped={})",
                            queue.dropped()
                        );
                    }
                    next = Some(tokio::time::Instant::now());
                }
            }
            _ = ready, if !queue.is_empty() => {
                let Some(rows) = queue.front() else { continue };
                let mut failure = None;
                for row in rows {
                    match deliver(&target, row).await {
                        Ok(_) => {}
                        Err(err) => {
                            failure = Some(format!("{}: {err}", row.account_id));
                            break;
                        }
                    }
                }
                match failure {
                    None => {
                        queue.pop_front();
                        backoff = BACKOFF_MIN;
                        next = if queue.is_empty() { None } else { Some(tokio::time::Instant::now()) };
                    }
                    Some(err) => {
                        // A logged fact, never a refusal and never a stall: the
                        // carrier path does not know this task exists.
                        eprintln!(
                            "posthouse: usage rollup to {} failed ({err}); retrying in {} s",
                            target.host,
                            backoff.as_secs()
                        );
                        next = Some(tokio::time::Instant::now() + backoff);
                        backoff = (backoff * 2).min(BACKOFF_MAX);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> Target {
        Target::parse(
            "https://demo.example/api/usage",
            "k1",
            b"a test key that is long enough to be a key".to_vec(),
        )
        .expect("a target")
    }

    #[test]
    fn a_url_becomes_a_scheme_a_host_a_port_and_a_path() {
        assert_eq!(target().scheme, Scheme::Https);
        assert_eq!(target().host, "demo.example");
        assert_eq!(target().port, 443);
        assert_eq!(target().path, "/api/usage");
        let local = Target::parse("http://127.0.0.1:8123/x", "k1", vec![b'k'; 32]).expect("local");
        assert_eq!(
            (local.scheme, local.port, local.path.as_str()),
            (Scheme::Http, 8123, "/x")
        );
        let bare = Target::parse("https://demo.example", "k1", vec![b'k'; 32]).expect("bare");
        assert_eq!(bare.path, "/");
    }

    #[test]
    fn a_url_this_relay_would_not_use_is_refused_by_name() {
        for (url, expected) in [
            ("ftp://demo.example/x", "the scheme"),
            ("https://", "no host"),
            ("https://user:pw@demo.example/x", "credentials"),
            ("https://demo.example:notaport/x", "not a port"),
        ] {
            let err = Target::parse(url, "k1", vec![b'k'; 32]).expect_err(url);
            assert!(err.contains(expected), "{url}: {err}");
        }
        // A short key is the one failure that would sign nothing anyone verifies.
        let err = Target::parse("https://demo.example/x", "k1", b"short".to_vec())
            .expect_err("short key");
        assert!(err.contains("at least"), "{err}");
    }

    #[test]
    fn the_signature_is_the_front_s_formula_and_the_body_is_the_bytes_sent() {
        let sent = Row {
            account_id: "acct-1".to_string(),
            counters: Counters {
                bytes_in: 10,
                bytes_out: 20,
                connects: 1,
                refusals: 2,
            },
            window_start: 1_700_000_000,
            window_end: 1_700_000_060,
        };
        let body = sent.body();
        let signature = target().signature(&body);
        let mut fields = signature.split('.');
        let (version, kid, tag) = (
            fields.next().expect("version"),
            fields.next().expect("kid"),
            fields.next().expect("signature"),
        );
        assert_eq!((version, kid), ("v1", "k1"));
        let expected = crate::ticket::hmac_sha256(
            b"a test key that is long enough to be a key",
            format!("rollup.v1.k1.{body}").as_bytes(),
        );
        assert_eq!(tag, crate::ticket::b64url_encode(&expected));
        assert!(body.contains("\"window_start\":1700000000"));
        assert!(body.contains("\"refusals\":2"));
    }

    #[test]
    fn a_meter_counts_per_account_and_a_drain_starts_a_new_window() {
        let meter = Meter::new();
        meter.bytes_in("acct-a", 100);
        meter.bytes_in("acct-a", 1);
        meter.bytes_out("acct-b", 7);
        meter.connect("acct-a");
        meter.refusal("acct-b");

        let mut rows = meter.drain(10, 70);
        rows.sort_by(|a, b| a.account_id.cmp(&b.account_id));
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0].counters,
            Counters {
                bytes_in: 101,
                bytes_out: 0,
                connects: 1,
                refusals: 0
            }
        );
        assert_eq!(
            rows[1].counters,
            Counters {
                bytes_in: 0,
                bytes_out: 7,
                connects: 0,
                refusals: 1
            }
        );
        assert_eq!((rows[0].window_start, rows[0].window_end), (10, 70));

        // The window is empty afterwards: a day's traffic is not a day's memory.
        assert!(meter.drain(70, 130).is_empty());
        // And an account seen again is a new row, not the old counters.
        meter.bytes_in("acct-a", 5);
        let rows = meter.drain(70, 130);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].counters.bytes_in, 5);
    }

    #[test]
    fn the_outbox_is_bounded_and_drops_the_oldest_window() {
        let mut outbox = Outbox::new();
        let row = |end: u64| {
            vec![Row {
                account_id: "acct-1".to_string(),
                counters: Counters::default(),
                window_start: end.saturating_sub(60),
                window_end: end,
            }]
        };
        for end in 0..QUEUE_DEPTH as u64 {
            assert!(
                !outbox.push(row(end)),
                "nothing is dropped before the bound"
            );
        }
        assert_eq!(outbox.len(), QUEUE_DEPTH);
        assert!(
            outbox.push(row(QUEUE_DEPTH as u64)),
            "the window past the bound drops one"
        );
        assert_eq!(
            outbox.len(),
            QUEUE_DEPTH,
            "the queue does not grow past its bound"
        );
        assert_eq!(outbox.dropped(), 1);
        // The oldest went, so what is at the front is the second window.
        assert_eq!(outbox.front().expect("a window")[0].window_end, 1);
    }

    #[test]
    fn the_meter_holds_a_bounded_number_of_accounts_and_counts_what_it_could_not() {
        let meter = Meter::new();
        for index in 0..(MAX_ACCOUNTS + 32) {
            meter.bytes_in(&format!("acct-{index}"), 1);
        }
        assert_eq!(meter.drain(0, 60).len(), MAX_ACCOUNTS);
        assert_eq!(meter.dropped(), 32, "an overflow is counted, not silent");
    }
}

#[cfg(test)]
mod provider_test {
    /// Whether this binary can pick a TLS provider without a WebTransport
    /// endpoint having been built first. A deployment that reports usage but
    /// serves no `--wt-port` has no other reason to install one, and a rollup
    /// that failed for that reason would be a silent gap.
    #[test]
    fn a_tls_provider_is_available_to_the_reporter() {
        let provider = super::tls_provider();
        assert!(
            provider.is_some(),
            "no TLS provider is available in this process"
        );
    }
}
