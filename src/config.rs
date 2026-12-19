//! Relay policy. Wire-negotiated values live in `HELLO`; everything here is the
//! relay's own choice and is never negotiated (draft 02 §13).

use std::time::Duration;

use crate::host::HostPolicy;

/// Largest `DATA` payload the relay puts in one frame. Also the read buffer for
/// an origin socket, so one stream holds at most this many bytes in the hot path.
pub const CHUNK: usize = 64 * 1024;

/// Frames queued for one carrier's writer. With [`CHUNK`] payloads this is the
/// carrier's outbound ceiling.
pub const CARRIER_QUEUE: usize = 128;

/// Frame buffers one carrier keeps for reuse (`pool::Pool`). With [`CHUNK`]
/// payloads this is the warm working set a carrier recycles instead of asking
/// the allocator for a new block per frame.
pub const FRAME_POOL: usize = 64;

/// Bytes one session may retain for a resumption, across every stream it
/// serves: the memory bound that resumption costs, and the one number a peer's
/// `WINDOW` cannot push through (posthouse#28).
///
/// The documented 96 MiB is the figure the README's worst case derives from
/// 256 streams × (a 256 KiB receive window + a 64 KiB read + a 64 KiB frame in
/// hand), and it is enforced on the bytes a session actually holds, not on the
/// credit that asks for them: a `WINDOW` may legitimately raise one stream's
/// window to 2^31−1, and a cap a single grant can push through is not a cap.
pub const SESSION_RETAINED_CAP: usize = 96 * 1024 * 1024;

/// Bytes one carrier may write into the WebSocket ahead of the socket's own
/// drain. This is the bound that keeps a bulk stream from owning the pipe: with
/// it, a small response waits for this many bytes rather than for every byte
/// queued ahead of it. Measured in `bench/README.md`.
pub const BURST_BYTES: usize = 1 << 20;

/// The numbers one `quota_class` name stands for (accounts-and-quotas.md §1,
/// §3). A ticket carries the *name* and this relay owns the numbers, so a client
/// that edited a number inside its own signed ticket would still be admitted
/// under the numbers below: the signature protects what was signed, and what was
/// signed is a name.
///
/// `anonymous` is not here because it is not a class this relay serves — a
/// ticket naming it is refused, and so is a session that presents none, which
/// stays today's relay until open signup turns that into a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaClass {
    pub name: &'static str,
    /// Carriers one account may hold at once, across every session it has —
    /// this is what an account buys instead of an address, and on a deployment
    /// behind a proxy it is the only per-client limit that is not the sum of the
    /// internet's.
    pub carriers: usize,
    /// Streams one carrier of this class may hold at once. A carrier announces
    /// this in `HELLO` and enforces it, so the class's number reaches `CONNECT`
    /// without a second config path.
    pub streams: u32,
    /// Inbound bytes one session of this class may move before `THROTTLED`.
    /// This is the mandatory wall of §3: the relay owns it, so one session run
    /// flat out hits it inside one ticket TTL, and the daily rollup is later.
    pub session_bytes: u64,
}

/// Every class this binary knows, and the only names a ticket may carry. The
/// classes are code rather than flags because they are a product decision that
/// the policy card then publishes; `paid` is absent until there is a paid
/// traffic, and a name this table does not hold is refused rather than
/// defaulted.
pub const QUOTA_CLASSES: &[QuotaClass] = &[
    // accounts-and-quotas.md §1: "free (2 carriers, 8 concurrent streams,
    // 128 MiB/day, 512 MiB/session)". The daily figure is the front's ledger
    // (§3) and is not enforced here; the two that are, are.
    QuotaClass {
        name: "free",
        carriers: 2,
        streams: 8,
        session_bytes: 512 * 1024 * 1024,
    },
];

/// The class a ticket's name means, or `None` for a name this relay does not
/// serve.
pub fn quota_class(name: &str) -> Option<&'static QuotaClass> {
    QUOTA_CLASSES.iter().find(|class| class.name == name)
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Destination ports a `CONNECT` may name. `None` allows every port.
    pub allow_ports: Option<Vec<u16>>,
    /// Destination names a `CONNECT` may name, and names it may not (§6.3,
    /// §13). Empty is today's relay: any public host on an allowed port, which
    /// is an open proxy and what a demo runs.
    pub hosts: HostPolicy,
    /// Whether destinations inside private, loopback or link-local ranges may
    /// be dialled. Off in production; on for a local test harness.
    pub allow_private: bool,
    /// Peers whose forwarded client address this relay believes. Empty — the
    /// default — means none, and the TCP peer is the client exactly as before
    /// (§0 of the accounts design). A peer outside this list is the client and
    /// its headers are not read at all: a header a client can set is a header a
    /// client can choose its own limits with.
    pub trusted_proxies: Vec<crate::client::Net>,
    /// Streams one carrier may hold at once (the `HELLO` value this relay sends).
    pub max_streams: u32,
    /// Per-stream credit this relay grants, in bytes.
    pub init_stream_window: u32,
    /// Per-carrier credit this relay grants, in bytes.
    pub init_session_window: u32,
    /// Largest frame payload this relay accepts.
    pub max_frame: u32,
    /// How long one origin dial may take.
    pub connect_timeout: Duration,
    /// Silent carrier lifetime before `GOAWAY`/`THROTTLED` and close.
    pub idle_timeout: Duration,
    /// Live carriers one source address may hold.
    pub max_connections_per_ip: usize,
    /// Bytes one session may move before `THROTTLED`. `0` disables the quota.
    pub session_byte_limit: u64,
    /// The newest protocol version this build speaks (§2.2).
    pub max_version: u16,
    /// Carriers one session may hold at once (§8.1).
    pub max_carriers_per_session: usize,
    /// How long a session outlives its last carrier waiting for a reattach (§8.4).
    pub session_grace: Duration,
    /// Whether this relay keeps a session across its carriers and advertises
    /// `session-resume` (§3.5). Off means a dropped carrier ends its streams
    /// and the session goes with it, exactly as a v1 connection does.
    pub session_resume: bool,
    /// Whether this relay keeps per-stream offsets and a replay buffer so a
    /// stream survives a carrier change, and advertises `stream-resume` (§7).
    /// Requires [`Self::session_resume`]; without it a resume has nothing to
    /// reattach to and the capability is ignored (§3.5.2).
    pub stream_resume: bool,
    /// Streams one session may keep after their carrier went away (§8.4). The
    /// oldest goes first when it is reached.
    pub retained_streams: usize,
    /// Bytes one session may keep for those streams. Clamped to what the
    /// windows could ever put there; see [`Config::retained_byte_cap`].
    pub retained_bytes: usize,
    /// Bytes one session may retain for a resumption across every stream it
    /// serves, live or waiting for a resume ([`SESSION_RETAINED_CAP`]). At the
    /// cap the stream holding the most bytes is ended with
    /// `RESET`/`INTERNAL` and its bytes are freed (draft 02 §7.4, §8.4).
    pub session_retained_cap: usize,
    /// Live sessions the relay will hold. Bounds the token table.
    pub max_sessions: usize,
    /// Bytes one carrier writes ahead of the socket's drain (draft 02 §9).
    pub burst_bytes: usize,
    /// Whether this relay schedules by `weight` and `parent` (§3.5).
    pub priority: bool,
    /// Whether this relay serves a WebTransport carrier (§3.5.1 value 3). Set
    /// when the endpoint is listening and never assumed: advertising the carrier
    /// is a promise to accept an attach on it.
    pub webtransport: bool,
    /// Ports a UDP association may target. Separate from [`Self::allow_ports`]
    /// on purpose: TCP's list is what a proxy dials, and a UDP allowlist for
    /// WebRTC or QUIC origins is a different decision (§6.3). `None` allows
    /// every port.
    pub udp_ports: Option<Vec<u16>>,
    /// Largest `DATAGRAM` payload this relay accepts and advertises (§11).
    /// `0` turns UDP associations off entirely; a carrier clamps it further to
    /// what its transport can really carry (§11.1).
    pub max_datagram: u16,
    /// Live UDP associations one session may hold (§6.3).
    pub max_udp_associations: usize,
    /// Datagrams per second one association may send the relay, and its burst.
    /// Past it the association is reset with `THROTTLED`.
    pub udp_in_rate: u32,
    pub udp_in_burst: u32,
    /// Datagrams per second one session may send the relay across all its
    /// associations, and its burst.
    pub udp_session_rate: u32,
    pub udp_session_burst: u32,
    /// Datagrams per second the relay will send one association, and its burst.
    /// This is what stops a fast origin turning an association into an amplifier.
    pub udp_out_rate: u32,
    pub udp_out_burst: u32,
    /// Silent association lifetime, both directions (§6.5).
    pub udp_idle_timeout: Duration,
    /// The `retry-after` a `THROTTLED` refusal carries, in seconds (§6.4).
    pub udp_retry_after: u64,
    /// What the policy card publishes about who runs this relay and how long
    /// their own logs are kept, from `--policy-file`
    /// (docs/design/009-policy-card.md in getwtp/wayfarer).
    pub declaration: crate::policy::Declaration,
    /// Whether this relay writes a line for each refused destination. `on` is
    /// the default and the only thing ever written: no forwarded bytes, no
    /// accepted destination and no source address.
    pub log_destinations: bool,
    /// Which policy values the operator configured, so the card can publish a
    /// default as a default rather than as a decision.
    pub sources: crate::policy::Sources,
    /// The keys a `HELLO` token's account ticket is signed with, from
    /// `--ticket-key` (accounts-and-quotas.md §1). Empty is today's relay: the
    /// `token` field is never read and every session is unauthenticated.
    pub tickets: crate::ticket::Tickets,
    /// §4: the accounts this relay refuses, from `--deny-file`. Checked when a
    /// ticket verifies, so a session already admitted keeps its streams until
    /// its ticket's expiry — the deny list ends a session, it does not cut one.
    /// `None` is a relay with no list: every valid ticket is admitted, which is
    /// every deployment before §4 existed.
    pub deny: Option<std::sync::Arc<crate::deny::Deny>>,
    /// What this relay carried, per account, for the window being collected
    /// (§3). `None` is a relay that reports nothing: the counters are not kept
    /// and no rollup is posted, and the card says so.
    pub usage: Option<std::sync::Arc<crate::usage::Meter>>,
    /// Where the rollup goes, when one is posted. Published on the card, because
    /// a deployment that forwards usage should say where to.
    pub usage_url: Option<String>,
    /// The §5 reporting line: one line per `CONNECT`, kept in `dir` for
    /// [`crate::usage_log::RETENTION`]. `None` is a relay that writes no line at
    /// all — the default, because a deployment has to choose to keep a record
    /// about the people who use it.
    pub usage_log: Option<std::sync::Arc<crate::usage_log::Log>>,
    /// The directory the line is kept in, when one is. Published on the card so
    /// an operator reading it knows where to look and a reader knows what was
    /// turned on, never anything about a connection.
    pub usage_log_dir: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            allow_ports: Some(vec![443, 80]),
            hosts: HostPolicy::default(),
            allow_private: false,
            trusted_proxies: Vec::new(),
            max_streams: 256,
            init_stream_window: 262_144,
            init_session_window: 8_388_608,
            max_frame: 65_536,
            connect_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            max_connections_per_ip: 32,
            session_byte_limit: 0,
            max_version: wtp::VERSION_MAX,
            max_carriers_per_session: 4,
            session_grace: Duration::from_secs(30),
            session_resume: true,
            stream_resume: true,
            // A page opens a handful of streams at once and reattaches one
            // carrier, so 64 is above any real resume and far below the carrier's
            // own stream limit.
            retained_streams: 64,
            // One session window: the most one carrier could have in flight in
            // one direction (§9.3), which is the natural size for what a session
            // keeps for a reattach.
            retained_bytes: 1 << 23,
            session_retained_cap: SESSION_RETAINED_CAP,
            max_sessions: 4096,
            burst_bytes: BURST_BYTES,
            priority: true,
            webtransport: false,
            // §6.3: 443 only. QUIC and WebRTC deployments opt in to more
            // explicitly, because every port here is a port a peer can make this
            // relay send UDP to.
            udp_ports: Some(vec![443]),
            max_datagram: 1200,
            // §6.3's association cap. One page opens a handful (a QUIC origin, a
            // DNS server, one WebRTC candidate set); 32 is well above that and
            // far below what would make one session a reflector.
            max_udp_associations: 32,
            // A video call is a few hundred datagrams a second each way. 400 is
            // above any real traffic this relay carries and low enough that a
            // flood is stopped inside one second, not inside one burst.
            udp_in_rate: 400,
            udp_in_burst: 400,
            udp_session_rate: 2000,
            udp_session_burst: 2000,
            udp_out_rate: 800,
            udp_out_burst: 800,
            // §6.5's idle timeout. QUIC keepalives are 15 s apart by default, so
            // 30 s would reap an idle-but-live QUIC association; 60 s matches the
            // carrier's own idle timeout.
            udp_idle_timeout: Duration::from_secs(60),
            udp_retry_after: 1,
            declaration: crate::policy::Declaration::default(),
            log_destinations: true,
            sources: crate::policy::Sources::default(),
            tickets: crate::ticket::Tickets::new(),
            deny: None,
            usage: None,
            usage_url: None,
            usage_log: None,
            usage_log_dir: None,
        }
    }
}

impl Config {
    /// Port policy: the allowlist when one is set, everything otherwise.
    pub fn port_allowed(&self, port: u16) -> bool {
        match &self.allow_ports {
            None => true,
            Some(ports) => ports.contains(&port),
        }
    }

    /// The UDP port policy, which is its own list (§6.3).
    pub fn udp_port_allowed(&self, port: u16) -> bool {
        match &self.udp_ports {
            None => true,
            Some(ports) => ports.contains(&port),
        }
    }

    /// §8.4's byte cap: the relay's number, clamped to what the negotiated
    /// windows could ever put there — a stream cannot retain more than one
    /// stream window of uncollected bytes, so a carrier's worth of streams bounds
    /// the ceiling (§7.4, §9.4).
    pub fn retained_byte_cap(&self) -> usize {
        crate::retain::Retention::byte_cap(
            self.retained_bytes,
            self.max_streams as usize,
            self.init_stream_window,
        )
    }

    /// The largest WebSocket carrier message this relay will read, in bytes.
    ///
    /// §2: one carrier message may hold any number of frames and senders SHOULD
    /// coalesce, so this cannot be one frame's worth — a client that packs its
    /// window into a burst would be refused for using the wire well. It is a
    /// multiple of [`Config::max_frame`] with a floor of one mebibyte, which is
    /// the reference relay's own bound (`relay/src/relay.mjs`:
    /// `Math.max(maxFrame * 32, 1 << 20)`): 2 MiB at the defaults, with the
    /// `32` large enough that a full receive window of `DATA` leaves room for
    /// the control frames that go with it.
    ///
    /// This is the transport's bound and it is the only one: `max_frame` bounds
    /// a *frame*, and nothing bounds a message but this. A relay that left it to
    /// the WebSocket library's default (64 MiB) would let a peer make the
    /// process hold 64 MiB per carrier before the first frame was decoded.
    pub fn ws_message_limit(&self) -> usize {
        (self.max_frame as usize * 32).max(1 << 20)
    }
}
