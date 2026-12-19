//! Sessions: the identity, the token chain, the stream table and the carriers
//! attached to them (draft 02 §8.1).
//!
//! A session outlives its carriers for a bounded grace window, so the state that
//! used to live on a socket lives here. A carrier owns its own `HELLO`, windows,
//! `PING` state and lifetime; what it shares is the session.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Bytes;
use wtp::wire::caps::Cap;
use wtp::wire::VERSION_V2;
use wtp::{code, Error};

use crate::config::Config;
use crate::negotiate::{advertised_carriers, session_caps_key};
use crate::pool::Reusable;
use crate::rate::Bucket;
use crate::replay::Ledger;
use crate::retain::{Budget, Retained, Retention};
use crate::route::Route;
use crate::sched::Gate;
use crate::window::Window;

mod resume;

pub use resume::{Rebind, UNBOUND};

pub type CarrierId = u64;
pub type StreamId = u32;

/// What a carrier hands its stream's socket task.
#[derive(Debug)]
pub enum StreamCtl {
    Data(Reusable),
    /// Exactly one datagram for a UDP association (§5.2): the boundary is the
    /// payload, and nothing joins it to a neighbour.
    Datagram(Bytes),
    Fin,
    Reset,
}

/// What a stream's socket task hands its carrier: bytes to schedule, and the
/// events that order them (draft 02 §3.5). A frame is encoded by the carrier, so
/// the scheduler decides what goes on the wire and the task only says what it
/// has.
#[derive(Debug)]
pub enum CarrierMsg {
    /// Bytes a stream has queued for this carrier. The entry carries the stream's
    /// queue charge with it, so a message this carrier never dispatches — its
    /// channel dropped with it — gives the room back to the stream task
    /// (posthouse#39).
    Data {
        id: u32,
        bytes: crate::sched::Queued,
    },
    Fin {
        id: u32,
    },
    Reset {
        id: u32,
        code: u16,
        reason: String,
    },
    /// The socket settled on this resolved destination: the pacing group.
    Dialed {
        id: u32,
        dest: String,
    },
    /// A frame for this carrier that no stream owns, such as `RESOLVED`.
    Frame(Vec<u8>),
    /// One datagram from a UDP association, to be sent as a `DATAGRAM` frame at
    /// once: datagrams are never scheduled, retransmitted or charged to a
    /// window (§5.2).
    Datagram {
        id: u32,
        bytes: Bytes,
    },
    /// Bytes handed to the origin socket, which is what earns the client its
    /// next `WINDOW`: credit follows delivery to the origin, never arrival
    /// (draft 01 §7).
    Consumed {
        id: u32,
        bytes: u32,
    },
}

/// The receive side of one window: what the client may still send, and what has
/// been delivered since the last `WINDOW` (draft 01 §7).
#[derive(Debug)]
pub struct RecvLedger {
    pub remaining: u32,
    pub consumed: u32,
}

impl RecvLedger {
    /// One `DATA` arrival. Fails when it exceeds the credit this side granted.
    pub fn debit(&mut self, len: u32) -> bool {
        if len > self.remaining {
            return false;
        }
        self.remaining -= len;
        true
    }

    /// Bytes this side has handed on, and the `WINDOW` that earns, if any. A
    /// half-consumed ledger is refilled: half of what is *left*, never half of
    /// everything ever granted (draft 01 §7, `docs/guide/testing.md`).
    pub fn deliver(&mut self, len: u32) -> Option<u32> {
        self.consumed = self.consumed.saturating_add(len);
        let half = (self.remaining / 2).max(1);
        if self.consumed < half {
            return None;
        }
        self.remaining = self.remaining.saturating_add(self.consumed);
        Some(std::mem::take(&mut self.consumed))
    }
}

/// A stream's protocol is fixed at `CONNECT` and never changes (§6.5).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StreamKind {
    /// `proto = 1`: `DATA`, ordered and windowed.
    Tcp,
    /// `proto = 2`: one connected UDP association, `DATAGRAM` only.
    Udp,
}

/// One stream, as the session holds it: the carrier it is pinned to and the
/// handles a frame for it needs.
#[derive(Clone)]
pub struct StreamSlot {
    pub carrier: CarrierId,
    pub kind: StreamKind,
    /// Unbounded on purpose: the carrier must never wait on one stream's
    /// socket task, or a stream the origin is slow to read stalls every other
    /// stream's bytes behind it. What bounds this queue is the receive window —
    /// credit is only granted once the bytes are delivered — not its depth.
    pub ctl: mpsc::UnboundedSender<StreamCtl>,
    pub send_window: Arc<Window>,
    pub recv: Arc<Mutex<RecvLedger>>,
    pub bytes_in: Arc<AtomicU64>,
    pub bytes_out: Arc<AtomicU64>,
    /// Set when the client's `FIN` arrived: any later `DATA` is a connection
    /// fault (draft 01 §4.4 as the Node relay reads it).
    pub recv_fin: Arc<AtomicBool>,
    /// This stream's bounded outbound queue: the task parks when it is full, so a
    /// client that stops reading costs one queue and not the carrier's memory.
    pub gate: Arc<Gate>,
    /// What this association may still send the relay (draft 02 §13). A UDP
    /// association has no window, so this is the whole bound on its inbound rate.
    pub ingress: Arc<Mutex<Bucket>>,
    /// Where this stream's news goes now, and where it waits between carriers
    /// (§7.5). The task holds this, so it outlives the carrier it started on.
    pub route: Arc<Route>,
    /// Byte offsets and the bytes this side must be able to send again (§7.2).
    pub ledger: Arc<Mutex<Ledger>>,
    /// What the scheduler needs to put the stream back in rotation on a new
    /// carrier: its weight, its parent, and its pacing group (§3.5).
    pub meta: Arc<Mutex<Meta>>,
}

/// The scheduling identity of a stream, kept so a resumed stream is scheduled
/// the way its `CONNECT` asked rather than as a newcomer.
#[derive(Clone, Debug, Default)]
pub struct Meta {
    pub weight: u8,
    pub parent: Option<u32>,
    pub dest: String,
}

/// One carrier, as the session holds it: where its frames go, the last id it may
/// name in `GOAWAY`, and how to fence it (§7.5).
#[derive(Clone)]
pub struct CarrierSlot {
    pub tx: mpsc::Sender<CarrierMsg>,
    pub last_stream: Arc<AtomicUsize>,
    pub streams: Arc<AtomicUsize>,
    /// §7.5: the session asks this carrier to close *now*, without `GOAWAY`, and
    /// the carrier answers when it has — so the streams it held are not written
    /// twice while they are being moved.
    pub fence: mpsc::UnboundedSender<tokio::sync::oneshot::Sender<()>>,
}

impl CarrierSlot {
    pub fn new(tx: mpsc::Sender<CarrierMsg>) -> Self {
        Self::with_fence(tx, mpsc::unbounded_channel().0)
    }

    pub fn with_fence(
        tx: mpsc::Sender<CarrierMsg>,
        fence: mpsc::UnboundedSender<tokio::sync::oneshot::Sender<()>>,
    ) -> Self {
        Self {
            tx,
            last_stream: Arc::new(AtomicUsize::new(0)),
            streams: Arc::new(AtomicUsize::new(0)),
            fence,
        }
    }
}

struct Inner {
    token: Option<[u8; 16]>,
    caps_key: Option<String>,
    version: u16,
    carriers: HashMap<CarrierId, CarrierSlot>,
    streams: HashMap<StreamId, StreamSlot>,
    /// Streams whose carrier went away, kept for the grace window (§8.4) and
    /// bounded by [`Config::retained_streams`] and [`Config::retained_byte_cap`].
    retained: Retention,
    /// §3.5: both sides advertised `stream-resume`, so `RESUME`/`RESUMED` are
    /// available on this session and the bytes a resume may need are retained.
    stream_resume: bool,
    last_stream_id: u32,
    bytes_in: u64,
    bytes_out: u64,
    closed: bool,
    generation: u64,
    /// What this session's UDP associations may still send the relay, all of
    /// them together (§6.3).
    udp_ingress: Bucket,
    /// §5: one entry per `CONNECT` that has been admitted and has not ended,
    /// carrying what a report needs about it and the bytes it has moved. Both go
    /// away together: the line is written from this entry when the stream's
    /// bytes can no longer change, and a stream that never opened has no entry.
    connects: HashMap<StreamId, ConnectLine>,
    /// §5: streams that ended while their carrier still had bytes queued for
    /// them. The line is written when that carrier has written its `FIN` — or
    /// dropped the stream with a `RESET`, or the session has gone — because a
    /// line written at the stream's end would miss the bytes the client received
    /// last, which is exactly the disagreement between a line and a rollup that
    /// §5 forbids. Measured before this existed: 179 bytes to the client, and
    /// `bytes_out=0` in the line for the same CONNECT.
    ended: HashMap<StreamId, ConnectLine>,
    /// §5: streams whose carrier finished writing for them *before* the stream
    /// task reached `end_stream`. The two run as different tasks, so either order
    /// happens — CI caught the order this machine never produced, where the
    /// carrier wrote its `FIN` first and the line waited for a stream end that
    /// had already passed. An id here says "the carrier is done with this one",
    /// and `end_stream` writes the line the moment it arrives.
    finished: std::collections::HashSet<StreamId>,
}

/// §5: what one admitted `CONNECT` will say when its stream ends. `result` starts
/// `ok` and a dial that never reached its origin replaces it, so the line reports
/// what happened rather than what was intended.
struct ConnectLine {
    ts: String,
    dest: String,
    result: String,
    bytes_in: u64,
    bytes_out: u64,
}

pub struct Session {
    pub id: u64,
    pub ip: IpAddr,
    pub cfg: Arc<Config>,
    /// §1 of the accounts design: who this session belongs to, from the ticket
    /// its first carrier presented. Fixed for the session's life — the numbers
    /// it was admitted under cannot change under it — and `None` for a peer that
    /// presented no ticket, which is today's unauthenticated session.
    account: Option<crate::ticket::Account>,
    /// Bytes this session may move inbound before `THROTTLED`: the class's
    /// number when it has one, the relay's configured quota otherwise. This is
    /// §3's mandatory wall, owned by the relay rather than by the front.
    byte_limit: u64,
    inner: Mutex<Inner>,
    /// The bytes every stream of this session may hold for a resume, all of them
    /// together ([`crate::config::SESSION_RETAINED_CAP`]). Shared with every
    /// ledger the session creates, so the reservation happens where the bytes
    /// are held and not where a grant arrives.
    budget: Arc<Budget>,
}

/// Limits and starting windows for one `CONNECT`, all from this carrier's `HELLO`
/// exchange.
pub struct OpenStream {
    pub max_streams: usize,
    pub send_window: u32,
    pub recv_window: u32,
}

/// An accepted stream, handed back to the carrier task to spawn.
pub struct Opened {
    pub ctl: mpsc::UnboundedReceiver<StreamCtl>,
    pub slot: StreamSlot,
}

pub enum OpenFailure {
    /// Ends the carrier (`ERROR`).
    Fault(Error),
    /// Refuses this one stream (`RESET`) and the session survives.
    Refused(u16, &'static str),
}

/// What [`Session::evict_for_retention`] did when a stream's bytes would take the
/// session past its retention cap.
pub enum Eviction {
    /// This stream was ended and its bytes freed; the caller retries its own.
    Stream(StreamId, StreamSlot),
    /// The requesting stream is the one holding the most: it is the one that
    /// loses, and it ends itself.
    Requesting,
    /// The session holds no bytes it can give back. The caller still ends its
    /// stream rather than growing past the cap.
    Nothing,
}

/// The reason a stream evicted for retention travels with. It names the cap, so
/// a log or a client sees a relay limit rather than a protocol guess.
pub fn retention_reason(cap: usize) -> String {
    format!("session retention cap ({cap} bytes)")
}

/// §5's bound on lines waiting for their carrier to finish: far above the
/// carriers × streams a session can hold at once, so it never binds on a live
/// session and cannot be the thing that grows without one.
const ENDED_LINES: usize = 512;

/// §7.4's reason for a stream that arrives at a resume retaining more than the
/// window it would resume into. It names both numbers, so a client sees that this
/// relay's retention limit ended the stream and not its own offset.
pub fn retention_window_reason(retained: u32, window: u32) -> String {
    format!("stream retention limit ({retained} bytes retained, {window} window)")
}

/// The stream a frame names, from the point of view of the carrier that carried
/// it.
pub enum Lookup {
    Missing,
    Pinned(StreamSlot),
    Misbound,
}

impl Session {
    fn new(
        id: u64,
        ip: IpAddr,
        version: u16,
        cfg: Arc<Config>,
        account: Option<crate::ticket::Account>,
    ) -> Self {
        let udp_ingress = Bucket::new(cfg.udp_session_rate, cfg.udp_session_burst);
        let retained = Retention::new(cfg.retained_streams, cfg.retained_byte_cap());
        let budget = Budget::new(cfg.session_retained_cap);
        let byte_limit = account.as_ref().map_or(cfg.session_byte_limit, |account| {
            account.class.session_bytes
        });
        Self {
            id,
            ip,
            cfg,
            account,
            byte_limit,
            budget,
            inner: Mutex::new(Inner {
                token: None,
                caps_key: None,
                version,
                carriers: HashMap::new(),
                streams: HashMap::new(),
                retained,
                stream_resume: false,
                last_stream_id: 0,
                bytes_in: 0,
                bytes_out: 0,
                closed: false,
                generation: 0,
                udp_ingress,
                connects: HashMap::new(),
                ended: HashMap::new(),
                finished: std::collections::HashSet::new(),
            }),
        }
    }

    pub fn version(&self) -> u16 {
        self.inner.lock().expect("session").version
    }

    pub fn is_closed(&self) -> bool {
        self.inner.lock().expect("session").closed
    }

    /// The account this session is bound to, if its ticket verified.
    pub fn account(&self) -> Option<&crate::ticket::Account> {
        self.account.as_ref()
    }

    pub fn account_id(&self) -> Option<&str> {
        self.account.as_ref().map(|account| account.id.as_str())
    }

    /// Streams one carrier of this session may hold at once: the class's number
    /// where there is one, the relay's configured ceiling otherwise. A class
    /// cannot raise the process's ceiling, only lower it.
    pub fn streams_per_carrier(&self) -> u32 {
        match &self.account {
            Some(account) => account.class.streams.min(self.cfg.max_streams),
            None => self.cfg.max_streams,
        }
    }

    /// §8.2, §3.5, §3.5.1: every refusal here is this carrier's alone — it fails
    /// its handshake and never joins, and the session carries on untouched.
    fn join(
        &self,
        carrier: CarrierId,
        slot: CarrierSlot,
        version: u16,
        caps: &[Cap],
        kind: u8,
    ) -> Result<(), Error> {
        let mut inner = self.inner.lock().expect("session");
        if version != inner.version {
            return Err(Error::new(
                code::PROTOCOL_VIOLATION,
                "carrier version differs from the session",
            ));
        }
        if inner.carriers.len() >= self.cfg.max_carriers_per_session {
            return Err(Error::new(
                code::BLOCKED_BY_POLICY,
                "too many carriers for this session",
            ));
        }
        if inner.version >= VERSION_V2 {
            // §3.5.1: the carrier a `HELLO` arrives on must be one its sender
            // advertises. Refusing here fails this carrier's handshake alone.
            if !advertised_carriers(caps).contains(&kind) {
                return Err(Error::new(
                    code::PROTOCOL_VIOLATION,
                    match kind {
                        wtp::wire::caps::CARRIER_WEBTRANSPORT => {
                            "webtransport is not in the offered carriers"
                        }
                        _ => "ws is not in the offered carriers",
                    },
                ));
            }
            let key = session_caps_key(caps);
            match &inner.caps_key {
                None => {
                    inner.caps_key = Some(key);
                    // §3.5.2: `stream-resume` requires `session-resume` on the
                    // same side, so it is only ever on where both are, and the
                    // session decides once — every later carrier must agree.
                    inner.stream_resume = self.cfg.session_resume
                        && self.cfg.stream_resume
                        && caps.iter().any(|c| c.id == wtp::wire::caps::STREAM_RESUME);
                }
                Some(existing) if existing != &key => {
                    return Err(Error::new(
                        code::PROTOCOL_VIOLATION,
                        "carrier capabilities differ from the session's",
                    ))
                }
                Some(_) => {}
            }
        }
        inner.generation += 1;
        inner.carriers.insert(carrier, slot);
        Ok(())
    }

    /// §8.5: one monotonic id sequence for the whole session, above the highest id
    /// already used and never reused. The id is consumed by `CONNECT` whether the
    /// stream opens or not.
    pub fn open_stream(
        &self,
        carrier: CarrierId,
        id: StreamId,
        limits: &OpenStream,
        kind: StreamKind,
        meta: Meta,
        route: Arc<Route>,
    ) -> std::result::Result<Opened, OpenFailure> {
        if id == 0 {
            return Err(OpenFailure::Fault(Error::protocol("CONNECT on stream 0")));
        }
        let mut inner = self.inner.lock().expect("session");
        if id <= inner.last_stream_id {
            // §8.5: a used id is that stream's fault, not the carrier's. It is a
            // refusal so `on_connect` answers `RESET`/`INVALID_STREAM` and the
            // session survives.
            return Err(OpenFailure::Refused(
                code::INVALID_STREAM,
                "stream id reused",
            ));
        }
        inner.last_stream_id = id;
        let count = inner
            .carriers
            .get(&carrier)
            .map(|c| c.streams.load(Ordering::Relaxed))
            .unwrap_or(0);
        if count >= limits.max_streams {
            return Err(OpenFailure::Refused(code::STREAM_LIMIT, "too many streams"));
        }
        // §6.3: the association cap is the session's, not the carrier's, because
        // a session can hold several carriers and every one of them could open
        // UDP sockets.
        if kind == StreamKind::Udp {
            let udp = inner
                .streams
                .values()
                .filter(|s| s.kind == StreamKind::Udp)
                .count();
            if udp >= self.cfg.max_udp_associations {
                return Err(OpenFailure::Refused(
                    code::THROTTLED,
                    "association cap reached",
                ));
            }
        }
        let (ctl, rx) = mpsc::unbounded_channel();
        let slot = StreamSlot {
            carrier,
            kind,
            ctl,
            send_window: Arc::new(Window::new(limits.send_window)),
            recv: Arc::new(Mutex::new(RecvLedger {
                remaining: limits.recv_window,
                consumed: 0,
            })),
            bytes_in: Arc::new(AtomicU64::new(0)),
            bytes_out: Arc::new(AtomicU64::new(0)),
            recv_fin: Arc::new(AtomicBool::new(false)),
            gate: Gate::new(),
            ingress: Arc::new(Mutex::new(Bucket::new(
                self.cfg.udp_in_rate,
                self.cfg.udp_in_burst,
            ))),
            route,
            ledger: Arc::new(Mutex::new(Ledger::new(self.budget.clone()))),
            meta: Arc::new(Mutex::new(meta)),
        };
        if let Some(c) = inner.carriers.get(&carrier) {
            c.streams.fetch_add(1, Ordering::Relaxed);
        }
        inner.streams.insert(id, slot.clone());
        Ok(Opened { ctl: rx, slot })
    }

    /// §6.3, §13: one inbound datagram, charged to its association and to the
    /// session. `false` means this peer is over its rate: the datagram is
    /// dropped and the association is the one that pays for it.
    pub fn allow_datagram(&self, slot: &StreamSlot) -> bool {
        if !slot.ingress.lock().expect("bucket").take() {
            return false;
        }
        self.inner.lock().expect("session").udp_ingress.take()
    }

    /// A frame named this stream: is it this carrier's to touch (§8.3)?
    pub fn lookup(&self, carrier: CarrierId, id: StreamId) -> Lookup {
        match self.inner.lock().expect("session").streams.get(&id) {
            None => Lookup::Missing,
            Some(slot) if slot.carrier == carrier => Lookup::Pinned(slot.clone()),
            Some(_) => Lookup::Misbound,
        }
    }

    /// Drops a stream and gives its carrier back the slot it occupied. What it
    /// held for a retransmission goes with it: a stream that has ended is never
    /// asked to replay, so its bytes are the session's budget back, not memory
    /// held for an answer that cannot come.
    pub fn end_stream(&self, id: StreamId) {
        let mut spill = None;
        {
            let mut inner = self.inner.lock().expect("session");
            // §5: the stream is over, but its line is not final yet — a carrier
            // may still be writing bytes the client has not received. It moves
            // to `ended` and is written when that carrier says it has finished
            // (or the session does).
            if let Some(line) = inner.connects.remove(&id) {
                let mut line = Some(line);
                // The carrier may have finished with this stream before its task
                // reached here: then the line is complete already.
                if inner.finished.remove(&id) {
                    if let Some(slot) = inner.streams.remove(&id) {
                        if let Some(carrier) = inner.carriers.get(&slot.carrier) {
                            carrier.streams.fetch_sub(1, Ordering::Relaxed);
                        }
                        slot.ledger.lock().expect("ledger").clear();
                        slot.route.close();
                    }
                    spill = line.take();
                } else if inner.ended.len() >= ENDED_LINES {
                    // A session with this many ended-but-unwritten lines has
                    // carriers that are not finishing streams: write the oldest
                    // rather than grow, because a line that is a few bytes short
                    // is worth more than an unbounded map.
                    if let Some(oldest) = inner.ended.keys().next().copied() {
                        spill = inner.ended.remove(&oldest);
                    }
                }
                if let Some(line) = line {
                    inner.ended.insert(id, line);
                }
            }
            if let Some(slot) = inner.streams.remove(&id) {
                if let Some(carrier) = inner.carriers.get(&slot.carrier) {
                    carrier.streams.fetch_sub(1, Ordering::Relaxed);
                }
                slot.ledger.lock().expect("ledger").clear();
                slot.route.close();
            }
        }
        if let Some(line) = spill {
            self.write_connect_line(line);
        }
    }

    /// §5: this stream's carrier has written everything it is going to write for
    /// it — a `FIN`, or a `RESET` that drops the rest. The line is complete now.
    pub fn finish_line(&self, id: StreamId) {
        let line = {
            let mut inner = self.inner.lock().expect("session");
            match inner.ended.remove(&id) {
                Some(line) => Some(line),
                None => {
                    // Not ended yet: remember that the carrier is done, so the
                    // line goes out the moment `end_stream` runs.
                    if inner.connects.contains_key(&id) {
                        inner.finished.insert(id);
                    }
                    None
                }
            }
        };
        if let Some(line) = line {
            self.write_connect_line(line);
        }
    }

    /// The bytes this session is holding for a resume right now, live streams
    /// and streams waiting for a carrier together — what
    /// [`crate::config::SESSION_RETAINED_CAP`] bounds.
    pub fn retained_live_bytes(&self) -> usize {
        self.budget.used()
    }

    /// §7.4, §8.4: the session is at its retention cap and the caller has bytes it
    /// cannot hold. The stream holding the most bytes loses: it is ended and its
    /// bytes are freed, and the caller retries.
    ///
    /// This is the remedy rather than a refusal of the grant, because the grant
    /// is conforming: a peer may ask for up to 2^31−1 of credit, and what that
    /// costs is what the relay may have to retain. What the relay will not do is
    /// retain past its documented cap, and the stream that pays is the one whose
    /// bytes are the reason the cap was reached — the one a resume would cost the
    /// most to keep.
    ///
    /// The stream is told in the protocol's terms: `RESET`/`INTERNAL` with the
    /// cap's name in the reason, on its own carrier. A stream with no carrier is
    /// absent from the next `RESUMED` instead, which is the same answer (§7.4).
    pub fn evict_for_retention(&self, requesting: StreamId) -> Eviction {
        let mut inner = self.inner.lock().expect("session");
        let mut largest: Option<(StreamId, usize)> = None;
        for (id, slot) in inner.streams.iter() {
            let buffered = slot.ledger.lock().expect("ledger").buffered();
            if buffered > 0 && largest.is_none_or(|(_, most)| buffered > most) {
                largest = Some((*id, buffered));
            }
        }
        let Some((victim, _)) = largest else {
            return Eviction::Nothing;
        };
        if victim == requesting {
            return Eviction::Requesting;
        }
        let Some(slot) = inner.streams.remove(&victim) else {
            return Eviction::Nothing;
        };
        if let Some(carrier) = inner.carriers.get(&slot.carrier) {
            carrier.streams.fetch_sub(1, Ordering::Relaxed);
        }
        slot.ledger.lock().expect("ledger").clear();
        // The stream's task stops reading its origin; the reset itself rides the
        // route, so the carrier writes it in order behind whatever it already
        // queued for this stream.
        let _ = slot.ctl.send(StreamCtl::Reset);
        Eviction::Stream(victim, slot)
    }

    pub fn stream_count(&self) -> usize {
        self.inner.lock().expect("session").streams.len()
    }

    /// §8.5: an id is consumed by `CONNECT` whether the stream opens or not, so
    /// a refused one still moves the session's highest used id.
    pub fn consume_id(&self, id: StreamId) {
        let mut inner = self.inner.lock().expect("session");
        if id > inner.last_stream_id {
            inner.last_stream_id = id;
        }
    }

    /// §8.4: what the session is holding for the grace window, and what it costs —
    /// the records of streams that are gone and the live streams waiting for a
    /// resume, because both are the same budget from the relay's side.
    pub fn retained_count(&self) -> usize {
        let inner = self.inner.lock().expect("session");
        inner.retained.len()
            + inner
                .streams
                .values()
                .filter(|s| s.carrier == UNBOUND)
                .count()
    }

    pub fn retained_bytes(&self) -> usize {
        let inner = self.inner.lock().expect("session");
        inner.retained.bytes()
            + inner
                .streams
                .values()
                .filter(|slot| slot.carrier == UNBOUND)
                .map(|slot| slot.ledger.lock().expect("ledger").buffered())
                .sum::<usize>()
    }

    pub fn retained_ids(&self) -> Vec<StreamId> {
        self.inner.lock().expect("session").retained.ids()
    }

    pub fn retained(&self, id: StreamId) -> Option<Retained> {
        self.inner
            .lock()
            .expect("session")
            .retained
            .get(id)
            .copied()
    }

    /// Counts bytes both ways, and reports a session that has spent its quota.
    /// The quota is the session's own: a ticket names a class, and the class's
    /// number travels with the session rather than with the process.
    pub fn add_bytes_in(&self, id: StreamId, len: u64) -> bool {
        let accepted = {
            let mut inner = self.inner.lock().expect("session");
            inner.bytes_in += len;
            // §5: the same charge, attributed to the stream it arrived on, so
            // the line's `bytes_in` and the rollup's are one number read twice.
            if let Some(line) = inner.connects.get_mut(&id) {
                line.bytes_in += len;
            } else if let Some(line) = inner.ended.get_mut(&id) {
                line.bytes_in += len;
            }
            self.byte_limit == 0 || inner.bytes_in <= self.byte_limit
        };
        // §3: the same bytes, counted per account for the rollup. Outside the
        // session's lock and after the quota decision, so the usage counter can
        // never be what refuses a frame.
        if let (Some(meter), Some(account)) = (&self.cfg.usage, &self.account) {
            meter.bytes_in(&account.id, len);
        }
        accepted
    }

    pub fn add_bytes_out(&self, id: StreamId, len: u64) {
        {
            let mut inner = self.inner.lock().expect("session");
            inner.bytes_out += len;
            if let Some(line) = inner.connects.get_mut(&id) {
                line.bytes_out += len;
            } else if let Some(line) = inner.ended.get_mut(&id) {
                line.bytes_out += len;
            }
        }
        if let (Some(meter), Some(account)) = (&self.cfg.usage, &self.account) {
            meter.bytes_out(&account.id, len);
        }
    }

    /// §5: this `CONNECT` opened a stream. The line is written when the stream
    /// ends, because until then the byte counts are not the session's yet.
    pub fn connect_line(&self, id: StreamId, dest: String) {
        if self.cfg.usage_log.is_none() {
            return;
        }
        let line = ConnectLine {
            ts: crate::usage_log::rfc3339(crate::usage_log::unix_now()),
            dest,
            result: "ok".to_string(),
            bytes_in: 0,
            bytes_out: 0,
        };
        self.inner
            .lock()
            .expect("session")
            .connects
            .insert(id, line);
    }

    /// §5: this `CONNECT` was refused before a stream existed, so its line is
    /// complete now and carries no bytes. The destination is the name as asked
    /// and the port: nothing the refusal was about is written beyond the reason.
    pub fn refused_line(&self, dest: String, reason: &str) {
        let Some(log) = &self.cfg.usage_log else {
            return;
        };
        log.line(crate::usage_log::Line {
            ts: crate::usage_log::rfc3339(crate::usage_log::unix_now()),
            account: self.account_id().map(str::to_string),
            dest,
            bytes_in: 0,
            bytes_out: 0,
            result: format!("refused:{reason}"),
        });
    }

    /// §5: the stream was admitted and its origin never took it — a name that
    /// did not resolve, a socket that refused or timed out. The line stays one
    /// line and reports the refusal rather than an `ok` nobody earned.
    pub fn note_dial_refusal(&self, id: StreamId, reason: &str) {
        let mut inner = self.inner.lock().expect("session");
        if let Some(line) = inner.connects.get_mut(&id) {
            line.result = format!("refused:{reason}");
        }
    }

    fn write_connect_line(&self, line: ConnectLine) {
        let Some(log) = &self.cfg.usage_log else {
            return;
        };
        log.line(crate::usage_log::Line {
            ts: line.ts,
            account: self.account_id().map(str::to_string),
            dest: line.dest,
            bytes_in: line.bytes_in,
            bytes_out: line.bytes_out,
            result: line.result,
        });
    }

    /// §3: a stream this carrier refused, counted against the account the session
    /// belongs to. `None` for an unauthenticated session, which no account owns.
    pub fn note_refusal(&self) {
        if let (Some(meter), Some(account)) = (&self.cfg.usage, &self.account) {
            meter.refusal(&account.id);
        }
    }

    /// §3: a `CONNECT` that opened a stream, counted once, against its account.
    pub fn note_connect(&self) {
        if let (Some(meter), Some(account)) = (&self.cfg.usage, &self.account) {
            meter.connect(&account.id);
        }
    }

    pub fn bytes(&self) -> (u64, u64) {
        let inner = self.inner.lock().expect("session");
        (inner.bytes_in, inner.bytes_out)
    }

    pub fn token(&self) -> Option<[u8; 16]> {
        self.inner.lock().expect("session").token
    }

    fn set_closed(&self) -> bool {
        let mut left = Vec::new();
        let first = {
            let mut inner = self.inner.lock().expect("session");
            let first = !inner.closed;
            inner.closed = true;
            inner.carriers.clear();
            // A stream waiting for a carrier that will never come is told, rather
            // than left parked on a session that no longer exists.
            for slot in inner.streams.values() {
                slot.route.close();
            }
            inner.streams.clear();
            inner.retained.clear();
            // §5: a session that is going writes the lines its carriers never
            // finished, with the bytes they had reached. A line a few bytes short
            // is worth more than no line at all for a CONNECT that happened.
            for (id, line) in inner.connects.drain() {
                left.push((id, line));
            }
            for (id, line) in inner.ended.drain() {
                left.push((id, line));
            }
            inner.finished.clear();
            first
        };
        for (_, line) in left {
            self.write_connect_line(line);
        }
        first
    }

    fn last_stream(&self, carrier: CarrierId) -> u32 {
        self.inner
            .lock()
            .expect("session")
            .carriers
            .get(&carrier)
            .map(|c| c.last_stream.load(Ordering::Relaxed) as u32)
            .unwrap_or(0)
    }
}

fn account_cap() -> Error {
    Error::new(code::THROTTLED, "retry-after=5 account carrier cap reached")
}

/// Takes one of the account's carrier slots. Called only after the carrier has
/// joined its session, so a refusal further up leaves the count untouched and
/// [`Sessions::detach`]'s release is always a release of something taken.
fn count_carrier(table: &mut Table, account: Option<&crate::ticket::Account>) {
    if let Some(account) = account {
        *table
            .account_carriers
            .entry(account.id.clone())
            .or_insert(0) += 1;
    }
}

/// Gives one of the account's carrier slots back, removing the account's entry
/// rather than leaving a zero in a map a long-lived relay fills with them.
fn release_carrier(table: &mut Table, account: Option<&crate::ticket::Account>) {
    let Some(account) = account else {
        return;
    };
    if let Some(count) = table.account_carriers.get_mut(&account.id) {
        *count -= 1;
        if *count == 0 {
            table.account_carriers.remove(&account.id);
        }
    }
}

struct Table {
    tokens: HashMap<[u8; 16], Arc<Session>>,
    sessions: HashMap<u64, Arc<Session>>,
    next_id: u64,
    /// §1: live carriers per account, beside the per-address map in `server` and
    /// for the same reason — a cap an address cannot express. An account is the
    /// unit a quota belongs to; on a proxied deployment every visitor shares one
    /// address, so a count keyed on an address is a count of the internet.
    account_carriers: HashMap<String, usize>,
}

/// The live sessions and the token chain that lets a carrier find its own
/// (§8.4). A token is single-use: the attach rotates it in the same step that a
/// carrier joins, so a second carrier presenting the same token can only start a
/// fresh session.
pub struct Sessions {
    cfg: Arc<Config>,
    table: Mutex<Table>,
}

impl Sessions {
    pub fn new(cfg: Arc<Config>) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            table: Mutex::new(Table {
                tokens: HashMap::new(),
                sessions: HashMap::new(),
                next_id: 1,
                account_carriers: HashMap::new(),
            }),
        })
    }

    /// §8.4: an unusable token grants no old state and no oracle. The `HELLO` is
    /// answered normally and a fresh session starts in its place. The token is
    /// only spent by a join that succeeds, so a carrier refused for its
    /// capabilities leaves the chain the client holds intact.
    #[allow(clippy::too_many_arguments)]
    pub fn attach(
        &self,
        token: &[u8],
        version: u16,
        caps: &[Cap],
        carrier: CarrierId,
        slot: CarrierSlot,
        ip: IpAddr,
        kind: u8,
        account: Option<crate::ticket::Account>,
    ) -> Result<Arc<Session>, Error> {
        let mut table = self.table.lock().expect("sessions");
        let existing = if version >= VERSION_V2 && token.len() == 16 {
            let key: [u8; 16] = token.try_into().expect("16 bytes");
            table.tokens.get(&key).cloned()
        } else {
            None
        };
        // §1: the account a carrier presents, as a pair, because a class is part
        // of the binding — a session admitted under one class's numbers is not
        // another class's session.
        let presented = account
            .as_ref()
            .map(|account| (account.id.as_str(), account.class.name));
        match existing {
            // §13: a token is bound to the identity, and the only identity a
            // tokenless relay has is the address the session was authenticated
            // from. A token presented from somewhere else is not that session's.
            // With accounts, the ticket is the rest of the identity: a carrier
            // that presents a different account, or none where the session has
            // one, starts a session of its own rather than joining this one —
            // the token moves a session forward, it does not change who it is.
            Some(session)
                if !session.is_closed()
                    && session.ip == ip
                    && session
                        .account()
                        .map(|account| (account.id.as_str(), account.class.name))
                        == presented =>
            {
                if !self.account_has_room(&table, session.account()) {
                    return Err(account_cap());
                }
                session.join(carrier, slot, version, caps, kind)?;
                count_carrier(&mut table, session.account());
                self.rotate(&mut table, &session);
                Ok(session)
            }
            _ => {
                if table.sessions.len() >= self.cfg.max_sessions {
                    return Err(Error::new(
                        code::THROTTLED,
                        "retry-after=5 session cap reached",
                    ));
                }
                let id = table.next_id;
                table.next_id += 1;
                let session = Arc::new(Session::new(id, ip, version, self.cfg.clone(), account));
                if !self.account_has_room(&table, session.account()) {
                    return Err(account_cap());
                }
                session.join(carrier, slot, version, caps, kind)?;
                count_carrier(&mut table, session.account());
                table.sessions.insert(id, session.clone());
                // §3.5.2: a token is only issued where `session-resume` is
                // advertised — a chain that buys nothing is a chain the client
                // would keep using.
                if version >= VERSION_V2 && self.cfg.session_resume {
                    self.rotate(&mut table, &session);
                }
                Ok(session)
            }
        }
    }

    /// §1, §3: whether the account has a carrier slot left under its class's
    /// number. Per account rather than per address: the account is what a ticket
    /// proves and what a quota belongs to, and on a proxied deployment every
    /// visitor shares one address.
    ///
    /// A refusal ends this carrier's handshake and nothing else — the client
    /// keeps its ticket and can retry — so it is a `THROTTLED` with a retry
    /// hint, not the fresh session a bad ticket gets. That difference is not an
    /// oracle: whoever is refused already holds a valid ticket for the account.
    fn account_has_room(&self, table: &Table, account: Option<&crate::ticket::Account>) -> bool {
        let Some(account) = account else {
            return true;
        };
        table
            .account_carriers
            .get(&account.id)
            .copied()
            .unwrap_or(0)
            < account.class.carriers
    }

    /// §8.4: every `HELLO` response issues a fresh token and invalidates the one
    /// presented, so the chain moves forward and a replay is worth nothing.
    fn rotate(&self, table: &mut Table, session: &Arc<Session>) -> [u8; 16] {
        let mut token = [0u8; 16];
        if getrandom::getrandom(&mut token).is_err() {
            // No randomness means no safe token: fail closed by leaving the old
            // one unregistered, which makes the next attach a fresh session.
            token = [0u8; 16];
        }
        {
            let mut inner = session.inner.lock().expect("session");
            if let Some(old) = inner.token.take() {
                table.tokens.remove(&old);
            }
            if token != [0u8; 16] {
                table.tokens.insert(token, session.clone());
                inner.token = Some(token);
            }
        }
        token
    }

    /// §8.2, §8.4: a carrier is gone. Its streams go with it — this build
    /// advertises no `stream-resume`, so nothing can be moved off a dead carrier
    /// — but the session keeps what §8.4 lets it keep for the grace window: the
    /// stream table it had, bounded in count and bytes, so a client that
    /// reattaches finds its session rather than a fresh one. When the departed
    /// carrier was the last one the session gets its grace window.
    pub fn detach(self: &Arc<Self>, session: &Arc<Session>, carrier: CarrierId) {
        let (empty, generation) = {
            let mut inner = session.inner.lock().expect("session");
            inner.carriers.remove(&carrier);
            let pinned: Vec<(StreamId, StreamSlot)> = inner
                .streams
                .iter()
                .filter(|(_, s)| s.carrier == carrier)
                .map(|(id, slot)| (*id, slot.clone()))
                .collect();
            let resumable = inner.stream_resume;
            for (id, slot) in pinned {
                if resumable && slot.kind == StreamKind::Tcp {
                    // §7.5: the stream is not lost with its carrier. It keeps its
                    // socket, its offsets and its place in the id space, and it
                    // waits for a `RESUME` that claims it. Nothing is written to
                    // it until then: its route has no carrier.
                    slot.route.unbind(carrier);
                    if let Some(stored) = inner.streams.get_mut(&id) {
                        stored.carrier = UNBOUND;
                    }
                    continue;
                }
                inner.streams.remove(&id);
                if self.cfg.session_resume {
                    // The task behind this stream still holds an origin socket,
                    // and its carrier's channel is gone, so it would sit idle
                    // forever if nothing told it to stop. It is a retained
                    // record now, not a live stream, so the socket ends too.
                    let _ = slot.ctl.send(StreamCtl::Reset);
                    slot.route.close();
                    inner.retained.insert(
                        id,
                        Retained {
                            kind: slot.kind,
                            client_fin: slot.recv_fin.load(Ordering::Relaxed),
                            reset: Some(code::INTERNAL),
                            buffered: 0,
                        },
                    );
                }
            }
            // §8.4: the budget is over the whole retained table, and what it
            // takes it takes for good — a stream evicted for the budget is absent
            // from `RESUMED`, so keeping a record of it would be state for a
            // stream no answer can name, and would count against the very budget
            // that dropped it.
            session.trim(&mut inner);
            inner.generation += 1;
            (inner.carriers.is_empty(), inner.generation)
        };
        // §1: the carrier that just left gives its account's slot back. The
        // session's binding never changes, so the account released is the one
        // the carrier was counted against.
        if session.account().is_some() {
            let mut table = self.table.lock().expect("sessions");
            release_carrier(&mut table, session.account());
        }
        if !empty || session.is_closed() {
            return;
        }
        // §3.5.2: with `session-resume` off there is no grace window at all. A
        // session is its carriers, so the last one leaving ends it.
        if !self.cfg.session_resume {
            self.end(session);
            return;
        }
        let sessions = Arc::clone(self);
        let session = Arc::clone(session);
        tokio::spawn(async move {
            tokio::time::sleep(sessions.cfg.session_grace).await;
            let stale = {
                let inner = session.inner.lock().expect("session");
                inner.carriers.is_empty() && inner.generation == generation
            };
            if stale {
                sessions.end(&session);
            }
        });
    }

    /// Ends one session: its token stops working, its carriers close and its
    /// streams die with it.
    pub fn end(&self, session: &Arc<Session>) {
        let first = session.set_closed();
        if !first {
            return;
        }
        let mut table = self.table.lock().expect("sessions");
        if let Some(token) = session.token() {
            table.tokens.remove(&token);
        }
        table.sessions.remove(&session.id);
    }

    pub fn last_stream(&self, session: &Arc<Session>, carrier: CarrierId) -> u32 {
        session.last_stream(carrier)
    }

    pub fn len(&self) -> usize {
        self.table.lock().expect("sessions").sessions.len()
    }

    /// Live carriers one account holds on this relay: §1's counter, published
    /// here so a gate can see that the cap is per account and that a carrier
    /// leaving gives its slot back.
    pub fn account_carriers(&self, account_id: &str) -> usize {
        self.table
            .lock()
            .expect("sessions")
            .account_carriers
            .get(account_id)
            .copied()
            .unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// What every live session is holding for streams it may still resume: how
    /// many, and how many bytes. This is the number the memory gate asserts on,
    /// and the number §8.4's budgets are supposed to bound.
    pub fn retained_totals(&self) -> (usize, usize) {
        let table = self.table.lock().expect("sessions");
        let mut count = 0;
        let mut bytes = 0;
        for session in table.sessions.values() {
            count += session.retained_count();
            bytes += session.retained_bytes();
        }
        (count, bytes)
    }

    /// What every live session has reserved against its retention budget: the
    /// number [`crate::config::SESSION_RETAINED_CAP`] bounds, and the one the
    /// queue bound is asserted against.
    pub fn retained_live_total(&self) -> usize {
        let table = self.table.lock().expect("sessions");
        table
            .sessions
            .values()
            .map(|session| session.retained_live_bytes())
            .sum()
    }

    /// The highest a live session's streams have ever had queued and no carrier
    /// written, and how much of that was in a carrier's channel.
    ///
    /// The first is what [`crate::sched::QUEUE_BYTES`] bounds per stream — the
    /// queue a fast origin fills when its client never credits — and the second
    /// is the window between a stream task handing bytes over and a carrier
    /// dispatching them. A bound enforced at dispatch leaves its memory in the
    /// second number and nothing in the first (posthouse#39), which is why the
    /// test that pins the bound reads both. These are sums of per-stream peaks, so
    /// each is at or above the true peak of the sum.
    pub fn queued_totals(&self) -> (usize, usize) {
        let table = self.table.lock().expect("sessions");
        let mut queued = 0;
        let mut transit = 0;
        for session in table.sessions.values() {
            let inner = session.inner.lock().expect("session");
            for slot in inner.streams.values() {
                queued += slot.gate.queued_high();
                transit += slot.gate.transit_high();
            }
        }
        (queued, transit)
    }
}

#[cfg(test)]
mod tests {
    use super::{RecvLedger, Session};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    fn session(account: Option<crate::ticket::Account>, byte_limit: u64) -> Session {
        let cfg = Arc::new(crate::Config {
            session_byte_limit: byte_limit,
            ..crate::Config::default()
        });
        Session::new(1, IpAddr::V4(Ipv4Addr::LOCALHOST), 2, cfg, account)
    }

    /// §5: the two tasks that decide a line's last byte — the stream task, which
    /// ends the stream, and the carrier, which writes the bytes — run in either
    /// order, and both orders must produce exactly one line with the same counts.
    ///
    /// The second order is the one a machine's scheduler can hide: the carrier
    /// writes the stream's `FIN` and says so before the stream task has reached
    /// `end_stream`. That order shipped a line that never appeared at all until
    /// CI ran it, which is why it is a test here rather than a hope about
    /// scheduling.
    #[test]
    fn one_line_however_the_carrier_and_the_stream_task_interleave() {
        for carrier_first in [false, true] {
            let dir = std::env::temp_dir().join(format!(
                "posthouse-line-order-{}-{carrier_first}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let log = crate::usage_log::Log::open(&dir).expect("log");
            let cfg = Arc::new(crate::Config {
                usage_log: Some(Arc::clone(&log)),
                usage_log_dir: Some(dir.display().to_string()),
                ..crate::Config::default()
            });
            let session = Session::new(1, IpAddr::V4(Ipv4Addr::LOCALHOST), 2, cfg, None);
            session.connect_line(7, "web.dev:80".to_string());
            session.add_bytes_out(7, 179);
            if carrier_first {
                session.finish_line(7);
                session.end_stream(7);
            } else {
                session.end_stream(7);
                session.finish_line(7);
            }
            log.sync();
            let text = std::fs::read_dir(&dir)
                .expect("dir")
                .filter_map(Result::ok)
                .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "log"))
                .map(|entry| std::fs::read_to_string(entry.path()).expect("read"))
                .collect::<String>();
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(
                text.lines().filter(|line| !line.trim().is_empty()).count(),
                1,
                "carrier_first={carrier_first}: exactly one line, got {text:?}"
            );
            assert!(
                text.contains("bytes_out=179"),
                "carrier_first={carrier_first}: the bytes the client received are in the line: {text:?}"
            );
        }
    }

    /// §1, §3: the session's inbound wall is the class's number, and it is the
    /// relay's — a ticket cannot raise it by naming a class with a bigger number,
    /// because the numbers are this binary's and the name only selects a row.
    #[test]
    fn a_class_sets_the_byte_limit_the_session_enforces() {
        let class = crate::config::quota_class("free").expect("free");
        let account = crate::ticket::Account {
            id: "acct-1".to_string(),
            class,
        };
        let bound = session(Some(account), 1_048_576);
        assert!(bound.add_bytes_in(0, class.session_bytes));
        assert!(
            !bound.add_bytes_in(0, 1),
            "one byte past the class's number is spent"
        );
    }

    /// The control: without a ticket the session keeps the process's own quota,
    /// which is what every relay before accounts did.
    #[test]
    fn an_unauthenticated_session_keeps_the_process_quota() {
        let plain = session(None, 1_024);
        assert!(plain.add_bytes_in(0, 1_024));
        assert!(!plain.add_bytes_in(0, 1));
        // And zero is still "off", not "nothing".
        assert!(session(None, 0).add_bytes_in(0, u64::MAX));
    }

    fn ledger(window: u32) -> RecvLedger {
        RecvLedger {
            remaining: window,
            consumed: 0,
        }
    }

    #[test]
    fn the_window_never_grants_more_than_it_started_with() {
        let mut window = ledger(8);
        assert!(window.debit(8));
        assert_eq!(window.remaining, 0);
        // A ninth byte is over the credit this side granted, whatever else is
        // happening on the stream.
        assert!(!window.debit(1));
        assert_eq!(window.deliver(8), Some(8));
        assert_eq!(window.remaining, 8);
    }

    #[test]
    fn arriving_bytes_earn_nothing_and_delivered_bytes_refill_the_window() {
        let mut window = ledger(8);
        assert!(window.debit(6));
        assert_eq!(window.remaining, 2);
        // Queued for a socket that has taken nothing: the client is owed no
        // credit, which is what makes this queue safe when it does not drain.
        assert_eq!(window.deliver(0), None);
        assert_eq!(window.remaining, 2);
        // Half of what is left is one byte, so the first delivered byte earns
        // the refill rather than waiting for the whole window again.
        assert_eq!(window.deliver(1), Some(1));
        assert_eq!(window.remaining, 3);
        assert_eq!(window.deliver(2), Some(2));
        assert_eq!(window.remaining, 5);
        assert_eq!(window.deliver(3), Some(3));
        assert_eq!(window.remaining, 8);
        assert_eq!(window.consumed, 0);
    }
}
