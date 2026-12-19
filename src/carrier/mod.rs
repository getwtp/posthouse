//! One carrier: a single transport connection with its own `HELLO`, windows,
//! `PING` state and lifetime (draft 02 §1, §8.2).
//!
//! The relay answers a client's `HELLO` rather than speaking first: the version
//! the answer settles decides the caps encoding (§3.4), so it cannot be written
//! before the offer is read.
//!
//! Nothing here knows which transport it is on. `link` hands up whole frames and
//! takes them back out again, whether they travel as one WebSocket's coalesced
//! messages or as one WebTransport stream per WTP stream.

mod datagram;
mod frames;
pub mod link;
mod resume;

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Bytes;
use wtp::code::{BLOCKED_BY_POLICY, PROTOCOL_VIOLATION, THROTTLED};
use wtp::wire::caps::{self, Encoding};
use wtp::wire::hello::{self, Hello};
use wtp::wire::VERSION_V2;
use wtp::Error;

use crate::carrier::link::{Inbound, Link};
use crate::codec;
use crate::config::{Config, CARRIER_QUEUE};
use crate::negotiate;
use crate::pool::Pool;
use crate::replay::Ledgers;
use crate::sched::{Emit, Item, Scheduler};
use crate::session::{CarrierId, CarrierMsg, CarrierSlot, RecvLedger, Session, Sessions};
use crate::window::Window;

/// §11.1: the widest `DATAGRAM` header — type and flags, a five-byte stream id
/// and a five-byte length. A payload bounded by this fits whatever the stream id
/// or the payload's own varint turns out to be.
const MAX_FRAME_OVERHEAD: usize = 12;

/// The channels and counters a carrier shares with its session.
pub struct CarrierChannel {
    pub rx: mpsc::Receiver<CarrierMsg>,
    pub tx: mpsc::Sender<CarrierMsg>,
    pub frames: Arc<Pool>,
    pub last_stream: Arc<AtomicUsize>,
    pub streams: Arc<AtomicUsize>,
    /// §7.5: how the session tells this carrier to close now, and where the
    /// carrier answers that it has.
    pub fence: mpsc::UnboundedReceiver<tokio::sync::oneshot::Sender<()>>,
    pub fence_tx: mpsc::UnboundedSender<tokio::sync::oneshot::Sender<()>>,
}

/// What one carrier's `HELLO` exchange settled (§4.1, §11): the effective value
/// is the minimum of both sides' for this carrier.
pub struct Limits {
    pub max_streams: u32,
    pub init_stream_window: u32,
    pub max_frame: u32,
    /// §11.1: the largest `DATAGRAM` payload this carrier will accept, already
    /// clamped to what the transport can carry after frame overhead. `0` means
    /// no datagrams here, which is every `ws` carrier.
    pub accept_datagram: usize,
    /// What the peer said it will accept: the other half of §11.1's minimum.
    pub peer_datagram: usize,
    /// What the transport can put in one datagram at all, overhead excluded.
    pub carrier_datagram: usize,
}

pub struct Conn {
    pub id: CarrierId,
    pub cfg: Arc<Config>,
    pub sessions: Arc<Sessions>,
    pub ip: IpAddr,
    pub link: Link,
    pub rx: mpsc::Receiver<CarrierMsg>,
    pub session: Option<Arc<Session>>,
    pub version: u16,
    pub limits: Limits,
    /// Bytes the client may still send on this carrier (stream 0), draft 01 §7.
    pub send_window: Arc<Window>,
    pub recv: Arc<Mutex<RecvLedger>>,
    pub carrier_tx: mpsc::Sender<CarrierMsg>,
    /// Reusable frame buffers, shared with this carrier's streams.
    pub frames: Arc<Pool>,
    pub last_stream: Arc<AtomicUsize>,
    pub streams: Arc<AtomicUsize>,
    /// Which stream's bytes go out next, and how many of them may be in flight
    /// ahead of the socket (§3.5).
    pub sched: Scheduler,
    /// Raised by a stream's writer when a stalled stream has room again.
    drained: Option<Arc<tokio::sync::Notify>>,
    /// §7.5: the session asks for this carrier to close; the carrier answers here.
    fence: mpsc::UnboundedReceiver<tokio::sync::oneshot::Sender<()>>,
    /// The sending half, handed to the session when this carrier joins.
    fence_tx: mpsc::UnboundedSender<tokio::sync::oneshot::Sender<()>>,
    /// The fence we are answering, taken when the request arrives.
    fenced: Option<tokio::sync::oneshot::Sender<()>>,
    /// §3.5: both sides advertised `stream-resume` for this session.
    stream_resume: bool,
    /// §7.4: `RESUME` is once per carrier, and nothing else may arrive first.
    resume_seen: bool,
    /// §7.1: the streams the `RESUME` in the message being dispatched names. A
    /// frame that arrived in that same message was on the wire before `RESUMED`
    /// was written, whatever order the relay got to it in; the message loop
    /// clears this once the whole message has been dispatched.
    resume_named: Option<Vec<u32>>,
    /// The per-stream offsets and replay buffers this carrier serves.
    ledgers: Ledgers,
    /// Frames this carrier has put on the wire, in either direction. §12 makes
    /// the connection idle timeout "no frames at all", so this is what keeps a
    /// carrier that is sending but not receiving from being reaped as idle.
    written: u64,
    /// §5: the `CONNECT` being handled right now, as its stream id and its
    /// destination, so every refusal path — policy, port, protocol, the stream
    /// cap — can write the one line a report needs without each of them having
    /// to carry the destination to the log. Taken by whichever comes first, the
    /// admission or the refusal, which is what makes it exactly one line.
    connect_dest: Option<(u32, String)>,
}

impl Conn {
    pub fn new(
        id: CarrierId,
        cfg: Arc<Config>,
        sessions: Arc<Sessions>,
        ip: IpAddr,
        link: Link,
        channel: CarrierChannel,
    ) -> Self {
        let CarrierChannel {
            rx,
            tx: carrier_tx,
            last_stream,
            streams,
            frames,
            fence,
            fence_tx,
        } = channel;
        let drained = link.drained_signal();
        Self {
            id,
            cfg,
            sessions,
            ip,
            link,
            rx,
            session: None,
            version: 1,
            limits: Limits {
                max_streams: 0,
                init_stream_window: 0,
                max_frame: 0,
                accept_datagram: 0,
                peer_datagram: 0,
                carrier_datagram: 0,
            },
            send_window: Arc::new(Window::new(0)),
            recv: Arc::new(Mutex::new(RecvLedger {
                remaining: 0,
                consumed: 0,
            })),
            carrier_tx,
            frames,
            last_stream,
            streams,
            sched: Scheduler::new(),
            drained,
            fence,
            fence_tx,
            fenced: None,
            stream_resume: false,
            resume_seen: false,
            resume_named: None,
            ledgers: Ledgers::default(),
            written: 0,
            connect_dest: None,
        }
    }

    /// The carrier's whole life: handshake, then frames until one side closes.
    pub async fn run(mut self) {
        if let Err(fatal) = self.handshake().await {
            self.fail(fatal.code, &fatal.reason).await;
            self.close().await;
            return;
        }

        let idle = tokio::time::sleep(self.cfg.idle_timeout);
        tokio::pin!(idle);
        // §12: the connection is idle when there are no frames *at all*, so a
        // frame this carrier wrote is activity exactly as an inbound one is. A
        // carrier that is draining a slow origin into a peer with nothing left
        // to say is busy, and must not be closed under it.
        let mut written = self.written;
        loop {
            if self.written != written {
                written = self.written;
                idle.as_mut()
                    .reset(tokio::time::Instant::now() + self.cfg.idle_timeout);
            }
            tokio::select! {
                biased;
                // §7.5: a fenced carrier stops before it writes anything else, and
                // closes without `GOAWAY` — whose implicit reset would kill the
                // streams that are being moved off it.
                request = self.fence.recv() => {
                    if let Some(answer) = request {
                        self.fenced = Some(answer);
                    }
                    break;
                }
                inbound = self.link.recv() => {
                    idle.as_mut().reset(tokio::time::Instant::now() + self.cfg.idle_timeout);
                    let outcome = self.on_inbound(inbound).await;
                    if let Err(fatal) = outcome {
                        if fatal.code != 0 {
                            self.fail(fatal.code, &fatal.reason).await;
                        }
                        break;
                    }
                }
                // A stalled stream's writer has room again: serve whatever the
                // rotation had to pass over, without waiting for a frame.
                () = async {
                    match &self.drained {
                        Some(signal) => signal.notified().await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    if !self.pump().await {
                        break;
                    }
                }
                queued = self.rx.recv() => {
                    let Some(message) = queued else { break };
                    if !self.on_carrier_msg(message).await {
                        break;
                    }
                    // Whatever else is already queued is collected before the
                    // rotation runs, so a burst of stream events costs one pass.
                    let mut batched = 0;
                    while batched < 64 {
                        let Ok(next) = self.rx.try_recv() else { break };
                        if !self.on_carrier_msg(next).await {
                            break;
                        }
                        batched += 1;
                    }
                    if !self.pump().await {
                        break;
                    }
                }
                () = &mut idle => {
                    let last = self.last_stream.load(Ordering::Relaxed) as u32;
                    let frame = codec::goaway(last, THROTTLED, "idle timeout");
                    self.write(frame).await;
                    break;
                }
            }
        }
        self.close().await;
    }

    async fn on_inbound(&mut self, inbound: Inbound) -> Result<(), Fatal> {
        match inbound {
            Inbound::Control(bytes) => self.on_message(&bytes).await,
            Inbound::Stream(id, bytes) => self.on_stream_frames(id, &bytes).await,
            Inbound::Bind(id) => {
                // §3.5.1: adopting a client-opened stream is what gives that
                // stream somewhere to write, and it is the only event that can.
                // Bytes the rotation passed over while the stream had no
                // channel are queued here, and a client waiting for its answer
                // sends nothing that would wake this carrier again — so the
                // adoption itself has to run the rotation.
                if self.on_bind(id) && !self.pump().await {
                    return Err(Fatal::new(0, ""));
                }
                Ok(())
            }
            Inbound::Datagram(bytes) => self.on_datagram(&bytes).await,
            Inbound::Fault(code, reason) => Err(Fatal::new(code, &reason)),
            Inbound::Closed => Err(Fatal::new(0, "")),
        }
    }

    pub async fn on_message(&mut self, bytes: &[u8]) -> Result<(), Fatal> {
        // Decoded straight out of the message the carrier read: no copy of the
        // message and no copy per frame, only the one copy a `DATA` payload
        // needs to own itself.
        let frames = codec::decode_message(bytes, self.cfg.max_frame)?;
        for frame in frames {
            self.on_frame(frame).await?;
        }
        // §7.1: the whole message reached the carrier before `RESUMED` was
        // written, so its remedies are done with it. A later message was read
        // after the answer went out and needs no window.
        self.resume_named = None;
        Ok(())
    }

    async fn handshake(&mut self) -> Result<(), Fatal> {
        let first = match self.link.recv().await {
            Inbound::Control(bytes) => bytes,
            Inbound::Fault(code, reason) => return Err(Fatal::new(code, &reason)),
            _ => return Err(Fatal::new(PROTOCOL_VIOLATION, "closed before HELLO")),
        };
        let frames = codec::decode_message(&first, self.cfg.max_frame).map_err(Fatal::from)?;
        let hello_frame = frames
            .first()
            .filter(|f| f.kind == wtp::frame::HELLO)
            .ok_or_else(|| Fatal::new(PROTOCOL_VIOLATION, "expected HELLO"))?;

        // §3.4: which encoding the client used is decided by the version it
        // offered and whether it presented a session token, both readable before
        // the caps list.
        let (offered, session_len) = peek_offer(hello_frame.payload).map_err(Fatal::from)?;
        let encoding = negotiate::offer_encoding(offered, session_len == 0);
        let hello = hello::decode(hello_frame.payload, encoding).map_err(Fatal::from)?;

        let version =
            negotiate::select_version(hello.version, self.cfg.max_version).map_err(Fatal::from)?;
        // §8.2: carriers and capabilities are v2 concepts, so a v1 handshake on a
        // WebTransport connection has no session to join. Refusing it here ends
        // this carrier and nothing else.
        if self.link.kind() != caps::CARRIER_WS && (version < VERSION_V2 || !self.cfg.webtransport)
        {
            return Err(Fatal::new(
                BLOCKED_BY_POLICY,
                "no webtransport carrier for version 1",
            ));
        }
        // §2.3: version 1 is one connection, one session, one carrier, so a v1
        // HELLO cannot carry a token that would attach a second one.
        if version < VERSION_V2 && !hello.session.is_empty() {
            return Err(Fatal::new(
                PROTOCOL_VIOLATION,
                "a session token needs version 2",
            ));
        }
        negotiate::check_caps(&hello.caps).map_err(Fatal::from)?;
        // §1: the account ticket, if this peer presented one. A ticket that does
        // not verify is not an error: it is the same fresh, unauthenticated
        // session a bad session token gets, because an answer that said *why*
        // would tell a forger which of its guesses was closest. A relay with no
        // key configured never reads the field, so a peer that sends nothing
        // behaves exactly as it did before accounts existed.
        let account = self
            .cfg
            .tickets
            .verify(&hello.token, crate::ticket::now_unix());

        // §4: a ticket this relay can stand behind for an account the front has
        // suspended. Unlike every refusal above, this one is *named*: whoever is
        // refused already holds a valid ticket, so saying why tells a forger
        // nothing it did not have. The account and the reason go to this relay's
        // own log and the wire gets the protocol's ordinary refusal — an `ERROR`
        // and a close, the same shape any other admission refusal takes — because
        // a connection that simply went quiet would be indistinguishable from a
        // broken relay. A session already admitted is untouched: this is checked
        // at `HELLO`, so its streams run to their ticket's expiry or its session
        // cap rather than being cut silently.
        if let Some(account) = &account {
            if self
                .cfg
                .deny
                .as_ref()
                .is_some_and(|deny| deny.contains(&account.id))
            {
                eprintln!("{}", crate::deny::refusal_line(&account.id));
                return Err(Fatal::new(
                    BLOCKED_BY_POLICY,
                    "account on this relay's deny list",
                ));
            }
        }

        let (tx, rx) = mpsc::channel(CARRIER_QUEUE);
        self.rx = rx;
        self.carrier_tx = tx.clone();
        let slot = CarrierSlot::with_fence(tx, self.fence_tx.clone());
        let session = self
            .sessions
            .attach(
                &hello.session,
                version,
                &hello.caps,
                self.id,
                slot,
                self.ip,
                self.link.kind(),
                account,
            )
            .map_err(Fatal::from)?;
        let token = if version >= VERSION_V2 {
            session.token().map(|t| t.to_vec()).unwrap_or_default()
        } else {
            Vec::new()
        };

        // §5.3, §11.1: datagrams need version 2 and a transport that really has
        // a datagram channel. The number advertised is the payload this relay
        // accepts and the peer may use, so it is clamped to what the transport
        // can carry *after* the frame's own header — a datagram that would not
        // fit is one the sender has to drop, never one the transport fragments.
        let carrier_datagram = if version >= VERSION_V2 {
            self.link.datagram_limit().unwrap_or(0)
        } else {
            0
        };
        let accept_datagram = if carrier_datagram > 0 && self.cfg.max_datagram > 0 {
            (self.cfg.max_datagram as usize)
                .min(carrier_datagram.saturating_sub(MAX_FRAME_OVERHEAD))
        } else {
            0
        };

        self.version = version;
        // §1: a class's stream number is what this carrier enforces and what it
        // announces, so a ticket cannot buy a wider carrier than its class.
        let max_streams = session.streams_per_carrier();
        self.limits = Limits {
            max_streams: hello.max_streams.min(max_streams),
            init_stream_window: hello.init_stream_window.min(self.cfg.init_stream_window),
            max_frame: self.cfg.max_frame,
            accept_datagram,
            peer_datagram: hello.max_datagram as usize,
            carrier_datagram,
        };
        self.send_window = Arc::new(Window::new(
            hello.init_session_window.min(self.cfg.init_session_window),
        ));
        self.recv = Arc::new(Mutex::new(RecvLedger {
            remaining: self.cfg.init_session_window,
            consumed: 0,
        }));
        self.stream_resume = session.stream_resume();
        self.session = Some(session);

        let reply = Hello {
            version,
            session: token,
            token: Vec::new(),
            max_streams,
            init_stream_window: self.cfg.init_stream_window,
            init_session_window: self.cfg.init_session_window,
            max_frame: self.cfg.max_frame,
            // §4.1, §11: `0` means this carrier accepts no `DATAGRAM` at all,
            // which is every `ws` carrier and every version-1 handshake.
            max_datagram: accept_datagram.min(u16::MAX as usize) as u16,
            caps: negotiate::server_caps(negotiate::Caps {
                version,
                priority: self.cfg.priority,
                webtransport: self.cfg.webtransport,
                // A ws carrier advertises what the *endpoint* serves, which is
                // the same promise it already makes with carrier value 3; a
                // WebTransport carrier advertises only what its own transport
                // proved it can carry.
                datagrams: if self.link.kind() == caps::CARRIER_WS {
                    self.cfg.webtransport && self.cfg.max_datagram > 0
                } else {
                    accept_datagram > 0
                },
                datagram_channel: accept_datagram > 0,
                session_resume: self.cfg.session_resume,
                stream_resume: self.cfg.stream_resume,
            }),
        };
        let encoding = if version >= VERSION_V2 {
            Encoding::V2
        } else {
            Encoding::V1
        };
        let frame = codec::hello(&reply, encoding).map_err(Fatal::from)?;
        if !self.write(frame).await {
            return Err(Fatal::new(PROTOCOL_VIOLATION, "closed during HELLO"));
        }
        Ok(())
    }

    /// A stream task's news: bytes for the rotation, an end of stream, a refusal,
    /// the resolved destination it settled on, or a frame that no stream owns.
    async fn on_carrier_msg(&mut self, message: CarrierMsg) -> bool {
        match message {
            CarrierMsg::Data { id, bytes } => {
                // §7.4: the buffer holds what a carrier took, and this is the
                // step that takes it — the same one that queues it, so no frame
                // can be written that a resume could not be told about. A session
                // without stream resumption keeps nothing.
                if self.stream_resume {
                    self.ledgers
                        .with(id, |ledger| ledger.hold(bytes.bytes().clone()));
                }
                self.sched.push(id, Item::Data(bytes));
            }
            CarrierMsg::Fin { id } => {
                self.sched.push(id, Item::Fin);
            }
            CarrierMsg::Dialed { id, dest } => {
                self.sched.rebind(id, dest.clone());
                // §3.5: the pacing group follows the stream to its next carrier.
                if let Some(session) = &self.session {
                    session.note_dialed(self.id, id, dest);
                }
            }
            CarrierMsg::Reset { id, code, reason } => {
                self.sched.close(id);
                self.ledgers.with(id, |ledger| ledger.reset(code));
                let reset = Bytes::from(codec::reset(id, code, &reason));
                let sent = self.write_ctl(id, reset).await;
                self.link.retire(id);
                return sent;
            }
            CarrierMsg::Frame(frame) => return self.write(frame).await,
            // §5.2: a datagram goes out as it is, now, on the datagram channel.
            // It is not scheduled, not queued behind a stream's bytes and never
            // retried, so it costs no window and cannot wait.
            CarrierMsg::Datagram { id, bytes } => {
                if let Ok(frame) = codec::datagram(id, &bytes) {
                    // §11.1: a datagram the peer cannot take is dropped by the
                    // sender, never split.
                    if bytes.len() <= self.send_datagram_max(id, bytes.len())
                        && self.link.write_datagram(Bytes::from(frame))
                    {
                        self.written += 1;
                    }
                }
            }
            // The origin took these bytes, so the client has earned the credit
            // back. Nothing is granted on arrival, which is what keeps a stream
            // whose socket is slow from costing the carrier memory or progress.
            CarrierMsg::Consumed { id, bytes } => {
                let Some(session) = self.session.clone() else {
                    return true;
                };
                if let crate::session::Lookup::Pinned(slot) = session.lookup(self.id, id) {
                    self.credit(id, &slot, bytes).await;
                }
            }
        }
        true
    }

    /// Writes whatever the rotation serves, up to the burst window, then flushes.
    /// A short write is normal: the rest waits for the next window or drain.
    ///
    /// A stream the carrier cannot write right now — no WebTransport stream for
    /// it yet, or its writer queue full because the client stopped reading it —
    /// is skipped without spending its share, so it cannot hold up a neighbour.
    async fn pump(&mut self) -> bool {
        let cap = self.cfg.burst_bytes;
        let mut fed = 0usize;
        loop {
            // §7.5: a fence is honoured here as well as in the main loop, because
            // this loop is where a carrier spends its time when the client is
            // reading slowly. Answering it late would let this carrier write
            // bytes a resumed stream is already sending again.
            if let Ok(answer) = self.fence.try_recv() {
                self.fenced = Some(answer);
                return false;
            }
            if fed >= cap {
                if !self.link.flush().await {
                    return false;
                }
                fed = 0;
            }
            let emit = {
                let ready = |id: u32| self.link.can_write(id);
                self.sched
                    .next(&self.send_window, self.cfg.max_frame, &ready)
            };
            let Some(emit) = emit else { break };
            let (id, bytes, sent) = match emit {
                Emit::Data(id, bytes) => (id, bytes, None),
                Emit::Replay(id, bytes, end) => (id, bytes, Some(end)),
                Emit::Fin(id) => {
                    if !self.write_ctl(id, Bytes::from(codec::fin(id))).await {
                        return false;
                    }
                    self.ledgers.with(id, |ledger| ledger.relay_fin());
                    // The stream is over and nothing else may be queued for it:
                    // releasing it here is what keeps the rotation bounded.
                    self.link.finish_stream(id);
                    self.sched.close(id);
                    // §5: everything this stream will ever carry has now been
                    // written, so its reporting line is complete — the queued
                    // bytes above included, which a line written when the stream
                    // task saw EOF would have missed.
                    if let Some(session) = &self.session {
                        session.finish_line(id);
                    }
                    continue;
                }
            };
            let mut frame = self.frames.take();
            codec::data_into(&mut frame, id, &bytes, false);
            let len = bytes.len();
            if !self.link.write_data(id, Bytes::from_owner(frame)).await {
                return false;
            }
            self.written += 1;
            if let Some(session) = &self.session {
                session.add_bytes_out(id, len as u64);
            }
            // §7.2: what has actually gone out is what a resume may be asked to
            // repeat from. New bytes move it by their length; a retransmission
            // moves it to where its piece ends, which is no move at all for the
            // bytes already counted.
            self.ledgers.with(id, |ledger| match sent {
                Some(end) => ledger.resent_to(end),
                None => ledger.written(len as u32),
            });
            fed += len;
        }
        // Ends of stream are ordered behind their own bytes by the rotation, and
        // they are not part of the byte budget.
        loop {
            let next = {
                let ready = |id: u32| self.link.can_write(id);
                self.sched.take_fin(&ready)
            };
            let Some(id) = next else { break };
            if !self.write_ctl(id, Bytes::from(codec::fin(id))).await {
                return false;
            }
            self.ledgers.with(id, |ledger| ledger.relay_fin());
            self.link.finish_stream(id);
            self.sched.close(id);
            if let Some(session) = &self.session {
                session.finish_line(id);
            }
        }
        self.link.flush().await
    }

    /// §2.1 and §8.3: a stream-0 frame goes on the carrier's control channel.
    pub async fn write(&mut self, frame: Vec<u8>) -> bool {
        let ok = self.link.write_control(Bytes::from(frame)).await && self.link.flush().await;
        if ok {
            self.written += 1;
        }
        ok
    }

    /// §8.3: a stream-scoped frame goes on that stream's own channel, which is
    /// the same WebSocket for a `ws` carrier and the stream's own WebTransport
    /// stream for a `webtransport` one.
    pub async fn write_ctl(&mut self, id: u32, bytes: Bytes) -> bool {
        let ok = self.link.write_ctl(id, bytes).await && self.link.flush().await;
        if ok {
            self.written += 1;
        }
        ok
    }

    /// A client-opened WebTransport stream: adopt it when it is one of this
    /// carrier's own, or leave it parked until its `CONNECT` arrives (§8.3).
    /// `true` when this call is what made the stream writable, which is a change
    /// the rotation has to be told about (§3.5.1).
    fn on_bind(&mut self, id: u32) -> bool {
        let Some(session) = self.session.clone() else {
            return false;
        };
        match session.lookup(self.id, id) {
            crate::session::Lookup::Pinned(_) => self.link.attach(id),
            crate::session::Lookup::Misbound => {
                self.link.forget_stream(id);
                false
            }
            crate::session::Lookup::Missing => false,
        }
    }

    async fn fail(&mut self, code: u16, reason: &str) {
        self.write(codec::error(code, reason)).await;
    }

    async fn close(&mut self) {
        // §7.4: bytes a stream handed this carrier and this carrier never
        // dispatched are still that stream's bytes. They cannot be delivered —
        // the channel goes with the carrier — but they are what a resume has to
        // replay, and a resume that replayed only what was dispatched would skip
        // them and hand the client the wrong offset. They leave the channel in
        // the order the stream task read them, which is the order the buffer
        // holds them in.
        while let Ok(message) = self.rx.try_recv() {
            if let CarrierMsg::Data { id, bytes } = message {
                if self.stream_resume {
                    self.ledgers.with(id, |ledger| {
                        if ledger.reset_code().is_none() {
                            ledger.hold(bytes.bytes().clone());
                        }
                    });
                }
            }
        }
        // Nothing this carrier was holding will ever be written, so the streams
        // still queued here get their room back before anyone waits on it again.
        self.sched.discard();
        if let Some(session) = self.session.take() {
            self.sessions.detach(&session, self.id);
        }
        // The session has taken whatever it keeps; a replay ledger still here is
        // this carrier's alone and is about 37% of what it holds. Dropping it
        // before the transport teardown means a slow transport cannot pin it.
        self.ledgers = Ledgers::default();
        self.link.close().await;
        // §7.5: the session waits for this before it retransmits anywhere else,
        // so it has to be answered after the transport is really shut.
        if let Some(answer) = self.fenced.take() {
            let _ = answer.send(());
        }
    }

    /// §11.1: the largest payload this carrier may put in one datagram for
    /// `id` — the peer's figure, and what the transport can carry after the
    /// frame's own header. A datagram above it is dropped by the sender.
    pub fn send_datagram_max(&self, id: u32, len: usize) -> usize {
        let room = self
            .limits
            .carrier_datagram
            .saturating_sub(codec::datagram_overhead(id, len));
        self.limits.peer_datagram.min(room)
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    pub fn version(&self) -> u16 {
        self.version
    }
}

/// A fatality for one carrier: `ERROR` and close. Never a stream refusal.
pub struct Fatal {
    pub code: u16,
    pub reason: String,
}

impl Fatal {
    pub fn new(code: u16, reason: &str) -> Self {
        Self {
            code,
            reason: reason.to_string(),
        }
    }
}

impl From<Error> for Fatal {
    fn from(err: Error) -> Self {
        Self::new(err.code, err.message)
    }
}

fn peek_offer(payload: &[u8]) -> Result<(u16, usize), Error> {
    let version = u16::from_le_bytes([
        payload.first().copied().unwrap_or(0),
        payload.get(1).copied().unwrap_or(0),
    ]);
    let session_len = payload.get(2).copied().unwrap_or(0) as usize;
    Ok((version, session_len))
}
