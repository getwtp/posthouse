//! One carrier: a single WebSocket with its own `HELLO`, windows, `PING` state
//! and lifetime (draft 02 §1, §8.2).
//!
//! The relay answers a client's `HELLO` rather than speaking first: the version
//! the answer settles decides the caps encoding (§3.4), so it cannot be written
//! before the offer is read.

mod frames;

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::{Bytes, Message};
use tokio_tungstenite::WebSocketStream;
use wtp::code::{PROTOCOL_VIOLATION, THROTTLED};
use wtp::wire::caps::Encoding;
use wtp::wire::hello::{self, Hello};
use wtp::wire::VERSION_V2;
use wtp::Error;

use crate::codec;
use crate::config::{Config, CARRIER_QUEUE};
use crate::negotiate;
use crate::pool::Pool;
use crate::sched::{Emit, Item, Scheduler};
use crate::session::{CarrierId, CarrierMsg, CarrierSlot, RecvLedger, Session, Sessions};
use crate::window::Window;

/// The channels and counters a carrier shares with its session.
pub struct CarrierChannel {
    pub rx: mpsc::Receiver<CarrierMsg>,
    pub tx: mpsc::Sender<CarrierMsg>,
    pub frames: Arc<Pool>,
    pub last_stream: Arc<AtomicUsize>,
    pub streams: Arc<AtomicUsize>,
}

/// What one carrier's `HELLO` exchange settled (§4.1, §11): the effective value
/// is the minimum of both sides' for this carrier.
pub struct Limits {
    pub max_streams: u32,
    pub init_stream_window: u32,
    pub max_frame: u32,
}

pub struct Conn {
    pub id: CarrierId,
    pub cfg: Arc<Config>,
    pub sessions: Arc<Sessions>,
    pub ip: IpAddr,
    pub ws: WebSocketStream<TcpStream>,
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
    greeted: bool,
}

impl Conn {
    pub fn new(
        id: CarrierId,
        cfg: Arc<Config>,
        sessions: Arc<Sessions>,
        ip: IpAddr,
        ws: WebSocketStream<TcpStream>,
        channel: CarrierChannel,
    ) -> Self {
        let CarrierChannel {
            rx,
            tx: carrier_tx,
            last_stream,
            streams,
            frames,
        } = channel;
        Self {
            id,
            cfg,
            sessions,
            ip,
            ws,
            rx,
            session: None,
            version: 1,
            limits: Limits {
                max_streams: 0,
                init_stream_window: 0,
                max_frame: 0,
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
            greeted: false,
        }
    }

    /// The carrier's whole life: handshake, then frames until one side closes.
    pub async fn run(mut self) {
        if let Err(fatal) = self.handshake().await {
            self.fail(fatal.code, &fatal.reason).await;
            self.cleanup();
            return;
        }

        let idle = tokio::time::sleep(self.cfg.idle_timeout);
        tokio::pin!(idle);
        loop {
            tokio::select! {
                biased;
                message = self.ws.next() => {
                    let Some(Ok(message)) = message else { break };
                    idle.as_mut().reset(tokio::time::Instant::now() + self.cfg.idle_timeout);
                    if let Err(fatal) = self.on_message(message).await {
                        if fatal.code != 0 {
                            self.fail(fatal.code, &fatal.reason).await;
                        }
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
        self.cleanup();
    }

    async fn handshake(&mut self) -> Result<(), Fatal> {
        let first = self
            .ws
            .next()
            .await
            .ok_or_else(|| Fatal::new(PROTOCOL_VIOLATION, "closed before HELLO"))?
            .map_err(|err| Fatal::new(PROTOCOL_VIOLATION, &err.to_string()))?;
        let bytes = match first {
            Message::Binary(bytes) => bytes.to_vec(),
            Message::Close(_) => return Err(Fatal::new(PROTOCOL_VIOLATION, "closed before HELLO")),
            _ => return Err(Fatal::new(PROTOCOL_VIOLATION, "text frame")),
        };
        if bytes.len() < codec::PREFACE.len() || &bytes[..codec::PREFACE.len()] != codec::PREFACE {
            return Err(Fatal::new(PROTOCOL_VIOLATION, "bad preface"));
        }
        let frames = codec::decode_message(&bytes[codec::PREFACE.len()..], self.cfg.max_frame)
            .map_err(Fatal::from)?;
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
        // §2.3: version 1 is one connection, one session, one carrier, so a v1
        // HELLO cannot carry a token that would attach a second one.
        if version < VERSION_V2 && !hello.session.is_empty() {
            return Err(Fatal::new(
                PROTOCOL_VIOLATION,
                "a session token needs version 2",
            ));
        }
        negotiate::check_caps(&hello.caps).map_err(Fatal::from)?;

        let (tx, rx) = mpsc::channel(CARRIER_QUEUE);
        self.rx = rx;
        self.carrier_tx = tx.clone();
        let slot = CarrierSlot {
            tx,
            last_stream: self.last_stream.clone(),
            streams: self.streams.clone(),
        };
        let session = self
            .sessions
            .attach(&hello.session, version, &hello.caps, self.id, slot, self.ip)
            .map_err(Fatal::from)?;
        let token = if version >= VERSION_V2 {
            session.token().map(|t| t.to_vec()).unwrap_or_default()
        } else {
            Vec::new()
        };

        self.version = version;
        self.limits = Limits {
            max_streams: hello.max_streams.min(self.cfg.max_streams),
            init_stream_window: hello.init_stream_window.min(self.cfg.init_stream_window),
            max_frame: self.cfg.max_frame,
        };
        self.send_window = Arc::new(Window::new(
            hello.init_session_window.min(self.cfg.init_session_window),
        ));
        self.recv = Arc::new(Mutex::new(RecvLedger {
            remaining: self.cfg.init_session_window,
            consumed: 0,
        }));
        self.session = Some(session);

        let reply = Hello {
            version,
            session: token,
            token: Vec::new(),
            max_streams: self.cfg.max_streams,
            init_stream_window: self.cfg.init_stream_window,
            init_session_window: self.cfg.init_session_window,
            max_frame: self.cfg.max_frame,
            // No datagram carrier exists in this build, so `max_datagram` is 0.
            max_datagram: 0,
            caps: negotiate::server_caps(version, self.cfg.priority),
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
                self.sched.push(id, Item::Data(bytes));
            }
            CarrierMsg::Fin { id } => {
                self.sched.push(id, Item::Fin);
            }
            CarrierMsg::Dialed { id, dest } => self.sched.rebind(id, dest),
            CarrierMsg::Reset { id, code, reason } => {
                self.sched.close(id);
                return self.write(codec::reset(id, code, &reason)).await;
            }
            CarrierMsg::Frame(frame) => return self.write(frame).await,
        }
        true
    }

    /// Writes whatever the rotation serves, up to the burst window, then flushes.
    /// A short write is normal: the rest waits for the next window or drain.
    async fn pump(&mut self) -> bool {
        let cap = self.cfg.burst_bytes;
        let mut fed = 0usize;
        loop {
            if fed >= cap {
                if !self.flush().await {
                    return false;
                }
                fed = 0;
            }
            let Some(emit) = self.sched.next(&self.send_window, self.cfg.max_frame) else {
                break;
            };
            match emit {
                Emit::Data(id, bytes) => {
                    let mut frame = self.frames.take();
                    codec::data_into(&mut frame, id, &bytes, false);
                    let len = bytes.len();
                    if !self.feed(Bytes::from_owner(frame)).await {
                        return false;
                    }
                    if let Some(session) = &self.session {
                        session.add_bytes_out(len as u64);
                    }
                    fed += len;
                }
                Emit::Fin(id) => {
                    if !self.feed(Bytes::from(codec::fin(id))).await {
                        return false;
                    }
                }
            }
        }
        // Ends of stream are ordered behind their own bytes by the rotation, and
        // they are not part of the byte budget.
        while let Some(id) = self.sched.take_fin() {
            if !self.feed(Bytes::from(codec::fin(id))).await {
                return false;
            }
        }
        self.flush().await
    }

    /// Queues one already-encoded frame on the WebSocket without flushing it, so
    /// a burst of frames costs one write.    ///
    /// The frame is handed over by ownership, not copied in here: the sink takes
    /// `Bytes`, copies once into its own write buffer and drops it, and a pooled
    /// frame goes back to its free list on that drop.
    async fn feed(&mut self, frame: Bytes) -> bool {
        let message = if self.greeted {
            Message::binary(frame)
        } else {
            // §2.1: the preface is the first bytes of the stream *inside* the
            // first binary message, so that message carries it ahead of the
            // first frame. One copy, once per carrier.
            self.greeted = true;
            let mut first = Vec::with_capacity(codec::PREFACE.len() + frame.len());
            first.extend_from_slice(codec::PREFACE);
            first.extend_from_slice(&frame);
            Message::binary(first)
        };
        self.ws.feed(message).await.is_ok()
    }

    async fn flush(&mut self) -> bool {
        self.ws.flush().await.is_ok()
    }

    /// §2.1: the preface is the first bytes of the stream, inside the first binary
    /// message — and an `ERROR` before any `HELLO` is still the first one.
    pub async fn write(&mut self, frame: Vec<u8>) -> bool {
        self.feed(Bytes::from(frame)).await && self.flush().await
    }

    async fn fail(&mut self, code: u16, reason: &str) {
        self.write(codec::error(code, reason)).await;
        let _ = self.ws.close(None).await;
    }

    fn cleanup(&mut self) {
        if let Some(session) = self.session.take() {
            self.sessions.detach(&session, self.id);
        }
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
