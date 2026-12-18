//! A hand-driven WTP client over one WebSocket carrier, for the tests that have
//! to lose a carrier on purpose.
//!
//! It speaks the wire directly — `wtp::wire` and the relay's own codec — so a
//! test can do exactly what draft 02 §7 describes and nothing else: present a
//! token, or not; send `RESUME`, or not; close the socket halfway through a
//! transfer. A client that hid any of that behind a convenience would make the
//! resumption tests test the convenience.

#![allow(dead_code)]

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use wtp::frame::{self, PREFACE};
use wtp::wire::caps::{Cap, Encoding, CARRIER, CARRIER_WS, SESSION_RESUME, STREAM_RESUME};
use wtp::wire::hello::{self, Hello};
use wtp::wire::resume;

use posthouse::{codec, serve_ws, Config, Shared};

/// A relay listening on a port the OS picked, so tests never collide.
pub struct Relay {
    pub addr: SocketAddr,
    pub shared: Arc<Shared>,
}

pub async fn start(cfg: Config) -> Relay {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind relay");
    let addr = listener.local_addr().expect("relay address");
    let shared = Shared::new(cfg);
    let serving = Arc::clone(&shared);
    tokio::spawn(async move { serve_ws(serving, listener).await });
    Relay { addr, shared }
}

/// A TCP echo origin on a port the OS picked, so a stream has somewhere real to
/// go. It echoes until the client closes, which is what makes a half-finished
/// transfer resumable at all: the socket on the far side is still open.
pub async fn echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let port = listener.local_addr().expect("echo address").port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = socket.into_split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    port
}

/// One decoded frame, owned, so a test can assert on it after the message it
/// arrived in is gone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: u8,
    pub flags: u8,
    pub stream: u32,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn code(&self) -> u16 {
        u16::from_le_bytes([
            self.payload.first().copied().unwrap_or(0),
            self.payload.get(1).copied().unwrap_or(0),
        ])
    }
}

/// The caps a client of this build offers: the carrier it is on, and the resume
/// features it is willing to negotiate.
pub fn caps(stream_resume: bool) -> Vec<Cap> {
    let mut out = vec![
        Cap::new(CARRIER, false, &[CARRIER_WS]),
        Cap::new(SESSION_RESUME, false, &[]),
    ];
    if stream_resume {
        out.push(Cap::new(STREAM_RESUME, false, &[]));
    }
    out
}

/// One carrier: one WebSocket, one `HELLO`, and whatever the test does next.
pub struct Carrier {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    /// §3.4: a carrier attaching to a session it already knows is version 2 uses
    /// the version-2 caps encoding, which it knows because its token came from a
    /// version-2 `HELLO`.
    greeted: bool,
    version: u16,
}

impl Carrier {
    pub async fn open(relay: SocketAddr) -> Carrier {
        let url = format!("ws://{relay}");
        let mut request = url.into_client_request().expect("request");
        request.headers_mut().insert(
            "sec-websocket-protocol",
            "wayfarer-transport".parse().unwrap(),
        );
        let (ws, _) = tokio_tungstenite::connect_async(request)
            .await
            .expect("websocket carrier");
        Carrier {
            ws,
            greeted: false,
            version: 0,
        }
    }

    /// §4.1: sends this carrier's `HELLO` and answers with the relay's, whose
    /// `session` field is the token the next carrier attaches with. The windows
    /// are this carrier's opinion of what it will accept, which is what a
    /// resumed stream starts with (§7.4).
    pub async fn hello(&mut self, token: &[u8], caps: &[Cap]) -> Hello {
        self.hello_with(token, caps, 262_144, 8_388_608).await
    }

    /// The same `HELLO` with an account ticket in the `token` field
    /// (accounts-and-quotas.md §1): a slot draft 01 §4.1 has always had, written
    /// empty by every client before accounts and read by no relay.
    pub async fn hello_ticket(&mut self, token: &[u8], ticket: &str, caps: &[Cap]) -> Hello {
        self.offer(token, ticket.as_bytes(), caps, 262_144, 8_388_608)
            .await
    }

    /// Sends a `HELLO` that offers `ticket` and returns whatever came back. A
    /// refusal is an `ERROR` and never a `HELLO`, so a test that expects one
    /// reads the frames rather than a decoded greeting.
    pub async fn offer_raw(&mut self, ticket: &str, caps: &[Cap]) -> Vec<Frame> {
        let mut offer = Hello::v2(caps.to_vec());
        offer.token = ticket.as_bytes().to_vec();
        self.send(&codec::hello(&offer, Encoding::V1).expect("encode hello"))
            .await;
        self.read().await
    }

    /// A carrier from a chosen local address, so a test can be two peers with
    /// two addresses — which is what a per-account cap has to be told apart
    /// from a per-address one by (§1, §3 of the accounts design).
    pub async fn open_from(relay: SocketAddr, local: IpAddr) -> Carrier {
        let socket = tokio::net::TcpSocket::new_v4().expect("tcp socket");
        socket
            .bind(SocketAddr::new(local, 0))
            .unwrap_or_else(|err| panic!("bind {local}: {err}"));
        let stream = socket.connect(relay).await.expect("carrier connect");
        let url = format!("ws://{relay}");
        let mut request = url.into_client_request().expect("request");
        request.headers_mut().insert(
            "sec-websocket-protocol",
            "wayfarer-transport".parse().unwrap(),
        );
        let (ws, _) = tokio_tungstenite::client_async(request, MaybeTlsStream::Plain(stream))
            .await
            .expect("websocket carrier");
        Carrier {
            ws,
            greeted: false,
            version: 0,
        }
    }

    /// The same `HELLO` with this carrier's own windows, so a test can give a
    /// recovery carrier a stream window the lost one never had (§7.4, §9.4).
    pub async fn hello_with(
        &mut self,
        token: &[u8],
        caps: &[Cap],
        stream_window: u32,
        session_window: u32,
    ) -> Hello {
        self.offer(token, &[], caps, stream_window, session_window)
            .await
    }

    async fn offer(
        &mut self,
        token: &[u8],
        ticket: &[u8],
        caps: &[Cap],
        stream_window: u32,
        session_window: u32,
    ) -> Hello {
        let mut offer = Hello::v2(caps.to_vec());
        offer.token = ticket.to_vec();
        offer.session = token.to_vec();
        offer.init_stream_window = stream_window;
        offer.init_session_window = session_window;
        let encoding = if token.is_empty() {
            Encoding::V1
        } else {
            Encoding::V2
        };
        self.send(&codec::hello(&offer, encoding).expect("encode hello"))
            .await;
        let frames = self.read().await;
        let frame = frames
            .iter()
            .find(|f| f.kind == wtp::frame::HELLO)
            .unwrap_or_else(|| panic!("expected HELLO, got {frames:?}"));
        self.version = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
        self.greeted = true;
        // §3.4: the encoding follows the version the frame settles, and the
        // answer is the one place that version is finally known.
        let answer = if self.version >= 2 {
            Encoding::V2
        } else {
            Encoding::V1
        };
        hello::decode(&frame.payload, answer).expect("decode hello")
    }

    /// One binary message, coalesced exactly as draft 01 §2 allows: the preface
    /// rides inside the first one (§2.1).
    pub async fn send(&mut self, frame: &[u8]) {
        let message = if self.greeted {
            Message::binary(frame.to_vec())
        } else {
            let mut first = Vec::with_capacity(PREFACE.len() + frame.len());
            first.extend_from_slice(PREFACE);
            first.extend_from_slice(frame);
            Message::binary(first)
        };
        self.ws.send(message).await.expect("carrier write");
    }

    /// Several frames in one message, exactly as draft 01 §2 allows a sender to
    /// coalesce them (and exactly what a `RESUME` followed by the frames §7.1
    /// refuses looks like on the wire).
    pub async fn send_coalesced(&mut self, frames: &[&[u8]]) {
        let mut message = Vec::new();
        for frame in frames {
            message.extend_from_slice(frame);
        }
        self.ws
            .send(Message::binary(message))
            .await
            .expect("carrier write");
    }

    /// Every frame in the next message the relay sends. Fails loudly on a
    /// timeout, so a test that waits for a frame the relay never writes says so
    /// instead of hanging.
    pub async fn read(&mut self) -> Vec<Frame> {
        let message = tokio::time::timeout(Duration::from_secs(5), self.ws.next())
            .await
            .expect("relay wrote nothing in five seconds");
        match message {
            Some(Ok(Message::Binary(bytes))) => decode(&bytes),
            // A carrier the relay closed under us — which is what §7.5's fence
            // is — arrives either as a close or as a reset. Both mean "gone".
            None | Some(Ok(Message::Close(_))) | Some(Err(_)) => Vec::new(),
            Some(Ok(other)) => panic!("unexpected carrier message: {other:?}"),
        }
    }

    /// Everything the relay writes until it goes quiet for `quiet`. Silence is
    /// the assertion in the tests that pin a bound — the relay stops, it does
    /// not close — so this returns what it saw rather than panicking on a wait.
    pub async fn read_quiet(&mut self, quiet: Duration) -> Vec<Frame> {
        let mut seen = Vec::new();
        loop {
            match tokio::time::timeout(quiet, self.ws.next()).await {
                Err(_) => return seen,
                Ok(Some(Ok(Message::Binary(bytes)))) => seen.extend(decode(&bytes)),
                Ok(None) | Ok(Some(Ok(Message::Close(_)))) | Ok(Some(Err(_))) => return seen,
                Ok(Some(Ok(other))) => panic!("unexpected carrier message: {other:?}"),
            }
        }
    }

    /// Reads until a frame of `kind` arrives, or the carrier closes.
    pub async fn read_until(&mut self, kind: u8) -> Vec<Frame> {
        let mut seen = Vec::new();
        for _ in 0..16 {
            let frames = self.read().await;
            if frames.iter().any(|f| f.kind == kind) {
                seen.extend(frames);
                return seen;
            }
            if frames.is_empty() {
                return seen;
            }
            seen.extend(frames);
        }
        panic!("no frame of kind {kind:#04x} before the carrier went quiet: {seen:?}");
    }

    /// Whether the relay has closed this carrier: the next thing the transport
    /// says is a close, an error, or nothing at all. `false` when a message
    /// arrived instead, which this consumed.
    pub async fn closed(&mut self) -> bool {
        match tokio::time::timeout(Duration::from_secs(5), self.ws.next()).await {
            Ok(None) | Ok(Some(Ok(Message::Close(_)))) | Ok(Some(Err(_))) => true,
            Ok(Some(Ok(_))) => false,
            Err(_) => false,
        }
    }

    /// Drops the transport the way a lost network does: the socket closes and
    /// nothing is sent. What the relay sees is a carrier that died mid-stream.
    pub async fn lose(self) {
        drop(self.ws);
    }
}

fn decode(bytes: &[u8]) -> Vec<Frame> {
    let mut payload = bytes;
    if payload.len() >= PREFACE.len() && &payload[..PREFACE.len()] == PREFACE {
        payload = &payload[PREFACE.len()..];
    }
    codec::decode_message(payload, 65_536)
        .expect("decode carrier message")
        .into_iter()
        .map(|f| Frame {
            kind: f.kind,
            flags: f.flags,
            stream: f.stream,
            payload: f.payload.to_vec(),
        })
        .collect()
}

/// §7.2: sends `RESUME` and reads until `RESUMED`, filing any stream data that
/// arrives in the same breath. The relay is allowed to answer and retransmit
/// together, so a client that only looked for the answer would drop bytes.
pub async fn resume_and_read(
    carrier: &mut Carrier,
    entries: &[(u32, u32, u32, u8, u16)],
    got: &mut Vec<u8>,
) -> (Vec<State>, bool) {
    carrier.send(&resume(entries)).await;
    let mut answer: Option<Vec<State>> = None;
    let mut credit = 0u32;
    let mut finished = false;
    while answer.is_none() {
        for frame in carrier.read().await {
            match frame.kind {
                frame::DATA if frame.stream == 1 => {
                    credit += frame.payload.len() as u32;
                    got.extend_from_slice(&frame.payload);
                }
                frame::FIN if frame.stream == 1 => finished = true,
                _ => {}
            }
            if let Some(entries) = resumed(&frame) {
                answer = Some(entries);
            }
        }
        if credit > 0 {
            carrier.send(&window(1, credit)).await;
            carrier.send(&window(0, credit)).await;
            credit = 0;
        }
    }
    (answer.unwrap_or_default(), finished)
}

/// A `CONNECT` for one TCP stream to the echo origin. The address travels as the
/// `ip` option so the relay never has to resolve anything (§6.2).
pub fn connect(stream: u32, port: u16) -> Vec<u8> {
    let opts = wtp::wire::connect::ConnectOpts {
        ip: Some(vec![127, 0, 0, 1]),
        ..Default::default()
    };
    let payload = wtp::wire::connect::encode(wtp::wire::connect::TCP, "127.0.0.1", port, &opts)
        .expect("encode connect");
    let mut frame = Vec::new();
    wtp::frame::put_frame(&mut frame, wtp::frame::CONNECT, 0, stream, &payload);
    frame
}

/// A `CONNECT` that names a host and, optionally, carries the address to dial:
/// the one frame a name policy and an `ip` option can arrive in together
/// (§6.2), which is what makes "the option does not bypass the name" testable.
pub fn connect_named(stream: u32, host: &str, ip: Option<[u8; 4]>, port: u16) -> Vec<u8> {
    let opts = wtp::wire::connect::ConnectOpts {
        ip: ip.map(|bytes| bytes.to_vec()),
        ..Default::default()
    };
    let payload = wtp::wire::connect::encode(wtp::wire::connect::TCP, host, port, &opts)
        .expect("encode connect");
    let mut frame = Vec::new();
    wtp::frame::put_frame(&mut frame, wtp::frame::CONNECT, 0, stream, &payload);
    frame
}

pub fn data(stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    codec::data_into(&mut frame, stream, payload, false);
    frame
}

pub fn fin(stream: u32) -> Vec<u8> {
    codec::fin(stream)
}

pub fn window(stream: u32, increment: u32) -> Vec<u8> {
    codec::window(stream, increment)
}

/// A `PING` on stream 0, carrying `payload` — the frame whose answer must never
/// wait on a handshake (§7.1).
pub fn ping(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    wtp::frame::put_frame(&mut frame, wtp::frame::PING, 0, 0, payload);
    frame
}

/// A peer's `RESET` for one stream, with a code and a reason on the wire.
pub fn reset(stream: u32, code: u16) -> Vec<u8> {
    codec::reset(stream, code, "client reset")
}

/// §7.2: the client's half of the reattach handshake.
pub fn resume(entries: &[(u32, u32, u32, u8, u16)]) -> Vec<u8> {
    let states: Vec<resume::StreamState> = entries
        .iter()
        .map(
            |(stream, recv_offset, sent_offset, flags, code)| resume::StreamState {
                stream: *stream,
                recv_offset: *recv_offset,
                sent_offset: *sent_offset,
                flags: *flags,
                code: *code,
            },
        )
        .collect();
    codec::resume(&states).expect("encode resume")
}

/// One `RESUMED` entry, as the relay reported it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State {
    pub stream: u32,
    pub recv_offset: u32,
    pub sent_offset: u32,
    pub flags: u8,
    pub code: u16,
}

/// The `RESUMED` payload out of a frame, if that frame is one.
pub fn resumed(frame: &Frame) -> Option<Vec<State>> {
    if frame.kind != wtp::frame::RESUMED {
        return None;
    }
    Some(
        resume::decode(&frame.payload)
            .expect("decode resumed")
            .into_iter()
            .map(|e| State {
                stream: e.stream,
                recv_offset: e.recv_offset,
                sent_offset: e.sent_offset,
                flags: e.flags,
                code: e.code,
            })
            .collect(),
    )
}

/// A TCP origin that writes `payload` as fast as the ring will take it and then
/// closes. Deterministic bytes, so a resume can be compared rather than counted.
pub async fn source(payload: Vec<u8>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind source");
    let port = listener.local_addr().expect("source address").port();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let payload = payload.clone();
            tokio::spawn(async move {
                let _ = socket.write_all(&payload).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    port
}
