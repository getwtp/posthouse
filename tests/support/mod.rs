//! A hand-driven WTP client over one WebSocket carrier, for the tests that have
//! to lose a carrier on purpose.
//!
//! It speaks the wire directly — `wtp::wire` and the relay's own codec — so a
//! test can do exactly what draft 02 §7 describes and nothing else: present a
//! token, or not; send `RESUME`, or not; close the socket halfway through a
//! transfer. A client that hid any of that behind a convenience would make the
//! resumption tests test the convenience.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use wtp::frame::PREFACE;
use wtp::wire::caps::{Cap, Encoding, CARRIER, CARRIER_WS, SESSION_RESUME, STREAM_RESUME};
use wtp::wire::hello::{self, Hello};

use relayd::{codec, serve_ws, Config, Shared};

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
    /// `session` field is the token the next carrier attaches with.
    pub async fn hello(&mut self, token: &[u8], caps: &[Cap]) -> Hello {
        let mut offer = Hello::v2(caps.to_vec());
        offer.session = token.to_vec();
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

    /// Every frame in the next message the relay sends. Fails loudly on a
    /// timeout, so a test that waits for a frame the relay never writes says so
    /// instead of hanging.
    pub async fn read(&mut self) -> Vec<Frame> {
        let message = tokio::time::timeout(Duration::from_secs(5), self.ws.next())
            .await
            .expect("relay wrote nothing in five seconds")
            .expect("carrier open")
            .expect("carrier read");
        match message {
            Message::Binary(bytes) => decode(&bytes),
            Message::Close(_) => Vec::new(),
            other => panic!("unexpected carrier message: {other:?}"),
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
