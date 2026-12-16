//! The WebSocket carrier's transport (capability value `1`): one binary message
//! is one coalesced burst of frames, exactly as draft 01 §2 defines, and every
//! stream shares the one socket.

use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::{Bytes, Message};
use tokio_tungstenite::WebSocketStream;
use wtp::code::PROTOCOL_VIOLATION;
use wtp::frame::PREFACE;

use super::Inbound;

pub struct WsLink {
    ws: WebSocketStream<TcpStream>,
    /// §2.1: the preface goes inside the first binary message, once.
    greeted: bool,
    /// The client's preface, consumed from the head of its first message.
    read_preface: bool,
}

impl WsLink {
    pub fn new(ws: WebSocketStream<TcpStream>) -> Self {
        Self {
            ws,
            greeted: false,
            read_preface: false,
        }
    }

    pub async fn recv(&mut self) -> Inbound {
        match self.ws.next().await {
            Some(Ok(Message::Binary(bytes))) => self.on_binary(bytes),
            // Ping and pong carry nothing for WTP, and an empty control chunk is
            // how the carrier hears "still alive" without any frame.
            Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => {
                Inbound::Control(Bytes::new())
            }
            Some(Ok(Message::Close(_))) | None | Some(Err(_)) => Inbound::Closed,
            Some(Ok(_)) => Inbound::Fault(PROTOCOL_VIOLATION, "text frame".into()),
        }
    }

    fn on_binary(&mut self, bytes: Bytes) -> Inbound {
        if self.read_preface {
            return Inbound::Control(bytes);
        }
        if bytes.len() < PREFACE.len() || &bytes[..PREFACE.len()] != PREFACE {
            return Inbound::Fault(PROTOCOL_VIOLATION, "bad preface".into());
        }
        self.read_preface = true;
        Inbound::Control(bytes.slice(PREFACE.len()..))
    }

    pub async fn write_control(&mut self, frame: Bytes) -> bool {
        let message = if self.greeted {
            Message::binary(frame)
        } else {
            self.greeted = true;
            let mut first = Vec::with_capacity(PREFACE.len() + frame.len());
            first.extend_from_slice(PREFACE);
            first.extend_from_slice(&frame);
            Message::binary(first)
        };
        self.ws.feed(message).await.is_ok()
    }

    pub async fn flush(&mut self) -> bool {
        self.ws.flush().await.is_ok()
    }

    /// Every stream goes out on the one socket, so the scheduler may always
    /// serve any stream that has bytes (§3.5.1).
    pub fn can_write(&self, _id: u32) -> bool {
        true
    }

    /// A stream-scoped frame is coalesced into the same message as stream-0
    /// frames: on this carrier there is nowhere else for it to go, so data and
    /// control take the same path.
    pub async fn write_ctl(&mut self, _id: u32, frame: Bytes) -> bool {
        self.write_control(frame).await
    }

    pub fn finish_stream(&mut self, _id: u32) {}

    pub fn forget_stream(&mut self, _id: u32) {}

    pub async fn close(&mut self) {
        let _ = self.ws.close(None).await;
    }
}
