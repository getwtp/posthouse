//! The WebSocket carrier: one binary message is one coalesced burst of frames,
//! and the preface travels in the first one (§2.1).

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

use wtp::{Client, Config};

pub type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

pub struct Ws {
    pub ws: Socket,
    pub client: Client,
}

impl Ws {
    /// The upgrade only: TCP, the HTTP handshake, and the subprotocol the relay
    /// requires. No WTP `HELLO` yet, so a caller can time the two apart.
    pub async fn upgrade(url: &str) -> Result<Self, String> {
        let mut request = url
            .into_client_request()
            .map_err(|err| format!("request: {err}"))?;
        request.headers_mut().insert(
            "sec-websocket-protocol",
            tokio_tungstenite::tungstenite::http::HeaderValue::from_static("wayfarer-transport"),
        );
        let (ws, _) = tokio_tungstenite::connect_async(request)
            .await
            .map_err(|err| format!("websocket connect: {err}"))?;
        if let tokio_tungstenite::MaybeTlsStream::Plain(socket) = ws.get_ref() {
            socket
                .set_nodelay(true)
                .map_err(|err| format!("nodelay: {err}"))?;
        }
        Ok(Self {
            ws,
            client: Client::new(Config::default()),
        })
    }

    /// Sends everything the client queued. The first message carries the
    /// preface and the `HELLO` together, because a frame may not span two
    /// carrier messages and the preface is part of the first unit.
    pub async fn send(&mut self) -> Result<(), String> {
        let out = self.client.take_output();
        if out.is_empty() {
            return Ok(());
        }
        self.ws
            .send(Message::Binary(out.into()))
            .await
            .map_err(|err| format!("send: {err}"))
    }

    /// Waits up to `wait` for a carrier message and feeds it to the client.
    /// `false` means the wait expired with nothing to read, which is not an
    /// error: it is how a read loop paces itself.
    pub async fn recv(&mut self, wait: Duration) -> Result<bool, String> {
        match tokio::time::timeout(wait, self.ws.next()).await {
            Ok(Some(Ok(Message::Binary(bytes)))) => {
                self.client
                    .on_bytes(&bytes)
                    .map_err(|err| format!("on_bytes: {err}"))?;
                Ok(true)
            }
            Ok(Some(Ok(Message::Close(_))) | None) => Err("relay closed the carrier".into()),
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => Ok(false),
            Ok(Some(Ok(_))) => Ok(false),
            Ok(Some(Err(err))) => Err(format!("carrier: {err}")),
            Err(_) => Ok(false),
        }
    }

    pub async fn close(mut self) {
        let _ = self.ws.close(None).await;
    }
}
