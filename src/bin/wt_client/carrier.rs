//! The WebTransport side of the test client: one control stream, one stream per
//! WTP stream, and the routing §3.5.1 requires between them.

use std::collections::HashMap;

use tokio::sync::mpsc;
use wtransport::tls::Sha256Digest;
use wtransport::{ClientConfig, Connection, Endpoint, RecvStream, SendStream, VarInt};

use posthouse::carrier::link::whole_frames;

use super::proto::{Channel, Outgoing};

/// How long the control stream gets to carry its last frame before the
/// connection closes. It is the bound on the whole teardown, so a relay that
/// has vanished costs this and not the negotiated idle timeout.
const CLOSE_GRACE: std::time::Duration = std::time::Duration::from_millis(150);

/// Every stream's frames, tagged with where they came from.
pub enum Inbound {
    Control(Vec<u8>),
    Stream(u32, Vec<u8>),
    /// One datagram: a whole `DATAGRAM` frame, exactly as it was sent (§5.2).
    Datagram(Vec<u8>),
}

pub struct Carrier {
    connection: Connection,
    control: SendStream,
    inbox: mpsc::Receiver<Inbound>,
    inbox_tx: mpsc::Sender<Inbound>,
    streams: HashMap<u32, SendStream>,
    /// Streams the client deliberately does not read, so their own QUIC stream
    /// fills up and its writer at the relay parks.
    stalled: Vec<u32>,
    held: Vec<RecvStream>,
}

impl Carrier {
    /// Connects and opens the control stream, which is the client's first
    /// bidirectional stream (§3.5.1).
    /// §11.1: what this connection can carry in one datagram, before any frame
    /// header. `None` means the relay never agreed to datagrams.
    pub fn datagram_limit(&self) -> Option<usize> {
        self.connection.max_datagram_size()
    }

    /// `datagrams` reads the datagram channel as well, which only a client that
    /// offered one may do.
    pub async fn connect(url: &str, digest: Sha256Digest, datagrams: bool) -> Result<Self, String> {
        // The relay prints its certificate digest and a client pins it, so the
        // test never needs an insecure "accept anything" mode.
        let config = ClientConfig::builder()
            .with_bind_default()
            .with_server_certificate_hashes([digest])
            .build();
        let endpoint = Endpoint::client(config).map_err(|err| err.to_string())?;
        let connection = endpoint.connect(url).await.map_err(|err| err.to_string())?;
        let (control, control_recv) = connection
            .open_bi()
            .await
            .map_err(|err| err.to_string())?
            .await
            .map_err(|err| err.to_string())?;
        let (inbox_tx, inbox) = mpsc::channel(64);
        tokio::spawn(read_control(control_recv, inbox_tx.clone()));
        if datagrams {
            // §5.2: the datagram channel is its own reader, and a datagram waits
            // for nothing: it is delivered as one frame or not at all.
            tokio::spawn(read_datagrams(connection.clone(), inbox_tx.clone()));
        }
        Ok(Self {
            connection,
            control,
            inbox,
            inbox_tx,
            streams: HashMap::new(),
            stalled: Vec::new(),
            held: Vec::new(),
        })
    }

    /// Writes queued frames to the channel each one belongs on. A stream's
    /// WebTransport stream is opened on its first frame, and its id varint goes
    /// first, which is how the relay knows which stream it carries.
    pub async fn send(&mut self, outgoing: Vec<Outgoing>) -> Result<(), String> {
        for item in outgoing {
            match item.channel {
                Channel::Control => self
                    .control
                    .write_all(&item.bytes)
                    .await
                    .map_err(|err| err.to_string())?,
                Channel::Datagram => self
                    .connection
                    .send_datagram(&item.bytes)
                    .map_err(|err| err.to_string())?,
                Channel::Stream(id) => {
                    if !self.streams.contains_key(&id) {
                        self.open_stream(id).await?;
                    }
                    let Some(send) = self.streams.get_mut(&id) else {
                        continue;
                    };
                    send.write_all(&item.bytes)
                        .await
                        .map_err(|err| err.to_string())?;
                }
            }
        }
        Ok(())
    }

    /// Opens this stream's own reliable channel. A UDP association has no data
    /// for it (§3.5.1), but its `RESET` and `FIN` travel there, so the client
    /// opens it when the association opens rather than on the first frame.
    pub async fn open_stream(&mut self, id: u32) -> Result<(), String> {
        let (mut send, recv) = self
            .connection
            .open_bi()
            .await
            .map_err(|err| err.to_string())?
            .await
            .map_err(|err| err.to_string())?;
        send.write_all(&varint(id))
            .await
            .map_err(|err| err.to_string())?;
        self.streams.insert(id, send);
        if self.stalled.contains(&id) {
            // Held, never read: the stall is the point of the test.
            self.held.push(recv);
        } else {
            tokio::spawn(read_stream(id, recv, self.inbox_tx.clone()));
        }
        Ok(())
    }

    pub async fn recv(&mut self) -> Option<Inbound> {
        self.inbox.recv().await
    }

    /// Resolves when the relay's connection is gone, so a reader that ended does
    /// not leave the client waiting on a channel that will never speak again.
    pub fn closure(&self) -> impl std::future::Future<Output = ()> {
        let connection = self.connection.clone();
        async move {
            let _ = connection.closed().await;
        }
    }

    pub fn stall(&mut self, id: u32) {
        self.stalled.push(id);
    }

    pub async fn close(mut self) {
        // A client that waits for the relay's `FIN` acknowledgement without a
        // bound can never reach `connection.close()` when the relay has already
        // gone: it would sit here until QUIC's idle timeout and then drop the
        // socket without ever sending `CONNECTION_CLOSE`, so every measurement
        // of the relay's close path was really a measurement of its timeout
        // path. The grace bounds it the same way the relay bounds the mirror of
        // this wait (draft 01 §12 has no requirement to wait at all).
        let _ = tokio::time::timeout(CLOSE_GRACE, self.control.finish()).await;
        self.connection.close(VarInt::from_u32(0), b"");
    }
}

async fn read_control(mut recv: RecvStream, inbox: mpsc::Sender<Inbound>) {
    // §2.1: the relay's preface is the first bytes of the control stream, and it
    // is not a frame, so it is consumed before anything is framed.
    let mut preface = Vec::new();
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 32 * 1024];
    while let Ok(Some(n)) = recv.read(&mut chunk).await {
        if preface.len() < wtp::frame::PREFACE.len() {
            preface.extend_from_slice(&chunk[..n]);
            if preface.len() < wtp::frame::PREFACE.len() {
                continue;
            }
            // This read may end exactly at the last preface byte, in which case
            // there are no frame bytes in it — the rest of `chunk` is unread.
            let used_by_preface = wtp::frame::PREFACE.len() - (preface.len() - n);
            buf.extend_from_slice(&chunk[used_by_preface..n]);
        } else {
            buf.extend_from_slice(&chunk[..n]);
        }
        if let Some(frames) = take_frames(&mut buf) {
            if inbox.send(Inbound::Control(frames)).await.is_err() {
                return;
            }
        }
    }
}

async fn read_datagrams(connection: Connection, inbox: mpsc::Sender<Inbound>) {
    while let Ok(datagram) = connection.receive_datagram().await {
        if inbox
            .send(Inbound::Datagram(datagram.payload().to_vec()))
            .await
            .is_err()
        {
            return;
        }
    }
}

async fn read_stream(id: u32, mut recv: RecvStream, inbox: mpsc::Sender<Inbound>) {
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 32 * 1024];
    while let Ok(Some(n)) = recv.read(&mut chunk).await {
        buf.extend_from_slice(&chunk[..n]);
        // Bytes that are not frames end this stream's read: the carrier stays and
        // the other streams keep their channels (§8.3). The buffer is given up
        // rather than grown without bound.
        match whole_frames(&mut buf, 65_536) {
            Ok(Some(frames)) => {
                if inbox
                    .send(Inbound::Stream(id, frames.to_vec()))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            Ok(None) => {}
            Err(_) => return,
        }
    }
}

/// The WTP varint, which is how a per-stream stream opens (§3.5.1).
fn varint(mut value: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

fn take_frames(buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    // The relay writes whole frames; a read can still split one.
    whole_frames(buf, 65_536)
        .ok()
        .flatten()
        .map(|bytes| bytes.to_vec())
}
