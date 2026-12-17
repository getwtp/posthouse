//! The WebTransport carrier's client side (§3.5.1 value 3): one connection is
//! one carrier, one control stream carries stream 0, and every WTP stream gets
//! its own QUIC stream beginning with that stream's id as a varint.
//!
//! One endpoint is shared by every connection, which is what a browser does and
//! what a server's UDP socket sees: one socket, many QUIC connections.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use tokio::sync::mpsc;
use wtransport::endpoint::endpoint_side::Client as ClientSide;
use wtransport::tls::Sha256Digest;
use wtransport::{ClientConfig, Connection, Endpoint, SendStream};

use wtp::frame::PREFACE;
use wtp::wire::caps::{self, Cap, Encoding};
use wtp::wire::hello;
use wtp::{Client, Config};

/// The largest frame this harness sends or accepts: the relay's `max_frame`.
const MAX_FRAME: usize = 65_536;

/// The most bytes a frame header can take: kind, flags, and two five-byte
/// varints. Bytes a parse fails on below this are a frame that has not finished
/// arriving.
const MAX_HEADER: usize = 12;

pub type ClientEndpoint = Endpoint<ClientSide>;

pub fn endpoint(digest: Sha256Digest) -> Result<ClientEndpoint, String> {
    let config = ClientConfig::builder()
        .with_bind_default()
        .with_server_certificate_hashes([digest])
        .build();
    Endpoint::client(config).map_err(|err| format!("webtransport endpoint: {err}"))
}

/// What a reader hands the carrier. The preface is tagged because it is the one
/// unit that must reach the client state machine before any frame, and the
/// readers are separate tasks: a frame that overtakes it would be parsed as a
/// preface and fail the carrier.
enum Incoming {
    Preface,
    Bytes(Vec<u8>),
    Fault(String),
}

pub struct Wt {
    pub connection: Connection,
    pub control: SendStream,
    pub client: Client,
    pub streams: HashMap<u32, SendStream>,
    inbox: mpsc::Receiver<Incoming>,
    inbox_tx: mpsc::Sender<Incoming>,
    pending: VecDeque<Vec<u8>>,
    preface_seen: bool,
    preface_sent: bool,
}

impl Wt {
    /// The QUIC and TLS handshake plus the control stream: everything a carrier
    /// costs before a single WTP frame. The relay prints the session
    /// certificate's digest and this pins it.
    pub async fn connect(endpoint: &ClientEndpoint, url: &str) -> Result<Self, String> {
        let connection = endpoint
            .connect(url)
            .await
            .map_err(|err| format!("quic connect: {err}"))?;
        let (control, mut control_recv) = connection
            .open_bi()
            .await
            .map_err(|err| format!("control stream: {err}"))?
            .await
            .map_err(|err| format!("control stream: {err}"))?;
        let (inbox_tx, inbox) = mpsc::channel(256);
        let tx = inbox_tx.clone();
        tokio::spawn(async move {
            let mut chunk = vec![0u8; 64 * 1024];
            let mut held = Vec::new();
            // §2.1: the relay's preface is the first bytes of the control stream
            // and is not a frame. The client state machine consumes it itself, so
            // it is forwarded whole, once, and reassembly starts after it.
            let mut greeted = false;
            while let Ok(Some(n)) = control_recv.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                held.extend_from_slice(&chunk[..n]);
                if !greeted {
                    if held.len() < PREFACE.len() {
                        continue;
                    }
                    if &held[..PREFACE.len()] != PREFACE {
                        return;
                    }
                    held.drain(..PREFACE.len());
                    greeted = true;
                    if tx.send(Incoming::Preface).await.is_err() {
                        return;
                    }
                }
                let frames = match whole_frames(&mut held) {
                    Ok(frames) => frames,
                    Err(why) => {
                        let _ = tx.send(Incoming::Fault(why)).await;
                        return;
                    }
                };
                for frame in frames {
                    if tx.send(Incoming::Bytes(frame)).await.is_err() {
                        return;
                    }
                }
            }
        });
        // §3.5.1: a HELLO on a WebTransport carrier must offer the carriers this
        // half will attach on. The crate's default offer is WebSocket-only, so a
        // WebTransport client has to say it can use one.
        let config = Config {
            datagrams: true,
            ..Config::default()
        };
        Ok(Self {
            connection,
            control,
            client: Client::new(config),
            streams: HashMap::new(),
            inbox,
            inbox_tx,
            pending: VecDeque::new(),
            preface_seen: false,
            preface_sent: false,
        })
    }

    /// Routes the client's queued frames to the channel each belongs on. The
    /// relay's control stream carries stream 0; every other stream gets a QUIC
    /// stream of its own, opened on its first frame, whose varint id goes first
    /// so the relay knows which WTP stream it carries.
    pub async fn send(&mut self) -> Result<(), String> {
        let out = self.client.take_output();
        if std::env::var("WTP_PROFILE_DEBUG").is_ok() {
            eprintln!("wt send {} bytes", out.len());
        }
        if out.is_empty() {
            return Ok(());
        }
        let mut offset = 0;
        if !self.preface_sent {
            if out.len() < PREFACE.len() || &out[..PREFACE.len()] != PREFACE {
                return Err("the client's first output had no preface".into());
            }
            self.control
                .write_all(PREFACE)
                .await
                .map_err(|err| format!("preface: {err}"))?;
            self.preface_sent = true;
            let hello = repeated_carrier_caps(&out[PREFACE.len()..])?;
            self.control
                .write_all(&hello)
                .await
                .map_err(|err| format!("hello: {err}"))?;
            return Ok(());
        }
        while offset < out.len() {
            let parsed = wtp::frame::parse_frame(&out[offset..], 65_536)
                .map_err(|err| format!("parse: {err}"))?;
            let Some((frame, used)) = parsed else {
                return Err("a queued frame was not whole".into());
            };
            let id = frame.stream;
            // §8.3: a `CONNECT` travels on the carrier's control channel and
            // pins the stream to this carrier; the stream's own QUIC stream
            // carries what comes after it. Sending it on the stream would leave
            // the relay waiting for a binding it can only learn from the frame
            // it has not been told to read.
            if id == 0 || frame.kind == wtp::frame::CONNECT {
                // §3.5.1: the stream has its own reliable channel, and the relay
                // writes that stream's frames there. It is opened before the
                // `CONNECT` goes out so the relay never holds a frame for a
                // channel that does not exist yet.
                if id != 0 && !self.streams.contains_key(&id) {
                    self.open_stream(id).await?;
                }
                self.control
                    .write_all(&out[offset..offset + used])
                    .await
                    .map_err(|err| format!("control write: {err}"))?;
            } else {
                if !self.streams.contains_key(&id) {
                    self.open_stream(id).await?;
                }
                if let Some(send) = self.streams.get_mut(&id) {
                    send.write_all(&out[offset..offset + used])
                        .await
                        .map_err(|err| format!("stream {id} write: {err}"))?;
                }
            }
            offset += used;
        }
        Ok(())
    }

    async fn open_stream(&mut self, id: u32) -> Result<(), String> {
        let (mut send, mut recv) = self
            .connection
            .open_bi()
            .await
            .map_err(|err| format!("open stream {id}: {err}"))?
            .await
            .map_err(|err| format!("open stream {id}: {err}"))?;
        let mut head = Vec::new();
        wtp::frame::put_varint(&mut head, id);
        send.write_all(&head)
            .await
            .map_err(|err| format!("stream {id} id: {err}"))?;
        let tx = self.inbox_tx.clone();
        tokio::spawn(async move {
            let mut chunk = vec![0u8; 64 * 1024];
            let mut held = Vec::new();
            while let Ok(Some(n)) = recv.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                held.extend_from_slice(&chunk[..n]);
                let frames = match whole_frames(&mut held) {
                    Ok(frames) => frames,
                    Err(why) => {
                        let _ = tx.send(Incoming::Fault(why)).await;
                        return;
                    }
                };
                for frame in frames {
                    if tx.send(Incoming::Bytes(frame)).await.is_err() {
                        return;
                    }
                }
            }
        });
        self.streams.insert(id, send);
        Ok(())
    }

    pub async fn recv(&mut self, wait: Duration) -> Result<bool, String> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            match tokio::time::timeout_at(deadline, self.inbox.recv()).await {
                Ok(Some(Incoming::Preface)) => {
                    self.client
                        .on_bytes(PREFACE)
                        .map_err(|err| format!("on_bytes: {err}"))?;
                    self.preface_seen = true;
                    let pending: Vec<Vec<u8>> = self.pending.drain(..).collect();
                    for bytes in pending {
                        self.client
                            .on_bytes(&bytes)
                            .map_err(|err| format!("on_bytes: {err}"))?;
                    }
                    return Ok(true);
                }
                Ok(Some(Incoming::Bytes(bytes))) => {
                    if !self.preface_seen {
                        self.pending.push_back(bytes);
                        continue;
                    }
                    if std::env::var("WTP_PROFILE_DEBUG").is_ok() {
                        eprintln!("wt recv {} bytes", bytes.len());
                    }
                    self.client
                        .on_bytes(&bytes)
                        .map_err(|err| format!("on_bytes: {err}"))?;
                    return Ok(true);
                }
                Ok(Some(Incoming::Fault(why))) => return Err(why),
                Ok(None) => return Err("the carrier's readers all ended".into()),
                Err(_) => return Ok(false),
            }
        }
    }

    pub async fn close(mut self) {
        use tokio::io::AsyncWriteExt;
        let _ = self.control.shutdown().await;
        self.connection.close(0u32.into(), b"");
    }
}

/// §3.5.1 gives each WTP stream its own transport stream, so a read returns
/// whatever that stream had ready — which may end in the middle of a frame, or
/// even in the middle of a frame header. The client state machine parses one
/// concatenated byte stream per carrier, so a partial frame must not be handed
/// to it beside another stream's bytes: whole frames are released here and the
/// remainder stays in `held` until the rest of it arrives.
///
/// A frame that cannot be decoded *with a full header in hand* is a real parse
/// error, and it is returned rather than swallowed: a reader that quietly gave
/// up used to leave one QUIC stream delivering nothing for the rest of the
/// session, which the relay sees as a flow-control window that is never
/// replenished (posthouse#5).
fn whole_frames(held: &mut Vec<u8>) -> Result<Vec<Vec<u8>>, String> {
    let mut ready = Vec::new();
    let mut offset = 0usize;
    while offset < held.len() {
        match wtp::frame::parse_frame(&held[offset..], MAX_FRAME) {
            Ok(Some((_, used))) => {
                ready.push(held[offset..offset + used].to_vec());
                offset += used;
            }
            Ok(None) => break,
            Err(err) => {
                // `parse_frame` reports a header it has only part of as a
                // truncated varint, so a short tail is "not yet", not "wrong".
                if held.len() - offset < MAX_HEADER {
                    break;
                }
                return Err(format!(
                    "a carrier stream carried bytes that are not a frame: {err}"
                ));
            }
        }
    }
    held.drain(..offset);
    Ok(ready)
}

/// §3.5.1: "`u8`, may repeat. Repeat the entry once per value." The pinned `wtp`
/// client packs every carrier into one entry with several value bytes, which the
/// spec does not allow and a conformant relay does not read (§3.5.1: the carrier
/// a `HELLO` arrives on must be in the list its sender advertises). This rewrites
/// the client's first `HELLO` so the harness is a conformant WebTransport peer;
/// the bytes are otherwise the crate's own. wayfarer#83's rule — check the
/// harness before believing the number — is why this is a documented rewrite and
/// not a relay change made to make a measurement pass.
fn repeated_carrier_caps(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let parsed =
        wtp::frame::parse_frame(bytes, 65_536).map_err(|err| format!("hello parse: {err}"))?;
    let Some((frame, used)) = parsed else {
        return Err("the first output after the preface was not a whole frame".into());
    };
    if frame.kind != wtp::frame::HELLO {
        return Err("the first output after the preface was not a HELLO".into());
    }
    let mut offer =
        hello::decode(frame.payload, Encoding::V1).map_err(|err| format!("hello decode: {err}"))?;
    let mut caps = Vec::with_capacity(offer.caps.len() + 2);
    for cap in offer.caps.drain(..) {
        if cap.id == caps::CARRIER && cap.value.len() > 1 {
            for value in cap.value {
                caps.push(Cap::new(caps::CARRIER, cap.required, &[value]));
            }
        } else {
            caps.push(cap);
        }
    }
    offer.caps = caps;
    let payload =
        hello::encode(&offer, Encoding::V1).map_err(|err| format!("hello encode: {err}"))?;
    let mut framed = Vec::with_capacity(payload.len() + 8);
    wtp::frame::put_frame(&mut framed, wtp::frame::HELLO, 0, 0, &payload);
    // The client queued exactly one frame here; anything after it would be
    // dropped, so say so rather than silently losing it.
    if used != bytes.len() {
        return Err(format!(
            "the first output carried {} bytes after HELLO",
            bytes.len() - used
        ));
    }
    Ok(framed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wtp::frame as wf;

    fn frame_of(kind: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        wf::put_frame(&mut out, kind, 0, stream, payload);
        out
    }

    /// A burst shaped like the relay's: a data frame for one stream, an end of
    /// stream, and a window on the control channel.
    fn burst() -> Vec<u8> {
        let mut bytes = frame_of(wf::DATA, 3, &[7u8; 40]);
        bytes.extend_from_slice(&frame_of(wf::FIN, 3, &[]));
        bytes.extend_from_slice(&frame_of(wf::WINDOW, 0, &[0x00, 0x02, 0x00, 0x00]));
        bytes
    }

    /// The bytes of every frame handed on, in order.
    fn delivered(bytes: &[u8], split: usize) -> (Vec<u8>, Vec<u8>) {
        let mut held = Vec::new();
        let mut out = Vec::new();
        let mut fronts = Vec::new();
        for chunk in [&bytes[..split], &bytes[split..]] {
            held.extend_from_slice(chunk);
            let frames = whole_frames(&mut held).expect("a split frame is not a fault");
            for frame in frames {
                out.extend_from_slice(&frame);
                fronts.push(frame);
            }
        }
        (out, held)
    }

    /// The read that ends inside a frame header was the whole of posthouse#5: the
    /// old reassembly dropped the buffer on `Err`, so every later byte of that
    /// carrier stream was framed against a byte that was not a frame start.
    #[test]
    fn a_frame_split_anywhere_is_delivered_whole() {
        let bytes = burst();
        for split in 0..=bytes.len() {
            let (out, held) = delivered(&bytes, split);
            assert!(
                held.is_empty(),
                "nothing is left over after a split at {split}"
            );
            assert_eq!(
                out, bytes,
                "the bytes are the frames, unchanged, split at {split}"
            );
        }
    }

    /// A carrier stream delivers one frame at a time as far as the state machine
    /// is concerned: the frames must not be glued back together, or the client
    /// cannot route them by stream id.
    #[test]
    fn every_frame_is_handed_on_alone() {
        let bytes = burst();
        let mut held = bytes.clone();
        let frames = whole_frames(&mut held).expect("a whole burst parses");
        assert_eq!(frames.len(), 3);
        assert_eq!(frames.concat(), bytes);
        assert!(frames[0].starts_with(&[wf::DATA]));
    }

    /// `parse_frame` says `Err` for a header it has only part of, so the reader
    /// cannot treat every `Err` as a fault: the bytes have to stay and wait.
    #[test]
    fn a_partial_header_is_not_a_fault() {
        let frame = frame_of(wf::DATA, 128, &[1u8; 8]);
        for take in 1..MAX_HEADER {
            let mut held = frame[..take].to_vec();
            let frames = whole_frames(&mut held).expect("not yet, not wrong");
            assert!(frames.is_empty(), "nothing whole in {} bytes", take);
            assert_eq!(
                held,
                &frame[..take],
                "the bytes wait for the rest at {take}"
            );
        }
    }

    /// The incident itself, named: a read that ended after the two bytes
    /// `kind` and `flags` used to drop the buffer and leave the rest of the
    /// carrier stream framed against the wrong byte for ever (posthouse#5: the
    /// carrier then waits on a window that is never replenished).
    #[test]
    fn a_read_split_after_the_first_two_header_bytes_waits() {
        let frame = frame_of(wf::WINDOW, 0, &[0x00, 0x01, 0x00, 0x00]);
        let mut held = frame[..2].to_vec();
        let frames = whole_frames(&mut held).expect("half a header is not a fault");
        assert!(frames.is_empty(), "nothing whole in two bytes");
        assert_eq!(held, &frame[..2], "the two bytes wait for the rest");
        // The rest arriving finishes the frame, and nothing behind it is lost.
        held.extend_from_slice(&frame[2..]);
        let frames = whole_frames(&mut held).expect("now it parses");
        assert_eq!(frames, vec![frame]);
        assert!(held.is_empty());
    }

    /// Bytes that are not a frame are said out loud once a full header is here,
    /// rather than dropped in silence while the stream stops delivering.
    #[test]
    fn bytes_that_are_not_a_frame_are_an_error() {
        // A varint that never ends, past a full header's worth of bytes.
        let mut held = vec![wf::DATA, 0x00];
        held.extend_from_slice(&[0x80; 16]);
        let err = whole_frames(&mut held).expect_err("malformed header");
        assert!(
            err.contains("not a frame"),
            "the error says what happened: {err}"
        );
    }

    /// The payload of a frame that is still arriving is not an error either: its
    /// header said how long it is, so the reader knows to wait.
    #[test]
    fn a_partial_payload_is_not_a_fault() {
        let frame = frame_of(wf::DATA, 5, &[9u8; 4096]);
        let mut held = frame[..2000].to_vec();
        assert!(whole_frames(&mut held).expect("not yet").is_empty());
        assert_eq!(held.len(), 2000);
    }
}
