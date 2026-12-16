//! The WTP client state a WebTransport carrier needs: a v2 handshake, streams,
//! and both directions of flow control.
//!
//! It exists because `wtp`'s own client speaks version 1 over one coalesced
//! channel, and the WebTransport carrier is a v2 feature that puts each stream's
//! frames on its own transport stream. The frames, the caps and the capabilities
//! all come from `wtp::frame` and `wtp::wire`, so this cannot drift from the wire.

use std::collections::{BTreeMap, VecDeque};

use wtp::frame::{self as wf, FIN_FLAG};
use wtp::wire::caps::{Encoding, CARRIER, CARRIER_WS};
use wtp::wire::connect::{self, ConnectOpts, TCP};
use wtp::wire::hello::{self, Hello};
use wtp::{code, Error, Result, VERSION_MAX};

/// The largest `DATA` payload this client writes, matching the relay's frame cap.
pub const CHUNK: usize = 64 * 1024;

/// The capability ids and carrier values this client offers and reports, named
/// once here so the client and its report cannot disagree about the registry.
pub const CAP_CARRIER: u8 = wtp::wire::caps::CARRIER;
pub const CAP_PRIORITY: u8 = wtp::wire::caps::PRIORITY;
pub const CAP_RESOLVE: u8 = wtp::wire::caps::RESOLVE;
pub const CAP_SESSION_RESUME: u8 = wtp::wire::caps::SESSION_RESUME;
pub const CAP_STREAM_RESUME: u8 = wtp::wire::caps::STREAM_RESUME;
pub const CARRIER_WEBTRANSPORT: u8 = wtp::wire::caps::CARRIER_WEBTRANSPORT;

/// One capability entry as the relay sent it.
pub use wtp::wire::caps::Cap as Capability;

/// Where one outbound frame belongs (§3.5.1): stream-0 frames on the control
/// channel, a stream's own frames on that stream's WebTransport stream.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Channel {
    Control,
    Stream(u32),
}

pub struct Outgoing {
    pub channel: Channel,
    pub bytes: Vec<u8>,
}

/// What this client offers in its `HELLO`, which is what the refusal tests vary.
pub struct Offer {
    pub version: u16,
    /// The carrier values this client says it will attach (§3.5.1).
    pub carriers: Vec<u8>,
    /// §3.4: a first `HELLO` is always version-1 encoded; one that carries a
    /// session token was answered with version 2 already, so it carries flags.
    pub v2_caps: bool,
    pub session: Vec<u8>,
}

impl Offer {
    fn caps(&self) -> Vec<Capability> {
        let mut caps = vec![Capability::new(CARRIER, false, &[CARRIER_WS])];
        for value in &self.carriers {
            caps.push(Capability::new(CARRIER, false, &[*value]));
        }
        caps
    }
}

struct Stream {
    sent: usize,
    received: usize,
    send_window: u32,
    recv_window: u32,
    recv_consumed: u32,
    recv_fin: bool,
    reset: Option<u16>,
    buffered: VecDeque<u8>,
}

impl Stream {
    fn new(send_window: u32, recv_window: u32) -> Self {
        Self {
            sent: 0,
            received: 0,
            send_window,
            recv_window,
            recv_consumed: 0,
            recv_fin: false,
            reset: None,
            buffered: VecDeque::new(),
        }
    }
}

pub struct Client {
    offer: Offer,
    encoding: Encoding,
    pub version: u16,
    pub caps: Vec<Capability>,
    pub ready: bool,
    pub error: Option<(u16, String)>,
    max_frame: u32,
    send_session: u32,
    send_session_used: u32,
    recv_session: u32,
    recv_session_consumed: u32,
    preface_sent: bool,
    inbuf: Vec<u8>,
    out: Vec<Outgoing>,
    streams: BTreeMap<u32, Stream>,
    next_stream: u32,
}

impl Client {
    /// §8.5: the id space is the session's, so a carrier attaching to an
    /// established session continues above the highest id already used.
    pub fn with_first_stream(offer: Offer, first: u32) -> Result<Self> {
        let mut client = Self {
            encoding: if offer.v2_caps {
                Encoding::V2
            } else {
                Encoding::V1
            },
            version: 0,
            caps: Vec::new(),
            ready: false,
            error: None,
            max_frame: 65_536,
            send_session: 0,
            send_session_used: 0,
            recv_session: 8_388_608,
            recv_session_consumed: 0,
            preface_sent: false,
            inbuf: Vec::new(),
            out: Vec::new(),
            streams: BTreeMap::new(),
            next_stream: first.max(1),
            offer,
        };
        client.queue_hello()?;
        Ok(client)
    }

    fn queue_hello(&mut self) -> Result<()> {
        let hello = Hello {
            version: self.offer.version,
            session: self.offer.session.clone(),
            token: Vec::new(),
            max_streams: 64,
            init_stream_window: 262_144,
            init_session_window: self.recv_session,
            max_frame: self.max_frame,
            max_datagram: 0,
            caps: self.offer.caps(),
        };
        let payload = hello::encode(&hello, self.encoding)?;
        let mut bytes = Vec::with_capacity(wf::PREFACE.len() + payload.len() + 4);
        // §2.1: the preface opens the control stream, once.
        if !self.preface_sent {
            bytes.extend_from_slice(wf::PREFACE);
            self.preface_sent = true;
        }
        wf::put_frame(&mut bytes, wf::HELLO, 0, 0, &payload);
        self.out.push(Outgoing {
            channel: Channel::Control,
            bytes,
        });
        Ok(())
    }

    pub fn take(&mut self) -> Vec<Outgoing> {
        std::mem::take(&mut self.out)
    }

    /// Frames from the carrier, which has already dealt with the stream it
    /// arrived on — the preface included (§2.1).
    pub fn on_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        self.inbuf.extend_from_slice(bytes);
        // Taken out of `self` so a frame can borrow the buffer while the frame
        // itself changes this client's state.
        let mut buf = std::mem::take(&mut self.inbuf);
        let mut offset = 0usize;
        let mut outcome = Ok(());
        loop {
            match wf::parse_frame(&buf[offset..], self.max_frame as usize) {
                Ok(Some((frame, used))) => {
                    if let Err(err) = self.on_frame(&frame) {
                        outcome = Err(err);
                        break;
                    }
                    offset += used;
                }
                Ok(None) => break,
                Err(err) => {
                    outcome = Err(err);
                    break;
                }
            }
        }
        self.inbuf = buf.split_off(offset);
        outcome
    }

    /// §4: the frames a relay sends back, handled only as far as a test client
    /// needs them.
    fn on_frame(&mut self, f: &wf::Frame<'_>) -> Result<()> {
        match f.kind {
            wf::HELLO => self.on_hello(f.payload),
            wf::DATA => {
                let len = f.payload.len() as u32;
                // Both ledgers, charged on arrival like the relay charges its own:
                // a `WINDOW` for the stream goes on the stream's channel and a
                // `WINDOW` for stream 0 goes on the control channel (§8.3).
                if len > self.recv_session {
                    return Err(Error::new(
                        code::FLOW_CONTROL_ERROR,
                        "relay wrote past the session window",
                    ));
                }
                self.recv_session -= len;
                self.recv_session_consumed += len;
                let session_grant = if self.recv_session_consumed >= (self.recv_session / 2).max(1)
                {
                    self.recv_session += self.recv_session_consumed;
                    Some(std::mem::take(&mut self.recv_session_consumed))
                } else {
                    None
                };

                let mut stream_grant = None;
                if let Some(stream) = self.streams.get_mut(&f.stream) {
                    if len > stream.recv_window {
                        return Err(Error::new(
                            code::FLOW_CONTROL_ERROR,
                            "relay wrote past the stream window",
                        ));
                    }
                    stream.recv_window -= len;
                    stream.recv_consumed += len;
                    stream.buffered.extend(f.payload.iter().copied());
                    if stream.recv_consumed >= (stream.recv_window / 2).max(1) {
                        stream.recv_window += stream.recv_consumed;
                        stream_grant = Some(std::mem::take(&mut stream.recv_consumed));
                    }
                    if f.flags & FIN_FLAG != 0 {
                        stream.recv_fin = true;
                    }
                }
                if let Some(increment) = session_grant {
                    self.queue_window(Channel::Control, 0, increment);
                }
                if let Some(increment) = stream_grant {
                    self.queue_window(Channel::Stream(f.stream), f.stream, increment);
                }
                Ok(())
            }
            wf::WINDOW => {
                let mut at = 0usize;
                let increment = wf::get_u32(f.payload, &mut at)?;
                if f.stream == 0 {
                    self.send_session = self.send_session.saturating_add(increment);
                    return Ok(());
                }
                if let Some(stream) = self.streams.get_mut(&f.stream) {
                    stream.send_window = stream.send_window.saturating_add(increment);
                }
                Ok(())
            }
            wf::FIN => {
                if let Some(stream) = self.streams.get_mut(&f.stream) {
                    stream.recv_fin = true;
                }
                Ok(())
            }
            wf::RESET => {
                let mut at = 0usize;
                let reset = wf::get_u16(f.payload, &mut at)?;
                if let Some(stream) = self.streams.get_mut(&f.stream) {
                    stream.reset = Some(reset);
                }
                Ok(())
            }
            wf::ERROR => {
                let mut at = 0usize;
                let error = wf::get_u16(f.payload, &mut at)?;
                let reason = wf::get_string(f.payload, &mut at).unwrap_or_default();
                self.error = Some((error, reason));
                Ok(())
            }
            wf::GOAWAY => {
                self.error = Some((0, "goaway".into()));
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn on_hello(&mut self, payload: &[u8]) -> Result<()> {
        let version = u16::from_le_bytes([
            payload.first().copied().unwrap_or(0),
            payload.get(1).copied().unwrap_or(0),
        ]);
        // §3.4: a v2 reply carries the version-2 caps encoding.
        let encoding = if version >= 2 {
            Encoding::V2
        } else {
            Encoding::V1
        };
        let hello = hello::decode(payload, encoding)?;
        self.version = hello.version.min(VERSION_MAX);
        self.caps = hello.caps.clone();
        self.max_frame = hello.max_frame;
        self.send_session = hello.init_session_window;
        self.ready = true;
        Ok(())
    }

    pub fn open(&mut self, host: &str, port: u16) -> Result<u32> {
        let id = self.next_stream;
        self.next_stream += 1;
        let payload = connect::encode(TCP, host, port, &ConnectOpts::default())?;
        let mut bytes = Vec::new();
        wf::put_frame(&mut bytes, wf::CONNECT, 0, id, &payload);
        self.out.push(Outgoing {
            channel: Channel::Control,
            bytes,
        });
        self.streams.insert(id, Stream::new(262_144, 262_144));
        Ok(id)
    }

    /// Writes as much of `data` as both windows allow, in one `DATA` frame.
    pub fn write(&mut self, id: u32, data: &[u8]) -> Result<usize> {
        let Some(stream) = self.streams.get_mut(&id) else {
            return Err(Error::new(code::INVALID_STREAM, "unknown stream"));
        };
        let session_left = self.send_session.saturating_sub(self.send_session_used);
        let take = data
            .len()
            .min(CHUNK)
            .min(stream.send_window as usize)
            .min(session_left as usize)
            .min(self.max_frame as usize);
        if take == 0 {
            return Ok(0);
        }
        stream.send_window -= take as u32;
        stream.sent += take;
        self.send_session_used += take as u32;
        let mut bytes = Vec::with_capacity(take + 16);
        wf::put_frame(&mut bytes, wf::DATA, 0, id, &data[..take]);
        self.out.push(Outgoing {
            channel: Channel::Stream(id),
            bytes,
        });
        Ok(take)
    }

    pub fn fin(&mut self, id: u32) -> Result<()> {
        let mut bytes = Vec::new();
        wf::put_frame(&mut bytes, wf::FIN, 0, id, &[]);
        self.out.push(Outgoing {
            channel: Channel::Stream(id),
            bytes,
        });
        Ok(())
    }

    /// Bytes buffered for a stream, copied out; `0` when there are none yet.
    pub fn read(&mut self, id: u32, out: &mut [u8]) -> usize {
        let Some(stream) = self.streams.get_mut(&id) else {
            return 0;
        };
        let n = out.len().min(stream.buffered.len());
        for (slot, byte) in out.iter_mut().zip(stream.buffered.drain(..n)) {
            *slot = byte;
        }
        stream.received += n;
        n
    }

    pub fn stream(&self, id: u32) -> Option<(usize, usize, bool, Option<u16>)> {
        self.streams
            .get(&id)
            .map(|s| (s.sent, s.received, s.recv_fin, s.reset))
    }

    fn queue_window(&mut self, channel: Channel, stream: u32, increment: u32) {
        let mut bytes = Vec::with_capacity(8);
        let mut payload = Vec::with_capacity(4);
        wf::put_u32(&mut payload, increment);
        wf::put_frame(&mut bytes, wf::WINDOW, 0, stream, &payload);
        self.out.push(Outgoing { channel, bytes });
    }
}
