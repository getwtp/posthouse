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
use wtp::wire::connect::{self, ConnectOpts, TCP, UDP};
use wtp::wire::hello::{self, Hello};
use wtp::wire::resume::{self as wire_resume, StreamState};
use wtp::{code, Error, Result, VERSION_MAX};

/// §11.1: the header of a `DATAGRAM` frame — type and flags, the stream id and
/// the length, both varints.
fn header_len(stream: u32, payload: usize) -> usize {
    let varint = |mut value: u32| {
        let mut len = 1;
        while value >= 0x80 {
            value >>= 7;
            len += 1;
        }
        len
    };
    2 + varint(stream) + varint(payload as u32)
}

/// The largest `DATA` payload this client writes, matching the relay's frame cap.
pub const CHUNK: usize = 64 * 1024;

/// The capability ids and carrier values this client offers and reports, named
/// once here so the client and its report cannot disagree about the registry.
pub const CAP_CARRIER: u8 = wtp::wire::caps::CARRIER;
pub const CAP_PRIORITY: u8 = wtp::wire::caps::PRIORITY;
pub const CAP_RESOLVE: u8 = wtp::wire::caps::RESOLVE;
pub const CAP_SESSION_RESUME: u8 = wtp::wire::caps::SESSION_RESUME;
pub const CAP_STREAM_RESUME: u8 = wtp::wire::caps::STREAM_RESUME;
pub const CAP_DATAGRAM_RELIABILITY: u8 = wtp::wire::caps::DATAGRAM_RELIABILITY;
pub const CARRIER_WEBTRANSPORT: u8 = wtp::wire::caps::CARRIER_WEBTRANSPORT;
pub const CARRIER_WEBTRANSPORT_DATAGRAM: u8 = wtp::wire::caps::CARRIER_WEBTRANSPORT_DATAGRAM;

/// One capability entry as the relay sent it.
pub use wtp::wire::caps::Cap as Capability;

/// Where one outbound frame belongs (§3.5.1): stream-0 frames on the control
/// channel, a stream's own frames on that stream's WebTransport stream.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Channel {
    Control,
    Stream(u32),
    /// §3.5.1: the UNRELIABLE datagram channel, which carries `DATAGRAM` frames
    /// and nothing else.
    Datagram,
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
    /// §4.1: the largest `DATAGRAM` payload this client accepts, `0` for none. A
    /// client that offers datagrams advertises carrier value 4 and
    /// `datagram-reliability` with it (§3.5.1, §3.5.2).
    pub max_datagram: u16,
    /// §3.5.2: this client can reconcile a stream table with `RESUME`, so it
    /// offers `session-resume` and `stream-resume` beside the session token.
    pub resume: bool,
}

impl Offer {
    fn caps(&self) -> Vec<Capability> {
        let mut caps = vec![Capability::new(CARRIER, false, &[CARRIER_WS])];
        for value in &self.carriers {
            caps.push(Capability::new(CARRIER, false, &[*value]));
        }
        if self.max_datagram > 0 {
            caps.push(Capability::new(CAP_DATAGRAM_RELIABILITY, false, &[0]));
        }
        if self.resume {
            caps.push(Capability::new(CAP_SESSION_RESUME, false, &[]));
            caps.push(Capability::new(CAP_STREAM_RESUME, false, &[]));
        }
        caps
    }
}

/// One UDP association as this client sees it: what it sent, what came back, and
/// the datagrams themselves, so a test can check every boundary.
#[derive(Default)]
pub struct Association {
    pub sent: usize,
    pub received: usize,
    /// Every payload the relay sent back, in arrival order.
    pub payloads: Vec<Vec<u8>>,
    /// Datagrams this client refused to send because they did not fit (§11.1).
    pub oversize_dropped: usize,
    /// The last `RESET` the relay sent for this association, if any.
    pub reset: Option<u16>,
    pub reason: Option<String>,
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
    udp: BTreeMap<u32, Association>,
    next_stream: u32,
    /// §11.1: what the transport can carry in one datagram, set by the carrier.
    carrier_datagram: usize,
    /// §4.1: what the relay said it accepts.
    pub max_datagram: usize,
    /// §4.1, §7.4: the per-stream window this carrier granted, which is what a
    /// resumed stream starts with.
    pub peer_stream_window: u32,
    /// §8.4: the token this session's last `HELLO` issued, to attach the next
    /// carrier with.
    server_session: Vec<u8>,
    /// §7.2: from `RESUMED`, what the relay received from us for each stream —
    /// where a retransmission starts.
    resumed: BTreeMap<u32, u32>,
    /// Suppress `WINDOW` grants so a stream's queue at the relay cannot drain;
    /// the priority scenario needs a parent that stays backed up.
    pub hold_credit: bool,
    /// §7.1: whether this carrier's `RESUME` has been answered.
    resumed_seen: bool,
    /// Sends past the advertised maximum on purpose, so the relay's own drop can
    /// be tested rather than the sender's.
    pub ignore_datagram_max: bool,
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
            udp: BTreeMap::new(),
            next_stream: first.max(1),
            carrier_datagram: 0,
            max_datagram: 0,
            peer_stream_window: 0,
            server_session: Vec::new(),
            resumed: BTreeMap::new(),
            hold_credit: false,
            resumed_seen: false,
            ignore_datagram_max: false,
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
            max_datagram: self.offer.max_datagram,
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
            wf::RESUMED => self.on_resumed(f.payload),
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
                let session_grant = if !self.hold_credit
                    && self.recv_session_consumed >= (self.recv_session / 2).max(1)
                {
                    self.recv_session += self.recv_session_consumed;
                    Some(std::mem::take(&mut self.recv_session_consumed))
                } else {
                    None
                };

                let mut stream_grant = None;
                let hold_credit = self.hold_credit;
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
                    if !hold_credit && stream.recv_consumed >= (stream.recv_window / 2).max(1) {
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
                let reason = wf::get_string(f.payload, &mut at).unwrap_or_default();
                if let Some(stream) = self.streams.get_mut(&f.stream) {
                    stream.reset = Some(reset);
                }
                // A refusal for an association arrives on that association's own
                // reliable channel, and the datagram path has to see it too.
                if let Some(association) = self.udp.get_mut(&f.stream) {
                    association.reset = Some(reset);
                    association.reason = Some(reason);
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
            wf::DATAGRAM => {
                // §5.2: one frame, one datagram, delivered whole. Nothing is
                // charged to a window and no `WINDOW` is owed for it.
                if let Some(association) = self.udp.get_mut(&f.stream) {
                    association.received += 1;
                    association.payloads.push(f.payload.to_vec());
                }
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
        self.max_datagram = hello.max_datagram as usize;
        self.send_session = hello.init_session_window;
        self.peer_stream_window = hello.init_stream_window;
        // §8.4: the rotated token the next carrier attaches with.
        self.server_session = hello.session.clone();
        self.ready = true;
        Ok(())
    }

    pub fn open(&mut self, host: &str, port: u16) -> Result<u32> {
        self.open_with(host, port, ConnectOpts::default())
    }

    /// §4.2, §9: a stream with scheduling metadata, which is how the priority
    /// scenario names a `weight` and a `parent`.
    pub fn open_with(&mut self, host: &str, port: u16, opts: ConnectOpts) -> Result<u32> {
        let id = self.next_stream;
        self.next_stream += 1;
        let payload = connect::encode(TCP, host, port, &opts)?;
        let mut bytes = Vec::new();
        wf::put_frame(&mut bytes, wf::CONNECT, 0, id, &payload);
        self.out.push(Outgoing {
            channel: Channel::Control,
            bytes,
        });
        self.streams.insert(id, Stream::new(262_144, 262_144));
        Ok(id)
    }

    /// §6.1: `proto = 2` opens one connected UDP association to `host:port`.
    pub fn open_udp(&mut self, host: &str, port: u16) -> Result<u32> {
        let id = self.next_stream;
        self.next_stream += 1;
        let payload = connect::encode(UDP, host, port, &ConnectOpts::default())?;
        let mut bytes = Vec::new();
        wf::put_frame(&mut bytes, wf::CONNECT, 0, id, &payload);
        self.out.push(Outgoing {
            channel: Channel::Control,
            bytes,
        });
        self.udp.insert(id, Association::default());
        Ok(id)
    }

    pub fn set_carrier_datagram(&mut self, limit: usize) {
        self.carrier_datagram = limit;
    }

    /// §5.2 says the sender drops what does not fit. This makes the client not
    /// do that, which is the only way to see the receiver's own drop.
    pub fn send_oversize(&mut self) {
        self.ignore_datagram_max = true;
    }

    /// §11.1: the largest payload this client may put in one datagram for `id`:
    /// the relay's figure, and what the carrier can carry after the frame header.
    pub fn datagram_max(&self, id: u32) -> usize {
        let header = header_len(id, self.max_datagram);
        let room = self.carrier_datagram.saturating_sub(header);
        self.max_datagram.min(room)
    }

    /// One datagram, sent as one `DATAGRAM` frame on the unreliable channel. A
    /// payload that does not fit is dropped here, by the sender, exactly as §5.2
    /// says — never split, never moved onto a reliable stream.
    pub fn datagram(&mut self, id: u32, payload: &[u8]) -> Result<usize> {
        if !self.ignore_datagram_max && payload.len() > self.datagram_max(id) {
            if let Some(association) = self.udp.get_mut(&id) {
                association.oversize_dropped += 1;
            }
            return Ok(0);
        }
        let mut bytes = Vec::with_capacity(payload.len() + 8);
        wtp::wire::datagram::put(&mut bytes, id, payload)?;
        self.out.push(Outgoing {
            channel: Channel::Datagram,
            bytes,
        });
        if let Some(association) = self.udp.get_mut(&id) {
            association.sent += 1;
        }
        Ok(payload.len())
    }

    /// §6.5: `DATA` on an association is a violation, and this is how a test
    /// sends one on purpose.
    pub fn misuse_data(&mut self, id: u32) {
        let mut bytes = Vec::new();
        wf::put_frame(&mut bytes, wf::DATA, 0, id, b"wrong kind of frame");
        self.out.push(Outgoing {
            channel: Channel::Stream(id),
            bytes,
        });
    }

    /// §6.5 the other way: a `DATAGRAM` for a stream that is not an association.
    pub fn misuse_datagram(&mut self, id: u32) {
        let mut bytes = Vec::new();
        wf::put_frame(&mut bytes, wf::DATAGRAM, 0, id, b"wrong stream kind");
        self.out.push(Outgoing {
            channel: Channel::Datagram,
            bytes,
        });
    }

    pub fn association(&self, id: u32) -> Option<&Association> {
        self.udp.get(&id)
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

    /// §8.4: the token the last `HELLO` issued.
    pub fn session_token(&self) -> &[u8] {
        &self.server_session
    }

    /// §7.2: what this client still knows, in the one layout both halves use.
    /// `recv_offset` counts bytes received in order — read out plus buffered —
    /// and `sent_offset` counts bytes put on a carrier.
    pub fn resume_entries(&self) -> Vec<StreamState> {
        self.streams
            .iter()
            .filter(|(_, stream)| stream.reset.is_none())
            .map(|(id, stream)| StreamState {
                stream: *id,
                recv_offset: (stream.received + stream.buffered.len()) as u32,
                sent_offset: stream.sent as u32,
                flags: if stream.recv_fin {
                    wire_resume::FIN_RECEIVED
                } else {
                    0
                },
                code: 0,
            })
            .collect()
    }

    /// §7.3: the answer to `RESUME`, applied to the table. The relay's
    /// `recv_offset` is where a retransmission starts; a stream it does not name
    /// is gone and is reset locally.
    fn on_resumed(&mut self, payload: &[u8]) -> Result<()> {
        self.resumed_seen = true;
        for entry in wire_resume::decode(payload)? {
            let Some(stream) = self.streams.get_mut(&entry.stream) else {
                continue;
            };
            // §7.4: a resumed stream starts with the new carrier's windows.
            stream.send_window = self.peer_stream_window;
            stream.recv_window = 262_144;
            stream.recv_consumed = 0;
            self.resumed.insert(entry.stream, entry.recv_offset);
        }
        // §7.4: a stream absent from `RESUMED` is reset locally with
        // INVALID_STREAM and may be retried with a new id.
        let named: Vec<u32> = self.resumed.keys().copied().collect();
        for (id, stream) in self.streams.iter_mut() {
            if stream.reset.is_none() && !named.contains(id) {
                stream.reset = Some(code::INVALID_STREAM);
            }
        }
        Ok(())
    }

    /// §7.1: the carrier's `RESUME` has been answered, so data may flow.
    pub fn resume_answered(&self) -> bool {
        self.resumed_seen
    }

    /// §7.2: where a retransmission for `id` starts, from the relay's answer.
    pub fn resume_from(&self, id: u32) -> Option<u32> {
        self.resumed.get(&id).copied()
    }

    /// Every byte this side has received for `id`, read out or still buffered.
    pub fn bytes_received(&self, id: u32) -> usize {
        self.streams
            .get(&id)
            .map(|stream| stream.received + stream.buffered.len())
            .unwrap_or(0)
    }

    /// §8.4: attaches a new carrier to the session the token names. The preface
    /// opens the new transport, the version is already settled so the caps are
    /// version-2 encoded, and every window starts from the new `HELLO`.
    pub fn reattach(&mut self, token: &[u8]) -> Result<()> {
        self.offer.session = token.to_vec();
        self.offer.v2_caps = true;
        self.encoding = Encoding::V2;
        self.ready = false;
        self.version = 0;
        self.send_session = 0;
        self.send_session_used = 0;
        self.recv_session_consumed = 0;
        self.preface_sent = false;
        self.inbuf.clear();
        self.out.clear();
        self.resumed.clear();
        self.resumed_seen = false;
        self.queue_hello()
    }

    /// §7.2: the client's `RESUME`, built from this table and queued on the
    /// control channel ahead of anything that follows.
    pub fn queue_resume(&mut self) -> Result<()> {
        let entries = self.resume_entries();
        let payload = wire_resume::encode(&entries)?;
        let mut bytes = Vec::new();
        wf::put_frame(&mut bytes, wf::RESUME, 0, 0, &payload);
        self.out.push(Outgoing {
            channel: Channel::Control,
            bytes,
        });
        Ok(())
    }

    /// §7: credit granted by hand when a scenario suppresses automatic grants.
    /// The local ledger moves with it, so the relay's next frame is not refused.
    pub fn grant(&mut self, id: u32, increment: u32) {
        let mut payload = Vec::with_capacity(4);
        wf::put_u32(&mut payload, increment);
        let mut bytes = Vec::new();
        wf::put_frame(&mut bytes, wf::WINDOW, 0, id, &payload);
        if id == 0 {
            self.recv_session = self.recv_session.saturating_add(increment);
        } else if let Some(stream) = self.streams.get_mut(&id) {
            stream.recv_window = stream.recv_window.saturating_add(increment);
        }
        self.out.push(Outgoing {
            channel: if id == 0 {
                Channel::Control
            } else {
                Channel::Stream(id)
            },
            bytes,
        });
    }

    fn queue_window(&mut self, channel: Channel, stream: u32, increment: u32) {
        let mut bytes = Vec::with_capacity(8);
        let mut payload = Vec::with_capacity(4);
        wf::put_u32(&mut payload, increment);
        wf::put_frame(&mut bytes, wf::WINDOW, 0, stream, &payload);
        self.out.push(Outgoing { channel, bytes });
    }
}
