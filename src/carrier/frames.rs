//! Frame dispatch for one carrier: the relay's half of every frame draft 01 and
//! draft 02 define, and nothing for the ones it does not.

use std::sync::atomic::Ordering;

use tokio_tungstenite::tungstenite::{Bytes, Message};
use wtp::code::*;
use wtp::frame::{self as wf, FIN_FLAG};
use wtp::wire::VERSION_V2;

use super::{Conn, Fatal};
use crate::address;
use crate::codec;
use crate::forward::{self, Target};
use crate::session::{CarrierMsg, Lookup, OpenFailure, OpenStream, StreamCtl};

/// §9.3: the ceiling both ledgers share.
const WINDOW_CEILING: u64 = 0x7fff_ffff;

/// §4.2: the `parent` option is a varint stream id. A value that is not one is a
/// malformed CONNECT, which `parse` has already refused, so a miss here means no
/// parent at all.
fn parent_of(req: &wtp::wire::connect::Connect) -> Option<u32> {
    req.option(wtp::wire::connect::PARENT)
        .and_then(|value| wtp::frame::get_varint(value).ok())
        .map(|(id, _)| id)
}

impl Conn {
    pub async fn on_message(&mut self, message: Message) -> Result<(), Fatal> {
        let bytes: Bytes = match message {
            Message::Binary(bytes) => bytes,
            Message::Close(_) => return Ok(()),
            Message::Ping(_) | Message::Pong(_) => return Ok(()),
            _ => return Err(Fatal::new(PROTOCOL_VIOLATION, "text frame")),
        };
        // Decoded straight out of the message the carrier read: no copy of the
        // message and no copy per frame, only the one copy a `DATA` payload
        // needs to own itself.
        let frames = codec::decode_message(&bytes, self.cfg.max_frame)?;
        for frame in frames {
            self.on_frame(frame).await?;
        }
        Ok(())
    }

    async fn on_frame(&mut self, f: codec::Frame<'_>) -> Result<(), Fatal> {
        let v2 = self.version >= VERSION_V2;
        match f.kind {
            wf::CONNECT => self.on_connect(f).await,
            wf::DATA => self.on_data(f).await,
            wf::WINDOW => self.on_window(f).await,
            wf::FIN => self.on_fin(f.stream).await,
            wf::RESET => self.on_reset(f).await,
            wf::PING => {
                self.write(codec::pong(f.payload)).await;
                Ok(())
            }
            wf::PONG => Ok(()),
            wf::RESOLVE => {
                self.on_resolve(f.payload).await;
                Ok(())
            }
            wf::GOAWAY => {
                // §8.6: GOAWAY drains the carrier it arrives on, not the session.
                let last = self.last_stream.load(Ordering::Relaxed) as u32;
                self.write(codec::goaway(last, PROTOCOL_VIOLATION, "peer goaway"))
                    .await;
                Err(Fatal::new(0, ""))
            }
            wf::DATAGRAM => {
                // §5.3: a datagram is never legal on a ws carrier, whatever the
                // caps say, so the carrier check comes first and the answer is
                // the same on both versions (§2.4).
                let reason = if v2 {
                    "no datagram carrier"
                } else {
                    "v1 has no datagrams"
                };
                self.write(codec::reset(f.stream, BLOCKED_BY_POLICY, reason))
                    .await;
                Ok(())
            }
            wf::RESUME => {
                // §7.4: only once both sides advertised stream-resume, which this
                // build never does. A v1 peer does not know the id and ignores it.
                if v2 {
                    Err(Fatal::new(
                        PROTOCOL_VIOLATION,
                        "RESUME without stream-resume",
                    ))
                } else {
                    Ok(())
                }
            }
            _ => Ok(()),
        }
    }

    async fn on_connect(&mut self, f: codec::Frame<'_>) -> Result<(), Fatal> {
        let session = self.session.clone().expect("attached");
        let req = wtp::wire::connect::parse(f.payload)?;
        let id = f.stream;
        let limits = OpenStream {
            max_streams: self.limits.max_streams as usize,
            send_window: self.limits.init_stream_window,
            recv_window: self.cfg.init_stream_window,
        };
        let opened = match session.open_stream(self.id, id, &limits) {
            Ok(opened) => opened,
            Err(OpenFailure::Fault(err)) => return Err(Fatal::from(err)),
            Err(OpenFailure::Refused(code, reason)) => {
                self.write(codec::reset(id, code, reason)).await;
                return Ok(());
            }
        };
        self.last_stream.store(id as usize, Ordering::Relaxed);

        if req.proto != wtp::wire::connect::TCP {
            session.end_stream(id);
            let why = if self.version == 1 {
                "v1 supports tcp only"
            } else {
                "no datagram support"
            };
            self.write(codec::reset(id, BLOCKED_BY_POLICY, why)).await;
            return Ok(());
        }
        if !self.cfg.port_allowed(req.port) {
            session.end_stream(id);
            let reason = format!("port {}", req.port);
            self.write(codec::reset(id, BLOCKED_BY_POLICY, &reason))
                .await;
            return Ok(());
        }

        // A client-supplied address wins: the relay must not resolve what the
        // client already resolved (§6.2).
        let target = match req.ip() {
            Some(bytes) => match address::ip_from_option(bytes) {
                Some(ip) => Target::Literal(ip),
                None => {
                    session.end_stream(id);
                    self.write(codec::reset(id, PROTOCOL_VIOLATION, "ip option width"))
                        .await;
                    return Ok(());
                }
            },
            None => Target::Name(req.host.clone()),
        };
        if !self.cfg.allow_private {
            if let Target::Literal(ip) = &target {
                if let Some(reason) = address::block_reason_ip(*ip) {
                    session.end_stream(id);
                    self.write(codec::reset(id, BLOCKED_BY_POLICY, reason))
                        .await;
                    return Ok(());
                }
            }
        }

        // The scheduler owns which stream is served when (§3.5): the weight and
        // parent the CONNECT carried are read here, and the provisional pacing
        // group is the destination as asked for until the dial settles it.
        self.sched.open(
            id,
            req.weight(),
            parent_of(&req),
            format!("{}:{}", req.host, req.port),
            opened.slot.send_window.clone(),
            opened.slot.gate.clone(),
        );
        tokio::spawn(forward::run(forward::Stream {
            id,
            carrier: self.id,
            target,
            port: req.port,
            session,
            carrier_tx: self.carrier_tx.clone(),
            gate: opened.slot.gate.clone(),
            slot: opened.slot,
            ctl: opened.ctl,
            cfg: self.cfg.clone(),
        }));
        Ok(())
    }

    async fn on_data(&mut self, f: codec::Frame<'_>) -> Result<(), Fatal> {
        let session = self.session.clone().expect("attached");
        let slot = match session.lookup(self.id, f.stream) {
            Lookup::Missing => {
                let frame = codec::reset(f.stream, INVALID_STREAM, "unknown stream");
                self.write(frame).await;
                return Ok(());
            }
            Lookup::Misbound => {
                session.end_stream(f.stream);
                let frame = codec::reset(f.stream, PROTOCOL_VIOLATION, "wrong carrier");
                self.write(frame).await;
                return Ok(());
            }
            Lookup::Pinned(slot) => slot,
        };
        if slot.recv_fin.load(Ordering::Relaxed) {
            return Err(Fatal::new(PROTOCOL_VIOLATION, "DATA after FIN"));
        }

        let len = f.payload.len() as u32;
        let grants = self.charge(f.stream, &slot, len)?;
        if !session.add_bytes_in(len as u64) {
            return Err(Fatal::new(
                THROTTLED,
                "retry-after=60 session quota exceeded",
            ));
        }
        for grant in grants {
            self.write(grant).await;
        }
        let mut payload = self.frames.take();
        payload.extend_from_slice(f.payload);
        if slot.ctl.send(StreamCtl::Data(payload)).await.is_err() {
            session.end_stream(f.stream);
            return Ok(());
        }
        if f.flags & FIN_FLAG != 0 {
            self.fin(f.stream, &slot).await;
        }
        Ok(())
    }

    /// Charges one `DATA` arrival to both ledgers and returns the `WINDOW` frames
    /// due. A half-consumed ledger is refilled: half of what is *left*, never half
    /// of everything ever granted (draft 01 §7, `docs/guide/testing.md`).
    fn charge(
        &self,
        id: u32,
        slot: &crate::session::StreamSlot,
        len: u32,
    ) -> Result<Vec<Vec<u8>>, Fatal> {
        let mut windows = Vec::new();
        {
            let mut ledger = slot.recv.lock().expect("ledger");
            if len > ledger.remaining {
                return Err(Fatal::new(FLOW_CONTROL_ERROR, "stream window exceeded"));
            }
            ledger.remaining -= len;
            ledger.consumed += len;
            let half = (ledger.remaining / 2).max(1);
            if ledger.consumed >= half {
                ledger.remaining += ledger.consumed;
                let increment = std::mem::take(&mut ledger.consumed);
                windows.push(codec::window(id, increment));
            }
        }
        {
            let mut ledger = self.recv.lock().expect("ledger");
            if len > ledger.remaining {
                return Err(Fatal::new(FLOW_CONTROL_ERROR, "session window exceeded"));
            }
            ledger.remaining -= len;
            ledger.consumed += len;
            let half = (ledger.remaining / 2).max(1);
            if ledger.consumed >= half {
                ledger.remaining += ledger.consumed;
                let increment = std::mem::take(&mut ledger.consumed);
                windows.push(codec::window(0, increment));
            }
        }
        Ok(windows)
    }

    async fn on_window(&mut self, f: codec::Frame<'_>) -> Result<(), Fatal> {
        let increment = codec::decode_window(f.payload)?;
        if f.stream == 0 {
            // §9.3: stream 0 cannot be reset, so passing the ceiling is a carrier
            // fault rather than a stream one.
            let after = self.send_window.available() as u64 + increment as u64;
            if after > WINDOW_CEILING {
                return Err(Fatal::new(FLOW_CONTROL_ERROR, "session window overflow"));
            }
            self.send_window.grant(increment);
            if !self.pump().await {
                return Err(Fatal::new(0, ""));
            }
            return Ok(());
        }
        let session = self.session.clone().expect("attached");
        match session.lookup(self.id, f.stream) {
            Lookup::Missing => Ok(()),
            Lookup::Misbound => {
                session.end_stream(f.stream);
                let frame = codec::reset(f.stream, PROTOCOL_VIOLATION, "wrong carrier");
                self.write(frame).await;
                Ok(())
            }
            Lookup::Pinned(slot) => {
                slot.send_window.grant(increment);
                self.pump().await;
                Ok(())
            }
        }
    }

    async fn on_fin(&mut self, id: u32) -> Result<(), Fatal> {
        let session = self.session.clone().expect("attached");
        match session.lookup(self.id, id) {
            Lookup::Missing => Ok(()),
            Lookup::Misbound => {
                session.end_stream(id);
                let frame = codec::reset(id, PROTOCOL_VIOLATION, "wrong carrier");
                self.write(frame).await;
                Ok(())
            }
            Lookup::Pinned(slot) => {
                self.fin(id, &slot).await;
                Ok(())
            }
        }
    }

    async fn fin(&mut self, _id: u32, slot: &crate::session::StreamSlot) {
        slot.recv_fin.store(true, Ordering::Relaxed);
        let _ = slot.ctl.send(StreamCtl::Fin).await;
    }

    async fn on_reset(&mut self, f: codec::Frame<'_>) -> Result<(), Fatal> {
        let session = self.session.clone().expect("attached");
        match session.lookup(self.id, f.stream) {
            Lookup::Missing => Ok(()),
            Lookup::Misbound => {
                session.end_stream(f.stream);
                let frame = codec::reset(f.stream, PROTOCOL_VIOLATION, "wrong carrier");
                self.write(frame).await;
                Ok(())
            }
            Lookup::Pinned(slot) => {
                // A peer's RESET is answered with nothing (draft 01 §4.4), and
                // whatever was queued for it is dropped (§4.4: buffered data is
                // discarded).
                self.sched.close(f.stream);
                let _ = slot.ctl.send(StreamCtl::Reset).await;
                session.end_stream(f.stream);
                Ok(())
            }
        }
    }

    async fn on_resolve(&mut self, payload: &[u8]) {
        let Ok((id, host)) = codec::decode_resolve(payload) else {
            return;
        };
        let tx = self.carrier_tx.clone();
        tokio::spawn(async move {
            let frame = match tokio::net::lookup_host((host.as_str(), 0)).await {
                Ok(list) => {
                    let addrs: Vec<(u8, Vec<u8>)> = list
                        .take(8)
                        .map(|addr| match addr.ip() {
                            std::net::IpAddr::V4(v4) => (4, v4.octets().to_vec()),
                            std::net::IpAddr::V6(v6) => (6, v6.octets().to_vec()),
                        })
                        .collect();
                    codec::resolved(id, 0, &addrs)
                }
                Err(_) => codec::resolved(id, 1, &[]),
            };
            let _ = tx.send(CarrierMsg::Frame(frame)).await;
        });
    }
}
