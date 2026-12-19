//! Frame dispatch for one carrier: the relay's half of every frame draft 01 and
//! draft 02 define, and nothing for the ones it does not.

use std::sync::atomic::Ordering;

use tokio_tungstenite::tungstenite::Bytes;
use wtp::code::*;
use wtp::frame::{self as wf, FIN_FLAG};
use wtp::wire::VERSION_V2;

use super::{Conn, Fatal};
use crate::address;
use crate::codec;
use crate::forward::{self, Target};
use crate::host;
use crate::route::Route;
use crate::session::{CarrierMsg, Lookup, Meta, OpenFailure, OpenStream, StreamCtl, StreamKind};
use crate::udp;

/// §9.3: the ceiling both ledgers share.
const WINDOW_CEILING: u64 = 0x7fff_ffff;

/// Draft 01 §7: whether a `WINDOW` increment would take a window past the
/// ceiling. A window the scheduler no longer holds cannot grow.
fn over_ceiling(available: Option<u32>, increment: u32) -> bool {
    match available {
        Some(left) => left as u64 + increment as u64 > WINDOW_CEILING,
        None => false,
    }
}

/// §4.2: the `parent` option is a varint stream id. A value that is not one is a
/// malformed CONNECT, which `parse` has already refused, so a miss here means no
/// parent at all.
fn parent_of(req: &wtp::wire::connect::Connect) -> Option<u32> {
    req.option(wtp::wire::connect::PARENT)
        .and_then(|value| wtp::frame::get_varint(value).ok())
        .map(|(id, _)| id)
}

/// The frames that belong on a stream's own channel rather than the control
/// channel (§3.5.1). A control frame that arrives on a per-stream stream is a
/// stream fault, not a carrier one.
fn stream_scoped(kind: u8) -> bool {
    !matches!(
        kind,
        wf::HELLO
            | wf::CONNECT
            | wf::PING
            | wf::PONG
            | wf::GOAWAY
            | wf::ERROR
            | wf::RESOLVE
            | wf::RESOLVED
            | wf::RESUME
            | wf::RESUMED
    )
}

impl Conn {
    /// Frames from one WTP stream's own WebTransport stream: that stream's data
    /// and stream-scoped frames, and nothing else (§3.5.1).
    pub async fn on_stream_frames(&mut self, id: u32, bytes: &[u8]) -> Result<(), Fatal> {
        let frames = codec::decode_message(bytes, self.cfg.max_frame)?;
        for frame in frames {
            if frame.stream != id || !stream_scoped(frame.kind) {
                self.refuse_stream(id, "frame on the wrong WebTransport stream")
                    .await;
                return Ok(());
            }
            self.on_frame(frame).await?;
        }
        Ok(())
    }

    /// A frame that cannot be honoured for one stream: `RESET`, then the stream
    /// is over. The carrier and every other stream survive (§8.3).
    pub(crate) async fn refuse_stream(&mut self, id: u32, reason: &str) {
        self.sched.close(id);
        self.refuse(id, PROTOCOL_VIOLATION, reason).await;
    }

    /// Refuses one stream and ends it, wherever its own channel is (§8.3). The
    /// `RESET` is delivered even when the client's WebTransport stream for it has
    /// not arrived yet, because a refusal routinely beats it there.
    pub(crate) async fn refuse(&mut self, id: u32, code: u16, reason: &str) {
        // §3: a refusal is a fact about the account, so it is counted here and
        // nowhere else — every `RESET` this carrier writes passes through this
        // function, whether it came from policy, a fault or a cap.
        if let Some(session) = &self.session {
            session.note_refusal();
            // §5: a refused `CONNECT` is a line with no bytes in it. The
            // destination is the one the `CONNECT` asked for — every policy
            // refusal in `on_connect` passes through here, which is why the line
            // is written here and not at ten call sites.
            if matches!(&self.connect_dest, Some((pending, _)) if *pending == id) {
                if let Some((_, dest)) = self.connect_dest.take() {
                    session.refused_line(dest, reason);
                }
            }
        }
        self.ledgers.with(id, |ledger| ledger.reset(code));
        let reset = Bytes::from(codec::reset(id, code, reason));
        self.write_ctl(id, reset).await;
        self.link.retire(id);
        // §5: a reset is the end of this stream, and whatever this carrier held
        // for it is dropped rather than written — so the line is complete here.
        if let Some(session) = &self.session {
            session.finish_line(id);
        }
    }

    pub(crate) async fn on_frame(&mut self, f: codec::Frame<'_>) -> Result<(), Fatal> {
        let v2 = self.version >= VERSION_V2;
        // §7.1: on a session that negotiated `stream-resume`, `RESUME` is the
        // first frame after `HELLO`. A client that sends something else either
        // finished its handshake already or never meant to hold a session, and
        // either way nothing waits for it.
        if self.stream_resume && !self.resume_seen {
            if f.kind == wf::RESUME {
                return self.on_resume(f.payload).await;
            }
            if let Some(session) = self.session.clone() {
                if session.unbound_count() > 0 {
                    if f.kind == wf::CONNECT {
                        // §7.4: a new stream waits for `RESUMED`.
                        self.refuse(f.stream, PROTOCOL_VIOLATION, "CONNECT before RESUME")
                            .await;
                        return Ok(());
                    }
                    session.drop_unbound(INVALID_STREAM);
                }
            }
        }
        // §7.1: the frames in the `RESUME`'s own message arrived before
        // `RESUMED` was written. Only the ones that could put bytes on the wire
        // twice wait: a `DATA` for a stream the `RESUME` named is refused and
        // never processed, and a `CONNECT` is judged by its id — the resumed
        // ones are already used ids (§8.5), any other is a new stream that must
        // wait (§7.4). `PING`, `WINDOW`, a peer's `RESET` and the rest are
        // processed normally below.
        if self.resume_named.is_some() {
            let named = self
                .resume_named
                .as_ref()
                .is_some_and(|ids| ids.contains(&f.stream));
            match f.kind {
                wf::DATA if named => {
                    let session = self.session.clone().expect("attached");
                    session.end_stream(f.stream);
                    self.refuse_stream(f.stream, "DATA before RESUMED").await;
                    return Ok(());
                }
                wf::CONNECT => {
                    let session = self.session.clone().expect("attached");
                    if named {
                        self.refuse(f.stream, INVALID_STREAM, "stream id already used")
                            .await;
                    } else {
                        self.refuse(f.stream, PROTOCOL_VIOLATION, "CONNECT before RESUMED")
                            .await;
                    }
                    // §8.5: the id is consumed whether or not a stream opened.
                    session.consume_id(f.stream);
                    return Ok(());
                }
                _ => {}
            }
        }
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
                // the same on both versions (§2.4). A datagram that arrives at
                // all on a carrier with no datagram channel is over the wire's
                // own rules, so it is refused here rather than dropped.
                let reason = if v2 {
                    "no datagram carrier"
                } else {
                    "v1 has no datagrams"
                };
                // On a carrier that does carry them, a `DATAGRAM` here is on the
                // wrong channel: §3.5.1 sends datagrams on the datagram channel
                // and stream frames on a reliable one, so this is a live stream
                // being sent the wrong kind of frame (§6.5).
                let code = if self.limits.accept_datagram > 0 {
                    PROTOCOL_VIOLATION
                } else {
                    BLOCKED_BY_POLICY
                };
                let reason = if self.limits.accept_datagram > 0 {
                    "DATAGRAM on a reliable channel"
                } else {
                    reason
                };
                self.write_ctl(f.stream, Bytes::from(codec::reset(f.stream, code, reason)))
                    .await;
                Ok(())
            }
            wf::RESUME => {
                // §7.4: only once both sides advertised stream-resume. A v1 peer
                // does not know the id and ignores it.
                if v2 {
                    self.on_resume(f.payload).await
                } else {
                    Ok(())
                }
            }
            // `RESUMED` travels one way only, and a client that sends one is
            // telling this relay nothing it can use.
            wf::RESUMED => Ok(()),
            _ => Ok(()),
        }
    }

    async fn on_connect(&mut self, f: codec::Frame<'_>) -> Result<(), Fatal> {
        let session = self.session.clone().expect("attached");
        let req = wtp::wire::connect::parse(f.payload)?;
        let id = f.stream;
        // §6.5: a stream's protocol is fixed here, and every later frame is
        // judged against it.
        let is_udp = req.proto == wtp::wire::connect::UDP;
        // §5: what a report about this `CONNECT` needs, recorded before the first
        // check that can refuse it — the name and the port, and nothing else.
        let dest = format!("{}:{}", req.host, req.port);
        self.connect_dest = Some((id, dest.clone()));
        let limits = OpenStream {
            max_streams: self.limits.max_streams as usize,
            send_window: self.limits.init_stream_window,
            recv_window: self.cfg.init_stream_window,
        };
        let kind = if is_udp {
            StreamKind::Udp
        } else {
            StreamKind::Tcp
        };
        // §7.5: the route is what lets this stream outlive the carrier it was
        // opened on. It starts bound to the carrier that saw the CONNECT.
        let route = Route::new(self.id, self.carrier_tx.clone());
        let meta = Meta {
            weight: req.weight(),
            parent: parent_of(&req),
            dest: format!("{}:{}", req.host, req.port),
        };
        let opened = match session.open_stream(self.id, id, &limits, kind, meta, route) {
            Ok(opened) => opened,
            Err(OpenFailure::Fault(err)) => return Err(Fatal::from(err)),
            Err(OpenFailure::Refused(code, reason)) => {
                // §8.5: a `CONNECT` on an id the session has used is that
                // stream's fault. The stream the id names ends with the refusal,
                // as it does inside the resume window, so nothing keeps writing
                // for a stream the client has just declared over.
                if code == INVALID_STREAM {
                    session.end_stream(id);
                }
                // §6.4: a cap or a rate is `THROTTLED` with a retry hint, so a
                // client knows an association is worth trying again rather than
                // that UDP is closed to it.
                let reason = match code {
                    THROTTLED => format!("retry-after={} {reason}", self.cfg.udp_retry_after),
                    _ => reason.to_string(),
                };
                self.refuse(id, code, &reason).await;
                return Ok(());
            }
        };
        self.last_stream.store(id as usize, Ordering::Relaxed);
        self.ledgers.insert(id, opened.slot.ledger.clone());

        // §6.4's order: the version first, then the carrier, then the policy on
        // the destination. Every one of them is a `RESET` on this stream and the
        // session survives.
        if req.proto != wtp::wire::connect::TCP && !is_udp {
            session.end_stream(id);
            self.refuse(id, BLOCKED_BY_POLICY, "proto must be 1 or 2")
                .await;
            return Ok(());
        }
        if is_udp {
            if self.version < VERSION_V2 {
                session.end_stream(id);
                self.refuse(id, BLOCKED_BY_POLICY, "v1 supports tcp only")
                    .await;
                return Ok(());
            }
            // §5.3: a carrier that carries no `DATAGRAM` cannot host an
            // association, so proto = 2 is refused exactly as v1 refuses it.
            if self.limits.accept_datagram == 0 {
                session.end_stream(id);
                self.refuse(id, BLOCKED_BY_POLICY, "no datagram carrier")
                    .await;
                return Ok(());
            }
        }

        // §6.3, §13: the destination-name policy, judged on the name as asked
        // and before it is resolved or dialled — an `ip` option only chooses
        // the address of a name this admits. One list for both protocols, so a
        // UDP association cannot reach a host a TCP stream could not.
        if let Err(refusal) = self.cfg.hosts.judge(&req.host) {
            session.end_stream(id);
            if self.cfg.log_destinations {
                eprintln!("{}", host::refusal_line(&req.host, req.port, refusal));
            }
            self.refuse(id, BLOCKED_BY_POLICY, refusal.reason()).await;
            return Ok(());
        }

        if is_udp {
            if !self.cfg.udp_port_allowed(req.port) {
                session.end_stream(id);
                let reason = format!("udp port {}", req.port);
                self.refuse(id, BLOCKED_BY_POLICY, &reason).await;
                return Ok(());
            }
        } else if !self.cfg.port_allowed(req.port) {
            session.end_stream(id);
            let reason = format!("port {}", req.port);
            self.refuse(id, BLOCKED_BY_POLICY, &reason).await;
            return Ok(());
        }

        // A client-supplied address wins: the relay must not resolve what the
        // client already resolved (§6.2).
        let target = match req.ip() {
            Some(bytes) => match address::ip_from_option(bytes) {
                Some(ip) => Target::Literal(ip),
                None => {
                    session.end_stream(id);
                    self.refuse(id, PROTOCOL_VIOLATION, "ip option width").await;
                    return Ok(());
                }
            },
            None => Target::Name(req.host.clone()),
        };
        if !self.cfg.allow_private {
            if let Target::Literal(ip) = &target {
                if let Some(reason) = address::block_reason_ip(*ip) {
                    session.end_stream(id);
                    self.refuse(id, BLOCKED_BY_POLICY, reason).await;
                    return Ok(());
                }
            }
        }

        // The scheduler owns which stream is served when (§3.5): the weight and
        // parent the CONNECT carried are read here, and the provisional pacing
        // group is the destination as asked for until the dial settles it.
        // The client's own WebTransport stream for this id may arrive at any
        // point, so a stream opened here is adopted now if it is already parked.
        self.link.attach(id);
        self.sched.open(
            id,
            req.weight(),
            parent_of(&req),
            format!("{}:{}", req.host, req.port),
            opened.slot.send_window.clone(),
            opened.slot.gate.clone(),
        );
        // §3: the stream really opened — every policy refusal above returned
        // before this point — so it is one connect for the account, whichever
        // transport it uses.
        session.note_connect();
        // §5: and the one line about it, written when the stream ends because
        // that is when its byte counts are the session's.
        self.connect_dest = None;
        session.connect_line(id, dest);
        if is_udp {
            tokio::spawn(udp::run(udp::Association {
                id,
                carrier: self.id,
                target,
                port: req.port,
                session,
                carrier_tx: self.carrier_tx.clone(),
                slot: opened.slot,
                ctl: opened.ctl,
                cfg: self.cfg.clone(),
            }));
            return Ok(());
        }
        let resume = session.stream_resume();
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
            resume,
        }));
        Ok(())
    }

    async fn on_data(&mut self, f: codec::Frame<'_>) -> Result<(), Fatal> {
        let session = self.session.clone().expect("attached");
        let slot = match session.lookup(self.id, f.stream) {
            Lookup::Missing => {
                self.refuse(f.stream, INVALID_STREAM, "unknown stream")
                    .await;
                return Ok(());
            }
            Lookup::Misbound => {
                session.end_stream(f.stream);
                self.refuse(f.stream, PROTOCOL_VIOLATION, "wrong carrier")
                    .await;
                return Ok(());
            }
            Lookup::Pinned(slot) => slot,
        };
        // §6.5: a stream's protocol is fixed at CONNECT. `DATA` on an
        // association is a stream fault — the stream is live, so it is the one
        // that is reset.
        if slot.kind == StreamKind::Udp {
            self.refuse_stream(f.stream, "DATA on a UDP association")
                .await;
            return Ok(());
        }
        if slot.recv_fin.load(Ordering::Relaxed) {
            return Err(Fatal::new(PROTOCOL_VIOLATION, "DATA after FIN"));
        }

        let len = f.payload.len() as u32;
        self.debit(&slot, len)?;
        // §7.2: the offset the peer must resume sending from.
        slot.ledger.lock().expect("ledger").received(len);
        // §3: the one place a session's inbound bytes are counted. The forward
        // path used to count the same bytes again as it wrote them to the
        // origin, which made a class's published `session_bytes` mean half of
        // itself and made every rollup report double — so the number this
        // decides on is the number the card publishes, and the number the
        // front's ledger is fed.
        if !session.add_bytes_in(f.stream, len as u64) {
            return Err(Fatal::new(
                THROTTLED,
                "retry-after=60 session quota exceeded",
            ));
        }
        let mut payload = self.frames.take();
        payload.extend_from_slice(f.payload);
        // Handed over, never waited on: a stream whose socket task is slow must
        // cost that stream its own credit and nothing else. The carrier is the
        // task every stream's bytes are scheduled from, so a wait here is one
        // stream stalling all of them. Credit for these bytes is paid when the
        // origin has taken them (`CarrierMsg::Consumed`).
        if slot.ctl.send(StreamCtl::Data(payload)).is_err() {
            session.end_stream(f.stream);
            return Ok(());
        }
        if f.flags & FIN_FLAG != 0 {
            self.fin(f.stream, &slot).await;
        }
        Ok(())
    }

    /// Charges one `DATA` arrival to both receive ledgers. Credit is not
    /// replenished here: a `WINDOW` is owed for the bytes an origin has *taken*
    /// (draft 01 §7), and `credit` pays it when they have been.
    fn debit(&self, slot: &crate::session::StreamSlot, len: u32) -> Result<(), Fatal> {
        if !slot.recv.lock().expect("ledger").debit(len) {
            return Err(Fatal::new(FLOW_CONTROL_ERROR, "stream window exceeded"));
        }
        if !self.recv.lock().expect("ledger").debit(len) {
            return Err(Fatal::new(FLOW_CONTROL_ERROR, "session window exceeded"));
        }
        Ok(())
    }

    /// The `WINDOW` frames a delivery owes: one on the stream's own channel for
    /// its credit, one on the control channel for stream 0's, because in v2 they
    /// travel on different channels (§8.3).
    pub(crate) async fn credit(&mut self, id: u32, slot: &crate::session::StreamSlot, len: u32) {
        let stream_grant = slot.recv.lock().expect("ledger").deliver(len);
        let session_grant = self.recv.lock().expect("ledger").deliver(len);
        if let Some(increment) = session_grant {
            self.write(codec::window(0, increment)).await;
        }
        if let Some(increment) = stream_grant {
            self.write_ctl(id, Bytes::from(codec::window(id, increment)))
                .await;
        }
    }

    async fn on_window(&mut self, f: codec::Frame<'_>) -> Result<(), Fatal> {
        let increment = codec::decode_window(f.payload)?;
        if f.stream == 0 {
            // §9.3: stream 0 cannot be reset, so passing the ceiling is a carrier
            // fault rather than a stream one.
            if over_ceiling(Some(self.send_window.available()), increment) {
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
            // The origin side has finished and the stream left the session, but
            // the scheduler may still hold its last bytes: the credit for them
            // is still the client's to give.
            Lookup::Missing => {
                if over_ceiling(self.sched.available(f.stream), increment) {
                    session.end_stream(f.stream);
                    self.refuse(f.stream, FLOW_CONTROL_ERROR, "stream window overflow")
                        .await;
                    return Ok(());
                }
                self.sched.grant(f.stream, increment);
                self.pump().await;
                Ok(())
            }
            Lookup::Misbound => {
                session.end_stream(f.stream);
                self.refuse(f.stream, PROTOCOL_VIOLATION, "wrong carrier")
                    .await;
                Ok(())
            }
            Lookup::Pinned(slot) => {
                // §6.5: a datagram is never charged to a window, so a `WINDOW`
                // for an association is meaningless and is ignored rather than
                // treated as an error — the tolerance draft 01 gives a `WINDOW`
                // for a closed stream.
                if slot.kind == StreamKind::Udp {
                    return Ok(());
                }
                // Draft 01 §7 gives *every* window the same ceiling and the same
                // remedy: a grant that would take the sum past 2^31−1 is the
                // stream's fault, and the stream is reset. Stream 0 has its own
                // arm above because it cannot be reset. This is also what bounds
                // this stream's replay buffer: the ledger keeps what it sent and
                // the client has not confirmed, which the window is what allows
                // (posthouse#28).
                if over_ceiling(Some(slot.send_window.available()), increment) {
                    session.end_stream(f.stream);
                    self.refuse(f.stream, FLOW_CONTROL_ERROR, "stream window overflow")
                        .await;
                    return Ok(());
                }
                slot.send_window.grant(increment);
                // §7.4: what the client confirms consuming never goes out again,
                // so the replay buffer gives those bytes back here and nowhere
                // else.
                slot.ledger
                    .lock()
                    .expect("ledger")
                    .consumed_credit(increment);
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
                self.refuse(id, PROTOCOL_VIOLATION, "wrong carrier").await;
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
        slot.ledger.lock().expect("ledger").client_fin();
        let _ = slot.ctl.send(StreamCtl::Fin);
    }

    async fn on_reset(&mut self, f: codec::Frame<'_>) -> Result<(), Fatal> {
        let session = self.session.clone().expect("attached");
        match session.lookup(self.id, f.stream) {
            Lookup::Missing => Ok(()),
            Lookup::Misbound => {
                session.end_stream(f.stream);
                self.refuse(f.stream, PROTOCOL_VIOLATION, "wrong carrier")
                    .await;
                Ok(())
            }
            Lookup::Pinned(slot) => {
                // A peer's RESET is answered with nothing (draft 01 §4.4), and
                // whatever was queued for it is dropped (§4.4: buffered data is
                // discarded).
                self.sched.close(f.stream);
                let _ = slot.ctl.send(StreamCtl::Reset);
                session.end_stream(f.stream);
                self.link.finish_stream(f.stream);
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
