//! The WebTransport carrier's transport (capability value `3`).
//!
//! One connection is one carrier (§8.2). It holds one reliable control stream
//! carrying stream-0 frames, one client-opened reliable stream per WTP stream
//! carrying that stream's data and stream-scoped frames, beginning with the WTP
//! stream id as a varint, and the QUIC datagram channel carrying `DATAGRAM`
//! frames for UDP associations (§3.5.1 value 4, §5).
//!
//! Every adopted stream gets its own writer task, so a stream the client stops
//! reading blocks that stream's writer and nothing else: the carrier keeps
//! serving its neighbours, which is the whole reason for a stream per stream.

mod staging;
mod tasks;

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot, Notify};
use tokio_tungstenite::tungstenite::Bytes;
use wtp::code::{INVALID_STREAM, PROTOCOL_VIOLATION};
use wtp::frame::PREFACE;
use wtransport::{Connection, SendStream, VarInt};

use self::staging::{Arrived, Parked, Sink, Staging, STREAM_QUEUE};
use self::tasks::{
    accept_streams, datagram_reader, final_writer, frame_reader, reject, stream_writer,
};
use crate::carrier::link::Inbound;

/// Events the carrier may hold before the readers wait. One per frame batch or
/// per arriving stream: a burst bound, not a memory bound.
const INBOUND_QUEUE: usize = 32;

/// How long the control stream gets to deliver its last frame before the
/// connection closes. A QUIC close abandons whatever is still buffered on a
/// stream, and the last frame is usually the `ERROR` that says why. It is also
/// the bound on the teardown itself: a peer that acknowledges finishes inside
/// it, and a peer that has vanished is charged this instead of the negotiated
/// idle timeout.
const CLOSE_GRACE: std::time::Duration = std::time::Duration::from_millis(150);

pub struct WtLink {
    connection: Connection,
    /// The control stream's send half, handed over by the accept task.
    control: Option<SendStream>,
    control_rx: Option<oneshot::Receiver<SendStream>>,
    inbound: mpsc::Receiver<Inbound>,
    inbound_tx: mpsc::Sender<Inbound>,
    arrived: mpsc::Receiver<Arrived>,
    /// Told when a stream's writer takes a frame, because that is the moment a
    /// stream the scheduler passed over becomes servable again.
    drained: Arc<Notify>,
    sinks: HashMap<u32, Sink>,
    /// Streams waiting for the carrier's decision, frames waiting for their
    /// stream, and streams whose own stream has not arrived yet.
    staging: Staging,
    max_frame: usize,
    max_parked: usize,
    greeted: bool,
}

impl WtLink {
    /// `max_parked` bounds the streams waiting for a decision and the streams
    /// waiting to be written, so a client cannot make the relay hold state for
    /// streams it never opens (§8.3).
    pub fn new(connection: Connection, max_frame: usize, max_parked: usize) -> Self {
        let (inbound_tx, inbound) = mpsc::channel(INBOUND_QUEUE);
        let (arrived_tx, arrived) = mpsc::channel(max_parked.max(1));
        let (control_tx, control_rx) = oneshot::channel();
        tokio::spawn(accept_streams(
            connection.clone(),
            inbound_tx.clone(),
            arrived_tx,
            control_tx,
            max_frame,
        ));
        // §5: the datagram channel is one more reader. Its payloads are whole
        // frames of their own, so they need no reassembly and never wait for a
        // stream to be adopted.
        tokio::spawn(datagram_reader(connection.clone(), inbound_tx.clone()));
        Self {
            connection,
            control: None,
            control_rx: Some(control_rx),
            inbound,
            inbound_tx,
            arrived,
            drained: Arc::new(Notify::new()),
            sinks: HashMap::new(),
            staging: Staging::default(),
            max_frame,
            max_parked: max_parked.max(1),
            greeted: false,
        }
    }

    pub async fn recv(&mut self) -> Inbound {
        loop {
            tokio::select! {
                batch = self.inbound.recv() => return batch.unwrap_or(Inbound::Closed),
                arrived = self.arrived.recv() => match arrived {
                    Some(arrived) => {
                        if let Some(event) = self.park(arrived) {
                            return event;
                        }
                    }
                    None => return Inbound::Closed,
                },
            }
        }
    }

    /// Parks a stream the client opened. A stream for something this carrier has
    /// already finished with is answered and closed here; anything else is
    /// offered to the carrier, which knows the stream table.
    fn park(&mut self, arrived: Arrived) -> Option<Inbound> {
        let id = arrived.id;
        if self.staging.is_retired(id) {
            self.deliver(arrived.parked, id);
            return None;
        }
        if let Err(parked) =
            self.staging
                .park(arrived, self.max_parked, self.sinks.contains_key(&id))
        {
            reject(parked, INVALID_STREAM);
            return None;
        }
        Some(Inbound::Bind(id))
    }

    pub async fn write_control(&mut self, frame: Bytes) -> bool {
        let preface = !self.greeted;
        self.greeted = true;
        if self.control.is_none() {
            if let Some(rx) = self.control_rx.take() {
                self.control = rx.await.ok();
            }
        }
        let Some(control) = self.control.as_mut() else {
            return false;
        };
        if preface {
            // §2.1: the preface is the first bytes of the control stream.
            let mut first = Vec::with_capacity(PREFACE.len() + frame.len());
            first.extend_from_slice(PREFACE);
            first.extend_from_slice(&frame);
            return control.write_all(&first).await.is_ok();
        }
        control.write_all(&frame).await.is_ok()
    }

    /// §11.1: what this connection can really put in one datagram, after QUIC's
    /// own framing. `None` when the peer never agreed to datagrams at all.
    pub fn datagram_limit(&self) -> Option<usize> {
        self.connection.max_datagram_size()
    }

    /// §5.2: one datagram, sent as it is. QUIC's datagram channel has no queue
    /// worth waiting on: a full buffer is a datagram that did not go, which is
    /// what a best-effort carrier means.
    pub fn write_datagram(&mut self, frame: Bytes) -> bool {
        self.connection.send_datagram(&frame).is_ok()
    }

    /// QUIC holds no write buffer of its own to drain: every write is already on
    /// the stream, so there is nothing to flush.
    pub async fn flush(&mut self) -> bool {
        true
    }

    /// The signal a stream's writer raises when it has room again, so a stream
    /// the scheduler skipped is picked up as soon as the client reads, without
    /// waiting for some unrelated frame to arrive.
    pub fn drained_signal(&self) -> Arc<Notify> {
        self.drained.clone()
    }

    pub fn can_write(&self, id: u32) -> bool {
        self.sinks
            .get(&id)
            .map(|sink| sink.data.capacity() > 0)
            .unwrap_or(false)
    }

    /// A stream's bytes. Refused rather than queued when the client stopped
    /// reading: the scheduler keeps them and serves a neighbour instead.
    pub fn write_data(&mut self, id: u32, frame: Bytes) -> bool {
        match self.sinks.get(&id) {
            Some(sink) => sink.data.try_send(frame).is_ok(),
            None => false,
        }
    }

    /// A stream's own control frame: credit, the end of the stream, or a
    /// refusal. Never dropped while the stream is alive.
    pub fn write_ctl(&mut self, id: u32, frame: Bytes) -> bool {
        if let Some(sink) = self.sinks.get(&id) {
            return sink.ctl.send(frame).is_ok();
        }
        self.staging.hold(id, frame, self.max_parked)
    }

    /// The end of this direction: what is queued is written, then the stream is
    /// finished, because a WTP `FIN` already said so.
    pub fn finish_stream(&mut self, id: u32) {
        self.sinks.remove(&id);
    }

    /// The stream is over and is not reopened: a misbound stream is abandoned,
    /// which is how §8.3 says to refuse frames for a stream pinned elsewhere.
    pub fn forget_stream(&mut self, id: u32) {
        if let Some(sink) = self.sinks.remove(&id) {
            sink.stop.notify_one();
        }
        if let Some(parked) = self.staging.take(id) {
            reject(parked, PROTOCOL_VIOLATION);
        }
        self.staging.forget(id);
    }

    /// The stream ends here: the client is told on its own stream, even when
    /// that stream has not arrived yet.
    pub fn retire(&mut self, id: u32) {
        self.sinks.remove(&id);
        if let Some(parked) = self.staging.retire(id, self.max_parked) {
            self.deliver(parked, id);
        }
    }

    pub fn attach(&mut self, id: u32) -> bool {
        let Some(parked) = self.staging.take(id) else {
            return false;
        };
        let (data, data_rx) = mpsc::channel(STREAM_QUEUE);
        let (ctl, ctl_rx) = mpsc::unbounded_channel();
        for frame in self.staging.drop_frames(id) {
            let _ = ctl.send(frame);
        }
        let stop = Arc::new(Notify::new());
        self.sinks.insert(
            id,
            Sink {
                data,
                ctl,
                stop: stop.clone(),
            },
        );
        tokio::spawn(stream_writer(
            parked.send,
            data_rx,
            ctl_rx,
            stop,
            self.drained.clone(),
        ));
        tokio::spawn(frame_reader(
            parked.recv,
            self.inbound_tx.clone(),
            self.max_frame,
            Some(id),
        ));
        true
    }

    pub fn refuse(&mut self, id: u32, code: u16) {
        if let Some(parked) = self.staging.take(id) {
            reject(parked, code);
        }
        self.staging.drop_frames(id);
    }

    /// Writes what a finished stream was owed and closes it: the client learns
    /// the outcome on the stream the frames belong to.
    fn deliver(&mut self, parked: Parked, id: u32) {
        let frames = self.staging.take_held(id);
        tokio::spawn(final_writer(parked.send, frames, parked.recv));
    }

    pub async fn close(&mut self) {
        if let Some(mut control) = self.control.take() {
            // The `FIN` is owed to a peer that is still there, so it keeps its
            // grace and then the read behind it. A peer that is *not* there
            // cannot acknowledge anything: waiting for it would hold this
            // carrier — its streams, its buffers, its connection and its
            // per-address slot — until QUIC gives up at the idle timeout, which
            // is 30 s by default and 120 s against a browser that advertises it.
            // The same grace bounds that case, so a vanished peer costs the
            // bound and a live one still gets its frame.
            if tokio::time::timeout(CLOSE_GRACE, control.finish())
                .await
                .is_ok()
            {
                tokio::time::sleep(CLOSE_GRACE).await;
            }
        }
        self.connection.close(VarInt::from_u32(0), b"");
    }
}
