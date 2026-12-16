//! Where a stream's outbound news goes, and where it waits when there is no
//! carrier to send it on (draft 02 §7.5).
//!
//! A stream task used to hold the one channel of the carrier it was opened on, so
//! a carrier that died ended the task — and with it the origin socket that a
//! resume is supposed to keep. A route is that channel made movable: the task
//! sends through it, the session rebinds it when a carrier picks the stream up,
//! and while it has no carrier the task waits with at most the bytes it had
//! already read, which the replay buffer is holding anyway.
//!
//! Waiting is bounded by the whole session, not the route: a stream nothing ever
//! resumes is ended by the session's budgets or its grace window, and ending it
//! closes the route so a parked task is told rather than forgotten.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{mpsc, Notify};

use crate::session::{CarrierId, CarrierMsg};

pub struct Route {
    target: Mutex<Option<(CarrierId, mpsc::Sender<CarrierMsg>)>>,
    notify: Notify,
    closed: AtomicBool,
}

impl Route {
    pub fn new(carrier: CarrierId, tx: mpsc::Sender<CarrierMsg>) -> Arc<Self> {
        Arc::new(Self {
            target: Mutex::new(Some((carrier, tx))),
            notify: Notify::new(),
            closed: AtomicBool::new(false),
        })
    }

    /// The carrier this stream is sent through now, if any.
    fn target(&self) -> Option<(CarrierId, mpsc::Sender<CarrierMsg>)> {
        self.target.lock().expect("route").clone()
    }

    /// §7.5: the stream moves to a new carrier. Every send after this goes
    /// there, and anything parked on the route continues.
    pub fn bind(&self, carrier: CarrierId, tx: mpsc::Sender<CarrierMsg>) {
        *self.target.lock().expect("route") = Some((carrier, tx));
        self.notify.notify_waiters();
    }

    /// The carrier went away: the stream has nowhere to go, and its task waits
    /// for one that resumes it rather than ending.
    pub fn unbind(&self, carrier: CarrierId) {
        let mut target = self.target.lock().expect("route");
        if target.as_ref().map(|(id, _)| *id) == Some(carrier) {
            *target = None;
        }
    }

    /// The stream is over, whichever carrier it was on: a parked task is woken so
    /// it can let go of its socket.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.notify.notify_waiters();
    }

    /// Sends, waiting while there is no carrier. `false` means the stream is over
    /// and the caller should end — never that a carrier simply went away.
    pub async fn send(&self, mut message: CarrierMsg) -> bool {
        loop {
            let waiting = self.notify.notified();
            tokio::pin!(waiting);
            // Registered before the check, so a bind that lands between the two
            // is not lost and the task does not park for good.
            waiting.as_mut().enable();
            if self.closed.load(Ordering::Relaxed) {
                return false;
            }
            if let Some((carrier, tx)) = self.target() {
                match tx.send(message).await {
                    Ok(()) => return true,
                    Err(err) => {
                        message = err.0;
                        self.unbind(carrier);
                        continue;
                    }
                }
            }
            waiting.await;
        }
    }

    /// Sends if a carrier is bound right now, and gives up if there is none. For
    /// news that is meaningless on a later carrier — credit for bytes a dead
    /// carrier already carried — but never dropped while a carrier *is* there:
    /// a credit lost to a full channel is a stream that stops.
    pub async fn send_or_drop(&self, message: CarrierMsg) -> bool {
        match self.target() {
            Some(_) => self.send(message).await,
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Route;
    use crate::session::CarrierMsg;
    use std::time::Duration;

    fn fin() -> CarrierMsg {
        CarrierMsg::Fin { id: 1 }
    }

    /// §7.5: a stream whose carrier went away waits for the next one instead of
    /// ending, and what it was carrying reaches that carrier.
    #[tokio::test]
    async fn a_stream_waits_for_a_carrier_and_wakes_when_one_arrives() {
        let (first, mut first_rx) = tokio::sync::mpsc::channel(4);
        let route = Route::new(1, first);
        route.unbind(1);
        drop(first_rx.try_recv());

        let sending = {
            let route = std::sync::Arc::clone(&route);
            tokio::spawn(async move { route.send(fin()).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!sending.is_finished(), "the task waits, it does not end");

        let (second, mut second_rx) = tokio::sync::mpsc::channel(4);
        route.bind(2, second);
        assert!(tokio::time::timeout(Duration::from_secs(1), sending)
            .await
            .expect("the send resumes")
            .expect("task"));
        assert!(matches!(
            second_rx.try_recv(),
            Ok(CarrierMsg::Fin { id: 1 })
        ));
    }

    /// A route closed by the session ends the task, which is how a stream the
    /// budgets gave up on releases its socket.
    #[tokio::test]
    async fn a_closed_route_tells_a_parked_task_to_stop() {
        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        let route = Route::new(1, tx);
        route.unbind(1);
        let sending = {
            let route = std::sync::Arc::clone(&route);
            tokio::spawn(async move { route.send(fin()).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        route.close();
        assert!(
            !tokio::time::timeout(Duration::from_secs(1), sending)
                .await
                .expect("woken")
                .expect("task"),
            "a closed route reports the end of the stream"
        );
    }
}
