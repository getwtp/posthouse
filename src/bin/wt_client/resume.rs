//! A6's WebTransport stream-resume cell: one transfer, the carrier killed
//! mid-flight, a second carrier attached with the session token, and the
//! transfer finished byte-identically over QUIC.
//!
//! The wire is draft 02 §7 and the codec is the pinned crate's `wire::resume`,
//! so this client adds no protocol of its own: it reports the offsets it knows,
//! takes the relay's from `RESUMED`, resends from there, and checks every byte
//! that comes back against the deterministic pattern.

use std::time::{Duration, Instant};

use wtransport::tls::Sha256Digest;

use super::carrier::{Carrier, Inbound};
use super::proto::Client;

pub struct Args {
    pub host: String,
    pub port: u16,
    pub bytes: usize,
    /// Bytes to send before the carrier is killed.
    pub first: usize,
}

/// The payload, as the rest of this client generates it.
pub(crate) fn pattern(index: usize) -> u8 {
    (index.wrapping_mul(131).wrapping_add(7) & 0xff) as u8
}

fn pattern_bytes() -> Vec<u8> {
    (0..64 * 1024).map(pattern).collect()
}

/// One carrier event, if there is one, with the client's output flushed.
/// `false` means the carrier is gone or the deadline passed.
pub(crate) async fn pump_once(client: &mut Client, link: &mut Carrier, deadline: Instant) -> bool {
    if Instant::now() > deadline {
        return false;
    }
    let gone = link.closure();
    tokio::pin!(gone);
    tokio::select! {
        event = link.recv() => match event {
            Some(Inbound::Control(bytes)) => {
                client.on_bytes(&bytes).expect("control frame");
            }
            Some(Inbound::Stream(_id, bytes)) => {
                client.on_bytes(&bytes).expect("stream frame");
            }
            Some(Inbound::Datagram(_)) => {}
            None => return false,
        },
        () = &mut gone => return false,
        () = tokio::time::sleep(Duration::from_millis(10)) => {}
    }
    link.send(client.take()).await.expect("send");
    if let Some((code, reason)) = &client.error {
        panic!("the relay refused: code={code:#06x} reason={reason}");
    }
    true
}

/// Pumps until `done` or the deadline; returns whether `done` held.
pub(crate) async fn pump_until(
    client: &mut Client,
    link: &mut Carrier,
    deadline: Instant,
    mut done: impl FnMut(&Client) -> bool,
) -> bool {
    loop {
        if done(client) {
            return true;
        }
        if !pump_once(client, link, deadline).await {
            return done(client);
        }
    }
}

/// Writes up to `to` of the payload for `id`, as the windows allow.
async fn send_upto(
    client: &mut Client,
    link: &mut Carrier,
    id: u32,
    payload: &[u8],
    sent: &mut usize,
    to: usize,
) {
    while *sent < to {
        let start = *sent % payload.len();
        let want = &payload[start..];
        let n = client.write(id, want).expect("write");
        if n == 0 {
            break;
        }
        *sent += n;
        link.send(client.take()).await.expect("send");
    }
}

/// Reads every byte waiting for `id`, checking each against the pattern.
fn read_all(client: &mut Client, id: u32, got: &mut usize, buf: &mut [u8], limit: usize) {
    loop {
        let n = client.read(id, buf);
        if n == 0 {
            return;
        }
        for (at, byte) in buf.iter().take(n).enumerate() {
            assert_eq!(
                *byte,
                pattern(*got + at),
                "byte {} differs after resume",
                *got + at
            );
        }
        *got += n;
        if *got >= limit {
            return;
        }
    }
}

pub async fn run(
    mut client: Client,
    mut link: Carrier,
    url: &str,
    digest: Sha256Digest,
    args: Args,
) {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(60);
    let payload = pattern_bytes();
    let total = args.bytes.max(1);
    let first = args.first.clamp(1, total);

    let id = client.open(&args.host, args.port).expect("open");
    link.send(client.take()).await.expect("connect");

    let mut sent = 0usize;
    let mut got = 0usize;
    let mut buf = vec![0u8; 32 * 1024];
    while sent < first || got < first {
        send_upto(&mut client, &mut link, id, &payload, &mut sent, first).await;
        read_all(&mut client, id, &mut got, &mut buf, first);
        link.send(client.take()).await.expect("grants");
        if sent >= first && got >= first {
            break;
        }
        assert!(
            pump_once(&mut client, &mut link, deadline).await,
            "carrier died before the split: sent={sent} got={got}"
        );
    }

    // §7.5: the carrier goes away with the stream pinned to it.
    let token = client.session_token().to_vec();
    assert_eq!(token.len(), 16, "the relay issues a 16-byte session token");
    link.close().await;

    let mut link = Carrier::connect(url, digest, false)
        .await
        .expect("reattach");
    // §8.4: the version is settled, so this HELLO writes version-2 caps.
    client.reattach(&token).expect("hello");
    link.send(client.take()).await.expect("hello");
    assert!(
        pump_until(&mut client, &mut link, deadline, |c| c.ready).await,
        "the reattached carrier did not answer HELLO"
    );
    assert_eq!(client.version, 2, "the session is still version 2");

    // §7.1: RESUME is the first frame after HELLO.
    client.queue_resume().expect("resume");
    let frames = client.take();
    link.send(frames).await.expect("resume");
    assert!(
        pump_until(&mut client, &mut link, deadline, |c| c
            .resume_from(id)
            .is_some())
        .await,
        "RESUME was not answered for stream {id}"
    );
    let from = client.resume_from(id).expect("answered") as usize;
    assert!(
        from <= sent,
        "the relay received more than was sent: {from} > {sent}"
    );

    // §7.4: only bytes at or above the relay's offset go out again, then new
    // bytes continue the stream.
    let replayed = sent.saturating_sub(from);
    let mut resent = from;
    while resent < sent {
        let start = resent % payload.len();
        let n = client.write(id, &payload[start..]).expect("resend");
        if n == 0 {
            assert!(
                pump_once(&mut client, &mut link, deadline).await,
                "stalled while retransmitting"
            );
            continue;
        }
        resent += n;
        link.send(client.take()).await.expect("resend");
    }
    assert_eq!(
        resent, sent,
        "the retransmission ended at the old sent offset"
    );

    while sent < total || got < total {
        send_upto(&mut client, &mut link, id, &payload, &mut sent, total).await;
        read_all(&mut client, id, &mut got, &mut buf, total);
        link.send(client.take()).await.expect("grants");
        if sent >= total && got >= total {
            break;
        }
        assert!(
            pump_once(&mut client, &mut link, deadline).await,
            "stalled at sent={sent} got={got} of {total}"
        );
    }

    println!(
        "wt-client resume version={} bytes={} sent={} replay={} ms={}",
        client.version,
        got,
        sent,
        replayed,
        started.elapsed().as_millis()
    );
    assert_eq!(got, total, "every byte arrived exactly once");
    assert_eq!(sent, total, "every byte was sent exactly once");
}
