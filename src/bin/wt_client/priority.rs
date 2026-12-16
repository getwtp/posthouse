//! A6's WebTransport priorities cell: a child stream whose `parent` is still
//! backed up is not served ahead of it, and is served as soon as the parent is
//! gone. The parent is an origin that firehoses bytes; this client holds all
//! credit so the relay keeps the parent queued, which makes the ordering
//! observable rather than timing-dependent.

use std::time::{Duration, Instant};

use wtp::wire::connect::ConnectOpts;

use super::carrier::Carrier;
use super::proto::Client;
use super::resume::{pump_once, pump_until};

pub struct Args {
    pub host: String,
    pub port: u16,
    /// The port of an origin that writes without being asked, the parent.
    pub parent_port: u16,
}

pub async fn run(mut client: Client, mut link: Carrier, args: Args) {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(30);
    // §7.4, §9.1: hold every window so the parent cannot drain while we look.
    client.hold_credit = true;

    let parent = client
        .open_with(
            &args.host,
            args.parent_port,
            ConnectOpts {
                weight: Some(4),
                ..Default::default()
            },
        )
        .expect("parent");
    link.send(client.take()).await.expect("parent connect");
    // §3.5.1: each WTP stream has its own QUIC stream, and the relay writes the
    // parent's bytes there; without one it has nowhere to send them.
    link.open_stream(parent).await.expect("parent stream");

    // Let the relay read more than one stream window from the firehose, so the
    // parent really has bytes queued when the child arrives.
    assert!(
        pump_until(&mut client, &mut link, deadline, |c| {
            c.bytes_received(parent) >= 64 * 1024
        })
        .await,
        "the parent never backed up: received={}",
        client.bytes_received(parent)
    );

    let child = client
        .open_with(
            &args.host,
            args.port,
            ConnectOpts {
                weight: Some(16),
                parent: Some(parent),
                ..Default::default()
            },
        )
        .expect("child");
    assert_eq!(client.write(child, b"child").expect("child data"), 5);
    link.send(client.take()).await.expect("child connect");

    // Give the relay every chance to serve the child while the parent has
    // queued bytes. It must not.
    let quiet_until = Instant::now() + Duration::from_millis(400);
    while Instant::now() < quiet_until {
        if !pump_once(&mut client, &mut link, deadline).await {
            break;
        }
    }
    let blocked = client.bytes_received(child) == 0;

    // Drain the parent: as its credit is granted and its queue empties, the
    // child becomes the first stream the scheduler may serve.
    let mut parent_buf = vec![0u8; 64 * 1024];
    let mut served = false;
    while Instant::now() < deadline {
        let read = client.read(parent, &mut parent_buf);
        if read > 0 {
            client.grant(parent, read as u32);
            client.grant(0, read as u32);
        } else {
            client.grant(parent, 32 * 1024);
            client.grant(0, 32 * 1024);
        }
        if link.send(client.take()).await.is_err() {
            break;
        }
        for _ in 0..8 {
            if !pump_once(&mut client, &mut link, deadline).await {
                break;
            }
            if client.bytes_received(child) >= 5 {
                served = true;
                break;
            }
        }
        if served {
            break;
        }
    }

    let mut buf = [0u8; 8];
    let n = client.read(child, &mut buf);
    println!(
        "wt-client priority version={} blocked={} served={} child={} ms={}",
        client.version,
        blocked,
        served,
        String::from_utf8_lossy(&buf[..n]),
        started.elapsed().as_millis()
    );
    assert!(blocked, "a child was served ahead of a live parent");
    assert!(served, "the child was not served after the parent ended");
    assert_eq!(&buf[..n], b"child", "the child's echo differs");
}
