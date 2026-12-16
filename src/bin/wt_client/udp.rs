//! The datagram side of `posthouse-wt-client`: A3's gate, driven from the client.
//!
//! A UDP echo origin answers every datagram with itself, and this scenario proves
//! what draft 02 §5 promises about the path: boundaries survive exactly (a
//! zero-length datagram included), a datagram that does not fit is dropped
//! rather than split, a `DATA` on an association and a `DATAGRAM` on a TCP stream
//! reset that stream only, and a peer that floods its association is throttled
//! with a retry hint.
//!
//! Every line it prints is machine-readable, so `test/datagram.mjs` asserts on
//! measurements instead of on exit codes.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::carrier::{Carrier, Inbound};
use super::proto::Client;

/// What the scenario was asked for, straight from the command line.
pub struct Args {
    pub host: String,
    /// The UDP echo origin the associations are dialled to.
    pub port: u16,
    /// A TCP echo origin, for the `DATAGRAM`-on-a-TCP-stream probe: the two
    /// origins are different sockets in the gate.
    pub tcp_port: u16,
    pub datagrams: usize,
    pub size: usize,
    pub vary: bool,
    pub flood: usize,
    pub misuse: bool,
    pub tcp_probe: bool,
    pub associations: usize,
    pub wait_ms: u64,
}

pub async fn run(mut client: Client, mut link: Carrier, args: Args, started: Instant) {
    let mut first = None;
    let mut opened: Vec<u32> = Vec::new();
    for _ in 0..args.associations.max(1) {
        let Ok(id) = client.open_udp(&args.host, args.port) else {
            panic!("open_udp");
        };
        // §3.5.1: the association's own reliable channel carries its `RESET` and
        // `FIN`; the datagrams travel beside it on the datagram channel.
        if link.open_stream(id).await.is_err() {
            break;
        }
        opened.push(id);
        first.get_or_insert(id);
    }
    let id = first.expect("association");
    println!(
        "udp assoc={id} max={} carrier={}",
        client.datagram_max(id),
        link.datagram_limit().unwrap_or(0)
    );
    if link.send(client.take()).await.is_err() {
        println!("udp closed=yes phase=connect");
        return;
    }

    // A refusal (a cap, a port, no datagrams) arrives before any echo does, so
    // the first exchange is what tells the two apart.
    if !exchange(&mut client, &mut link, Duration::from_secs(2)).await {
        println!("udp closed=yes phase=open");
    }
    // Every association that was refused says so: the cap and the port policy are
    // about the association, not about the first one.
    for association_id in &opened {
        if let Some((code, reason)) = refusal(&client, *association_id) {
            println!("udp reset id={association_id} code={code:#06x} reason={reason}");
        }
    }

    // ---- echo, boundary by boundary ----
    //
    // Each datagram carries its own index in its bytes, so a payload identifies
    // itself whatever its length: a reply matches when it is the same bytes it
    // went out as, and nothing else counts. That is what "the boundary is the
    // datagram" means, with no assumption about order.
    let mut sent: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
    let mut count = 0usize;
    for index in 0..args.datagrams {
        let len = if args.vary {
            vary(index, args.size)
        } else {
            args.size
        };
        let mut payload = vec![0u8; len];
        for (at, byte) in payload.iter_mut().enumerate() {
            *byte = (index.wrapping_mul(31).wrapping_add(at) & 0xff) as u8;
        }
        *sent.entry(payload.clone()).or_default() += 1;
        count += 1;
        let _ = client.datagram(id, &payload);
        // A small pump between batches keeps the QUIC datagram buffer from
        // being the thing under test.
        if index % 16 == 15 {
            exchange(&mut client, &mut link, Duration::from_millis(20)).await;
        }
    }
    let quiet = exchange(&mut client, &mut link, Duration::from_secs(5)).await;
    if !quiet {
        println!("udp closed=yes phase=echo");
    }

    let (received, oversize) = association(&client, id);
    let mut exact = 0usize;
    let mut bad = 0usize;
    let mut zero = 0usize;
    for payload in &received {
        if payload.is_empty() {
            zero += 1;
        }
        match sent.get_mut(payload) {
            Some(left) if *left > 0 => {
                *left -= 1;
                exact += 1;
            }
            _ => bad += 1,
        }
    }
    println!(
        "udp echo sent={} recv={} exact={} bad={} zero={} oversize={}",
        count,
        received.len(),
        exact,
        bad,
        zero,
        oversize
    );

    // ---- flood: the association pays, the session does not ----
    if args.flood > 0 {
        let flood = vec![0xa5u8; args.size.clamp(1, 64)];
        for _ in 0..args.flood {
            let _ = client.datagram(id, &flood);
        }
        exchange(&mut client, &mut link, Duration::from_secs(3)).await;
        match refusal(&client, id) {
            Some((code, reason)) => println!("udp flood reset={code:#06x} reason={reason}"),
            None => println!("udp flood reset=none"),
        }
    }

    // ---- a DATA frame on an association (§6.5) ----
    if args.misuse {
        client.misuse_data(id);
        exchange(&mut client, &mut link, Duration::from_secs(2)).await;
        match refusal(&client, id) {
            Some((code, reason)) => println!("udp misuse reset={code:#06x} reason={reason}"),
            None => println!("udp misuse reset=none"),
        }
    }

    // ---- a DATAGRAM for a TCP stream (§6.5, the other way round) ----
    if args.tcp_probe {
        let tcp = client.open(&args.host, args.tcp_port).expect("open");
        if link.open_stream(tcp).await.is_ok() {
            client.misuse_datagram(tcp);
            exchange(&mut client, &mut link, Duration::from_secs(2)).await;
            match client.stream(tcp) {
                Some((_, _, _, Some(code))) => {
                    println!("udp tcp-probe stream={tcp} reset={code:#06x}")
                }
                _ => println!("udp tcp-probe stream={tcp} reset=none"),
            }
        }
    }

    // ---- the session is still there ----
    if args.wait_ms > 0 {
        exchange(&mut client, &mut link, Duration::from_millis(args.wait_ms)).await;
        match refusal(&client, id) {
            Some((code, reason)) => println!("udp idle reset={code:#06x} reason={reason}"),
            None => println!("udp idle reset=none"),
        }
    }
    let alive = probe(&mut client, &mut link, &args).await;
    println!("udp alive={}", if alive { "yes" } else { "no" });
    println!("udp done ms={}", started.elapsed().as_millis());
    link.close().await;
}

/// A fresh association on the same session, one datagram each way: the carrier
/// and the session survived whatever the association did.
async fn probe(client: &mut Client, link: &mut Carrier, args: &Args) -> bool {
    let Ok(id) = client.open_udp(&args.host, args.port) else {
        return false;
    };
    if link.open_stream(id).await.is_err() {
        return false;
    }
    for _ in 0..20 {
        // Resent every time round: on a lossy carrier one datagram proving
        // nothing is what best effort means, and this probe is not about loss.
        let _ = client.datagram(id, b"alive");
        if !exchange(client, link, Duration::from_millis(150)).await {
            return false;
        }
        let (received, _) = association(client, id);
        if received.iter().any(|payload| payload == b"alive") {
            return true;
        }
        if refusal(client, id).is_some() {
            return false;
        }
    }
    false
}

/// Sends what the client queued and reads until the carrier is quiet for one
/// read or the budget runs out. `false` when the carrier closed.
async fn exchange(client: &mut Client, link: &mut Carrier, budget: Duration) -> bool {
    if link.send(client.take()).await.is_err() {
        return false;
    }
    let deadline = Instant::now() + budget;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        let quiet = left.min(Duration::from_millis(120));
        let gone = link.closure();
        tokio::pin!(gone);
        let event = tokio::select! {
            event = tokio::time::timeout(quiet, link.recv()) => match event {
                Ok(event) => event,
                Err(_) => return true,
            },
            () = &mut gone => return false,
        };
        let accepted = match event {
            Some(Inbound::Control(bytes)) => client.on_bytes(&bytes).is_ok(),
            Some(Inbound::Stream(_, bytes)) => client.on_bytes(&bytes).is_ok(),
            Some(Inbound::Datagram(bytes)) => client.on_bytes(&bytes).is_ok(),
            None => return false,
        };
        if !accepted {
            return false;
        }
        if link.send(client.take()).await.is_err() {
            return false;
        }
    }
}

fn refusal(client: &Client, id: u32) -> Option<(u16, String)> {
    let association = client.association(id)?;
    association
        .reset
        .map(|code| (code, association.reason.clone().unwrap_or_default()))
}

fn association(client: &Client, id: u32) -> (Vec<Vec<u8>>, usize) {
    match client.association(id) {
        Some(association) => (association.payloads.clone(), association.oversize_dropped),
        None => (Vec::new(), 0),
    }
}

/// Sizes across the whole range the run asked for, a zero-length datagram
/// included — the one §5.1 says is legal and must not be dropped.
fn vary(index: usize, max: usize) -> usize {
    match index % 7 {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => max / 4,
        4 => max / 2,
        5 => max.saturating_sub(1),
        _ => max,
    }
}
