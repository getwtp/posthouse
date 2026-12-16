//! `posthouse-wt-client`: the WebTransport client for A2's gate.
//!
//! There is no browser carrier yet — that is the next thread — so the evidence
//! that the relay serves WebTransport is a Rust client written here. It
//! transfers a deterministic payload through an echo origin over a WebTransport
//! carrier, can stall one stream's reads on purpose — or several, so a bench
//! can sweep a stall count — and can be told to offer the wrong thing so the
//! refusal path is exercised on the real wire.
//!
//! ```sh
//! posthouse-wt-client --url=https://127.0.0.1:4433 --cert-hash=a0:… --host=127.0.0.1 \
//!     --port=9000 --bytes=1048576 --streams=4 [--stall=4] [--stall=1,2] [--omit-carrier] [--version=1]
//! ```

mod carrier;
mod priority;
mod proto;
mod resume;
mod udp;

use std::time::{Duration, Instant};

use wtransport::tls::{Sha256Digest, Sha256DigestFmt};

use carrier::{Carrier, Inbound};
use proto::{Capability, Client, Offer};

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .find_map(|a| a.strip_prefix(&format!("--{name}=")).map(str::to_string))
}

fn has(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == &format!("--{name}"))
}

/// §3.5.1: a per-stream stream carries that stream's frames and no other's, so a
/// frame naming a different stream is the relay misrouting.
fn same_stream(id: u32, bytes: &[u8]) {
    let mut offset = 0usize;
    while let Some((frame, used)) =
        wtp::frame::parse_frame(&bytes[offset..], 65_536).expect("frames")
    {
        assert_eq!(
            frame.stream, id,
            "a WebTransport stream carried another WTP stream's frame"
        );
        offset += used;
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| byte.is_ascii_hexdigit())
        .collect();
    digits
        .chunks(2)
        .filter_map(|pair| {
            let hi = char::from(*pair.first()?);
            let lo = char::from(*pair.get(1)?);
            u8::from_str_radix(&format!("{hi}{lo}"), 16).ok()
        })
        .collect()
}

fn pattern() -> Vec<u8> {
    (0..proto::CHUNK)
        .map(|i| (i.wrapping_mul(131).wrapping_add(7) & 0xff) as u8)
        .collect()
}

/// §3.5's registry as the relay advertised it, in one readable line.
fn caps_text(caps: &[Capability]) -> String {
    caps.iter()
        .map(|cap| match cap.id {
            proto::CAP_CARRIER if cap.value.len() == 1 => format!("carrier={}", cap.value[0]),
            proto::CAP_CARRIER => "carrier".to_string(),
            proto::CAP_RESOLVE => "resolve".to_string(),
            proto::CAP_PRIORITY if cap.value.len() == 1 => format!("priority={}", cap.value[0]),
            proto::CAP_DATAGRAM_RELIABILITY => "datagram-reliability".to_string(),
            proto::CAP_SESSION_RESUME => "session-resume".to_string(),
            proto::CAP_STREAM_RESUME => "stream-resume".to_string(),
            id => format!("cap={id}"),
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let url = flag(&args, "url").expect("--url=https://host:port");
    let digest_text = flag(&args, "cert-hash").expect("--cert-hash=aa:bb:…");
    let digest = Sha256Digest::from_str_fmt(&digest_text, Sha256DigestFmt::DottedHex)
        .expect("--cert-hash must be the relay's printed digest");
    let host = flag(&args, "host").unwrap_or_else(|| "127.0.0.1".into());
    let port: u16 = flag(&args, "port")
        .and_then(|v| v.parse().ok())
        .expect("--port=N");
    let bytes: usize = flag(&args, "bytes")
        .and_then(|v| v.parse().ok())
        .unwrap_or(262_144);
    let streams: usize = flag(&args, "streams")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    // 1-based stream indices whose reads never start, so their writers park at
    // the relay. A comma list, because `bench/coupling-wt.mjs` sweeps a count.
    let stalled: Vec<usize> = flag(&args, "stall")
        .map(|v| {
            v.split(',')
                .filter_map(|item| item.trim().parse().ok())
                .collect()
        })
        .unwrap_or_default();
    let expect: Option<u16> = flag(&args, "expect-version").and_then(|v| v.parse().ok());
    let timeout: u64 = flag(&args, "timeout-ms")
        .and_then(|v| v.parse().ok())
        .unwrap_or(60_000);
    let version: u16 = flag(&args, "version")
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);
    // §4.1: what this client will accept back. Only a client that offers
    // datagrams advertises carrier value 4 and `datagram-reliability`.
    let client_max: u16 = flag(&args, "client-max-datagram")
        .and_then(|v| v.parse().ok())
        .unwrap_or(if has(&args, "udp") { 1200 } else { 0 });
    let udp_args = has(&args, "udp").then(|| udp::Args {
        host: host.clone(),
        port,
        tcp_port: flag(&args, "tcp-port")
            .and_then(|v| v.parse().ok())
            .unwrap_or(port),
        datagrams: flag(&args, "datagrams")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        size: flag(&args, "size")
            .and_then(|v| v.parse().ok())
            .unwrap_or(32),
        vary: has(&args, "vary"),
        flood: flag(&args, "flood")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        misuse: has(&args, "misuse"),
        tcp_probe: has(&args, "tcp-probe"),
        associations: flag(&args, "associations")
            .and_then(|v| v.parse().ok())
            .unwrap_or(1),
        wait_ms: flag(&args, "wait-ms")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
    });

    // §8.4: a carrier attaching to a session presents the token the previous
    // `HELLO` issued, and such a `HELLO` is version-2 encoded because the
    // version is already settled (§3.4).
    let session = flag(&args, "session")
        .map(|hex| unhex(&hex))
        .unwrap_or_default();
    let reattaching = !session.is_empty();
    let offer = Offer {
        version,
        carriers: if has(&args, "omit-carrier") {
            Vec::new()
        } else if client_max > 0 {
            // §3.5.1: value 4 is the datagram channel of this same connection,
            // and a client that will send datagrams says so.
            vec![
                proto::CARRIER_WEBTRANSPORT,
                proto::CARRIER_WEBTRANSPORT_DATAGRAM,
            ]
        } else {
            vec![proto::CARRIER_WEBTRANSPORT]
        },
        v2_caps: !session.is_empty(),
        session,
        max_datagram: client_max,
        // §3.5.2: this client can reconcile a stream table across carriers, so
        // it offers resumption and the session may negotiate it.
        resume: true,
    };
    let first: u32 = flag(&args, "start-id")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let mut client = Client::with_first_stream(offer, first).expect("offer");
    let mut link = Carrier::connect(&url, digest.clone(), udp_args.is_some())
        .await
        .expect("webtransport");
    client.set_carrier_datagram(link.datagram_limit().unwrap_or(0));
    if has(&args, "ignore-max") {
        client.send_oversize();
    }
    link.send(client.take()).await.expect("hello");

    let started = Instant::now();
    let deadline = started + Duration::from_millis(timeout);
    while !client.ready && client.error.is_none() {
        if Instant::now() > deadline {
            panic!("handshake timed out");
        }
        let gone = link.closure();
        tokio::pin!(gone);
        let event = tokio::select! {
            event = link.recv() => event,
            () = &mut gone => None,
        };
        match event {
            Some(Inbound::Control(bytes)) => client.on_bytes(&bytes).expect("on_bytes"),
            Some(Inbound::Stream(id, bytes)) => {
                same_stream(id, &bytes);
                client.on_bytes(&bytes).expect("on_bytes")
            }
            Some(Inbound::Datagram(bytes)) => client.on_bytes(&bytes).expect("datagram"),
            None => break,
        }
        link.send(client.take()).await.expect("handshake frames");
    }
    if let Some((code, reason)) = &client.error {
        println!("wt-client refused code={code:#06x} reason={reason}");
        link.close().await;
        return;
    }
    assert!(client.ready, "no HELLO from the relay");
    if let Some(want) = expect {
        assert_eq!(client.version, want, "negotiated version");
    }
    println!(
        "wt-client hello version={} caps={} max_datagram={}",
        client.version,
        caps_text(&client.caps),
        client.max_datagram
    );
    // §8.4: the token this carrier was issued, so a harness can attach the next
    // one and prove the chain across a real QUIC connection.
    if !client.session_token().is_empty() {
        println!("wt-client session={}", hex(client.session_token()));
    }

    // §7.1: a carrier attaching to an existing session sends RESUME as the first
    // frame after its HELLO when both sides advertised stream-resume. Until it is
    // answered, nothing else may be sent.
    if reattaching && client.caps.iter().any(|c| c.id == proto::CAP_STREAM_RESUME) {
        client.queue_resume().expect("resume");
        link.send(client.take()).await.expect("resume");
        while !client.resume_answered() && client.error.is_none() {
            if Instant::now() > deadline {
                panic!("RESUME timed out");
            }
            let gone = link.closure();
            tokio::pin!(gone);
            let event = tokio::select! {
                event = link.recv() => event,
                () = &mut gone => None,
            };
            match event {
                Some(Inbound::Control(bytes)) => client.on_bytes(&bytes).expect("on_bytes"),
                Some(Inbound::Stream(id, bytes)) => {
                    same_stream(id, &bytes);
                    client.on_bytes(&bytes).expect("on_bytes")
                }
                Some(Inbound::Datagram(bytes)) => client.on_bytes(&bytes).expect("datagram"),
                None => break,
            }
            link.send(client.take()).await.expect("resume frames");
        }
        if let Some((code, reason)) = &client.error {
            println!("wt-client refused code={code:#06x} reason={reason}");
            link.close().await;
            return;
        }
        assert!(client.resume_answered(), "RESUME was not answered");
    }

    // A6: the resumption scenario owns its carrier, because the point is that it
    // loses one and attaches another.
    if has(&args, "resume") {
        let scenario = resume::Args {
            host: host.clone(),
            port,
            bytes,
            first: flag(&args, "first")
                .and_then(|v| v.parse().ok())
                .unwrap_or(64 * 1024),
        };
        resume::run(client, link, &url, digest, scenario).await;
        return;
    }

    // A6: priorities, observed as a child that waits behind a live parent.
    if has(&args, "priority") {
        let scenario = priority::Args {
            host: host.clone(),
            port,
            parent_port: flag(&args, "parent-port")
                .and_then(|v| v.parse().ok())
                .unwrap_or(port),
        };
        priority::run(client, link, scenario).await;
        return;
    }

    // A UDP association on the same carrier: the datagram path, driven by its own
    // scenario because a UDP association has no byte stream to argue with.
    if let Some(udp_args) = udp_args {
        udp::run(client, link, udp_args, started).await;
        return;
    }

    let mut ids = Vec::new();
    for index in 0..streams {
        let id = client.open(&host, port).expect("open");
        if stalled.contains(&(index + 1)) {
            link.stall(id);
        }
        ids.push(id);
    }
    link.send(client.take()).await.expect("connects");

    let payload = pattern();
    let mut sent = vec![0usize; streams];
    let mut finished = vec![false; streams];
    let mut buf = vec![0u8; 32 * 1024];

    loop {
        if Instant::now() > deadline {
            break;
        }
        let mut progress = false;

        // Read every stream but the stalled ones. A stalled stream's own
        // WebTransport stream is never read, so its writer at the relay parks
        // and its WTP credit runs out, while its neighbours carry on.
        for (index, id) in ids.iter().enumerate() {
            let id = *id;
            if stalled.contains(&(index + 1)) {
                continue;
            }
            loop {
                let base = client.stream(id).map(|s| s.1).unwrap_or(0);
                let n = client.read(id, &mut buf);
                if n == 0 {
                    break;
                }
                let mut done = 0usize;
                while done < n {
                    let at = (base + done) % payload.len();
                    let take = (payload.len() - at).min(n - done);
                    assert_eq!(
                        &buf[done..done + take],
                        &payload[at..at + take],
                        "stream {id} differs at {}",
                        base + done
                    );
                    done += take;
                }
                progress = true;
            }
        }

        for (index, id) in ids.iter().enumerate() {
            let id = *id;
            if finished[index] {
                continue;
            }
            while sent[index] < bytes {
                let at = sent[index] % payload.len();
                let take = (payload.len() - at).min(bytes - sent[index]);
                let n = client.write(id, &payload[at..at + take]).expect("write");
                if n == 0 {
                    break;
                }
                sent[index] += n;
                progress = true;
            }
            if sent[index] >= bytes {
                client.fin(id).expect("fin");
                finished[index] = true;
            }
        }

        link.send(client.take()).await.expect("frames");

        let complete = (0..streams)
            .filter(|i| !stalled.contains(&(*i + 1)))
            .all(|i| client.stream(ids[i]).map(|s| s.1).unwrap_or(0) >= bytes);
        if complete {
            break;
        }
        if !progress {
            let gone = link.closure();
            tokio::pin!(gone);
            let event = tokio::select! {
                event = tokio::time::timeout(Duration::from_millis(200), link.recv()) => event,
                () = &mut gone => Ok(None),
            };
            match event {
                Ok(Some(Inbound::Control(bytes))) => client.on_bytes(&bytes).expect("on_bytes"),
                Ok(Some(Inbound::Stream(id, bytes))) => {
                    same_stream(id, &bytes);
                    client.on_bytes(&bytes).expect("on_bytes")
                }
                Ok(Some(Inbound::Datagram(bytes))) => client.on_bytes(&bytes).expect("datagram"),
                Ok(None) => break,
                Err(_) => {}
            }
        }
    }

    let mut report = Vec::new();
    let mut total = 0usize;
    for id in &ids {
        let Some((sent, received, _, reset)) = client.stream(*id) else {
            continue;
        };
        total += received;
        let note = match reset {
            Some(code) => format!("/reset={code:#06x}"),
            None => String::new(),
        };
        report.push(format!("{id}:{received}/{sent}{note}"));
    }
    println!(
        "wt-client ok version={} streams={} bytes={} ms={} per-stream={} stalled={}",
        client.version,
        streams,
        total,
        started.elapsed().as_millis(),
        report.join(","),
        if stalled.is_empty() {
            "none".to_string()
        } else {
            stalled
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(",")
        }
    );
    link.close().await;
}
