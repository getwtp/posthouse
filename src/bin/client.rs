//! `posthouse-client`: the `wtp` crate's own client, driven over one WebSocket, used
//! by the interop test to prove the Rust relay and the Node relay agree in both
//! directions.
//!
//! It echoes a deterministic payload through whatever `--host:--port` an origin
//! listens on, checks every byte it gets back, and prints one line a harness can
//! assert on.

use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message;
use wtp::{Client, Config, ConnectOpts, StreamId};

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .find_map(|a| a.strip_prefix(&format!("--{name}=")).map(str::to_string))
}

fn payload_at(index: usize) -> u8 {
    (index.wrapping_mul(131).wrapping_add(7) & 0xff) as u8
}

/// The payload's period: `payload_at` depends on the index, and 64 KiB is the
/// largest frame the relay sends.
const CHUNK: usize = 64 * 1024;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let url = flag(&args, "url").expect("--url=ws://host:port");
    let host = flag(&args, "host").unwrap_or_else(|| "127.0.0.1".into());
    let port: u16 = flag(&args, "port")
        .and_then(|v| v.parse().ok())
        .expect("--port=N");
    let bytes: usize = flag(&args, "bytes")
        .and_then(|v| v.parse().ok())
        .unwrap_or(65536);
    let streams: usize = flag(&args, "streams")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let expect: Option<u16> = flag(&args, "expect-version").and_then(|v| v.parse().ok());
    // Pull-only: read `--bytes` from an origin that streams them, without writing.
    let read_only = args.iter().any(|a| a == "--read-only");
    // §1, §5: an account ticket to present in the `HELLO` token field. Without
    // one this client can only probe an open relay, and §5's line names the
    // account it was written for — so the probe that reads a line has to be able
    // to say whose it is.
    let ticket = flag(&args, "ticket").unwrap_or_default();

    // §3.5.1: the carrier is a WebSocket with subprotocol `wayfarer-transport`,
    // and the relay refuses an upgrade without it.
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut request = url.as_str().into_client_request().expect("request");
    request.headers_mut().insert(
        "sec-websocket-protocol",
        tokio_tungstenite::tungstenite::http::HeaderValue::from_static("wayfarer-transport"),
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(request)
        .await
        .expect("websocket connect");

    let mut client = Client::new(Config {
        token: ticket.into_bytes(),
        ..Config::default()
    });
    let hello = client.take_output();
    ws.send(Message::binary(hello)).await.expect("send hello");

    let deadline = Instant::now() + Duration::from_secs(60);
    while !client.is_ready() {
        if Instant::now() > deadline {
            panic!("handshake timed out");
        }
        if let Some(message) = next(&mut ws).await {
            client.on_bytes(&message).expect("on_bytes");
        }
        flush(&mut client, &mut ws).await;
    }
    let version = client.selected_version().unwrap_or(0);
    if let Some(want) = expect {
        assert_eq!(version, want, "negotiated version");
    }

    // The payload repeats with a 64 KiB period, so one period is the whole
    // expectation: every byte is still checked, by slice compare rather than a
    // call per byte, and the client holds no copy of the stream.
    let pattern: Vec<u8> = (0..CHUNK).map(payload_at).collect();
    let payload: &[u8] = &pattern;
    // What each stream moves, and what the check therefore runs to.
    let total = bytes;
    let mut open: Vec<(StreamId, usize, usize)> = Vec::new();
    for _ in 0..streams {
        let id = client
            .open(&host, port, ConnectOpts::default())
            .expect("open stream");
        open.push((id, 0, 0));
    }
    flush(&mut client, &mut ws).await;

    let mut written: Vec<StreamId> = Vec::new();
    let mut buf = vec![0u8; 32 * 1024];
    while !open.is_empty() {
        if Instant::now() > deadline {
            panic!("transfer timed out with {open:?}");
        }
        if let Some(message) = next(&mut ws).await {
            client.on_bytes(&message).expect("on_bytes");
        }

        for id in client.take_readable(64) {
            loop {
                match client.read(id, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let Some(entry) = open.iter_mut().find(|(sid, _, _)| *sid == id) else {
                            continue;
                        };
                        let mut done = 0;
                        while done < n {
                            let at = (entry.1 + done) % CHUNK;
                            let take = (CHUNK - at).min(n - done);
                            assert_eq!(
                                &buf[done..done + take],
                                &payload[at..at + take],
                                "bytes {id} differ at {}",
                                entry.1 + done
                            );
                            done += take;
                        }
                        entry.1 += n;
                    }
                    // A zero wire code is a local "nothing buffered yet".
                    Err(err) if err.code == 0 => break,
                    Err(err) => panic!("read {id}: {err}"),
                }
            }
        }

        for (id, _, _) in &open {
            if !read_only && !written.contains(id) {
                let mut offset = 0;
                while offset < total {
                    let at = offset % CHUNK;
                    let take = (CHUNK - at).min(total - offset);
                    offset += client.write(*id, &payload[at..at + take]).expect("write");
                }
                client.fin(*id).expect("fin");
                written.push(*id);
            }
        }

        open.retain(|(_, got, _)| *got < total);
        flush(&mut client, &mut ws).await;
    }

    println!(
        "posthouse-client ok streams={streams} bytes={} version={version} mismatches=0",
        bytes * streams
    );
    let _ = ws.close(None).await;
}

async fn next(ws: &mut Socket) -> Option<Vec<u8>> {
    match tokio::time::timeout(Duration::from_millis(250), ws.next()).await {
        Ok(Some(Ok(Message::Binary(bytes)))) => Some(bytes.to_vec()),
        Ok(Some(Ok(Message::Close(_)))) | Ok(None) => panic!("relay closed the carrier"),
        Ok(Some(Err(err))) => panic!("carrier error: {err}"),
        Ok(Some(Ok(_))) => None,
        Err(_) => None,
    }
}

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn flush(client: &mut Client, ws: &mut Socket) {
    let out = client.take_output();
    if !out.is_empty() {
        ws.send(Message::binary(out)).await.expect("send frames");
    }
}
