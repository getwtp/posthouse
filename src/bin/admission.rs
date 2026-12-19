//! `posthouse-admission`: the two questions an operator asks a relay about one
//! ticket, answered on the wire.
//!
//! ```text
//! posthouse-admission --url=wss://relay.example --ticket=v1.k1.…
//! hello version=2 max_streams=8 carriers=1
//!
//! posthouse-admission --url=wss://relay.example --ticket=v1.k1.…
//! error code=258 reason="account on this relay's deny list"
//! ```
//!
//! The second question is `--hold=N`: keep the admitted carrier alive with a
//! `PING` every `--every` seconds and print one line each time a `PONG` comes
//! back. That is what makes "a suspension does not cut a live session" a
//! measurement instead of a claim — the operator writes the deny file while this
//! runs and the timestamps say when each `PONG` arrived relative to it.
//!
//! Exit status: `0` admitted (or refused with an `ERROR`, which is what
//! `--expect=refused` turns into a pass), `3` the relay answered nothing this
//! client could read, `2` the command line did not parse.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;
use wtp::frame::{self, PREFACE};
use wtp::wire::caps::{Cap, Encoding, CARRIER, CARRIER_WS, SESSION_RESUME};
use wtp::wire::hello::{self, Hello};

use posthouse::codec;

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .find_map(|a| a.strip_prefix(&format!("--{name}=")).map(str::to_string))
}

fn number(args: &[String], name: &str, fallback: u64) -> u64 {
    flag(args, name)
        .map(|value| {
            value
                .parse()
                .unwrap_or_else(|_| die(&format!("--{name}={value}: expected a whole number")))
        })
        .unwrap_or(fallback)
}

fn die(message: &str) -> ! {
    eprintln!("posthouse-admission: {message}");
    std::process::exit(2)
}

fn stamp() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    format!("t={now}")
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("posthouse-admission --url=ws(s)://host:port [--ticket=TICKET] [--hold=SECONDS] [--every=SECONDS]");
        return;
    }
    let url = flag(&args, "url").unwrap_or_else(|| die("--url=ws://host:port is required"));
    let ticket = flag(&args, "ticket").unwrap_or_default();
    let hold = number(&args, "hold", 0);
    let every = number(&args, "every", 15).max(1);

    let mut request = url.as_str().into_client_request().expect("a request");
    request.headers_mut().insert(
        "sec-websocket-protocol",
        tokio_tungstenite::tungstenite::http::HeaderValue::from_static("wayfarer-transport"),
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(request)
        .await
        .unwrap_or_else(|err| {
            eprintln!("posthouse-admission: connect {url}: {err}");
            std::process::exit(3)
        });

    // §4.1: a version-2 `HELLO` with the ticket in its `token` slot and no
    // session token, which is the encoding a first carrier uses.
    let mut offer = Hello::v2(vec![
        Cap::new(CARRIER, false, &[CARRIER_WS]),
        Cap::new(SESSION_RESUME, false, &[]),
    ]);
    offer.token = ticket.as_bytes().to_vec();
    let mut message = Vec::from(PREFACE);
    message.extend_from_slice(&codec::hello(&offer, Encoding::V1).expect("encode the HELLO"));
    ws.send(Message::binary(message))
        .await
        .expect("send the HELLO");

    let answer = read(&mut ws, Duration::from_secs(10)).await;
    let Some(answer) = answer else {
        eprintln!("posthouse-admission: no answer to the HELLO within 10 s");
        std::process::exit(3);
    };
    let frames = decode(&answer).expect("decode the answer");
    let refused = frames.iter().find(|f| f.kind == frame::ERROR);
    if let Some(error) = refused {
        let code = u16::from_le_bytes([
            error.payload.first().copied().unwrap_or(0),
            error.payload.get(1).copied().unwrap_or(0),
        ]);
        let reason = String::from_utf8_lossy(error.payload.get(3..).unwrap_or_default());
        println!("{} error code={code} reason=\"{reason}\"", stamp());
        // An admission refusal is a successful proof for the caller that wanted
        // one: exit 0 and let the text be the verdict.
        return;
    }
    let Some(greeting) = frames.iter().find(|f| f.kind == frame::HELLO) else {
        eprintln!("posthouse-admission: the answer was neither HELLO nor ERROR");
        std::process::exit(3);
    };
    let version = u16::from_le_bytes([greeting.payload[0], greeting.payload[1]]);
    let hello = hello::decode(
        greeting.payload,
        if version >= 2 {
            Encoding::V2
        } else {
            Encoding::V1
        },
    )
    .expect("decode the HELLO");
    println!(
        "{} hello version={version} max_streams={} init_stream_window={} token={}",
        stamp(),
        hello.max_streams,
        hello.init_stream_window,
        if hello.session.is_empty() {
            "none"
        } else {
            "issued"
        }
    );
    if hold == 0 {
        let _ = ws.close(None).await;
        return;
    }

    // `--hold`: a `PING` is the smallest thing a carrier can say, and a `PONG`
    // back is the relay still answering this session rather than having closed
    // it. Every line carries the wall clock, so a deny-file write lands between
    // two of them in the operator's own log.
    let deadline = Instant::now() + Duration::from_secs(hold);
    let mut pings = 0u32;
    while Instant::now() < deadline {
        let mut ping = Vec::new();
        frame::put_frame(&mut ping, frame::PING, 0, 0, b"probe");
        if ws.send(Message::binary(ping)).await.is_err() {
            println!(
                "{} the relay closed this session after {pings} pings",
                stamp()
            );
            return;
        }
        pings += 1;
        let mut verdict = "no pong";
        match read(&mut ws, Duration::from_secs(10)).await {
            Some(bytes) => match decode(&bytes) {
                Ok(frames) => {
                    for frame in &frames {
                        match frame.kind {
                            frame::PONG => verdict = "pong",
                            frame::ERROR | frame::GOAWAY => {
                                println!(
                                    "{} the relay ended this session after {pings} pings",
                                    stamp()
                                );
                                return;
                            }
                            _ => {}
                        }
                    }
                }
                Err(err) => {
                    println!("{} unreadable answer: {err}", stamp());
                    return;
                }
            },
            None => verdict = "closed",
        }
        println!("{} {verdict} ping={pings}", stamp());
        if verdict == "closed" {
            return;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(every).min(left)).await;
    }
    println!("{} held for {hold}s, {pings} pings answered", stamp());
    let _ = ws.close(None).await;
}

/// The frames in one carrier message. The relay's first message carries the
/// preface, exactly as this client's first one does (§2.1), so it comes off
/// before the frames are decoded.
fn decode(bytes: &[u8]) -> Result<Vec<codec::Frame<'_>>, wtp::Error> {
    let body = if bytes.len() >= PREFACE.len() && bytes[..PREFACE.len()] == PREFACE[..] {
        &bytes[PREFACE.len()..]
    } else {
        bytes
    };
    codec::decode_message(body, 65_536)
}

/// The next binary message, or `None` when the wait or the carrier ends.
async fn read(ws: &mut Socket, within: Duration) -> Option<Vec<u8>> {
    match tokio::time::timeout(within, ws.next()).await {
        Ok(Some(Ok(Message::Binary(bytes)))) => Some(bytes.to_vec()),
        Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => None,
        Ok(Some(Ok(_))) => None,
        Err(_) => None,
    }
}
