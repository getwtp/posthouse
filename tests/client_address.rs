//! Who a carrier is attributed to when the relay runs behind a proxy (§0 of the
//! accounts design, `accounts-and-quotas.md`).
//!
//! Every case here runs over real carriers against a real relay, through a real
//! forwarder that adds a header the way a TLS-terminating proxy does. The
//! observable is the one the identity exists for: a session token reattaches only
//! from the address the session was created at (`session::Sessions::attach`), so
//! a token that joins is the same identity and a token that lands in a second
//! session is a different one. Counting sessions tests what the relay does with
//! the address; asserting on a private field would test the field.
//!
//! The shapes are the ones measured on the live deployment on 2026-12-18: the
//! peer is `10.60.1.2` and the header is a single `x-forwarded-for` entry.

mod support;

use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use posthouse::client::Net;
use posthouse::Config;
use support::{caps, start, Carrier};

/// A trusted proxy as a deployment writes it.
fn trusted(text: &str) -> Config {
    Config {
        trusted_proxies: vec![Net::parse(text).expect("a trust entry")],
        ..Config::default()
    }
}

/// One connection's handshake head, ending at the blank line.
async fn read_head(socket: &mut TcpStream) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match socket.read(&mut byte).await {
            Ok(1) => head.push(byte[0]),
            _ => return None,
        }
    }
    Some(head)
}

/// A forwarder that speaks for the client at the relay: it adds
/// `x-forwarded-for: <value>` to the handshake and then becomes an opaque
/// tunnel, exactly as a TLS proxy does before the WebSocket is a byte stream.
async fn proxy(upstream: SocketAddr, forwarded: Option<&'static str>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let address = listener.local_addr().expect("proxy address");
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut server) = TcpStream::connect(upstream).await else {
                    return;
                };
                let Some(head) = read_head(&mut client).await else {
                    return;
                };
                let head = String::from_utf8_lossy(&head).into_owned();
                let body = head.strip_suffix("\r\n\r\n").unwrap_or(&head);
                let mut rewritten = body.to_string();
                if let Some(value) = forwarded {
                    rewritten.push_str("\r\nx-forwarded-for: ");
                    rewritten.push_str(value);
                }
                rewritten.push_str("\r\n\r\n");
                if server.write_all(rewritten.as_bytes()).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    address
}

/// One carrier through the forwarder. The caller keeps it alive: a carrier that
/// goes away ends the session it holds, and then the next attach would be a new
/// session for a reason that has nothing to do with the address.
async fn carrier_through(upstream: SocketAddr, forwarded: Option<&'static str>) -> Carrier {
    let address = proxy(upstream, forwarded).await;
    Carrier::open(address).await
}

/// Everything a test needs to keep: the carriers holding sessions open, and the
/// token the relay last issued.
struct Client {
    carriers: Vec<Carrier>,
    token: Vec<u8>,
}

impl Client {
    /// A new session through `forwarded`.
    async fn open(upstream: SocketAddr, forwarded: Option<&'static str>) -> Self {
        let mut carrier = carrier_through(upstream, forwarded).await;
        let token = carrier.hello(&[], &caps(false)).await.session;
        assert!(!token.is_empty(), "a HELLO is answered with a token");
        Self {
            carriers: vec![carrier],
            token,
        }
    }

    /// `token` presented again through `forwarded`, answering with what the relay
    /// issued this time: the live session's own token when it joined, a fresh
    /// one when the identity did not match and a new session was made instead.
    async fn attach(&mut self, upstream: SocketAddr, forwarded: Option<&'static str>) -> Vec<u8> {
        let mut carrier = carrier_through(upstream, forwarded).await;
        let hello = carrier.hello(&self.token, &caps(false)).await;
        assert!(
            !hello.session.is_empty(),
            "a HELLO is answered with a token"
        );
        self.carriers.push(carrier);
        hello.session
    }
}

/// §0: a peer in the trust list is believed, so the address it forwarded is the
/// identity — two carriers behind the proxy with the same forwarded address are
/// one session, and a different forwarded address is a different one.
#[tokio::test]
async fn a_trusted_peer_forwards_the_identity() {
    let relay = start(trusted("127.0.0.1/32")).await;
    let mut client = Client::open(relay.addr, Some("203.0.113.9")).await;
    assert_eq!(relay.shared.sessions.len(), 1);

    client.token = client.attach(relay.addr, Some("203.0.113.9")).await;
    assert_eq!(
        relay.shared.sessions.len(),
        1,
        "the same forwarded address reattaches the session it opened"
    );

    client.token = client.attach(relay.addr, Some("203.0.113.10")).await;
    assert_eq!(
        relay.shared.sessions.len(),
        2,
        "a different forwarded address is a different identity"
    );
    assert_eq!(
        relay.shared.proxy_fallbacks(),
        0,
        "a well-formed chain is not a fallback"
    );
}

/// §0: the same header from a peer outside the trust list is not read at all.
/// Any client can send `x-forwarded-for`, so honouring it here would let a client
/// choose its own identity — and, in the design that follows, its own quota.
#[tokio::test]
async fn an_untrusted_peer_chooses_nothing() {
    // No trust list at all: the relay this deployment ran before §0.
    let relay = start(Config::default()).await;
    let mut client = Client::open(relay.addr, Some("203.0.113.9")).await;
    client.token = client.attach(relay.addr, Some("203.0.113.10")).await;
    assert_eq!(
        relay.shared.sessions.len(),
        1,
        "the peer is the identity, whatever the header says"
    );
    assert_eq!(relay.shared.proxy_fallbacks(), 0);

    // A trust list that names somebody else is the same relay for this peer: a
    // trust list is a set of peers, not a promise that a header will be read.
    let relay = start(trusted("10.60.1.2/32")).await;
    let mut client = Client::open(relay.addr, Some("203.0.113.9")).await;
    client.token = client.attach(relay.addr, Some("203.0.113.10")).await;
    assert_eq!(
        relay.shared.sessions.len(),
        1,
        "127.0.0.1 is not the named proxy"
    );
    assert_eq!(relay.shared.proxy_fallbacks(), 0);
}

/// §0: a trusted peer whose chain cannot name a client falls back to the peer and
/// is counted, rather than guessed at. The count is the point: a deployment that
/// falls back on every carrier believes it has per-client identity and does not.
#[tokio::test]
async fn a_malformed_chain_falls_back_to_the_peer_and_is_counted() {
    let relay = start(trusted("127.0.0.1/32")).await;

    // An entry that is not an address: the standard `unknown` token is refused
    // rather than read loosely, and the carrier is attributed to the peer.
    let mut client = Client::open(relay.addr, Some("unknown")).await;
    assert_eq!(relay.shared.proxy_fallbacks(), 1);

    // A trusted peer that forwards no chain at all is the same failure, and it
    // resolves to the same identity — so the token reattaches.
    client.token = client.attach(relay.addr, None).await;
    assert_eq!(
        relay.shared.sessions.len(),
        1,
        "the fallback identity is the peer's own address"
    );
    assert_eq!(relay.shared.proxy_fallbacks(), 2);

    // The fallback is not a wildcard: a well-formed chain is still its own
    // identity, so a carrier the relay could not attribute does not become
    // every client.
    client.token = client.attach(relay.addr, Some("203.0.113.9")).await;
    assert_eq!(
        relay.shared.sessions.len(),
        2,
        "a readable chain is a different identity"
    );
    assert_eq!(relay.shared.proxy_fallbacks(), 2);
}
