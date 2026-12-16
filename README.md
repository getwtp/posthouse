# relayd — the Rust relay

The production Wayfarer relay: a native server state machine over the `wtp` wire
codec, forwarding TCP streams for a client that has been negotiated and pinned,
over a WebSocket carrier and over a WebTransport one.

The Node relay in [`relay/`](../relay) stays the readable reference for every
frame and every vector. This crate is held to the same wire by construction: it
encodes and decodes nothing itself, and calls `wtp::frame` / `wtp::wire` for
every byte that goes on the wire. If the two ever disagree, the Node relay and
`spec/vectors.json` are right.

## Scope of this build

Serves, completely:

- **WTP v1 and WTP v2 negotiation** — `min(peer, ours)` version selection, the
  v1/v2 capability encodings chosen by the version a `HELLO` settles, `required`
  capabilities that fail closed, session-scoped capability agreement across
  carriers, and the single-use rotating session token chain (draft 02 §2, §3,
  §8).
- **Two carrier types**: `ws` (capability value `1`) over a WebSocket with
  subprotocol `wayfarer-transport`, and `webtransport` (value `3`) over HTTP/3 —
  one control stream for stream-0 frames, one stream per WTP stream for that
  stream's data and stream-scoped frames, and a writer task per stream so a
  stalled stream never becomes a stalled carrier. `carrier = 3` is advertised to
  version-2 peers only, and only when the endpoint is actually listening.
- **TCP streams**: `CONNECT proto = 1`, `DATA`, `FIN`, `WINDOW`, `RESET`,
  `PING`/`PONG`, `GOAWAY`, `RESOLVE`/`RESOLVED`, per-carrier and per-stream flow
  control, half-close, and the misbinding rules of draft 02 §8.3.
- **The Node relay's policy**: port allowlist, egress checks against the same
  reserved ranges, per-carrier stream limit, idle timeout, per-IP carrier cap,
  session byte quota, carrier cap per session, session grace.

Deliberately **not** here, and not advertised in any capability list:

- UDP associations (A3), `DATAGRAM` (A3), stream resumption (A5), and anything
  that needs a datagram. `DATAGRAM` is refused with
  `RESET`/`BLOCKED_BY_POLICY`, `CONNECT proto = 2` with
  `RESET`/`BLOCKED_BY_POLICY`, and `RESUME` with `ERROR`/`PROTOCOL_VIOLATION`.
  `session-resume` is advertised because the token chain works — including
  across carriers — while `stream-resume` never is, because `RESUME`/`RESUMED`
  are unimplemented. Carrier value `4` (`webtransport-datagrams`) is never
  advertised and `max_datagram` stays 0: `DATAGRAM` needs UDP associations, and
  A3 owns those.
- Per-destination pacing beyond the scheduler in `sched` (A4's adaptive
  controller), and resumption of any kind (A5).
- Raw TCP carriers (value `2`), which are reserved by the draft.
- Any HTTP knowledge. The relay forwards bytes and cannot read them.

## Layout

| Path | What |
|---|---|
| `src/config.rs` | Policy numbers, and the queue caps that bound memory. |
| `src/address.rs` | The egress gate, ported from `relay/src/address.mjs`. |
| `src/negotiate.rs` | Version selection, caps encoding, caps checks, session caps key. |
| `src/codec.rs` | Frame builders and message decoding, over `wtp`. |
| `src/session.rs` | Sessions, the token chain, carrier slots, the stream table. |
| `src/carrier/` | One carrier: handshake, frame dispatch, idle timeout, over either transport. |
| `src/carrier/link/` | The transport itself: `ws` (one coalesced WebSocket) and `wt` (a control stream, one stream per WTP stream, one writer per stream). |
| `src/webtransport.rs` | The QUIC/HTTP-3 endpoint, its TLS identity, and the per-IP cap it shares with the WebSocket listener. |
| `src/bin/wt_client/` | `relayd-wt-client`: a WebTransport client for the tests, beside the browser's own carrier (`browser/wt.js`). |
| `src/forward.rs` | One stream: dial, forward under both windows, end. |
| `src/window.rs` | A byte ledger with a waker — used for both windows. |
| `src/pool.rs` | Reusable frame buffers, recycled through the WebSocket sink. |
| `src/server.rs` | Listener, subprotocol-required upgrade, per-IP cap. |
| `src/bin/client.rs` | `relayd-client`: the `wtp` crate's client, for interop. |
| `test/` | Address parity table, interop, soak. |
| `bench/` | Throughput against the Node relay. |

## Dependencies

AGENTS.md rule 5 makes a new dependency on the data path a design decision. Each
one, what it buys, and what happens without it:

| Crate | Buys | Fallback if unavailable |
|---|---|---|
| `wtp` (git tag `v1.5.1`) | The wire codec, the frame constants and the v1/v2 `HELLO`/caps/CONNECT codecs — this crate reimplements none of them. | Vendor `wtp`'s `frame`/`wire` modules into this crate. That is a fork of the contract, so the alternative is worse: the relay would stop being provably the same wire. |
| `tokio` (`rt-multi-thread`, `net`, `sync`, `time`, `io-util`) | One task per carrier and one per stream over epoll/IOCP, bounded channels as the backpressure primitive, timers for idle and grace. | Thread per carrier plus thread per stream with blocking sockets: the same state machine, roughly 2 threads per stream, no epoll; viable to a few hundred streams and more memory per stream (8 MiB stacks unless tuned). |
| `tokio-tungstenite` | The WebSocket server handshake (SHA-1 accept key, subprotocol selection), RFC 6455 framing, and the `Bytes` its messages are made of — a pooled frame reaches the sink through `Bytes::from_owner` and comes back when the sink drops it. | ~150 lines of handshake plus our own framing; it is the part of a WebSocket that is easiest to get subtly wrong, which is why it is a dependency rather than code. |
| `futures-util` (`sink`) | `Sink`/`Stream` combinators used by `tokio-tungstenite`. | Comes with `tokio-tungstenite`'s API; no real alternative. |
| `getrandom` | 16-byte session tokens from the OS CSPRNG (§8.4). | `/dev/urandom` on unix, `RtlGenRandom` on Windows. If randomness fails, the relay sends no token and the next attach starts a fresh session (fail closed). |
| `wtransport` 0.7 | The WebTransport-over-HTTP/3 server: QUIC (through `quinn` 0.11), the HTTP/3 CONNECT upgrade, WebTransport stream headers and capsules, and the TLS 1.3 identity. It is the only reason there is a QUIC carrier at all — writing HTTP/3 in this crate would be a second protocol implementation, which `AGENTS.md` rule 3 forbids. | Ship the WebSocket carrier alone and keep `carrier = 3` unadvertised: the plan's own risk note says a capability that does not work stays off rather than being faked over TCP. A hand-rolled `quinn` + `h3` + `h3-webtransport` stack is the middle road, and it was rejected as three dependencies doing what one crate does, each with its own draft-version skew. |

Test-only: `serde_json`, to read `spec/vectors.json` in `tests/vectors.rs`. It is
not on the data path.

## The data path, and where the copies are

A byte read from an origin socket reaches the WebSocket as one `DATA` frame, and
the relay's job is to do nothing else with it:

| Hop | What happens | Copies |
|---|---|---|
| origin socket → read buffer | One `read` of up to `CHUNK` | kernel → user, once |
| read buffer → frame | `wtp::frame::put_frame` into a buffer from `pool` | one, into a warm block |
| stream → carrier | the frame's `Bytes` moves down a bounded channel | none |
| carrier → WebSocket sink | `Message::binary` takes the `Bytes` by ownership; tungstenite copies it into its own write buffer and drops it, returning the block to the pool | one, into a buffer that is already 128 KiB and resident |
| WebSocket sink → socket | tungstenite writes its buffer | user → kernel, once |

So the two kernel copies are the floor for a TCP-in/TCP-out relay, and the two
user copies behind them are the only framed ones. `wtp` remains the only thing
that decides what the frame bytes are: the pool decides where they are written,
never what.

## Bounded memory, as numbers

Every queue is a fixed cap; nothing grows per frame or per stream.

| What | Cap | Why that number |
|---|---|---|
| Read buffer per stream | 64 KiB (`CHUNK`) | One maximum frame. |
| Frame buffers per carrier | 64 × 64 KiB = 4 MiB (`FRAME_POOL`) | Recycled, not retained: a frame is encoded into a warm block and the sink gives it back on drop, so the steady state is bounded by what is in flight. |
| Inbound `DATA` queued per stream | 4 × 64 KiB = 256 KiB (`STREAM_QUEUE`) | Exactly one stream receive window, so a stream cannot hold more than the credit it was granted. |
| Outbound frames queued per carrier | 128 × 64 KiB = 8 MiB (`CARRIER_QUEUE`) | The sending side's buffer, drained to the WebSocket; the carrier's own send window bounds what can be in flight past it. |
| Streams per carrier | 256 by default (§11), and the client's own `max_streams` if smaller | Negotiated per carrier. |
| Carriers per session | 4 | Policy, not negotiated (§8.1). |
| Sessions | 4096, then `ERROR`/`THROTTLED` | Bounds the token table. |
| Retained stream state after a carrier loss | none | No `stream-resume` in this build: a lost carrier loses its streams, so there is no replay buffer or retained table to bound. |
| Data queued per WebTransport stream | 4 × 16 KiB frames (`STREAM_QUEUE`) | One stream's writer queue. A client that stops reading one stream fills it and the scheduler moves on; its WTP window (256 KiB) bounds the rest. |
| Stream control frames per WebTransport stream | unbounded, one per `WINDOW`/`FIN`/`RESET` | A `WINDOW` is issued at most once per half-window of arrivals and its queue drains with the writer, so this holds a handful of small frames. It is separate from the data queue on purpose: a grant must never be dropped. |
| Parked WebTransport streams per carrier | 256 (`max_streams`), a stream waiting for its `CONNECT` counts | A client that opens streams it never uses cannot cost more than this. |

Worst case per session with defaults: 256 streams × (256 KiB inbound + 64 KiB read
+ 64 KiB frame in hand) ≈ 96 MiB, plus 4 carriers × (8 MiB queued + 4 MiB pooled
frames) ≈ 144 MiB total.
That is the ceiling; the soak measured 15.6 MiB because a transfer that is
flowing never has every queue full at once.

## Policy parity with the Node relay

`relayd` ports `relay/src/address.mjs` line for line, including its reason
strings, and both sides are tested against one shared table
(`test/address-table.json`, 47 destinations covering every IPv4 special-purpose
block, IPv6 global unicast, `2001:db8::/32`, `2002::/16`, NAT64, `::ffff:` mapped
forms, the deprecated IPv4-compatible form, and unparseable input):

- `tests/address.rs` — `relayd::address::block_reason` against every row.
- `node test/parity.mjs` — `relay/src/address.mjs::blockReason` against the same rows.

Port policy, per-IP caps, idle timeouts, stream limits, the byte quota and the
refusal codes are asserted through the wire in `test/interop.mjs` rather than by
unit test, so the check is the protocol behaviour and not a private function.

## Running

```sh
cargo build --release

./target/release/relayd                       # :8081, ports 443/80, private off
./target/release/relayd --port=0 --allow-private --ports=any    # harness mode
./target/release/relayd --threads=1 --max-streams=256 --idle-ms=60000
./target/release/relayd --wt-port=4433                             # add WebTransport, self-signed
./target/release/relayd --wt-port=4433 --wt-cert=cert.pem --wt-key=key.pem
```

Flags: `--port`, `--host`, `--ports=443,80|any`, `--allow-private`,
`--max-streams`, `--idle-ms`, `--grace-ms`, `--max-conn-per-ip`, `--threads`,
`--wt-port`, `--wt-cert`, `--wt-key`. WebTransport is UDP: `--wt-port=0` picks a
free port and the line

```
relayd webtransport on 127.0.0.1:4433 cert-sha256=aa:bb:…
```

is what a client pins. Without `--wt-cert`/`--wt-key` the endpoint generates a
self-signed certificate, which is a harness convenience and not a deployment.

## Tests and gates

```sh
cargo test                      # 20: window, address parity, negotiation, vectors
node test/parity.mjs            # the Node side of the parity table
node test/interop.mjs           # Rust↔Node, both directions
node test/webtransport.mjs      # A2's gate on the wire: WebTransport transfer, refusals, a stalled stream under loss
node ../browser/test-webtransport.mjs   # the same gate from a browser (needs Chrome or Edge)
node test/soak.mjs              # 1 GiB byte-identical, 100 streams, churn
node bench/throughput.mjs       # Node vs Rust, per core
```

All of them need `(cd ../relay && npm ci)` once for the `ws` package the Node test
client uses.

Results on a Ryzen 5 5500GT (Windows 11, Node 24):

- `test/webtransport.mjs`: 5 checks — 4 streams × 256 KiB byte-identical over
  the WebTransport carrier with `carrier = 1` and `carrier = 3` advertised to a
  v2 peer and neither to a v1 peer; a WebTransport attach that omits
  `carrier = 3` refused with `ERROR`/`PROTOCOL_VIOLATION` and one that
  handshakes as version 1 refused with `ERROR`/`BLOCKED_BY_POLICY`, both leaving
  the relay serving; a session that survives a refused attach and whose token
  still attaches a WebTransport carrier that continues the session's stream id
  sequence; and 7 streams × 1 MiB completing byte-identically beside one stalled
  stream through a UDP proxy dropping 5% of datagrams both ways (≈690 datagrams
  dropped), with the stalled stream moving none of its 1 MiB back.

- `cargo test`: 20 passed — every frame in `spec/vectors.json` decodes through
  this crate's codec, the v2 `HELLO` and caps vectors round-trip, and the address
  table matches.
- `test/interop.mjs`: 8 checks — v1 and v2 clients byte-identical through the
  Rust relay (64 KiB and 200 KiB), `DATAGRAM` refused with the session alive,
  `RESUME` refused, token reattach and rotation, an unknown `required` capability
  fatal, egress and port policy refusals, and the Rust `wtp` client byte-identical
  through the Node relay (256 KiB, two streams).
- `test/soak.mjs --bytes=1073741824 --streams=100 --seconds=20`: 1 GiB
  byte-identical in 5.0 s (204 MiB/s, again through the single-threaded JS
  client), 100 concurrent streams byte-identical, session alive after 20 s of
  churn, and peak relay RSS 15.6 MiB sampled every 500 ms (the sampler is a
  process spawn on Windows, so the timed run uses `--no-rss`).
- Throughput, one stream, median of three trials, payload 256 MiB:

| Client | Node relay (`relay/src`) | Rust relay (`relayd`, 1 thread) | Ratio |
|---|---|---|---|
| Node WTP test client | 191 MiB/s | 212 MiB/s | 1.11× |
| Rust `wtp` client | 270 MiB/s | 462 MiB/s | 1.71× |

The Node client is itself the ceiling at ~200 MiB/s (both relays flatten there),
which is why the Rust client row is the honest per-core comparison: same machine,
same origin, same payload, one thread each. The remaining cost in `relayd` is the
copy chain — origin read → frame buffer → WebSocket write — plus one task hop per
burst; the next step would be a vectored write that hands the read buffer to the
WebSocket without an intermediate copy.

## Design notes

- **One task per carrier, one per stream.** The carrier task owns its WebSocket,
  reads frames, dispatches them and writes what stream tasks queue. A stream task
  owns its origin socket and both of its ledgers. Nothing is shared by lock except
  the session table, which is held only for bookkeeping, never across a send.
- **Backpressure is the channel.** A stream task sends `DATA` only after taking
  credit from both windows, so a stalled client stops the origin read rather than
  growing a queue.
- **Refusals that must not kill a session never do.** Every stream-scoped refusal
  is a `RESET` with a WTP code and a reason; only frame-level faults
  (`DATA` after `FIN`, a stream id reused, a window over its ceiling) end the
  carrier, exactly as the Node relay does.
- **The wire is `wtp`'s.** `src/codec.rs` composes frames out of `wtp::frame`; it
  does not know a byte layout of its own.
- **One transport layer, two transports.** `carrier::link` is the only code that
  knows whether a carrier is a WebSocket or a WebTransport connection. Above it,
  `carrier/mod.rs` runs one handshake, one frame dispatcher, one scheduler and
  one stream table for both.
- **The WebTransport carrier's shape** (draft 02 §3.5.1): the client's first
  bidirectional stream is the control channel and carries stream-0 frames, whose
  first bytes are the preface; every stream after it carries one WTP stream, and
  its first bytes are that stream's id as a varint. A `CONNECT` and the stream it
  belongs to travel on different QUIC streams, so either can arrive first: the
  relay parks a stream it does not know yet and adopts it when the `CONNECT`
  lands, bounded by `max_streams`.
- **A stream's frames go on its own stream**, `WINDOW` included (§8.3), which is
  what keeps one stream's loss from stalling another's. A refusal is written to
  the stream it belongs to even when the client has not opened that stream yet:
  the refusal waits and is delivered when it appears.
- **A stalled stream is a parked writer, not a blocked carrier.** Each stream's
  writer owns its `SendStream`, so QUIC flow control parks that stream alone; the
  scheduler passes it over without spending its share and serves a neighbour.
  When a writer takes a frame it raises a signal the carrier selects on, so a
  stream that becomes writable again is served without waiting for an unrelated
  frame to arrive.
- **Credit that arrives late still counts.** A stream leaves the session table as
  soon as its origin side ends, while the carrier may still hold its last bytes;
  a `WINDOW` for it is applied to the scheduler's queue entry rather than
  dropped. Without that, a transfer that outlives one stream window stalls, which
  is exactly what a 512 KiB transfer through a 256 KiB window did before this
  was fixed.
- **One `ERROR` is not lost to the close that follows it.** A QUIC
  `CONNECTION_CLOSE` abandons whatever is still buffered on a stream, so a
  carrier that fails finishes its control stream and gives it 150 ms before
  closing the connection.
