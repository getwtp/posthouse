# relayd — the Rust relay

The production Wayfarer relay: a native server state machine over the `wtp` wire
codec, one WebSocket carrier per connection, forwarding TCP streams for a client
that has been negotiated and pinned.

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
- **One carrier type: `ws`** (capability value `1`) over a WebSocket with
  subprotocol `wayfarer-transport`.
- **TCP streams**: `CONNECT proto = 1`, `DATA`, `FIN`, `WINDOW`, `RESET`,
  `PING`/`PONG`, `GOAWAY`, `RESOLVE`/`RESOLVED`, per-carrier and per-stream flow
  control, half-close, and the misbinding rules of draft 02 §8.3.
- **The Node relay's policy**: port allowlist, egress checks against the same
  reserved ranges, per-carrier stream limit, idle timeout, per-IP carrier cap,
  session byte quota, carrier cap per session, session grace.

Deliberately **not** here, and not advertised in any capability list:

- WebTransport/QUIC (A2), UDP associations (A3), `DATAGRAM` (A3), priorities and
  per-destination pacing (A4), session/stream resumption (A5), multipath (A5).
  Each is a later milestone. `DATAGRAM` is refused with
  `RESET`/`BLOCKED_BY_POLICY`, `CONNECT proto = 2` with
  `RESET`/`BLOCKED_BY_POLICY`, and `RESUME` with `ERROR`/`PROTOCOL_VIOLATION`.
  `session-resume` is advertised because the token chain works; `stream-resume`
  never is, because `RESUME`/`RESUMED` are unimplemented.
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
| `src/carrier/` | One carrier: handshake, frame dispatch, idle timeout. |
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
```

Flags: `--port`, `--host`, `--ports=443,80|any`, `--allow-private`,
`--max-streams`, `--idle-ms`, `--grace-ms`, `--max-conn-per-ip`, `--threads`.

## Tests and gates

```sh
cargo test                      # 20: window, address parity, negotiation, vectors
node test/parity.mjs            # the Node side of the parity table
node test/interop.mjs           # Rust↔Node, both directions
node test/soak.mjs              # 1 GiB byte-identical, 100 streams, churn
node bench/throughput.mjs       # Node vs Rust, per core
```

All of them need `(cd ../relay && npm ci)` once for the `ws` package the Node test
client uses.

Results on a Ryzen 5 5500GT (Windows 11, Node 24):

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
