# posthouse — the Rust relay

The production Wayfarer relay: a native server state machine over the `wtp` wire
codec, forwarding TCP streams for a client that has been negotiated and pinned,
over a WebSocket carrier and over a WebTransport one.

The Node relay in [getwtp/wayfarer's `relay/`](https://github.com/getwtp/wayfarer/tree/main/relay)
stays the readable reference for every frame and every vector. This crate is held
to the same wire by construction: it encodes and decodes nothing itself, and
calls `wtp::frame` / `wtp::wire` for every byte that goes on the wire. If the two
ever disagree, the Node relay and `spec/vectors.json` are right.

This repository is the deployable service and nothing else. The contract —
`spec/vectors.json`, `docs/protocol/`, the Node reference relay and the interop
matrix — is [getwtp/wayfarer](https://github.com/getwtp/wayfarer), and the wire
arrives here as the `wtp` crate at a tag, never as a path.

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
- **UDP associations** (A3, draft 02 §6): `CONNECT proto = 2` opens one
  connected UDP socket to `host:port` after the same port and egress checks a TCP
  dial gets, `DATAGRAM` frames carry one datagram each with no fragmentation,
  retransmission, ordering or `WINDOW` accounting, and the association ends with
  `FIN`, `RESET` or the idle timeout. Datagrams exist only on the WebTransport
  carrier: `carrier = 4`, `datagram-reliability` and a non-zero `max_datagram`
  are advertised only where a datagram channel really exists.
- **The Node relay's policy**: port allowlist, egress checks against the same
  reserved ranges, per-carrier stream limit, idle timeout, per-IP carrier cap,
  session byte quota, carrier cap per session, session grace and the retained
  table that makes that grace window worth having — and, for UDP, its
  own port allowlist, the association cap, per-association and per-session rates,
  an outbound rate, and the association idle timeout.
- **Stream resumption** (A5's second half), behind its own capability: on a
  session where both sides advertise `stream-resume`, a carrier that dies
  mid-transfer does not take its streams with it. Each stream keeps its received
  and sent offsets, a bounded replay buffer of the bytes the client has not
  confirmed, and its `FIN`/`RESET` state; `RESUME` reconciles the two tables
  before either side retransmits, `RESUMED` names the survivors and their
  offsets, and a stream absent from it is reset by the client. A carrier still
  alive when a token is used is fenced: it is closed — never `GOAWAY`, whose
  implicit reset would kill the streams that just moved — and the resumed
  streams move only after it has answered. Bytes below the offset the client
  reports are never re-sent; an offset it cannot have (`> sent`) is
  `PROTOCOL_VIOLATION` on that stream, and one whose bytes are gone is `INTERNAL`.
- **Session resumption**, the other half of A5: a `HELLO` response
  issues a rotating single-use token, `session-resume` is advertised when
  `session_resume` is on (it can be turned off, and then neither the capability
  nor a token is sent), and a session keeps its identity, its quota counters, its
  id space and a bounded table of the streams that were pinned to the carrier it
  lost. A token that is invalid, expired, replayed or presented from another
  address grants none of that: the `HELLO` is answered normally and a fresh
  session starts, with no reason given. The retained table is bounded by
  `retained_streams` and a byte cap sized by the negotiated windows, and the
  oldest stream goes first when either is reached.
- On a **WebSocket** carrier, `DATAGRAM` and `CONNECT proto = 2` are refused with
  `RESET`/`BLOCKED_BY_POLICY` and the session survives — there is no datagram
  channel on a transport that retransmits everything (§5.3). Carrier value `4`
  (`webtransport-datagrams`) is advertised with `carrier = 3` when the endpoint
  serves datagrams, and `datagram-reliability` rides only on the carrier that
  really carries them.

Deliberately **not** here, and not advertised in any capability list:

- Per-destination pacing beyond the scheduler in `sched` (A4's adaptive
  controller).
- Raw TCP carriers (value `2`), which are reserved by the draft.
- Any HTTP knowledge. The relay forwards bytes and cannot read them.

## Layout

| Path | What |
|---|---|
| `src/config.rs` | Policy numbers, and the queue caps that bound memory. |
| `src/address.rs` | The egress gate, ported from `relay/src/address.mjs`. |
| `src/policy.rs` | The policy card: its JSON and HTML, the `--policy-file` declaration, and its own listener. |
| `src/negotiate.rs` | Version selection, caps encoding, caps checks, session caps key. |
| `src/codec.rs` | Frame builders and message decoding, over `wtp`. |
| `src/session.rs` | Sessions, the token chain, carrier slots, the stream table, retained streams. |
| `src/retain.rs` | The retained-stream table and §8.4's count and byte budgets. |
| `src/replay.rs` | Per-stream offsets and the bytes a resume may have to send again. |
| `src/route.rs` | Where a stream's news goes, and where it waits between carriers. |
| `src/carrier/resume.rs` | The `RESUME`/`RESUMED` handshake and fencing. |
| `src/udp.rs` | One UDP association: a connected socket, both directions, the idle timeout. |
| `src/rate.rs` | The datagram token bucket — the only bound on a stream with no window. |
| `src/carrier/` | One carrier: handshake, frame dispatch, idle timeout, over either transport. |
| `src/carrier/link/` | The transport itself: `ws` (one coalesced WebSocket) and `wt` (a control stream, one stream per WTP stream, one writer per stream). |
| `src/webtransport.rs` | The QUIC/HTTP-3 endpoint, its TLS identity, and the per-IP cap it shares with the WebSocket listener. |
| `src/bin/wt_client/` | `posthouse-wt-client`: a WebTransport client for the tests, beside the browser's own carrier (`browser/wt.js`). It also drives A6's `RESUME` and priorities cells over QUIC (`--resume`, `--priority`). |
| `src/forward.rs` | One stream: dial, forward under both windows, end. |
| `src/window.rs` | A byte ledger with a waker — used for both windows. |
| `src/pool.rs` | Reusable frame buffers, recycled through the WebSocket sink. |
| `src/server.rs` | Listener, subprotocol-required upgrade, per-IP cap. |
| `src/bin/client.rs` | `posthouse-client`: the `wtp` crate's client, for interop. |
| `test/` | Interop against the reference relay, the carrier gates, soak. |
| `bench/` | Carrier coupling on the WebTransport carrier. |

## Dependencies

AGENTS.md rule 5 makes a new dependency on the data path a design decision. Each
one, what it buys, and what happens without it:

| Crate | Buys | Fallback if unavailable |
|---|---|---|
| `wtp` (git tag `v1.10.1`) | The wire codec, the frame constants and the v1/v2 `HELLO`/caps/CONNECT codecs — this crate reimplements none of them. | Vendor `wtp`'s `frame`/`wire` modules into this crate. That is a fork of the contract, so the alternative is worse: the relay would stop being provably the same wire. |
| `tokio` (`rt-multi-thread`, `net`, `sync`, `time`, `io-util`) | One task per carrier and one per stream over epoll/IOCP, bounded channels as the backpressure primitive, timers for idle and grace. | Thread per carrier plus thread per stream with blocking sockets: the same state machine, roughly 2 threads per stream, no epoll; viable to a few hundred streams and more memory per stream (8 MiB stacks unless tuned). |
| `tokio-tungstenite` | The WebSocket server handshake (SHA-1 accept key, subprotocol selection), RFC 6455 framing, and the `Bytes` its messages are made of — a pooled frame reaches the sink through `Bytes::from_owner` and comes back when the sink drops it. | ~150 lines of handshake plus our own framing; it is the part of a WebSocket that is easiest to get subtly wrong, which is why it is a dependency rather than code. |
| `futures-util` (`sink`) | `Sink`/`Stream` combinators used by `tokio-tungstenite`. | Comes with `tokio-tungstenite`'s API; no real alternative. |
| `getrandom` | 16-byte session tokens from the OS CSPRNG (§8.4). | `/dev/urandom` on unix, `RtlGenRandom` on Windows. If randomness fails, the relay sends no token and the next attach starts a fresh session (fail closed). |
| `wtransport` 0.7 | The WebTransport-over-HTTP/3 server: QUIC (through `quinn` 0.11), the HTTP/3 CONNECT upgrade, WebTransport stream headers and capsules, and the TLS 1.3 identity. It is the only reason there is a QUIC carrier at all — writing HTTP/3 in this crate would be a second protocol implementation, which `AGENTS.md` rule 3 forbids. | Ship the WebSocket carrier alone and keep `carrier = 3` unadvertised: the plan's own risk note says a capability that does not work stays off rather than being faked over TCP. A hand-rolled `quinn` + `h3` + `h3-webtransport` stack is the middle road, and it was rejected as three dependencies doing what one crate does, each with its own draft-version skew. |

| `hmac` 0.13 + `sha2` 0.11 | The account ticket's signature (accounts-and-quotas.md §1): HMAC-SHA256 over the fields before the signature, checked once per carrier in admission. `sha2` is already in the graph — `wtransport` links it for its certificate hashing — so the only new crate is `hmac`, which is the MAC construction `wtls` also uses. | The front verifies instead of the relay, which puts another service on the admission path and turns a relay that cannot reach it into an outage; or a hand-written HMAC, which is 40 lines of constant-time code that nobody should write twice. A keyed hash that is not this one would not be the format the front mints. |

`serde_json` is on the policy card's path, not the data path: it serialises the
card and parses `--policy-file`. It was already a dev-dependency (the vectors
suite reads `spec/vectors.json`), so the tree grows no new crate; every byte the
relay forwards still moves without touching it.

`wtp`'s `carrier` capability is one registry entry per value, on both sides:
this relay advertises `carrier` three times — `1`, `3`, and (v2 only) `4` — and
reads a client's offer the same way. A datagram-capable client built on
`v1.7.0` packed all three values into one entry instead, which §3.5 forbids and
this relay reads as no carrier at all, so `bench/profile`'s WebTransport client
carried a `repeated_carrier_caps` rewrite that split that one entry before
`HELLO` went out. `v1.8.0` writes the split offer itself, so the rewrite is
deleted: the generator sends the crate's bytes verbatim and the relay accepts
the attach.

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
| One inbound WebSocket message | `max(32 × max_frame, 1 MiB)` = 2 MiB at the defaults (`Config::ws_message_limit`) | §2 lets a message carry any number of frames and asks senders to coalesce, so the transport's bound cannot be one frame's worth; 32 frames is the reference relay's multiple (`relay/src/relay.mjs`), and it leaves room for a window of `DATA` plus the control frames that ride with it. Set explicitly on the upgrade, because the library's own default is 64 MiB — 64 MiB that a peer could make the process hold per carrier before one frame was decoded. |
| Outbound `DATA` queued per stream | 4 × 64 KiB = 256 KiB (`QUEUE_BYTES`) | One stream receive window, which is the most a sender may have outstanding for a stream without credit; a queue larger than that would be memory the protocol never asks the relay to hold. Charged when the stream task hands the bytes to a carrier and released when a carrier takes them out of its queue, so the carrier's channel — up to `CARRIER_QUEUE` messages no carrier has looked at yet — is inside this number and not on top of it (posthouse#39). A session's four carriers bound their streams separately, and with stream resumption on these bytes are inside the per-session retention row below as well. |
| Outbound frames queued per carrier | 128 × 64 KiB = 8 MiB (`CARRIER_QUEUE`) | The sending side's buffer, drained to the WebSocket; the carrier's own send window bounds what can be in flight past it. |
| Streams per carrier | 256 by default (§11), and the client's own `max_streams` if smaller | Negotiated per carrier. |
| Carriers per session | 4 | Policy, not negotiated (§8.1). |
| Sessions | 4096, then `ERROR`/`THROTTLED` | Bounds the token table. |
| Unconfirmed bytes per carrier | the carrier's session window: 8 MiB at the default, raised by the client's stream-0 `WINDOW`, never past 2^31−1 (`ERROR`/`FLOW_CONTROL_ERROR`), charged for every `DATA` byte as it is written | What one carrier may have in flight to the client. It bounds the wire, not what the session keeps: bytes read from an origin are held for a resume whether or not the carrier's window has room to send them, so the number that bounds what a peer can make the relay retain is the per-session row below. The ceiling is draft 02 §9.3's, and it is enforced on every stream, not only on stream 0, since posthouse#28. |
| Retained streams after a carrier loss | 64 streams and 8 MiB per session (`retained_streams`, `retained_bytes`, the latter clamped to `max_streams × init_stream_window`) | §8.4's budgets. A stream kept for a resume is a record plus its replay buffer; a session over either budget gives up its oldest streams, so what is held for a carrier's grace window can never grow past 8 MiB however much was in flight — and it is inside the session's retention cap as well. |
| Retained bytes per session | 96 MiB (`Config::session_retained_cap`, `SESSION_RETAINED_CAP`) across every stream the session serves, live and waiting for a resume together | This is the bound on what a peer's grant can make the relay retain. It is enforced on the bytes and not on the grant: a client may legitimately grant up to 2^31−1 on a stream window, and the relay holds what the origin delivers until the client confirms it, so a cap a single grant can push through would not be a cap. Every byte reserved for a replay buffer is charged here before it is held and released when the client confirms it or the stream goes away. At the cap the stream holding the most bytes is ended with `RESET`/`INTERNAL` naming the cap and its bytes are freed; the session and its other streams keep serving. One stream can reach this number and not pass it. |
| Replay buffer per stream | the bytes read from the origin and not yet confirmed by the client's `WINDOW`: at most the credit that stream has been granted — its negotiated window, raised by `WINDOW`, never past 2^31−1 — plus what the stream's queue and the carrier's channel hold, and never more than the session's remaining retention (the row above) | A sender cannot exceed the credit it was granted, so the buffer is bounded by negotiation rather than by a policy number of its own (§7.4, §9.4). A client that grants credit as it consumes, which is what §7 asks, keeps this at one stream window (256 KiB); one that grants the whole 2^31−1 up front is given that credit and the relay holds every byte the origin delivers until the client confirms it — until the session's 96 MiB, which is what bounds this relay's memory whatever the grant. The ceiling is what makes the credit a number: draft 01 §7 resets a stream whose window would pass 2^31−1, and draft 02 §9.3 gives the session window the same ceiling. |
| Data queued per WebTransport stream | 4 × 16 KiB frames (`STREAM_QUEUE`) | One stream's writer queue. A client that stops reading one stream fills it and the scheduler moves on; its WTP window (256 KiB) bounds the rest. |
| Stream control frames per WebTransport stream | unbounded, one per `WINDOW`/`FIN`/`RESET` | A `WINDOW` is issued at most once per half-window of arrivals and its queue drains with the writer, so this holds a handful of small frames. It is separate from the data queue on purpose: a grant must never be dropped. |
| Parked WebTransport streams per carrier | 256 (`max_streams`), a stream waiting for its `CONNECT` counts | A client that opens streams it never uses cannot cost more than this. |
| A closed WebTransport carrier | 2 × `CLOSE_GRACE` = 300 ms, then the `Conn` and everything it holds are dropped | The control stream's `FIN` is bounded rather than awaited: see below. |

Worst case per session with defaults: 256 streams × (256 KiB inbound + 64 KiB read
+ 64 KiB frame in hand) ≈ 96 MiB, plus 4 carriers × (8 MiB queued + 4 MiB pooled
frames) ≈ 144 MiB total. That figure counts a client that grants one stream
window and confirms as it consumes. The hard bound on what *any* peer can make
the relay retain for a resume is the per-session row above — 96 MiB of bytes the
client has not confirmed, test-sized at the wire in `tests/retention_cap.rs` — not
the protocol's 2^31−1 window ceiling. The ceiling is conformance: a client may
legitimately grant it, and a 1 GiB grant reaches the 96 MiB cap and is ended there
rather than the session growing to the grant. The soak measured 15.6 MiB on the
Windows device below and 13.6 MiB on the CI bench host, because a transfer that is
flowing never has every queue full at once. The Node reference's own process
peaked at 114.0 MiB on the same CI run.

### Retention after a carrier closes is per carrier, not per session

The numbers above bound what a *live* carrier holds. What a closed one holds was
not bounded by any of them: a carrier is released only when its `Conn` drops, and
that happens after the transport closes, so the replay ledgers, the frame pool,
the per-stream readers and the QUIC connection stayed resident inside the
carrier's own teardown. This was measured in [wayfarer#92](https://github.com/getwtp/wayfarer/issues/92)
and the figure to expect was the negotiated **idle timeout** — 30 s against a
client that sets none, 120 s against one that advertises the relay's own value —
because the teardown waited for the peer to acknowledge the control stream's
`FIN`, and a peer that had vanished never would. The per-address carrier permit
was held for the same window, so at the default `max_connections_per_ip = 32` a
churn loop was refused on its 33rd round.

The teardown is now bounded: the `FIN` gets `CLOSE_GRACE` (150 ms) and the drain
behind it gets the same, so a closed carrier is gone within 300 ms whatever the
peer does, and a peer that *does* acknowledge still pays only what it always did.
The WebSocket carrier needs none of this — its close is a socket write and it
resolves on EOF or RST. Reachable memory therefore scales with live carriers and
with `max_connections_per_ip`, not with `idle_timeout`.

## Carrier defaults (A6, frozen 2026-12-16)

- **Binding is pinned.** A stream lives on the carrier that carried its
  `CONNECT`, for life; the relay never moves it outside `RESUME`/`RESUMED`.
  Capacity comes from the client attaching a second carrier, not from a relay
  rebalancing streams (draft 02 §16.1).
- **WebTransport always uses one QUIC stream per WTP stream**, with one writer
  per stream. There is no shared-stream mode (draft 02 §16.2).
- **One carrier is the default for a session**; the relay keeps and caps more
  only when a client attaches them (4 by default).

Both defaults are from measurement, not preference. With 64 streams × 256 KiB at
1% loss and one stream stalled, the stall cost the other 63 nothing measurable —
the stalled and unstalled trial ranges overlap completely on both relays and the
sign of the difference is not stable across runs, so no percentage is quoted
here — while a second carrier halved the time (1.94× and 2.00×), and the
stalled-stream-alone control finished at the one-carrier time. On
WebTransport, 32 streams × 256 KiB through 5% datagram loss completed in 2.19 s
with no stall and 2.15 s with one stream stalled (−2.0%, inside the trial range)
on the CI bench host, every moving stream byte-exact.

**A stalled stream costs no measurable relay memory either.** `bench/coupling-wt.mjs`
starts a `posthouse` per trial and reads that one process's own peak, because a
process's `PeakWorkingSet64` is a lifetime peak: read off a relay that outlives
its rows, it is the sum of those rows. Device run (DESKTOP-OKF8SI2, Windows 11,
Node 24), 32 streams × 256 KiB at 5% datagram loss, 3 trials per row, every
moving stream byte-exact: 24.7–25.7 MiB of working set for 0, 1, 2, 4, 8 and 16
stalled streams of 32, over an idle relay's 8–9.5 MiB. Trust the CI bench host
for throughput and the device rows for the shape of the memory: a Windows
working set and a Linux `/proc` reading are different instruments, not the same
number. The "about 30 MiB per stalled stream"
this section first carried (32.2 MiB against 61.8 MiB) was the bench and not the
relay (`wayfarer#87`).

**One open question, which is not about stalls.** Reusing one relay for
back-to-back 32-stream runs ratchets its working set ~9.5 MiB per run — identical
with 0 or 1 stalled streams, still climbing at 15 runs (151.7 MiB), released to
11.5 MiB within ~20 s of idling. Whether that is relay state held past carrier
close or the host heap keeping freed pages is unmeasured; it is a relay-lifetime
memory question (`wayfarer#92`), not a stall cost. Raw numbers and method:
[getwtp/wayfarer's `bench/README.md`](https://github.com/getwtp/wayfarer/blob/main/bench/README.md),
"Carrier coupling on both relays".

## Policy parity with the Node relay

`posthouse` ports `relay/src/address.mjs` line for line, including its reason
strings. The shared table is the contract's — 47 destinations covering every IPv4
special-purpose block, IPv6 global unicast, `2001:db8::/32`, `2002::/16`, NAT64,
`::ffff:` mapped forms, the deprecated IPv4-compatible form, and unparseable
input — and it lives at `relay/test/address-table.json` in getwtp/wayfarer. This
repository vendors it as `tests/address-table.json`:

- `tests/address.rs` — `posthouse::address::block_reason` against every row here.
- `relay/test/address.test.mjs` in getwtp/wayfarer — `blockReason` against the
  same rows.
- getwtp/wayfarer's `vectors-parity` job diffs the two copies, the same way it
  diffs the wire vectors against the pinned `wtp` crate.

Port policy, per-IP caps, idle timeouts, stream limits, the byte quota and the
refusal codes are asserted through the wire in `test/interop.mjs` rather than by
unit test, so the check is the protocol behaviour and not a private function.

The **destination-name policy** is in both relays too (draft 02 §6.3, §13):
`src/host.rs` here and `relay/src/hosts.mjs` there, rule for rule — suffix on a
label boundary, case folded, one trailing dot, `*.example.com` for subdomains
only, deny wins, and an empty allowlist meaning today's relay. It is judged at
`CONNECT`, on the name as asked and before anything is resolved, so an `ip`
option cannot carry a stream to a name the policy refused. `test/interop.mjs`
holds the cell that asks both relays the same three `CONNECT`s and compares their
answers, but it does not run against the pinned reference relay: that release
predates §13, so the cell skips and names the pin rather than passing quietly.
Until then the policy is proven through the wire on this relay's own listener,
not by cross-relay agreement.

## Running

```sh
cargo build --release

./target/release/posthouse                       # :8081, ports 443/80, private off
./target/release/posthouse --port=0 --allow-private --ports=any    # harness mode
./target/release/posthouse --threads=1 --max-streams=256 --idle-ms=60000
./target/release/posthouse --wt-port=4433                             # add WebTransport, self-signed
./target/release/posthouse --wt-port=4433 --wt-cert=cert.pem --wt-key=key.pem
```

Flags: `--port`, `--host`, `--ports=443,80|any`, `--allow-private`,
`--allow-hosts=a.example,b.example|any`, `--allow-hosts-file=FILE`,
`--deny-hosts=LIST`, `--deny-hosts-file=FILE`, `--max-streams`, `--idle-ms`,
`--grace-ms`, `--max-conn-per-ip`, `--threads`, `--wt-port`, `--wt-cert`,
`--wt-key`, `--trusted-proxy=ADDR[/BITS]` (repeatable), `--ticket-key=KID:FILE`
(repeatable), `--deny-file=FILE`, `--session-byte-limit=BYTES`, `--usage-url=URL`, `--policy-port`,
`--policy-host`, `--policy-file`, `--log-destinations=on|off`, `--log-usage`,
`--usage-log-dir=DIR`. `--help` prints
the list and exits 0. A list file
is one entry per line, commas allowed, `#` starts a comment; an entry this build
cannot read stops the relay (exit 2) rather than starting it with a list other
than the one asked for. WebTransport is UDP:
`--wt-port=0` picks a free port and the line

```
posthouse webtransport on 127.0.0.1:4433 cert-sha256=aa:bb:…
```

is what a client pins. Without `--wt-cert`/`--wt-key` the endpoint generates a
self-signed certificate, which is a harness convenience and not a deployment.
`--wt-cert` and `--wt-key` are one certificate: one without the other, or either
without `--wt-port`, stops the relay rather than being ignored.

### The command line is checked before anything binds

An argument this build does not understand is **not ignored**: it prints the
usage on stderr and exits 2, because `--allow-host` for `--allow-hosts` is not a
relay with a slightly wrong list, it is an open proxy that looks configured, and
`--polciy-port` is a deployment that publishes nothing while the operator
believes it publishes a card. The same holds for a value that does not parse
(exit 2, naming the flag), a value on a flag that takes none, a repeated flag, a
bare argument, and two sources for one list (`--allow-hosts` with
`--allow-hosts-file`, or `--deny-hosts` with `--deny-hosts-file`), which is a
mistake rather than a union.

`tests/cli.rs` proves each refusal by launching the binary and reading its exit
code and stderr — the defect was that a real process started — and holds one
real command line to the startup line below.

## Running a public endpoint

The relay is a dialer, not a web server: it speaks WebSocket (and, with
`--wt-port`, WebTransport over UDP), forwards TCP streams, and serves no HTTP. A
public deployment is the binary plus a policy:

```sh
./target/release/posthouse   --host=0.0.0.0 --port=443 --ports=443,80   --allow-hosts=app.example,assets.example,docs.example   --threads=4 --max-streams=256 --max-conn-per-ip=16   --wt-port=4433 --wt-cert=/etc/posthouse/cert.pem --wt-key=/etc/posthouse/key.pem
```

The `--allow-hosts` line is the one that answers "what stops a stranger doing
something illegal through my endpoint": the relay refuses every destination it
was not asked to serve, at `CONNECT`, before a resolver or a socket is touched.
See **Host policy** below for the matching rules.

- **Never pass `--allow-private` publicly.** It disables the egress gate that
  keeps a peer out of loopback, link-local and the reserved ranges; it exists so
  the tests can dial an origin on 127.0.0.1.
- **Never pass `--ports=any` publicly.** It removes the destination port
  allowlist; name the ports you mean (`--ports=443,80`).
- **Run with `--allow-hosts`.** A relay deployed to serve the public names the
  origins it serves; every other destination is refused. With no allowlist the
  relay carries **any public host on an allowed port**, which is an open proxy:
  that is what a demo runs, and the startup line says so in those words instead
  of leaving it to be inferred.
- **WebTransport needs a certificate a client can pin** through `--wt-cert` and
  `--wt-key`. The self-signed certificate generated when they are absent is a
  harness convenience: its sha-256 is printed for pinning, not for deployment.
- The binary prints one line per listener at startup (`posthouse listening on
  ...`, `posthouse webtransport on ... cert-sha256=...`), one line stating which
  host policy it took, and one line on stderr for each destination a host policy
  refused: the name as asked (escaped and capped, so a peer cannot forge a log
  line), the port, and the list that refused it. The relay records destinations,
  never content. There is deliberately no metrics endpoint and no admin API; the
  only file it reads is the policy declaration below, so what is running is the
  command line with that one block beside it.
- Run it under a supervisor that restarts it. A restart ends every session;
  session tokens do not survive the process and a client starts again with a
  fresh `HELLO`.

What it is not: not the reference implementation, not an HTTP proxy (it cannot
read what it forwards), not a TLS terminator, and it has no accounts, no
authentication and no rate limiting beyond the policy numbers in `src/config.rs`.

### Behind a proxy: `--trusted-proxy`

A TLS-terminating proxy in front of the relay makes every internet client arrive
from the proxy's address. The relay's only identity is the address a carrier is
attributed to, so without this flag that identity is the proxy: one session
bucket, one carrier bucket, and one address for every visitor. `--trusted-proxy`
names the peers whose forwarded address is believed:

```sh
./target/release/posthouse --host=0.0.0.0 --port=8787 \
    --trusted-proxy=10.60.1.2 --allow-hosts-file=/etc/posthouse/hosts.txt
```

- The client address is derived **only** when the immediate peer is in the list.
  A header from any other peer is not read at all: a client that can choose its
  own address can choose its own limits, so an untrusted peer's request is
  attributed to the peer and nothing else happens.
- The header is `x-forwarded-for`, and the address taken is the rightmost entry
  that is not itself a trusted hop. `cf-connecting-ip` and `x-real-ip` are never
  read: on the deployment this was measured against (2026-12-18, Caddy in front)
  they arrive only as text the client sent, copied through verbatim.
- A trusted peer whose chain names no client — absent, empty, unparseable, or
  nothing but trusted hops — **fails closed** to the peer's own address and is
  counted, one stderr line per occurrence:
  `posthouse: trusted proxy 10.60.1.2 forwarded no address this relay can read; attributing the carrier to the peer (fallbacks=1)`.
  A deployment that falls back on every carrier believes it has per-client
  identity and does not, so the number is printed rather than inferred.
- A trust entry that is not an address (or an address/prefix), and a prefix longer
  than the address, stop the relay before it binds.
- The cap that counts carriers per address is applied where a socket is accepted,
  before the handshake says who the client is, so it still counts the peer. What
  this flag changes is the address a **session** is bound to, which is what a
  token reattaches against.
- A WebTransport carrier is UDP and carries no HTTP headers: its identity is the
  QUIC peer, and a proxy in front of the WebSocket carrier does not forward it.

## Account tickets

An account is a ticket a front signs and this relay verifies, with no database on
the relay and no callout on the admission path (accounts-and-quotas.md §1). It
travels in the `HELLO` `token` field — a slot draft 01 §4.1 already has, which
every client wrote empty before this — so a peer that sends nothing behaves
exactly as it did: no new frame, no new field, no change to admission order.

```
v1.<kid>.<account_id>.<quota_class>.<exp_unix>.<base64url(hmac_sha256(key, fields-before-signature))>
```

```sh
printf %s "$(openssl rand -base64 32)" > /etc/posthouse/ticket.key
chmod 600 /etc/posthouse/ticket.key
posthouse --ticket-key=k1:/etc/posthouse/ticket.key --policy-port=8082 ...
```

- **Keys.** `--ticket-key=KID:FILE` is repeatable, and a file that is readable or
  writable by another account, is not a file, or is shorter than 32 bytes stops
  the relay before it binds. The same kid given twice stops it too. Two keys at
  once on purpose: a rotation is a deploy of the front, then a deploy of the
  relay once no ticket names the old kid, not a flag day.
- **Verification is stateless**: the signature over every field before it, the
  expiry (`exp` is a unix second; the second it names is already expired), and a
  `kid` this relay holds. A ticket that fails any of those is **not an error**:
  it is the fresh, unauthenticated session a bad session token gets, answered
  with a normal `HELLO`, because a refusal that said which check failed would
  tell a forger which guess was closest.
- **`quota_class` is a name, never a number.** The numbers live in
  `src/config.rs` and are published on the card, so a client that edited a number
  inside its own signed ticket would still be admitted under this relay's:

  | Class | Carriers per account | Streams per carrier | Session inbound bytes |
  |---|---|---|---|
  | `free` | 2 | 8 | 512 MiB |

  A name this build does not hold (`paid` until there is paid traffic, or a typo)
  is refused rather than defaulted.
- **What a verified ticket binds.** The session carries the account id and the
  class's numbers for its whole life: its `session_byte_limit` is the class's,
  and the streams each carrier may hold is the class's, announced in `HELLO` and
  enforced at `CONNECT`. Live carriers are counted **per account**, across every
  address the account uses, and the class's number is the cap — on a deployment
  behind a proxy, where one address is the whole internet, this is the only
  per-client limit with a meaning. A carrier that joins a session must present
  the same account and class or none: a token moves a session forward, it does
  not change who it is.
- **No key means no reading.** Without `--ticket-key` the `token` field is never
  opened, and the card says `tickets.verify: "off"` with `classes: null` — a
  class table nobody enforces would read as a promise.
- **`--session-byte-limit=BYTES`** is the wall for a session with **no** class:
  the number this deployment applies when no ticket named one. `0` (the default)
  is off, which is every deployment before §3. A ticketed session always uses its
  class's number, which is the one on the card and on the front's card too.
- The daily byte budget and the 3-tickets-per-hour limit are the front's (§3); a
  relay that cannot see the day cannot enforce it. The relay's own wall is the
  per-session byte limit above; the day is the front's ledger, fed by the rollup
  below.

## Revocation: `--deny-file`

An account is suspended in the front, and the front publishes the suspended ids;
this relay reads them from a file (accounts-and-quotas.md §4).

```sh
# one account id per line; blank lines and # comments ignored
cat /etc/posthouse/deny.txt
acct_9f2c01d4a7b3e655
posthouse --ticket-key=k1:/etc/posthouse/ticket.key --deny-file=/etc/posthouse/deny.txt ...
```

- **Checked when a ticket verifies.** A carrier presenting a valid ticket for a
  listed account ends with `ERROR` / `BLOCKED_BY_POLICY` and the reason `account
  on this relay's deny list`, which is an ordinary admission refusal and not
  silence. The relay's own stderr names the account:
  `posthouse refused account=acct_… reason=deny-list`. This is not the
  unauthenticated-session answer a *bad* ticket gets: whoever is refused already
  held a valid ticket, so naming the reason tells a forger nothing.
- **Re-read when the file changes**, in both directions: a write, an edit, or an
  `mv` of a new list over the old one takes effect on the next `HELLO`. There is
  no signal handler and no new protocol — the file's own metadata is the trigger,
  and one `stat` per admission is the whole cost. A file that becomes unreadable
  mid-flight keeps the list already in hand and logs once; a relay that could not
  read its list at startup stops (exit 2) rather than running with no list at all.
- **A live session is not cut.** The check is at admission, so a session already
  carrying streams keeps them until its ticket expires or its session cap is
  spent, and only its *next* carrier is refused. Cutting it now would close the
  carrier and drop every stream without a `RESET` on the wire — a silent cut in
  place of a stream that can still finish — so it is deliberately not built.
- **`--deny-file` without `--ticket-key` stops the relay.** With no key no ticket
  verifies, so the list could never be consulted; accepting the flag would be a
  suspension that does not suspend.
- The card publishes `tickets.deny.policy: "file"` where a list is in force and
  `"off"` where none is. It publishes no count: the card is built once and the
  file changes without a restart, so a number frozen at startup would be a
  published figure nothing enforces.

The front half — producing that file from the one suspension field, with a
signature made from the ticket key — is `getwtp/demo-proxy`'s `GET /deny-list`
and its `scripts/deny-list.sh`. Nothing on this side fetches it: the relay reads
a local file, and the file is written by an operator command.

## Usage rollup: `--usage-url`

The relay posts what it carried, per account, every 60 seconds. Usage flows
relay → front and never the other way, so a relay that cannot reach the front is
still a relay: a failed post is a line on stderr and a retry, never a refused
carrier.

```sh
posthouse --ticket-key=k1:/etc/posthouse/ticket.key \
          --usage-url=https://demo.vaultless.dev/api/usage ...
# posthouse policy ... session_byte_limit=0 usage=https://demo.vaultless.dev/api/usage
```

One POST per account per window:

```
x-wayfarer-signature: v1.<kid>.<base64url(hmac_sha256(key, "rollup.v1.<kid>." + body))>
{"account_id":"acct_…","bytes_in":812,"bytes_out":4096,"connects":1,"refusals":0,
 "window_start":1797646800,"window_end":1797646860}
```

- **Signed with the ticket key**, so there is no second secret: the front verifies
  with the bytes it already holds. `--usage-url` without `--ticket-key` stops the
  relay (exit 2) rather than posting something the front is right to drop.
- `bytes_in`/`bytes_out` are the session's own counters, counted per account
  across every session it has. `connects` is a `CONNECT` that opened a stream;
  `refusals` is every `RESET` this relay wrote.
- **Bounded**: the counters live only for the window being collected, the map of
  accounts has a ceiling above this process's own session cap, and the queue of
  unsent windows holds 64 — an hour of posts. A front that is down for longer
  costs the oldest windows, not memory.
- **Backoff**: 1 s doubling to 60 s, and the held window is posted when the front
  comes back. `cargo test --test usage` is the gate: a real carrier's bytes
  arrive signed and counted, and a front answering 500 costs retries and no
  refusals.

## The policy card

A deployment's policy, published at a URL a stranger can fetch without an
account: the ports, the destination names, every cap, which address a per-address
limit counts (`client_address`: the peer, or the peers believed as proxies),
whether account tickets are verified and what each quota class's numbers are
(`tickets`), the retention, whether refused destinations are logged, and the operator's abuse
address. The contract
and the schema are
[docs/design/009-policy-card.md](https://github.com/getwtp/wayfarer/blob/main/docs/design/009-policy-card.md)
in getwtp/wayfarer; this binary is held to it.

```sh
./target/release/posthouse   --host=0.0.0.0 --port=443 --ports=443,80   --allow-hosts-file=/etc/posthouse/hosts.txt   --policy-port=8788 --policy-file=/etc/posthouse/policy.json
curl -sS https://policy.example.com/policy | jq .
```

The card listens on its own port and is off unless `--policy-port` is given;
`--policy-host` defaults to `127.0.0.1`, so publishing it is a deliberate choice.
Put a TLS-terminating proxy in front of it (Caddy, nginx) and point a name at
that port:

```
policy.example.com {
    reverse_proxy 127.0.0.1:8788
}
```

`--policy-file` is a **declaration, not a second configuration**: it carries only
what the software cannot know, so the card can never describe a posture the relay
does not have.

```json
{
  "operator": {
    "name": "Example Operator",
    "abuse": "abuse@example.com",
    "notes": "Signups are open; reports are answered within two days."
  },
  "logging": { "destinations": "on" }
}
```

Every member is optional, and an absent member is published as `unset` — never
as a default — because a reader cannot tell "off" from "unset" in the other
direction. `logging.destinations` may also be set by `--log-destinations`, which
stops the refusal line from being written at all; the flag is what the relay
enforces, so it wins over the file whichever order the two appear in. A file
that cannot be parsed stops the relay (exit 2) rather than publishing a card
that is not the deployment.

**`logging.retention` is not a declaration any more.** It is the window
`--log-usage` is pruned at, published from the constant the pruner deletes at,
and a policy file that still names it is **refused at startup** (exit 2) rather
than accepted and outvoted — a number a file can name is a number no code
deletes at, which is the failure that made this a section of the design rather
than a line in a readme.

The card is generated once, at startup, from the values above. It holds no
source address, no destination, no token and no count, and a request never
reaches relay state; the only paths it serves are `GET`/`HEAD /policy`, and the
listener never shares a socket with the carrier listener. A policy port that
cannot bind **stops the relay** instead of running with the card missing: an
operator who asked for a published policy must hear that it is not published.

The first line anyone reads is the one that matters: `hosts.policy` is either
`allowlist` (with the names) or `open` (the open-proxy posture), and
`operator.abuse` is `unset` when nobody has published a way to report abuse.

## The reporting line (accounts-and-quotas.md §5)

Off by default. `--log-usage` turns it on and `--usage-log-dir=DIR` says where;
neither is much use alone, so a relay given one and not the other is exit 2
before a socket binds — the same rule as `--usage-url` without `--ticket-key`.

```sh
./target/release/posthouse --log-usage --usage-log-dir=/var/log/posthouse
```

One line per `CONNECT`, written when that stream ends (a refusal is written at
once, because it has no bytes to wait for):

```
ts=2026-12-19T04:11:07Z account=acct_0123456789abcdef dest=web.dev:443 bytes_in=812 bytes_out=65134 result=ok
ts=2026-12-19T04:11:09Z account=acct_0123456789abcdef dest=blocked.example:443 bytes_in=0 bytes_out=0 result="refused:host not in allow-hosts"
```

Six fields and nothing else. There is no field for a URL path, a header or a
cookie, because the relay terminates no TLS and cannot see any of them: a field
that looked like it might carry one would be a claim this software cannot keep.
`account=-` is a session with no ticket. A value containing a space, a quote or
an `=` is quoted, so `result=refused:…` stays one field whatever the reason says.

The bytes are **the session's own counters**, the ones §3 charges — so the sum
of a window's lines is that window's rollup, and a line and a rollup cannot
disagree about how much a session moved.

Files are `usage-YYYY-MM-DD.log` in the directory, one per UTC day, rotated on
the first line of the new day. **Retention is 30 days and it is code**: the
writer thread prunes at startup and hourly, deleting every file whose mtime is
at or past `usage_log::RETENTION`, and printing each name it deletes:

```
posthouse pruned usage-days=30 file=usage-2026-11-18.log
```

Only names of the form `usage-YYYY-MM-DD.log` are candidates, so a directory
holding anything else keeps it. The number the pruner deletes at is the number
the card publishes (`logging.retention`), and `--log-usage` off means the card
says `none` rather than a window nothing keeps.

Lines go to a bounded queue drained by one thread that owns the file handle; a
full queue drops lines and counts them, and the count is printed rather than
grown into. A relay whose process exits with streams still open loses their
lines, and a stream whose carrier vanished is written when the stream ends —
that is the session grace window's length for a session with resumption.

## Tests and gates

```sh
cargo test                      # window, address parity, host policy, policy card, negotiation, vectors
node test/interop.mjs           # Rust↔Node, both directions
node test/webtransport.mjs      # A2's gate on the wire: WebTransport transfer, refusals, a stalled stream under loss
node test/datagram.mjs          # A3's gate: datagram echo, loss and reorder, oversize, flood caps
node test/soak.mjs              # 1 GiB byte-identical, 100 streams, churn
node bench/coupling-wt.mjs      # carrier coupling on the WebTransport carrier
```

All of them need `(cd ../wayfarer/relay && npm ci)` once for the `ws` package the
Node test client uses. This repository has no reference relay of its own:
`test/relay.mjs` finds one through `WTP_RELAY_DIR`, or the sibling checkout
`../wayfarer/relay` that CI makes. Two gates point the other way and live with
the contract:

- The **interop matrix** ([`docs/interop-matrix.md`](https://github.com/getwtp/wayfarer/blob/main/docs/interop-matrix.md),
  22 cells) is getwtp/wayfarer's, in `interop/matrix.mjs`, and it runs against
  this repository at a pinned tag in wayfarer's `interop` CI job.
- The **browser over WebTransport** gate (`browser/test-webtransport.mjs`) is
  getwtp/wayfarer's too, and runs there against the pinned binary.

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

- `test/datagram.mjs`: 12 checks — datagram echo boundary-exact over 300
  datagrams of every size from zero to 1024 bytes, 200 of 200 one for one
  lossless, 0 boundary errors and no `RESET`/`ERROR` through a proxy dropping 5%
  and reordering 30% of packets, an oversize datagram dropped by the sender and
  by the relay (never split), `proto = 2` and `DATAGRAM` refused with `0x0104` on
  a ws carrier and to a v1 peer with the session alive, a flood at 50/s
  `THROTTLED` with `retry-after`, the association cap, the UDP port allowlist,
  the idle timeout as `DEST_TIMEOUT`, and `DATA` on an association and
  `DATAGRAM` on a TCP stream each resetting only that stream with `0x0001`.

- `cargo test`: 39 passed — every frame in `spec/vectors.json` decodes through
  this crate's codec, the v2 `HELLO` and caps vectors round-trip, the address
  table matches, the caps list pairs value 4 with `datagram-reliability`, and the
  datagram rate bucket spends its burst before its rate.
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
- Throughput, one stream, median of three trials, payload 256 MiB, measured by
  getwtp/wayfarer's `bench/posthouse-throughput.mjs` (it spawns this binary):

| Client | Node relay (`relay/src`) | Rust relay (`posthouse`, 1 thread) | Ratio |
|---|---|---|---|
| Node WTP test client | 191 MiB/s | 212 MiB/s | 1.11× |
| Rust `wtp` client | 270 MiB/s | 462 MiB/s | 1.71× |

The Node client is itself the ceiling at ~200 MiB/s (both relays flatten there),
which is why the Rust client row is the honest per-core comparison: same machine,
same origin, same payload, one thread each. The remaining cost in `posthouse` is the
copy chain — origin read → frame buffer → WebSocket write — plus one task hop per
burst; the next step would be a vectored write that hands the read buffer to the
WebSocket without an intermediate copy.

### Published on the CI bench host (2026-12-16)

getwtp/wayfarer's `.github/workflows/bench.yml`, `ubuntu-latest` (ubuntu-26.04, AMD EPYC 9V74,
Node 22.23.5), 2026-12-16. Wall rates on a shared runner are a distribution, so
the per-core claim is the relay process's own CPU time, and trials are
interleaved. Full conditions in getwtp/wayfarer's `bench/README.md`.

| 256 MiB, Rust `wtp` client, 7 trials | Node reference | `posthouse` (1 thread) |
|---|---|---|
| wall median | 656.4 MiB/s (459–744) | 885.8 MiB/s (370–1414) |
| MiB per relay-CPU-second | 557 | **1422** (2.55×) |
| 128 MiB, Node WTP client, 5 trials | 633.7 MiB/s (321–667) | 653.1 MiB/s (607–723) |
| MiB per relay-CPU-second | 582 | **1422** (2.44×) |

The same workflow's soak, with both relays spawned as separate processes and
sampled by the same client:

| | Node reference | `posthouse` |
|---|---|---|
| 1 GiB byte-identical | 3.24 s (316.2 MiB/s) | 4.63 s (221.2 MiB/s) |
| 100 × 256 KiB, concurrent | 0.36 s | 0.24 s |
| peak relay RSS | 114.0 MiB | **13.6 MiB** |

The single-stream wall time favours the Node relay through this JS client (the
client is the ceiling), while the per-core margin and the memory bound are the
Rust relay's measured advantage. Note the Windows device: `posthouse` did not
complete 100 concurrent streams there, and exited during the 64-stream isolated
coupling configuration; every Linux run above passes.

## Host policy

Which destinations this relay serves by name is policy, not wire (draft 02
§6.3, §13): a refusal is `RESET`/`BLOCKED_BY_POLICY` on that stream and the
session survives. It is judged at `CONNECT`, on the name as asked, before a
resolver or a socket is touched.

| Rule | Why |
|---|---|
| An entry matches as a suffix on a **label boundary** | `example.com` admits `example.com` and `sub.example.com` and never `notexample.com`. A plain string suffix would let a stranger register `notexample.com` and be served. |
| Matching is case-insensitive, one trailing dot tolerated | DNS is case-insensitive and a fully qualified name ends in a dot, so both spellings are the same destination to the resolver and must be the same destination here. |
| `*.example.com` admits subdomains and not the apex | An operator who serves `app.example.com` and not `example.com` says so; the two kinds of entry are written separately rather than one entry meaning both. |
| The **denylist wins** | A destination an operator blocked can never be reached by also being allowed. |
| The name is judged even when the `CONNECT` carries an `ip` option | The option chooses the address of a covered name. Judged on the address instead, the allowlist would be one line of protocol away from bypassed. |
| An allowlist admits names only | A destination with no name to match — an address literal — is refused while an allowlist is configured. |
| An unreadable entry stops the relay | Exit 2 with the entry and the reason. A typo that quietly widened the list would be a policy the operator did not ask for. |
| **No allowlist is today's relay** | Any public host on an allowed port: an open proxy, and what a demo runs. The startup line says so in those words. |

The reverse direction is the point: an operator who serves a public deployment
names the origins it serves and the relay refuses everything else, which is the
architectural answer to "what stops a stranger doing something illegal through
my endpoint". A `--deny-hosts` list stands on its own for an operator who wants
to block a few names without closing the relay.

## Datagram policy, as numbers

All of it is policy, none of it is negotiated (draft 02 §6.3, §13). The defaults:

| Knob | Default | Why |
|---|---|---|
| `udp_ports` | `443` | One port a peer can make this relay send UDP to, and the one QUIC origins use. A deployment that needs WebRTC or a resolver opts in explicitly. |
| `max_datagram` | 1200 | §11's v2 default, and below any plausible path MTU, so nothing the sender accepted gets fragmented below us. Clamped further to the carrier's real payload minus the frame header (§11.1). |
| `max_udp_associations` | 32 per session | A page opens a handful; 32 is far below what would make one session a reflector. |
| `udp_in_rate` / `udp_in_burst` | 400/s, 400 | Above any real call, low enough that a flood is stopped inside one second. Past it: `RESET`/`THROTTLED` with `retry-after`. |
| `udp_session_rate` / `udp_session_burst` | 2000/s, 2000 | The same bound across every association of one session. |
| `udp_out_rate` / `udp_out_burst` | 800/s, 800 | What a fast origin may make the relay do; past it the reply is dropped, because a reply is best effort. |
| `udp_idle_timeout` | 60 s | Matches the carrier's idle timeout. A silent association is `RESET` with `DEST_TIMEOUT`. |
| `udp_retry_after` | 1 s | Travels in `reason` as `retry-after=1`. |

The socket is **connected**, which is what makes an association not a reflector:
the kernel drops anything from an address that is not the one dialled, so a
spoofed source cannot get a reply forwarded to it. Inbound overload is dropped at
the carrier — the datagram is never queued — and only a peer that keeps going past
its rate loses the association.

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
  (`DATA` after `FIN`, a stream id reused) end the carrier, exactly as the Node
  relay does. A stream ended because the session reached its retention cap is one
  of them: `RESET`/`INTERNAL` with the cap's number in the reason, because a relay
  that cannot hold more is a local limit and not the peer's fault — the same code
  a resume gets when the bytes it asks for were released. A window past §9.3's ceiling is the stream's fault and is a
  `RESET`/`FLOW_CONTROL_ERROR` on that stream — the one case where it is not is
  stream 0, which cannot be reset, and there the carrier is ended.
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
- **Datagrams are the one path with no window.** `DATAGRAM` is not charged to
  either ledger, never produces `WINDOW`, and is written the moment an
  association's socket hands it up: no scheduler, no queue, no retry. What bounds
  it is `rate.rs` (per association and per session) and the association cap, and
  what makes it safe is that the socket is connected and its destination passed
  the same egress gate a TCP dial does.
- **One `ERROR` is not lost to the close that follows it.** A QUIC
  `CONNECTION_CLOSE` abandons whatever is still buffered on a stream, so a
  carrier that fails finishes its control stream and gives it 150 ms before
  closing the connection.
