# WAYF-60 — what one relay user costs

Measurement only. This thread ranks the costs; the fix thread starts from the
ranking at the end. No data-path change is proposed here beyond the harness.

Published numbers name their host. **CI** is the GitHub-hosted bench runner
(`ubuntu-latest`, Linux 7.0.0-1020-azure, AMD EPYC 9V74, 4 vCPU, Node 22.23.5);
**device** is DESKTOP-OKF8SI2 (Windows 11, Ryzen 5 5500GT, 12 threads). The
device is for iteration; the ranking is CI. The CI run is wayfarer's `bench` run 49820588262,
commit wayfarer `668b08a` (the relay then lived in wayfarer as `relayd`), relay pinned to CPUs 0–1 and generators/origins to 2–3.
wayfarer's `ci.yml` was green 10/10 at that commit and at the head of that branch
([getwtp/wayfarer#89](https://github.com/getwtp/wayfarer/pull/89)). The harness, this
report and the flamegraphs were then ported to this repository
([getwtp/posthouse#4](https://github.com/getwtp/posthouse/pull/4)) when release 1.2.0
moved the relay here; the measurements below were not re-run for the port, and the
flamegraph symbols still read `relayd::` because that is the binary that ran.

## Table of measured costs

| what | WS carrier | WebTransport carrier |
|---|---|---|
| one accepted connection, unloaded (p50 wall) | **159 µs** | **2.24 ms** |
| one accepted connection, relay CPU | **~70–200 µs** | **1.18–1.30 ms** |
| one idle session, RSS | **159 KB** (1000 and 5000 sessions) | **132 KB** (1000) |
| one idle session + first stream, RSS | **200 KB** (66 KB per stream) | **225 KB** (75 KB per stream) |
| idle CPU per session-second | below the 10 µs tick limit | below the 10 µs tick limit |
| steady state, relay CPU per KiB | **0.53–0.61 µs** | **1.64–1.72 µs** (3.0×) |
| steady state, MiB per relay-CPU-second | **1594–1829** | **569–595** (3.0×) |
| allocations per 64 KiB frame | **21** (75 KB requested) | not measured (the run stalls) |
| syscalls per KiB (relay) | **0.013** (0.8 per 64 KiB frame) | not normalisable (run stalled) |
| a fresh 1 KiB request while saturated (p50 / p99) | **29.1 / 36.8 ms** at 1.004 utilization | 3.2 / 13.9 ms at 0.50 utilization — not saturated |
| same, with two stalled streams per bulk session | **30.2 / 34.6 ms** (p99 −6%) | not available |
| generator's own CPU per KiB | 0.34–0.36 µs (0.56× the relay's) | 2.14 µs (**1.2×** the relay's) |

Two published figures hold up and one is now understood better.

- **1422 MiB/s per relay-CPU-second** (`bench/README.md`) reproduces here at
  **1594–1829** for WS: same host class, same method.
- **13.6 MiB peak RSS for 1 GiB + 100 streams** is not contradicted: this harness
  measures 159 KB per *idle* session and 66 KB per stream, so 100 streams plus one
  session is ~7 MiB of state on a ~6 MiB baseline, which is the soak's shape.
- The soak's Node-vs-Rust memory comparison still holds, but **159 KB per idle
  session means 5000 WS sessions cost 803 MB**. The relay is light per byte and
  heavy per connected user, and the published memory number was about the former.

## The ranked list

Ordered by what limits "many users", which is not the same order as wall throughput.

1. **Per-session memory, 159 KB (WS) / 132 KB (WT).** This is the binding limit on
   the number of users: 5000 idle WS sessions measure 803 MB of relay RSS, so 1 GB
   buys ~6,300 idle users, or ~1,600 users if each holds eight streams
   (159 + 7 × 66 KB = 621 KB). Nothing else here is within an order of magnitude.
2. **Per-stream memory, 66 KB (WS) / 75 KB (WT)**, on top of the session. A page
   opens several streams, so this multiplies the first item.
   `src/forward.rs:153` allocates `vec![0u8; 64 KiB]` per stream, which is
   where the 66 KB comes from.
3. **Relay CPU per KiB, 0.53–0.61 µs (WS).** At 50 KiB/s per user this is 2.9% of
   one core per 1,000 users, or ~1,600–1,800 MiB/s per CPU-second. It caps
   aggregate throughput, not user count.
4. **WebTransport: 3.0× the CPU per KiB and 6–8× the CPU per connection**
   (1.64–1.72 µs/KiB, 1.18–1.30 ms/connection). At 50 KiB/s per user, 1,000 WT
   users cost 8.7% of a core; admission costs ~1.2 s of CPU per 1,000 connections.
5. **Tail latency at 100% utilization**: a fresh 1 KiB request waits 29 ms p50 /
   37 ms p99. That is what a user feels when the box is full.
6. **Allocations: 21 per 64 KiB frame, 75 KB requested per frame.** The count is
   from a counting build (`--features alloc-stats`), whose CPU is not comparable
   (0.75 vs 0.53 µs/KiB); the count and the bytes are.

## 1. Cost per accepted connection

The split between "accept a socket" and "admit a session" comes from the same
shape with `--no-hello`, which stops after the transport handshake.

**WebSocket.** 100 connections one at a time: p50 **159 µs** end to end
(p99 215 µs), relay CPU ~0.2 ms per connection (that figure is limited by the
10 ms CPU tick over only 100 connections). 1000 connections at concurrency 32:
p50 **1.92 ms**, relay CPU **70 µs per connection** — the p50 difference is
queueing, not work. Transport-only (TCP + upgrade + subprotocol check) is 1.35 ms
p50 at concurrency 32 against 1.92 ms with `HELLO`, so the WTP half of a
connection is a few hundred microseconds.

**WebTransport.** One at a time: p50 **2.24 ms**, relay CPU **1.30 ms** — the full
QUIC + TLS 1.3 handshake, six to eight times a WebSocket connection. At
concurrency 32 the p50 rises to **40 ms**: 1,000 connections need ~1.3 s of relay
CPU on four vCPUs, and the median measures the queue. Transport-only is 37.9 ms
at concurrency 32 against 40.2 ms with `HELLO`; on WT the `HELLO` is noise.

**Session resumption and 0-RTT were not measured.** `wtransport` 0.7 exposes
neither and quinn has no 0-RTT, so every connection above is a full handshake.
The 1.30 ms is therefore an upper bound on a resumed connection, not a measurement
of one.

## 2. Cost per KiB and per frame in steady state

One origin process streaming a 64 KiB pattern; the relay's own `utime+stime` from
`/proc/<pid>/stat`; every byte checked; both sides pinned.

| shape | wall | MiB per relay-CPU-s | relay µs/KiB | generator µs/KiB |
|---|---|---|---|---|
| WS, 1 stream, 256 MiB | 1729 MiB/s | **1829** | **0.534** | 0.343 |
| WS, 8 sessions × 4 streams, 8 GiB | 1593 MiB/s | **1594** | **0.613** | 0.356 |
| WS, same with one stalled stream per session | 1583 MiB/s | 1585 | 0.616 | 0.359 |
| WT, 1 stream, 256 MiB | 554 MiB/s | **569** | **1.717** | 2.136 |
| WT, 4 sessions × 1 stream, 256 MiB † | 589 MiB/s | **595** | **1.640** | 2.136 |

† Measured with the defective generator, superseded — see the note below.

The two WT rows above were produced by a load generator whose `whole_frames`
cleared its buffer on a read that ended inside a frame header and then stayed
misaligned ([getwtp/posthouse#5](https://github.com/getwtp/posthouse/issues/5),
fixed in [posthouse#8](https://github.com/getwtp/posthouse/pull/8)). The
4 × 1 × 256 MiB shape was re-run on the fixed generator (`26077e8a`) on Oliver's
Windows device: it completed in all four trials, 1 GiB in 7.41–8.88 s,
133.6 MiB/s median (range 115.3–138.2), 6.88 µs/KiB of relay CPU (range
6.51–7.38), 141.9 MiB per relay-CPU-s (range 132.4–150.0). Both the old column
and these re-run numbers are **steady-state bulk** measurements — the transfer
is its own load, not a probe — and the device numbers do not replace the CI
host's 589 MiB/s; what the re-run establishes is that the shape completes, which
this table could not have shown.

**Syscalls (measured, `perf trace -s` attached to the relay).** WebSocket, one
saturated 16 GiB run: `sendto` 80,238, `recvfrom` 139,972, `epoll_wait` 5,332,
`madvise` 139 — **0.013 syscalls per KiB, 0.8 per 64 KiB frame**. Syscalls are not
where the WebSocket path spends its time.

**Allocations (counting allocator).** 2 GiB through 8 sessions × 4 streams:
690,036 allocations, 2.48 GB requested, for 32,768 64 KiB frames — **21
allocations and 75 KB per frame**. The bytes requested exceed the frame size, so
the data path is copying, not only allocating.

### Where the CPU goes — `reports/flame-ws.svg`, `reports/flame-wt.svg`

`perf record -F 499 -g -p <relay>` for a saturated run of each carrier, collapsed
with inferno (`reports/flame-ws.collapsed` is the text form). The leaves are
partly unsymbolised because the copy loops are inlined into libc, but the stacks
above them are the relay's own frames, and they say one thing clearly:

- **WebSocket: 75.7% of relay samples are inside the socket read/write path** —
  39.9% beneath `<TcpStream>::poll_read_priv → recv` and 35.8% beneath
  `<TcpStream>::poll_write_priv → send`, with libc as the leaf. The relay's own
  user-space code (scheduler 2.0%, session lookup 0.3%, pool 0.2%, forwarding 0.2%)
  is a rounding error beside the kernel copies. The WebSocket path is
  **syscall-and-copy bound**, not parser bound: 0.8 syscalls per 64 KiB frame,
  but each one copies 64 KiB, and tungstenite copies it again into an owned
  `Bytes`. That is why the fix in item 3 below is "stop copying", not "parse
  less".
- **WebTransport: the cost is the crypto and quinn.** `ring`'s AES-GCM update
  (10.6%) and CTR32 encryption (2.8%), `quinn_proto` packet building (3.5% +
  1.4% + 1.1%), and the connection driver (2.1%). Only 12.9% is socket reads and
  none is socket writes: writes go into quinn's buffers in user space. The 3.0×
  per-KiB cost of WT over WS is therefore mainly TLS record encryption, which is
  fixed per byte and cannot be removed without changing the carrier.

Only the dwarf (`-g`) recording is committed: a `--call-graph fp` attempt on the
same build produced reversed, unusable stacks and was discarded rather than
published as a picture.

**Cycles per byte was not obtainable.** The CI runner's PMU is hidden from guests:
`perf stat -e cycles,instructions` returns "No supported events found / The
cycles event is not supported". CPU-seconds per KiB is the unit here; `--attach`
collects cycles on a host that has a PMU.

## 3. Cost per user at scale

Each point runs on a **fresh relay process** — the driver restarts it — because a
baseline measured after an earlier point has already grown the process is not a
baseline.

| sessions (1 stream each) | relay RSS | per session | after all closed |
|---|---|---|---|
| WS 100 | 21.9 MB | 160 KB | 8.2 MB |
| WS 1000 | 165.3 MB | 159 KB | 26.6 MB |
| WS **5000** | **802.7 MB** | **159 KB** | 108.7 MB |
| WT 100 | 19.6 MB | 137 KB | 19.6 MB |
| WT 1000 | 138.3 MB | 132 KB | 138.3 MB |
| WS 1000 × 4 streams | 205.5 MB | 200 KB (66 KB/extra stream) | 66.7 MB |
| WT 1000 × 4 streams | 230.8 MB | 225 KB (75 KB/extra stream) | 230.3 MB |

Baseline for every row is a 5.8–6.0 MB idle relay.

- **5000 concurrent WS sessions was reached on this device** and measured: 803 MB,
  every session admitted. The curve is linear from 100 to 5000 with no elbow:
  159–160 KB per session at every point.
- **5000 WebTransport sessions was not attempted.** The generator's own QUIC state
  is ~0.4 MB per connection (it reached 427 MB at 1000), so the client, not the
  relay, would set the ceiling. 1000 is the highest honest WT point.
- **The WebSocket relay gives freed memory back; the WebTransport relay does not.**
  Closing 1000 WS sessions takes RSS from 165 MB to 26.6 MB, and 5000 from 803 MB
  to 109 MB (~20–25 KB per session retained). Closing 1000 WT sessions leaves
  138 MB, and 1000 four-stream sessions leave 230 MB: quinn's per-connection state
  stays in the arena.
- **Idle CPU is below the detection limit**: 1000 idle sessions for 5 s read as
  zero CPU ticks, so under 10 µs per session-second. Keeping a session open is
  free; creating one is not.

## 4. Fairness and tail latency under load

Two *other* generator processes (8 sessions × 4 streams each) saturate the relay;
the measurement process then sends a fresh 1 KiB request twenty times, 100 ms
apart. Its own CPU is 10 ms over the whole window, so it is not the queue. The
relay's utilization over the window is reported with the result.

| WS, 100% utilization | p50 | p90 | p99 | max |
|---|---|---|---|---|
| fresh 1 KiB request, total | 29.1 ms | 31.7 ms | 36.8 ms | 36.8 ms |
| setup (connect + `HELLO`) | 11.9 ms | 14.0 ms | 20.9 ms | 20.9 ms |
| transfer (1 KiB) | 16.9 ms | 18.7 ms | 20.8 ms | 20.8 ms |
| same, two stalled streams per bulk session | 30.2 ms | 34.0 ms | 34.6 ms | 34.6 ms |

- **The tail is admission, not the scheduler.** Under saturation a fresh user pays
  12 ms to be admitted and 17 ms for 1 KiB; unloaded the same pair is 0.16 ms and
  a round trip. Once admitted, the small stream is served in one burst, so its
  p99 is flat.
- **A stalled stream does not degrade its neighbours.** Two stalled streams on
  each of 64 bulk streams moves p99 from 36.8 to 34.6 ms — inside noise and in the
  faster direction. Same result as `bench/coupling.mjs` at the byte level.
- **There is a WebTransport tail under saturation, and it was never measured
  before.** The 3.2 ms p50 / 13.9 ms p99 this bullet first carried was measured
  with half the relay's CPU busy; **unloaded**, the same probe on Oliver's device
  measures 3.5 ms p50 / 4.9 ms p99 with 0 of 20 probes failing, so that run was
  effectively the unloaded case. **Saturated** (two bulk processes, 8 sessions ×
  1 stream each; relay at 0.94 of a core in a 10 s sample with no probe attached,
  and the bulk still running at the end of all three probe windows), a fresh
  WebTransport user — a new carrier, a `HELLO` and a 1 KiB response — costs
  p50 0.11–0.27 s, p90 0.23–0.46 s, p99 0.25–0.58 s, and 0–6 of 20 probes never
  completed inside the harness's own 120 s bound.

  A denser configuration (8 sessions × 4 streams per bulk process, relay at 1.00
  of a core in a 10 s sample) gives p50 3.7–8.0 ms and p99 0.31–0.86 s — but its
  bulk load finished before those probe windows closed, so those numbers mix a
  saturated early part with a post-load later part and are not quoted as
  saturated results.

  The caveat is therefore no longer "not available": the saturated p50 is a tenth
  of a second rather than 3 ms, and the stuck probes do not recover. Started
  deliberately under load and then left with no load for 180–240 s, **nine of
  nine probes never completed**, while a fresh probe sent 5 s after the load
  stopped completed normally. A request admitted during saturation is leaked, not
  slowed. Filed as
  [getwtp/posthouse#13](https://github.com/getwtp/posthouse/issues/13).

## 5. The load generator's own cost

- **WS: 0.34–0.36 µs/KiB against the relay's 0.53–0.61** — 56% of the relay's work.
  It is not the wall limit: 1593 MiB/s needed 2.99 s of generator CPU and 5.14 s
  of relay CPU over 5.14 s of wall on four pinned vCPUs.
- **WT: 2.14 µs/KiB against the relay's 1.64–1.72** — the generator is more
  expensive than the relay, so WT wall rates are a lower bound. The WT per-CPU-s
  figure is the relay's own CPU and stands.
- **Connections: 100–120 µs per WS connection (relay 70–200 µs) and 1.4–1.5 ms
  per WT connection (relay 1.18–1.30 ms).** At concurrency 32 the generator and
  relay are within 20%, so those p50s are joint numbers; the unloaded p50 (159 µs
  WS, 2.24 ms WT) is where the generator is not in the way.

## What I would fix first, and the expected gain

1. **Stop allocating 64 KiB per stream for the origin read buffer**
   (`src/forward.rs:153`). Measured marginal cost: **66 KB per stream (WS),
   75 KB (WT)**. The carrier already keeps a frame `Pool`; reading into a pooled
   buffer (or 16 KiB reads) takes per-stream RSS to near zero. Expected:
   **~6,300 → ~10,000 users per GB at one stream**, **~1,600 → ~2,500 at eight**.
   Cheapest change with the largest effect on "many users".
2. **Find the 159 KB per idle session.** A session with no streams should be a
   socket, a task and a small state machine. The prime suspect is two 64 KiB
   websocket buffers per carrier (tungstenite read buffer + write batch), which
   matches 159 KB closely. Expected: another **2–4× on users per GB**, composing
   with (1).
3. **Then the WebSocket copy path.** 0.53–0.61 µs/KiB with 21 allocations and
   75 KB requested per frame is a copy-heavy path: every `DATA` frame is decoded
   into an owned `Bytes` and written through tungstenite. The flamegraph in
   `reports/flame-ws.svg` names the frames; a frame written straight from the
   pooled buffer is the shape of the fix. Expect **1.3–1.8×** on
   `MiB per relay-CPU-second`, the figure the published table quotes.
4. **Fix the WebTransport stall before optimising WT cost.** After that, WT's 3.0×
   per KiB and ~7× per connection are the second carrier to attack: at 1.3 ms per
   connection, 10,000 new connections per minute need 22% of a core to accept.
5. **Do not optimise the tail yet.** Admission dominates it (12 ms of 29 ms), and
   the scheduler is already flat at p99 and immune to stalled streams.

## Defects found while measuring (not fixed here)

### 1. The WebTransport "stall after 64–128 MiB" was the load generator, not the carrier

Filed as [getwtp/posthouse#5](https://github.com/getwtp/posthouse/issues/5) and
fixed in [posthouse#8](https://github.com/getwtp/posthouse/pull/8) (`26077e8a`).
The generator's `whole_frames` cleared its buffer when a read ended inside a frame
header and stayed misaligned; the carrier was parked on a window the client had
stopped replenishing. Bracketed by the same harness (CI host) —
**measured with the defective generator, superseded**:

| shape | bytes per session | result, defective generator (steady-state bulk) |
|---|---|---|
| 1 session × 1 stream × 64 MiB | 64 MiB | 526 MiB/s, ok |
| 1 session × 4 streams × 16 MiB | 64 MiB | 551 MiB/s, ok |
| 1 session × 1 stream × 256 MiB | 256 MiB | ok, 554 MiB/s |
| 1 session × 4 streams × 64 MiB | 256 MiB | **stalls**, killed at 90 s |
| 4 sessions × 4 streams × 16 MiB | 256 MiB | **stalls**, killed at 90 s |
| 4 sessions × 1 stream × 64 MiB under `perf record` | 64 MiB | **stalls** |

Re-run on the fixed generator (`26077e8a`) on Oliver's Windows device, three
trials each, every payload checked. Nothing stalls:

| shape | result, fixed generator, device (steady-state bulk) |
|---|---|
| 1 session × 4 streams × 64 MiB | 268,435,456 B in 1.68–2.24 s, 125.1 MiB/s median |
| 4 sessions × 4 streams × 16 MiB | 268,435,456 B in 2.49–4.05 s, 73.0 MiB/s median |
| 4 sessions × 1 stream × 64 MiB | 268,435,456 B in 2.59–4.99 s, 86.3 MiB/s median |

`perf record` is Linux-only, so the device trial measures the shape without the
sampler and does not reproduce the read-shrinking it caused.

~~On the device: 4 × 16 MiB (64 MiB) completes; 4 × 32 MiB stalls at 77,119,488
bytes. Reproduced with the relay's own `posthouse-wt-client` (4 streams × 64 MiB:
17 MB in 50 s, then no progress). The boundary is per *session*, between 64 and
128 MiB of total stream bytes, and it moves down under sampling or on a slower
host. A single stream is fine to 256 MiB.~~

**Neither 77,119,488 bytes nor the boundary it implied was a property of the
carrier.** That byte count is where the load generator's reads split a frame
header and its buffer was cleared (posthouse#8, `26077e8a`); the shape — 4 streams
× 32 MiB, 128 MiB in one session — completes in 0.90–2.11 s over three trials on
the fixed generator, every payload checked. The `posthouse-wt-client`
reproduction is struck for the same reason: that client has kept a partial header
since `d70701e` (`src/carrier/link/mod.rs`), so it never had this defect, and
whatever that run measured has not been re-measured. No reader should inherit a
per-session byte boundary on the WebTransport carrier: the only limit measured on
this path is the admission tail in
[getwtp/posthouse#13](https://github.com/getwtp/posthouse/issues/13).

### 2. The pinned `wtp` client cannot attach a WebTransport carrier

The crate packs `carrier = 1,3,4` into one capability entry with three value
bytes. Draft 02 §3.5 says "repeat the entry once per value", and
`posthouse`'s `negotiate::advertised_carriers` reads one value per entry, so the
client is refused with `ERROR`/`PROTOCOL_VIOLATION`: "webtransport is not in the
offered carriers". This is a defect in the pinned client (getwtp/translator), not
in `posthouse`; `bench/profile/src/wt.rs` rewrites that one field and documents it.
No translator-built client — including the browser path — can attach a
WebTransport carrier until the crate is fixed.

### 3. WebTransport session memory is never returned

138 MB after closing 1000 sessions and 230 MB after closing 1000 four-stream
sessions, unchanged from the peak. For a public endpoint WT connections are a
monotonic high-water mark rather than a working set.

## What could not be measured, and why

- **Cycles per byte**: the CI runner exposes no PMU. CPU-seconds per KiB instead;
  `--attach` collects cycles on a host that has one.
- **5000 WebTransport sessions**: the generator's own QUIC state (~0.4 MB per
  connection) would set the ceiling, not the relay. 1000 is the highest honest
  WT point.
- **WebTransport tail latency under saturation**: the WT saturation generators
  hit defect 1 and stopped; the probe ran at 0.50 utilization.
- **TLS session resumption / 0-RTT**: not implemented by `wtransport` 0.7, so all
  connection numbers are full handshakes.
- **A real network path**: everything here is loopback. Wall numbers would grow
  by a round trip; CPU per KiB and memory per user would not change.
- **Windows RSS**: `/proc` does not exist there, so the device run reports `na`
  for memory. Device numbers in this report are wall and latency only, labelled
  as such.

## Device (Windows) numbers, for iteration only

Current harness, `--suite=quick`, DESKTOP-OKF8SI2: WS connection p50 9.1 ms at
concurrency 32, WT 54 ms; WS bulk 536–800 MiB/s, WT 116–133 MiB/s; a saturated WS
probe p50 258 ms / p99 421 ms. Every one of those is 10–30× the CI host's number,
which is why nothing published is taken from this device.

## Reproduce

```sh
cargo build --release                                  # the relay, at the repo root
(cd bench/profile && cargo build --release)
node bench/profile/run.mjs --suite=full --pin          # every table above
gh workflow run profile.yml                            # the same on the CI host
node bench/profile/run.mjs --only=bulk --carrier=wt --sessions=1 --streams=4 \
    --bytes=67108864                                   # the WT stall
```
