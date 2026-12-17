# posthouse's per-user profile

`posthouse` is meant to be a public endpoint: it should carry **many** users, and
every number here is therefore judged per user, not per stream. This harness
answers five questions and nothing else:

| mode | question | what it prints |
|---|---|---|
| `handshake` | what does one accepted connection cost? | µs per connection and relay CPU-µs per connection, split transport / WTP `HELLO` |
| `hold` | what does one idle session cost? | relay RSS bytes per session and per stream, and idle CPU-µs per session-second |
| `bulk` | what does one KiB cost in steady state? | relay and generator CPU-µs per KiB, bytes per relay-CPU-second, wall rate |
| `probe` | what does a fresh user wait while the relay is saturated? | p50/p90/p99 of setup, transfer and total for a 1 KiB request, and the relay's utilization over the probe window |
| `origin` | the origin the relay dials | a port, for the other four |

It is not a throughput benchmark. `bench/throughput.mjs`, `bench/coupling.mjs`,
`bench/fairness.mjs` and `bench/coupling-wt.mjs` already cover that; this
harness exists because none of them could say what one *user* costs.

## Running it

Three processes are always separate: the relay, the origin, and the load
generator. A generator that shares a process with its own origin cannot tell you
which one the CPU went to, and a generator that samples RSS with a synchronous
spawn inside the process being timed measures its own spawn (wayfarer#81).

```sh
(cargo build --release)
(cd bench/profile && cargo build --release)

node bench/profile/run.mjs --suite=quick          # ~2 minutes, any host
node bench/profile/run.mjs --suite=full           # ~10 minutes, Linux host
node bench/profile/run.mjs --suite=full --pin     # pin relay to 0-1, generator to 2-3
node bench/profile/run.mjs --only=bulk --carrier=ws --bytes=268435456
```

The `tail_*` measurement starts **two further generator processes** (8 sessions ×
4 streams each) and then runs the probe process against the same relay. The
generator is therefore not the queue the probe waits behind, and the probe's
SUMMARY carries its own CPU beside the relay's utilization during the window. In
`--suite=full` the WebSocket tail also runs with two stalled streams per bulk
session (`tail_ws_stall2`), which is the "one stalled stream must not degrade
its neighbours" property at the level a user feels it.

`--suite=full` sweeps 100, 1000 and 5000 idle sessions, and **each `hold` point
starts its own relay process**: a baseline measured after a previous point has
already grown the process is not a baseline, and a closed session does not hand
its arena back to the OS (`rss_after_close_bytes` is that effect, measured). The runner's soft
file-descriptor limit is raised to 131072 by the driver, because at 1024 the run
fails on the harness before the relay is ever the limit.

The driver prints one `SUMMARY ...` line per measurement, plus `label`, `wall_ms`
and `host`. The load generator can also be driven directly; `--help` is the
source above each mode in `src/modes/`.

## Every field, and where it comes from

`SUMMARY` is `k=v` pairs in a fixed order. `na` means the host cannot produce it,
never that it was zero.

| field | meaning | source |
|---|---|---|
| `relay_cpu_us` | the relay's own `utime+stime` over the run | `/proc/<relay-pid>/stat`, fields 14+15 at 100 Hz |
| `generator_cpu_us` | the load generator's own CPU over the same run | `/proc/self/stat` |
| `origin_cpu_us` | the origin process's CPU | `/proc/<origin-pid>/stat` |
| `relay_cpu_us_per_conn` | accept + handshake cost, relay side | `relay_cpu_us / connections` |
| `p50_us`, `p99_us`, … | nearest-rank percentile of one sample per connection/probe | samples kept in full; no interpolation |
| `rss_baseline_bytes` | relay RSS before the first session was opened, after 300 ms of settle | `/proc/<relay-pid>/status` `VmRSS` |
| `rss_opened_bytes` | relay RSS 500 ms after the last session opened | same |
| `rss_per_session_bytes` | `(rss_opened - rss_baseline) / live sessions` | same |
| `rss_after_close_bytes` | relay RSS 2 s after every session closed: what the allocator gives back | same |
| `rss_per_stream_bytes` | the marginal cost of the 2nd..Nth stream, from the `streams=4` point | same |
| `idle_relay_cpu_us_per_session_sec` | CPU the relay spends keeping an idle session alive | `relay_cpu_us / sessions / seconds` |
| `relay_cpu_us_per_kib` | steady-state cost per KiB of payload | `relay_cpu_us / (bytes/1024)` |
| `bytes_per_relay_cpu_s` | `bytes / (relay_cpu_us/1e6)` — the per-core figure | same |
| `mib_s` | wall throughput, for orientation only | total bytes / wall |
| `wall_ms` | driver-observed wall time | the driver |
| `relay_utilization` | relay CPU-seconds per wall-second during a probe window; 1.0 is saturated | `relay_cpu_us / window_us` |

`p50_us`/`p99_us` in `handshake` are **time to complete the transport handshake
and the `HELLO` exchange**, measured one per connection, so they include any
queueing at the chosen `--concurrency`. In `tail` there are three distributions:
`setup` (connect + `HELLO`), `transfer` (`HELLO` complete to last byte of 1 KiB),
and the total.

**Cycles per byte and syscalls per KiB are not in `SUMMARY`.** They come from
`perf` and from `perf trace`/`strace` attached to the relay pid, because the
kernel counts them more cheaply and more honestly than the harness could:

```sh
# cycles and instructions for the relay, over a 10 s saturated run
perf stat -p $RELAY_PID -e cycles,instructions -o perf.txt -- sleep 10 &
node bench/profile/run.mjs --only=bulk --carrier=ws --bytes=268435456

# syscall counts per process
sudo perf trace -p $RELAY_PID -s -o trace.txt -- sleep 10          # or:
sudo strace -f -c -p $RELAY_PID -o strace.txt -- sleep 10
```

Run the timed measurement **without** these attached; a tracing run is a
different run, and only its counts are used.

### Flamegraphs

```sh
node bench/profile/run.mjs --only=bulk --carrier=ws --bytes=268435456 \
    --attach=reports/profile/ws
# --attach starts perf record, perf stat and perf trace against the relay for the
# same saturated run, leaving flame-ws.data, perf-ws.txt and syscalls-ws.txt.
# Collapse with inferno (cargo install inferno) or the FlameGraph scripts:
inferno-collapse-perf < reports/profile/ws/flame-ws.data > reports/profile/ws/flame-ws.collapsed
inferno-flamegraph reports/profile/ws/flame-ws.collapsed > reports/profile/flame-ws.svg
# or: perf script -i reports/profile/ws/flame-ws.data | stackcollapse-perf.pl | flamegraph.pl > out.svg
```

`perf record` needs `kernel.perf_event_paranoid` at 1 or lower:
`sudo sysctl -w kernel.perf_event_paranoid=1`. Use the dwarf call graph (`-g`,
the default here); `--call-graph fp` produced reversed stacks on this release
build. The committed graphs in `reports/` are dwarf recordings.

## What the WebTransport client has to do that a `ws` client does not

`wtp`'s `Client` is a state machine over one carrier's byte stream. The
WebTransport carrier is several byte streams (§3.5.1: one control stream, one
stream per WTP stream), so `src/wt.rs` does the framing work a carrier needs and
documents each piece where it does it:

- **Whole frames, per stream.** A read from a QUIC stream can end mid-frame, and
  handing a partial frame to the state machine beside another stream's bytes
  misparses both, so each reader reassembles whole frames first and keeps a tail
  that ends inside a frame header until the rest of it arrives — the rule
  posthouse's carrier has applied in `whole_frames` since the carrier landed,
  which posthouse#8 (`26077e8a`) brought to this generator after its own copy had
  been clearing that tail instead.
- **The relay's preface before any frame.** The preface is the first bytes of the
  control stream; frames that arrive from another stream first are held until it
  has been fed.
- **`CONNECT` on the control stream (§8.3), and the stream's own QUIC stream
  open when it is sent.** The relay pins a stream from the `CONNECT` and writes
  that stream's frames on its QUIC stream; a client that never opens the stream
  waits forever for data the relay is holding.
- **`carrier` repeated once per value.** The pinned `wtp` client packs all
  carriers into one capability entry with several value bytes. Draft 02 §3.5
  requires one entry per value and posthouse reads it that way, so a crate-built
  WebTransport client is refused with `ERROR`/`PROTOCOL_VIOLATION` — "webtransport
  is not in the offered carriers". `repeated_carrier_caps` rewrites that one
  field in the client's first `HELLO`; the rest of the bytes are the crate's.
  **This is a defect in the pinned client, not in posthouse**, and it means the
  browser path cannot attach a WebTransport carrier until it is fixed upstream.

## What is deliberately not measured

- **TLS session resumption and 0-RTT on WebTransport.** `wtransport` 0.7 exposes
  neither a resumption API nor a client ticket store, and quinn does not
  implement 0-RTT. The per-handshake cost here is the full 1-RTT TLS 1.3 +
  QUIC handshake every time. A resumed handshake would be cheaper; that number
  cannot be produced without a client that supports it, and inventing one from
  the full-handshake figure would violate the rule this harness exists for.
- **Memory of a stream that is stalled at its window** is measured indirectly:
  `bulk --stall=1` runs beside the unstalled case so the difference is visible
  in relay CPU, and `hold` gives the per-stream baseline. A per-window ledger
  read would be reading the config, which is what the brief rules out.
- **RSS on Windows.** `/proc` is not there, so the load generator reports `na`
  and the driver adds `driver_relay_cpu_us` from an asynchronous
  `Get-Process.CPU` sample. Device runs are for iteration; the numbers in the
  report come from the Linux bench host unless they say otherwise.
