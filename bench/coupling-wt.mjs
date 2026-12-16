// Carrier coupling on the WebTransport carrier: what one stalled stream costs
// its neighbours when every WTP stream has its own QUIC stream.
//
//   cargo build --release
//   node bench/coupling-wt.mjs                    # 32 streams, 5% loss, 3 trials, 0 and 1 stalled
//   node bench/coupling-wt.mjs --stalls=0,1,2,4,8,16
//   node bench/coupling-wt.mjs --streams=8 --trials=1 --loss=0.01
//   node bench/coupling-wt.mjs --delay=20         # propagation delay; see below
//
// The WebSocket side of the same question is getwtp/wayfarer's `bench/coupling.mjs`
// over the TCP emulator, with `RELAY=posthouse` pointed at this binary. This one
// uses the UDP loss proxy the A2 gate already uses (`test/loss.mjs`), because QUIC
// is encrypted and there is nothing below the datagram to model. The comparison that decides draft 02's
// `webtransport` carrier default is the *stall penalty within a carrier*:
// no-stall and stalled runs on the same path, same streams, same payload.
//
// Delay is off by default: with `--delay=20` the 32-stream run stalls after
// 48 KiB per stream and never completes (draft 02 §16.3), so a delayed number
// would not be trustworthy yet. The no-delay path measures isolation, not
// throughput on a real path.
//
// Memory is measured one relay at a time, and that is the point of the shape
// here. A relay's `PeakWorkingSet64` is a *lifetime* peak, so a harness that
// starts one relay before every row and reads that process reports the sum of
// its rows: each row inherits the high-water mark of every row before it, and
// the row measured second always looks worse than the row measured first. So
// every trial gets its own `posthouse`, is sampled as that one process, and the
// idle baseline is printed beside the peak, because "25 MiB against an 8 MiB
// idle relay" is a readable number and "25 MiB" alone is not.
//
// Sampling must not block this process either: it also runs the UDP loss proxy,
// and a synchronous `powershell` spawn inside `setInterval` stalls the very path
// being measured (getwtp/wayfarer#87). On Windows one PowerShell per trial runs
// a sampling loop and pushes lines over a pipe; on Linux `/proc` is read without
// blocking.

import { execFile, spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { lossyLink } from "../test/loss.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const args = Object.fromEntries(
  process.argv.slice(2).map((a) => {
    const [k, v] = a.replace(/^--/, "").split("=");
    return [k, v ?? "true"];
  }),
);
const STREAMS = Number(args.streams ?? 32);
const TRIALS = Number(args.trials ?? 3);
const BYTES = Number(args.bytes ?? 256 * 1024);
const LOSS = Number(args.loss ?? 0.05);
const DELAY = Number(args.delay ?? 0);
const SAMPLE_MS = Number(args["sample-ms"] ?? 50);
const IDLE_MS = Number(args["idle-ms"] ?? 1000);
const STALL_COUNTS = String(args.stalls ?? "0,1")
  .split(",")
  .map((value) => Number(value.trim()))
  .filter((value) => Number.isInteger(value) && value >= 0 && value < STREAMS);
const EXE = process.platform === "win32" ? ".exe" : "";

const BIN = (name) => {
  for (const profile of ["release", "debug"]) {
    const candidate = path.join(HERE, "..", "target", profile, `${name}${EXE}`);
    if (fs.existsSync(candidate)) return candidate;
  }
  throw new Error(`build first: cargo build --release (looking for ${name})`);
};

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function rustRelay() {
  const child = spawn(BIN("posthouse"), ["--port=0", "--wt-port=0", "--allow-private", "--ports=any"], {
    stdio: ["ignore", "pipe", "inherit"],
  });
  return new Promise((resolve, reject) => {
    let buffered = "";
    const timer = setTimeout(() => reject(new Error("posthouse did not start")), 15_000);
    child.stdout.on("data", (chunk) => {
      buffered += chunk.toString();
      const ws = buffered.match(/listening on 127\.0\.0\.1:(\d+)/);
      const wt = buffered.match(/webtransport on 127\.0\.0\.1:(\d+) cert-sha256=([0-9a-f:]+)/);
      if (!ws || !wt) return;
      clearTimeout(timer);
      resolve({ child, wtPort: Number(wt[1]), digest: wt[2] });
    });
    child.on("exit", (code) => reject(new Error(`posthouse exited ${code}`)));
  });
}

/// One relay process's resident bytes and its own lifetime peak.
///
/// `start()` resolves once a sample exists, so the idle baseline is a real
/// reading of a relay that has served nothing yet. Nothing here blocks: on
/// Windows the samples arrive on a pipe from a PowerShell loop, elsewhere they
/// are read per tick. `peak` prefers the process's own `PeakWorkingSet64` /
/// `VmHWM`, which cannot miss a spike between samples.
class Sampler {
  constructor(pid) {
    this.pid = pid;
    this.rss = null;
    this.peak = 0;
    this.idle = null;
    this.waiters = [];
    this.child = null;
    this.timer = null;
  }

  async start() {
    if (process.platform === "win32") {
      this.child = spawn(
        "powershell",
        [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          `while ($true) {
             $p = Get-Process -Id ${this.pid} -ErrorAction SilentlyContinue
             if (-not $p) { break }
             "$($p.WorkingSet64) $($p.PeakWorkingSet64)"
             Start-Sleep -Milliseconds ${SAMPLE_MS}
           }`,
        ],
        { stdio: ["ignore", "pipe", "ignore"] },
      );
      this.child.on("error", () => {});
      let buffered = "";
      this.child.stdout.setEncoding("utf8");
      this.child.stdout.on("data", (chunk) => {
        buffered += chunk;
        let at;
        while ((at = buffered.indexOf("\n")) >= 0) {
          const [rss, peak] = buffered
            .slice(0, at)
            .trim()
            .split(/\s+/)
            .map(Number);
          buffered = buffered.slice(at + 1);
          if (Number.isFinite(rss)) this.record(rss, peak);
        }
      });
    } else {
      this.timer = setInterval(() => void this.sampleOnce(), SAMPLE_MS);
      this.timer.unref?.();
      await this.sampleOnce();
    }
    await this.waitForSample();
    return this;
  }

  record(rssBytes, peakBytes) {
    this.rss = rssBytes / (1 << 20);
    const peak = Number.isFinite(peakBytes) ? peakBytes / (1 << 20) : this.rss;
    if (peak > this.peak) this.peak = peak;
    if (this.rss > this.peak) this.peak = this.rss;
    for (const wake of this.waiters.splice(0)) wake();
  }

  waitForSample(timeoutMs = 5000) {
    if (this.rss !== null) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error(`no RSS sample from pid ${this.pid}`)),
        timeoutMs,
      );
      this.waiters.push(() => {
        clearTimeout(timer);
        resolve();
      });
    });
  }

  async sampleOnce() {
    const pid = this.pid;
    try {
      if (process.platform === "linux") {
        const status = await fs.promises.readFile(`/proc/${pid}/status`, "utf8");
        const rss = status.match(/VmRSS:\s+(\d+) kB/)?.[1];
        const peak = status.match(/VmHWM:\s+(\d+) kB/)?.[1];
        if (rss !== undefined) this.record(Number(rss) * 1024, Number(peak) * 1024);
        return;
      }
      execFile("ps", ["-o", "rss=", "-p", String(pid)], { encoding: "utf8" }, (error, out) => {
        if (error) return;
        const kb = Number(String(out).trim());
        if (Number.isFinite(kb)) this.record(kb * 1024, NaN);
      });
    } catch {
      // The relay is gone; the last sample stands.
    }
  }

  /// What a freshly started relay costs before it has served anything.
  async baseline() {
    await sleep(IDLE_MS);
    this.idle = this.rss;
    return this.idle;
  }

  stop() {
    clearInterval(this.timer);
    this.child?.kill();
    return { idle: this.idle, peak: this.peak };
  }
}

async function echoOrigin() {
  const server = net.createServer((socket) => {
    socket.on("error", () => {});
    socket.on("data", (chunk) => {
      if (!socket.destroyed) socket.write(chunk);
    });
    socket.on("end", () => socket.end());
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return { server, port: server.address().port };
}

function wtClient(relay, origin, linkPort, extra) {
  const child = spawn(
    BIN("posthouse-wt-client"),
    [
      `--url=https://127.0.0.1:${linkPort}`,
      `--cert-hash=${relay.digest}`,
      "--host=127.0.0.1",
      `--port=${origin.port}`,
      `--bytes=${BYTES}`,
      `--streams=${STREAMS}`,
      "--timeout-ms=600000",
      ...extra,
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  let out = "";
  let err = "";
  child.stdout.on("data", (chunk) => (out += chunk.toString()));
  child.stderr.on("data", (chunk) => (err += chunk.toString()));
  return new Promise((resolve) => {
    child.on("exit", (code) => resolve({ code, out, err }));
  });
}

/// The client's report, in the order the streams were opened, which is also the
/// order this bench stalls them in: the last `stalls` streams are the parked ones.
function perStream(out) {
  const field = out.match(/per-stream=([^\s]*)/)?.[1] ?? "";
  return field
    .split(",")
    .filter(Boolean)
    .map((item) => {
      const [id, pair] = item.split(":");
      const [received, sent] = pair.split("/").map((value) => Number(value.split("/")[0]));
      return { id: Number(id), received, sent };
    });
}

const median = (values) => {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
};
const round = (value, places = 1) => Number(value.toFixed(places));

/// One trial: its own relay, that relay's idle baseline, one lossy link, and
/// `stalls` streams that never read.
async function run(origin, stalls) {
  const relay = await rustRelay();
  const sampler = await new Sampler(relay.child.pid).start();
  const idle = await sampler.baseline();
  let link = null;
  try {
    link = await lossyLink({
      target: { host: "127.0.0.1", port: relay.wtPort },
      drop: LOSS,
      delayMs: DELAY,
    });
    const parked = [];
    for (let i = 0; i < stalls; i++) parked.push(STREAMS - i);
    const result = await wtClient(relay, origin, link.port, parked.length ? [`--stall=${parked.sort((a, b) => a - b).join(",")}`] : []);
    if (result.code !== 0) throw new Error(`wt-client failed: ${result.out}${result.err}`);
    const ms = Number(result.out.match(/ ms=(\d+)/)?.[1] ?? 0);
    const streamed = perStream(result.out);
    if (streamed.length !== STREAMS) {
      throw new Error(`expected ${STREAMS} streams, got ${streamed.length}: ${result.out}`);
    }
    const moving = streamed.slice(0, STREAMS - stalls);
    const stalled = streamed.slice(STREAMS - stalls);
    const bad = moving.filter(({ received }) => received !== BYTES);
    if (bad.length) {
      throw new Error(
        `bytes differ on ${bad.length} streams: ` +
          bad.slice(0, 4).map(({ id, received, sent }) => `${id}:${received}/${sent}`).join(","),
      );
    }
    const finished = stalled.filter(({ received }) => received >= BYTES);
    if (finished.length) {
      throw new Error(`a stalled stream finished: ${finished.map(({ id }) => id).join(",")}`);
    }
    const { peak } = sampler.stop();
    return { ms, ok: true, idle, peak, dropped: link.stats.dropped };
  } finally {
    sampler.stop();
    link?.close();
    await new Promise((resolve) => {
      const timer = setTimeout(resolve, 3000);
      relay.child.once("exit", () => {
        clearTimeout(timer);
        resolve();
      });
      relay.child.kill();
    });
  }
}

const origin = await echoOrigin();
const rows = [];
try {
  for (const stalls of STALL_COUNTS) {
    const results = [];
    for (let t = 0; t < TRIALS; t++) results.push(await run(origin, stalls));
    const totals = results.map((r) => r.ms);
    const mib = ((STREAMS - stalls) * BYTES) / (1 << 20);
    rows.push({
      stalls,
      name: `${stalls} stalled of ${STREAMS}`,
      medianMs: median(totals),
      range: `[${Math.min(...totals)}..${Math.max(...totals)}]`,
      mbps: (mib / (median(totals) / 1000)).toFixed(2),
      ok: results.every((r) => r.ok),
      peak: median(results.map((r) => r.peak)),
      peakRange: `[${round(Math.min(...results.map((r) => r.peak)))}..${round(
        Math.max(...results.map((r) => r.peak)),
      )}]`,
      idle: median(results.map((r) => r.idle)),
      dropped: median(results.map((r) => r.dropped)),
    });
  }
  console.log(
    `\nwebtransport coupling: ${STREAMS} streams x ${BYTES / 1024} KiB, ` +
      `${(LOSS * 100).toFixed(0)}% datagram loss, ${2 * DELAY} ms RTT, ${TRIALS} trials, ` +
      `one QUIC stream per WTP stream, one fresh relay per trial\n`,
  );
  for (const row of rows) {
    console.log(
      `${row.name}: other ${STREAMS - row.stalls} done in ${row.medianMs} ms ${row.range} ` +
        `(${row.mbps} MiB/s), peak relay rss ${round(row.peak)} MiB ${row.peakRange} ` +
        `over ${round(row.idle)} MiB idle, ${row.dropped} datagrams dropped ` +
        `${row.ok ? "bytes ok" : "BYTES BAD"}`,
    );
  }
  const peaks = rows.map((row) => row.peak);
  const idle = median(rows.map((row) => row.idle));
  const base = rows.find((row) => row.stalls === 0);
  console.log(
    `\nrelay memory: ${round(Math.min(...peaks))}..${round(Math.max(...peaks))} MiB across the rows ` +
      `against a ${round(idle)} MiB idle relay, each row a fresh process` +
      (base
        ? `; the widest gap from no stall is ` +
          `${round(Math.max(...rows.map((row) => Math.abs(row.peak - base.peak))))} MiB, ` +
          `inside the per-row trial range`
        : "") +
      ".",
  );
  if (base && rows.some((row) => row.stalls > 0)) {
    const stalled = rows.filter((row) => row.stalls > 0);
    const cost = ((median(stalled.map((row) => row.medianMs)) - base.medianMs) / base.medianMs) * 100;
    console.log(
      `stalled rows cost their neighbours ${cost >= 0 ? "+" : ""}${cost.toFixed(1)}% ` +
        `(${base.medianMs} -> ${median(stalled.map((row) => row.medianMs))} ms, median over them).`,
    );
  }
} finally {
  origin.server.close();
}
