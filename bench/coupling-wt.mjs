// Carrier coupling on the WebTransport carrier: what one stalled stream costs
// its neighbours when every WTP stream has its own QUIC stream.
//
//   cargo build --release
//   node bench/coupling-wt.mjs                 # 32 streams, 5% loss, 3 trials
//   node bench/coupling-wt.mjs --streams=8 --trials=1 --loss=0.01
//   node bench/coupling-wt.mjs --delay=20      # propagation delay; see below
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

import { execFileSync, spawn } from "node:child_process";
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
const EXE = process.platform === "win32" ? ".exe" : "";

const BIN = (name) => {
  for (const profile of ["release", "debug"]) {
    const candidate = path.join(HERE, "..", "target", profile, `${name}${EXE}`);
    if (fs.existsSync(candidate)) return candidate;
  }
  throw new Error(`build first: cargo build --release (looking for ${name})`);
};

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

function perStream(out) {
  const field = out.match(/per-stream=([^\s]*)/)?.[1] ?? "";
  const map = new Map();
  for (const item of field.split(",").filter(Boolean)) {
    const [id, pair] = item.split(":");
    const [received, sent] = pair.split("/").map((value) => Number(value.split("/")[0]));
    map.set(Number(id), { received, sent });
  }
  return map;
}

function rssMb(pid) {
  try {
    if (process.platform === "win32") {
      const out = execFileSync(
        "powershell",
        ["-NoProfile", "-Command", `(Get-Process -Id ${pid}).WorkingSet64`],
        { encoding: "utf8" },
      ).trim();
      return Number(out) / (1 << 20);
    }
    const status = fs.readFileSync(`/proc/${pid}/status`, "utf8");
    const match = status.match(/VmRSS:\s+(\d+) kB/);
    return match ? Number(match[1]) / 1024 : null;
  } catch {
    return null;
  }
}

const median = (values) => {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
};

async function run(relay, origin, stall) {
  const link = await lossyLink({ target: { host: "127.0.0.1", port: relay.wtPort }, drop: LOSS, delayMs: DELAY });
  let peakRss = 0;
  const sampler = setInterval(() => {
    const value = rssMb(relay.child.pid);
    if (value !== null && value > peakRss) peakRss = value;
  }, process.platform === "win32" ? 500 : 50);
  try {
    const result = await wtClient(relay, origin, link.port, stall ? [`--stall=${STREAMS}`] : []);
    if (result.code !== 0) throw new Error(`wt-client failed: ${result.out}${result.err}`);
    const ms = Number(result.out.match(/ ms=(\d+)/)?.[1] ?? 0);
    const streamed = perStream(result.out);
    const moving = [...streamed].filter(([id]) => id !== STREAMS);
    if (moving.length !== STREAMS - 1) {
      throw new Error(`expected ${STREAMS - 1} moving streams, got ${moving.length}: ${result.out}`);
    }
    const bad = moving.filter(([, { received }]) => received !== BYTES);
    if (bad.length) {
      throw new Error(
        `bytes differ on ${bad.length} streams: ` +
          bad.slice(0, 4).map(([id, { received, sent }]) => `${id}:${received}/${sent}`).join(","),
      );
    }
    return { ms, ok: true, peakRss, dropped: link.stats.dropped };
  } finally {
    clearInterval(sampler);
    link.close();
  }
}

const origin = await echoOrigin();
const relay = await rustRelay();
const rows = [];
try {
  for (const [name, stall] of [
    ["no stalled stream", false],
    ["one stalled stream", true],
  ]) {
    const results = [];
    for (let t = 0; t < TRIALS; t++) results.push(await run(relay, origin, stall));
    const totals = results.map((r) => r.ms);
    const mib = ((STREAMS - 1) * BYTES) / (1 << 20);
    rows.push({
      name,
      medianMs: median(totals),
      range: `[${Math.min(...totals)}..${Math.max(...totals)}]`,
      mbps: (mib / (median(totals) / 1000)).toFixed(2),
      ok: results.every((r) => r.ok),
      rss: median(results.map((r) => r.peakRss)),
      dropped: median(results.map((r) => r.dropped)),
    });
  }
  console.log(
    `\nwebtransport coupling: ${STREAMS} streams x ${BYTES / 1024} KiB, ` +
      `${(LOSS * 100).toFixed(0)}% datagram loss, ${2 * DELAY} ms RTT, ${TRIALS} trials, ` +
      `one QUIC stream per WTP stream\n`,
  );
  for (const row of rows) {
    console.log(
      `${row.name}: other ${STREAMS - 1} done in ${row.medianMs} ms ${row.range} ` +
        `(${row.mbps} MiB/s), peak relay rss ${row.rss.toFixed(1)} MiB, ` +
        `${row.dropped} datagrams dropped ${row.ok ? "bytes ok" : "BYTES BAD"}`,
    );
  }
  const cost = ((rows[1].medianMs - rows[0].medianMs) / rows[0].medianMs) * 100;
  console.log(
    `\none stalled stream costs its ${STREAMS - 1} neighbours ` +
      `${cost >= 0 ? "+" : ""}${cost.toFixed(1)}% ` +
      `(${rows[0].medianMs} -> ${rows[1].medianMs} ms).`,
  );
} finally {
  relay.child.kill();
  origin.server.close();
}
