// B13's gate: a user admitted while the relay is saturated is still served.
//
//   node test/saturation.mjs
//
// posthouse#13: a fresh WebTransport user's response could be queued before the
// QUIC stream that carries it existed, and the carrier then had no event left
// that could serve it — the session was admitted, the relay went idle, and the
// request never completed (§3.5.1). Two cases, in the order they were found:
//
//   1. the ordering, deterministically: a client that holds its per-stream
//      stream back behind its `CONNECT` (`--open-delay-ms`) against an idle
//      relay. Before the fix this hangs until the probe's timeout; after it the
//      response arrives immediately. This is the same ordering saturation
//      produces, with no load to reproduce it.
//   2. saturation, as the issue reproduces it: three probes launched at a relay
//      held at one core by two bulk generators, the load killed six seconds
//      later, and every probe asserted to complete inside a bound. A gate on a
//      quiet relay cannot see this — which is why it survived this long.
//
// The client is `posthouse-loadgen` (bench/profile), which drives the same
// WebTransport carrier as the profile harness.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const EXE = process.platform === "win32" ? ".exe" : "";

/// The relay, and the generator that plays client, origin and load.
function bin(name, dir) {
  for (const profile of ["release", "debug"]) {
    const candidate = path.join(HERE, "..", dir, "target", profile, `${name}${EXE}`);
    if (fs.existsSync(candidate)) return candidate;
  }
  throw new Error(
    `build first: ${dir === "bench/profile" ? "cargo build --release --manifest-path bench/profile/Cargo.toml" : "cargo build --release"}`,
  );
}
const RELAY = () => bin("posthouse", ".");
const LOADGEN = () => bin("posthouse-loadgen", "bench/profile");

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function start(argv, { collect = true } = {}) {
  const child = spawn(argv[0], argv.slice(1), { stdio: ["ignore", "pipe", "pipe"] });
  const out = [];
  const err = [];
  if (collect) {
    child.stdout.on("data", (chunk) => out.push(...chunk.toString().split(/\r?\n/).filter(Boolean)));
    child.stderr.on("data", (chunk) => err.push(...chunk.toString().split(/\r?\n/).filter(Boolean)));
  }
  // Attached at spawn, never when the caller starts watching: a process that
  // exits before the listener exists emits `exit` once and never again, so a
  // probe that completed inside the load window must be caught here or it is
  // indistinguishable from one that hung — which is how posthouse#13's own
  // non-recovery script could report "still hung" without ever looking.
  const done = new Promise((resolve) => child.on("exit", (code) => resolve(code)));
  return { child, out, err, done };
}

function stop(handle) {
  try {
    handle.child.kill("SIGKILL");
  } catch {}
}

function waitForLine(handle, pattern, timeoutMs = 20_000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`no line matching ${pattern}`)), timeoutMs);
    const tick = () => {
      const hit = handle.out.find((line) => pattern.test(line));
      if (hit) {
        clearTimeout(timer);
        resolve(hit);
        return;
      }
      setTimeout(tick, 10);
    };
    tick();
  });
}

/// The relay with both carriers, one worker thread so a bulk load can really
/// occupy it (the profile harness passes the same flags), and the addresses and
/// digest a WebTransport client pins.
async function relay() {
  const handle = start([
    RELAY(),
    "--port=0",
    "--wt-port=0",
    "--allow-private",
    "--ports=any",
    "--max-streams=256",
    "--max-conn-per-ip=200000",
    "--max-sessions=200000",
    "--idle-ms=600000",
    "--grace-ms=1000",
    "--retained-bytes=8388608",
    "--threads=1",
  ]);
  const ws = await waitForLine(handle, /posthouse listening on /);
  const wt = await waitForLine(handle, /posthouse webtransport on /);
  const carrier = [
    "--carrier=wt",
    `--port=${ws.match(/127\.0\.0\.1:(\d+)/)[1]}`,
    `--wt-port=${wt.match(/127\.0\.0\.1:(\d+)/)[1]}`,
    `--cert-hash=${wt.match(/cert-sha256=([0-9a-f:]+)/)[1]}`,
  ];
  return { handle, carrier };
}

/// An origin process: `bytes` sent as soon as a stream is accepted, then close.
async function origin(bytes, extra = []) {
  const handle = start([LOADGEN(), "--mode=origin", "--port=0", `--bytes=${bytes}`, ...extra]);
  const line = await waitForLine(handle, /origin listening on /);
  return { handle, port: line.match(/:(\d+)/)[1] };
}

/// One probe process. `--probes=1` keeps "a probe" and "a process" the same
/// thing, which is what the issue's non-recovery measurement needs.
function probe(carrier, smallPort, args) {
  return start([
    LOADGEN(),
    "--mode=probe",
    ...carrier,
    "--probes=1",
    "--probe-interval-ms=0",
    `--small-port=${smallPort}`,
    ...args,
  ]);
}

function summaryOf(handle) {
  return handle.out.find((line) => line.startsWith("SUMMARY")) ?? null;
}

/// Case 1: the ordering that wedges, with no load in the way.
async function streamHeldBehindConnect() {
  const started = Date.now();
  const { handle: relayHandle, carrier } = await relay();
  const small = await origin(1024, ["--small"]);
  try {
    const handle = probe(carrier, small.port, ["--open-delay-ms=400", "--timeout-secs=10"]);
    const code = await handle.done;
    const summary = summaryOf(handle);
    assert.equal(code, 0, `the probe did not complete: ${handle.err.join(" | ").slice(-400)}`);
    assert.ok(summary, "the probe printed no SUMMARY");
    assert.match(summary, /probe_failed=0/, `the probe failed: ${summary}`);
    console.log(
      `held-behind-connect: completed in ${Date.now() - started} ms — ${summary.slice(0, 120)}`,
    );
  } finally {
    stop(small.handle);
    stop(relayHandle);
  }
}

/// Case 2: probes admitted under saturation, the load taken away, and every one
/// of them still required to complete. Two shapes in one loaded window: three
/// separate single-probe processes (what the issue's non-recovery test ran) and
/// the twenty-probe window whose `` failed'' count is the published figure.
async function probesAdmittedUnderLoad() {
  const { handle: relayHandle, carrier } = await relay();
  const stream = await origin(4 * 1024 * 1024 * 1024);
  const small = await origin(1024, ["--small"]);
  const bulks = [];
  try {
    for (let i = 0; i < 2; i++) {
      bulks.push(
        start([
          LOADGEN(),
          "--mode=bulk",
          ...carrier,
          "--sessions=8",
          "--streams=1",
          "--bytes=4294967296",
          "--concurrency=8",
          "--stall=0",
          `--origin-port=${stream.port}`,
          "--timeout-secs=900",
        ]),
      );
    }
    // The load has to be running, not starting, before a probe is admitted into
    // it: a window that opens on a relay that is still ramping measures nothing.
    await sleep(2500);
    assert.ok(
      bulks.every((bulk) => bulk.child.exitCode === null),
      "the bulk load finished before any probe was admitted; raise --bytes",
    );
    const launched = Date.now();
    const separate = [0, 1, 2].map(() => probe(carrier, small.port, ["--timeout-secs=60"]));
    const window = start([
      LOADGEN(),
      "--mode=probe",
      ...carrier,
      "--probes=20",
      "--probe-interval-ms=100",
      `--small-port=${small.port}`,
      // A probe that has not answered in three seconds is being measured as a
      // failure rather than waited on: the defect is a missing wake, so a wedged
      // probe would otherwise hold the gate for its whole timeout.
      "--timeout-secs=3",
    ]);
    await sleep(6000);
    for (const bulk of bulks) stop(bulk);
    const dropped = Date.now();
    const wedgeBound = (handle) =>
      Promise.race([
        handle.done,
        new Promise((resolve) => setTimeout(() => resolve(null), 20_000)),
      ]);
    const outcomes = await Promise.all(
      separate.map(async (handle) => {
        const code = await wedgeBound(handle);
        if (code === null) stop(handle);
        return { code, summary: summaryOf(handle), handle };
      }),
    );
    const strayed = outcomes.filter((outcome) => outcome.code !== 0 || !outcome.summary);
    assert.equal(
      strayed.length,
      0,
      "probes admitted under load did not complete inside 20 s of the load stopping: " +
        strayed.map((one) => one.handle.err.join(" ").slice(-200)).join(" | "),
    );

    const windowCode = await wedgeBound(window);
    const windowSummary = summaryOf(window);
    if (windowCode === null) stop(window);
    assert.equal(windowCode, 0, `the probe window did not finish: ${window.err.join(" | ").slice(-300)}`);
    assert.ok(windowSummary, "the probe window printed no SUMMARY");
    const failed = Number(windowSummary.match(/probe_failed=(\d+)/)?.[1] ?? "-1");
    assert.equal(
      failed,
      0,
      `probes admitted under load never completed: ${windowSummary.slice(0, 200)}`,
    );
    console.log(
      `under-load: 3/3 single probes and 20/20 in the probe window completed, ` +
        `${((dropped - launched) / 1000).toFixed(1)} s after the probes were admitted`,
    );
    console.log(`  ${windowSummary.slice(0, 150)}`);
  } finally {
    for (const bulk of bulks) stop(bulk);
    stop(small.handle);
    stop(stream.handle);
    stop(relayHandle);
  }
}

await streamHeldBehindConnect();
await probesAdmittedUnderLoad();
console.log("saturation: ok");
