// The driver for posthouse's per-user profile. It starts the relay and the origins
// as their own processes, runs the load generator (also its own process), and
// prints one line per measurement with the host and the generator's own cost in
// it.
//
//   node bench/profile/run.mjs --suite=quick
//   node bench/profile/run.mjs --suite=full --pin
//   node bench/profile/run.mjs --only=bulk --carrier=ws --bytes=268435456 \
//       --flame=reports/flame-ws.svg
//
// Nothing here is timed in-process: the relay, the origin and the generator are
// three processes, and the generator reads the relay's utime+stime from /proc
// itself. On a host where that is not possible the column says `na` instead of
// borrowing a number.

import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(HERE, "..", "..");
const EXE = process.platform === "win32" ? ".exe" : "";
const LOADGEN = path.join(HERE, "target", "release", `posthouse-loadgen${EXE}`);

const args = Object.fromEntries(
  process.argv.slice(2).map((a) => {
    const [k, v] = a.replace(/^--/, "").split("=");
    return [k, v ?? "true"];
  }),
);
const SUITE = args.suite ?? "quick";
const PIN = args.pin === "true";
const ONLY = args.only;
const ATTACH = args.attach;

const RELAY = args.relay
  ? path.resolve(args.relay)
  : path.join(ROOT, "target", "release", `posthouse${EXE}`);

const HOST = `${os.type()} ${os.release()} ${os.arch()} ${os.cpus().length}cpus ${
  os.cpus()[0]?.model ?? ""
}`.replace(/\s+/g, "_");

let failures = 0;
const rows = [];

function note(message) {
  console.error(`# ${message}`);
}

/** Everything a child needs to be started with a file-descriptor limit that
 * allows thousands of sessions. Without it the runner's 1024 soft limit fails
 * the run before the relay is ever the limit. */
function spawnLimited(command, argv, options = {}) {
  if (process.platform === "win32") {
    return spawn(command, argv, { stdio: ["ignore", "pipe", "pipe"], ...options });
  }
  return spawn(
    "bash",
    ["-c", 'ulimit -n 131072 2>/dev/null || true; exec "$@"', "--", command, ...argv],
    { stdio: ["ignore", "pipe", "pipe"], ...options },
  );
}

/** The relay's allocator counters, when it was built with `alloc-stats`. */
function allocationCounters(state) {
  let latest = null;
  for (const line of state.out) {
    const match = line.match(/^allocations=(\d+) bytes=(\d+)$/);
    if (match) latest = { allocations: Number(match[1]), bytes: Number(match[2]) };
  }
  return latest;
}

function startProcess(argv, label, onLine) {
  const proc = spawnLimited(argv[0], argv.slice(1));
  const out = [];
  const rl = readline.createInterface({ input: proc.stdout });
  rl.on("line", (line) => {
    out.push(line);
    if (onLine) onLine(line);
  });
  let stderr = "";
  proc.stderr.on("data", (chunk) => {
    stderr += chunk.toString();
    if (stderr.length > 8000) stderr = stderr.slice(-8000);
  });
  proc.on("exit", (code, signal) => {
    if (code !== 0 && code !== null && !proc.expected) {
      note(`${label} exited code=${code} signal=${signal}: ${stderr.trim().split("\n").slice(-4).join(" | ")}`);
    }
  });
  return { proc, out, stderr: () => stderr };
}

function waitForLine(state, pattern, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    const seen = [];
    const timer = setTimeout(() => reject(new Error(`timed out waiting for ${pattern}`)), timeoutMs);
    const tick = () => {
      for (const line of state.out) {
        if (pattern.test(line)) {
          clearTimeout(timer);
          resolve(line);
          return;
        }
      }
      if (seen.length !== state.out.length) {
        seen.length = 0;
        seen.push(...state.out);
      }
      setTimeout(tick, 10);
    };
    tick();
  });
}

async function startRelay({ threads = 1 } = {}) {
  const argv = [
    RELAY,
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
  ];
  if (threads > 0) argv.push(`--threads=${threads}`);
  if (PIN && process.platform === "linux") {
    argv.splice(0, 0, "taskset", "-c", "0-1");
  }
  const state = startProcess(argv, "relay");
  const wsLine = await waitForLine(state, /posthouse listening on /);
  const wsPort = Number(wsLine.match(/127\.0\.0\.1:(\d+)/)[1]);
  const wtLine = await waitForLine(state, /posthouse webtransport on /);
  const wtPort = Number(wtLine.match(/127\.0\.0\.1:(\d+)/)[1]);
  const digest = wtLine.match(/cert-sha256=([0-9a-f:]+)/)[1];
  return { state, wsPort, wtPort, digest, pid: state.proc.pid };
}

async function startOrigin({ bytes, hold, small }) {
  const argv = [LOADGEN, "--mode=origin", "--port=0"];
  if (hold) argv.push("--hold");
  else argv.push(`--bytes=${bytes}`);
  if (small) argv.push("--small");
  if (PIN && process.platform === "linux") argv.splice(0, 0, "taskset", "-c", "2-3");
  const state = startProcess(argv, "origin");
  const line = await waitForLine(state, /origin listening on /);
  return { state, port: Number(line.match(/127\.0\.0\.1:(\d+)/)[1]), pid: state.proc.pid };
}

function stop(state) {
  state.proc.expected = true;
  try {
    state.proc.kill("SIGKILL");
  } catch {}
}

function pinArgs() {
  return PIN && process.platform === "linux" ? ["taskset", "-c", "2-3"] : [];
}

function runLoadgen(argv, { timeoutMs = 600000 } = {}) {
  return new Promise((resolve) => {
    const state = startProcess([...pinArgs(), LOADGEN, ...argv], "loadgen");
    let summary = null;
    const timer = setTimeout(() => {
      note(`loadgen timed out: ${argv.join(" ")}`);
      try {
        state.proc.kill("SIGKILL");
      } catch {}
    }, timeoutMs);
    const rl = readline.createInterface({ input: state.proc.stdout });
    rl.on("line", (line) => {
      if (line.startsWith("SUMMARY")) summary = line;
      else if (line.startsWith("loadgen mode=")) note(line);
    });
    state.proc.on("exit", (code) => {
      clearTimeout(timer);
      resolve({ code, summary, stderr: state.stderr(), out: state.out });
    });
  });
}

/** The relay's CPU while a load generator runs, for hosts where the generator
 * cannot read /proc itself. Asynchronous on purpose: WAYF-58 was a synchronous
 * Windows spawn inside the timed process. */
async function relayCpuUs(pid) {
  if (process.platform !== "win32" || !pid) return null;
  return new Promise((resolve) => {
    const child = spawn(
      "powershell",
      ["-NoProfile", "-Command", `(Get-Process -Id ${pid}).CPU`],
      { stdio: ["ignore", "pipe", "ignore"] },
    );
    let text = "";
    child.stdout.on("data", (chunk) => (text += chunk));
    child.on("exit", () => {
      const seconds = Number(text.trim());
      resolve(Number.isFinite(seconds) ? Math.round(seconds * 1e6) : null);
    });
  });
}

async function measure(label, relay, extra, extraArgs = []) {
  const allocBefore = args.alloc ? allocationCounters(relay.state) : null;
  const before = await relayCpuUs(relay.pid);
  const started = Date.now();
  const result = await runLoadgen(extraArgs);
  const wallMs = Date.now() - started;
  const after = await relayCpuUs(relay.pid);
  const summary = result.summary ?? "(no SUMMARY)";
  const cpu =
    before != null && after != null
      ? ` driver_relay_cpu_us=${after - before}`
      : "";
  let allocs = "";
  if (allocBefore) {
    // Give the relay's reporter one more tick so the "after" reading includes
    // the whole run.
    await new Promise((resolve) => setTimeout(resolve, 600));
    const allocAfter = allocationCounters(relay.state);
    const bytes = Number(summary.match(/ bytes=(\d+)/)?.[1] ?? 0);
    if (allocAfter) {
      const calls = allocAfter.allocations - allocBefore.allocations;
      const frames = Math.max(1, Math.round(bytes / 65536));
      allocs = ` allocations=${calls} allocated_bytes=${
        allocAfter.bytes - allocBefore.bytes
      } allocs_per_64kib_frame=${(calls / frames).toFixed(2)}`;
    }
  }
  const line = `${summary}${cpu}${allocs} label=${label} wall_ms=${wallMs} host=${HOST}`;
  rows.push(line);
  console.log(line);
  if (result.code !== 0 || !result.summary) {
    failures += 1;
    if (result.stderr) console.error(result.stderr.trim().split("\n").slice(-6).join("\n"));
  }
  return line;
}

function base(carrier, relay) {
  return [
    `--carrier=${carrier}`,
    `--port=${relay.wsPort}`,
    `--wt-port=${relay.wtPort}`,
    `--cert-hash=${relay.digest}`,
    `--relay-pid=${relay.pid}`,
  ];
}

async function withRelay(fn, options = {}) {
  const relay = await startRelay(options);
  try {
    return await fn(relay);
  } finally {
    stop(relay.state);
  }
}

async function handshakes(relay, origins, carrier, connections, concurrency = 32) {
  for (const hello of [true, false]) {
    const extra = hello ? [] : ["--no-hello"];
    await measure(
      `handshake_${carrier}${hello ? "" : "_transport_only"}_${connections}`,
      relay,
      {},
      [
        "--mode=handshake",
        ...base(carrier, relay),
        `--connections=${connections}`,
        `--concurrency=${concurrency}`,
        `--timeout-secs=120`,
        ...extra,
      ],
    );
  }
}

async function holdSweep(origins, carrier, sessions, streams) {
  // A fresh relay per point: the baseline is only a baseline if nothing has
  // grown the process before it, and a freed session does not return its arena
  // to the OS (the `rss_after_close_bytes` column is that effect, measured).
  const relay = await startRelay();
  try {
  await measure(`hold_${carrier}_${sessions}x${streams}`, relay, {}, [
    "--mode=hold",
    ...base(carrier, relay),
    `--sessions=${sessions}`,
    `--streams=${streams}`,
    "--seconds=5",
    "--concurrency=128",
    `--origin-port=${origins.hold.port}`,
    "--timeout-secs=300",
  ]);
  } finally {
    stop(relay.state);
  }
}

async function bulk(relay, origins, carrier, { sessions = 1, streams = 1, bytes = 268435456, stall = 0 } = {}) {
  await measure(`bulk_${carrier}_${sessions}x${streams}_${bytes}${stall ? `_stall${stall}` : ""}`, relay, {}, [
    "--mode=bulk",
    ...base(carrier, relay),
    `--sessions=${sessions}`,
    `--streams=${streams}`,
    `--bytes=${bytes}`,
    `--stall=${stall}`,
    "--concurrency=16",
    `--origin-port=${origins.stream.port}`,
    "--timeout-secs=900",
  ]);
}

/** The relay is saturated by two *other* generator processes, then this process
 * sends a fresh user's small request twenty times. The probe's own CPU is in its
 * SUMMARY; the relay's utilization over the probe window is there too, so a
 * reader can see whether the box was actually busy. */
async function tail(relay, origins, carrier, stall = 0) {
  const bulks = [];
  for (let i = 0; i < 2; i++) {
    bulks.push(
      startProcess(
        [
          ...pinArgs(),
          LOADGEN,
          "--mode=bulk",
          ...base(carrier, relay),
          // Below the WebTransport carrier's multi-stream stall (see the bulk
          // comment): saturation has to last long enough for twenty probes, and
          // a run that stops mid-transfer saturates nothing.
          "--sessions=8",
          carrier === "wt" ? "--streams=1" : "--streams=4",
          `--bytes=${carrier === "wt" ? 128 * 1024 * 1024 : 4 * 1024 * 1024 * 1024}`,
          "--concurrency=8",
          `--stall=${carrier === "wt" ? 0 : stall}`,
          `--origin-port=${origins.stream.port}`,
          "--timeout-secs=180",
        ],
        `bulk generator ${i}`,
      ),
    );
  }
  await new Promise((resolve) => setTimeout(resolve, 1500));
  const line = await measure(`tail_${carrier}${stall ? `_stall${stall}` : ""}`, relay, {}, [
    "--mode=probe",
    ...base(carrier, relay),
    "--probes=20",
    "--probe-interval-ms=100",
    `--small-port=${origins.small.port}`,
    "--timeout-secs=120",
  ]);
  for (const bulk of bulks) stop(bulk);
  return line;
}

async function main() {
  if (!fs.existsSync(RELAY)) throw new Error(`missing ${RELAY}; cargo build --release at the repo root`);
  if (!fs.existsSync(LOADGEN)) throw new Error(`missing ${LOADGEN}; cargo build --release in bench/profile/`);

  const origins = {
    stream: await startOrigin({ bytes: 1024 * 1024 * 1024 }),
    small: await startOrigin({ bytes: 1024, small: true }),
    hold: await startOrigin({ hold: true }),
  };

  try {
    const carriers = args.carrier ? [args.carrier] : ["ws", "wt"];
    await withRelay(async (relay) => {
      for (const carrier of carriers) {
        if (!ONLY || ONLY === "handshake") {
          const connections = SUITE === "full" ? 1000 : 200;
          await handshakes(relay, origins, carrier, connections);
          if (SUITE === "full") {
            await measure(
              `handshake_${carrier}_unloaded`,
              relay,
              {},
              [
                "--mode=handshake",
                ...base(carrier, relay),
                "--connections=100",
                "--concurrency=1",
                "--timeout-secs=120",
              ],
            );
          }
        }
        if (!ONLY || ONLY === "hold") {
          // 5000 idle sessions is a WebSocket point: each WebTransport
          // connection costs the *generator* a QUIC state machine too, and at
          // 5000 the client's own RSS is the limit, not the relay's. The 1000
          // point is run on both carriers, and the report says why.
          const points =
            SUITE === "full" && carrier === "ws" ? [100, 1000, 5000] : [100, 1000];
          for (const sessions of points) await holdSweep(origins, carrier, sessions, 1);
          await holdSweep(origins, carrier, 1000, 4);
        }
        if (!ONLY || ONLY === "bulk") {
          if (args.bytes || args.sessions || args.streams) {
            // An explicit shape: one run, no suite, so the WebTransport
            // boundary can be bracketed without running everything else.
            await bulk(relay, origins, carrier, {
              sessions: Number(args.sessions ?? 1),
              streams: Number(args.streams ?? 1),
              bytes: Number(args.bytes ?? 67108864),
            });
          } else {
          const bytes = SUITE === "full" ? 256 * 1024 * 1024 : 64 * 1024 * 1024;
          await bulk(relay, origins, carrier, { bytes });
          if (carrier === "wt") {
            // The WebTransport carrier stalls a session after about 64 MiB with
            // several streams (reported in reports/WAYF-60.md, measured by this
            // harness): 4 × 16 MiB completes, 4 × 32 MiB stops mid-transfer. The
            // steady-state numbers are taken below that boundary.
            // One stream per session: the carrier stalls a session with several
            // large streams (reports/WAYF-60.md), so a multi-stream WT number
            // would be a number for a stall.
            await bulk(relay, origins, carrier, { sessions: 4, streams: 1, bytes: 64 * 1024 * 1024 });
          } else {
            await bulk(relay, origins, carrier, { sessions: 8, streams: 4, bytes });
            await bulk(relay, origins, carrier, { sessions: 8, streams: 4, bytes, stall: 1 });
          }
          }
        }
        if (!ONLY || ONLY === "tail") {
          await tail(relay, origins, carrier);
          if (carrier === "ws") await tail(relay, origins, carrier, 2);
        }
      }

      if (ATTACH) {
        await attached(relay, origins, ATTACH);
      }
    });
  } finally {
    for (const origin of Object.values(origins)) stop(origin.state);
  }

  console.error(`# ${rows.length} measurements, ${failures} failed`);
  if (failures > 0) process.exit(1);
}

/** Attaches `perf` to the relay for one saturated bulk run: a sampled stack
 * profile for the flamegraph, and hardware counters for cycles and instructions
 * per byte. `perf trace` adds syscall counts if it is allowed to run. */
async function attached(relay, origins, outDir) {
  const carrier = args.carrier ?? "ws";
  const seconds = Number(args["flame-seconds"] ?? 12);
  fs.mkdirSync(outDir, { recursive: true });
  const tag = `${carrier}`;
  const jobs = [
    {
      name: "flame",
      // Dwarf call graphs (`-g`): on this release build `--call-graph fp`
      // produced reversed, unusable stacks, while `-g` resolves the socket and
      // quinn frames well enough to show where the bytes are copied.
      argv: ["record", "-F", "499", "-g", "-p", String(relay.pid), "-o", path.join(outDir, `flame-${tag}.data`), "--", "sleep", String(seconds)],
    },
    {
      name: "stat",
      argv: ["stat", "-p", String(relay.pid), "-e", "cycles,instructions,branches,branch-misses,cache-misses", "-o", path.join(outDir, `perf-${tag}.txt`), "--", "sleep", String(seconds)],
    },
    args["attach-trace"]
      ? {
          name: "trace",
          argv: ["trace", "-p", String(relay.pid), "-s", "-o", path.join(outDir, `syscalls-${tag}.txt`), "--", "sleep", String(seconds)],
          sudo: true,
        }
      : null,
  ];
  const running = [];
  for (const job of jobs.filter(Boolean)) {
    const argv = job.sudo ? ["sudo", "-n", "perf", ...job.argv] : ["perf", ...job.argv];
    const child = spawn(argv[0], argv.slice(1), { stdio: ["ignore", "pipe", "pipe"] });
    let stderr = "";
    child.stderr.on("data", (chunk) => (stderr += chunk));
    child.on("exit", (code) => {
      if (code !== 0) note(`perf ${job.name} exited ${code}: ${stderr.trim().split(String.fromCharCode(10)).slice(-2).join(" | ")}`);
    });
    running.push(child);
  }
  await new Promise((resolve) => setTimeout(resolve, 1500));
  // A shape the carrier can finish: on WebTransport a session stalls after
  // ~64-128 MiB with several streams (reports/WAYF-60.md), so the profiled load
  // is one stream per session there.
  await runLoadgen([
    "--mode=bulk",
    ...base(carrier, relay),
    "--sessions=4",
    carrier === "wt" ? "--streams=1" : "--streams=2",
    `--bytes=${carrier === "wt" ? 32 * 1024 * 1024 : 1024 * 1024 * 1024}`,
    "--concurrency=4",
    `--origin-port=${origins.stream.port}`,
    carrier === "wt" ? "--timeout-secs=120" : "--timeout-secs=300",
  ]);
  await Promise.all(running.map((child) => new Promise((resolve) => child.exitCode != null ? resolve() : child.on("exit", resolve))));
  note(`perf artifacts in ${outDir}`);
}

main().catch((err) => {
  console.error(err.stack ?? String(err));
  process.exit(1);
});
