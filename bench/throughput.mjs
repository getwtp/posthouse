// The Rust relay against the Node reference (or against another Rust build),
// per core, on one machine.
//
//   node bench/throughput.mjs                          # Node vs Rust, 256 MiB × 3
//   node bench/throughput.mjs --bytes=67108864 --trials=1
//   node bench/throughput.mjs --posthouse=target/release/posthouse-a.exe,target/release/posthouse-b.exe
//
// Every relay is a separate process fed by the same client and the same origin,
// so the client is the constant. The Rust relay runs with `--threads=1` and the
// Node relay is single-threaded by construction, which is what makes the
// comparison a per-core one.
//
// Trials are interleaved *by trial*, not by relay: trial 1 of every relay runs
// before trial 2 of any. A machine shared with other work drifts, and this is
// what stops a drift from being reported as a difference between builds. Each
// relay's own CPU time is accounted per trial (utime+stime from /proc on Linux,
// Get-Process on Windows), and MiB per relay-CPU-second is reported alongside
// the wall rate: it is the half of the measurement the client cannot cap.

import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as P from "../../relay/src/protocol.mjs";
import { TestClient } from "../../relay/test/client.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const args = Object.fromEntries(
  process.argv.slice(2).map((a) => {
    const [k, v] = a.replace(/^--/, "").split("=");
    return [k, v ?? "true"];
  }),
);
const BYTES = Number(args.bytes ?? 256 * 1024 * 1024);
const TRIALS = Number(args.trials ?? 3);
const CHUNK = 64 * 1024;

const pattern = Buffer.alloc(CHUNK);
for (let i = 0; i < CHUNK; i++) pattern[i] = (i * 131 + 7) & 0xff;
const expected = (() => {
  const hash = crypto.createHash("sha256");
  for (let sent = 0; sent < BYTES; sent += CHUNK) {
    hash.update(pattern.subarray(0, Math.min(CHUNK, BYTES - sent)));
  }
  return hash.digest("hex");
})();

function streamingOrigin() {
  const server = net.createServer(async (socket) => {
    socket.setMaxListeners(0);
    socket.on("error", () => {});
    let sent = 0;
    while (sent < BYTES && !socket.destroyed) {
      const take = Math.min(CHUNK, BYTES - sent);
      sent += take;
      if (!socket.write(pattern.subarray(0, take))) {
        await new Promise((resolve) => {
          socket.once("drain", resolve);
          socket.once("close", resolve);
        });
      }
    }
    socket.end();
  });
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve({ server, port: server.address().port })),
  );
}

function binary(name) {
  for (const profile of ["release", "debug"]) {
    const candidate = path.join(
      HERE,
      "..",
      "target",
      profile,
      `${name}${process.platform === "win32" ? ".exe" : ""}`,
    );
    if (fs.existsSync(candidate)) return candidate;
  }
  throw new Error(`build first: cargo build --release (looking for ${name})`);
}

async function freePort() {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1", () => {
      const port = server.address().port;
      server.close(() => resolve(port));
    });
  });
}

function waitFor(child, pattern) {
  return new Promise((resolve, reject) => {
    let buffered = "";
    const timer = setTimeout(() => reject(new Error(`timeout waiting for ${pattern}`)), 10_000);
    child.stdout.on("data", (chunk) => {
      buffered += chunk.toString();
      const match = buffered.match(pattern);
      if (match) {
        clearTimeout(timer);
        resolve(match);
      }
    });
  });
}

async function rustRelay(originPort, exe = binary("posthouse"), label = "Rust (posthouse, 1 thread)") {
  const port = await freePort();
  const child = spawn(
    exe,
    [`--port=${port}`, "--allow-private", `--ports=${originPort}`, "--threads=1"],
    { stdio: ["ignore", "pipe", "inherit"] },
  );
  await waitFor(child, /listening on 127\.0\.0\.1:(\d+)/);
  return { label, child, port };
}

async function nodeRelay(originPort) {
  const port = await freePort();
  const child = spawn(
    process.execPath,
    [
      path.join(HERE, "..", "..", "relay", "src", "relay.mjs"),
      String(port),
      "--allow-private",
      `--ports=${originPort}`,
    ],
    { stdio: ["ignore", "pipe", "inherit"] },
  );
  await waitFor(child, /relay listening on :(\d+)/);
  return { label: "Node (relay/src)", child, port };
}

// The Rust client, pulling the same payload. Used with `--client=rust` when the
// Node client is the ceiling rather than the relay.
function rustTrial(relayPort, originPort) {
  const started = Date.now();
  const child = spawn(
    binary("posthouse-client"),
    [
      `--url=ws://127.0.0.1:${relayPort}`,
      "--host=127.0.0.1",
      `--port=${originPort}`,
      `--bytes=${BYTES}`,
      "--streams=1",
      "--read-only",
    ],
    { stdio: ["ignore", "pipe", "inherit"] },
  );
  return new Promise((resolve, reject) => {
    let out = "";
    child.stdout.on("data", (chunk) => (out += chunk.toString()));
    child.on("exit", (code) => {
      if (code !== 0) return reject(new Error(`posthouse-client exited ${code}`));
      if (!/mismatches=0/.test(out)) return reject(new Error(`client reported: ${out}`));
      resolve({ seconds: (Date.now() - started) / 1000, mib: BYTES / 1048576 });
    });
  });
}

const CLIENT = args.client ?? "node";

/// One transfer through one relay, timed, byte-checked.
async function trial(relayPort, originPort) {
  if (CLIENT === "rust") return rustTrial(relayPort, originPort);
  const client = await TestClient.connectV2(relayPort);
  const hash = crypto.createHash("sha256");
  let got = 0;
  let grantAt = 0;
  const started = Date.now();
  const id = client.open("127.0.0.1", originPort);
  while (got < BYTES) {
    const frame = await client.next(
      (f) => f.stream === id && (f.type === P.T.DATA || f.type === P.T.FIN || f.type === P.T.RESET),
      60_000,
    );
    if (frame.type === P.T.RESET) {
      throw new Error(`stream ${id} reset: ${JSON.stringify(P.decodeReset(frame.payload))}`);
    }
    if (frame.type === P.T.FIN) break;
    hash.update(frame.payload);
    got += frame.payload.length;
    // Half the 256 KiB stream window: a threshold at or above the window would
    // wait for credit the relay is already out of.
    if (got - grantAt >= 131_072) {
      client.grant(id, got - grantAt);
      client.grant(0, got - grantAt);
      grantAt = got;
    }
  }
  const seconds = (Date.now() - started) / 1000;
  client.close();
  if (hash.digest("hex") !== expected) throw new Error("bytes differ: refusing to report a number");
  if (got !== BYTES) throw new Error(`short transfer: ${got} of ${BYTES}`);
  return { seconds, mib: BYTES / 1048576 };
}

/// The relay process's own CPU seconds: user plus system, on either platform.
function cpuSeconds(pid) {
  try {
    if (process.platform === "win32") {
      const out = execFileSync(
        "powershell",
        ["-NoProfile", "-Command", `(Get-Process -Id ${pid}).TotalProcessorTime.TotalSeconds`],
        { encoding: "utf8" },
      );
      return Number(out.trim().replace(",", "."));
    }
    const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
    const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
    // utime and stime are fields 14 and 15 of the process stat line.
    return (Number(fields[11]) + Number(fields[12])) / 100;
  } catch {
    return null;
  }
}

const median = (values) => {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
};

const origin = await streamingOrigin();

// Which relays to measure: the Node reference plus the built Rust relay by
// default, or exactly the builds `--posthouse` names.
const posthouse = args.posthouse ? args.posthouse.split(",") : null;
const relays = [];
if (posthouse) {
  for (const exe of posthouse) {
    relays.push(await rustRelay(origin.port, exe, `Rust (${path.basename(exe)})`));
  }
} else {
  relays.push(await nodeRelay(origin.port));
  relays.push(await rustRelay(origin.port));
}

const results = relays.map((relay) => ({ label: relay.label, rates: [], cpuRates: [] }));
for (let trialIndex = 0; trialIndex < TRIALS; trialIndex++) {
  for (const [index, relay] of relays.entries()) {
    const before = cpuSeconds(relay.child.pid);
    const { seconds, mib } = await trial(relay.port, origin.port);
    const after = cpuSeconds(relay.child.pid);
    const rate = mib / seconds;
    results[index].rates.push(rate);
    if (before !== null && after !== null && after > before) {
      results[index].cpuRates.push(mib / (after - before));
    }
    const cpu = before === null || after === null ? null : after - before;
    console.log(
      `  ${relay.label}: trial ${trialIndex + 1} ${rate.toFixed(1)} MiB/s` +
        (cpu === null ? "" : ` (relay ${cpu.toFixed(2)} s CPU, ${((100 * cpu) / seconds).toFixed(0)}% of a core)`),
    );
  }
}

for (const relay of relays) relay.child.kill();
origin.server.close();

const cpuModel = os.cpus()[0]?.model ?? "unknown";
console.log(`\n${os.platform()} ${os.arch()} · ${cpuModel} · node ${process.version}`);
console.log(`payload ${(BYTES / 1048576).toFixed(0)} MiB per trial, ${TRIALS} trials, median, interleaved\n`);
console.log("relay                        MiB/s  (min–max)      MiB per relay-CPU-second");
for (const result of results) {
  const rate = median(result.rates);
  const range = `${Math.min(...result.rates).toFixed(0)}–${Math.max(...result.rates).toFixed(0)}`;
  const perCpu = result.cpuRates.length
    ? median(result.cpuRates).toFixed(0)
    : "n/a";
  console.log(
    `${result.label.padEnd(28)} ${rate.toFixed(1).padStart(7)}  (${range.padStart(9)})  ${perCpu.padStart(10)}`,
  );
}
if (results.length === 2) {
  const ratio = median(results[1].rates) / median(results[0].rates);
  console.log(`\n${results[1].label} is ${ratio.toFixed(2)}× ${results[0].label}'s throughput per core.`);
}
