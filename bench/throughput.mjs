// The Rust relay against the Node reference, per core, on one machine.
//
//   node bench/throughput.mjs                 # 256 MiB × 3 trials each
//   node bench/throughput.mjs --bytes=67108864 --trials=1
//
// Both relays are separate processes fed by the same Node client and the same
// origin, so the client is the constant. The Rust relay runs with
// `--threads=1` and the Node relay is single-threaded by construction, which is
// what makes the comparison a per-core one. CPU time is the relay process's own
// utime+stime from /proc, not the harness's.

import { spawn } from "node:child_process";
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
    const candidate = path.join(HERE, "..", "target", profile, `${name}${process.platform === "win32" ? ".exe" : ""}`);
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

async function rustRelay(originPort) {
  const port = await freePort();
  const child = spawn(
    binary("relayd"),
    [`--port=${port}`, "--allow-private", `--ports=${originPort}`, "--threads=1"],
    { stdio: ["ignore", "pipe", "inherit"] },
  );
  await waitFor(child, /listening on 127\.0\.0\.1:(\d+)/);
  return { child, port };
}

async function nodeRelay(originPort) {
  const port = await freePort();
  const child = spawn(
    process.execPath,
    [path.join(HERE, "..", "..", "relay", "src", "relay.mjs"), String(port), "--allow-private", `--ports=${originPort}`],
    { stdio: ["ignore", "pipe", "inherit"] },
  );
  await waitFor(child, /relay listening on :(\d+)/);
  return { child, port };
}

/// The Rust client, pulling the same payload. Used with `--client=rust` when the
/// Node client is the ceiling rather than the relay.
function rustTrial(relayPort, originPort) {
  const started = Date.now();
  const child = spawn(
    binary("relayd-client"),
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
      if (code !== 0) return reject(new Error(`relayd-client exited ${code}`));
      if (!/mismatches=0/.test(out)) return reject(new Error(`client reported: ${out}`));
      resolve({ seconds: (Date.now() - started) / 1000, mib: BYTES / 1048576 });
    });
  });
}

const CLIENT = args.client ?? "node";

/// One transfer through one relay, timed, with the relay's own CPU accounted.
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

function cpuSeconds(pid) {
  try {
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
const results = [];
for (const [name, start] of [
  ["Node (relay/src)", nodeRelay],
  ["Rust (relayd, 1 thread)", rustRelay],
]) {
  const relay = await start(origin.port);
  const cpuBefore = cpuSeconds(relay.child.pid);
  const rates = [];
  for (let trialIndex = 0; trialIndex < TRIALS; trialIndex++) {
    const { seconds, mib } = await trial(relay.port, origin.port);
    rates.push(mib / seconds);
    console.log(`  ${name}: trial ${trialIndex + 1} ${(mib / seconds).toFixed(1)} MiB/s`);
  }
  const cpuAfter = cpuSeconds(relay.child.pid);
  const cpu = cpuBefore === null || cpuAfter === null ? null : cpuAfter - cpuBefore;
  results.push({ name, rate: median(rates), cpu, bytes: BYTES * TRIALS });
  relay.child.kill();
}

origin.server.close();

const cpuModel = os.cpus()[0]?.model ?? "unknown";
console.log(`\n${os.platform()} ${os.arch()} · ${cpuModel} · node ${process.version}`);
console.log(`payload ${(BYTES / 1048576).toFixed(0)} MiB per trial, ${TRIALS} trials, median\n`);
console.log("relay                        MiB/s     MiB per CPU-second");
for (const result of results) {
  const perCpu = result.cpu ? (result.bytes / 1048576 / result.cpu).toFixed(1) : "n/a";
  console.log(`${result.name.padEnd(28)} ${result.rate.toFixed(1).padStart(7)}   ${perCpu.padStart(10)}`);
}
if (results.length === 2 && results[1].rate > results[0].rate) {
  const ratio = results[1].rate / results[0].rate;
  console.log(`\nRust is ${ratio.toFixed(2)}× the Node relay's throughput per core.`);
}
