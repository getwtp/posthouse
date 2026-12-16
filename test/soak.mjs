// Soak the Rust relay: one 1 GiB transfer that must be byte-identical, then a
// hundred concurrent streams for a while, with the relay's RSS sampled where the
// platform exposes it.
//
//   node test/soak.mjs                                   # 1 GiB, 100 streams, 30 s
//   node test/soak.mjs --bytes=67108864 --streams=16 --seconds=5
//
// The assertions are the point: bytes identical, nothing wedged, memory bounded.

import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { once } from "node:events";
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
const BYTES = Number(args.bytes ?? 1024 ** 3);
const STREAMS = Number(args.streams ?? 100);
const SECONDS = Number(args.seconds ?? 30);
const STREAM_BYTES = Number(args["stream-bytes"] ?? 256 * 1024);
const RSS_LIMIT_MB = Number(args["rss-limit-mb"] ?? 256);
const RELAY = args.relay ?? "posthouse";
const CHUNK = 64 * 1024;

const BIN = () => {
  for (const profile of ["release", "debug"]) {
    const candidate = path.join(HERE, "..", "target", profile, `posthouse${process.platform === "win32" ? ".exe" : ""}`);
    if (fs.existsSync(candidate)) return candidate;
  }
  throw new Error("build first: cargo build --release");
};

const pattern = Buffer.alloc(CHUNK);
for (let i = 0; i < CHUNK; i++) pattern[i] = (i * 131 + 7) & 0xff;

function waitFor(child, listener, pattern) {
  return new Promise((resolve, reject) => {
    let buffered = "";
    const timer = setTimeout(() => reject(new Error(`${listener} did not start`)), 10_000);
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

function freePort() {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1", () => {
      const port = server.address().port;
      server.close(() => resolve(port));
    });
  });
}

function rustRelay() {
  const child = spawn(BIN(), ["--port=0", "--allow-private", "--ports=any", ...(process.env.THREADS ? [`--threads=${process.env.THREADS}`] : [])], {
    stdio: ["ignore", "pipe", "inherit"],
  });
  return waitFor(child, "posthouse", /listening on 127\.0\.0\.1:(\d+)/).then((match) => ({
    child,
    port: Number(match[1]),
    label: "posthouse (Rust)",
  }));
}

/// The Node reference, in its own process. Same client, same workload, and a
/// separately sampled RSS, which is what makes the memory rows comparable: an
/// in-process relay would count the client and the driver in the same number.
async function nodeRelay() {
  const port = await freePort();
  const child = spawn(
    process.execPath,
    [path.join(HERE, "..", "..", "relay", "src", "relay.mjs"), String(port), "--allow-private", "--ports=any"],
    { stdio: ["ignore", "pipe", "inherit"] },
  );
  await waitFor(child, "relay", /relay listening on :(\d+)/);
  return { child, port, label: "relay (Node reference)" };
}

/// A streaming origin: `bytes` of the pattern, then end.
function streamingOrigin(bytes) {
  const server = net.createServer(async (socket) => {
    socket.setMaxListeners(0);
    socket.on("error", () => {});
    let sent = 0;
    while (sent < bytes && !socket.destroyed) {
      const take = Math.min(CHUNK, bytes - sent);
      sent += take;
      if (!socket.write(pattern.subarray(0, take))) {
        await Promise.race([once(socket, "drain"), once(socket, "close")]).catch(() => {});
      }
    }
    socket.end();
  });
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve({ server, port: server.address().port })),
  );
}

function echoOrigin() {
  const server = net.createServer((socket) => {
    socket.on("error", () => {});
    socket.on("data", (chunk) => {
      if (!socket.destroyed) socket.write(chunk);
    });
    socket.on("end", () => socket.end());
  });
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve({ server, port: server.address().port })),
  );
}

/// One relay's resident bytes, handed to `done` when they are known, or `null`.
///
/// On Windows asking the OS about another process is a PowerShell spawn, and it
/// must not be synchronous: this process is also the client. A blocking spawn
/// on an interval holds the client out of its own deadlines — the 100-stream
/// phase reported "timeout waiting for frame" for exactly that reason, and
/// `--no-rss` was the only way to see the relay was healthy.
function rssMb(pid, done) {
  if (process.platform === "win32") {
    execFile(
      "powershell",
      ["-NoProfile", "-Command", `(Get-Process -Id ${pid}).WorkingSet64`],
      { encoding: "utf8" },
      (error, out) => done(error ? null : Number(String(out).trim()) / (1024 * 1024)),
    );
    return;
  }
  try {
    if (process.platform === "linux") {
      const status = fs.readFileSync(`/proc/${pid}/status`, "utf8");
      const match = status.match(/VmRSS:\s+(\d+) kB/);
      done(match ? Number(match[1]) / 1024 : null);
      return;
    }
    done(null);
  } catch {
    done(null);
  }
}

async function drain(client, id, total, onChunk) {
  let got = 0;
  let granted = 0;
  while (got < total) {
    const frame = await client.next(
      (f) => f.stream === id && (f.type === P.T.DATA || f.type === P.T.FIN || f.type === P.T.RESET),
      30_000,
    );
    if (frame.type === P.T.RESET) {
      throw new Error(`stream ${id} reset: ${JSON.stringify(P.decodeReset(frame.payload))}`);
    }
    if (frame.type === P.T.FIN) break;
    got += frame.payload.length;
    granted += frame.payload.length;
    onChunk(frame.payload);
    if (granted >= 262_144) {
      // Both ledgers: one stream's credit and the carrier's stream-0 credit.
      client.grant(id, granted);
      client.grant(0, granted);
      granted = 0;
    }
  }
  return got;
}

const relay = RELAY === "node" ? await nodeRelay() : await rustRelay();
const big = await streamingOrigin(BYTES);
const echo = await echoOrigin();
let peakRss = 0;
let sampling = false;
// Asking Windows about another process is a PowerShell spawn, and a spawn in the
// client's own process is enough to end a 2 s frame deadline: the 100-stream
// phase failed with "timeout waiting for frame" whenever it ran, and passed
// without it. So on Windows the sampler is opt-in (`--rss`) and off by default;
// on Linux the sample is one /proc read and stays on unless `--no-rss`.
const sampler = args["no-rss"] || (process.platform === "win32" && !args.rss)
  ? null
  : setInterval(() => {
      if (sampling) return;
      sampling = true;
      rssMb(relay.child.pid, (value) => {
        sampling = false;
        if (value !== null && value > peakRss) peakRss = value;
      });
    }, process.platform === "win32" ? 1000 : 50);

try {
  // ---- 1 GiB, byte-identical ----
  {
    const client = await TestClient.connectV2(relay.port, { maxStreams: 512 });
    const hash = crypto.createHash("sha256");
    const started = Date.now();
    const id = client.open("127.0.0.1", big.port);
    const got = await drain(client, id, BYTES, (chunk) => hash.update(chunk));
    assert.equal(got, BYTES, "every byte arrived");
    const expected = crypto.createHash("sha256");
    for (let sent = 0; sent < BYTES; sent += CHUNK) {
      expected.update(pattern.subarray(0, Math.min(CHUNK, BYTES - sent)));
    }
    assert.equal(hash.digest("hex"), expected.digest("hex"), "byte-identical");
    const seconds = (Date.now() - started) / 1000;
    console.log(
      `ok  ${(BYTES / 1048576).toFixed(0)} MiB byte-identical in ${seconds.toFixed(2)} s (${(BYTES / seconds / 1048576).toFixed(1)} MiB/s)`,
    );
    client.close();
  }

  // ---- many streams, concurrent, byte-identical ----
  {
    const client = await TestClient.connectV2(relay.port, { maxStreams: 512 });
    const payloads = Array.from({ length: STREAMS }, (_, n) =>
      Buffer.from(Array.from({ length: STREAM_BYTES }, (_, i) => ((i + n) * 31 + 11) & 0xff)),
    );
    const ids = payloads.map(() => client.open("127.0.0.1", echo.port));
    const started = Date.now();
    const results = await Promise.all(
      ids.map(async (id, n) => {
        client.write(id, payloads[n]);
        const chunks = [];
        let got = 0;
        let pending = 0;
        while (got < STREAM_BYTES) {
          const frame = await client.next(
            (f) => f.stream === id && (f.type === P.T.DATA || f.type === P.T.FIN || f.type === P.T.RESET),
            30_000,
          );
          if (frame.type === P.T.RESET) {
            throw new Error(`stream ${id} reset: ${JSON.stringify(P.decodeReset(frame.payload))}`);
          }
          if (frame.type === P.T.FIN) break;
          chunks.push(frame.payload);
          got += frame.payload.length;
          pending += frame.payload.length;
          if (pending >= 65536) {
            client.grant(id, pending);
            client.grant(0, pending);
            pending = 0;
          }
        }
        return Buffer.concat(chunks);
      }),
    );
    for (let n = 0; n < STREAMS; n++) {
      assert.equal(results[n].length, STREAM_BYTES, `stream ${n} length`);
      assert.ok(results[n].equals(payloads[n]), `stream ${n} bytes`);
    }
    const seconds = (Date.now() - started) / 1000;
    console.log(
      `ok  ${STREAMS} streams × ${STREAM_BYTES} bytes byte-identical in ${seconds.toFixed(2)} s`,
    );

    // Stay connected for a while: nothing may wedge, close or grow without bound.
    const until = Date.now() + SECONDS * 1000;
    while (Date.now() < until) {
      const live = client.open("127.0.0.1", echo.port);
      client.write(live, pattern.subarray(0, 1024));
      await drain(client, live, 1024, () => {});
      client.fin(live);
      await new Promise((r) => setTimeout(r, 100));
      assert.ok(!client.closed, "session stayed up for the soak");
    }
    console.log(`ok  session alive after ${SECONDS} s of churn`);
    client.close();
  }

  const rss = peakRss ? `${peakRss.toFixed(1)} MiB` : "not measurable on this platform";
  console.log(`peak relay RSS ${rss}`);
  if (peakRss) {
    assert.ok(peakRss < RSS_LIMIT_MB, `peak RSS ${peakRss.toFixed(1)} MiB under ${RSS_LIMIT_MB} MiB`);
  }
} finally {
  if (sampler) clearInterval(sampler);
  relay.child.kill();
  big.server.close();
  echo.server.close();
}
