// A6's interop matrix, on the wire: carrier × peer version × feature.
//
//   node test/matrix.mjs            # every cell
//   node test/matrix.mjs --json     # plus the machine-readable table
//
// Every cell below is a real transfer or a real refusal against a real relay:
// the Node reference (`relay/src`) in-process, and `posthouse` spawned from this
// tree. The client is the same minimal WTP client the Node relay's own tests
// use, so a cell asserts the bytes on the wire and nothing about either relay's
// internal state. A cell that cannot be exercised yet is a `gap` with its owner
// and the reason, never a silent pass.
//
// The cells and this file are the source of truth for docs/interop-matrix.md.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import dgram from "node:dgram";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as P from "../../relay/src/protocol.mjs";
import { createRelay } from "../../relay/src/relay.mjs";
import { TestClient, startRelay } from "../../relay/test/client.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const EXE = process.platform === "win32" ? ".exe" : "";
const BIN = (name) => {
  for (const profile of ["release", "debug"]) {
    const candidate = path.join(HERE, "..", "target", profile, `${name}${EXE}`);
    if (fs.existsSync(candidate)) return candidate;
  }
  throw new Error(`build first: cargo build (looking for ${name})`);
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const payload = (size) =>
  Buffer.from(Array.from({ length: size }, (_, i) => (i * 131 + 7) & 0xff));

const WS = [{ id: P.CAPS.CARRIER, value: Buffer.from([1]) }];
const RESUME = [
  ...WS,
  { id: P.CAPS.SESSION_RESUME, value: Buffer.alloc(0) },
  { id: P.CAPS.STREAM_RESUME, value: Buffer.alloc(0) },
];

const cleanup = [];

async function echoOrigin() {
  let active = 0;
  const server = net.createServer((socket) => {
    active += 1;
    socket.on("close", () => (active -= 1));
    socket.on("error", () => {});
    socket.on("data", (d) => {
      if (!socket.destroyed) socket.write(d);
    });
    socket.on("end", () => socket.end());
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  cleanup.push(server);
  return { server, port: server.address().port, get active() { return active; } };
}

/// An origin that writes `bytes` and then holds the connection open: a stream
/// with bytes the relay has read but no credit to send.
async function firehose(bytes) {
  const once = (socket) => {
    socket.on("error", () => {});
    let sent = 0;
    const pump = () => {
      while (sent < bytes) {
        const n = Math.min(16 * 1024, bytes - sent);
        sent += n;
        if (!socket.write(Buffer.alloc(n, 9))) {
          socket.once("drain", pump);
          return;
        }
      }
    };
    pump();
  };
  const server = net.createServer(once);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  cleanup.push(server);
  return { server, port: server.address().port };
}

async function udpEcho() {
  const socket = dgram.createSocket("udp4");
  socket.on("message", (message, from) => socket.send(message, from.port, from.address));
  await new Promise((r) => socket.bind(0, "127.0.0.1", r));
  return { socket, port: socket.address().port };
}

async function nodeRelay(opts = {}) {
  const relay = createRelay({ allowPorts: null, allowPrivate: true, ...opts });
  const { server, port } = await startRelay(relay, http);
  cleanup.push(server);
  return { kind: "node", port, relay };
}

/// Starts posthouse with both transports; the WebSocket port, the WebTransport
/// port and the certificate digest its client pins.
function rustRelay(args = []) {
  const child = spawn(BIN("posthouse"), ["--port=0", "--wt-port=0", ...args], {
    stdio: ["ignore", "pipe", "inherit"],
  });
  cleanup.push({ close: () => child.kill() });
  return new Promise((resolve, reject) => {
    let buffered = "";
    const timer = setTimeout(() => reject(new Error("posthouse did not start")), 20_000);
    const done = () => {
      const ws = buffered.match(/listening on 127\.0\.0\.1:(\d+)/);
      const wt = buffered.match(/webtransport on 127\.0\.0\.1:(\d+) cert-sha256=([0-9a-f:]+)/);
      if (!ws || !wt) return false;
      clearTimeout(timer);
      resolve({
        kind: "rust",
        port: Number(ws[1]),
        wtPort: Number(wt[1]),
        digest: wt[2],
      });
      return true;
    };
    child.stdout.on("data", (chunk) => {
      buffered += chunk.toString();
      done();
    });
    child.on("exit", (code) => reject(new Error(`posthouse exited ${code}`)));
  });
}

function wtClient(relay, args, timeout = 120_000) {
  const child = spawn(
    BIN("posthouse-wt-client"),
    [`--url=https://127.0.0.1:${relay.wtPort}`, `--cert-hash=${relay.digest}`, ...args],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  let out = "";
  let err = "";
  child.stdout.on("data", (chunk) => (out += chunk.toString()));
  child.stderr.on("data", (chunk) => (err += chunk.toString()));
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      child.kill();
      resolve({ code: -1, out, err: `${err}\n(timeout)` });
    }, timeout);
    child.on("exit", (code) => {
      clearTimeout(timer);
      resolve({ code, out, err });
    });
  });
}

// ---- the wire probes every cell uses ------------------------------------

async function clientFor(port, version, caps = WS) {
  return version === 1
    ? TestClient.connect(port, { version: 1 })
    : TestClient.connectV2(port, { caps });
}

/// A real transfer, both directions, checked byte for byte.
async function transfer(port, origin, { version = 2, bytes = 64 * 1024, caps = WS } = {}) {
  const client = await clientFor(port, version, caps);
  const data = payload(bytes);
  const id = client.open("127.0.0.1", origin.port);
  client.write(id, data);
  const back = await client.collect(id, data.length, 20_000);
  assert.ok(back.equals(data), `${back.length} of ${data.length} bytes came back byte-identical`);
  client.fin(id);
  client.close();
  return client;
}

async function sessionResume(port, origin) {
  const a = await TestClient.connectV2(port, { caps: RESUME });
  assert.equal(a.serverHello.session.length, 16, "the relay issues a 16-byte token");
  const b = await TestClient.connectV2(port, { session: a.token, caps: RESUME });
  assert.equal(b.serverHello.version, P.VERSION_V2);
  assert.ok(!b.token.equals(a.token), "the token rotates on every HELLO");
  const id = b.open("127.0.0.1", origin.port);
  b.write(id, Buffer.from("reattached\n"));
  assert.equal((await b.collect(id, 11)).toString(), "reattached\n");
  a.close();
  b.close();
}

async function streamResume(port, origin) {
  const data = payload(160 * 1024);
  const first = 96 * 1024;

  const a = await TestClient.connectV2(port, { caps: RESUME });
  const id = a.open("127.0.0.1", origin.port);
  a.write(id, data.subarray(0, first));
  let at = 0;
  while (at < first) {
    const f = await a.next((x) => x.stream === id && (x.type === P.T.DATA || x.type === P.T.FIN));
    if (f.type === P.T.FIN) break;
    assert.ok(f.payload.equals(data.subarray(at, at + f.payload.length)), `pre-drop byte ${at}`);
    at += f.payload.length;
    a.grant(id, f.payload.length);
  }
  a.drop();
  await sleep(60);

  const b = await TestClient.connectV2(port, { session: a.token, caps: RESUME });
  b.resume([{ stream: id, recvOffset: at, sentOffset: first, flags: 0, code: 0 }]);
  const answer = await b.resumed();
  assert.equal(answer.length, 1, "the stream survives the carrier");
  assert.equal(answer[0].stream, id, "and keeps its id");
  assert.ok(answer[0].sentOffset >= first, "the relay reports what it sent");

  const max = b.serverHello.maxFrame;
  for (let o = answer[0].recvOffset; o < data.length; o += max) {
    b.send(P.dataFrame(id, data.subarray(o, Math.min(o + max, data.length))));
  }
  let got = at;
  while (got < data.length) {
    const f = await b.next((x) => x.stream === id && (x.type === P.T.DATA || x.type === P.T.FIN));
    if (f.type === P.T.FIN) break;
    assert.ok(f.payload.equals(data.subarray(got, got + f.payload.length)), `resumed byte ${got}`);
    got += f.payload.length;
    b.grant(id, f.payload.length);
  }
  assert.equal(got, data.length, "every byte exactly once");
  a.close();
  b.close();
}

async function datagramRefused(port, origin, version) {
  const client = await clientFor(port, version);
  try {
    const id = client.open("127.0.0.1", origin.port);
    client.write(id, Buffer.from("x"));
    assert.equal((await client.collect(id, 1)).toString(), "x");
    client.send(P.datagramFrame(id, Buffer.from("hi")));
    const reset = await client.next((f) => f.stream === id && f.type === P.T.RESET);
    assert.equal(P.decodeReset(reset.payload).code, P.CODE.BLOCKED_BY_POLICY);
    // §2.4: a refused reserved feature never kills the session.
    client.send(P.pingFrame(Buffer.from("alive")));
    await client.next((f) => f.type === P.T.PONG);
  } finally {
    client.close();
  }
}

async function udpRefused(port, origin, version) {
  const client = await clientFor(port, version);
  try {
    const assoc = client.nextId++;
    client.send(
      P.encodeFrame({
        type: P.T.CONNECT,
        stream: assoc,
        payload: P.connectPayload({ proto: 2, host: "127.0.0.1", port: origin.port }),
      }),
    );
    const reset = await client.next((f) => f.stream === assoc && f.type === P.T.RESET);
    assert.equal(P.decodeReset(reset.payload).code, P.CODE.BLOCKED_BY_POLICY);
    // The session still carries a TCP stream.
    const id = client.open("127.0.0.1", origin.port);
    client.write(id, Buffer.from("tcp"));
    assert.equal((await client.collect(id, 3)).toString(), "tcp");
  } finally {
    client.close();
  }
}

/// `priority = 1` is advertised and the scheduling it promises is observable:
/// a child stream is not served while a live parent still has bytes queued.
async function priorities(port, firehoseOrigin, echo) {
  const client = await TestClient.connectV2(port, { caps: WS });
  const priority = client.serverHello.caps.find((c) => c.id === P.CAPS.PRIORITY);
  assert.ok(priority, "priority is advertised");
  assert.deepEqual([...priority.value], [1], "and honoured, not merely advisory");

  const parent = client.nextId++;
  client.send(
    P.encodeFrame({
      type: P.T.CONNECT,
      stream: parent,
      payload: P.connectPayload({
        host: "127.0.0.1",
        port: firehoseOrigin.port,
        opts: [{ id: P.OPTS.WEIGHT, value: Buffer.from([4]) }],
      }),
    }),
  );
  // Let the relay read more than one stream window, so the parent has bytes
  // queued that no credit will move.
  await sleep(200);

  const child = client.nextId++;
  client.send(
    P.encodeFrame({
      type: P.T.CONNECT,
      stream: child,
      payload: P.connectPayload({
        host: "127.0.0.1",
        port: echo.port,
        opts: [
          { id: P.OPTS.WEIGHT, value: Buffer.from([16]) },
          { id: P.OPTS.PARENT, value: Buffer.from([parent]) },
        ],
      }),
    }),
  );
  client.write(child, Buffer.from("child"));
  const early = await client
    .next((f) => f.stream === child && f.type === P.T.DATA, 250)
    .then(() => true)
    .catch(() => false);
  assert.equal(early, false, "a child is not served while its parent still has bytes");

  // Drain the parent: read and grant until it has nothing queued, then the
  // child's echo arrives.
  let drained = 0;
  while (drained < 256 * 1024) {
    let frame;
    try {
      frame = await client.next((f) => f.stream === parent && f.type === P.T.DATA, 500);
    } catch {
      break;
    }
    drained += frame.payload.length;
    client.grant(parent, frame.payload.length);
  }
  const echoed = await client.next((f) => f.stream === child && f.type === P.T.DATA, 5000);
  assert.equal(echoed.payload.toString(), "child");
  client.close();
}

// ---- the matrix ---------------------------------------------------------

const CELLS = [
  {
    id: "ws/v1-to-v2/downgrade",
    carrier: "WebSocket",
    peers: "v1 client → v2 relay",
    feature: "downgrade",
    run: (c) => transfer(c.node.port, c.echo, { version: 1 }),
  },
  {
    id: "ws/v1-to-v2/downgrade-rust",
    carrier: "WebSocket",
    peers: "v1 client → v2 relay (Rust)",
    feature: "downgrade",
    run: (c) => transfer(c.rust.port, c.echo, { version: 1 }),
  },
  {
    id: "ws/v2-to-v1/downgrade",
    carrier: "WebSocket",
    peers: "v2 client → v1 relay",
    feature: "downgrade",
    run: async (c) => {
      const client = await TestClient.connectV2(c.nodeV1.port);
      assert.equal(client.serverHello.version, 1, "version 1 settles");
      assert.equal(client.serverHello.session.length, 0, "a v1 relay issues no token");
      const id = client.open("127.0.0.1", c.echo.port);
      client.write(id, Buffer.from("v1"));
      assert.equal((await client.collect(id, 2)).toString(), "v1");
      client.close();
    },
  },
  {
    id: "ws/v1-to-v1/baseline",
    carrier: "WebSocket",
    peers: "v1 client → v1 relay",
    feature: "downgrade",
    run: (c) => transfer(c.nodeV1.port, c.echo, { version: 1 }),
  },
  {
    id: "ws/v2-to-v2/session-resume",
    carrier: "WebSocket",
    peers: "v2 client → v2 relay",
    feature: "session resume",
    run: (c) => sessionResume(c.node.port, c.echo),
  },
  {
    id: "ws/v2-to-v2/session-resume-rust",
    carrier: "WebSocket",
    peers: "v2 client → v2 relay (Rust)",
    feature: "session resume",
    run: (c) => sessionResume(c.rust.port, c.echo),
  },
  {
    id: "ws/v2-to-v2/stream-resume",
    carrier: "WebSocket",
    peers: "v2 client → v2 relay",
    feature: "stream resume",
    run: (c) => streamResume(c.node.port, c.echo),
  },
  {
    id: "ws/v2-to-v2/stream-resume-rust",
    carrier: "WebSocket",
    peers: "v2 client → v2 relay (Rust)",
    feature: "stream resume",
    run: (c) => streamResume(c.rust.port, c.echo),
  },
  {
    id: "ws/v2-to-v2/datagrams-refused",
    carrier: "WebSocket",
    peers: "v2 client → v2 relay",
    feature: "datagrams",
    run: (c) => datagramRefused(c.node.port, c.echo, 2),
  },
  {
    id: "ws/v2-to-v2/datagrams-refused-rust",
    carrier: "WebSocket",
    peers: "v2 client → v2 relay (Rust)",
    feature: "datagrams",
    run: (c) => datagramRefused(c.rust.port, c.echo, 2),
  },
  {
    id: "ws/v1-to-v2/datagrams-refused",
    carrier: "WebSocket",
    peers: "v1 client → v2 relay",
    feature: "datagrams",
    run: (c) => datagramRefused(c.node.port, c.echo, 1),
  },
  {
    id: "ws/v2-to-v2/udp-connect-refused",
    carrier: "WebSocket",
    peers: "v2 client → v2 relay",
    feature: "UDP CONNECT proto=2",
    run: (c) => udpRefused(c.node.port, c.echo, 2),
  },
  {
    id: "ws/v2-to-v2/udp-connect-refused-rust",
    carrier: "WebSocket",
    peers: "v2 client → v2 relay (Rust)",
    feature: "UDP CONNECT proto=2",
    run: (c) => udpRefused(c.rust.port, c.echo, 2),
  },
  {
    id: "ws/v1-to-v2/udp-connect-refused",
    carrier: "WebSocket",
    peers: "v1 client → v2 relay",
    feature: "UDP CONNECT proto=2",
    run: (c) => udpRefused(c.node.port, c.echo, 1),
  },
  {
    id: "ws/v2-to-v2/priorities",
    carrier: "WebSocket",
    peers: "v2 client → v2 relay",
    feature: "priorities/parent",
    run: (c) => priorities(c.node.port, c.firehose, c.echo),
  },
  {
    id: "ws/v2-to-v2/priorities-rust",
    carrier: "WebSocket",
    peers: "v2 client → v2 relay (Rust)",
    feature: "priorities/parent",
    run: (c) => priorities(c.rust.port, c.firehose, c.echo),
  },
  {
    id: "wt/v2-to-v2/transfer",
    carrier: "WebTransport",
    peers: "v2 client → v2 relay (Rust)",
    feature: "downgrade",
    run: async (c) => {
      const run = await wtClient(c.rust, [
        "--host=127.0.0.1",
        `--port=${c.echo.port}`,
        "--bytes=131072",
        "--streams=2",
        "--expect-version=2",
      ]);
      assert.equal(run.code, 0, run.out + run.err);
      assert.match(run.out, /wt-client ok version=2/);
    },
  },
  {
    id: "wt/v2-to-v2/udp-connect",
    carrier: "WebTransport",
    peers: "v2 client → v2 relay (Rust)",
    feature: "UDP CONNECT proto=2",
    run: async (c) => {
      const run = await wtClient(c.rust, [
        "--host=127.0.0.1",
        `--port=${c.udp.port}`,
        "--udp",
        "--associations=1",
        "--datagrams=0",
      ]);
      assert.equal(run.code, 0, run.out + run.err);
      assert.match(run.out, /udp assoc=\d+/, "an association opens");
      assert.match(run.out, /udp alive=yes/, "and the session is still serving");
      assert.doesNotMatch(run.out, /udp reset/, "nothing was refused");
    },
  },
  {
    id: "wt/v2-to-v2/datagrams",
    carrier: "WebTransport",
    peers: "v2 client → v2 relay (Rust)",
    feature: "datagrams",
    run: async (c) => {
      const run = await wtClient(c.rust, [
        "--host=127.0.0.1",
        `--port=${c.udp.port}`,
        "--udp",
        "--datagrams=8",
        "--size=32",
      ]);
      assert.equal(run.code, 0, run.out + run.err);
      assert.match(run.out, /max_datagram=1200/, "the carrier advertises its real limit");
      assert.match(run.out, /caps=[^ ]*carrier=4\b/, "value 4 is the datagram channel");
      const m = run.out.match(/udp echo sent=(\d+) recv=(\d+) exact=(\d+) bad=(\d+)/);
      assert.ok(m, `no echo line:\n${run.out}`);
      assert.equal(Number(m[3]), Number(m[1]), "every datagram came back boundary-exact");
      assert.equal(Number(m[4]), 0, "none was corrupt");
      assert.ok(Number(m[1]) >= 8, "the echo really ran");
    },
  },
  {
    id: "wt/v2-to-v2/stream-resume",
    carrier: "WebTransport",
    peers: "v2 client → v2 relay (Rust)",
    feature: "stream resume",
    run: async (c) => {
      const run = await wtClient(c.rust, [
        "--host=127.0.0.1",
        `--port=${c.echo.port}`,
        "--resume",
        "--bytes=262144",
        "--first=131072",
      ]);
      assert.equal(run.code, 0, run.out + run.err);
      assert.match(run.out, /wt-client resume version=2 bytes=262144 sent=262144/);
      const replay = Number(run.out.match(/replay=(\d+)/)?.[1] ?? -1);
      assert.ok(replay >= 0, "the client reports what it retransmitted");
    },
  },
  {
    id: "wt/v2-to-v2/session-resume",
    carrier: "WebTransport",
    peers: "v2 client → v2 relay (Rust)",
    feature: "session resume",
    run: async (c) => {
      const first = await wtClient(c.rust, [
        "--host=127.0.0.1",
        `--port=${c.echo.port}`,
        "--bytes=65536",
      ]);
      assert.equal(first.code, 0, first.out + first.err);
      const token = first.out.match(/wt-client session=([0-9a-f]{32})/)?.[1];
      assert.ok(token, `no session token was printed:
${first.out}`);
      // §8.4: the next carrier attaches with the rotated token and continues
      // the session's id space.
      const second = await wtClient(c.rust, [
        "--host=127.0.0.1",
        `--port=${c.echo.port}`,
        `--session=${token}`,
        "--start-id=2",
        "--bytes=65536",
        "--expect-version=2",
      ]);
      assert.equal(second.code, 0, second.out + second.err);
      assert.match(second.out, /wt-client ok version=2/);
    },
  },
  {
    id: "wt/v2-to-v2/priorities",
    carrier: "WebTransport",
    peers: "v2 client → v2 relay (Rust)",
    feature: "priorities/parent",
    run: async (c) => {
      const run = await wtClient(c.rust, [
        "--host=127.0.0.1",
        `--port=${c.echo.port}`,
        `--parent-port=${c.firehose.port}`,
        "--priority",
      ]);
      assert.equal(run.code, 0, run.out + run.err);
      assert.match(run.out, /wt-client priority version=2 blocked=true served=true child=child/);
    },
  },
];

const ctx = {};
try {
  ctx.echo = await echoOrigin();
  ctx.firehose = await firehose(512 * 1024);
  ctx.udp = await udpEcho();
  ctx.node = await nodeRelay();
  ctx.nodeV1 = await nodeRelay({ maxVersion: 1 });
  ctx.rust = await rustRelay([
    "--allow-private",
    "--ports=any",
    "--udp-ports=any",
    "--grace-ms=10000",
  ]);

  const rows = [];
  let failed = 0;
  for (const cell of CELLS) {
    if (cell.gap) {
      rows.push({ ...cell, status: "gap" });
      console.log(`gap  ${cell.id} — ${cell.gap.reason} (owner: ${cell.gap.owner})`);
      continue;
    }
    try {
      await cell.run(ctx);
      rows.push({ ...cell, status: "pass" });
      console.log(`ok   ${cell.id}`);
    } catch (err) {
      failed += 1;
      rows.push({ ...cell, status: "fail", error: err.message });
      console.log(`FAIL ${cell.id}\n     ${err.stack.split("\n").slice(0, 3).join("\n     ")}`);
    }
  }

  const pass = rows.filter((r) => r.status === "pass").length;
  const gaps = rows.filter((r) => r.status === "gap").length;
  console.log(`\n${pass} cells pass, ${gaps} are attributed gaps, ${failed} failed`);

  if (process.argv.includes("--json")) {
    console.log(
      JSON.stringify(
        rows.map(({ id, carrier, peers, feature, status, gap, error }) => ({
          id,
          carrier,
          peers,
          feature,
          status,
          gap,
          error,
        })),
        null,
        2,
      ),
    );
  }
  process.exitCode = failed === 0 ? 0 : 1;
} finally {
  for (const entry of cleanup.reverse()) {
    try {
      entry.close();
    } catch {}
  }
}

// A posthouse child and the last carriers keep handles open; the table is already
// written and the exit code decided, so stop on a short timer that lets stdout
// flush rather than waiting for the event loop to drain.
setTimeout(() => process.exit(process.exitCode ?? 0), 250);
