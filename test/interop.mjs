// Rust↔Node interop for the Rust relay, in both directions.
//
//   node test/interop.mjs
//
// Direction one: the Node reference client (`relay/test/client.mjs`) drives the
// Rust relay through its handshakes, a real transfer, every policy refusal this
// build makes, a token reattach and a `RESUME` that must be refused.
//
// Direction two: the `wtp` crate's own Rust client (`posthouse-client`) drives the
// Node relay through a byte-identical transfer, so neither relay is only ever
// tested against itself.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { P, TestClient, createRelay, RELAY_DIR } from "./relay.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BIN = (name) => {
  for (const profile of ["release", "debug"]) {
    const candidate = path.join(HERE, "..", "target", profile, `${name}${process.platform === "win32" ? ".exe" : ""}`);
    if (fs.existsSync(candidate)) return candidate;
  }
  throw new Error(`build first: cargo build --release (looking for ${name})`);
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/// Starts the Rust relay on an ephemeral port and resolves once it prints one.
/// With `captureErr` its stderr is kept as well as shown, so a cell can assert
/// on a refusal line a person running this relay would see.
function rustRelay(args = [], { captureErr = false } = {}) {
  const child = spawn(BIN("posthouse"), ["--port=0", ...args], {
    stdio: ["ignore", "pipe", captureErr ? "pipe" : "inherit"],
  });
  const relay = { child, port: 0, stderr: () => "" };
  if (captureErr) {
    let text = "";
    child.stderr.on("data", (chunk) => {
      text += chunk.toString();
      process.stderr.write(chunk);
    });
    relay.stderr = () => text;
  }
  return new Promise((resolve, reject) => {
    let buffered = "";
    const timer = setTimeout(() => reject(new Error("posthouse did not start")), 10_000);
    child.stdout.on("data", (chunk) => {
      buffered += chunk.toString();
      const match = buffered.match(/listening on 127\.0\.0\.1:(\d+)/);
      if (match) {
        clearTimeout(timer);
        relay.port = Number(match[1]);
        resolve(relay);
      }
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
  // Every interface, because one cell dials it by name: `localhost` resolves to
  // whichever family the resolver prefers, and the relay dials the first
  // address it is allowed to, so both have to answer.
  await new Promise((r) => server.listen(0, r));
  return { server, port: server.address().port };
}

const payload = (size) => Buffer.from(Array.from({ length: size }, (_, i) => (i * 131 + 7) & 0xff));

const results = [];
const skipped = [];
function ok(name) {
  results.push(name);
  console.log(`ok  ${name}`);
}

// The Node relay this gate drives is the pinned wayfarer tag. The host policy
// arrives there in getwtp/wayfarer#170, so until a tag carries it that parity
// half cannot run: said out loud and counted as a skip, never as a pass. It
// starts biting on the next pin without anyone editing this file.
const pinnedHosts = await import(pathToFileURL(path.join(RELAY_DIR, "src", "hosts.mjs")).href).catch(
  () => null,
);

const origin = await echoOrigin();
const relay = await rustRelay(["--allow-private", "--ports=any", "--grace-ms=400"]);

try {
  // ---- v1 client against a v2 relay: settles 1 and is a v1 peer ----
  {
    const client = await TestClient.connect(relay.port, { version: 1 });
    assert.equal(client.serverHello.version, 1, "a v1 offer settles version 1");
    const data = payload(64 * 1024);
    const id = client.open("127.0.0.1", origin.port);
    client.write(id, data);
    const echoed = await client.collect(id, data.length);
    assert.ok(echoed.equals(data), "v1 transfer is byte-identical");
    client.fin(id);
    client.close();
    ok("v1 client ↔ Rust relay: 64 KiB byte-identical");
  }

  // ---- v2 client: caps, a real transfer, and the frames that must be refused ----
  {
    const client = await TestClient.connectV2(relay.port);
    assert.equal(client.serverHello.version, P.VERSION_V2);
    assert.equal(client.serverHello.maxDatagram, 0, "ws carries no datagrams");
    const caps = client.serverHello.caps.map((c) => c.id);
    assert.ok(caps.includes(P.CAPS.CARRIER), "server advertises a carrier");
    assert.ok(caps.includes(P.CAPS.SESSION_RESUME), "server advertises session-resume");
    // §3.5.2: `stream-resume` rides with `session-resume`, and this client did
    // not offer it, so the handshake is not negotiated on this carrier.
    assert.ok(caps.includes(P.CAPS.STREAM_RESUME), "server advertises stream-resume");

    const data = payload(200 * 1024);
    const id = client.open("127.0.0.1", origin.port);
    client.write(id, data);
    const echoed = await client.collect(id, data.length);
    assert.ok(echoed.equals(data), "v2 transfer is byte-identical");

    // §5.3: a datagram on a ws carrier is refused per stream, session alive.
    client.send(P.datagramFrame(id, Buffer.from("hi")));
    const refused = await client.next((f) => f.type === P.T.RESET && f.stream === id);
    assert.equal(P.decodeReset(refused.payload).code, P.CODE.BLOCKED_BY_POLICY);
    client.send(P.pingFrame(Buffer.from("alive")));
    await client.next((f) => f.type === P.T.PONG);
    ok("v2 client ↔ Rust relay: 200 KiB byte-identical, DATAGRAM refused, session alive");

    // §7.4: RESUME without stream-resume is a carrier fault.
    client.send(P.resumeFrame([]));
    const error = await client.next((f) => f.type === P.T.ERROR);
    assert.equal(P.decodeError(error.payload).code, P.CODE.PROTOCOL_VIOLATION);
    ok("RESUME without a negotiated stream-resume is PROTOCOL_VIOLATION");
  }

  // ---- stream resumption: the handshake interoperates across implementations ----
  {
    const client = await TestClient.connectV2(relay.port, {
      caps: [
        { id: P.CAPS.CARRIER, value: Buffer.from([1]) },
        { id: P.CAPS.SESSION_RESUME, value: Buffer.alloc(0) },
        { id: P.CAPS.STREAM_RESUME, value: Buffer.alloc(0) },
      ],
    });
    const caps = client.serverHello.caps.map((c) => c.id);
    assert.ok(caps.includes(P.CAPS.STREAM_RESUME), "both sides offered it");
    // §7.1: a client with nothing to resume says so explicitly.
    client.send(P.resumeFrame([]));
    const answer = await client.next((f) => f.type === P.T.RESUMED);
    const entries = P.decodeResume(answer.payload);
    assert.equal(entries.length, 0, "nothing to resume is an empty RESUMED");
    // §7.4: once per carrier.
    client.send(P.resumeFrame([]));
    const error = await client.next((f) => f.type === P.T.ERROR);
    assert.equal(P.decodeError(error.payload).code, P.CODE.PROTOCOL_VIOLATION);
    ok("RESUME/RESUMED interoperate: empty handshake answered, a second one refused");
  }

  // ---- session token chain: a second carrier joins with the first's token ----
  {
    const first = await TestClient.connectV2(relay.port);
    assert.equal(first.token.length, 16, "the relay issues a 16-byte token");
    const second = await TestClient.connectV2(relay.port, { session: first.token });
    assert.equal(second.serverHello.version, P.VERSION_V2);
    assert.ok(!second.token.equals(first.token), "the token rotates on every HELLO");
    const id = second.open("127.0.0.1", origin.port);
    second.write(id, Buffer.from("reattached\n"));
    const echoed = await second.collect(id, 11);
    assert.equal(echoed.toString(), "reattached" + String.fromCharCode(10));
    first.close();
    second.close();
    ok("a session token attaches a second carrier and rotates");
  }

  // ---- §3.3: an unknown required capability ends the handshake ----
  // The flag only exists in the v2 caps encoding, which is the one a carrier
  // attaching with a session token writes (§3.4).
  {
    const seed = await TestClient.connectV2(relay.port);
    const free = await TestClient.open(relay.port, {
      version: P.VERSION_V2,
      session: seed.token,
      capsVersion: P.VERSION_V2,
      caps: [
        { id: P.CAPS.CARRIER, value: Buffer.from([1]) },
        { id: 0x7f, required: true, value: Buffer.from("beef", "hex") },
      ],
    });
    const error = await free.next((f) => f.type === P.T.ERROR);
    assert.equal(P.decodeError(error.payload).code, P.CODE.NO_COMMON_CAPABILITY);
    free.close();
    seed.close();
    ok("an unknown required capability is ERROR/NO_COMMON_CAPABILITY");
  }
} finally {
  relay.child.kill();
}

// ---- policy parity: the Rust relay refuses what the Node relay refuses ----
{
  const strict = await rustRelay(["--ports=" + origin.port]);
  try {
    const client = await TestClient.connectV2(strict.port);
    client.open("127.0.0.1", origin.port);
    const wrongPort = await client.next((f) => f.type === P.T.RESET);
    assert.equal(P.decodeReset(wrongPort.payload).code, P.CODE.BLOCKED_BY_POLICY);
    assert.match(P.decodeReset(wrongPort.payload).reason, /loopback|port/);
    client.close();
    ok("egress policy refuses a loopback destination with BLOCKED_BY_POLICY");
  } finally {
    strict.child.kill();
  }
}
{
  const openPorts = await rustRelay(["--allow-private", "--ports=" + origin.port]);
  try {
    const client = await TestClient.connectV2(openPorts.port);
    client.open("127.0.0.1", origin.port + 1);
    const refused = await client.next((f) => f.type === P.T.RESET);
    const { code, reason } = P.decodeReset(refused.payload);
    assert.equal(code, P.CODE.BLOCKED_BY_POLICY);
    assert.match(reason, /port/);
    client.close();
    ok("the port allowlist refuses with BLOCKED_BY_POLICY");
  } finally {
    openPorts.child.kill();
  }
}

// ---- §6.3, §13: the destination-name policy, on both relays ----
{
  const strict = await rustRelay(
    ["--allow-private", "--ports=any", "--allow-hosts=localhost", "--deny-hosts=secret.localhost"],
    { captureErr: true },
  );
  try {
    const refusedClient = await TestClient.connectV2(strict.port);
    refusedClient.open("notlocalhost", origin.port);
    const refused = await refusedClient.next((f) => f.type === P.T.RESET);
    const { code, reason } = P.decodeReset(refused.payload);
    assert.equal(code, P.CODE.BLOCKED_BY_POLICY);
    assert.match(reason, /allow-hosts/);
    refusedClient.send(P.pingFrame(Buffer.from("alive")));
    await refusedClient.next((f) => f.type === P.T.PONG);
    refusedClient.close();

    const deniedClient = await TestClient.connectV2(strict.port);
    deniedClient.open("secret.localhost", origin.port);
    const denied = await deniedClient.next((f) => f.type === P.T.RESET);
    assert.match(P.decodeReset(denied.payload).reason, /deny-hosts/);
    deniedClient.close();

    const admitted = await TestClient.connectV2(strict.port);
    const id = admitted.open("localhost", origin.port);
    admitted.write(id, Buffer.from("named"));
    assert.equal((await admitted.collect(id, 5)).toString(), "named");
    admitted.close();

    // The refusal is observable: one line, the name, the port and the list —
    // and nothing the relay forwards.
    await sleep(50);
    assert.match(
      strict.stderr(),
      /posthouse refused host="notlocalhost" port=\d+ policy=allow-hosts/,
      "a host-policy refusal writes one line naming the host and the policy",
    );
    ok("Rust relay: the allowlist refuses before dialling, deny wins, an admitted name dials");
  } finally {
    strict.child.kill();
  }
}
if (pinnedHosts === null) {
  const pinned = process.env.WAYFARER ?? RELAY_DIR;
  console.log(
    `skip  Node relay: the pinned wayfarer relay (${pinned}) predates the host policy, which arrives in getwtp/wayfarer#170 — parity runs from the next pin`,
  );
  skipped.push("Node relay: the same three host-policy answers");
} else {
  // The same three CONNECTs get the same three answers from the Node relay, so
  // the policy is one policy and not two ideas that agree by accident.
  const nodePolicy = createRelay({
    allowPorts: null,
    allowPrivate: true,
    allowHosts: ["localhost"],
    denyHosts: ["secret.localhost"],
    log: () => {},
  });
  const server = http.createServer((req, res) => {
    res.writeHead(200);
    res.end("relay");
  });
  server.on("upgrade", nodePolicy.handleUpgrade);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const policyPort = server.address().port;
  try {
    const refusedClient = await TestClient.connectV2(policyPort);
    refusedClient.open("notlocalhost", origin.port);
    const refused = await refusedClient.next((f) => f.type === P.T.RESET);
    const { code, reason } = P.decodeReset(refused.payload);
    assert.equal(code, P.CODE.BLOCKED_BY_POLICY);
    assert.match(reason, /allow-hosts/);
    refusedClient.close();

    const deniedClient = await TestClient.connectV2(policyPort);
    deniedClient.open("secret.localhost", origin.port);
    const denied = await deniedClient.next((f) => f.type === P.T.RESET);
    assert.match(P.decodeReset(denied.payload).reason, /deny-hosts/);
    deniedClient.close();

    const admitted = await TestClient.connectV2(policyPort);
    const id = admitted.open("localhost", origin.port);
    admitted.write(id, Buffer.from("named"));
    assert.equal((await admitted.collect(id, 5)).toString(), "named");
    admitted.close();
    ok("Node relay: the same host policy answers the same three CONNECTs");
  } finally {
    server.close();
  }
}

// ---- direction two: the Rust `wtp` client against the Node relay ----
{
  const nodeRelay = createRelay({ allowPorts: null, allowPrivate: true });
  const server = http.createServer((req, res) => {
    res.writeHead(200);
    res.end("relay");
  });
  server.on("upgrade", nodeRelay.handleUpgrade);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  try {
    const child = spawn(
      BIN("posthouse-client"),
      [
        `--url=ws://127.0.0.1:${port}`,
        "--host=127.0.0.1",
        `--port=${origin.port}`,
        "--bytes=131072",
        "--streams=2",
        "--expect-version=2",
      ],
      { stdio: ["ignore", "pipe", "inherit"] },
    );
    let out = "";
    child.stdout.on("data", (chunk) => (out += chunk.toString()));
    const code = await new Promise((resolve) => child.on("exit", resolve));
    assert.equal(code, 0, `posthouse-client exited ${code}`);
    assert.match(out, /ok streams=2 bytes=262144 version=2 mismatches=0/);
    ok("Rust wtp client ↔ Node relay: 262144 bytes byte-identical");
  } finally {
    server.close();
    origin.server.close();
  }
}

console.log(`\n${results.length} interop checks passed${skipped.length ? `, ${skipped.length} skipped` : ""}`);
for (const name of skipped) console.log(`skip  ${name}`);
await sleep(50);