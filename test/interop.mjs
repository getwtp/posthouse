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
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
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

// The Node relay this gate drives is whatever checkout `WTP_RELAY_DIR` names:
// in CI, the pinned wayfarer release (`WAYFARER` in .github/workflows/ci.yml).
// The destination-name policy is draft 02 §13, which landed after v1.2.0, so a
// pin at v1.2.0 has no policy for the Node half of this cell to compare.
//
// Ask the relay rather than its file tree. A relay with the policy refuses a
// name its own denylist names; one without serves it. The second answer is
// asserted — bytes echoed — before it is reported as a skip, so this is never a
// guess from a module's absence, an import that threw for another reason is
// never read as "predates the policy", and a pin that answers neither way is a
// failure rather than a skip. The first answer runs the parity unedited.
const HOST_POLICY_RELEASE = "v1.3.0";

function pinnedRelease() {
  if (process.env.WAYFARER) return process.env.WAYFARER;
  try {
    const tag = execFileSync("git", ["describe", "--tags", "--abbrev=0"], {
      cwd: path.dirname(RELAY_DIR),
      stdio: ["ignore", "pipe", "ignore"],
    })
      .toString()
      .trim();
    return tag || "an untagged checkout";
  } catch {
    return "an untagged checkout";
  }
}

/// One CONNECT to a name this relay's denylist names, on a relay whose
/// allowlist admits it too: `true` when the name is served (no policy in this
/// relay), `false` when it is refused by the denylist.
async function servesNameItsDenylistNames() {
  const probe = createRelay({
    allowPorts: null,
    allowPrivate: true,
    allowHosts: ["localhost"],
    denyHosts: ["localhost"],
    log: () => {},
  });
  const server = http.createServer((req, res) => {
    res.writeHead(200);
    res.end("relay");
  });
  server.on("upgrade", probe.handleUpgrade);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  try {
    const client = await TestClient.connectV2(port);
    const id = client.open("localhost", origin.port);
    client.write(id, Buffer.from("probe"));
    const first = await client.next((f) => f.type === P.T.RESET || (f.stream === id && f.type === P.T.DATA));
    client.close();
    if (first.type === P.T.DATA) {
      assert.equal(
        first.payload.toString(),
        "probe",
        "a relay with no policy serves the name it was refused by either list",
      );
      return true;
    }
    const { code, reason } = P.decodeReset(first.payload);
    assert.equal(
      code,
      P.CODE.BLOCKED_BY_POLICY,
      `a relay that refuses this name must refuse it by policy, not ${code}`,
    );
    assert.match(reason, /deny-hosts/, "the denylist is what refused it, so the policy is present");
    return false;
  } finally {
    server.close();
  }
}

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
//
// The same three CONNECTs, with the same expectation, go to each relay: a name
// outside the allowlist refused `BLOCKED_BY_POLICY` before it is dialled, a name
// the denylist names refused even though the allowlist admits it, an admitted
// name served. The codes and the policy each answer names are kept so the two
// relays are compared to each other rather than each to its own copy of the
// literals — a refusal's wording may differ between them, the code may not.
const HOSTS = { refused: "notlocalhost", denied: "secret.localhost", admitted: "localhost" };
const hostShape = ({ code, reason }) => ({
  code,
  policy: /allow-hosts/.test(reason) ? "allow-hosts" : /deny-hosts/.test(reason) ? "deny-hosts" : reason,
});

let rustHosts;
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
    rustHosts = { refused: { code, reason }, denied: P.decodeReset(denied.payload) };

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
if (await servesNameItsDenylistNames()) {
  // Not a pass: this relay has no §13 policy, so there is no second answer to
  // compare the Rust relay's against. Say which release closes the gap, and say
  // it as a skip with the observation that produced it rather than as silence.
  const reason =
    `Node relay: §13 destination-name policy — the pinned wayfarer release (${pinnedRelease()}) ` +
    `serves "${HOSTS.admitted}" while its own denylist names it, so this pin predates the policy; ` +
    `the same three CONNECTs run against it unedited from ${HOST_POLICY_RELEASE}, the first tag after ` +
    `v1.2.0 that can carry one`;
  console.log(`skip  ${reason}`);
  skipped.push(reason);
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

    // Parity, stated as a comparison: the Node relay's answers must have the
    // Rust relay's code and name the same list, for the refused name and for
    // the denied one. An admitted name is asserted above as bytes.
    assert.deepEqual(
      { refused: hostShape({ code, reason }), denied: hostShape(P.decodeReset(denied.payload)) },
      { refused: hostShape(rustHosts.refused), denied: hostShape(rustHosts.denied) },
      "both relays answer the same CONNECTs with the same code and the same policy",
    );
    ok(
      `Node relay: answers as the Rust relay does — ${hostShape({ code, reason }).code} from both on a ` +
        `name outside the allowlist and on a denied name, the admitted name served`,
    );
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

// A skip is counted apart from a pass and named again here, never folded into
// the total: `10 passed, 1 skipped` is not `11 passed`.
console.log(
  `\n${results.length} interop checks passed` +
    (skipped.length ? `, ${skipped.length} skipped — not passes, and each one names what it cannot assert` : ""),
);
for (const name of skipped) console.log(`skip  ${name}`);
await sleep(50);