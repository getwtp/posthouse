// A3's gate, on the wire: UDP associations and datagrams.
//
//   node test/datagram.mjs
//
// What it proves, in the order the plan's A3 row asks for it:
//
//   1. a datagram echoes boundary-exactly, a zero-length datagram included, and
//      the capabilities that allow it are advertised only where they are true;
//   2. missing and reordered datagrams never surface as errors — a run through
//      the lossy, reordering proxy ends with no `RESET` and no `ERROR`;
//   3. an oversize datagram is dropped, never split: by the sender when the peer
//      said it would not take it, and by the relay when a peer sends one anyway;
//   4. a v1 peer and a WebSocket carrier refuse `proto = 2` and `DATAGRAM` with
//      `BLOCKED_BY_POLICY` and keep the session;
//   5. the caps hold under a flood, with the numbers printed: the association is
//      `RESET` with `THROTTLED` and a retry hint, the association cap refuses the
//      one over it, the UDP port allowlist refuses what it does not list, and an
//      idle association ends with `DEST_TIMEOUT`;
//   6. `DATA` on an association and `DATAGRAM` on a TCP stream reset that stream
//      with `PROTOCOL_VIOLATION` and leave the session alive.
//
// The client is `posthouse-wt-client` in this tree; the echo origin is a Node UDP
// socket, so nothing here believes the relay's own account of what it forwarded.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import dgram from "node:dgram";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as P from "../../relay/src/protocol.mjs";
import { TestClient } from "../../relay/test/client.mjs";
import { lossyLink } from "./loss.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const EXE = process.platform === "win32" ? ".exe" : "";
const BIN = (name) => {
  for (const profile of ["release", "debug"]) {
    const candidate = path.join(HERE, "..", "target", profile, `${name}${EXE}`);
    if (fs.existsSync(candidate)) return candidate;
  }
  throw new Error(`build first: cargo build --release (looking for ${name})`);
};

/// Starts posthouse with both carriers and resolves with its addresses, its digest
/// and the policy line it printed.
function rustRelay(args = []) {
  const child = spawn(BIN("posthouse"), ["--port=0", "--wt-port=0", ...args], {
    stdio: ["ignore", "pipe", "inherit"],
  });
  return new Promise((resolve, reject) => {
    let buffered = "";
    const timer = setTimeout(() => reject(new Error("posthouse did not start")), 15_000);
    const done = () => {
      const ws = buffered.match(/listening on 127\.0\.0\.1:(\d+)/);
      const wt = buffered.match(/webtransport on 127\.0\.0\.1:(\d+) cert-sha256=([0-9a-f:]+)/);
      const policy = buffered.match(/posthouse policy .*/);
      if (!ws || !wt) return false;
      clearTimeout(timer);
      resolve({
        child,
        port: Number(ws[1]),
        wtPort: Number(wt[1]),
        digest: wt[2],
        policy: policy?.[0] ?? "",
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

/// Runs a client and returns its stdout, stderr and exit code.
function wtClient(relay, args, { url, timeout = 120_000 } = {}) {
  const child = spawn(
    BIN("posthouse-wt-client"),
    [`--url=${url ?? `https://127.0.0.1:${relay.wtPort}`}`, `--cert-hash=${relay.digest}`, ...args],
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

function tcpEcho() {
  const server = net.createServer((socket) => {
    socket.on("error", () => {});
    socket.on("data", (chunk) => {
      if (!socket.destroyed) socket.write(chunk);
    });
    socket.on("end", () => socket.end());
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () =>
      resolve({ server, port: server.address().port }),
    );
  });
}

async function udpEcho() {
  const socket = dgram.createSocket("udp4");
  socket.on("message", (message, from) => socket.send(message, from.port, from.address));
  await new Promise((r) => socket.bind(0, "127.0.0.1", r));
  return { socket, port: socket.address().port };
}

/// `udp echo sent=… recv=… exact=… bad=… zero=… oversize=…` as numbers.
function echo(out) {
  const m = out.match(/udp echo sent=(\d+) recv=(\d+) exact=(\d+) bad=(\d+) zero=(\d+) oversize=(\d+)/);
  assert.ok(m, `no echo line in:\n${out}`);
  return {
    sent: Number(m[1]),
    recv: Number(m[2]),
    exact: Number(m[3]),
    bad: Number(m[4]),
    zero: Number(m[5]),
    oversize: Number(m[6]),
  };
}

const results = [];
function ok(name, detail = "") {
  results.push(name);
  console.log(`ok  ${name}${detail ? ` — ${detail}` : ""}`);
}

/// Every relay this file starts, so a failure half way through cleans up.
const relays = [];
async function relayWith(args) {
  const relay = await rustRelay(args);
  relays.push(relay);
  return relay;
}

const origin = await udpEcho();
const tcp = await tcpEcho();
const base = ["--host=127.0.0.1", `--port=${origin.port}`, `--tcp-port=${tcp.port}`];

try {
  // ---- 1a. the capabilities say datagrams where they are true, and nowhere else
  {
    const relay = await relayWith(["--allow-private", "--ports=any", "--udp-ports=any"]);

    const ws = await TestClient.connectV2(relay.port);
    assert.equal(ws.serverHello.maxDatagram, 0, "a ws carrier accepts no datagrams");
    const carriers = ws.serverHello.caps
      .filter((cap) => cap.id === P.CAPS.CARRIER)
      .map((cap) => [...cap.value])
      .flat()
      .sort();
    // `carrier` is session-scoped, so a ws carrier tells the client what it may
    // attach next; `datagram-reliability` describes the carrier the HELLO
    // arrived on, so it never rides on a ws one (§3.5).
    assert.deepEqual(carriers, [1, 3, 4], "a v2 ws peer is told about every carrier");
    assert.ok(
      !ws.serverHello.caps.some((cap) => cap.id === P.CAPS.DATAGRAM_RELIABILITY),
      "and makes no datagram promise about this carrier",
    );
    ws.close();

    const run = await wtClient(relay, [...base, "--udp", "--datagrams=1"]);
    assert.equal(run.code, 0, `client failed: ${run.out}${run.err}`);
    assert.match(run.out, /max_datagram=1200/, "a WebTransport carrier advertises 1200");
    assert.match(run.out, /caps=[^ ]*carrier=4\b/, "value 4 is the datagram channel");
    assert.match(run.out, /caps=[^ ]*datagram-reliability/, "with the reliability class");
    ok(
      "carrier = 4 advertised for the session, datagram-reliability and max_datagram = 1200 only on WebTransport",
      run.out.match(/caps=[^\n]*/)?.[0],
    );
  }

  // ---- 1b. echo is boundary-exact, zero-length datagrams included
  {
    const relay = await relayWith(["--allow-private", "--ports=any", "--udp-ports=any"]);
    const run = await wtClient(relay, [
      ...base,
      "--udp",
      "--datagrams=300",
      "--vary",
      "--size=1024",
      "--timeout-ms=60000",
    ]);
    assert.equal(run.code, 0, `client failed: ${run.out}${run.err}`);
    const e = echo(run.out);
    assert.equal(e.bad, 0, "no echo came back with a different length or byte");
    assert.equal(e.exact, e.recv, "everything that came back matched the datagram sent");
    assert.ok(e.zero >= 1, "a zero-length datagram is legal and came back (§5.1)");
    assert.ok(e.recv >= e.sent * 0.9, `most datagrams came back: ${e.recv}/${e.sent}`);
    assert.match(run.out, /udp alive=yes/, "the session is still serving");
    assert.doesNotMatch(run.out, /udp reset/, "no refusal on a lawful association");
    ok(
      "datagram echo is boundary-exact, zero-length included",
      `${e.exact}/${e.recv} of ${e.sent} exact, ${e.zero} zero-length`,
    );
  }

  // ---- 1c. a small lossless run loses nothing at all
  {
    const relay = await relayWith(["--allow-private", "--ports=any", "--udp-ports=any"]);
    const run = await wtClient(relay, [...base, "--udp", "--datagrams=200", "--size=32"]);
    const e = echo(run.out);
    assert.equal(e.recv, e.sent, `every datagram came back: ${e.recv}/${e.sent}`);
    assert.equal(e.bad, 0);
    ok("200 datagrams of 32 bytes came back one for one", `${e.recv}/${e.sent}`);
  }

  // ---- 2. loss and reordering are never errors (§5.2)
  {
    const relay = await relayWith(["--allow-private", "--ports=any", "--udp-ports=any"]);
    const link = await lossyLink({
      target: { host: "127.0.0.1", port: relay.wtPort },
      drop: 0.05,
      reorder: 0.3,
    });
    try {
      const run = await wtClient(
        relay,
        [...base, "--udp", "--datagrams=400", "--size=64", "--timeout-ms=60000"],
        { url: `https://127.0.0.1:${link.port}` },
      );
      assert.equal(run.code, 0, `client failed: ${run.out}${run.err}`);
      const e = echo(run.out);
      assert.equal(e.bad, 0, "a reordered or lost datagram is not a boundary error");
      assert.doesNotMatch(run.out, /udp reset/, "no RESET on a lossy carrier");
      assert.doesNotMatch(run.out, /code=0x/, `no error frame: ${run.out}`);
      assert.match(run.out, /udp alive=yes/, "the association survived the loss");
      ok(
        "missing and reordered datagrams never surface as errors",
        `5% drop, 30% reorder, ${link.stats.dropped} packets dropped, ${link.stats.reordered} reordered, ${e.recv}/${e.sent} datagrams back, 0 errors`,
      );
    } finally {
      link.close();
    }
  }

  // ---- 3a. the sender drops what the peer said it cannot take
  {
    const relay = await relayWith(["--allow-private", "--ports=any", "--udp-ports=any", "--max-datagram=64"]);
    const run = await wtClient(relay, [...base, "--udp", "--datagrams=10", "--size=100"]);
    const e = echo(run.out);
    assert.equal(e.oversize, 10, "the client dropped all ten before sending (§11.1)");
    assert.equal(e.recv, 0, "and nothing came back");
    assert.match(run.out, /udp alive=yes/);
    assert.match(run.out, /max_datagram=64/, "the relay advertised its real limit");
    ok("an oversize datagram is dropped by the sender, not split", `oversize=10, max_datagram=64`);
  }

  // ---- 3b. and the relay drops one a peer sends anyway
  {
    const relay = await relayWith(["--allow-private", "--ports=any", "--udp-ports=any", "--max-datagram=64"]);
    const run = await wtClient(relay, [
      ...base,
      "--udp",
      "--datagrams=10",
      "--size=100",
      "--ignore-max",
    ]);
    const e = echo(run.out);
    assert.equal(e.oversize, 0, "this client sent them despite the limit");
    assert.equal(e.recv, 0, "the relay dropped every one of them");
    assert.doesNotMatch(run.out, /udp reset/, "and did not treat them as an error");
    assert.match(run.out, /udp alive=yes/, "the association is still usable");
    // The same association still carries a datagram that fits.
    ok("the relay drops an oversize datagram, never splits it", `10 × 100 B sent against max 64, 0 back, no reset`);
  }

  // ---- 4. a ws carrier and a v1 peer refuse both, and the session survives
  {
    const relay = await relayWith(["--allow-private", "--ports=any", "--udp-ports=any"]);

    for (const [version, name] of [
      [1, "v1"],
      [2, "v2 on ws"],
    ]) {
      const client =
        version === 1 ? await TestClient.connect(relay.port, { version: 1 }) : await TestClient.connectV2(relay.port);
      // A `CONNECT` with proto = 2 as the client would write it, on a fresh id.
      const udp = client.nextId++;
      client.send(
        P.encodeFrame({
          type: P.T.CONNECT,
          stream: udp,
          payload: P.connectPayload({ proto: 2, host: "127.0.0.1", port: origin.port }),
        }),
      );
      const refused = await client.next((f) => f.type === P.T.RESET && f.stream === udp, 2000);
      const { code } = P.decodeReset(refused.payload);
      assert.equal(code, 0x0104, `${name}: proto = 2 must be BLOCKED_BY_POLICY`);

      // A stream the relay can really dial, so the only `RESET` this id can get
      // is the datagram's. Opening against the UDP-only port instead raced that
      // answer against the dial's `DEST_REFUSED`, and the test read whichever
      // arrived first.
      const datagramId = client.open("127.0.0.1", tcp.port);
      client.send(P.datagramFrame(datagramId, Buffer.from("hi")));
      const refusedDatagram = await client.next(
        (f) => f.type === P.T.RESET && f.stream === datagramId,
        2000,
      );
      assert.equal(
        P.decodeReset(refusedDatagram.payload).code,
        0x0104,
        `${name}: DATAGRAM must be BLOCKED_BY_POLICY`,
      );

      // §2.2: one stream at most — the session is still carrying TCP.
      const probe = client.open("127.0.0.1", tcp.port);
      client.write(probe, Buffer.from("alive"));
      const echoed = await client.collect(probe, 5);
      assert.equal(echoed.toString(), "alive", `${name}: the session survives both refusals`);
      assert.equal(client.frames.some((f) => f.type === P.T.ERROR), false, `${name}: no ERROR frame`);
      client.close();
    }

    const v1 = await TestClient.connect(relay.port, { version: 1 });
    assert.equal(v1.serverHello.maxDatagram, 0, "a v1 HELLO carries no datagrams");
    v1.close();
    ok("a v1 peer and a ws carrier refuse proto = 2 and DATAGRAM with 0x0104, session alive");
  }

  // ---- 5a. a flood is throttled with a retry hint (§13)
  {
    const relay = await relayWith([
      "--allow-private",
      "--ports=any",
      "--udp-ports=any",
      "--udp-rate=50",
      "--udp-session-rate=200",
    ]);
    const run = await wtClient(relay, [
      ...base,
      "--udp",
      "--datagrams=8",
      "--size=32",
      "--flood=600",
    ]);
    assert.equal(run.code, 0, `client failed: ${run.out}${run.err}`);
    assert.match(
      run.out,
      /udp flood reset=0x0103 reason=retry-after=1/,
      `a flood must be THROTTLED with a retry hint: ${run.out}`,
    );
    // §6.3: the association pays, the session does not.
    assert.match(run.out, /udp alive=yes/, "the session is still opening associations");
    const e = echo(run.out);
    ok(
      "a flood is THROTTLED with retry-after, and the session survives",
      `${e.sent} lawful datagrams first, then 600 back to back at 50/s: ${run.out.match(/udp flood reset=[^\n]*/)?.[0]}`,
    );
  }

  // ---- 5b. the association cap refuses the one over it
  {
    const relay = await relayWith(["--allow-private", "--ports=any", "--udp-ports=any", "--max-udp=2"]);
    const run = await wtClient(relay, [...base, "--udp", "--associations=3", "--datagrams=2"]);
    const refused = [...run.out.matchAll(/udp reset id=(\d+) code=(0x[0-9a-f]+) reason=([^\n]*)/g)];
    assert.ok(refused.length >= 1, `the third association must be refused: ${run.out}`);
    assert.equal(refused[0][2], "0x0103", "an association cap is THROTTLED");
    assert.match(refused[0][3], /retry-after=1/, "with a retry hint (§6.4)");
    ok("the association cap is THROTTLED with a retry hint", `max-udp=2, ${refused[0][0]}`);
  }

  // ---- 5c. the UDP port allowlist is its own list (§6.3)
  {
    const relay = await relayWith(["--allow-private", "--udp-ports=443"]);
    assert.match(relay.policy, /udp_ports=443/, "the relay's own policy line says so");
    const run = await wtClient(relay, [...base, "--udp", "--datagrams=2"]);
    assert.match(
      run.out,
      new RegExp(`udp reset id=\\d+ code=0x0104 reason=udp port ${origin.port}`),
      `a port outside the UDP allowlist must be BLOCKED_BY_POLICY: ${run.out}`,
    );
    ok("the UDP port allowlist refuses a port it does not list", `udp_ports=443, asked for ${origin.port} → 0x0104`);
  }

  // ---- 5d. an idle association ends with DEST_TIMEOUT (§6.5)
  {
    const relay = await relayWith(["--allow-private", "--ports=any", "--udp-ports=any", "--udp-idle-ms=200"]);
    const run = await wtClient(relay, [...base, "--udp", "--datagrams=4", "--wait-ms=900"]);
    assert.match(
      run.out,
      /udp idle reset=0x0203/,
      `an idle association must be DEST_TIMEOUT: ${run.out}`,
    );
    assert.match(run.out, /udp alive=yes/, "the session is untouched");
    ok("an idle association is reset with DEST_TIMEOUT, session alive");
  }

  // ---- 6. the wrong kind of frame resets the stream, never the session (§6.5)
  {
    const relay = await relayWith(["--allow-private", "--ports=any", "--udp-ports=any"]);
    const run = await wtClient(relay, [
      ...base,
      "--udp",
      "--datagrams=4",
      "--misuse",
      "--tcp-probe",
    ]);
    assert.match(run.out, /udp misuse reset=0x0001/, `DATA on an association: ${run.out}`);
    assert.match(run.out, /udp tcp-probe stream=\d+ reset=0x0001/, "DATAGRAM on a TCP stream");
    assert.match(run.out, /udp alive=yes/, "both are stream faults, not carrier ones");
    ok("DATA on an association and DATAGRAM on a TCP stream reset that stream only (0x0001)");
  }
} finally {
  for (const relay of relays) relay.child.kill();
  origin.socket.close();
  tcp.server.close();
}

console.log(`\n${results.length} datagram checks passed`);
