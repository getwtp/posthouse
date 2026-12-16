// A2's gate, on the wire: the WebTransport carrier beside the WebSocket one.
//
//   node test/webtransport.mjs
//
// What it proves, in the order the plan asks for it:
//
//   1. a WebTransport client transfers data through the relay byte-identically,
//      and sees `carrier = 1` and `carrier = 3` advertised to a v2 peer;
//   2. a v1 peer sees no WebTransport at all;
//   3. a carrier the peer did not negotiate is refused on that carrier — both a
//      WebTransport attach that omits `carrier = 3` and a version-1 handshake —
//      and the session's other carrier carries on;
//   4. one stalled WTP stream leaves its neighbours unaffected under emulated
//      loss, which is the whole reason for a stream per stream.
//
// The client is `posthouse-wt-client`, written in this tree: the browser's carrier
// is the next milestone, so the evidence today is a Rust client over the same
// wire.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { P, TestClient } from "./relay.mjs";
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

/// Starts the Rust relay with both carriers and resolves with both addresses and
/// the certificate digest a WebTransport client pins.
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
      if (!ws || !wt) return false;
      clearTimeout(timer);
      resolve({ child, port: Number(ws[1]), wtPort: Number(wt[1]), digest: wt[2] });
      return true;
    };
    child.stdout.on("data", (chunk) => {
      buffered += chunk.toString();
      done();
    });
    child.on("exit", (code) => reject(new Error(`posthouse exited ${code}`)));
  });
}

/// Runs the WebTransport client and returns its stdout plus its exit code.
function wtClient(relay, args, { url, timeout = 120_000 } = {}) {
  const child = spawn(
    BIN("posthouse-wt-client"),
    [
      `--url=${url ?? `https://127.0.0.1:${relay.wtPort}`}`,
      `--cert-hash=${relay.digest}`,
      ...args,
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  let out = "";
  let err = "";
  child.stdout.on("data", (chunk) => (out += chunk.toString()));
  child.stderr.on("data", (chunk) => (err += chunk.toString()));
  const finished = new Promise((resolve) => {
    const timer = setTimeout(() => {
      child.kill();
      resolve({ code: -1, out, err: `${err}\n(timeout)` });
    }, timeout);
    child.on("exit", (code) => {
      clearTimeout(timer);
      resolve({ code, out, err });
    });
  });
  return finished;
}

/// The same client, left running: the caller decides when it stops being a
/// well-behaved peer. A killed process closes its socket without a QUIC
/// `CONNECTION_CLOSE`, which is exactly the vanished peer wayfarer#92 measured.
function wtClientHandle(relay, args, { url } = {}) {
  const child = spawn(
    BIN("posthouse-wt-client"),
    [`--url=${url ?? `https://127.0.0.1:${relay.wtPort}`}`, `--cert-hash=${relay.digest}`, ...args],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  let out = "";
  let err = "";
  child.stdout.on("data", (chunk) => (out += chunk.toString()));
  child.stderr.on("data", (chunk) => (err += chunk.toString()));
  const done = new Promise((resolve) => child.on("exit", (code) => resolve({ code, out, err })));
  return { child, done, output: () => `${out}${err}` };
}

/// Polls the address until a client is accepted again: the relay releases a
/// carrier asynchronously, so a single attempt right after a close is a race
/// and not a bound. Returns the elapsed milliseconds, or `null` if the budget
/// ran out — which is what a carrier held for the idle timeout looks like.
async function acceptedWithin(relay, base, budgetMs) {
  const started = Date.now();
  while (Date.now() - started < budgetMs) {
    const run = await wtClient(relay, [...base, "--bytes=4096", "--streams=1"], {
      timeout: 8000,
    });
    if (run.code === 0) return Date.now() - started;
  }
  return null;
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

/// Echoes what it is given, but reads it a chunk at a time with a pause between
/// them, so the relay's outbound side trickles while the client has nothing left
/// to say. `allowHalfOpen` keeps the echo owed after the client's `FIN`.
async function slowEchoOrigin({ chunk = 8192, gapMs = 100 } = {}) {
  const server = net.createServer({ allowHalfOpen: true }, (socket) => {
    socket.on("error", () => {});
    const queue = [];
    let pumping = false;
    const pump = async () => {
      if (pumping) return;
      pumping = true;
      while (queue.length > 0) {
        const piece = queue.shift();
        if (!socket.destroyed) socket.write(piece);
        await new Promise((r) => setTimeout(r, gapMs));
      }
      pumping = false;
    };
    socket.on("data", (data) => {
      for (let at = 0; at < data.length; at += chunk) {
        queue.push(data.subarray(at, Math.min(at + chunk, data.length)));
      }
      pump();
    });
    socket.on("end", () => {});
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return { server, port: server.address().port };
}

/// `per-stream=1:1048576/1048576,2:…` as `{ 1: { received, sent } }`.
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

const results = [];
function ok(name, detail = "") {
  results.push(name);
  console.log(`ok  ${name}${detail ? ` — ${detail}` : ""}`);
}

const origin = await echoOrigin();
const relay = await rustRelay(["--allow-private", "--ports=any", "--grace-ms=400"]);
const base = ["--host=127.0.0.1", `--port=${origin.port}`];

try {
  // ---- 1. the carrier carries data, and a v2 peer sees it advertised ----
  {
    const run = await wtClient(relay, [...base, "--bytes=262144", "--streams=4"]);
    assert.equal(run.code, 0, `wt-client failed: ${run.out}${run.err}`);
    assert.match(run.out, /wt-client hello version=2/, "the carrier negotiates version 2");
    assert.match(run.out, /caps=[^ ]*carrier=1[,\s]/, "the relay still offers ws");
    assert.match(run.out, /caps=[^ ]*carrier=3/, "the relay offers webtransport to a v2 peer");
    assert.match(run.out, /wt-client ok .*bytes=1048576/, "4 × 256 KiB came back");
    const streamed = perStream(run.out);
    assert.equal(streamed.size, 4);
    for (const [id, { received, sent }] of streamed) {
      assert.equal(received, 262144, `stream ${id} received every byte`);
      assert.equal(sent, 262144, `stream ${id} sent every byte`);
    }
    ok("WebTransport carrier: 4 streams × 256 KiB byte-identical", run.out.trim().split("\n").pop());
  }

  // ---- 2. a v1 peer sees no WebTransport (§3.5.1) ----
  {
    const v1 = await TestClient.connect(relay.port, { version: 1 });
    assert.equal(v1.serverHello.version, 1);
    const offered = v1.serverHello.caps.filter((cap) => cap.id === P.CAPS.CARRIER);
    assert.deepEqual(
      offered.map((cap) => [...cap.value]),
      [[1]],
      "a v1 HELLO answered by a v2 relay advertises ws and nothing else",
    );
    v1.close();

    const v2 = await TestClient.connectV2(relay.port);
    const carriers = v2.serverHello.caps
      .filter((cap) => cap.id === P.CAPS.CARRIER)
      .map((cap) => [...cap.value])
      .flat()
      .sort();
    // A3 adds the datagram channel of the same WebTransport connection (§3.5.1
    // value 4), so a v2 peer sees all three.
    assert.deepEqual(carriers, [1, 3, 4], "a v2 peer is offered every carrier");
    v2.close();
    ok("a v1 peer sees no WebTransport, a v2 peer sees both carriers");
  }

  // ---- 3. a carrier the peer did not negotiate is refused, and only it ----
  {
    const omitted = await wtClient(relay, [...base, "--omit-carrier", "--bytes=1024"]);
    assert.match(
      omitted.out,
      /wt-client refused code=0x0001/,
      `an attach that omits carrier = 3 must be refused: ${omitted.out}${omitted.err}`,
    );

    const v1 = await wtClient(relay, [...base, "--version=1", "--bytes=1024"]);
    assert.match(
      v1.out,
      /wt-client refused code=0x0104/,
      `a WebTransport carrier handshaking as version 1 must be refused: ${v1.out}${v1.err}`,
    );

    // §3.5.2: the refusal is that carrier's alone. The relay is still serving
    // both carriers afterwards.
    const after = await wtClient(relay, [...base, "--bytes=65536", "--streams=2"]);
    assert.equal(after.code, 0, "the relay still serves WebTransport after refusing");
    ok("an unnegotiated carrier is refused on that carrier (0x0001), and v1 on WebTransport is 0x0104");
  }

  // ---- 4. the session survives a refused carrier (§8.3) ----
  {
    // One session, two carriers: the ws carrier advertises both transports
    // because `carrier` is session-scoped (§3.5), and the WebTransport attach
    // presents the token its `HELLO` returned (§8.4).
    const session = await TestClient.connectV2(relay.port, {
      caps: [
        { id: P.CAPS.CARRIER, value: Buffer.from([1]) },
        { id: P.CAPS.CARRIER, value: Buffer.from([3]) },
        // §3.5: session-scoped caps must agree on every carrier, and the
        // WebTransport client that attaches below offers resumption.
        { id: P.CAPS.SESSION_RESUME, value: Buffer.alloc(0) },
        { id: P.CAPS.STREAM_RESUME, value: Buffer.alloc(0) },
      ],
    });
    const first = session.open("127.0.0.1", origin.port);
    const payload = Buffer.from("kept alive");
    session.write(first, payload);
    const echoed = await session.collect(first, payload.length);
    assert.ok(echoed.equals(payload), "the ws carrier works before the attach");

    const token = session.token;
    assert.equal(token.length, 16, "the session token is issued on the ws carrier");

    const refused = await wtClient(relay, [
      ...base,
      `--session=${token.toString("hex")}`,
      "--omit-carrier",
      "--bytes=1024",
    ]);
    assert.match(
      refused.out,
      /wt-client refused code=0x0001/,
      `a refused attach must not join: ${refused.out}${refused.err}`,
    );

    // The session is untouched: its ws carrier still moves bytes, and the token
    // was never consumed by the carrier that failed.
    const second = session.open("127.0.0.1", origin.port);
    session.write(second, payload);
    const again = await session.collect(second, payload.length);
    assert.ok(again.equals(payload), "the session's ws carrier survives the refusal");

    // §8.5: the id space is the session's, so the new carrier continues above
    // the highest id the ws carrier used.
    const next = session.nextId;
    const joined = await wtClient(relay, [
      ...base,
      `--session=${token.toString("hex")}`,
      `--start-id=${next}`,
      "--bytes=131072",
      "--streams=2",
    ]);
    assert.equal(joined.code, 0, `the same token still attaches: ${joined.out}${joined.err}`);
    const joinedStreams = perStream(joined.out);
    assert.equal(joinedStreams.size, 2, `two streams on the joined carrier: ${joined.out}`);
    for (const [id, { received }] of joinedStreams) {
      assert.equal(received, 131072, `stream ${id} moved its bytes on the joined carrier`);
      assert.ok(id >= next, `stream id ${id} continues the session's sequence`);
    }
    session.close();
    ok("a session survives a refused WebTransport attach and the token still attaches");
  }

  // ---- 5. one stalled stream leaves its neighbours unaffected under loss ----
  //
  // Sixteen streams of 1 MiB is 16 MiB through an 8 MiB session window, so the
  // session ledger has to be replenished twice over for the run to finish. The
  // shape this replaced was 8 × 1 MiB — exactly one window — which a carrier that
  // never returned session credit would still pass.
  {
    const link = await lossyLink({ target: { host: "127.0.0.1", port: relay.wtPort }, drop: 0.05 });
    const streams = 16;
    const bytes = 1048576;
    try {
      const run = await wtClient(
        relay,
        [
          ...base,
          `--bytes=${bytes}`,
          `--streams=${streams}`,
          `--stall=${streams}`,
          "--timeout-ms=120000",
        ],
        { url: `https://127.0.0.1:${link.port}` },
      );
      assert.equal(run.code, 0, `stalled-stream run failed: ${run.out}${run.err}`);
      const streamed = perStream(run.out);
      assert.equal(streamed.size, streams);
      for (const [id, { received, sent }] of streamed) {
        if (id === streams) {
          assert.ok(sent > 0, "the stalled stream kept sending");
          assert.ok(received < bytes, `the stalled stream did not finish: ${received}/${sent}`);
          continue;
        }
        assert.equal(received, bytes, `stream ${id} completed beside the stalled one`);
      }
      const ms = Number(run.out.match(/ ms=(\d+)/)?.[1] ?? 0);
      const stalled = streamed.get(streams);
      ok(
        `${streams - 1} neighbours finished ${bytes} bytes each beside a stalled stream`,
        `5% loss both ways, ${link.stats.dropped} datagrams dropped, ${ms} ms, stalled stream ${stalled.received}/${stalled.sent}`,
      );
    } finally {
      link.close();
    }
  }

  // ---- 6. a carrier that is writing is not idle ----
  //
  // §12 makes the connection idle timeout "no frames at all", so a carrier that
  // is draining a slow origin into a peer with nothing left to say is busy. The
  // relay used to reset that timer on inbound frames only, so this shape — the
  // client has written everything it may and is waiting, while the relay sends
  // 8 KiB every 100 ms — was closed as idle under a transfer that was working.
  {
    const slow = await slowEchoOrigin({ chunk: 8192, gapMs: 100 });
    const quiet = await rustRelay(["--allow-private", "--ports=any", "--idle-ms=1000"]);
    try {
      const bytes = 262144;
      const run = await wtClient(
        quiet,
        ["--host=127.0.0.1", `--port=${slow.port}`, `--bytes=${bytes}`, "--streams=1"],
        { timeout: 60_000 },
      );
      assert.equal(run.code, 0, `slow-echo run failed: ${run.out}${run.err}`);
      const streamed = perStream(run.out);
      const one = streamed.get(1);
      assert.equal(
        one?.received,
        bytes,
        `a carrier that is writing must not be closed as idle: ${one?.received}/${one?.sent} of ${bytes}`,
      );
      const ms = Number(run.out.match(/ ms=(\d+)/)?.[1] ?? 0);
      ok(
        "a carrier that is writing but not reading is not closed as idle",
        `${bytes} bytes over ${ms} ms through a 1000 ms idle timeout`,
      );
    } finally {
      quiet.child.kill();
      slow.server.close();
    }
  }
  // ---- 7. a vanished peer's carrier is released inside the close bound ----
  //
  // The per-address permit belongs to the carrier, not the session, so one
  // address and a cap of one makes the carrier's lifetime observable from
  // outside: while it is resident the address is refused. A peer that kills its
  // process never acknowledges the control stream's `FIN`, and the relay used to
  // wait for that acknowledgement until QUIC gave up at the negotiated idle
  // timeout — 30 s against the shipped client's default — holding the carrier,
  // its streams and its buffers with it.
  {
    const tight = await rustRelay(["--allow-private", "--ports=any", "--max-conn-per-ip=1"]);
    try {
      const vanished = wtClientHandle(tight, [...base, "--bytes=262144", "--streams=2"]);
      await new Promise((resolve) => setTimeout(resolve, 1200));
      vanished.child.kill();
      const released = await acceptedWithin(tight, base, 6000);
      assert.ok(released !== null, "the address was never released after the peer vanished");
      assert.ok(
        released < 2000,
        `a vanished peer held its carrier for ${released} ms, which is the idle timeout and not the bound`,
      );
      ok(
        "a vanished peer's carrier is released inside the close bound",
        `${released} ms for the address to be accepted again, at a cap of one`,
      );
    } finally {
      tight.child.kill();
    }
  }

  // ---- 8. a clean close pays nothing for the bound ----
  //
  // The other half of the same wait: the shipped client's own `close()` blocked
  // on the same `FIN` acknowledgement, so it could never send
  // `CONNECTION_CLOSE` and every measurement of this path was the timeout path.
  // A run must finish promptly, and the carrier must really be gone when it
  // does — again read off the address cap.
  {
    const tight = await rustRelay(["--allow-private", "--ports=any", "--max-conn-per-ip=1"]);
    try {
      const started = Date.now();
      const run = await wtClient(tight, [...base, "--bytes=65536", "--streams=1"]);
      assert.equal(run.code, 0, `clean-close run failed: ${run.out}${run.err}`);
      const clean = Date.now() - started;
      assert.ok(clean < 3000, `a clean close took ${clean} ms, which is not the bound`);
      // The carrier must really be gone once the client has closed: with a cap
      // of one, its address is the observation, polled because the release is
      // asynchronous and a single attempt would be a race.
      const released = await acceptedWithin(tight, base, 6000);
      assert.ok(
        released !== null,
        "the cleanly closed carrier still held the address, which is the idle timeout",
      );
      ok(
        "a client that closes cleanly is not delayed by the bound",
        `${clean} ms run, the next carrier accepted after ${released} ms`,
      );
    } finally {
      tight.child.kill();
    }
  }

  // ---- 9. churn past the default per-address cap ----
  //
  // The operational symptom of the defect, and the number a reader cares about:
  // at the default `max_connections_per_ip` of 32, a churn loop was refused on
  // its 33rd round because 32 dead-but-resident carriers had taken every
  // permit. No flag here — default policy is the point.
  {
    const churn = await rustRelay(["--allow-private", "--ports=any"]);
    try {
      const rounds = 36;
      for (let round = 1; round <= rounds; round++) {
        const run = await wtClient(churn, [...base, "--bytes=32768", "--streams=32"], {
          timeout: 30_000,
        });
        assert.equal(run.code, 0, `round ${round} was refused: ${run.out}${run.err}`);
      }
      ok(
        `${rounds} churn rounds past the default per-address cap of 32`,
        `${rounds} x 32 streams x 32 KiB, default policy`,
      );
    } finally {
      churn.child.kill();
    }
  }
} finally {
  relay.child.kill();
  origin.server.close();
}

console.log(`\n${results.length} WebTransport checks passed`);
