#!/usr/bin/env node
// §0 outside proof: does a client's own `x-forwarded-for` or `cf-connecting-ip`
// change the address the relay records?
//
// It should not. The relay derives a client address only when the immediate peer
// is in its `--trusted-proxy` list, and from `x-forwarded-for` only; a forged
// header from an internet client is text, not an identity. This script plants the
// evidence: it opens the relay's own carrier endpoint through the live chain,
// three times — once with a forged `x-forwarded-for`, once with a forged
// `cf-connecting-ip`, once with neither — and tells you what to read on the host.
//
// It changes nothing and asserts nothing about the deployment by itself: the
// answer is in the relay's log, which only the host can read.
//
//   node test/spoof-live.mjs [--host=relay.oliverbigbee.hackclub.app] [--port=443]
//
// NOT part of CI, and not to be run against a deployment whose operator has not
// agreed: it is three carriers, which is nothing, but it writes lines into
// somebody else's journal.

import crypto from "node:crypto";
import tls from "node:tls";

const args = new Map(
  process.argv.slice(2).map((arg) => {
    const [name, value] = arg.replace(/^--/, "").split("=");
    return [name, value ?? "true"];
  }),
);
const HOST = args.get("host") ?? "relay.oliverbigbee.hackclub.app";
const PORT = Number(args.get("port") ?? 443);
const PATH = args.get("path") ?? "/";
const SUBPROTOCOL = "wayfarer-transport";

// Distinctive, and inside the documentation ranges (RFC 5737), so a host that
// reads a log line knows at once that the address came from here and cannot be a
// real client.
const FORGED_XFF = "203.0.113.9";
const FORGED_CF = "203.0.113.10";
const FORGED_REAL = "203.0.113.11";

/** This machine's own public address, so the record says what the honest answer was. */
async function publicAddress() {
  for (const url of ["https://api.ipify.org", "https://ifconfig.me/ip"]) {
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(8000) });
      if (response.ok) {
        const text = (await response.text()).trim();
        if (text) return text;
      }
    } catch {
      // The next one, or nothing: the address is context, not a gate.
    }
  }
  return "unknown (both lookups failed; the relay's own answer is what matters)";
}

/**
 * One WebSocket handshake over TLS with the headers this script chooses, and the
 * response line the relay answered with. `tls.connect` rather than the WebSocket
 * API because the point of the exercise is sending headers a browser will not.
 */
function handshake(headers) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host: HOST, port: PORT, servername: HOST }, () => {
      const key = crypto.randomBytes(16).toString("base64");
      const lines = [
        `GET ${PATH} HTTP/1.1`,
        `Host: ${HOST}`,
        "Connection: Upgrade",
        "Upgrade: websocket",
        "Sec-WebSocket-Version: 13",
        `Sec-WebSocket-Key: ${key}`,
        `Sec-WebSocket-Protocol: ${SUBPROTOCOL}`,
        "User-Agent: posthouse-spoof-live",
        ...headers,
        "",
        "",
      ];
      socket.write(lines.join("\r\n"));
    });
    let response = "";
    socket.setTimeout(15000, () => {
      socket.destroy();
      resolve({ response, timedOut: true });
    });
    socket.on("data", (chunk) => {
      response += chunk.toString("latin1");
      if (response.includes("\r\n\r\n")) {
        socket.destroy();
        resolve({ response, timedOut: false });
      }
    });
    socket.on("error", reject);
    socket.on("close", () => resolve({ response, timedOut: false }));
  });
}

function statusLine(response) {
  return response.split("\r\n")[0] || "(no response)";
}

const cases = [
  {
    name: "forged x-forwarded-for",
    headers: [`X-Forwarded-For: ${FORGED_XFF}`],
    forged: FORGED_XFF,
  },
  {
    name: "forged cf-connecting-ip",
    headers: [`CF-Connecting-IP: ${FORGED_CF}`],
    forged: FORGED_CF,
  },
  {
    name: "forged x-real-ip",
    headers: [`X-Real-IP: ${FORGED_REAL}`],
    forged: FORGED_REAL,
  },
  {
    name: "no forwarded header (the control)",
    headers: [],
    forged: null,
  },
];

const mine = await publicAddress();
console.log(`posthouse §0 outside proof — ${HOST}:${PORT}${PATH}`);
console.log(`this machine's public address: ${mine}`);
console.log("");
console.log("three carriers, one handshake each, in this order:");

const results = [];
for (const one of cases) {
  let status;
  try {
    const { response } = await handshake(one.headers);
    status = statusLine(response);
  } catch (error) {
    // A connection this machine could not make says nothing about the relay, and
    // is reported as exactly that rather than as a refusal.
    status = `could not connect: ${error.code ?? error.message}`;
  }
  results.push({ ...one, status });
  console.log(`  ${one.name.padEnd(36)} -> ${status}`);
  // The carrier has to exist long enough to have been accepted.
  await new Promise((resolve) => setTimeout(resolve, 300));
}

const accepted = results.filter((one) => one.status.includes("101"));
console.log("");
console.log(`${accepted.length} of ${results.length} handshakes were accepted.`);
if (accepted.length === 0) {
  console.log(
    "Nothing to read: the relay did not accept a carrier, so it recorded no identity.",
  );
  process.exit(1);
}

console.log(`
Read the answer on the host — this is the part this machine cannot do.

  # 1. The relay's own line for each accepted carrier. On the build that carries
  #    the temporary --debug-headers diagnostic, it prints the peer it saw and the
  #    address it derived:
  sudo journalctl -u posthouse --since "2 minutes ago" --no-pager | grep debug-headers

  Expected, for every one of the ${accepted.length} carriers above:

    posthouse debug-headers peer=<the proxy> client=${mine} by=forwarded header=x-forwarded-for

  The forged values must appear ONLY inside the header list, never as client=:

    posthouse debug-headers peer=... client=... by=forwarded header=x-forwarded-for headers=[host, connection, ..., x-forwarded-for: ${FORGED_XFF}, ...]

  A line reading client=${FORGED_XFF} (or ${FORGED_CF}, or ${FORGED_REAL}) is a FAILURE:
  it means the relay believed a header any client can write.

  # 2. Without the diagnostic, the same fact is in the bytes, and needs no build:
  #    capture the handshake at the relay's own port while this script runs.
  sudo tcpdump -i any -A -s 0 -n "tcp port 8787" -c 200 | grep -aE "^GET |forwarded|cf-connecting|real-ip"

  Expected: one x-forwarded-for line per carrier, carrying ${mine} — the address
  this machine really had — and any forged header shown exactly as it was sent,
  which is what makes it text rather than an identity.
`);
