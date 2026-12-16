// A UDP loss proxy: the path between a WebTransport client and the relay, with a
// configurable drop rate in both directions.
//
// QUIC is encrypted, so nothing here looks inside a datagram: it drops whole
// packets by a seeded coin, which is exactly the loss a real path gives a QUIC
// connection. The seeded generator makes a failing run reproducible.

import dgram from "node:dgram";

/// Starts a lossy link in front of `target` and resolves with the port a client
/// connects to. `drop` is a fraction, 0..1, applied to each direction.
export function lossyLink({ target, drop = 0.05, seed = 7 }) {
  const front = dgram.createSocket("udp4");
  const upstreams = new Map();
  const stats = { sent: 0, dropped: 0, returned: 0 };

  let state = seed;
  const coin = () => {
    state = (state * 1103515245 + 12345) & 0x7fffffff;
    return state / 0x7fffffff;
  };
  const keep = () => {
    if (coin() < drop) {
      stats.dropped += 1;
      return false;
    }
    return true;
  };

  front.on("message", (packet, from) => {
    const key = `${from.address}:${from.port}`;
    let up = upstreams.get(key);
    if (!up) {
      up = dgram.createSocket("udp4");
      up.on("message", (reply) => {
        if (!keep()) return;
        stats.returned += 1;
        front.send(reply, from.port, from.address);
      });
      up.on("error", () => {});
      up.bind(0, "127.0.0.1");
      upstreams.set(key, up);
    }
    if (!keep()) return;
    stats.sent += 1;
    up.send(packet, target.port, target.host);
  });
  front.on("error", () => {});

  return new Promise((resolve) => {
    front.bind(0, "127.0.0.1", () => {
      resolve({
        port: front.address().port,
        stats,
        close() {
          for (const up of upstreams.values()) up.close();
          upstreams.clear();
          front.close();
        },
      });
    });
  });
}
