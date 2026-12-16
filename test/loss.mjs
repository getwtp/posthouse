// A UDP loss proxy: the path between a WebTransport client and the relay, with a
// configurable drop rate in both directions.
//
// QUIC is encrypted, so nothing here looks inside a datagram: it drops whole
// packets by a seeded coin, which is exactly the loss a real path gives a QUIC
// connection. The seeded generator makes a failing run reproducible.

import dgram from "node:dgram";

/// Starts a lossy link in front of `target` and resolves with the port a client
/// connects to. `drop` and `reorder` are fractions, 0..1, applied to each
/// direction; `reorder` holds a packet back so the next one overtakes it, which
/// is what a multipath or a heavily loaded queue does to datagrams. `delayMs`
/// is one-way propagation delay, so a QUIC run can face the same RTT as the
/// TCP emulator instead of a loopback that answers in microseconds.
export function lossyLink({ target, drop = 0.05, reorder = 0, seed = 7, delayMs = 0 }) {
  const front = dgram.createSocket("udp4");
  const upstreams = new Map();
  const stats = { sent: 0, dropped: 0, returned: 0, reordered: 0 };
  const later = (send) => {
    if (delayMs <= 0) return send();
    setTimeout(() => {
      try {
        send();
      } catch {
        // The destination went away in the meantime; a datagram is best effort.
      }
    }, delayMs);
  };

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
  const swaps = () => {
    if (reorder > 0 && coin() < reorder) {
      stats.reordered += 1;
      return true;
    }
    return false;
  };
  // A held packet per direction: the next one is sent first, then this one.
  const held = { up: null, down: null };
  const release = (socket, direction, send) => {
    const queued = held[direction];
    held[direction] = null;
    if (queued) send(socket, queued);
  };

  front.on("message", (packet, from) => {
    const key = `${from.address}:${from.port}`;
    let up = upstreams.get(key);
    if (!up) {
      up = dgram.createSocket("udp4");
      up.on("message", (reply) => {
        if (!keep()) return;
        stats.returned += 1;
        const send = (socket, packet) => later(() => socket.send(packet, from.port, from.address));
        if (swaps()) {
          const queued = held.down;
          held.down = reply;
          if (queued) send(front, queued);
          return;
        }
        send(front, reply);
        release(front, "down", send);
      });
      up.on("error", () => {});
      up.bind(0, "127.0.0.1");
      upstreams.set(key, up);
    }
    if (!keep()) return;
    stats.sent += 1;
    const send = (socket, body) => later(() => socket.send(body, target.port, target.host));
    if (swaps()) {
      const queued = held.up;
      held.up = packet;
      if (queued) send(up, queued);
      return;
    }
    send(up, packet);
    release(up, "up", send);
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
