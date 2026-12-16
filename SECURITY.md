# Security

`posthouse` is the relay a peer's bytes reach first, so the interesting bugs are
in frame parsing, flow control, the UDP association path and the relay's
dialling policy — not in page content. It forwards TCP and UDP and cannot read
what it forwards; it does no TLS termination.

## Reporting

Report privately through GitHub's [private vulnerability
reporting](https://github.com/getwtp/posthouse/security/advisories/new). The
wire format and the reference relay live in
[getwtp/wayfarer](https://github.com/getwtp/wayfarer); a report to the wrong door
is still a report and we will move it. Please do not open a public issue for
anything exploitable.

This is a one-person project with no bounty. Expect an acknowledgement within a
week and a fix or a considered "won't fix" with reasoning.

## Who owns which surface

| Surface | Repository |
|---|---|
| The wire format: frames, flow control, error codes, `spec/vectors.json` | [getwtp/wayfarer](https://github.com/getwtp/wayfarer) |
| Frame decoding, credit accounting, the `waf_*` C ABI | [getwtp/translator](https://github.com/getwtp/translator) |
| **This relay:** the WebSocket and WebTransport carriers, QUIC acceptance, TCP forwarding, UDP associations and datagrams, resumption, the stream scheduler, the port and egress policy, queue caps and rate limits | getwtp/posthouse |
| The Node reference relay | [getwtp/wayfarer](https://github.com/getwtp/wayfarer) |
| The service worker and the browser carriers | [getwtp/wayfarer](https://github.com/getwtp/wayfarer) |

## In scope

- Peer-controlled input reaching `src/codec.rs`, `src/carrier/`: out-of-bounds
  reads, integer overflow, oversized frames, panics reachable from bytes.
- Flow control: credit driven past zero, a window that grows without a `WINDOW`,
  deadlocks or unbounded queues reachable by a malicious peer.
- Bypassing the egress gate (`src/address.rs`): the private-address and port
  checks, including through DNS answers, IPv6 forms, or a `CONNECT` `ip` option.
- The UDP path: making the relay a reflector despite the connected socket, an
  association that outlives its cap or its rate, a datagram split or enlarged.
- Resumption: a token accepted twice, a session adopted from another address, a
  fenced carrier that keeps delivering, an offset that re-sends or drops bytes.
- Memory exhaustion: any way to make the relay allocate unboundedly from
  peer-controlled input, including many sessions, carriers, streams or datagrams.
- The WebTransport endpoint: certificate or key handling, a QUIC connection that
  reaches a stream the peer was never granted.

## Out of scope

- Denial of service by volume against a relay you do not control; volume
  protection is deployment policy and the supervisor's job.
- A configuration that is explicitly unsafe and documented as such:
  `--allow-private` and `--ports=any` disable policy gates and are test flags.
- The self-signed certificate the WebTransport endpoint generates when
  `--wt-cert`/`--wt-key` are absent. It is a harness convenience, never a
  deployment.
- Anything requiring the client to trust a malicious relay when the client chose
  it. With TLS in the client the relay cannot read plaintext.

## Threat model

[draft 02 §13](https://github.com/getwtp/wayfarer/blob/main/docs/protocol/draft-02.md)
covers the wire-level considerations; the README's "Bounded memory, as numbers"
and "Datagram policy, as numbers" are what this implementation promises a peer
can cost it.
