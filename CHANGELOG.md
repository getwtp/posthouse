# Changelog

## Unreleased

### Changed

- **`wtp` moves from `v1.7.0` to `v1.8.0`.** The pin's whole purpose is that
  the wire has one implementation: the crate this relay links is the code the
  browser loads as `wtp.wasm`. 1.8.0 carries
  [translator#38](https://github.com/getwtp/translator/pull/38), which writes
  `carrier` the way §3.5 asks — one entry per value — so a client built on the
  crate attaches a WebTransport carrier here without help. `Cargo.lock` resolves
  `wtp` to v1.8.0 (`41f5083`). No other dependency moves and the relay's own
  behaviour is unchanged.
- **`bench/profile`'s `repeated_carrier_caps` is gone.** That rewrite split the
  1.7.0 client's single packed `carrier` entry into one entry per value before
  `HELLO` left the harness, because this relay rightly refused the packed form
  (`PROTOCOL_VIOLATION`, "webtransport is not in the offered carriers"). With the
  pin moved the client emits the split offer itself, the harness sends its bytes
  verbatim, and a WebTransport row of `bench/profile` is the proof: the offer
  reaches the relay as `1`, `3`, `4` and the attach is accepted.
- **The pin moves again, to `wtp` v1.9.0, so every consumer names one tag.**
  The relay, its bench, the browser path and the demo proxy now link the same
  translator release, which is what makes the `vectors-parity` job mean
  something: a diff in the vendored contract is then a diff in the wire
  everybody ships. 1.9.0 splits `FLAG_DATAGRAMS` into carrier `3` and datagram
  `4` ([translator#40](https://github.com/getwtp/translator/pull/40)); nothing
  this relay decodes changes, and `bench/profile`'s client still offers `1`,
  `3`, `4` because `Config::datagrams` implies `Config::webtransport`.
  `Cargo.lock` resolves `wtp` to v1.9.0 (`266c07bf`).

## 0.1.1 — the vendored contract pins the repeated-caps-entry rule

A contract-copy patch. The wire gained no frame, field or capability, and this
relay's behaviour is unchanged; what changed is the copy of the contract this
repository vendors and its `vectors-parity` job diffs against.

- **`tests/vectors.json` is re-vendored** from getwtp/wayfarer's
  `spec/vectors.json` as it stands on [wayfarer#95](https://github.com/getwtp/wayfarer/pull/95),
  which adds exactly one vector, `caps-repeat-carrier-per-value`: three entries
  for one capability id, each carrying one value, and a fourth entry for a
  different id. The file is copied byte for byte, as `AGENTS.md` requires.
- **The rule it pins** is the encoder's, not the relay's:
  [translator#38](https://github.com/getwtp/translator/pull/38) makes one CAPS
  entry per carrier value, so a peer that repeats a capability id is stating
  the values it holds rather than a single multi-valued entry.

What this release does **not** contain:

- No wire change and no behaviour change. The relay still decodes and emits the
  same bytes; the new vector is the contract's way of pinning what the encoder
  already does.
- No dependency change. `wtp` remains at tag `v1.7.0`.
- The interop matrix job and the browser-over-WebTransport gate, which belong to
  the contract repository and run there against this tag.

## 0.1.0 — the first release of the relay as its own repository

The production WTP relay now ships from `getwtp/posthouse` instead of living in
`getwtp/wayfarer` as `posthouse/` (and, before the rename, `relayd/`). This
release is the same code the A6 milestone closed on, with the seam cut:

- **WebSocket carrier** over `wayfarer-transport`, WTP v1 and v2 negotiation,
  session tokens, stream and session resumption, UDP associations and datagrams
  over the WebTransport carrier, the stream scheduler with weights and parents,
  and the Node relay's policy — port allowlist, egress gate, per-IP caps, idle
  timeouts, byte quota, and the datagram rate limits.
- **Both carriers ship**: WebSocket and WebTransport over QUIC, with carrier
  binding pinned per stream and the A6 defaults frozen.
- **`posthouse`, `posthouse-client` and `posthouse-wt-client`** binaries.

What this release does **not** contain:

- The wire contract. `spec/vectors.json`, `docs/protocol/`, the Node reference
  relay and the interop matrix are [getwtp/wayfarer](https://github.com/getwtp/wayfarer);
  this crate consumes the wire as the `wtp` crate at tag `v1.7.0`.
- The interop matrix job and the browser-over-WebTransport gate. They belong to
  the contract repository and run there against this tag.
- The throughput comparison against the Node relay. It is a comparison bench and
  lives in getwtp/wayfarer's `bench/`.
- Raw TCP carriers, per-destination adaptive pacing, any HTTP knowledge, and a
  metrics or admin endpoint.

CI's line: `.github/workflows/ci.yml` on the tag — fmt, clippy, unit and wire
tests, the reference-relay interop, the two carrier gates, and a short soak.
