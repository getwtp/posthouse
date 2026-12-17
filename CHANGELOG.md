# Changelog

## 0.1.2 — a resumed stream ends, and the retained table is one budget

Three fixes in the resumption path, one bound on what the WebSocket transport
will accumulate, and the contract pin moving to the `wtp` release every consumer
now names.

### Fixed

- **A resumed stream's end is re-derived from the origin, not from what was
  written** ([#22](https://github.com/getwtp/posthouse/pull/22)). `rejoin`
  re-queued a stream's `FIN` only when `FIN_SENT` was set, and that flag means
  the frame had already gone onto a carrier — so a `FIN` the origin's task had
  queued on a carrier that then died went with that carrier, and a resumed
  stream delivered every byte of its payload and never its end. The pump now
  records the origin's end in the ledger before it hands the `FIN` to a route,
  and a resume queues that end behind the replay. The wire is unchanged:
  `RESUMED`'s flags still report `FIN_SENT` only for a frame that really went
  out. `tests/resume_end.rs` is the gate, and it asserts the end, which
  `tests/stream_resume.rs` never did.
- **One budget for the retained table, and a used stream id is the stream's
  fault** ([#21](https://github.com/getwtp/posthouse/pull/21)). §8.4's budget
  now covers the live streams waiting for a resume *and* the records of streams
  already gone, so the documented maximum is the maximum rather than twice it,
  and a record created by an eviction can no longer push the count back over the
  budget it was evicted for. A `CONNECT` that reuses a stream id is refused with
  `RESET`/`INVALID_STREAM`, because the id is that stream's fault, not its
  carrier's.
- **A `DATA` frame for a stream inside the peer's window is refused before
  `RESUMED`** ([#18](https://github.com/getwtp/posthouse/pull/18)). §7.1: the
  answer is written before any retransmitted byte, and data that arrives in the
  same message as the `RESUME` is judged against it rather than reopening a
  stream the answer has not yet named.

### Bounded

- **The WebSocket carrier's message limit is this relay's, not the library's**
  ([#24](https://github.com/getwtp/posthouse/pull/24)). Every inbound path
  decodes with `max_frame`, but a carrier message is accumulated by the transport
  before the first frame in it is decoded, and the only bound there was
  tungstenite's default of 64 MiB — a number this relay did not choose, and one a
  peer could spend per carrier before one frame was refused.
  `Config::ws_message_limit` is `max(32 × max_frame, 1 MiB)` — 2 MiB at the
  defaults, the same multiple the reference relay sets — applied on the upgrade as
  both the message size and the single-frame size. It cannot be one frame's worth:
  §2 lets a message carry any number of frames and asks senders to coalesce. A
  client that puts more than 2 MiB in one message is refused at the transport, and
  none of the frames in it are decoded.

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

What this release does **not** contain:

- No wire change: the frames, the capability set and the vectors are the same
  bytes v0.1.1 shipped. Every fix here is about which of those bytes this relay
  re-sends, and when.
- No new dependency and no change to the data path's crates.
- The fragmentation rule, which is draft errata (OLI-117) rather than relay
  behaviour: this release implements no new rule about how a message may be split
  across frames, because that rule is not the relay's to make.
- The interop matrix job and the browser-over-WebTransport gate, which live in
  the contract repository and run there against this tag.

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
