# Changelog

## Unreleased

### Fixed

- **A session's retained bytes are capped at 96 MiB, and the stream holding the
  most is ended when the next chunk has no room** ([posthouse#28](https://github.com/getwtp/posthouse/issues/28)).
  A client may legitimately grant up to 2^31−1 on a stream window, and the replay
  buffer holds every byte the origin delivers until the client confirms it. That
  is what resumption costs, and it is not a number an operator can size a box
  against: 400 MiB delivered measured +391.8 MiB of RSS. The relay now reserves
  every byte it holds for a retransmission against one per-session budget —
  `Config::session_retained_cap`, 96 MiB, the figure the README's worst case was
  already derived from — and gives it back when the client confirms the bytes or
  the stream goes away. At the cap the stream holding the most bytes is ended with
  `RESET`/`INTERNAL`, the cap's number in the reason, and its bytes are freed; the
  session and every other stream keep serving. Eviction is the remedy rather than
  refusing the grant because the grant is conforming: the protocol ceiling on a
  window stays 2^31−1, and a cap a single grant can push through would not be a
  cap.
  - `tests/retention_cap.rs` is the boundary at one end, under a counting
    allocator: a 1 GiB grant on both windows, 160 MiB offered, no confirmation —
    the stream is ended at the cap (100,139,008 bytes delivered) and the
    process's live allocation peaks at 101,298,938 bytes against a
    100,663,296-byte cap, then the session echoes on a second stream.
    `tests/retention_evict.rs` is the remedy measured: a stream holding 94 MiB and
    a second stream that crosses the cap, the first is evicted and told so, the
    second arrives byte-identical, and live allocation falls by 90 MiB.
    `tests/retention_grant.rs` is the positive control, which passed before the
    change as well: a 384 KiB grant still carries 1.5 MiB byte-identically.

### Documentation

- **The 256 KiB row was wrong, and the number it was read as is now enforced.**
  "At most one stream window (256 KiB)" was published as a bound on what a peer
  could make the relay retain. It never was one: the row held only for a client
  that grants credit as it consumes, and a client may legitimately grant 2^31−1
  and be given it. The row no longer claims to be a retention bound, and the
  session window row no longer claims that the sum of all replay buffers is
  inside one carrier's window — bytes are held whether or not a carrier can send
  them. What replaces the claim is the enforced per-session number: 96 MiB, in its
  own row, with the remedy named in it. The worst-case paragraph now says which
  figure is a conformance ceiling and which one bounds memory. This is a
  correction of the table, not a larger number in place of a smaller one.

## 0.1.3 — a frame cannot end the relay, and the ceiling is every window's

Two defects an unauthenticated peer could reach, both measured before they were
fixed. The first one leads, because it is the one that matters: nine bytes ended
the relay process and every session it was carrying. The second is a bound this
relay published and did not enforce.

### Fixed

- **A nine-byte `RESUME` cannot end the relay** ([#29](https://github.com/getwtp/posthouse/pull/29),
  [posthouse#27](https://github.com/getwtp/posthouse/issues/27)). `RESUME`'s entry
  count went to `Vec::with_capacity` before the payload had shown it could hold
  that many entries, so `0f 00 00 05 ff ff ff ff 0f` — a count of `0xffff_ffff`
  with nothing behind it — asked the allocator for 68,719,476,720 bytes, and an
  allocation that size fails by aborting the process rather than returning an
  error. One frame, sent after an ordinary v2 `HELLO` that negotiated
  `stream-resume`, killed every session on the relay.
  - The count is now bounded by the bytes that arrived before anything is
    reserved: an entry is at least six bytes, so a count past `payload.len() / 6`
    is `PROTOCOL_VIOLATION` on that carrier and no table at all
    (`codec::resume_entries`).
  - The fix is deliberately two layers, because either one alone is fragile.
    The bound above is the relay's own, so its availability does not depend on a
    dependency release, and a regression inside the codec is a refusal here
    instead of an abort. The pin below bounds the same count — and every other
    length a peer chooses — inside the decoder, so the relay's check is not the
    only guard.
  - `tests/resume_flood.rs` is the gate, at the wire: a witness stream on another
    session is mid-transfer before the frame arrives, gets `PROTOCOL_VIOLATION`
    and a closed carrier for its attacker rather than a dead process, keeps
    echoing bytes afterwards, and a session opened after the event handshakes
    with `stream-resume` still negotiated. `tests/resume_bound.rs` is the same
    rule as arithmetic, under a counting allocator: 80 bytes, where the pre-fix
    build asked for 68.7 GB.
- **The window ceiling is enforced on every stream** ([#30](https://github.com/getwtp/posthouse/pull/30),
  [posthouse#28](https://github.com/getwtp/posthouse/issues/28)). `WINDOW_CEILING`
  was checked for stream 0 and not for streams 1 and above, so one `WINDOW` frame
  raised a stream's window from 256 KiB to 4 GiB (`Window::grant` saturates), and
  the replay buffer keeps every byte the origin delivers until the client
  confirms it — 400 MiB delivered measured +391.8 MiB of RSS, against +9.2 MiB
  with `--stream-resume=off`. Draft 01 §7 makes this a MUST, not a policy: "if
  the sum of a window and its increments would exceed 2^31−1, the receiver MUST
  `RESET` the stream with `FLOW_CONTROL_ERROR`". A grant past the ceiling now
  ends that stream with that code and leaves its carrier and session serving; a
  stream whose origin side has ended but whose bytes are still queued is judged
  by the same ceiling. Stream 0 keeps its carrier-level refusal, which stream 0
  needs because it cannot be reset (draft 02 §9.3).
  - **A conforming client cannot notice.** It never grants past the ceiling, so
    no client's window behaves differently. `tests/window_ceiling.rs` holds both
    directions: the past-the-ceiling grant is reset while a second stream on the
    same carrier keeps carrying bytes, and 768 KiB still completes on a 4 MiB
    grant, so a relay that refused every stream `WINDOW` fails the second test.

### Changed

- **`wtp` moves from `v1.9.0` to `v1.10.1`.** This is part of the availability
  fix, not housekeeping: 1.10.1 is the release that bounds the peer-chosen
  lengths inside the codec — the `RESUME`/`RESUMED` entry count, `HELLO`'s
  session, token and caps lengths, `CONNECT`'s options, and `parse_frame`'s
  length − so the decoder is bounded as well as the relay. `Cargo.lock` resolves
  `wtp` to v1.10.1 (`40a62f5f`). 1.10.0's host-ABI additions (`waf_open_on`) are
  not used here and change nothing this relay decodes.

### Documentation

- **The memory table states what the code does.** The per-stream replay row said
  "at most one stream window (256 KiB)", which was true only of a client that
  grants credit as it consumes — a client may legitimately grant up to 2^31−1 and
  the ledger retains what the origin delivers until it confirms. The row now
  states the real bound (the credit granted, up to the ceiling). A new row states
  the number that covers a whole carrier: the session window, 8 MiB by default
  with the same ceiling, because every unconfirmed byte is charged to both
  ledgers. The worst-case paragraph says which client its 96/144 MiB figures
  describe, and the design note about a window overflow ending the carrier now
  says that is true only of stream 0.

What this release does **not** contain:

- No wire change: the frames, the capability set and the vectors are the same
  bytes v0.1.2 shipped. Both fixes decide more carefully about a frame that a
  conforming peer never sends.
- No change to how the relay treats the Node reference relay's behaviour as the
  contract. The reference `relay/` in getwtp/wayfarer still grants whatever a
  `WINDOW` names, so `posthouse` is now the stricter of the two on a frame draft
  01 §7 refuses; that is being fixed there, in its own change, and it is not in
  this release.
- The interop matrix job and the browser-over-WebTransport gate, which live in
  the contract repository and run there against this tag.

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
