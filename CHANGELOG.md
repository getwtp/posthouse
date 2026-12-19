# Changelog

## 0.1.7 — a published byte limit stops being half of itself, and the relay verifies the account a front signs

**`session_bytes` was charged twice for every byte a client sent, so a limit the
card published as 512 MiB stopped the session at 256 MiB of traffic and fed the
front's daily ledger exactly double.** That is the defect this release is for, and
it is the one a deployment is already running: measured on the live relay at
`f0afc97`, a client wrote 268,566,427 bytes and the relay's own counters totalled
536,936,549 for that session — the carrier charged each `DATA` byte on arrival and
the stream task charged the same byte again as it wrote it to the origin. The
arrival is the move; the write to the origin is the same byte. The charge stays
where the byte arrives, which is also the only place that can refuse — the forward
path never read `add_bytes_in`'s answer, so its second charge could inflate the
count but never end a session cleanly
([#51](https://github.com/getwtp/posthouse/pull/51)).

**A relay upgrading from 0.1.6 starts enforcing the limit it published.** The
double charge was latent on 0.1.6, because it had no flag for a session byte limit
and that number defaulted to off; the commits after it turned the number on — the
`free` class's 512 MiB — and carried the double charge with them, so the deployed
line published one number and enforced half of it. This release ships both: 512
MiB is 512 MiB of session inbound, and a rollup reports the bytes a session moved
rather than twice them. An operator who upgrades from 0.1.6 and sets
`--session-byte-limit` or `--ticket-key` meets the number exactly as the card
states it.

**Who this release changes behaviour for.** A deployment that configures nothing
behaves as it did: without `--ticket-key` the `HELLO` `token` field is never
opened, every session is unauthenticated, and no usage is counted or posted. What
changes is for a deployment that runs an account front: `--ticket-key` makes it
verify tickets and hold a session to its class's numbers, `--usage-url` makes it
post what it carried per account, and `--session-byte-limit` gives a session with
no class a wall of its own.

### An account ticket, verified locally (§1)

**A ticket a front signs is verified here, with no database and no callout on the
admission path, and the session it admits is bound to an account and a quota
class** ([#49](https://github.com/getwtp/posthouse/pull/49)). It travels in the
`HELLO` `token` field — a slot draft 01 §4.1 already has, which every client wrote
empty before this — so there is no new frame, no new field and no change to
admission order.

```
v1.<kid>.<account_id>.<quota_class>.<exp_unix>.<base64url(hmac_sha256(key, fields-before-signature))>
```

- `--ticket-key=KID:FILE`, repeatable. A key file that is not a file, is shorter
  than 32 bytes, or is readable or writable by another account stops the relay
  before it binds (0600 on unix), and so does the same kid given twice — that one
  is answered before any file is read, so the message names the duplicate rather
  than whichever file happens to be short. Two keys at once is deliberate: a
  rotation is a deploy of the front and then a deploy of the relay, not a flag day.
- Anything that does not verify — a bad signature, an expiry that has passed, a
  `kid` this relay does not hold, a class it does not serve — is **not an error**:
  it is the same fresh, unauthenticated session a bad session token gets, answered
  with a normal `HELLO`. An answer that said which check failed would tell a forger
  which guess was closest.
- **The class is a name, never a number.** The numbers are this relay's
  (`src/config.rs`) and are published on the card, so a client that edited a number
  inside its own signed ticket is still admitted under this relay's:

  | Class | Carriers per account | Streams per carrier | Session inbound bytes |
  |---|---|---|---|
  | `free` | 2 | 8 | 512 MiB |

  A name this build does not hold is refused rather than defaulted: `paid` is
  absent until there is paid traffic, and `anonymous` is not a class, because a
  session that presents no ticket is not one.
- **What a verified ticket binds.** For the session's whole life it carries the
  account id and its class's numbers: `streams_per_carrier` is announced in
  `HELLO` and enforced at `CONNECT`, and live carriers are counted **per
  account**, across every address the account uses — on a deployment behind a
  proxy, where one address is the whole internet, this is the only per-client
  limit with a meaning. A carrier that joins a session presents the same account
  and class or none, because a token moves a session forward and does not change
  who it is. A carrier past the class's count is refused `THROTTLED` with a retry
  hint: that carrier's handshake ends and nothing else, and whoever meets it
  already holds a valid ticket for the account.
- **No key means no reading.** Without `--ticket-key` the field is never opened,
  and the card says `tickets.verify: "off"` with `classes: null`, because a class
  table nobody enforces would read as a promise.

`tests/ticket.rs` is the gate, through the wire: a valid ticket binds a session to
its account and class; a ticket with one field edited, an expired one, an unknown
kid and a foreign key are all strangers; a peer that sends no ticket behaves
exactly as it did before accounts existed; the per-account cap counts an account
across addresses; and a ticket key another account can read is refused at startup.

### Usage, per account, in a signed 60 s rollup (§3)

**The relay posts what it carried, per account, every 60 seconds**
([#50](https://github.com/getwtp/posthouse/pull/50)). `--usage-url=URL` turns the
counters on. `--usage-url` without `--ticket-key` stops the relay (exit 2), because
an unsigned rollup is one the front is right to drop.

```
x-wayfarer-signature: v1.<kid>.<base64url(hmac_sha256(key, "rollup.v1.<kid>." + body))>
{"account_id":"acct_…","bytes_in":812,"bytes_out":4096,"connects":1,"refusals":0,
 "window_start":1797646800,"window_end":1797646860}
```

- **Signed with the ticket key**, under its own `rollup.v1.<kid>.` purpose prefix,
  so there is no second secret and a ticket's signature cannot be presented as a
  rollup. `bytes_in`/`bytes_out` are the session's own counters, counted per
  account across every session it has; `connects` is a `CONNECT` that opened a
  stream; `refusals` is every `RESET` this relay wrote, counted in the one place a
  carrier writes one.
- **Bounded, and never on the admission path.** The counters live only for the
  window being collected, the account map has a ceiling above this process's own
  session cap, and the outbox holds 64 windows — an hour of posts. A front that is
  down for longer costs the oldest windows, not memory. A failed post is a line on
  stderr and a backoff of 1 s doubling to 60 s, and admission never waits on one.
- **`--session-byte-limit=BYTES`** is the wall for a session with **no** class:
  the number this deployment applies when no ticket named one. `0`, the default,
  is off, which is what every deployment ran before §3. A ticketed session always
  uses its class's number, which is the one on the card and on the front's card
  too.

`tests/usage.rs` carries a real carrier's bytes into a signed and counted rollup,
and holds a front that answers 500 to retries with no refused carrier.

### Each inbound byte is charged once (#51)

- The charge is where the byte arrives, and `tests/quota.rs` is the regression: a
  session just over halfway through its quota is still alive once the echo proves
  those bytes reached the origin, and is throttled at that point on the parent. A
  relay that charged twice fails the first half; one that charged nothing fails the
  second.
- One existing test changed shape, and its old assertion was the defect written
  down: `tests/resume.rs` charged "both the arrival and the delivery of a byte" on
  purpose, which is exactly the double count this release removes. It keeps its
  real claim — a session's spent quota survives the carrier that spent it — with
  4000 + 2000 bytes against a 5000 limit.

### The card and the startup line say what a deployment verifies

- The policy card gains `tickets`: `verify` (`on`/`off`), the kids accepted, and
  each class's numbers, with the `source` of the key list. `classes` is `null`
  where nothing is verified. The HTML rendering gains "Account tickets" and "Quota
  classes" rows.
- The startup policy line gains `session_byte_limit=` and `usage=`. Neither is on
  the card, because the card publishes policy a client is held to and these two are
  the operator's own bookkeeping.
- A value that does not parse is still a refusal that names its flag:
  `--usage-url` must be an `http://` or `https://` URL, and a `--ticket-key` is
  split at the first colon, so a Windows path's own `C:` stays in the path rather
  than being read as part of the kid.

### What did not change

- **No wire change.** No frame, field, code or vector moves, and
  `tests/vectors.json` is untouched. A ticket rides in the `HELLO` `token` field
  that every client already sends empty, so a client that sends none is unchanged.
- **No pin moves.** `wtp` stays at tag `v1.11.2`.
- **One new crate, on the admission path and not the data path**: `hmac` 0.13 over
  the `sha2` 0.11 `wtransport` already links, so the tree gains one crate and no
  second digest implementation, and it is checked once per carrier. README's
  dependency table carries the row and the fallback.
- Every default an operator never touched is the one 0.1.6 published: ports, caps,
  retention, idle timers, and no session byte limit.

### Does not contain

- **A paid class.** `paid` is absent until there is paid traffic; a ticket naming
  it is refused rather than defaulted, and the card publishes no row for it.
- **The front's ledger rules.** The relay reports what it carried, per account;
  turning those rows into a day's budget, and the three-tickets-per-hour limit,
  stay the front's (§3). A relay whose rollups never arrive costs the front its
  counters, not the relay its session limit.
- **The open issues this release does not touch.**
  [posthouse#13](https://github.com/getwtp/posthouse/issues/13),
  [#16](https://github.com/getwtp/posthouse/issues/16),
  [#23](https://github.com/getwtp/posthouse/issues/23),
  [#35](https://github.com/getwtp/posthouse/issues/35),
  [#36](https://github.com/getwtp/posthouse/issues/36) and
  [#37](https://github.com/getwtp/posthouse/issues/37) are not changed by it, and
  nothing here claims they are.
- **The interop matrix and the browser-over-WebTransport gate**, which live in the
  contract repository and run there against this tag.

## 0.1.6 — a stream's queued bytes are charged where they are queued, and a dead carrier's channel no longer skips them

**A `Data` message sitting in a carrier's channel when that carrier died was
lost, never entered the stream's replay buffer, and a resume then numbered the
bytes after it as delivered — so the client went on reading and got the wrong
bytes to the end of the stream.** That is the defect this release is for. It is
silent corruption and not a stall: nothing failed, nothing was logged, and the
only witness was the payload. It was rare only because the old per-stream queue
bound let the channel stay mostly empty — the bound was enforced on what a carrier
had *dispatched*, so bytes rarely sat anywhere a dying carrier could take them —
and charging honestly (below) made the loss routine enough to find. A bound that
does not bound was hiding a correctness defect, not permitting excess memory; the
slack was a lid, not a margin.

**Who this release changes behaviour for.** An operator who configured nothing
gets what they had; an operator who sets `--allow-hosts` now gets it enforced.
Both halves were measured on the built 0.1.6 against a byte-echoing origin on
loopback rather than asserted: started with no destination policy, a `CONNECT` to
a name and to an address literal both went through (`served: "probe"`) and the
startup line reads "no host allowlist: this relay carries any public host on an
allowed port (an open proxy)"; started with `--allow-hosts=allowed.example`, the
same `CONNECT` is refused `RESET`/`BLOCKED_BY_POLICY` with the reason `host not in
allow-hosts`; started with `--allow-hosts=localhost` it is served again, so the
refusal is the list and not a relay that stopped serving. **No other change in
this release moves a default for anyone who configured nothing** — the destination
port allowlist is still 443 and 80, the policy card is still off unless
`--policy-port` is given, the client address is still the peer's unless
`--trusted-proxy` names a proxy, and the caps and retention numbers are the ones
the README already published.

### A dead carrier's channel no longer skips bytes

`Conn::close` now drains what a carrier's channel still holds into the replay
buffer before the carrier goes, so a resume replays those bytes instead of
numbering the stream as if they had been delivered (§7.4,
[posthouse#39](https://github.com/getwtp/posthouse/issues/39),
[#47](https://github.com/getwtp/posthouse/pull/47)).

- `tests/stream_resume.rs`'s byte-identical resume test fails **6 of 6** runs with
  the drain removed and passes **6 of 6** with it. It reads green on the tree
  before this release, which is what a defect looks like when a bound is holding
  it shut.

### A relay refuses the destinations it was not asked to serve

**A host allowlist, so a public deployment names the origins it serves instead of
carrying every origin a peer asks for.** That is the architectural answer to
abuse: the relay refuses a destination it was never asked to serve, at `CONNECT`,
before a resolver or a socket is touched — not a promise about who uses it.

- `--allow-hosts=a.example,sub.b.example` (or `--allow-hosts-file=FILE`), and
  `--deny-hosts`/`--deny-hosts-file`. Entries match as a suffix on a **label
  boundary**, so `example.com` admits `example.com` and `sub.example.com` and
  never `notexample.com`; matching is case-insensitive, one trailing dot is
  tolerated, and `*.example.com` admits subdomains without the apex.
- The denylist wins wherever both lists match. The name is judged even when the
  `CONNECT` carries an `ip` option, and an allowlist refuses an address literal
  because there is no name to match — so neither is a way around the list.
- A refusal is `RESET`/`BLOCKED_BY_POLICY` with a `reason` naming the list
  (`host not in allow-hosts`, `blocked by deny-hosts`), the stream and not the
  session, exactly as the port policy refuses (§6.4).
- One line on stderr per refused destination: the name as asked, escaped and
  capped so a peer cannot forge a log line, the port and the list.
- **An empty allowlist is the relay this release upgrades from** — any public
  host on an allowed port — and the startup line says so in those words. A demo
  runs that; a deployment meant to serve the public runs the flag, and the
  opening paragraph above records both behaviours measured on the built binary.
- An entry that cannot be read stops the relay (exit 2) instead of being
  skipped, and a list given both inline and from a file is an error, not a
  union: a policy typo must never start a relay with a wider list than the
  operator wrote.

The same policy is in the Node reference relay (`allowHosts`/`denyHosts`,
`--allow-hosts`/`--deny-hosts`). It is proven through the wire on this relay's own
listener; the cross-relay parity cell in `test/interop.mjs` is wired but does not
run yet — it skips, naming the wayfarer pin, until v1.3.0, because the pinned
release predates §13.

`tests/host_policy.rs` asserts every refusal through the wire — the code, the
reason, and a session still answering `PING` — and every admission by bytes
echoed from a real origin. The contract's wording is draft 02 §6.3, §6.4 and
§13 (getwtp/wayfarer). No wire change: no frame, field, code or vector moves.

### A stream's queued bytes are charged where they are queued

`QUEUE_BYTES` is 4 × `CHUNK` = **256 KiB per stream** — one stream receive
window, the number the README already published, now a number something enforces.
The charge starts where the bytes leave the stream task and travels with them,
released on drop wherever they stop (written, dropped with a closed stream, or
dropped with a dead carrier's channel), and a resume's replay is charged to the
same bound, so a resume cannot put more in a queue than a producer could. Before
this release the counter was raised when a carrier moved a chunk out of its
channel, and the 128-message channel in front of that step was uncounted: measured
at the wire, **16 streams queued 7,405,568 bytes against a 4,194,304-byte bound,
7,208,960 of them in the channel and in no carrier's queue**, and a client that
granted nothing reached the session's retention cap that way. After it, the same
shape holds exactly 4,194,304 bytes and reaches no cap. `tests/queue_bound.rs` is
the gate: 16 unpaced origins and a non-crediting client, asserting what the
session holds and how much of what the streams queued is still in a carrier's
channel, with the process's own live allocation as the check on the counter.

**What it costs:** nothing this release can measure. Against the previous tree,
interleaved on one box — six passes at 256 MiB and 1 GiB, ratios 0.96–1.07
flipping with the machine, every range overlapping its pair. The limit is part of
the claim: loopback, no RTT, a Node client that saturates at ~300 MiB/s before
queue depth matters. A long-fat path that needs more than one queue in flight is
not in that measurement and is not promised here.

### A policy card a stranger can check

**The deployment's posture, published at a URL nobody needs an account for.**
The threat model answers what the software is capable of; it cannot answer what a
*specific* deployment does. `GET /policy` on its own listener does: the ports, the
destination names, every cap, the retention, whether refused destinations are
logged, and the operator's abuse address — assembled from the configuration the
relay enforces, not from prose.

- `--policy-port=8788` turns the card on; `--policy-host` defaults to
  `127.0.0.1`, so publishing it is deliberate. `GET`/`HEAD /policy` only;
  everything else is `404`/`405`, there is no authentication, and no path shares
  a socket with the carrier listener.
- **Unset is not off.** Every value carries a `source` (`default`, `configured`,
  `unset`), and a member the operator never set is published as `"unset"` rather
  than a fabricated default, so a reader can tell a choice from an absence.
- `--policy-file` carries only what the software cannot know: the operator's
  name, abuse address and notes, and how long their own log is kept. An absent
  member is `unset`; a file that cannot be parsed stops the relay (exit 2).
- `--log-destinations=on|off` controls the one line per refused destination;
  the flag wins over the file whichever order they appear in.
- The card is built once at startup and holds nothing per-connection: no source
  address, destination, token, counter or uptime. A policy port that cannot bind
  **fails startup** instead of running without its card.
- No wire change: no frame, field, code or vector moves. The contract and the
  JSON Schema are
  [docs/design/009-policy-card.md](https://github.com/getwtp/wayfarer/blob/main/docs/design/009-policy-card.md).

`tests/policy.rs` validates the documented schema, the unset/off distinction, the
endpoint (JSON, HTML, `HEAD`, `405`, and `404` on every path that could report
connection state), that a live connection changes nothing, that a taken policy
port exits 2, and both command-line orders of the flag and the file. The same
surface is in the Node reference relay, held to the same schema.

### The client's address, not the proxy's

**`session.ip` is now the client's address when the deployment says which peer is
the proxy.** The relay's only identity is the address a carrier is attributed to:
a session token is bound to it, and every per-address limit counts it. That
address used to be the TCP peer, and the documented deployment puts a
TLS-terminating proxy in front (`README.md`, "Running a public endpoint") —
**measured on the live relay on 2026-12-18**: every internet client arrived as
`10.60.1.2`, the host's Caddy. So the 32-carrier cap was a ceiling on the whole deployment, a token was
bound to an address shared with every other visitor, and per-address identity
distinguished nobody. Every quota in the accounts design rests on this.

- `--trusted-proxy <ip|cidr>`, repeatable. The client address is derived **only**
  when the immediate peer is in that list; a header from any other peer is not
  read at all, and the peer's own address is used. A negative test proves it: the
  same header from an untrusted peer changes nothing.
- The header is `x-forwarded-for`, and the address taken is the rightmost entry
  that is not itself a trusted hop. `cf-connecting-ip` and `x-real-ip` are never
  read: on the measured deployment they arrive only as text the client sent,
  copied through verbatim, so honouring either would let any client choose its own
  identity and its own quota bucket.
- A trusted peer whose chain names no client — absent, empty, unparseable, or
  nothing but trusted hops — **fails closed** to the peer's own address and is
  counted, one stderr line per occurrence. The count is printed, not inferred: a
  deployment that falls back on every carrier believes it has per-client identity
  and does not.
- An IPv4 peer reported by a dual-stack listener as `::ffff:a.b.c.d` is the IPv4
  address it carries, so a `/32` trust entry matches the peer it was written for —
  the one mistake that makes a configured trust list silently empty.
- The policy card publishes `client_address` beside `private_ranges`: `peer` or
  `trusted-proxy`, the trusted peers, and the header read. A reader who is told
  only the caps cannot tell one bucket from many.
- A trust entry that is not an address, or a prefix longer than the address,
  stops the relay before it binds, like every other unparseable value.
- **No wire change, no admission-order change.** The carrier cap is still applied
  where a socket is accepted, before the handshake, so it still counts the peer;
  what changes is the identity a session is bound to. A WebTransport carrier is
  UDP and carries no headers, so its identity is the QUIC peer and the card does
  not claim otherwise.

`tests/client_address.rs` drives real carriers through a forwarder that adds the
header the way a proxy does, and asserts on the number of live sessions — a token
reattaches only from the address its session was created at, so a join is the same
identity and a second session is a different one. `test/spoof-live.mjs` is the
outside half: it sends forged `x-forwarded-for` and `cf-connecting-ip` through the
live deployment and prints what to read on the host. It is not part of CI.

### A command line that is refused instead of sampled

**A mistyped flag now stops the relay instead of changing it.** Before this
release the relay read the `--name=value` flags it knew and dropped everything
else, so `--allow-host` (one character short of `--allow-hosts`) started an
**open proxy that looked configured**, and `--polciy-port` served no policy card
while the operator believed it did. `--help` did not print usage either: it
started a relay.

- The whole vocabulary is one table in `src/cli.rs`. An argument that is not in
  it, a flag given no value, a value on a flag that takes none, a repeated flag
  and a bare argument all print the usage on stderr and **exit 2 before a socket
  is bound**. `--help`/`-h` prints the same list on stdout and exits 0.
- A value that does not parse is no different: exit 2, **naming the flag**.
  Every `flag(..).and_then(|v| v.parse().ok())` is gone, so a bad number is no
  longer silently the default — `--ports=443,http`, `--session-resume=yes` and
  `--idle-ms=60s` are refusals, not the shipped policy.
- Two flags that silently did nothing are refusals: `--policy-file` without
  `--policy-port` (it used to warn that the declaration was unused, so the
  operator's published posture silently did not exist), and `--wt-cert` without
  `--wt-key` (self-signed was generated and the operator's certificate ignored).
  `--allow-hosts` with `--allow-hosts-file` stays a mistake rather than a union,
  and `--allow-hosts=any` no longer hides a list file given beside it.
- **The startup policy line names every safety-relevant setting**, in one line:
  destination ports, `private`, `allow_hosts`, `deny_hosts`, the card's address,
  `log_destinations`, the caps, the resume windows and the datagram policy. The
  open-proxy posture is still spelled out in those words.
- No wire change: no frame, field, code or vector moves.

`tests/cli.rs` launches the binary for each refusal and asserts the exit code and
stderr — the defect was that a real process started — plus one accepted command
line held to the startup line, and a 10 s deadline so a relay that did start
fails the case instead of hanging it.

### What did not change

No wire change in any of these: no frame, field, code or vector moves, and
`tests/vectors.json` is untouched. No new dependency. The carrier's channel depth
is still 128 messages — depth was never the per-stream bound, and shrinking it
would have hidden the accounting rather than fixed it; what changed is that the
charge now covers the channel. Throughput against the previous release is inside
the noise of the case measured, as said beside the bound above.

### Does not contain

- **The long-fat-path envelope.** The throughput measurement above has no emulated
  delay or loss, so it says nothing about a path whose window needs more than one
  queue in flight; `bench/coupling-wt.mjs` here and `bench.mjs` in getwtp/wayfarer
  are the instruments that add them.
- **Anything touching admission.**
  [posthouse#16](https://github.com/getwtp/posthouse/issues/16) still reproduces
  on this release unchanged — 96.7 / 99.0 / 102.5 ms p50 and 100.5 / — / 134.1 ms
  p99 at 16 carriers, one core, 0 of 20 probes failed — because it is a rotation
  and QUIC-endpoint mechanism and not a queue bound. A reader who sees "queue" in
  both should not assume this release moves it.
- **The cross-relay policy parity cell.** It is wired and skips until the wayfarer
  pin reaches v1.3.0, as the destination-policy section says in its own words.

Two existing tests changed shape, and one of them had been green for the wrong
reason: `tests/resume_retention.rs`'s "quiet" stream retained nothing only because
its neighbour was starving the dispatch loop through the same channel, so the
number it asserted was real and its cause was not. It now has an origin that says
one burst and then echoes. `tests/stream_resume.rs`'s session-cap test moved its
cap from 2 MiB to 1 MiB because eight streams can no longer reach 2 MiB. Every
assertion in both is unchanged.

## 0.1.5 — a resumed window that cannot double

**A resumed stream's window opens at `init_stream_window − in_flight`, so a
stream holds its total window and never a second one behind the spent one.**
That is what this release is for. Before it, the only thing that moved a
stream's `consumed` offset was `WINDOW`, so every resume armed a fresh window on
top of the credit the dead carrier had already spent: at 24 resumes the relay
retained 25 windows, and the replay buffer grew with the number of network
failures rather than with data (posthouse#34).

Draft 02 §7.4 settles what those bytes are — retained bytes are in flight, a
carrier dying does not acknowledge them, and they are charged to the window the
stream holds on the new carrier exactly as new data is — so `Stream::rebind`
now charges what the stream still retains against the window it is given:

- a stream arriving with more in flight than the window it would resume into is
  ended with `RESET`/`INTERNAL` naming the retention limit, on that stream
  alone; the session, the carrier and every other stream keep serving, and the
  carrier still answers `PING`. The code is `INTERNAL` and not
  `FLOW_CONTROL_ERROR` for the reason 0.1.4 gives: this is a retention limit,
  not a peer fault.
- `Ledger::in_flight` (`sent − consumed`) is the number the rule bounds, and
  `RESUMED`'s `sent_offset` is it, so the measurement is on the wire.

Two defects in the same accounting had to be fixed for the bound to be real, and
neither was reachable before it. The ledger's sent mark could sit permanently
below what a carrier had actually written (`written()` clamped to `read()`, and
the forwarding task recorded a chunk after handing it over — replays used to
repair that by accident); the carrier now records the bytes in the same step that
queues them. And a retransmission could carry bytes a carrier had queued and
never written; the replay is now split at the sent mark, below it charged
already, above it spending the window like new data.

Measured by `tests/resume_retention.rs` at a 32 KiB window over 24 resumes: the
retained high-water mark went from `[32768, 32768, 65536, … 786432]` to a flat
`[32768, …]`, and the over-retained stream is absent from `RESUMED` while a
second stream on the same carrier keeps receiving. The control — a client that
credits every byte it reads — passes on the pre-fix tree too, which is what shows
the boundary test is the seam and not a relay that stopped serving.

No wire change: fields, codes and `tests/vectors.json` are untouched.

**This pairs with getwtp/translator 1.11.2, and the two releases are one contract
change — neither is correct alone.** A client on 1.11.2 against a relay up to
0.1.4 overruns the client's window by the bytes still unread at the seam and is
refused `FLOW_CONTROL_ERROR`; a relay on 0.1.5 against a client up to 1.11.1
deadlocks a client that is behind at the seam.

## 0.1.4 — a session's retained bytes are capped, and a resume cannot double them

**96 MiB of retained bytes per session, enforced when a resume happens and not
only when a grant arrives.** That is what this release is for. Before it, the
only number between a peer's `WINDOW` and this relay's memory was the protocol's
2^31−1 ceiling — which is conformance, not a memory bound — and retention
followed what the origin delivered one for one: 400 MiB delivered measured
+391.8 MiB of RSS. A `WINDOW` is legal at any size up to that ceiling, so the
refusal belongs on what the relay retains, not on what the peer grants.

### Fixed

- **A session's retained bytes are capped at 96 MiB, and the stream holding the
  most is ended when the next chunk has no room** ([#32](https://github.com/getwtp/posthouse/pull/32),
  [posthouse#28](https://github.com/getwtp/posthouse/issues/28)). Every byte held
  for a retransmission is reserved against one per-session budget before it joins
  a replay buffer and released when the client's `WINDOW` confirms it or the
  stream goes away (`Config::session_retained_cap`, `SESSION_RETAINED_CAP`; the
  figure the README's worst case already derived from 256 streams × (256 KiB +
  64 KiB + 64 KiB)). At the cap the stream holding the most bytes is ended with
  `RESET`/`INTERNAL`, the reason names the cap (`session retention cap
  (100663296 bytes)`), its bytes are freed, and the session and its other streams
  keep serving. The remedy is eviction rather than refusing the grant because the
  grant is legal: the 2^31−1 ceiling stays exactly where the draft puts it, and
  the stream a resume would cost the most to keep is the one that goes. The code
  is `INTERNAL` and not `FLOW_CONTROL_ERROR` for the same reason `RESUME`'s
  released replay buffer is: this is a relay limit, not the peer's fault, and a
  client author reading it must not see a protocol violation where there is a
  capacity.
  - `tests/retention_cap.rs` is the boundary at one end, under a counting
    allocator: a 1 GiB grant on the stream *and* session windows, 160 MiB offered,
    no confirmation — the stream is ended with `RESET`/`INTERNAL` naming the cap
    after 100,139,008 bytes delivered, and the process's **live allocation peaks
    at 101,298,938 bytes against a 100,663,296-byte cap**; the session then echoes
    on a second stream. On the pre-fix tree the same test delivered 160 MiB and
    was never ended.
  - `tests/retention_evict.rs` measures the remedy: a stream holding 94 MiB and a
    second that crosses the cap — the first is evicted and told why, the
    survivor's 4 MiB arrives byte-identical, and **live allocation falls
    107,936,263 → 17,652,543 bytes**. On the pre-fix tree there was no `RESET` and
    the survivor never completed.
  - `tests/retention_grant.rs` is a **control, not a test**: a 384 KiB grant
    carrying 1.5 MiB byte-identically, and it passes on the unmodified tree too.
    That is what keeps the boundary test from being satisfied by a relay that
    stopped serving.
- **A retransmission is a view of the buffer, not a second copy**
  ([#32](https://github.com/getwtp/posthouse/pull/32)). `Ledger::replay_from`
  packed a resume's replay into fresh blocks, so a session at its cap held a
  second copy of up to 96 MiB for as long as the client did not read: the budget
  bounded the buffer while the process held two of them. This is a defect and not
  a tidy-up — `cargo test` was green for the copying version, because the resume
  test asserted the bytes were right (the copy kept them right) and the only
  symptom was memory, which that test never measured. The scheduler now gets
  slices of the buffer's own blocks,
  `a_retransmission_shares_the_buffer_rather_than_copying_it` holds that by
  pointer, and asserts the budget is not charged twice.

### Documentation

- **The memory table's two wrong rows are corrected, not renumbered.** "At most
  one stream window (256 KiB)" was published as a bound on what a peer could make
  the relay retain; it never was one, because the row held only for a client that
  grants credit as it consumes and a client may legitimately grant 2^31−1. The
  session-window row's claim that "the sum of their replay buffers cannot exceed
  it" was also false: bytes are retained whether or not a carrier can send them,
  and every carrier has its own window. Both rows now say what the code does, a
  new row states the enforced 96 MiB with the remedy in it, and the worst-case
  paragraph says which figure is a conformance ceiling and which one bounds
  memory. No number in that table was renumbered to hide a bound that had never
  existed.

What this release does **not** contain:

- **No wire change.** No frame, field, capability or vector moves;
  `tests/vectors.json` is untouched. The frames this release decides about more
  carefully are frames a conforming peer never sends.
- **No new dependency, and no pin move.** `wtp` stays at v1.10.1.
- The Node reference relay in getwtp/wayfarer still grants whatever a `WINDOW`
  names and has no retention cap; it is being brought to the same shape in its
  own change, in its own repository.
- The interop matrix and the browser-over-WebTransport gate, which run in the
  contract repository against this tag.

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
