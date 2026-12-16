# Contributing to posthouse

Thanks for helping. posthouse is the production WTP relay; the wire it speaks is
the contract's, and that contract lives in
[getwtp/wayfarer](https://github.com/getwtp/wayfarer). Read [AGENTS.md](AGENTS.md)
and the README before changing code.

## Standard workflow

Fork → branch → commit → pull request → merge. You do not need write access.

### 1. Fork and clone

Fork `getwtp/posthouse` on GitHub, then clone your fork:

```sh
git clone https://github.com/<your-account>/posthouse.git
cd posthouse
git remote add upstream https://github.com/getwtp/posthouse.git
```

The Node-side tests need the reference relay, which is another repository. A
sibling checkout is enough:

```sh
git clone https://github.com/getwtp/wayfarer ../wayfarer
(cd ../wayfarer/relay && npm ci)
```

`WTP_RELAY_DIR` overrides the location if your tree differs.

### 2. Branch and commit

```sh
git switch -c relay/your-topic
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Use an imperative subject under ~70 characters and a body that explains why.
Scope the subject: `relay:`, `carrier:`, `udp:`, `resume:`, `policy:`, `test:`,
`docs:`.

### 3. Run the gates

```sh
cargo test
node test/interop.mjs
node test/webtransport.mjs
node test/datagram.mjs
node test/soak.mjs
```

They need `cargo build --release` first. On Windows the number of concurrent
streams the local machine sustains is lower than on CI; the README says which
results are the device's and which are the runner's.

### 4. Pull request

Open a pull request against `main`. Describe the behaviour change, the measurement
that justifies a policy number, and which gate proves it. CI must be green before
a merge.

## Wire changes

A change that needs a new frame, field, capability or golden vector belongs in
getwtp/wayfarer first, in the same commit as the two implementations there. Then
this repository bumps its `wtp` tag pin. Do not invent a frame here.

## Releases

Tags are `v*`. CI runs on the tag; the release notes are the CHANGELOG section
for that version verbatim, with CI's own line on top, and they state what the
release does not contain.
