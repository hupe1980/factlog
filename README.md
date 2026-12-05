# factlog

[![CI](https://github.com/hupe1980/factlog/actions/workflows/ci.yml/badge.svg)](https://github.com/hupe1980/factlog/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/factlog.svg)](https://crates.io/crates/factlog)
[![docs.rs](https://img.shields.io/docsrs/factlog)](https://docs.rs/factlog)

**A tamper-evident journal of decided facts, for Rust services.**

A service appends what it decided and folds the records back into its state on start.
Every record carries the SHA-256 of the line before it, so anyone can verify the journal
with `sha256sum`, without trusting the service that wrote it.

**[Documentation](https://hupe1980.github.io/factlog/docs/)** ·
[API reference](https://docs.rs/factlog) ·
[Record format](https://hupe1980.github.io/factlog/docs/format/)

```rust
use factlog::{Fact, Journal};

let mut journal = Journal::options().create(true).open("data/journal")?;

// Append what you decided, and what it owes.
journal.append(Fact::json("seats.granted", &granted)?.owe("mailer"))?;

// On start, fold the records back into state.
for record in journal.records()? {
    state.apply(&record?);
}

// Publish the head; check against it later.
let head = journal.head();
journal.check(&head)?;
```

```sh
cargo add factlog
```

## Why

Most services log **commands** and replay them, which decides again against today's
rules. factlog keeps **decided facts**: a dispute from years ago replays exactly as it ran.
And because the journal is chained and signed, it is evidence, not just a log.

## What you get

- **Verifiable by anyone.** JSON Lines with one canonical encoding; a broken chain refuses
  to open and names the first broken record. A published head catches cut tails. Audit a
  copy straight from its bytes.
- **Crash-safe.** Durable when `append` returns; a torn write never blocks the next start.
- **A transactional outbox.** A fact names the deliveries it owes in its own record;
  restarts and takeovers resume every delivery, deduplicated by a stable id.
- **Signed.** Ed25519 on every append; readers that trust the key never see records
  written without it. The same key signs your own messages, which never pass for journal
  signatures.
- **Erasure that holds.** Personal data lives in a spool under a salted reference; erasing
  it leaves a journal that still verifies.
- **Failover without a protocol of its own:**

| | File | Object store (`object-store`) | Raft group (`raft`) |
|---|---|---|---|
| One writer by | an OS file lock | create-only writes on S3, GCS, Azure… | openraft's election |
| Takeover | restart | open on another instance | automatic, about 0.6 s |

## Check it without factlog

```sh
sed -n 1p data/journal/journal.jsonl | sha256sum     # the digest of line 1
sed -n 2p data/journal/journal.jsonl | jq -r .prev   # the same 64 hex digits
factlog verify data/journal --head 1:68e2f0ba…       # cargo install factlog
```

## Proof

Every guarantee has a test that fails without it: property tests on the chain, every crash
point of an append, 10 000 seeded failure runs on object stores, a drill against MinIO and
SeaweedFS, openraft's storage conformance suite, and a drill that kills the Raft leader
under load. See [Guarantees and security](https://hupe1980.github.io/factlog/docs/guarantees/).

Rust 1.89 or newer. `#![forbid(unsafe_code)]`. Report vulnerabilities privately, see
[SECURITY.md](SECURITY.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
