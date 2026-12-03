+++
title = "factlog: a tamper-evident journal of decided facts for Rust"
description = "factlog is a Rust library for an append-only, hash-chained journal of decided facts: verifiable with sha256sum, signed, crash-safe, with a transactional outbox and failover on S3 or Raft."
+++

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
let head = journal.head();      // 1:68e2f0ba…
journal.check(&head)?;
```
