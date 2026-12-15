+++
title = "Create and verify a Rust audit log"
description = "Install factlog, append two JSON records and verify the journal against an independently saved head."
weight = 10
[extra]
nav = "Getting started"
+++

## Install

Use Rust 1.89 or newer. The default file backend needs no feature flags.

```sh
cargo install factlog --version 0.6.0 --locked
cargo new first-journal
cd first-journal
cargo add factlog@0.6
```

For a disposable run, use `cargo run --example quickstart` in the
repository root. Each example uses a fresh temporary directory. The
tutorial below keeps its files so you can audit them later.

## Append and fold

Replace `src/main.rs` with the following code.

```rust
use factlog::{Fact, Journal};

fn main() -> Result<(), factlog::Error> {
    let mut journal = Journal::create("data/journal")?;
    let head = journal.append_all([
        Fact::json("count", &3_u64)?,
        Fact::json("count", &5_u64)?.owe("export"),
    ])?;
    println!("{head}"); // Save this outside the journal.
    drop(journal);

    let reader = Journal::open_read_only("data/journal")?;
    reader.check(&head)?;
    let mut total = 0_u64;
    for record in reader.records()? {
        total += record?.json::<u64>()?;
    }
    assert_eq!(total, 8);
    assert_eq!(reader.owed().len(), 1);
    Ok(())
}
```

The two facts share one durable append. Reading them back produces a total
of eight and one outstanding delivery. The journal stores JSON values as
JSON. Use [`Fact::raw_json`](@/docs/journal.md#preserve-encoded-json) for
an already encoded value and `Fact::new` for opaque bytes.

## Publish the head

The program prints the last record's sequence and digest as `seq:digest`.
Save the value somewhere the writer cannot rewrite it. A shell variable
is enough for this demonstration.

## Verify from the command line

```sh
PUBLISHED_HEAD=$(cargo run --quiet) &&
  factlog verify data/journal --json --exact-head "$PUBLISHED_HEAD"
```

This first journal is unsigned. The head pins the exact history from the
first run. Keep it independently so a shorter, internally consistent copy
fails verification. Use `Journal::open` to resume an existing journal.

A chain on its own cannot detect a rewritten history with recomputed hashes.
See [How it works](@/docs/how-it-works.md#what-a-chain-cannot-prove).

Check the first link independently with standard tools.

```sh
sed -n 1p data/journal/journal.jsonl | sha256sum     # shasum -a 256 on macOS
sed -n 2p data/journal/journal.jsonl | jq -r .prev   # the same 64 hex digits
```

## Next

- [The journal](@/docs/journal.md): batches, reading, snapshots, crash safety.
- [Owed deliveries](@/docs/deliveries.md): a transactional outbox in the same write.
- [Signing](@/docs/signing.md): Ed25519 on every append.
- [Object store](@/docs/object-store.md) and [Raft](@/docs/raft.md): failover.
