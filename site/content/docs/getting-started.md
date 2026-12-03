+++
title = "Getting started"
description = "Install factlog, append your first facts, fold them back into state, publish the head and verify the journal from the command line, in five minutes."
weight = 10
+++

## Install

```sh
cargo add factlog
cargo install factlog   # the CLI, for auditing
```

factlog needs Rust 1.89 or newer. The file journal has no optional features; the
object-store and Raft backends are behind the `object-store` and `raft` features.

## Append and fold

A journal is a directory. Open it, append facts, and read them back in order:

```rust
use factlog::{Fact, Journal};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct Granted { user: String, seats: u32 }

fn main() -> Result<(), factlog::Error> {
    let mut journal = Journal::options().create(true).open("data/journal")?;

    journal.append(Fact::json("seats.granted", &Granted { user: "u-17".into(), seats: 3 })?)?;

    let mut seats = 0;
    for record in journal.records()? {
        let record = record?;
        if record.kind() == "seats.granted" {
            seats += record.json::<Granted>()?.seats;
        }
    }
    println!("{seats} seats, head {}", journal.head());
    Ok(())
}
```

- A **fact** is a kind and a body. [`Fact::json`](https://docs.rs/factlog/latest/factlog/struct.Fact.html#method.json)
  stores the body as JSON you can read in the file; [`Fact::new`](https://docs.rs/factlog/latest/factlog/struct.Fact.html#method.new)
  takes any bytes.
- `append` returns once the record is on disk. Batch facts you decide together with
  `append_all`: one write, one `fsync`.
- `Journal::open` fails when the journal does not exist, so a missing disk never starts an
  empty journal silently. `options().create(true)` creates it the first time.

## Publish the head

The head is the last record's sequence number and digest, written `seq:digest`. Store it
somewhere the writer cannot rewrite (another system, a ticket, a signed message), and
check the journal against it later:

```rust
let published = journal.head();          // e.g. 3:9f1c…
// … later, anywhere:
journal.check(&published)?;              // Error::Truncated or Error::Forked if not
```

The chain proves no record was changed; the head proves none was cut from the end. See
[How it works](@/docs/how-it-works.md#what-a-chain-cannot-prove).

## Verify from the command line

```console
$ factlog verify data/journal
ok: 3 records, head 3:9f1c…
$ factlog verify data/journal --head 1:68e2f0ba…
ok: 3 records, head 3:9f1c…
ok: holds the published head 1:68e2f0ba…
```

Or with nothing but standard tools:

```sh
sed -n 1p data/journal/journal.jsonl | sha256sum     # shasum -a 256 on macOS
sed -n 2p data/journal/journal.jsonl | jq -r .prev   # the same 64 hex digits
```

## Next

- [The journal](@/docs/journal.md): batches, reading, snapshots, crash safety.
- [Owed deliveries](@/docs/deliveries.md): a transactional outbox in the same write.
- [Signing](@/docs/signing.md): Ed25519 on every append.
- [Object store](@/docs/object-store.md) and [Raft](@/docs/raft.md): failover.
