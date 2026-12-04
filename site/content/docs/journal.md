+++
title = "The journal"
description = "Open, append, batch and read a factlog journal; open a copy from its bytes; fold it with snapshots; what crash safety means; limits and measured throughput."
weight = 30
+++

## Open

```rust
use factlog::Journal;

let journal = Journal::create("data/journal")?;           // new; fails if one exists
let journal = Journal::open("data/journal")?;             // existing; fails if missing
let reader = Journal::open_read_only("data/journal")?;    // beside a writer, no lock
let journal = Journal::options().create(true).open("data/journal")?;
```

Opening **verifies the whole chain**. A journal whose chain breaks refuses to open and
names the first broken record, so you never fold a history that was changed. One writer
holds the directory's lock until it is dropped; any number of read-only handles can read
beside it. A read-only open needs no signing key.

## Open a copy

A backup, a download, a copy from another host: open its bytes, with no directory and no
key. It verifies like a directory open (trusted keys included) and is read-only.

```rust
let bytes = std::fs::read("backup/journal.jsonl")?;
let copy = Journal::options().spool("backup/spool").open_bytes(bytes)?;
copy.check(&published)?;                          // not cut, not rewritten
println!("signed by {:?}", copy.signers());
```

Without `spool`, the copy's spool finds no entry. A copy has no snapshots: fold it from
the first record.

## Append

```rust
use factlog::Fact;

let head = journal.append(Fact::new("door.opened", b"front".to_vec()))?;
let head = journal.append_all([
    Fact::json("seats.granted", &grant)?,
    Fact::json("seats.billed", &bill)?,
])?;
```

- `append` and `append_all` return the new head once the records are on disk
  (`fsync`, `F_FULLFSYNC` on Apple platforms).
- A batch is one write and one `fsync`: batch what you decide together.
- Kinds are 1 to 128 bytes of `A-Z a-z 0-9 . _ : / -`. Bodies are up to 8 MiB.
- Kinds starting with `factlog.` are reserved for records factlog writes itself.

## Read

```rust
for record in journal.records()? {          // from the first
    let record = record?;
    println!("{} {} {:?}", record.seq(), record.kind(), record.body());
}
let after = journal.records_after(100)?;     // from record 101
let one = journal.record(42)?;
```

Every read hashes each line again and checks it against what the open verified, so a
file changed after the open fails the read instead of yielding forged records.

## Snapshots

A snapshot is your folded state at a head. On start, load the newest valid snapshot and
replay only what follows:

```rust
journal.snapshot(&serde_json::to_vec(&state)?)?;          // at the current head

let (mut state, after) = match journal.latest_snapshot()? {
    Some(s) => (serde_json::from_slice(s.state())?, s.seq()),
    None => (State::default(), 0),
};
for record in journal.records_after(after)? {
    state.apply(&record?);
}
```

factlog keeps the newest two snapshots. It skips one whose state does not match its
digest, or whose head is not a record of this journal. A snapshot is a cache: the
journal stays the record, and deleting every snapshot only makes the next start slower.

## Crash safety

- **An append is durable when it returns.** Not before: a crash mid-write is an append
  that never happened.
- **A torn write never blocks the next start.** Bytes after the last complete line are an
  unfinished append: the next writer drops them, readers ignore them, and
  `journal.dropped_bytes()` says how many there were.
- **A failed append leaves the previous head.** The file is truncated back; if even that
  fails, the handle refuses further writes until the journal is reopened.

## Performance

Measured with `cargo run --release --example throughput` on a laptop SSD (macOS, where
every flush is `F_FULLFSYNC`; 200-byte bodies):

| | records/s |
|---|---|
| single durable appends | ~250 |
| batches of 100 | ~24 000 |
| batches of 1 000 | ~200 000 |
| open and verify, a directory or a copy's bytes | ~1 400 000 (610–650 MB/s) |

Every append waits for the disk, so the batch size decides throughput. Opening reads the
whole file and keeps 16 bytes per record in memory: tens of millions of records fit.

## Limits

| | |
|---|---|
| Body | 8 MiB |
| Line | 16 MiB |
| Kind | 128 bytes |
| Destinations per fact | 16, each up to 64 bytes |
| Files | owner-only on Unix (`0700` directories, `0600` files) |
