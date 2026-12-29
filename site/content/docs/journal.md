+++
title = "Append, replay and prune a Rust audit log"
description = "Append batches, replay records, restore snapshots, prune old records and verify a journal from a file or a copy in memory."
weight = 30
[extra]
nav = "The journal"
+++

## Open

```rust
use factlog::Journal;

let writer = Journal::options().create(true).open("data/journal")?;
let reader = Journal::open_read_only("data/journal")?;
```

`Journal::create` requires a new journal. `Journal::open` requires an existing
one. The options above support either case. One writer holds the directory
lock. Read-only handles can open alongside it.

Opening checks the chain. Compare a separately saved head to detect a rollback
or a rewritten history with recomputed hashes.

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
the first record or, if it was [pruned](#prune), from the state in its place.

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

## Preserve encoded JSON

Use `Fact::raw_json` for a single encoded value. It preserves member order,
escapes, interior whitespace and numeric spelling. The body stays readable
inline. This example keeps the two decimal places.

```rust
let value = br#"{ "amount": 1.00 }"#;
let fact = Fact::raw_json("event", value.as_slice())?;
let before = journal.head();
journal.append(fact)?;
assert_eq!(journal.record(before.seq + 1)?.body(), value);
```

Remembering the starting position also works when signing adds a signature
record at the end of the append.

A raw JSON value must be valid UTF-8 with no surrounding whitespace or
literal line feed. Escaped newlines inside strings are fine. Use `Fact::json`
to serialize a Rust value. Use `Fact::new` when preserving arbitrary bytes,
including an original line terminator. All body limits refer to the bytes
returned by `Record::body()`.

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

## Prune

A journal that runs for years need not keep every record. `prune` drops the records up to a
sequence and puts your state after them in their place:

```rust
if journal.size_bytes() > 1 << 30 {
    let cut = journal.len() - 100_000;                    // keep the last 100 000 records
    journal.prune(cut, &serde_json::to_vec(&state_at_cut)?)?;
}
```

`state_at_cut` is your fold of the records up to `cut`, at most 8 MiB. Keep a larger state in
a file of your own and its digest here. Afterwards `latest_snapshot` returns it until a later
snapshot exists, so the start shown above needs no change.

- **The chain goes on.** Kept records keep their bytes, and heads published at or after the
  cut still check. The journal records the prune, and signs it when it signs: a journal
  whose first records someone else cut away does not open.
- **Nothing owed is lost.** While a record up to the cut owes a delivery, `prune` returns
  `Error::Owing`.
- **It is final.** `record(seq)` and `records_after(seq)` before the cut return
  `Error::Pruned`. Archive a copy first if you must keep the records. Older heads can no
  longer be checked, so prune no further than the heads and
  [checkpoints](@/docs/transparency.md) your verifiers hold.
- **A crash loses nothing.** It leaves the whole journal or the pruned one; the next writer
  finishes the work.

factlog never prunes by itself. Pruning copies the kept part of the file and needs free
space for it.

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
| batches of 1 000 | ~220 000 |
| open and verify, a directory or a copy's bytes | ~1 700 000 (740 MB/s) |

Every append waits for the disk, so the batch size decides throughput. Opening reads the
whole file and keeps 16 bytes per record in memory: tens of millions of records fit.

## Recovery files

Use a dedicated directory for each journal and its spool. Writer recovery
removes stale regular files named `.tmp-` followed by exactly 16 lowercase
hexadecimal digits from managed locations. Keep that namespace free.
Read-only opens leave them alone. A name collision during creation leaves
the pre-existing file in place. Restrict write access to the journal owner.

## Limits

| | |
|---|---|
| Body | 8 MiB |
| Line | 16 MiB |
| State given to `prune` | 8 MiB |
| Kind | 128 bytes |
| Destinations per fact | 16, each up to 64 bytes |
| Files | owner-only on Unix (`0700` directories, `0600` files) |
