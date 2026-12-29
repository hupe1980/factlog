+++
title = "Audit log on S3 with writer failover"
description = "Use conditional writes for single-writer failover on object storage. Merge segments for a fast takeover and prune old records."
weight = 70
[extra]
nav = "Object store"
+++

## When to use it

Choose object storage when another instance should take over after a writer
fails. Each append requires a conditional write to the store.

```sh
cargo add factlog --features object-store
cargo add object_store@0.14 --features aws   # or gcp, azure, fs
```

```rust
use std::sync::Arc;
use factlog::{Fact, object::ObjectJournal};
use object_store::aws::AmazonS3Builder;

let store = Arc::new(AmazonS3Builder::from_env().with_bucket_name("journals").build()?);
let mut journal = ObjectJournal::options().create(true).open(store, "seats").await?;

journal.append(Fact::json("seats.granted", &granted)?).await?;

let mut records = journal.records()?;
while let Some(record) = records.next().await {
    state.apply(&record?);
}
```

It is the file journal's API with `.await`: batches, owed deliveries, signing, snapshots,
the spool and `check` work the same.

## How one writer is decided

Each successful nonempty batch writes one **segment** at
`seats/segments/<n>.jsonl`, with `If-None-Match: *`. The segments, concatenated in order,
are a journal in [the same format](@/docs/format.md).

An empty batch adds no segment. If an encoded batch crosses **64 MiB**,
`append_all` stops consuming the iterator and writes none of the batch.
`Error::TooLarge` reports the size through the first record over the limit.
Keep the input available if you plan to split it and retry.

Opening a journal for writing reads it, then **claims** the next segment number with an
empty segment. From then on every older writer's next append targets a number that is
taken: the store refuses it, and the old writer fails with `Error::Deposed` and never
writes again. Two writers can never both append, so the chain never forks.

Opening also checks that the store refuses a second create of the same object, and
refuses stores that silently ignore conditional writes (`Error::Unsupported`).

## Unknown outcomes

A request can fail after the store applied it: a timeout, a dropped connection, or your
`append` future cancelled mid-flight. factlog tells the cases apart:

| Result of an append | Means |
|---|---|
| `Ok(head)` | The batch is in the journal. |
| `Error::Store` | Nothing was written. Append it again when the store answers. |
| `Error::InDoubt` | The store failed and has not answered since. Do not append the batch again yet. |
| `Error::Deposed` | Another writer took over. Nothing was written by this call. |

After `InDoubt`, or after dropping the future, `refresh()` finds out: it returns a head that
includes the batch or does not. The next write does the same first. If the batch is absent,
factlog takes its slot with an empty segment, so a late request can no longer land. The
handle stays usable; there is no need to reopen.

## Follow a journal

A reader calls `refresh()` to read what was written since. It fetches only the new
segments and verifies them against what it holds.

```rust
let mut reader = ObjectJournal::open_read_only(store, "seats").await?;
let seen = reader.head();
if reader.refresh().await?.seq > seen.seq {
    let mut records = reader.records_after(seen.seq)?;
    while let Some(record) = records.next().await { state.apply(&record?); }
}
```

`record(seq)` reads one record with one range request of about its size. `records_after`
reads ahead with up to 16 requests of 4 MiB.

## Fast opens: merged chunks

Each append adds a segment, and an open reads every segment that no chunk holds. Merge
between batches to keep a takeover fast:

```rust
if journal.unmerged_segments() >= 100 {
    journal.merge().await?;          // handle its errors apart from those of appends
}
```

A merge copies the segments after the last chunk into one immutable object,
`seats/chunks/<first>-<last>.jsonl`, together with smaller chunks before them. However often
you merge, a journal of *n* bytes ends up with about *n* / 64 MiB full chunks and a few
growing ones. Superseded chunks are deleted. It returns the range of segments merged, or
`None` when there was nothing to do.

Merging borrows the writer: appends wait for it. With a simulated 2 ms per request, 2,000
appends merged every 100 reopened with two GETs. One merge took 27 ms (`just object-maintenance`).

**Never delete a segment.** A delayed create could reuse its number and acknowledge a
record that is missing from the chunk. A writer that runs out of terms or segment numbers
returns `Error::Exhausted`; the journal still opens read-only.

## Prune

[`prune`](@/docs/journal.md#prune) works as on files: it drops the records up to a sequence
and keeps your state in their place.

```rust
journal.prune(cut, &serde_json::to_vec(&state_at_cut)?).await?;
```

It writes the state and the kept records of the last affected object to `seats/bases/`,
announces that in the chain and then overwrites the dropped segments with empty objects.
If it is interrupted, the journal is intact and the next writer finishes the job. After
`Error::Store`, call it again to be sure the old records are gone.

An empty object remains for each dropped segment. A bucket that keeps old versions also
keeps the dropped records: let a lifecycle rule expire noncurrent versions.

## Memory during verification

An open holds up to **256 MiB** of payloads across at most **16** concurrent GETs. A
completed response keeps its reservation until earlier pieces have verified. Segments and
chunks are at most 64 MiB. A merge holds the chunk it writes. Replaying holds up to 64 MiB.

The listed length, GET metadata, returned range and actual bytes must agree. On
disagreement, investigate the store before retrying. The budget excludes transport
buffers, decoded records, snapshots, spool data and concurrent opens.

## Takeover, measured

`scripts/drill.sh` runs a drill against MinIO and SeaweedFS in Docker: a writer appends
under load, goes silent, another instance takes over, and the old writer comes back.

One local run, timed until the new writer's first acknowledgement:

| Store | Acknowledged records | Open | Total takeover | Later merge |
|---|---:|---:|---:|---:|
| MinIO | 7,631 | 65 ms | 70 ms | 57 ms |
| SeaweedFS | 18,541 | 166 ms | 167 ms | 171 ms |

Both stores deposed the old writer, and every acknowledged record was present exactly once,
also after the merge. The journals differ in length, so the numbers do not rank the stores.
Run the drill against your own store before you rely on it.

## Auditing a bucket

```sh
aws s3 sync s3://journals/seats/segments segments
cat segments/*.jsonl | factlog verify -
```

If the journal was pruned, sync `bases` too and put it first:
`cat bases/*.jsonl segments/*.jsonl | factlog verify -`.

## Store requirements

- **Conditional create** (`If-None-Match: *` → 412). AWS S3, MinIO and SeaweedFS support
  it; factlog refuses to open a writer on a store that ignores it.
- **Read-after-write and list-after-write consistency**, as S3 provides.
- **Overwrite and delete** permission, for `prune`, `merge` and the spool. A bucket with
  object lock can hold a journal, but not prune it.
- **Versioned buckets** keep erased spool entries and pruned records as old versions:
  disable versioning, or expire noncurrent versions.
