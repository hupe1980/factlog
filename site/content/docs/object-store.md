+++
title = "Object store"
description = "Keep a factlog journal in S3, GCS, Azure or any object_store store, with failover decided by create-only conditional writes, safe takeover, and fast opens through merged chunks."
weight = 70
+++

## When to use it

A central service whose instances can wait 10–100 ms per write, and that must keep going
when the writing instance dies. The store's **conditional write** decides who may write:
no lease, no clock, no heartbeat, no replication protocol.

```sh
cargo add factlog@0.5 --features object-store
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
`append` future cancelled mid-flight. factlog resolves it by reading the segment back:
its own bytes mean success, someone else's mean deposed, and absence means the handle
refuses writes until reopened (`Error::Poisoned`), because a late write might still land.
A cancelled append is never mistaken for a takeover.

## Fast opens: merged chunks

By default, the writer acknowledges an append without waiting for chunk creation.
Each unmerged segment adds a GET to a future open. To keep takeover fast, schedule
a merge on the same writer between batches. The local count includes empty writer
claims and takes constant time. Pick a threshold based on your store's read latency.

```rust
// Run during an idle interval. Handle maintenance errors separately from appends.
if journal.unmerged_segments() >= 1_000 {
    journal.merge().await?;
}
```

Each call copies a contiguous run of at least two segments into one immutable
`seats/chunks/<first>-<last>.jsonl` object. It returns the inclusive range or
`None` if there is too little to merge. Check the backlog again after a large
merge. A call selects at most **256 MiB** of source data before starting up to
**16** concurrent reads. It verifies the pieces in order and uploads the original
buffers. A retry that finds an existing chunk compares every byte, which can
require another chunk's worth of memory.

**Keep every original segment.** Deleting one would let a delayed create reuse
its slot and acknowledge a record missing from the chunk. A writer that runs
out of terms or segment numbers returns `Error::Exhausted`. You can still open
the journal read-only to audit it.

For automatic inline merges, set `merge_every(1_000)` on the options. The
triggering append then waits for maintenance. Failed merges leave the backlog
for a later attempt. With this setting, the 2,500 small appends in the integration
test reopen in at most 503 GETs including the claim. Run `just object-maintenance`
to compare both schedules with a simulated 2 ms delay per request.

## Memory during verification

Each open reserves up to **256 MiB** of encoded segment and chunk payloads across
at most **16** concurrent GETs. A completed response keeps its reservation until
earlier pieces have verified. One full chunk can occupy the entire window. A segment
can hold up to 64 MiB. Empty writer claims still use a request slot.

The listed length, GET metadata, returned range and actual bytes must agree.
Rereads also check the previously verified ending head. On disagreement, investigate
the store before retrying. This budget excludes transport fragments, the ledger,
decoded records, merge output, snapshots, spool data and concurrent opens.

## Takeover, measured

`scripts/drill.sh` runs a drill against MinIO and SeaweedFS in Docker: a writer appends
under load, goes silent, another instance takes over, and the old writer comes back.

One local run measured the interval through the new writer's first acknowledgement.

| Store | Acknowledged records | Open | Total takeover | Later merge |
|---|---:|---:|---:|---:|
| MinIO | 3,601 | 226 ms | 246 ms | 265 ms |
| SeaweedFS | 12,321 | 204 ms | 205 ms | 144 ms |

Both stores deposed the older writer. Every acknowledged record was present
exactly once. The two runs accumulated different amounts of history in local
containers, so these numbers cannot rank the stores.
The default writer schedules no merge during takeover. The drill merges after
timing takeover and verifies every acknowledgement through the resulting chunk.
Run the drill against your own store before you rely on it.

## Auditing a bucket

```sh
aws s3 sync s3://journals/seats/segments segments
cat segments/*.jsonl | factlog verify -
```

## Store requirements

- **Conditional create** (`If-None-Match: *` → 412). AWS S3, MinIO and SeaweedFS support
  it; factlog refuses to open a writer on a store that ignores it.
- **Read-after-write and list-after-write consistency**, as S3 provides.
- **Versioned buckets** keep erased spool entries as old versions: disable versioning for
  the spool prefix, or expire noncurrent versions.
