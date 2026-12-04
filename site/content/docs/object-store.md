+++
title = "Object store"
description = "Keep a factlog journal in S3, GCS, Azure or any object_store store, with failover decided by create-only conditional writes, safe takeover, and fast opens through merged chunks."
weight = 70
+++

## When to use it

A central service whose instances can wait 10–100 ms per write, and that must keep going
when the writing instance dies. The store's **conditional write** decides who may write:
no lease, no clock, no heartbeat, no replication protocol.

```toml
[dependencies]
factlog      = { version = "0.2", features = ["object-store"] }
object_store = { version = "0.14", features = ["aws"] }   # or gcp, azure, fs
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

Each `append` (or `append_all`) writes one object, a **segment**:
`seats/segments/<n>.jsonl`, with `If-None-Match: *`. The segments, concatenated in order,
are a journal in [the same format](@/docs/format.md).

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

Every 1 000 segments (`merge_every`), the writer copies them into one **chunk** object,
`seats/chunks/<first>-<last>.jsonl`. Opening reads the chunks and only the segments after
them: a journal of 2 500 appends opens with at most 503 reads instead of 2 500, however
long it has lived.

Segments are **never deleted**. Deleting a merged segment would let a writer's delayed
create land in the freed slot; it would read back its own bytes and report success for a
record the chunk does not hold. Storage is cheap; lost records are not.

The append that reaches the count pays for the copy. For flat latency, set
`merge_every(0)` and call `journal.merge()` from a background task.

## Takeover, measured

`scripts/drill.sh` runs a drill against MinIO and SeaweedFS in Docker: a writer appends
under load, goes silent, another instance takes over, and the old writer comes back.

| Store | Takeover | Old writer |
|---|---|---|
| MinIO | 34–84 ms | deposed |
| SeaweedFS | 135–192 ms | deposed |

Every acknowledged record is present exactly once. Measured on a laptop with both stores
in local containers; the first append after a takeover can also pay for a merge (above).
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
