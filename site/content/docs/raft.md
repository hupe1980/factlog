+++
title = "Raft group"
description = "Replicate a factlog journal across three or five nodes with openraft: bring your own transport, byte-identical journals on every node, and automatic leader election."
weight = 80
+++

## When to use it

Use Raft to keep writing after a voter fails. A connected majority can
commit with two of three or three of five voters. Each node stores the full
journal. You supply an authenticated transport.

```sh
cargo add factlog@0.5 --features raft
```

```rust
use factlog::{Fact, raft::RaftJournal};

let node = RaftJournal::open(id, "data/node", MyTransport::new()).await?;   // every instance
node.initialize([(1, "10.0.0.1:7000"), (2, "10.0.0.2:7000"), (3, "10.0.0.3:7000")]).await?; // once, on one

let head = node.append(Fact::json("seats.granted", &granted)?.owe("mailer")).await?;
```

On a follower, `append` fails with `Error::NotLeader { leader: Some(2) }`: send it to
node 2. `node.leader()`, `node.is_leader()` and `node.wait_for_leader(timeout)` help route.

## Restart checks

Upgrade all voters and learners together. Keep the group stopped while replacing binaries.

1. Pause writes. Wait for every voter to reach the same head with `catch_up`.
   Save that head outside the group, along with the outstanding delivery IDs.
2. Shut down the group and drop all node handles. Preserve each complete
   node directory separately. Use the same node IDs, signing configuration
   and membership when restarting. Never initialize an existing group again.
3. Upgrade every process. Start the nodes, wait for `catch_up` and compare
   the heads and outstanding IDs before resuming writes. A successful open
   alone does not establish that the node has caught up.

The writer lock covers both stores. A competing writer gets `Error::Locked`.
Before rolling back journal bytes, startup checks that retained Raft entries
are consecutive and the selected replication snapshot covers the purge point.
At an equal index, the snapshot and purge marker must name the same log entry.
A crash during purge can leave obsolete entries before the retained suffix.
Startup skips those entries and still handles an incomplete final log line.

If startup reports inconsistent files, **preserve the directory** and compare
it with the stopped copy. Avoid deleting individual markers or filling gaps
by hand. Recover from a complete, consistent backup or replace a lost voter
through the healthy group's membership procedure. Startup checks cannot
detect every stale or incomplete copy. Keep an independently protected head
for [verification](@/docs/cli.md).

Check each stopped copy against the same saved head. Omit `--key` for an unsigned group.

```sh
factlog verify data/node/journal --key "$PUBLIC_KEY" --exact-head "$PUBLISHED_HEAD"
```

## Append an existing chain

Pass the original bytes to `Fact::new`, including any final newline. The Raft entry
carries a base64 encoding. The journal adds its own envelope and hash chain.
`Record::body()` returns the exact input bytes, up to 8 MiB per body. Keep personal
data out of those bytes. Store only a digest or spool reference.

If the input is a single UTF-8 JSON value without its terminator,
[`Fact::raw_json`](@/docs/journal.md#preserve-encoded-json) keeps it inline.
Both forms preserve their body bytes through replay.

If your next line depends on the previous line, use the head of the history you actually
processed. Reading the latest head after building the line could hide a concurrent write.

```rust
let expected = node.catch_up(timeout).await?;
let previous = if expected.seq == 0 { None } else { Some(node.record(expected.seq)?) };
let line = build_line(previous.as_ref().map(|record| record.body()));
let head = node.append_if_head(expected, Fact::new("line", line)).await?;
```

All nodes compare the sequence and digest in committed order. If another write won,
`Error::HeadChanged { actual }` means no record in your batch was written. Read the
intervening records and rebuild. Use `append_all_if_head` to guard a batch as a unit.
The caller checks links inside opaque bodies. Use a dedicated journal for a chain
or filter the relevant kinds when finding the previous line.

### Retry after a timeout

A timeout leaves the outcome unknown. A proposal can still commit after
`catch_up` returns the old head. Keep the **original expected head** and
the exact same batch if you retry. At most one nonempty batch can extend
that head. A retry can also time out.

`HeadChanged` tells you the retry wrote nothing. Either your original
proposal or another writer may have advanced the journal. Read from the
original sequence and match a stable operation ID in the committed facts
before acting. A new expected head would allow the decision to be appended
again.

## Apply the records

Every node applies the same records. Keep your own state by following them: first the
records the node has, then each new one as it commits.

```rust
use futures_util::StreamExt;

let mut records = std::pin::pin!(node.follow(last_applied));
while let Some(record) = records.next().await {
    let record = record?;
    state.apply(&record);
    last_applied = record.seq();
}
```

### Replay a finite prefix

Use `replay_after` to finish a pass even while the group keeps appending. The start
is exclusive. The end includes every record through the local applied head captured
when you create the iterator. Reserved records, including signatures, count.

```rust
node.catch_up(timeout).await?; // Optional quorum barrier
let replay = node.replay_after(last_applied)?;
let through = replay.head();
for record in replay {
    state.apply(&record?);
}
// Persist the fold and its position together after successful processing.
let live = node.follow(through.seq);
```

A start at the head gives an empty iterator. Starting beyond it returns
`Error::OutOfRange`. A read error ends the pass. Keep the last successfully
processed position for a retry. The live feed waits for future positions.

Both paths decode one record at a time outside the state lock. Local file reads
are synchronous. Use a blocking worker for a long pass on an async service.
Drop paused readers before reopening a directory. `records_after(seq)` collects
the full interval into memory. For single-record lookups use `record(seq)`.

## Snapshots

Store your state now and then, with the sequence you folded it to, so a restart replays
only what follows:

```rust
node.snapshot(last_applied, &state.to_bytes())?;          // every node, for itself

// On start:
let mut last_applied = 0;
if let Some(snapshot) = node.latest_snapshot()? {
    state = State::from_bytes(snapshot.state());
    last_applied = snapshot.seq();
}
// … then follow(last_applied) as above.
```

A snapshot is the node's own, signed with the group key when the group signs. A damaged
one, one from another journal or one no trusted key signed is skipped. Keep `SpoolRef`s in
the state, never personal bytes: a snapshot outlives the spool's erasure.

Raft also takes snapshots for replication. Those contain the **whole journal**.
Compacting the Raft log leaves record one available. After `catch_up`, use
`replay_after(0)` for a finite pass. Use the independent verifier against a
protected head for an audit. Concatenate the bodies in sequence order to recover an opaque file.

The sender pins a file prefix and encodes it outside the journal lock. Allow staging
space for a second copy on the receiving filesystem. The receiver checks the chain,
signature policy, advertised head and existing prefix before replacing the file.
A failed durability check can require a restart.

### Monitor recovery capacity

A replication snapshot carries the journal bytes once, after a JSON header and
a newline. The entire message must fit within **1 GiB** and the host transport's
payload limit. A peer that needs a larger snapshot cannot catch up this way.
More frequent snapshots do not reduce the size of the full history.

```rust
let size = node.snapshot_size()?;
if !size.fits_in(transport_limit) {
    eprintln!("recovery at {} needs {} bytes", size.head, size.message_bytes);
}
```

Set `transport_limit` to the bytes available to factlog after subtracting host
framing. Monitor `message_bytes` well before the limit. The calculation uses
the current journal length and sampled metadata without scanning the journal.
Votes, membership, snapshot selection and subsequent writes can change the next
transfer size. Allow memory for a full message per concurrent transfer at each
end, plus any buffering by the transport. Passing an owned `Vec<u8>` to
`handle` lets the receiver reuse that buffer. Borrowing a slice adds a copy
when receiving a snapshot.

## Bring your own transport

Implement `Transport::send(to, address, message)` and return the peer's response bytes.
factlog opens no sockets. For a fixed group, initialize the voter list once and leave
it unchanged. Membership alone does not authenticate a connection.

- Configure mutual TLS with operator-provided certificates and trust roots. Verify
  the server identity for the intended node and require a client certificate.
- Map verified identities to the group's allowed node IDs. Reject unknown peers
  before calling `node.handle(body).await`. Keep that endpoint off public routes.
- Bound request and response sizes before buffering, set deadlines and return
  transport errors on failure. Allow enough space for the largest recovery snapshot.

### Rehearse a fixed group

Use `cargo run --features raft --example raft` for an in-process demonstration
with `LocalNetwork`. Run `just raft-tls` for real TCP connections on loopback.
The [transport test](https://github.com/hupe1980/factlog/blob/main/tests/raft_tls.rs)
creates a temporary issuer and three pinned voter certificates. It checks the
server name and configured leaf before sending a request. The receiver checks
the verified client leaf against the group before reading the frame. A fourth
certificate from the same issuer fails admission.

The test uses one request per connection, an 8 MiB payload cap, at most eight
active calls per listener and deadlines for handshake, reading and dispatch.
Choose limits for your own workload. Check sizes in both directions before
allocation. A timed-out call may already have reached the group.

### Three-container rehearsal

Run `just raft-network` from the repository with Cargo, Bash, tar and
a local Docker daemon running Linux containers. The host vendors the locked
crates. Each voter gets a separate directory and TLS key on an internal bridge
with no published ports.

The drill starts a late voter after purge, checks the signed head and delivery
ID, then kills the confirmed leader. The two survivors commit a guarded append.
The former leader restarts from disk and all three journal files must match.

Timings begin inside the processes. The survivor timer starts after the kill
and may exclude part of the election. Test your own network and credentials
before setting a recovery objective.

## Identical journals

Every node keeps an ordinary journal in `<dir>/journal`, and the group keeps them **byte
for byte identical**: each committed entry carries the leader's clock, every node writes
its records with the entry's Raft term, and a group that signs uses one key (Ed25519
signatures are deterministic). Verify any node with `factlog verify` or open it read-only.

An append returns once a majority committed it and the node applied it. A batch that
breaks a journal rule by the time it is applied (say, settling a delivery twice) is
rejected on every node alike with `Error::Rejected`.

## Failures

- **Leader dies or is cut off.** The others elect a new leader. A leader that no quorum
  has acknowledged within openraft's lease (the longest election timeout) stops leading:
  `is_leader()` turns false under the lease assumptions below. Its pending
  appends fail with `Error::TimedOut` after two election timeouts without a quorum. The
  outcome is unknown, like a lost write, so check or retry with facts your fold recognizes
  twice.
- **Node restarts.** After the [restart checks](#restart-checks), it rolls the
  journal back to the selected snapshot and reapplies committed entries.
  A stale commit marker can delay replay until the leader confirms progress.
- **Voter down.** The leader keeps committing with the rest and retries the voter after
  200 ms, doubling to every 30 s. Once the voter answers heartbeats again it catches up
  within a few heartbeats (about 0.2 s measured), whatever the delay.
- **Node fell behind.** It installs a Raft snapshot from the leader, but only if the bytes
  verify and extend its own journal: committed history never changes.

## Leadership and fencing

| Need | Call | Cost and meaning |
|---|---|---|
| Skip work on a follower | `is_leader()` | Local metrics only. A partition can be invisible until the lease expires. |
| Confirm this node with a quorum | `confirm_leadership(timeout).await?` | A ReadIndex round trip and local application. Returns the term that authorized the read. |
| Stop work on loss | `leadership_lost(term).await` | Watches role, term and lease expiry. Returns immediately for a stale term. |
| Catch up any replica | `catch_up(timeout).await?` | Can ask another node for the read index. Success says nothing about local leadership. |

The lease assumes clocks advance at comparable rates and followers keep their lease.
A restart can erase that lease. No check reserves future leadership. For external
effects, pass the confirmed term to a receiver that durably rejects lower terms and
deduplicates retries by record identity. A receiver can only reject an old term once
it has seen a newer one. Keep the delivery obligation in the committed record.

## Replace a voter

When a machine dies for good, name the new voters on the leader: the survivors and a
fresh node with a **new id**.

```rust
let node4 = RaftJournal::open(4, "data/node", transport).await?;   // on the new machine
leader.set_voters([(1, "10.0.0.1:7000"), (2, "10.0.0.2:7000"), (4, "10.0.0.4:7000")],
                  Duration::from_secs(60)).await?;
```

The new node joins as a learner and receives the journal; then the voter set changes by
openraft's joint consensus, and node 3 no longer counts. On a follower the call fails with
`Error::NotLeader`. If the new node does not catch up in time it fails with
`Error::TimedOut` and the voters stay as they were; calling again completes a change that
timed out or ran into another.

**Never restart a node whose directory was lost under its old id.** It has forgotten its
vote and could vote twice in one term. Give it a new id and remove the old one.

## Health

```rust
let status = node.status();   // role, term, leader, voters, head, applied, committed
if status.spare() == Some(0) {
    alarm("one more failure stops writes");
}
for (id, peer) in &status.peers {   // on the leader: reachable, lag, last_ack
    gauge("raft_lag", *id, peer.lag);
}
```

### Does a voter need a snapshot?

`status.snapshot` gives the last log index in the local replication snapshot.
`status.purged` gives the last index removed from the local Raft log. Both can
be absent. If the leader knows a peer matched only through an index below
`purged`, plan for snapshot transfer and check `snapshot_size()`. An unknown
match gives no precise recovery estimate.

These indexes count Raft entries, including membership changes. A single
entry can write multiple journal records. Use `status.head.seq` for replay
and keep the application's folded checkpoint separate.

## Logs

openraft logs every vote at `INFO` under the target `openraft`. Filter it, for example
with `RUST_LOG=info,openraft=warn`. A down voter costs two `WARN` lines per retry: about
15 in its first minute, then 2 a minute. Alarm on `status()`, not on these lines.

## Measured

`just raft-drill` isolates the leader under load on three voters in one process.
With 50 ms heartbeats and 150–300 ms election timeouts, two local runs took **612 ms and 630 ms**
from isolation to the first acknowledgement by a survivor. Both surviving journals
contained every acknowledged record exactly once (1,330 and 1,370 respectively). Repeat the drill on your
hardware before setting a recovery objective. The storage tests also run openraft's
conformance suite.

The TLS drill starts two voters, waits for log purge and connects a fresh third
voter. It drops a bulk transfer before dispatch, commits another write and
checks the recovered snapshot, outstanding delivery and byte equality of all
three signed journals. This covers loopback recovery within one process.
Measure across your deployment network before setting timeouts.

Run `just raft-replay` to measure first-record latency separately from full
traversal. The sustained phase reads the same 64 MiB of payload twenty times
while one local voter commits new records. It prints median pass time, write
count and p50, p95 and p99 acknowledgement times. This isolates local storage
and decoding costs. Test your own quorum and disk before choosing a latency
budget.

## Dependencies and policy

The `raft` feature uses [OpenRaft](https://docs.rs/openraft/) with Tokio and
Serde. Review the normal and build dependencies for your target, including
your transport.

```sh
cargo tree --features raft --edges normal,build
cargo deny --features raft --exclude-dev check
```

## Tuning

```rust
RaftJournal::options()
    .timing(Duration::from_millis(100), (Duration::from_millis(300), Duration::from_millis(600)))
    .snapshot_every(1_000)              // entries between snapshots
    .append_timeout(Duration::from_secs(5))
    .sign_with(group_key)
    .open(id, dir, transport).await?;
```
