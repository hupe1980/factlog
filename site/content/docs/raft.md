+++
title = "Replicate an audit log with Raft"
description = "Replicate a tamper-evident Rust audit log across three or five voters with openraft: transport, leadership, pruning and node recovery."
weight = 80
[extra]
nav = "Raft group"
+++

## When to use it

Use Raft to keep writing after a voter fails. A connected majority can
commit with two of three or three of five voters. Each node stores the full
journal. You supply an authenticated transport.

```sh
cargo add factlog --features raft
```

```rust
use factlog::{Fact, raft::RaftJournal};

let node = RaftJournal::open(id, "data/node", MyTransport::new()).await?;   // every instance
node.initialize([(1, "10.0.0.1:7000"), (2, "10.0.0.2:7000"), (3, "10.0.0.3:7000")]).await?; // once, on one

let head = node.append(Fact::json("seats.granted", &granted)?.owe("mailer")).await?;
```

On a follower, `append` fails with `Error::NotLeader { leader: Some(2) }`: send it to
node 2. `node.leader()`, `node.is_leader()` and `node.wait_for_leader(timeout)` help route.

## Upgrade or restart a group

Stop the whole group to upgrade it: nodes of different minor versions do not understand
each other.

1. Pause writes. Wait for every voter to reach the same head with `catch_up`.
   Save that head outside the group, along with the outstanding delivery IDs.
2. Await `shutdown()` and drop all node handles and paused readers. Preserve each complete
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

## Prove an applied record

Enable `transparency` alongside `raft` to [issue checkpoints and proofs](@/docs/transparency.md).
Use the journal sequence as the proof position. A replicated batch can contain
several records. A follower can be behind, so use `catch_up` first when you
need a quorum barrier. Keep one protected publisher directory for the group.
The node captures the applied roots under its state lock and releases the lock
before signing or syncing the publisher directory.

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

## Prune

Without pruning, every node keeps the whole journal, and a new node receives all of it.
On the leader, drop what your state already holds:

```rust
if node.size_bytes()? > 1 << 30 {
    node.prune(seq, &state_at_seq.to_bytes()).await?;
}
```

The cut and the state, at most 8 MiB, are one committed entry: once a majority holds it,
every node drops the same records and keeps the state in their place. Journals stay byte for
byte identical. A node that was away receives the state and the kept records. The rules are
[those of a file journal](@/docs/journal.md#prune): nothing owed is dropped, and older
heads can no longer be checked.

On every node, `latest_snapshot` then returns that state unless the node has a later
snapshot. A `follow` that has not read past the cut ends with `Error::Pruned`: load
`latest_snapshot` and follow from its sequence. Prune up to a sequence that every reader
has passed to avoid that. After `Error::TimedOut`, prune again: it does nothing if the first
one was committed.

### What a recovering node receives

Raft also takes snapshots for replication. Those are the journal itself, from its first
kept record. Compacting the Raft log drops no record. After `catch_up`, use
`replay_after(node.pruned()?.seq)` for a finite pass. Use the independent verifier against a
protected head for an audit. Concatenate the bodies in sequence order to recover an opaque file.

The journal travels in chunks of **4 MiB**, read from and written to disk, so neither end
holds it in memory. After a lost message the transfer goes on where it stopped. The
receiver checks the chain, signature policy, advertised head and its own records before it
replaces its file. Allow space there for a second copy.

No message exceeds **32 MiB** (`MAX_MESSAGE_BYTES`). An append whose batch would not fit
fails with `Error::TooLarge`. In a local release build, a new voter received a journal of
3.2 GB in 3.4 s with a longest message of 4.2 MB (`just raft-capacity`).

## Bring your own transport

Implement `Transport::send(to, address, message)` and return the peer's response bytes.
factlog opens no sockets. For a fixed group, initialize the voter list once and leave
it unchanged. Membership alone does not authenticate a connection.

- Configure mutual TLS with operator-provided certificates and trust roots. Verify
  the server identity for the intended node and require a client certificate.
- Map verified identities to the group's allowed node IDs. Reject unknown peers
  before calling `node.handle(body).await`. Keep that endpoint off public routes.
- Refuse messages above `MAX_MESSAGE_BYTES` before buffering them, set deadlines and
  return transport errors on failure. Encrypted framing may need a little more.

### Rehearse a fixed group

Use `cargo run --features raft --example raft` for an in-process demonstration
with `LocalNetwork`. Run `just raft-tls` for real TCP connections on loopback.
The [transport test](https://github.com/hupe1980/factlog/blob/main/tests/raft_tls.rs)
creates a temporary issuer and three pinned voter certificates. It checks the
server name and configured leaf before sending a request. The receiver checks
the verified client leaf against the group before reading the frame. A fourth
certificate from the same issuer fails admission.

The test uses one request per connection, a payload cap, at most eight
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
- **Node restarts.** After the [startup checks](#upgrade-or-restart-a-group), it rolls the
  journal back to the selected snapshot and reapplies committed entries.
  A stale commit marker can delay replay until the leader confirms progress.
- **Voter down.** The leader keeps committing with the rest and retries the voter after
  200 ms, doubling to every 30 s. Once the voter answers heartbeats again it catches up
  within a few heartbeats (about 0.2 s measured), whatever the delay.
- **Node fell behind.** It installs a Raft snapshot from the leader, but only if the bytes
  verify and extend its own journal, or the group pruned past it: committed history never
  changes.
- **Voter returns after a partition.** It asks whether it could win before it raises the
  term, so it does not depose a working leader.
- **Storage fails.** The node stops and answers with errors. The others go on.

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
`purged`, it needs a snapshot of about `node.size_bytes()`.

These indexes count Raft entries, including membership changes. A single
entry can write multiple journal records. Use `status.head.seq` for replay
and keep the application's folded checkpoint separate.

## Logs

openraft logs every vote at `INFO` under the target `openraft`. Filter it, for example
with `RUST_LOG=info,openraft=warn`. A down voter costs two `WARN` lines per retry: about
15 in its first minute, then 2 a minute. Alarm on `status()`, not on these lines.

## How do I measure recovery?

| Command | What it checks |
|---|---|
| `just raft-drill` | Time from leader isolation to the next acknowledged write on a surviving voter |
| `just raft-tls` | Interrupted snapshot transfer and recovery of a third voter over mutual TLS |
| `just raft-replay` | First-record latency, 64 MiB replay time and concurrent write latency percentiles |
| `just raft-capacity` | The same, then a new voter that receives a journal of more than 3 GiB |

Two local three-voter drills measured 612 ms and 630 ms to resume writes with
50 ms heartbeats and 150–300 ms election timeouts. Repeat on your own hardware
and network before setting a recovery objective.

On the same laptop, one durable append through three in-process voters takes 5.0 ms at the
median and 5.3 ms at the 95th percentile. Each node syncs its Raft log once per append;
the journal follows without a sync of its own, because a restart replays it from the log.

## Tuning

```rust
RaftJournal::options()
    .timing(Duration::from_millis(100), (Duration::from_millis(300), Duration::from_millis(600)))
    .snapshot_every(1_000)              // entries between snapshots
    .append_timeout(Duration::from_secs(5))
    .sign_with(group_key)
    .open(id, dir, transport).await?;
```
