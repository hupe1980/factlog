+++
title = "Raft group"
description = "Replicate a factlog journal across three or five nodes with openraft: bring your own transport, byte-identical journals on every node, and a new leader in about 0.6 s."
weight = 80
+++

## When to use it

Services that must keep deciding when an instance, the network or an object store fails.
Three nodes survive one failure, five survive two. Consensus comes from
[openraft](https://docs.rs/openraft); factlog adds no protocol of its own.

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

`node.records_after(seq)` reads what is there without waiting, `node.record(seq)` one
record, and `node.check(&head)` checks a head you published. After a restart, a node holds
what it had committed at once. `node.catch_up(timeout).await?` waits until it also holds
what the group committed since, so you can tell "nothing journaled" from "not caught up
yet".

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

## Bring your own transport

factlog never opens a socket. You move bytes; it encodes and decodes the Raft messages:

```rust
use factlog::raft::Transport;

struct Http { client: reqwest::Client }

impl Transport for Http {
    async fn send(&self, _to: u64, address: &str, message: Vec<u8>) -> std::io::Result<Vec<u8>> {
        let response = self.client.post(format!("https://{address}/raft"))
            .body(message).send().await.map_err(std::io::Error::other)?;
        Ok(response.bytes().await.map_err(std::io::Error::other)?.to_vec())
    }
}

// Server side, in any framework: POST /raft → node.handle(&body).await
```

**Authenticate and encrypt that channel** (mutual TLS, a service mesh). factlog does not
know who sent a message, and anyone who can reach a node can take part in its elections.
Malformed messages get an error answer; they never crash a node.

For tests and demos, `LocalNetwork` connects nodes in one process and can isolate and
heal them: `cargo run --features raft --example raft`.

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
  `is_leader()` turns false **before** the followers may elect a rival. Its pending
  appends fail with `Error::TimedOut` after two election timeouts without a quorum. The
  outcome is unknown, like a lost write, so check or retry with facts your fold recognizes
  twice.
- **Node restarts.** It cuts its journal back to the last Raft snapshot and re-applies its
  committed log before it rejoins; no record is lost or written twice.
- **Voter down.** The leader keeps committing with the rest and retries the voter after
  200 ms, doubling to every 30 s. Once the voter answers heartbeats again it catches up
  within a few heartbeats (about 0.2 s measured), whatever the delay.
- **Node fell behind.** It installs a Raft snapshot from the leader, but only if the bytes
  verify and extend its own journal: committed history never changes.

## Leadership and fencing

`is_leader()` relies on the followers' lease, which holds while clocks tick at the same
rate and no follower restarts within one election timeout (openraft does not persist
the lease). If a stale leader would do real harm, fence it: pass `status().term`
along with the side effect, and have the receiver refuse anything below the highest term
it has seen.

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

## Logs

openraft logs every vote at `INFO` under the target `openraft`. Filter it, for example
with `RUST_LOG=info,openraft=warn`. A down voter costs two `WARN` lines per retry: about
15 in its first minute, then 2 a minute. Alarm on `status()`, not on these lines.

## Measured

`tests/raft_drill.rs` runs three voters in one process, appends under load, kills the
leader, and checks the survivors: a new leader accepts appends in **about 0.6 s**
(300–600 ms election timeouts), both journals are identical, and every acknowledged
record is there exactly once. The Raft log store passes openraft's storage conformance
suite.

## Tuning

```rust
RaftJournal::options()
    .timing(Duration::from_millis(100), (Duration::from_millis(300), Duration::from_millis(600)))
    .snapshot_every(1_000)              // entries between snapshots
    .append_timeout(Duration::from_secs(5))
    .sign_with(group_key)
    .open(id, dir, transport).await?;
```
