+++
title = "Raft group"
description = "Replicate a factlog journal across three or five nodes with openraft: bring your own transport, byte-identical journals on every node, and a new leader in about 0.6 s."
weight = 80
+++

## When to use it

Services that must keep deciding when an instance, the network or an object store fails.
Three nodes survive one failure, five survive two. Consensus comes from
[openraft](https://docs.rs/openraft); factlog adds no protocol of its own.

```toml
[dependencies]
factlog = { version = "0.2", features = ["raft"] }
```

```rust
use factlog::{Fact, raft::RaftJournal};

let node = RaftJournal::open(id, "data/node", MyTransport::new()).await?;   // every instance
node.initialize([(1, "10.0.0.1:7000"), (2, "10.0.0.2:7000"), (3, "10.0.0.3:7000")]).await?; // once, on one

let head = node.append(Fact::json("seats.granted", &granted)?.owe("mailer")).await?;
```

On a follower, `append` fails with `Error::NotLeader { leader: Some(2) }`: send it to
node 2. `node.is_leader()` and `node.wait_for_leader(timeout)` help route.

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

- **Leader dies or is cut off.** The others elect a new leader. A leader that loses its
  lease (twice the longest election timeout without a quorum) fails its pending appends
  with `Error::TimedOut` at once: the outcome is unknown, like a lost write, so check or
  retry with facts your fold recognizes twice.
- **Node restarts.** It cuts its journal back to its last snapshot and re-applies the
  committed log; no record is lost or written twice.
- **Node fell behind.** It installs a snapshot from the leader, but only if the bytes
  verify and extend its own journal: committed history never changes.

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

Membership is fixed by `initialize`: start the group with its final voters.
