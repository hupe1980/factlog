//! Three nodes of a replicated journal in one process: append, isolate the leader, carry on.
//! A follower applies the records as they commit; the new leader reports the lost spare,
//! replaces the isolated node with a fresh one, and stores a snapshot of its state.
//!
//! `cargo run --features raft --example raft`
//!
//! In production each node runs in its own process and the [`Transport`] is yours. Use a
//! mutually authenticated HTTPS POST to the node's address whose body is `message`, answered with what
//! `node.handle(body).await` returns.
//!
//! [`Transport`]: factlog::raft::Transport

use std::time::{Duration, Instant};

use factlog::{
    Fact, Journal,
    raft::{LocalNetwork, RaftJournal},
};
use futures_util::StreamExt;

#[tokio::main]
async fn main() -> Result<(), factlog::Error> {
    let work = tempfile::tempdir()?;
    let dir = work.path();
    let network = LocalNetwork::new();
    let mut nodes = Vec::new();
    for id in 1..=3 {
        let node = RaftJournal::open(id, dir.join(id.to_string()), network.transport(id)).await?;
        network.add(&node);
        nodes.push(node);
    }
    nodes[0]
        .initialize([(1, "node-1"), (2, "node-2"), (3, "node-3")])
        .await?;

    let member = |id| {
        nodes
            .iter()
            .find(|node| node.id() == id)
            .ok_or_else(|| std::io::Error::other("unknown voter"))
    };
    let leader = nodes[0].wait_for_leader(Duration::from_secs(10)).await?;

    // Node 3 (or 2) applies every record as it commits.
    let follower = if leader == 3 { 2 } else { 3 };
    let records = member(follower)?.follow(0);
    let following = tokio::spawn(async move {
        let mut records = std::pin::pin!(records);
        while let Some(record) = records.next().await {
            let record = record?;
            println!(
                "  node {follower} applies {} {}",
                record.seq(),
                record.kind()
            );
        }
        Ok::<(), factlog::Error>(())
    });

    let writer = member(leader)?;
    let term = writer.confirm_leadership(Duration::from_secs(2)).await?;
    let head = writer
        .append_if_head(
            factlog::Head::EMPTY,
            Fact::raw_json("count", "3")?.owe("export"),
        )
        .await?;
    println!("node {leader} leads in term {term}, appended at {head}");

    // Isolate the leader while the other two nodes continue.
    network.isolate(leader);
    let isolated = Instant::now();
    let next = next_leader(member(follower)?, leader).await?;
    let node = member(next)?;
    writer.leadership_lost(term).await;
    node.confirm_leadership(Duration::from_secs(2)).await?;
    let owed = node.owed()?;
    let pending = owed
        .first()
        .ok_or_else(|| std::io::Error::other("missing delivery"))?;
    node.settle(pending, factlog::Outcome::Delivered).await?;
    println!(
        "node {next} took over in {} ms and settled what node {leader} owed",
        isolated.elapsed().as_millis()
    );
    let status = node.status();
    println!(
        "term {}, spare voters: {:?} (node {leader} is unreachable)",
        status.term,
        status.spare()
    );

    // The dead node's machine is gone: a fresh node with a new id takes its place.
    let fresh = RaftJournal::open(4, dir.join("4"), network.transport(4)).await?;
    network.add(&fresh);
    let voters: Vec<(u64, String)> = (1..=3)
        .filter(|&id| id != leader)
        .chain([4])
        .map(|id| (id, format!("node-{id}")))
        .collect();
    node.set_voters(voters, Duration::from_secs(10)).await?;
    println!("voters now {:?}", node.status().voters);

    println!("a new node receives {} bytes", node.size_bytes()?);

    // Finish a finite pass even if the group keeps writing.
    let replay = node.records_after(0)?;
    let through = replay.head();
    for record in replay {
        println!("  replay {}", record?.seq());
    }
    // Only checkpoint after every record was processed successfully.
    let at = node.snapshot(through.seq, b"what the service folded")?;
    println!("node {next} stored its state at {at}");

    // The journal need not grow for ever: drop what the state already holds.
    node.prune(1, b"the state after record 1").await?;
    println!("pruned to {} on every node", node.pruned()?);

    for node in nodes.iter().chain([&fresh]) {
        node.shutdown().await?;
    }
    following.await.map_err(std::io::Error::other)??;
    let journal = Journal::open_read_only(node.journal_dir())?;
    println!(
        "node {next}'s journal: {} records, head {}",
        journal.len(),
        journal.head()
    );
    Ok(())
}

async fn next_leader(survivor: &RaftJournal, leader: u64) -> Result<u64, factlog::Error> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let id = survivor.wait_for_leader(Duration::from_secs(10)).await?;
            if id != leader {
                return Ok::<_, factlog::Error>(id);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .map_err(|_| factlog::Error::TimedOut)?
}
