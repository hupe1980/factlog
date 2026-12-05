//! Three nodes of a replicated journal in one process: append, kill the leader, carry on.
//! A follower applies the records as they commit; the new leader reports the lost spare,
//! replaces the dead node with a fresh one, and stores a snapshot of its state.
//!
//! `cargo run --features raft --example raft`
//!
//! In production each node runs in its own process and the [`Transport`] is yours: an
//! HTTP POST to the node's address whose body is `message`, answered with what
//! `node.handle(&body).await` returns.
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
    let dir = std::env::temp_dir().join(format!("factlog-raft-{}", std::process::id()));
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

    let leader = nodes[0].wait_for_leader(Duration::from_secs(10)).await?;

    // Node 3 (or 2) applies every record as it commits.
    let follower = if leader == 3 { 2 } else { 3 };
    let records = nodes[usize::try_from(follower - 1).unwrap_or(0)].follow(0);
    tokio::spawn(async move {
        let mut records = std::pin::pin!(records);
        while let Some(Ok(record)) = records.next().await {
            println!(
                "  node {follower} applies {} {}",
                record.seq(),
                record.kind()
            );
        }
    });

    let head = nodes[usize::try_from(leader - 1).unwrap_or(0)]
        .append(Fact::new("seats.granted", b"3 seats for u-17".to_vec()).owe("mailer"))
        .await?;
    println!("node {leader} leads; appended, head {head}");

    // The leader dies.
    network.isolate(leader);
    let killed = Instant::now();
    let Some(survivor) = nodes.iter().find(|n| n.id() != leader) else {
        return Ok(());
    };
    let next = loop {
        if let Ok(id) = survivor.wait_for_leader(Duration::from_secs(10)).await
            && id != leader
        {
            break id;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let node = &nodes[usize::try_from(next - 1).unwrap_or(0)];
    let owed = node.owed()?;
    node.settle(&owed[0], factlog::Outcome::Delivered).await?;
    println!(
        "node {next} took over in {} ms and settled what node {leader} owed",
        killed.elapsed().as_millis()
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

    // Each node stores its own fold, so a restart replays only what follows.
    let at = node.snapshot(node.head().seq, b"what the service folded")?;
    println!("node {next} stored its state at {at}");

    for node in nodes.iter().chain([&fresh]) {
        node.shutdown().await?;
    }
    let journal = Journal::open_read_only(node.journal_dir())?;
    println!(
        "node {next}'s journal: {} records, head {}",
        journal.len(),
        journal.head()
    );
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}
