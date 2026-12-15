//! A voter that is down: the leader logs the outage a bounded number of times, and the
//! voter catches up promptly once it is back. Its own binary, since it counts the log
//! events of the whole process.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use factlog::{
    Fact,
    raft::{LocalNetwork, RaftJournal},
};
use tracing::{Event, Level, Metadata, Subscriber, span};

/// Counts WARN and ERROR events.
struct Warnings(Arc<AtomicUsize>);

impl Subscriber for Warnings {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= Level::WARN
    }
    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn event(&self, _: &Event<'_>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_down_voter_is_logged_a_few_times_and_catches_up_promptly() {
    let warnings = Arc::new(AtomicUsize::new(0));
    tracing::subscriber::set_global_default(Warnings(Arc::clone(&warnings))).unwrap();

    let tasks = tokio::runtime::Handle::current().metrics();
    let idle = tasks.num_alive_tasks();
    let dir = tempfile::tempdir().unwrap();
    let network = LocalNetwork::new();
    // Keep the leader stable while measuring retry backoff on slow disks.
    // The separate failover drill exercises short elections.
    let options = RaftJournal::options().timing(
        Duration::from_millis(100),
        (Duration::from_secs(2), Duration::from_secs(4)),
    );
    let mut nodes = Vec::new();
    for id in 1..=3 {
        let node = options
            .clone()
            .open(id, dir.path().join(id.to_string()), network.transport(id))
            .await
            .unwrap();
        network.add(&node);
        nodes.push(node);
    }
    nodes[0]
        .initialize([(1, "1"), (2, "2"), (3, "3")])
        .await
        .unwrap();
    let leader = nodes[0]
        .wait_for_leader(Duration::from_secs(20))
        .await
        .unwrap();
    let leader = Arc::clone(&nodes[usize::try_from(leader - 1).unwrap()]);
    let down = nodes.iter().find(|n| n.id() != leader.id()).unwrap().id();
    synchronize(&leader, &nodes).await;

    let before = warnings.load(Ordering::Relaxed);
    let stopped = nodes.remove(usize::try_from(down - 1).unwrap());
    stopped.shutdown().await.unwrap();
    drop(stopped);
    // Time the outage by the clock, not by appends, which a loaded machine slows.
    let down_at = Instant::now();
    let mut early = None;
    while down_at.elapsed() < Duration::from_secs(8) {
        leader
            .append(Fact::new("tick", b"1".to_vec()))
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "append during outage failed after {:?}: {error}, survivors: {:?}",
                    down_at.elapsed(),
                    nodes.iter().map(|node| node.status()).collect::<Vec<_>>()
                )
            });
        tokio::time::sleep(Duration::from_millis(250)).await;
        if early.is_none() && down_at.elapsed() >= Duration::from_secs(5) {
            early = Some(warnings.load(Ordering::Relaxed) - before);
        }
    }
    let early = early.unwrap();
    let logged = warnings.load(Ordering::Relaxed) - before;
    let late = logged - early;

    let node = options
        .open(
            down,
            dir.path().join(down.to_string()),
            network.transport(down),
        )
        .await
        .unwrap();
    network.add(&node);
    let healed = Instant::now();
    let target = leader.head();
    while node.head() != target {
        assert!(
            healed.elapsed() < Duration::from_secs(20),
            "never caught up"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let recovered = healed.elapsed();
    eprintln!(
        "8 s down: {logged} warnings, {late} in the last 3 s; caught up {recovered:?} after the restart"
    );
    nodes.push(node);
    for node in &nodes {
        node.shutdown().await.unwrap();
    }
    // Every task of every node ends with it, the one that ends retry delays included.
    let stopped = Instant::now();
    while tasks.num_alive_tasks() > idle {
        assert!(
            stopped.elapsed() < Duration::from_secs(5),
            "{} tasks outlive their nodes",
            tasks.num_alive_tasks() - idle
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Retries double from 200 ms: one falls between 5 s and 8 s (at 6.2 s), and the next
    // is due at 12.6 s. Retrying every 200 ms to 1 s logged about two lines a second.
    assert!(
        late <= 2,
        "{late} warnings between 5 s and 8 s of the outage"
    );
    assert!(logged <= 12, "{logged} warnings in 8 s");
    // Without the reset, the voter would wait for the retry at 12.6 s.
    assert!(
        recovered < Duration::from_secs(2),
        "caught up after {recovered:?}"
    );
}

async fn synchronize(leader: &RaftJournal, nodes: &[Arc<RaftJournal>]) {
    let initial = leader
        .append(Fact::new("tick", b"0".to_vec()))
        .await
        .unwrap();

    // A majority acknowledgement alone can leave the surviving follower
    // bootstrapping. Start the outage with all three voters at the same head.
    for node in nodes {
        assert_eq!(
            node.catch_up(Duration::from_secs(20)).await.unwrap(),
            initial
        );
    }
}
