//! The three-voter failover drill: a writer appends under load, the leader is killed,
//! the others take over within 20 s, and every acknowledged record is on every survivor
//! exactly once.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use factlog::{
    Error, Fact, Journal,
    raft::{LocalNetwork, RaftJournal},
};

const LOAD: Duration = Duration::from_millis(1500);
const TAKEOVER_LIMIT: Duration = Duration::from_secs(20);

type Nodes = Arc<Mutex<Vec<Option<Arc<RaftJournal>>>>>;

fn running(nodes: &Nodes) -> Vec<Arc<RaftJournal>> {
    nodes.lock().unwrap().iter().flatten().cloned().collect()
}

async fn leader(nodes: &Nodes) -> Option<Arc<RaftJournal>> {
    for node in running(nodes) {
        if node.is_leader().await {
            return Some(node);
        }
    }
    None
}

/// The writer: batches of 10 to whoever leads, as a service with a leader lookup would.
async fn write_under_load(
    nodes: Nodes,
    acknowledged: Arc<Mutex<Vec<String>>>,
    gaps: Arc<Mutex<Vec<Duration>>>,
    acks: Arc<Mutex<Vec<(Instant, u64)>>>,
    stop: Arc<AtomicBool>,
) {
    let mut batch = 0u64;
    let mut last_ack = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        let Some(node) = leader(&nodes).await else {
            tokio::time::sleep(Duration::from_millis(5)).await;
            continue;
        };
        let ids: Vec<String> = (0..10).map(|i| format!("b{batch}-{i}")).collect();
        let facts = ids
            .iter()
            .map(|id| Fact::new("drill.fact", id.clone().into_bytes()));
        match node.append_all(facts).await {
            Ok(_) => {
                acknowledged.lock().unwrap().extend(ids);
                acks.lock().unwrap().push((Instant::now(), node.id()));
                gaps.lock().unwrap().push(last_ack.elapsed());
                last_ack = Instant::now();
            }
            // Unknown outcome or no leader: not acknowledged, try again with new facts.
            Err(Error::NotLeader { .. } | Error::Raft(_) | Error::TimedOut) => {}
            Err(other) => panic!("unexpected error: {other}"),
        }
        batch += 1;
    }
}

/// The survivors converge on one journal holding every acknowledged record once.
async fn check_survivors(survivors: &[Arc<RaftJournal>], acknowledged: &[String]) -> Journal {
    let mut journals = Vec::new();
    for _ in 0..400 {
        let heads: Vec<_> = survivors.iter().map(|n| n.head().unwrap()).collect();
        if heads.windows(2).all(|w| w[0] == w[1]) {
            journals = survivors
                .iter()
                .map(|n| std::fs::read(n.journal_dir().join("journal.jsonl")).unwrap())
                .collect();
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(journals.len(), 2, "the survivors did not converge");
    assert_eq!(journals[0], journals[1], "the survivors' journals differ");

    let journal = Journal::open_read_only(survivors[0].journal_dir()).unwrap();
    let mut seen: HashMap<String, u32> = HashMap::new();
    for record in journal.records().unwrap() {
        *seen
            .entry(String::from_utf8(record.unwrap().into_body()).unwrap())
            .or_default() += 1;
    }
    for id in acknowledged {
        assert_eq!(
            seen.get(id),
            Some(&1),
            "acknowledged {id} is not there exactly once"
        );
    }
    assert!(seen.values().all(|&n| n == 1), "no record twice");
    journal
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_group_survives_its_leader() {
    let dir = tempfile::tempdir().unwrap();
    let network = LocalNetwork::new();
    let options = RaftJournal::options()
        .timing(
            Duration::from_millis(50),
            (Duration::from_millis(150), Duration::from_millis(300)),
        )
        .snapshot_every(200);
    let nodes: Nodes = Arc::new(Mutex::new(Vec::new()));
    for id in 1..=3 {
        let node = options
            .clone()
            .open(id, dir.path().join(id.to_string()), network.transport(id))
            .await
            .unwrap();
        network.add(&node);
        nodes.lock().unwrap().push(Some(node));
    }
    running(&nodes)[0]
        .initialize([(1, "1"), (2, "2"), (3, "3")])
        .await
        .unwrap();

    let acknowledged = Arc::new(Mutex::new(Vec::<String>::new()));
    let gaps = Arc::new(Mutex::new(Vec::<Duration>::new()));
    let acks = Arc::new(Mutex::new(Vec::<(Instant, u64)>::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let writer = tokio::spawn(write_under_load(
        nodes.clone(),
        acknowledged.clone(),
        gaps.clone(),
        acks.clone(),
        stop.clone(),
    ));

    tokio::time::sleep(LOAD).await;
    // Kill the leader: no goodbye, cut off mid-load.
    let victim = leader(&nodes).await.expect("a leader under load");
    let victim_id = victim.id();
    network.isolate(victim_id);
    let killed_at = Instant::now();
    // The takeover ends with the first acknowledgement from another node.
    let takeover = loop {
        let first = acks
            .lock()
            .unwrap()
            .iter()
            .find(|(at, id)| *at > killed_at && *id != victim_id)
            .map(|(at, _)| *at - killed_at);
        if let Some(takeover) = first {
            break takeover;
        }
        assert!(
            killed_at.elapsed() < TAKEOVER_LIMIT,
            "no takeover within {TAKEOVER_LIMIT:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    victim.shutdown().await.unwrap();
    nodes.lock().unwrap()[usize::try_from(victim_id - 1).unwrap()] = None;
    drop(victim);

    tokio::time::sleep(LOAD).await;
    stop.store(true, Ordering::Relaxed);
    writer.await.unwrap();

    let survivors = running(&nodes);
    let acknowledged = acknowledged.lock().unwrap().clone();
    let journal = check_survivors(&survivors, &acknowledged).await;
    let worst = gaps
        .lock()
        .unwrap()
        .iter()
        .max()
        .copied()
        .unwrap_or_default();
    println!(
        "raft drill: pass · {} acknowledged records ({} in the journal) · leader {victim_id} killed · takeover {} ms (longest gap between acknowledgements {} ms) · survivors identical",
        acknowledged.len(),
        journal.len(),
        takeover.as_millis(),
        worst.as_millis(),
    );
    for node in survivors {
        node.shutdown().await.unwrap();
    }
}
