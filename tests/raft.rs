//! The Raft backend: stories 1 (replicated journal), 3 (transport) and 4 (deliveries,
//! signing), on three nodes in one process.

use std::{path::Path, sync::Arc, time::Duration};

use factlog::{
    Error, Fact, Journal, Outcome, SigningKey,
    raft::{LocalNetwork, RaftJournal, RaftOptions},
};

const WAIT: Duration = Duration::from_secs(20);

fn fast() -> RaftOptions {
    RaftJournal::options().timing(
        Duration::from_millis(50),
        (Duration::from_millis(300), Duration::from_millis(600)),
    )
}

struct Group {
    network: LocalNetwork,
    nodes: Vec<Option<Arc<RaftJournal>>>,
    dir: tempfile::TempDir,
    options: RaftOptions,
}

/// Nodes still running while the directory goes would write parts of it again.
impl Drop for Group {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        let nodes: Vec<_> = self.nodes.drain(..).flatten().collect();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                for node in nodes {
                    let _ = node.shutdown().await;
                }
            });
        });
    }
}

impl Group {
    async fn start(options: RaftOptions) -> Group {
        let dir = tempfile::tempdir().unwrap();
        let network = LocalNetwork::new();
        let mut group = Group {
            network,
            nodes: Vec::new(),
            dir,
            options,
        };
        for id in 1..=3 {
            let node = group.open(id).await;
            group.nodes.push(Some(node));
        }
        group
            .node(1)
            .initialize([(1, "1"), (2, "2"), (3, "3")])
            .await
            .unwrap();
        group
    }

    async fn open(&self, id: u64) -> Arc<RaftJournal> {
        let node = self
            .options
            .clone()
            .open(
                id,
                self.dir.path().join(id.to_string()),
                self.network.transport(id),
            )
            .await
            .unwrap();
        self.network.add(&node);
        node
    }

    fn node(&self, id: u64) -> &Arc<RaftJournal> {
        self.nodes[usize::try_from(id - 1).unwrap()]
            .as_ref()
            .unwrap()
    }

    async fn leader(&self) -> &Arc<RaftJournal> {
        for _ in 0..400 {
            for node in self.nodes.iter().flatten() {
                if node.is_leader() {
                    return node;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no leader");
    }

    /// Appends on the current leader. A slow machine can elect a new leader between finding
    /// one and appending; the refused append was never written, so it is sent again.
    async fn append(&self, fact: Fact) -> factlog::Head {
        loop {
            match self.leader().await.append(fact.clone()).await {
                Err(Error::NotLeader { .. }) => {}
                result => return result.unwrap(),
            }
        }
    }

    /// Appends a batch on the current leader, sent again like [`append`](Self::append).
    async fn append_all(&self, facts: impl IntoIterator<Item = Fact>) -> factlog::Head {
        let facts: Vec<Fact> = facts.into_iter().collect();
        loop {
            match self.leader().await.append_all(facts.clone()).await {
                Err(Error::NotLeader { .. }) => {}
                result => return result.unwrap(),
            }
        }
    }

    /// Waits until every running node has applied the same head, and returns the journals.
    async fn converged(&self) -> Vec<Vec<u8>> {
        for _ in 0..400 {
            let heads: Vec<_> = self.nodes.iter().flatten().map(|n| n.head()).collect();
            if heads.windows(2).all(|w| w[0] == w[1]) {
                return self
                    .nodes
                    .iter()
                    .flatten()
                    .map(|n| journal_bytes(&n.journal_dir()))
                    .collect();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the nodes did not converge");
    }

    async fn stop(&mut self, id: u64) {
        self.network.isolate(id);
        let node = self.nodes[usize::try_from(id - 1).unwrap()].take().unwrap();
        node.shutdown().await.unwrap();
    }

    async fn restart(&mut self, id: u64) {
        self.network.heal(id);
        let node = self.open(id).await;
        self.nodes[usize::try_from(id - 1).unwrap()] = Some(node);
    }
}

fn journal_bytes(dir: &Path) -> Vec<u8> {
    std::fs::read(dir.join("journal.jsonl")).unwrap_or_default()
}

fn all_equal(journals: &[Vec<u8>]) -> bool {
    journals.windows(2).all(|w| w[0] == w[1])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_node_writes_the_same_journal() {
    let group = Group::start(fast()).await;
    let leader = group.leader().await;
    leader
        .append(Fact::new("k", b"one".to_vec()).owe("mailer"))
        .await
        .unwrap();
    let head = leader
        .append_all([
            Fact::new("k", b"two".to_vec()),
            Fact::json("k", &"three").unwrap(),
        ])
        .await
        .unwrap();
    assert_eq!(head.seq, 3);

    let owed = leader.owed().unwrap();
    assert_eq!(owed.len(), 1);
    // Two settlements of the same delivery race: both pass the leader's check, the second
    // is rejected when applied, on every node alike.
    let (a, b) = tokio::join!(
        leader.settle(&owed[0], Outcome::Delivered),
        leader.settle(&owed[0], Outcome::Delivered)
    );
    assert!(
        a.is_ok() != b.is_ok(),
        "exactly one settlement wins: {a:?} {b:?}"
    );
    assert!(matches!(
        a.err().or(b.err()),
        Some(Error::Rejected(_) | Error::NotOwed { .. })
    ));

    let journals = group.converged().await;
    assert!(all_equal(&journals));
    for node in group.nodes.iter().flatten() {
        let journal = Journal::open_read_only(node.journal_dir()).unwrap();
        assert_eq!(journal.len(), 4, "three facts and one outcome");
        assert_eq!(journal.owed(), []);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_points_at_the_leader() {
    let group = Group::start(fast()).await;
    let leader = group.leader().await.id();
    let follower = (1..=3).find(|&id| id != leader).unwrap();
    assert_eq!(
        group.node(follower).wait_for_leader(WAIT).await.unwrap(),
        leader
    );
    let err = group
        .node(follower)
        .append(Fact::new("k", Vec::new()))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::NotLeader { leader: Some(_) }), "{err}");
    let err = group
        .node(follower)
        .append(Fact::new("bad kind", Vec::new()))
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::InvalidKind(_)),
        "rules are checked before anything is sent"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signing_group_writes_identical_signatures() {
    let key = SigningKey::from_bytes(&[7; 32]);
    let group = Group::start(fast().sign_with(key.clone())).await;
    for i in 0..3u8 {
        group.append(Fact::new("k", vec![i])).await;
    }
    let journals = group.converged().await;
    assert!(all_equal(&journals));
    let verified = factlog::Verifier::new()
        .trust(key.public_key())
        .verify(&journals[0][..])
        .unwrap();
    assert_eq!((verified.unsigned, verified.head.seq), (0, 6));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_node_neither_loses_nor_doubles_records() {
    for snapshot_every in [1_000, 2] {
        let mut group = Group::start(fast().snapshot_every(snapshot_every)).await;
        let leader = group.leader().await.id();
        let follower = (1..=3).find(|&id| id != leader).unwrap();
        for i in 0..5u8 {
            group.append(Fact::new("k", vec![i])).await;
        }
        group.converged().await;
        group.stop(follower).await;
        for i in 5..10u8 {
            group.append(Fact::new("k", vec![i])).await;
        }
        group.restart(follower).await;
        let journals = group.converged().await;
        assert!(all_equal(&journals), "snapshot_every {snapshot_every}");
        let journal = Journal::open_read_only(group.node(follower).journal_dir()).unwrap();
        assert_eq!(journal.len(), 10, "snapshot_every {snapshot_every}");
        #[cfg(feature = "transparency")]
        {
            let key = SigningKey::from_bytes(&[11; 32]);
            let mut publisher = factlog::transparency::Publisher::create(
                group.dir.path().join("publisher"),
                "log.example",
                key.clone(),
            )
            .unwrap();
            let current = group.node(leader).checkpoint(&mut publisher).unwrap();
            let mut independent = factlog::transparency::Publisher::create(
                group.dir.path().join("replica"),
                "log.example",
                key,
            )
            .unwrap();
            let recovered = group.node(follower).checkpoint(&mut independent).unwrap();
            // Same tree head; the ML-DSA-44 line carries its signing time, so notes differ.
            assert_eq!(
                (current.size(), current.root()),
                (recovered.size(), recovered.root())
            );
            assert_eq!(recovered.size(), 10);
            let proof = group.node(follower).inclusion_proof(1, 10).unwrap();
            let line = journals[0]
                .split_inclusive(|&byte| byte == b'\n')
                .next()
                .unwrap();
            current.verify_record(1, line, &proof).unwrap();
            let detached = group.node(follower).tlog_proof(1, &current).unwrap();
            current.verify_proof(1, line, &detached).unwrap();
            let growth = group.node(leader).consistency_proof(3, 10).unwrap();
            growth
                .verify(3, 10, journal.tree().root(3).unwrap(), current.root())
                .unwrap();
            assert!(group.node(follower).inclusion_proof(1, 11).is_err());
            let request = group.node(follower).witness_request(3, &current).unwrap();
            assert_eq!(
                request,
                journal.tree().witness_request(3, &current).unwrap()
            );
            assert!(group.node(follower).witness_request(11, &current).is_err());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_isolated_node_catches_up_by_snapshot() {
    let group = Group::start(fast().snapshot_every(3)).await;
    let leader = group.leader().await.id();
    let lagging = (1..=3).find(|&id| id != leader).unwrap();
    group.network.isolate(lagging);
    for i in 0..12u8 {
        group.append(Fact::new("k", vec![i, 0xff, b'\n'])).await;
    }
    group.network.heal(lagging);
    let journals = group.converged().await;
    assert!(all_equal(&journals));
    let history = group.node(lagging).records_after(0).unwrap();
    for (i, record) in (0..12u8).zip(history) {
        assert_eq!(record.unwrap().body(), &[i, 0xff, b'\n']);
    }
    assert_eq!(
        Journal::open_read_only(group.node(lagging).journal_dir())
            .unwrap()
            .len(),
        12
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_messages_get_an_error_answer() {
    let group = Group::start(fast()).await;
    let node = group.node(2);
    for garbage in [
        &b"garbage"[..],
        b"{\"Append\":",
        b"{\"Snapshot\":{\"vote\":1}}",
        b"",
    ] {
        let answer = node.handle(garbage).await;
        let text = String::from_utf8(answer).unwrap();
        assert!(text.starts_with("{\"Error\":"), "{text}");
    }
    group
        .leader()
        .await
        .append(Fact::new("k", Vec::new()))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_refuses_a_journal_it_did_not_write() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = Journal::create(dir.path().join("journal")).unwrap();
    journal.append(Fact::new("k", Vec::new())).unwrap();
    drop(journal);
    let network = LocalNetwork::new();
    let err = RaftJournal::open(1, dir.path(), network.transport(1))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::AlreadyExists(_)), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_quorum_nothing_is_acknowledged_and_a_new_leader_settles() {
    let group = Group::start(fast()).await;
    assert!(
        matches!(
            group
                .node(1)
                .initialize([(1, "1"), (2, "2"), (3, "3")])
                .await,
            Err(Error::Raft(_))
        ),
        "a group is formed once"
    );
    let old = group.leader().await.clone();
    old.append(Fact::new("k", b"owing".to_vec()).owe("mailer"))
        .await
        .unwrap();
    group.converged().await;
    let owed = old.owed().unwrap();

    // Cut the leader off: it cannot commit, and says so instead of hanging.
    group.network.isolate(old.id());
    let started = std::time::Instant::now();
    let err = old
        .append(Fact::new("k", b"lost".to_vec()))
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::TimedOut | Error::NotLeader { .. }),
        "{err}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "failed fast: {:?}",
        started.elapsed()
    );

    #[cfg(feature = "transparency")]
    {
        let mut publisher = factlog::transparency::Publisher::create(
            group.dir.path().join("publisher"),
            "log.example",
            SigningKey::from_bytes(&[5; 32]),
        )
        .unwrap();
        let checkpoint = old.checkpoint(&mut publisher).unwrap();
        assert_eq!(checkpoint.size(), 1);
        assert!(old.inclusion_proof(2, 2).is_err());
    }

    // The others elect a new leader that owes the same delivery and settles it.
    let new = loop {
        let leader = group.leader().await;
        if leader.id() != old.id() {
            break leader.clone();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(new.owed().unwrap(), owed);
    new.settle(&owed[0], Outcome::Delivered).await.unwrap();
    assert_eq!(new.owed().unwrap(), []);
}

// --- 009: an operable Raft journal -------------------------------------------------------

/// Polls every node until a leader other than `old` leads; returns (when `old` stopped
/// leading, when the rival started), measured on one clock.
async fn handover(group: &Group, old: &RaftJournal) -> (std::time::Instant, std::time::Instant) {
    let mut stopped = None;
    for _ in 0..20_000 {
        let now = std::time::Instant::now();
        if stopped.is_none() && !old.is_leader() {
            stopped = Some(now);
        }
        let rival = group
            .nodes
            .iter()
            .flatten()
            .any(|n| n.id() != old.id() && n.is_leader());
        if rival {
            let stopped = stopped.expect("the old leader still leads while a rival leads");
            return (stopped, now);
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("no rival was elected");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retry_after_a_timeout_cannot_extend_the_same_head_twice() {
    // Let the request time out well before a new election.
    let group = Group::start(
        RaftJournal::options()
            .timing(
                Duration::from_millis(50),
                (Duration::from_secs(2), Duration::from_secs(4)),
            )
            .append_timeout(Duration::from_millis(300)),
    )
    .await;
    let leader = group.leader().await;
    let before = leader.catch_up(WAIT).await.unwrap();
    let fact = Fact::new("one", vec![42]).owe("out");
    group.network.isolate(leader.id());
    let result = leader.append_if_head(before, fact.clone()).await;
    assert!(matches!(result, Err(Error::TimedOut)), "{result:?}");
    assert_eq!(leader.head(), before);
    group.network.heal(leader.id());

    // A quorum read may precede the commit of a proposal already in flight.
    // Keep the original guard even if the read sees the old head.
    let observed = leader.catch_up(WAIT).await.unwrap();
    let retry = leader.append_if_head(before, fact).await;
    let head = match retry {
        Ok(head) => head,
        Err(Error::HeadChanged { actual }) => actual,
        other => panic!("unexpected retry result {other:?}"),
    };
    assert!(observed == before || observed == head);
    assert_eq!(head.seq, 1);
    assert!(all_equal(&group.converged().await));
    for node in group.nodes.iter().flatten() {
        assert_eq!(node.head(), head);
        assert_eq!(node.record(1).unwrap().body(), &[42]);
        assert_eq!(node.owed().unwrap().len(), 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_off_leader_stops_leading_before_a_rival_leads() {
    let group = Group::start(fast()).await;
    for round in 0..20 {
        let old = group.leader().await.clone();
        let term = old.status().term;
        group.network.isolate(old.id());
        let (stopped, rival) = handover(&group, &old).await;
        assert!(stopped <= rival, "round {round}");
        let new = group.leader().await;
        assert!(
            new.status().term > term,
            "round {round}: the term fences the old leader"
        );
        group.network.heal(old.id());
        group.append(Fact::new("k", b"round".to_vec())).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_healthy_leader_keeps_leading() {
    let group = Group::start(fast()).await;
    let leader = group.leader().await;
    for _ in 0..300 {
        assert!(leader.is_leader());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn collect(
    records: &mut (impl futures_util::Stream<Item = Result<factlog::Record, Error>> + Unpin),
    n: usize,
) -> Vec<u64> {
    use futures_util::StreamExt;
    let mut seqs = Vec::new();
    while seqs.len() < n {
        let record = tokio::time::timeout(WAIT, records.next())
            .await
            .expect("a record within the wait")
            .expect("the stream goes on")
            .unwrap();
        seqs.push(record.seq());
    }
    seqs
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn following_yields_every_record_once_in_order() {
    let group = Group::start(fast().snapshot_every(3)).await;
    let leader = group.leader().await.clone();
    let follower = group
        .nodes
        .iter()
        .flatten()
        .find(|n| n.id() != leader.id())
        .unwrap();
    let mut records = Box::pin(follower.follow(0));

    leader
        .append_all((0..3).map(|i| Fact::new("k", vec![i]).owe("mailer")))
        .await
        .unwrap();
    // Two settlements race: one is rejected at apply and writes nothing.
    let owed = leader.owed().unwrap();
    let _ = tokio::join!(
        leader.settle(&owed[0], Outcome::Delivered),
        leader.settle(&owed[0], Outcome::Delivered)
    );
    // A lagging follower installs a snapshot while followed.
    group.network.isolate(follower.id());
    for i in 0..10 {
        group.append(Fact::new("k", vec![i])).await;
    }
    group.network.heal(follower.id());
    let head = group.leader().await.head();
    let seqs = collect(&mut records, usize::try_from(head.seq).unwrap()).await;
    assert_eq!(seqs, (1..=head.seq).collect::<Vec<_>>());

    // Following from the middle, and reading what is there.
    let mut later = Box::pin(follower.follow(head.seq - 2));
    assert_eq!(collect(&mut later, 2).await, [head.seq - 1, head.seq]);
    assert_eq!(follower.records_after(head.seq - 2).unwrap().count(), 2);
    assert!(matches!(
        follower.records_after(head.seq + 1),
        Err(Error::OutOfRange { .. })
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paused_follow_does_not_hold_the_journal() {
    let group = Group::start(fast()).await;
    let leader = group.leader().await.clone();
    let mut records = Box::pin(leader.follow(0));
    group.append(Fact::new("k", b"first".to_vec())).await;
    collect(&mut records, 1).await;
    // The caller stops reading; appends still commit and apply on this node.
    for _ in 0..3 {
        leader
            .append_all((0..300u16).map(|i| Fact::new("k", i.to_be_bytes().to_vec())))
            .await
            .unwrap();
    }
    assert_eq!(leader.head().seq, 901);
    assert_eq!(collect(&mut records, 900).await.last(), Some(&901));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follow_ends_when_the_node_stops() {
    use futures_util::StreamExt;
    let mut group = Group::start(fast()).await;
    group.append(Fact::new("k", b"x".to_vec())).await;
    group.converged().await;
    let mut records = Box::pin(group.node(3).follow(1));
    group.stop(3).await;
    let end = tokio::time::timeout(WAIT, records.next()).await.unwrap();
    assert!(end.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_node_opens_with_its_head_and_catches_up() {
    for snapshot_every in [1_000, 2] {
        let mut group = Group::start(fast().snapshot_every(snapshot_every)).await;
        for i in 0..5 {
            group.append(Fact::new("k", vec![i])).await;
        }
        group.converged().await;
        let before = group.node(2).head();
        for id in 1..=3 {
            group.stop(id).await;
        }

        // Alone, it restores what it had committed, but cannot claim to be caught up.
        group.restart(2).await;
        let node = group.node(2).clone();
        assert_eq!(node.head(), before, "snapshot_every {snapshot_every}");
        assert!(matches!(
            node.catch_up(Duration::from_millis(500)).await,
            Err(Error::TimedOut)
        ));

        group.restart(1).await;
        group.restart(3).await;
        group.append(Fact::new("k", b"after".to_vec())).await;
        let head = group.leader().await.head();
        for id in 1..=3 {
            assert_eq!(group.node(id).catch_up(WAIT).await.unwrap(), head);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_committed_marker_is_ignored() {
    let mut group = Group::start(fast()).await;
    for i in 0..3 {
        group.append(Fact::new("k", vec![i])).await;
    }
    group.converged().await;
    let marker = group
        .dir
        .path()
        .join("3")
        .join("raft")
        .join("committed.json");
    let stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&marker).unwrap()).unwrap();
    let mut beyond = stored.clone();
    beyond["index"] = serde_json::json!(9_999);

    for bad in [b"{not json".to_vec(), serde_json::to_vec(&beyond).unwrap()] {
        group.stop(3).await;
        std::fs::write(&marker, &bad).unwrap();
        group.restart(3).await;
        let node = group.node(3).clone();
        assert!(node.head().seq <= 3, "nothing applied beyond the log");
        group.append(Fact::new("k", b"more".to_vec())).await;
        let head = group.leader().await.head();
        assert_eq!(node.catch_up(WAIT).await.unwrap(), head);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_leader_reports_a_lost_spare() {
    use factlog::raft::Role;
    let group = Group::start(fast()).await;
    group.append(Fact::new("k", b"x".to_vec())).await;
    // A follower that has not received the membership entry yet is still a learner.
    group.converged().await;
    let leader = group.leader().await.clone();
    let follower = group
        .nodes
        .iter()
        .flatten()
        .find(|n| n.id() != leader.id())
        .unwrap();

    let status = leader.status();
    assert_eq!((status.role, status.spare()), (Role::Leader, Some(1)));
    assert_eq!(status.voters.len(), 3);
    assert!(
        status
            .peers
            .values()
            .all(|p| p.reachable && p.last_ack.is_some())
    );
    let status = follower.status();
    assert_eq!((status.role, status.spare()), (Role::Follower, None));
    assert_eq!(status.leader, Some(leader.id()));
    assert!(status.peers.is_empty());

    group.network.isolate(follower.id());
    let cut = std::time::Instant::now();
    while leader.status().spare() != Some(0) {
        assert!(
            cut.elapsed() < Duration::from_secs(2),
            "spare still reported"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Within one (longest) election timeout, plus polling.
    assert!(
        cut.elapsed() < Duration::from_millis(700),
        "{:?}",
        cut.elapsed()
    );
    assert!(!leader.status().peers[&follower.id()].reachable);
    assert!(leader.is_leader(), "still a quorum");
}

// Lifecycle: the service's snapshots, replacing voters, reads like any journal.

fn snapshot_file(node: &RaftJournal, seq: u64) -> std::path::PathBuf {
    node.journal_dir()
        .join("snapshots")
        .join(format!("{seq:020}.snap"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_bounds_the_replay_after_a_restart() {
    use futures_util::StreamExt;
    let mut group = Group::start(fast()).await;
    let node = group.node(2).clone();
    assert_eq!(node.snapshot(0, b"empty").unwrap(), factlog::Head::EMPTY);
    assert_eq!(node.latest_snapshot().unwrap().unwrap().state(), b"empty");
    for batch in 0..5u8 {
        group
            .append_all((0..10).map(|i| Fact::new("k", vec![batch, i])))
            .await;
    }
    group.converged().await;

    let head = node.snapshot(40, b"fold to 40").unwrap();
    assert_eq!(head.seq, 40);
    assert_eq!(head.digest, node.record(40).unwrap().digest());
    assert!(matches!(
        node.snapshot(51, b"ahead"),
        Err(Error::OutOfRange { seq: 51, head: 50 })
    ));
    assert!(!snapshot_file(&node, 51).exists(), "nothing stored");
    drop(node);

    group.stop(2).await;
    group.restart(2).await;
    let node = group.node(2).clone();
    node.catch_up(WAIT).await.unwrap();
    let snapshot = node.latest_snapshot().unwrap().unwrap();
    assert_eq!((snapshot.seq(), snapshot.state()), (40, &b"fold to 40"[..]));
    let rest: Vec<u64> = node
        .follow(snapshot.seq())
        .take(10)
        .map(|r| r.unwrap().seq())
        .collect()
        .await;
    assert_eq!(rest, (41..=50).collect::<Vec<_>>());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_intact_snapshots_signed_by_the_group_load() {
    let key = SigningKey::from_bytes(&[7; 32]);
    let group = Group::start(fast().sign_with(key.clone())).await;
    for i in 0..5u8 {
        group.append(Fact::new("k", vec![i])).await;
    }
    group.converged().await;
    let node = group.node(1);
    node.snapshot(2, b"older").unwrap();
    node.snapshot(4, b"newer").unwrap();
    let path = snapshot_file(node, 4);
    let data = std::fs::read(&path).unwrap();
    let header_end = data.iter().position(|&b| b == b'\n').unwrap();
    let header = String::from_utf8(data[..header_end].to_vec()).unwrap();

    let mut altered = data.clone();
    *altered.last_mut().unwrap() ^= 1;
    let unsigned = format!("{}}}", &header[..header.find(",\"key\"").unwrap()]);
    let foreign = header.replace(
        &key.public_key().to_string(),
        &SigningKey::from_bytes(&[8; 32]).public_key().to_string(),
    );
    for bad in [
        altered,
        [unsigned.as_bytes(), &data[header_end..]].concat(),
        [foreign.as_bytes(), &data[header_end..]].concat(),
    ] {
        std::fs::write(&path, bad).unwrap();
        let loaded = node.latest_snapshot().unwrap().unwrap();
        assert_eq!((loaded.seq(), loaded.state()), (2, &b"older"[..]));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn storing_a_snapshot_does_not_stall_the_node() {
    let group = Group::start(fast()).await;
    group.append(Fact::new("k", b"x".to_vec())).await;
    group.converged().await;
    let leader = group.leader().await.id();
    let node = group
        .nodes
        .iter()
        .flatten()
        .find(|n| n.id() != leader)
        .unwrap()
        .clone();
    let big = vec![7u8; 64 << 20];
    let writer = {
        let node = node.clone();
        tokio::task::spawn_blocking(move || node.snapshot(1, &big))
    };
    for i in 0..5u8 {
        group.append(Fact::new("k", vec![i])).await;
    }
    let head = group.leader().await.head();
    while node.head() != head {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(writer.await.unwrap().unwrap().seq, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_stays_valid_across_a_snapshot_install() {
    let group = Group::start(fast().snapshot_every(3)).await;
    group.append(Fact::new("k", b"x".to_vec())).await;
    group.converged().await;
    let leader = group.leader().await.id();
    let lagging = (1..=3).find(|&id| id != leader).unwrap();
    group.node(lagging).snapshot(1, b"at 1").unwrap();
    let mut pinned = group.node(lagging).records_after(0).unwrap();
    group.network.isolate(lagging);
    for i in 0..12u8 {
        group.append(Fact::new("k", vec![i])).await;
    }
    group.network.heal(lagging);
    group.converged().await;
    assert_eq!(pinned.next().unwrap().unwrap().body(), b"x");
    assert!(pinned.next().is_none());
    let snapshot = group.node(lagging).latest_snapshot().unwrap().unwrap();
    assert_eq!((snapshot.seq(), snapshot.state()), (1, &b"at 1"[..]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dead_voter_is_replaced_by_a_fresh_node() {
    let mut group = Group::start(fast()).await;
    for i in 0..20u8 {
        group.append(Fact::new("k", vec![i])).await;
    }
    // Node 3's machine dies with its disk.
    group.stop(3).await;
    let fresh = group.open(4).await;
    group.nodes.push(Some(fresh));

    // Losing the voter can also start an election between lookup and
    // submission. Resubmit the same target only on a leadership refusal.
    let change = tokio::time::timeout(WAIT, async {
        loop {
            let result = group
                .leader()
                .await
                .set_voters([(1, "1"), (2, "2"), (4, "4")], WAIT)
                .await;
            if !matches!(result, Err(Error::NotLeader { .. })) {
                break result;
            }
            tokio::task::yield_now().await;
        }
    });
    let appends = async {
        let mut acked = Vec::new();
        for i in 0..20u8 {
            acked.push(group.append(Fact::new("during", vec![i])).await.seq);
        }
        acked
    };
    let (changed, acked) = tokio::join!(change, appends);
    changed.unwrap().unwrap();

    let journals = group.converged().await;
    assert!(all_equal(&journals), "1, 2 and 4 hold the same journal");
    let journal = Journal::open_read_only(group.node(4).journal_dir()).unwrap();
    assert!(acked.iter().all(|&seq| seq <= journal.len()));
    assert_eq!(journal.len(), 40);

    let leader = group.leader().await;
    assert_eq!(
        leader.status().voters.into_iter().collect::<Vec<_>>(),
        [1, 2, 4]
    );
    let deadline = std::time::Instant::now() + WAIT;
    while leader.status().spare() != Some(1) {
        assert!(std::time::Instant::now() < deadline, "no spare again");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    group.append(Fact::new("after", Vec::new())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn voter_changes_are_bounded_and_made_on_the_leader() {
    let group = Group::start(fast()).await;
    group.append(Fact::new("k", b"x".to_vec())).await;
    group.converged().await;
    let leader = group.leader().await.clone();
    let follower = group
        .nodes
        .iter()
        .flatten()
        .find(|n| n.id() != leader.id())
        .unwrap();
    let voters = |node: &RaftJournal| node.status().voters.into_iter().collect::<Vec<_>>();

    assert!(matches!(
        follower.set_voters([(1, "1"), (2, "2")], WAIT).await,
        Err(Error::NotLeader { leader: Some(l) }) if l == leader.id()
    ));
    assert!(matches!(
        leader.set_voters(Vec::<(u64, &str)>::new(), WAIT).await,
        Err(Error::Rejected(_))
    ));
    // Node 9 never answers.
    assert!(matches!(
        leader
            .set_voters(
                [(1, "1"), (2, "2"), (3, "3"), (9, "9")],
                Duration::from_secs(1)
            )
            .await,
        Err(Error::TimedOut)
    ));
    assert_eq!(voters(&leader), [1, 2, 3]);
    // The current set: nothing changes but the stray learner goes.
    leader
        .set_voters([(1, "1"), (2, "2"), (3, "3")], WAIT)
        .await
        .unwrap();
    assert_eq!(voters(&leader), [1, 2, 3]);
    group.append(Fact::new("k", b"still".to_vec())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leader_can_remove_itself() {
    let group = Group::start(fast()).await;
    group.append(Fact::new("k", b"x".to_vec())).await;
    let old = group.leader().await.clone();
    let rest: Vec<u64> = (1..=3).filter(|&id| id != old.id()).collect();
    old.set_voters(rest.iter().map(|&id| (id, id.to_string())), WAIT)
        .await
        .unwrap();

    let deadline = std::time::Instant::now() + WAIT;
    let new = loop {
        if let Some(node) = rest
            .iter()
            .map(|&id| group.node(id))
            .find(|n| n.is_leader())
        {
            break node.clone();
        }
        assert!(std::time::Instant::now() < deadline, "no new leader");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(!old.is_leader());
    let head = new.append(Fact::new("k", b"after".to_vec())).await.unwrap();
    assert_eq!(head.seq, 2);
    assert_eq!(new.status().voters.into_iter().collect::<Vec<_>>(), rest);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_reads_records_and_checks_heads_like_a_journal() {
    let group = Group::start(fast()).await;
    for i in 0..3u8 {
        group.append(Fact::new("k", vec![i])).await;
    }
    let published = group.leader().await.head();
    for i in 3..5u8 {
        group.append(Fact::new("k", vec![i])).await;
    }
    group.converged().await;
    for node in group.nodes.iter().flatten() {
        assert_eq!(node.record(3).unwrap().body(), [2]);
        assert!(matches!(
            node.record(6),
            Err(Error::OutOfRange { seq: 6, head: 5 })
        ));
        node.check(&published).unwrap();
        let mut changed = published;
        changed.digest = node.record(2).unwrap().digest();
        assert!(node.check(&changed).is_err());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_one_batch_extends_a_head() {
    let mut group = Group::start(fast()).await;
    let leader = group.leader().await;
    let empty = leader.head();
    let line = b"{ \"n\": 1.00 }\r\n";
    let (a, b) = tokio::join!(
        leader.append_if_head(empty, Fact::new("line", line.to_vec())),
        leader.append_if_head(empty, Fact::new("line", line.to_vec()))
    );
    let head = match (a, b) {
        (Ok(h), Err(Error::HeadChanged { actual }))
        | (Err(Error::HeadChanged { actual }), Ok(h)) => {
            assert_eq!(h, actual);
            h
        }
        pair => panic!("{pair:?}"),
    };
    assert_eq!(head.seq, 1);
    let wrong = factlog::Head {
        digest: empty.digest,
        ..head
    };
    let batch = || [Fact::new("k", vec![1]), Fact::new("k", vec![2])];
    assert!(
        matches!(leader.append_all_if_head(wrong, batch()).await, Err(Error::HeadChanged {actual}) if actual == head)
    );
    assert_eq!(
        leader.append_all_if_head(head, batch()).await.unwrap().seq,
        3
    );
    assert!(all_equal(&group.converged().await));
    // Replay both the winner and the rejected entries from the Raft log.
    let peer = leader.id() % 3 + 1;
    group.stop(peer).await;
    group.restart(peer).await;
    group.node(peer).catch_up(WAIT).await.unwrap();
    assert!(all_equal(&group.converged().await));
    for node in group.nodes.iter().flatten() {
        assert_eq!(node.record(1).unwrap().body(), line);
        assert_eq!(node.head().seq, 3);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leadership_confirmation_and_loss_follow_quorum() {
    let group = Group::start(fast()).await;
    let leader = group.leader().await;
    let term = leader.confirm_leadership(WAIT).await.unwrap();
    assert_eq!(term, leader.status().term);
    let other = group.node(leader.id() % 3 + 1);
    assert!(matches!(
        other.confirm_leadership(WAIT).await,
        Err(Error::NotLeader { .. })
    ));
    tokio::time::timeout(Duration::from_secs(1), leader.leadership_lost(term - 1))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), leader.leadership_lost(term))
            .await
            .is_err()
    );
    group.network.isolate(leader.id());
    let (confirmation, loss) = tokio::join!(
        leader.confirm_leadership(Duration::from_secs(1)),
        tokio::time::timeout(Duration::from_secs(3), leader.leadership_lost(term))
    );
    assert!(confirmation.is_err());
    loss.unwrap();
    assert!(!leader.is_leader());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_single_voter_signals_loss_on_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let network = LocalNetwork::new();
    let node = fast()
        .open(1, dir.path(), network.transport(1))
        .await
        .unwrap();
    network.add(&node);
    node.initialize([(1, "1")]).await.unwrap();
    node.wait_for_leader(WAIT).await.unwrap();
    let term = node.confirm_leadership(WAIT).await.unwrap();
    assert!(node.is_leader());
    let (closed, lost) = tokio::join!(
        node.shutdown(),
        tokio::time::timeout(Duration::from_secs(3), node.leadership_lost(term))
    );
    closed.unwrap();
    lost.unwrap();
    assert!(!node.is_leader());
}

#[test]
fn competing_process_is_locked() {
    let Some(dir) = std::env::var_os("FACTLOG_TEST_BUSY_NODE") else {
        return;
    };
    let dir = Path::new(&dir);
    assert!(matches!(
        Journal::open(dir.join("journal")),
        Err(Error::Locked(_))
    ));
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            assert!(matches!(
                RaftJournal::open(1, dir, LocalNetwork::new().transport(1)).await,
                Err(Error::Locked(_))
            ));
        });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_recovery_never_touches_a_live_node() {
    for every in [1, 1000] {
        let dir = tempfile::tempdir().unwrap();
        let net = LocalNetwork::new();
        let node = fast()
            .snapshot_every(every)
            .open(1, dir.path(), net.transport(1))
            .await
            .unwrap();
        net.add(&node);
        node.initialize([(1, "1")]).await.unwrap();
        node.wait_for_leader(WAIT).await.unwrap();
        let head = node.append(Fact::new("one", vec![1])).await.unwrap();
        let sentinel = dir.path().join("raft/.tmp-sentinel");
        std::fs::write(&sentinel, b"active").unwrap();
        let before = journal_bytes(&node.journal_dir());
        assert_ne!(before, b"");
        assert!(matches!(
            fast().open(1, dir.path(), net.transport(1)).await,
            Err(Error::Locked(_))
        ));
        assert_eq!(journal_bytes(&node.journal_dir()), before);
        assert!(sentinel.exists());
        assert!(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "competing_process_is_locked"])
                .env("FACTLOG_TEST_BUSY_NODE", dir.path())
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(journal_bytes(&node.journal_dir()), before);
        assert!(sentinel.exists());
        node.append_if_head(head, Fact::new("two", vec![2]))
            .await
            .unwrap();
        node.shutdown().await.unwrap();
        drop(node);
        let reopened = fast().open(1, dir.path(), net.transport(1)).await.unwrap();
        reopened.check(&head).unwrap();
        assert_eq!(reopened.head().seq, 2);
        reopened.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn settlement_requires_the_same_delivery_and_commits_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut other = Journal::create(dir.path()).unwrap();
    other.append(Fact::new("k", vec![1]).owe("dest")).unwrap();
    let mut group = Group::start(fast()).await;
    let head = group.append(Fact::new("k", vec![2]).owe("dest")).await;
    let leader = group.leader().await;
    for outcome in [Outcome::Delivered, Outcome::Abandoned] {
        assert!(matches!(
            leader.settle(&other.owed()[0], outcome).await,
            Err(Error::NotOwed { .. })
        ));
        assert_eq!(leader.head(), head);
    }
    group.converged().await;
    let peer = leader.id() % 3 + 1;
    let delivery = group.node(peer).owed().unwrap().remove(0);
    let (a, b) = tokio::join!(
        leader.settle(&delivery, Outcome::Delivered),
        leader.settle(&delivery, Outcome::Abandoned)
    );
    assert_ne!(a.is_ok(), b.is_ok());
    group.converged().await;
    group.stop(peer).await;
    group.restart(peer).await;
    assert_eq!(group.node(peer).catch_up(WAIT).await.unwrap().seq, 2);
    assert_eq!(group.node(peer).owed().unwrap().len(), 0);
}

#[tokio::test]
async fn invalid_options_do_not_start_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let options = fast().timing(
        Duration::from_secs(2),
        (Duration::from_secs(1), Duration::from_secs(1)),
    );
    assert!(
        options
            .open(1, dir.path(), LocalNetwork::new().transport(1))
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "local timing trial, run in release mode"]
async fn replay_under_load() {
    use futures_util::StreamExt;
    use std::time::Instant;

    let dir = tempfile::tempdir().unwrap();
    let network = LocalNetwork::new();
    let node = fast()
        .open(1, dir.path(), network.transport(1))
        .await
        .unwrap();
    network.add(&node);
    node.initialize([(1, "1")]).await.unwrap();
    node.wait_for_leader(WAIT).await.unwrap();
    for _ in 0..16 {
        node.append_all((0..16).map(|_| Fact::new("k", vec![42; 256 * 1024])))
            .await
            .unwrap();
    }
    let mut samples = Vec::new();
    for _ in 0..5 {
        let start = Instant::now();
        let mut reader = std::pin::pin!(node.follow(0));
        assert_eq!(reader.next().await.unwrap().unwrap().seq(), 1);
        let first = start.elapsed();
        for seq in 2..=256 {
            assert_eq!(reader.next().await.unwrap().unwrap().seq(), seq);
        }
        samples.push((first, start.elapsed()));
    }
    samples.sort();
    eprintln!("64 MiB replay, (first record, elapsed) {samples:?}");

    // Keep the first 64 MiB identical across passes, regardless of writer speed.
    let (ready, start) = tokio::sync::oneshot::channel();
    let live = node.clone();
    let reader = tokio::task::spawn_blocking(move || {
        let mut elapsed = Vec::new();
        ready.send(()).unwrap();
        for _ in 0..20 {
            let began = Instant::now();
            let mut pass = live.records_after(0).unwrap();
            for seq in 1..=256 {
                assert_eq!(pass.next().unwrap().unwrap().seq(), seq);
            }
            elapsed.push(began.elapsed());
        }
        elapsed
    });
    start.await.unwrap();
    let mut writes = Vec::new();
    while !reader.is_finished() {
        let began = Instant::now();
        node.append(Fact::new("live", vec![42])).await.unwrap();
        writes.push(began.elapsed());
    }
    let mut elapsed = reader.await.unwrap();
    elapsed.sort();
    writes.sort();
    assert!(
        !writes.is_empty(),
        "expected concurrent appends during replay"
    );
    let percentile = |p: usize| writes[(writes.len() * p).div_ceil(100) - 1];
    eprintln!(
        "20 x 64 MiB under load, median pass {:?}, {} appends, p50 {:?}, p95 {:?}, p99 {:?}",
        elapsed[elapsed.len() / 2],
        writes.len(),
        percentile(50),
        percentile(95),
        percentile(99)
    );
    node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn follow_yields_the_good_prefix_before_a_later_error() {
    use futures_util::StreamExt;
    let group = Group::start(fast()).await;
    group
        .append_all([Fact::new("one", vec![1]), Fact::new("two", vec![2])])
        .await;
    let node = group.leader().await;
    let dir = node.journal_dir();
    let mut bytes = journal_bytes(&dir);
    bytes.pop();
    std::fs::write(dir.join("journal.jsonl"), bytes).unwrap();
    let mut records = std::pin::pin!(node.follow(0));
    assert_eq!(records.next().await.unwrap().unwrap().seq(), 1);
    assert!(matches!(
        records.next().await,
        Some(Err(Error::Broken { seq: 2, .. }))
    ));
    assert!(records.next().await.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_has_a_fixed_end_and_resumes_without_a_gap() {
    use futures_util::StreamExt;
    let group = Group::start(fast()).await;
    let head = group
        .append_all((0..257u32).map(|i| Fact::new("k", i.to_le_bytes().to_vec())))
        .await;
    let node = group.leader().await;
    let pass = node.records_after(0).unwrap();
    assert_eq!(pass.head(), head);
    let mut empty = node.records_after(head.seq).unwrap();
    assert!(matches!(
        node.records_after(u64::MAX),
        Err(Error::OutOfRange { .. })
    ));
    let next = node
        .append_if_head(head, Fact::new("after", vec![42]))
        .await
        .unwrap();
    assert!(empty.next().is_none());
    let seqs: Vec<_> = pass.map(|r| r.unwrap().seq()).collect();
    assert_eq!(seqs, (1..=head.seq).collect::<Vec<_>>());
    assert_eq!(node.records_after(head.seq).unwrap().count(), 1);
    let mut follow = std::pin::pin!(node.follow(head.seq));
    assert_eq!(follow.next().await.unwrap().unwrap().digest(), next.digest);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_stops_once_at_changed_bytes() {
    let group = Group::start(fast()).await;
    group
        .append_all((0..3).map(|i| Fact::new("k", vec![i])))
        .await;
    let node = group.leader().await;
    let path = node.journal_dir().join("journal.jsonl");
    let bytes = std::fs::read(&path).unwrap();
    let starts: Vec<_> = std::iter::once(0)
        .chain(
            bytes
                .iter()
                .enumerate()
                .filter_map(|(i, b)| (*b == b'\n').then_some(i + 1)),
        )
        .collect();
    for (after, index) in [(0, 1), (0, 2), (2, 1)] {
        let mut changed = bytes.clone();
        changed[starts[index]] = b'!';
        std::fs::write(&path, changed).unwrap();
        let err = node
            .records_after(after)
            .and_then(Iterator::collect::<Result<Vec<_>, _>>);
        assert!(matches!(err, Err(Error::Broken { seq, .. }) if seq == index as u64 + 1));
        std::fs::write(&path, &bytes).unwrap();
    }
    let mut replay = node.records_after(0).unwrap();
    std::fs::write(&path, &bytes[..starts[2]]).unwrap();
    assert_eq!(replay.next().unwrap().unwrap().seq(), 1);
    assert_eq!(replay.next().unwrap().unwrap().seq(), 2);
    assert!(matches!(
        replay.next(),
        Some(Err(Error::Broken { seq: 3, .. }))
    ));
    assert!(replay.next().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paused_signed_replay_allows_writes_and_survives_shutdown() {
    let group = Group::start(fast().sign_with(SigningKey::from_bytes(&[19; 32]))).await;
    let head = group.append(Fact::new("one", vec![1]).owe("out")).await;
    let node = group.leader().await;
    let mut reader = node.records_after(0).unwrap();
    assert_eq!(reader.next().unwrap().unwrap().seq(), 1);
    node.append(Fact::new("later", vec![])).await.unwrap();
    node.shutdown().await.unwrap();
    assert_eq!(reader.next().unwrap().unwrap().digest(), head.digest);
    assert!(reader.next().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn follow_waits_beyond_the_tip_and_drains_on_shutdown() {
    use futures_util::{FutureExt, StreamExt};
    let group = Group::start(fast()).await;
    let node = group.leader().await;
    let mut reader = std::pin::pin!(node.follow(1));
    assert!(reader.next().now_or_never().is_none());
    let head = node
        .append_all([Fact::new("one", vec![]), Fact::new("two", vec![])])
        .await
        .unwrap();
    node.shutdown().await.unwrap();
    assert_eq!(reader.next().await.unwrap().unwrap().digest(), head.digest);
    assert!(reader.next().await.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn raft_preserves_raw_json_spelling() {
    let group = Group::start(fast()).await;
    let value = r#"{ "n": -0.00e+2 }"#;
    group.append(Fact::raw_json("k", value).unwrap()).await;
    assert!(all_equal(&group.converged().await));
    for node in group.nodes.iter().flatten() {
        let record = node.record(1).unwrap();
        assert!(record.is_json());
        assert_eq!(record.body(), value.as_bytes());
    }
}

/// A network that loses some of the messages to one node.
#[derive(Clone)]
struct Lossy {
    inner: factlog::raft::LocalTransport,
    /// Every how many snapshot messages one, or its answer, is lost; 0 loses none.
    every: u64,
    sent: Arc<std::sync::atomic::AtomicU64>,
    longest: Arc<std::sync::atomic::AtomicUsize>,
}

impl Lossy {
    fn new(inner: factlog::raft::LocalTransport, every: u64) -> Self {
        Self {
            inner,
            every,
            sent: Arc::default(),
            longest: Arc::default(),
        }
    }
}

impl factlog::raft::Transport for Lossy {
    async fn send(&self, to: u64, address: &str, message: Vec<u8>) -> std::io::Result<Vec<u8>> {
        use std::sync::atomic::Ordering::Relaxed;
        assert!(message.len() <= factlog::raft::MAX_MESSAGE_BYTES);
        let mut lost = 0;
        if message.starts_with(b"{\"Snapshot\"") {
            self.longest.fetch_max(message.len(), Relaxed);
            let sent = self.sent.fetch_add(1, Relaxed);
            lost = sent.checked_rem(2 * self.every).map_or(0, |n| n + 1);
        }
        if lost == self.every && self.every > 0 {
            return Err(std::io::Error::other("lost message"));
        }
        let answer = self.inner.send(to, address, message).await?;
        if lost == 2 * self.every && self.every > 0 {
            return Err(std::io::Error::other("lost answer"));
        }
        Ok(answer)
    }
}

/// One voter holding `records` of `size` bytes, its log purged, and a transport.
async fn solo(
    dir: &Path,
    network: &LocalNetwork,
    transport: Lossy,
    records: usize,
    size: usize,
) -> Arc<RaftJournal> {
    let node = fast()
        .snapshot_every(2)
        .append_timeout(WAIT)
        .open(1, dir.join("1"), transport)
        .await
        .unwrap();
    network.add(&node);
    node.initialize([(1, "1")]).await.unwrap();
    node.wait_for_leader(WAIT).await.unwrap();
    for i in 0..records {
        node.append(Fact::new("k", vec![u8::try_from(i % 251).unwrap(); size]))
            .await
            .unwrap();
    }
    node
}

/// The snapshot of a long journal arrives in bounded messages although some get lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_journal_is_received_in_bounded_messages() {
    let dir = tempfile::tempdir().unwrap();
    let network = LocalNetwork::new();
    let lossy = Lossy::new(network.transport(1), 3);
    let (sent, longest) = (lossy.sent.clone(), lossy.longest.clone());
    let node = solo(dir.path(), &network, lossy, 12, 2 << 20).await;
    let fresh = fast()
        .open(2, dir.path().join("2"), network.transport(2))
        .await
        .unwrap();
    network.add(&fresh);
    node.set_voters([(1, "1"), (2, "2")], WAIT).await.unwrap();
    assert_eq!(fresh.catch_up(WAIT).await.unwrap(), node.head());
    assert_eq!(
        journal_bytes(&fresh.journal_dir()),
        journal_bytes(&node.journal_dir())
    );
    assert!(node.size_bytes().unwrap() > 30 << 20);
    let relaxed = std::sync::atomic::Ordering::Relaxed;
    assert!(sent.load(relaxed) > 8);
    assert!(longest.load(relaxed) < 5 << 20);
    // Nothing of the transfer is left.
    let leftovers = std::fs::read_dir(fresh.journal_dir())
        .unwrap()
        .filter(|f| {
            let name = f.as_ref().unwrap().file_name();
            name.to_string_lossy().starts_with(".tmp-")
        })
        .count();
    assert_eq!(leftovers, 0);
    fresh.shutdown().await.unwrap();
    node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "writes 3 GiB twice, run in release mode"]
async fn recover_a_very_long_journal() {
    let dir = tempfile::tempdir().unwrap();
    let network = LocalNetwork::new();
    let transport = Lossy::new(network.transport(1), 0);
    let longest = transport.longest.clone();
    let node = solo(dir.path(), &network, transport, 288, 8 << 20).await;
    let fresh = fast()
        .open(2, dir.path().join("2"), network.transport(2))
        .await
        .unwrap();
    network.add(&fresh);
    let start = std::time::Instant::now();
    let patience = Duration::from_secs(120);
    node.set_voters([(1, "1"), (2, "2")], patience)
        .await
        .unwrap();
    assert_eq!(fresh.catch_up(patience).await.unwrap(), node.head());
    let bytes = node.size_bytes().unwrap();
    assert!(bytes > 3 << 30);
    assert_eq!(fresh.size_bytes().unwrap(), bytes);
    eprintln!(
        "{bytes} bytes recovered in {:?}, longest message {} bytes",
        start.elapsed(),
        longest.load(std::sync::atomic::Ordering::Relaxed)
    );
    fresh.shutdown().await.unwrap();
    node.shutdown().await.unwrap();
}

/// A backlog longer than one message reaches a returning voter in several.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backlog_beyond_one_message_is_split() {
    let group = Group::start(fast().append_timeout(WAIT)).await;
    let leader = group.leader().await.id();
    let lagging = (1..=3).find(|&id| id != leader).unwrap();
    group.network.isolate(lagging);
    for i in 0..7u8 {
        group.append(Fact::new("k", vec![i; 7 << 20])).await;
    }
    group.network.heal(lagging);
    assert!(all_equal(&group.converged().await));
    let status = group.node(lagging).status();
    assert_eq!(status.snapshot, None, "the log sufficed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_must_fit_in_one_message() {
    // A loaded debug build encodes 16 MiB slower than the default lease allows a leader.
    let election = (Duration::from_secs(3), Duration::from_secs(6));
    let options = RaftJournal::options()
        .timing(Duration::from_millis(200), election)
        .append_timeout(WAIT);
    let group = Group::start(options).await;
    let leader = group.leader().await;
    let head = leader.append(Fact::new("k", vec![])).await.unwrap();
    let batch = |n: usize| (0..n).map(|_| Fact::new("k", vec![1; 8 << 20]));
    assert!(matches!(
        leader.append_all(batch(3)).await,
        Err(Error::TooLarge { .. })
    ));
    assert_eq!(leader.head(), head);
    let head = leader.append_all(batch(2)).await.unwrap();
    assert_eq!(head.seq, 3);
    group.converged().await;
}

/// A voter cut off for many election timeouts returns without raising the term.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_returning_voter_does_not_disturb_the_leader() {
    let group = Group::start(fast()).await;
    group.append(Fact::new("k", vec![1])).await;
    group.converged().await;
    let leader = group.leader().await;
    let term = leader.status().term;
    let away = (1..=3).find(|&id| id != leader.id()).unwrap();
    group.network.isolate(away);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(group.node(away).status().term, term, "it asked first");
    group.network.heal(away);
    group.append(Fact::new("k", vec![2])).await;
    group.converged().await;
    assert_eq!(group.leader().await.status().term, term);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prune_drops_the_same_records_on_every_node() {
    use futures_util::StreamExt;
    let mut group = Group::start(
        fast()
            .snapshot_every(5)
            .sign_with(SigningKey::from_bytes(&[5; 32])),
    )
    .await;
    group.append(Fact::new("k", vec![0]).owe("out")).await;
    for i in 1..8u8 {
        group.append(Fact::new("k", vec![i])).await;
    }
    let published = group.append(Fact::new("k", vec![9])).await;
    group.converged().await;
    let leader = group.leader().await.clone();
    let refused = |r: Result<factlog::Head, Error>| r.unwrap_err();
    assert!(matches!(
        refused(leader.prune(4, b"").await),
        Error::Owing { seq: 1 }
    ));
    assert!(matches!(
        refused(leader.prune(99, b"").await),
        Error::OutOfRange { .. }
    ));
    let big = vec![0; factlog::MAX_BODY_BYTES + 1];
    assert!(matches!(
        refused(leader.prune(4, &big).await),
        Error::TooLarge { .. }
    ));
    let owed = leader.owed().unwrap();
    leader.settle(&owed[0], Outcome::Delivered).await.unwrap();

    let follower = (1..=3).find(|&id| id != leader.id()).unwrap();
    let away = (1..=3).rfind(|&id| id != leader.id()).unwrap();
    assert_ne!(follower, away);
    assert!(group.node(follower).prune(4, b"").await.is_err());
    // One voter misses the prune and all the log up to it.
    group.converged().await;
    group.stop(away).await;
    let behind = journal_bytes(&group.dir.path().join(away.to_string()).join("journal"));
    let before = leader.size_bytes().unwrap();
    let head = leader.prune(16, b"folded to 16").await.unwrap();
    assert_eq!(leader.prune(16, b"folded to 16").await.unwrap(), head);
    assert!(matches!(
        refused(leader.prune(15, b"").await),
        Error::Pruned { seq: 16 }
    ));
    assert!(leader.size_bytes().unwrap() < before);
    let journals = group.converged().await;
    assert!(all_equal(&journals));
    assert!(journals[0].starts_with(b"{\"v\":1,\"base\":16,"));
    for i in 0..8u8 {
        group.append(Fact::new("k", vec![i])).await;
    }

    group.restart(away).await;
    let journals = group.converged().await;
    assert!(all_equal(&journals));
    assert_ne!(journals[0][..64], behind[..64]);
    for node in group.nodes.iter().flatten() {
        assert_eq!(node.pruned().unwrap().seq, 16);
        let snapshot = node.latest_snapshot().unwrap().unwrap();
        assert_eq!(
            (snapshot.seq(), snapshot.state()),
            (16, &b"folded to 16"[..])
        );
        node.check(&published).unwrap();
        assert!(matches!(node.record(16), Err(Error::Pruned { seq: 16 })));
        assert_eq!(node.record(17).unwrap().body(), &[9]);
        let mut late = std::pin::pin!(node.follow(3));
        assert!(matches!(
            late.next().await,
            Some(Err(Error::Pruned { seq: 16 }))
        ));
        assert!(late.next().await.is_none());
        let mut on = std::pin::pin!(node.follow(16));
        assert_eq!(on.next().await.unwrap().unwrap().seq(), 17);
    }

    // A fresh voter gets the pruned journal, and a restart keeps it.
    let fresh = group.open(4).await;
    let leader = group.leader().await;
    leader
        .set_voters([(1, "1"), (2, "2"), (3, "3"), (4, "4")], WAIT)
        .await
        .unwrap();
    let head = group.append(Fact::new("k", vec![])).await;
    assert_eq!(fresh.catch_up(WAIT).await.unwrap(), head);
    assert_eq!(
        journal_bytes(&fresh.journal_dir()),
        group.converged().await[0]
    );
    drop(fresh);
    group.stop(follower).await;
    group.restart(follower).await;
    assert_eq!(group.node(follower).pruned().unwrap().seq, 16);
    assert!(all_equal(&group.converged().await));
}
