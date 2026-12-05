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
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_isolated_node_catches_up_by_snapshot() {
    let group = Group::start(fast().snapshot_every(3)).await;
    let leader = group.leader().await.id();
    let lagging = (1..=3).find(|&id| id != leader).unwrap();
    group.network.isolate(lagging);
    for i in 0..12u8 {
        group.append(Fact::new("k", vec![i])).await;
    }
    group.network.heal(lagging);
    let journals = group.converged().await;
    assert!(all_equal(&journals));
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
    assert_eq!(follower.records_after(head.seq - 2).unwrap().len(), 2);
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
    group.network.isolate(lagging);
    for i in 0..12u8 {
        group.append(Fact::new("k", vec![i])).await;
    }
    group.network.heal(lagging);
    group.converged().await;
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

    let change = async {
        group
            .leader()
            .await
            .set_voters([(1, "1"), (2, "2"), (4, "4")], WAIT)
            .await
    };
    let appends = async {
        let mut acked = Vec::new();
        for i in 0..20u8 {
            acked.push(group.append(Fact::new("during", vec![i])).await.seq);
        }
        acked
    };
    let (changed, acked) = tokio::join!(change, appends);
    changed.unwrap();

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
