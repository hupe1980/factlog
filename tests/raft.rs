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
                if node.is_leader().await {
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

    /// Waits until every running node has applied the same head, and returns the journals.
    async fn converged(&self) -> Vec<Vec<u8>> {
        for _ in 0..400 {
            let heads: Vec<_> = self
                .nodes
                .iter()
                .flatten()
                .map(|n| n.head().unwrap())
                .collect();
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
