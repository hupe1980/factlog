//! Restarting a node from storage that is damaged, incomplete or half written: it recovers
//! what a crash can leave and refuses the rest without touching the journal.

use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use factlog::{
    Error, Fact, Outcome, SigningKey,
    raft::{LocalNetwork, RaftJournal},
};
use serde_json::{Value, json};

const WAIT: Duration = Duration::from_secs(20);

struct Stopped {
    dir: tempfile::TempDir,
    journal: Vec<u8>,
}

fn options() -> factlog::raft::RaftOptions {
    RaftJournal::options()
        .sign_with(SigningKey::from_bytes(&[37; 32]))
        .snapshot_every(4)
}

impl Stopped {
    /// A signed voter that purged its log, kept at least one entry after, and stopped.
    async fn new() -> Stopped {
        let dir = tempfile::tempdir().unwrap();
        let network = LocalNetwork::new();
        let node = options()
            .open(1, dir.path(), network.transport(1))
            .await
            .unwrap();
        node.initialize([(1, "1")]).await.unwrap();
        node.wait_for_leader(WAIT).await.unwrap();
        let mut owing = Fact::new("one", b"{\"x\":1}\n".to_vec()).owe("out");
        while node.status().purged.is_none() {
            node.append(owing).await.unwrap();
            owing = Fact::new("more", vec![]);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        node.append(owing).await.unwrap();
        node.shutdown().await.unwrap();
        let journal = fs::read(node.journal_dir().join("journal.jsonl")).unwrap();
        let stopped = Stopped { dir, journal };
        assert_ne!(stopped.log().len(), 0);
        stopped
    }

    fn raft(&self, name: &str) -> PathBuf {
        self.dir.path().join("raft").join(name)
    }

    fn json(&self, name: &str) -> Value {
        serde_json::from_slice(&fs::read(self.raft(name)).unwrap()).unwrap()
    }

    /// The entries of the Raft log.
    fn log(&self) -> Vec<Value> {
        fs::read_to_string(self.raft("log.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    async fn refused(&self) {
        let result = options()
            .open(1, self.dir.path(), LocalNetwork::new().transport(1))
            .await;
        assert_eq!(
            live(self.dir.path()),
            self.journal,
            "refusal changed the journal"
        );
        assert!(matches!(result, Err(Error::Io { .. })), "{result:?}");
    }
}

fn live(dir: &Path) -> Vec<u8> {
    fs::read(dir.join("journal/journal.jsonl")).unwrap()
}

fn lines(entries: &[Value]) -> String {
    entries
        .iter()
        .fold(String::new(), |log, entry| log + &entry.to_string() + "\n")
}

#[tokio::test]
async fn purged_history_requires_a_covering_snapshot() {
    let node = Stopped::new().await;
    let good = node.json("snapshot.json");
    let purged = node.json("purged.json")["index"].as_u64().unwrap();
    fs::remove_file(node.raft("snapshot.json")).unwrap();
    node.refused().await;
    // Before the purge point, and at it by another leader.
    for (index, term) in [(purged - 1, 1), (purged, 99)] {
        let mut snapshot = good.clone();
        snapshot["last_log_id"]["index"] = json!(index);
        snapshot["last_log_id"]["leader_id"]["term"] = json!(term);
        fs::write(node.raft("snapshot.json"), snapshot.to_string()).unwrap();
        node.refused().await;
    }
}

#[tokio::test]
async fn incomplete_voter_copies_are_not_initialized_as_new_nodes() {
    let node = Stopped::new().await;
    for name in ["log.jsonl", "vote.json", "purged.json"] {
        let kept = fs::read(node.raft(name)).unwrap();
        fs::remove_file(node.raft(name)).unwrap();
        node.refused().await;
        assert!(!node.raft(name).exists());
        fs::write(node.raft(name), kept).unwrap();
    }
}

#[tokio::test]
async fn exhausted_recovery_indexes_are_refused() {
    let node = Stopped::new().await;
    for name in ["purged.json", "snapshot.json"] {
        let good = node.json(name);
        let mut bad = good.clone();
        let id = if name == "purged.json" {
            &mut bad
        } else {
            &mut bad["last_log_id"]
        };
        id["index"] = json!(u64::MAX);
        fs::write(node.raft(name), bad.to_string()).unwrap();
        node.refused().await;
        fs::write(node.raft(name), good.to_string()).unwrap();
    }
}

#[tokio::test]
async fn retained_log_must_be_consecutive() {
    let node = Stopped::new().await;
    let good = node.log();
    let first = good[0]["log_id"]["index"].as_u64().unwrap();
    let moved = |index: u64| {
        let mut entries = good.clone();
        entries[0]["log_id"]["index"] = json!(index);
        lines(&entries)
    };
    for log in [lines(&good).repeat(2), moved(first + 1), moved(u64::MAX)] {
        fs::write(node.raft("log.jsonl"), &log).unwrap();
        node.refused().await;
        assert_eq!(fs::read_to_string(node.raft("log.jsonl")).unwrap(), log);
    }
}

#[tokio::test]
async fn a_crash_between_purge_and_rewrite_recovers() {
    let node = Stopped::new().await;
    // The purge marker is durable, the log still starts before it and ends torn.
    let good = node.log();
    let mut obsolete = good[0].clone();
    obsolete["log_id"]["index"] = node.json("purged.json")["index"].clone();
    let log = format!("{obsolete}\n{}{{\"log", lines(&good));
    fs::write(node.raft("log.jsonl"), log).unwrap();

    let network = LocalNetwork::new();
    let restarted = options()
        .open(1, node.dir.path(), network.transport(1))
        .await
        .unwrap();
    restarted.catch_up(WAIT).await.unwrap();
    assert_eq!(live(node.dir.path()), node.journal);
    assert_eq!(restarted.record(1).unwrap().body(), b"{\"x\":1}\n");
    let owed = restarted.owed().unwrap();
    assert_eq!(owed.len(), 1);
    restarted
        .settle(&owed[0], Outcome::Delivered)
        .await
        .unwrap();
    assert!(live(node.dir.path()).starts_with(&node.journal));
    restarted.shutdown().await.unwrap();
}
