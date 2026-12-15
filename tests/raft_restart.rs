//! Restart a stopped v0.4.1 group from immutable copies of its signed data.
//! All three voters had identical files, including a snapshot at index 2
//! and a committed settlement at index 3. Only one copy is checked in.

use std::{fs, path::Path, time::Duration};

use factlog::{
    Head, Outcome, SigningKey, Verifier,
    raft::{LocalNetwork, RaftJournal},
};
use serde_json::{Value, json};

const WAIT: Duration = Duration::from_secs(20);
const JOURNAL: &str = "journal/journal.jsonl";
const ORIGINAL: &[u8] = include_bytes!("fixtures/raft-0.4.1/journal.jsonl");
const HEAD: &str = "4:84271baf1472949e6980f350da57fde96837288929d923a0686a1c189ba1fdb7";
const RECEIPT: &str = "e70ba0d2c1cb9778d7c851d742a4f577d2de15a6aced621921b459abd75aeb3e";

fn restore(dir: &Path) {
    fs::create_dir_all(dir.join("journal")).unwrap();
    fs::create_dir_all(dir.join("raft")).unwrap();
    fs::write(dir.join(JOURNAL), ORIGINAL).unwrap();
    for file in [
        "committed.json",
        "log.jsonl",
        "purged.json",
        "snapshot.json",
        "vote.json",
    ] {
        fs::copy(
            Path::new("tests/fixtures/raft-0.4.1").join(file),
            dir.join("raft").join(file),
        )
        .unwrap();
    }
}

fn options() -> factlog::raft::RaftOptions {
    RaftJournal::options().sign_with(SigningKey::from_bytes(&[37; 32]))
}

async fn refused(dir: &Path) {
    let result = options()
        .open(1, dir, LocalNetwork::new().transport(1))
        .await;
    assert!(
        fs::read(dir.join(JOURNAL)).unwrap() == ORIGINAL,
        "refusal changed the journal"
    );
    assert!(
        matches!(result, Err(factlog::Error::Io { .. })),
        "expected a storage error"
    );
}

#[tokio::test]
async fn purged_history_requires_a_covering_snapshot() {
    for index in [None, Some(1), Some(2)] {
        let dir = tempfile::tempdir().unwrap();
        restore(dir.path());
        let path = dir.path().join("raft/snapshot.json");
        if let Some(index) = index {
            let mut snapshot: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            snapshot["last_log_id"]["index"] = json!(index);
            snapshot["last_log_id"]["leader_id"]["term"] = json!(2);
            fs::write(path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
        } else {
            fs::remove_file(path).unwrap();
        }
        refused(dir.path()).await;
    }
}

#[tokio::test]
async fn incomplete_voter_copies_are_not_initialized_as_new_nodes() {
    for name in ["log.jsonl", "vote.json", "purged.json"] {
        let dir = tempfile::tempdir().unwrap();
        restore(dir.path());
        let path = dir.path().join("raft").join(name);
        fs::remove_file(&path).unwrap();
        refused(dir.path()).await;
        assert!(!path.exists());
    }
}

#[tokio::test]
async fn exhausted_recovery_indexes_are_refused() {
    for name in ["purged.json", "snapshot.json"] {
        let dir = tempfile::tempdir().unwrap();
        restore(dir.path());
        let path = dir.path().join("raft").join(name);
        let value = fs::read_to_string(&path).unwrap();
        fs::write(
            path,
            value.replace("\"index\":2", &format!("\"index\":{}", u64::MAX)),
        )
        .unwrap();
        refused(dir.path()).await;
    }
}

#[tokio::test]
async fn retained_log_must_be_consecutive() {
    let line = include_str!("fixtures/raft-0.4.1/log.jsonl");
    for log in [
        line.repeat(2),
        line.replace("\"index\":3", "\"index\":4"),
        line.replace("\"index\":3", &format!("\"index\":{}", u64::MAX)),
    ] {
        let dir = tempfile::tempdir().unwrap();
        restore(dir.path());
        let path = dir.path().join("raft/log.jsonl");
        fs::write(&path, &log).unwrap();
        refused(dir.path()).await;
        assert_eq!(fs::read_to_string(path).unwrap(), log);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_upgrade_preserves_the_pending_delivery() {
    let temp = tempfile::tempdir().unwrap();
    let network = LocalNetwork::new();
    let mut nodes = Vec::new();
    let head: Head = HEAD.parse().unwrap();
    for id in 1..=3 {
        let dir = temp.path().join(id.to_string());
        restore(&dir);
        if id == 3 {
            // Purge marker published before log replacement, plus a torn final write.
            let path = dir.join("raft/log.jsonl");
            let log = fs::read_to_string(&path).unwrap();
            let purged = log.replace("\"index\":3", "\"index\":2");
            fs::write(path, format!("{purged}{log}{{")).unwrap();
        }
        let node = options()
            .open(id, &dir, network.transport(id))
            .await
            .unwrap();
        network.add(&node);
        nodes.push(node);
    }
    for node in &nodes {
        assert_eq!(node.catch_up(WAIT).await.unwrap(), head);
        assert_eq!(node.record(1).unwrap().body(), b"{\"x\":1}\n");
        assert_eq!(
            fs::read(node.journal_dir().join("journal.jsonl")).unwrap(),
            ORIGINAL
        );
        let pending = node.owed().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id().to_string(), RECEIPT);
    }
    let id = nodes[0].wait_for_leader(WAIT).await.unwrap();
    let leader = nodes.iter().find(|node| node.id() == id).unwrap();
    let end = leader
        .settle(&leader.owed().unwrap()[0], Outcome::Delivered)
        .await
        .unwrap();
    assert_eq!(end.seq, 6);
    let bytes = fs::read(leader.journal_dir().join("journal.jsonl")).unwrap();
    assert!(bytes.starts_with(ORIGINAL));
    let check = Verifier::new()
        .trust(SigningKey::from_bytes(&[37; 32]).public_key())
        .strict()
        .verify(bytes.as_slice())
        .unwrap();
    assert_eq!(check.head, end);
    for node in &nodes {
        assert_eq!(node.catch_up(WAIT).await.unwrap(), end);
        assert_eq!(node.owed().unwrap().len(), 0);
        assert_eq!(
            fs::read(node.journal_dir().join("journal.jsonl")).unwrap(),
            bytes
        );
    }
    for node in nodes {
        node.shutdown().await.unwrap();
    }
}
