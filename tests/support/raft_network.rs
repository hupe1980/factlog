//! Test-only entry points for the isolated voters in scripts/raft-network.sh.
use std::{fs, path::Path};

use super::*;

fn provision(root_dir: &Path) {
    let (root, leaves) = issue();
    for id in 1..=3 {
        let dir = root_dir.join(id.to_string());
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("ca.der"), &root).unwrap();
        fs::write(dir.join("key.der"), &leaves[&id].key).unwrap();
        for peer in 1..=3 {
            fs::write(dir.join(format!("{peer}.der")), &leaves[&peer].leaf).unwrap();
        }
    }
}

fn load(dir: &Path, id: u64) -> Peer {
    let read = |file: &str| fs::read(dir.join(file)).unwrap();
    let members: Members = (1..=3)
        .map(|n| (n, read(&format!("{n}.der")).into()))
        .collect();
    let identity = Identity {
        leaf: members[&id].clone(),
        key: read("key.der"),
    };
    Peer::new(read("ca.der").into(), members, identity)
}

#[test]
fn separate_key_directories_share_only_public_pins() {
    let temp = tempfile::tempdir().unwrap();
    provision(temp.path());
    let mut keys = std::collections::BTreeSet::new();
    for id in 1..=3 {
        let dir = temp.path().join(id.to_string());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 5);
        assert!(keys.insert(fs::read(dir.join("key.der")).unwrap()));
        assert_eq!(load(&dir, id).members.len(), 3);
    }
}

#[test]
#[ignore = "provision test credentials via just raft-network"]
fn credentials() {
    if let Some(dir) = std::env::var_os("FACTLOG_TEST_KEYS") {
        provision(Path::new(&dir));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "one container per voter via just raft-network"]
async fn voter() {
    if let Ok(id) = std::env::var("FACTLOG_TEST_VOTER") {
        timeout(Duration::from_secs(90), run(id.parse().unwrap()))
            .await
            .expect("voter deadline");
    }
}

fn report(node: &RaftJournal, key: &SigningKey, seq: u64, name: &str) {
    let bytes = fs::read(node.journal_dir().join("journal.jsonl")).unwrap();
    let checked = Verifier::new()
        .trust(key.public_key())
        .strict()
        .verify(bytes.as_slice())
        .unwrap();
    assert_eq!(checked.head, node.head());
    assert_eq!(checked.head.seq, seq);
    assert_eq!(node.record(1).unwrap().body(), &[0xff, b'\n']);
    let pending = node.owed().unwrap();
    assert_eq!(pending.len(), 1);
    if seq == 20 {
        let prefix = fs::read_to_string("ready").unwrap();
        let (head, receipt) = prefix.trim().split_once(' ').unwrap();
        node.check(&head.parse().unwrap()).unwrap();
        assert_eq!(receipt, pending[0].id().to_string());
    }
    let line = format!("{} {}\n", checked.head, pending[0].id());
    fs::write("report.tmp", line).unwrap();
    fs::rename("report.tmp", name).unwrap();
}

async fn run(id: u64) {
    let start = Instant::now();
    let key = SigningKey::from_bytes(&[31; 32]);
    let peer = load(Path::new("."), id);
    let listener = TcpListener::bind("0.0.0.0:7443").await.unwrap();
    let restart = Path::new("restart").exists();
    assert_eq!(Path::new("data").exists(), restart);
    let node = RaftJournal::options()
        .sign_with(key.clone())
        .snapshot_every(if id == 3 { 1000 } else { 3 })
        .open(id, "data", peer.clone())
        .await
        .unwrap();
    let server = tokio::spawn(peer.serve(listener, node.clone()));
    if !restart {
        if id == 1 {
            node.initialize((1..=3).map(|n| (n, format!("node-{n}:7443"))))
                .await
                .unwrap();
        }
        let leader = node.wait_for_leader(WAIT).await.unwrap();
        if id == leader {
            node.append(Fact::new("one", vec![0xff, b'\n']).owe("out"))
                .await
                .unwrap();
            for i in 0..8 {
                node.append(Fact::new("more", vec![i; 32 * 1024]))
                    .await
                    .unwrap();
            }
            while node.status().purged.unwrap_or_default() < 6 {
                sleep(Duration::from_millis(20)).await;
            }
            assert!(node.snapshot_size().unwrap().fits_in(LIMIT));
            fs::write("purged", []).unwrap();
        }
        while node.head().seq < 18 {
            sleep(Duration::from_millis(20)).await;
        }
        let anchor = node.catch_up(WAIT).await.unwrap();
        if id == 3 {
            assert!(node.status().snapshot.is_some());
            eprintln!(
                "late voter applied the snapshot and caught up in {:?}",
                start.elapsed()
            );
        }
        report(&node, &key, 18, "ready");
        while !Path::new("advance").exists() {
            if Path::new("elect").exists() && node.is_leader() && !Path::new("leader").exists() {
                node.confirm_leadership(DEADLINE).await.unwrap();
                fs::write("leader", []).unwrap();
            }
            sleep(Duration::from_millis(20)).await;
        }
        let advance = Instant::now();
        while node.head() == anchor {
            if node.is_leader() && node.confirm_leadership(DEADLINE).await.is_ok() {
                node.append_if_head(anchor, Fact::new("last", vec![42]))
                    .await
                    .unwrap();
                eprintln!(
                    "survivor confirmed leadership and acknowledged the decision in {:?}",
                    advance.elapsed()
                );
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    }
    while node.head().seq < 20 {
        sleep(Duration::from_millis(20)).await;
    }
    node.catch_up(WAIT).await.unwrap();
    assert_eq!(node.record(19).unwrap().body(), &[42]);
    report(&node, &key, 20, "done");
    if restart {
        eprintln!(
            "restarted voter verified the final head in {:?}",
            start.elapsed()
        );
    }
    while !Path::new("stop").exists() {
        sleep(Duration::from_millis(20)).await;
    }
    node.shutdown().await.unwrap();
    server.abort();
}
