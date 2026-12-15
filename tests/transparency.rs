//! Check selective disclosure through the journal and the offline CLI.
#![cfg(feature = "transparency")]

mod common;

use common::{filled, lines};
use factlog::{
    Fact, Journal, SigningKey,
    transparency::{Checkpoint, MAX_NOTE_BYTES, Publisher, Tree, proof_note},
};
use std::{
    fs,
    io::Write,
    process::{Command, Output, Stdio},
};

const ORIGIN: &str = "log.example";

#[test]
fn external_tree_restart() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("publisher");
    let key = SigningKey::from_bytes(&[5; 32]);
    let mut publisher = Publisher::create(&state, ORIGIN, key.clone()).unwrap();
    let mut tree = Tree::default();
    let empty = publisher.checkpoint(&tree).unwrap();
    tree.append(b"");
    let first = publisher.checkpoint(&tree).unwrap();
    assert_ne!(empty.root(), first.root());
    drop(publisher);

    let mut publisher = Publisher::open(&state, ORIGIN, key).unwrap();
    assert!(publisher.checkpoint(&Tree::default()).is_err());
    let mut fork = Tree::default();
    fork.append(b"other");
    assert!(publisher.checkpoint(&fork).is_err());
    fork.append(b"later");
    assert!(publisher.checkpoint(&fork).is_err());
    assert_eq!(
        fs::read_to_string(state.join("latest.note")).unwrap(),
        first.as_str()
    );
    assert_eq!(
        publisher.checkpoint(&tree).unwrap().as_str(),
        first.as_str()
    );
    tree.append(b"later");
    let next = publisher.checkpoint(&tree).unwrap();
    next.verify_extension(&first, &tree.consistency_proof(1, 2).unwrap())
        .unwrap();
    first
        .verify_leaf_proof(1, b"", &tree.tlog_proof(1, &first).unwrap())
        .unwrap();
}

#[test]
fn external_leaves_are_exact_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let key = SigningKey::from_bytes(&[7; 32]);
    let mut publisher = Publisher::create(dir.path().join("state"), ORIGIN, key.clone()).unwrap();
    let large = vec![0; factlog::MAX_LINE_BYTES + 1];
    let leaves: [&[u8]; 5] = [b"", b"\xff\0", b"{}\n", b"a\nb", &large];
    let mut tree = Tree::default();
    for bytes in leaves {
        tree.append(bytes);
    }
    let head = publisher.checkpoint(&tree).unwrap();
    for (seq, bytes) in (1..).zip(leaves) {
        let path = tree.inclusion_proof(seq, head.size()).unwrap();
        let proof = tree.tlog_proof(seq, &head).unwrap();
        let trusted =
            Checkpoint::verify(proof_note(&proof).unwrap(), ORIGIN, key.public_key()).unwrap();
        trusted.verify_leaf(seq, bytes, &path).unwrap();
        trusted.verify_leaf_proof(seq, bytes, &proof).unwrap();
        assert!(trusted.verify_record(seq, bytes, &path).is_err());
        assert!(trusted.verify_proof(seq, bytes, &proof).is_err());
        assert!(trusted.verify_leaf(seq, b"{}", &path).is_err());
        assert!(trusted.verify_leaf_proof(seq, b"{}", &proof).is_err());
        assert!(trusted.verify_leaf(seq - 1, bytes, &path).is_err());
        assert!(trusted.verify_leaf_proof(seq - 1, bytes, &proof).is_err());
    }
}

#[test]
fn witnessed_external_leaf() {
    let dir = tempfile::tempdir().unwrap();
    let key = SigningKey::from_bytes(&[1; 32]);
    let mut publisher = Publisher::create(dir.path().join("state"), ORIGIN, key.clone()).unwrap();
    let mut tree = Tree::default();
    tree.append(b"\xff\0");
    let head = publisher.checkpoint(&tree).unwrap();
    // Independent Python cryptography cosignature, timestamp 1700000000, seed [2; 32].
    let note = format!(
        "{}— first.example ZKOhIgAAAABlU/EAywMWgzjGU7VfkY1kZZqnNnXnqLtXRUZ1+5JLF8ay8owY4FEYgdgqzo40NEktAlh36Uf60g+/d//y1JZW2rBbDA==\n",
        head.as_str()
    );
    let witnesses = [(
        "first.example",
        SigningKey::from_bytes(&[2; 32]).public_key(),
    )];
    let authenticate =
        |text: &str| Checkpoint::verify_witnessed(text, ORIGIN, key.public_key(), &witnesses, 1);
    assert!(authenticate(head.as_str()).is_err());
    let proof = tree.tlog_proof(1, &authenticate(&note).unwrap()).unwrap();
    let trusted = authenticate(proof_note(&proof).unwrap()).unwrap();
    trusted.verify_leaf_proof(1, b"\xff\0", &proof).unwrap();
    let stripped = tree.tlog_proof(1, &head).unwrap();
    assert!(trusted.verify_leaf_proof(1, b"\xff\0", &stripped).is_err());
}

#[test]
fn signed_replay_and_prior_checkpoint() {
    let signer = SigningKey::from_bytes(&[6; 32]);
    let trusted = include_str!("../vectors/signed.pub")
        .trim()
        .parse()
        .unwrap();
    let journal = Journal::options()
        .trust(trusted)
        .open_bytes(include_bytes!("../vectors/signed-forged-tail.jsonl").to_vec())
        .unwrap();
    assert!(journal.unsigned() > 0);
    let state = tempfile::tempdir().unwrap();
    let path = state.path().join("publish");
    let mut publisher = Publisher::create(&path, ORIGIN, signer.clone()).unwrap();
    let note = journal.checkpoint(&mut publisher).unwrap();
    assert!(Publisher::open(&path, ORIGIN, signer.clone()).is_err());
    drop(publisher);
    assert!(Publisher::create(&path, ORIGIN, signer.clone()).is_err());
    assert!(Publisher::open(&path, "different", signer.clone()).is_err());
    assert!(Publisher::open(&path, ORIGIN, SigningKey::from_bytes(&[4; 32])).is_err());
    let mut publisher = Publisher::open(&path, ORIGIN, signer.clone()).unwrap();
    assert_eq!(publisher.latest().as_str(), note.as_str());
    assert_eq!(note.size(), journal.len());
    assert!(journal.tree().inclusion_proof(1, note.size() + 1).is_err());
    let dir = tempfile::tempdir().unwrap();
    let mut other = Journal::create(dir.path()).unwrap();
    assert!(other.checkpoint(&mut publisher).is_err());
    other
        .append_all((0..note.size()).map(|_| Fact::new("other", vec![])))
        .unwrap();
    assert!(other.checkpoint(&mut publisher).is_err());
    assert!(other.append(Fact::new("bad kind", vec![])).is_err());
    assert_eq!(
        journal.checkpoint(&mut publisher).unwrap().as_str(),
        note.as_str()
    );
    drop(publisher);
    fs::write(path.join("latest.note"), b"broken").unwrap();
    assert!(Publisher::open(&path, ORIGIN, signer.clone()).is_err());
    fs::remove_file(path.join("latest.note")).unwrap();
    assert!(Publisher::open(&path, ORIGIN, signer).is_err());
}

#[test]
fn reserved_lines_and_growth() {
    let dir = tempfile::tempdir().unwrap();
    let key = SigningKey::from_bytes(&[8; 32]);
    let mut log = Journal::options()
        .create(true)
        .sign_with(SigningKey::from_bytes(&[2; 32]))
        .open(dir.path())
        .unwrap();
    log.append(Fact::new("item", vec![42]).owe("sink")).unwrap();
    let mut publisher = Publisher::create(dir.path().join("first"), ORIGIN, key.clone()).unwrap();
    let before = log.checkpoint(&mut publisher).unwrap();
    log.settle(&log.owed()[0], factlog::Outcome::Delivered)
        .unwrap();
    let after = log.checkpoint(&mut publisher).unwrap();
    assert_eq!((before.size(), after.size()), (2, 4));
    let proof = log.consistency_proof(2, 4).unwrap();
    let mut index = Vec::new();
    log.tree().write_index(&mut index).unwrap();
    let restored = after.read_index(index.as_slice()).unwrap();
    assert_eq!(restored.consistency_proof(2, 4).unwrap(), proof);
    assert!(before.read_index(index.as_slice()).is_err());
    assert!(after.read_index(&index[..96]).is_err());
    index[0] ^= 1;
    assert!(after.read_index(index.as_slice()).is_err());
    after.verify_extension(&before, &proof).unwrap();
    let mut other_publisher =
        Publisher::create(dir.path().join("second"), "other", key.clone()).unwrap();
    let other = log.checkpoint(&mut other_publisher).unwrap();
    assert!(other.verify_extension(&before, &proof).is_err());
    let verified = Checkpoint::verify(after.as_str(), ORIGIN, key.public_key()).unwrap();
    for (seq, line) in (1..).zip(lines(dir.path())) {
        let path = log.tree().inclusion_proof(seq, 4).unwrap();
        assert_eq!(log.record(seq).unwrap().into_line().unwrap(), line);
        verified.verify_record(seq, &line, &path).unwrap();
        assert!(verified.verify_record(seq + 1, &line, &path).is_err());
        assert!(
            verified
                .verify_record(seq, &line[..line.len() - 1], &path)
                .is_err()
        );
    }
}

fn cli(args: &[&str], secret: Option<&SigningKey>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_factlog"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(key) = secret {
        writeln!(child.stdin.take().unwrap(), "{}", key.to_hex()).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn ok(args: &[&str], secret: Option<&SigningKey>) -> Vec<u8> {
    let out = cli(args, secret);
    assert!(
        out.status.success(),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn rejected(args: &[&str]) {
    let output = cli(args, None);
    assert_eq!(output.stdout, b"");
    assert_eq!(output.status.code(), Some(1));
}

#[test]
fn detached_offline_cli() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    let journal = filled(dir.path(), 3);
    let key = SigningKey::from_bytes(&[10; 32]);
    let public = key.public_key().to_string();
    let mut publisher = Publisher::create(dir.path().join("state"), ORIGIN, key).unwrap();
    let old = format!("{path}/old");
    let detached = format!("{path}/two.tlog-proof");
    let record = format!("{path}/line");
    fs::write(&record, journal.record(2).unwrap().into_line().unwrap()).unwrap();
    fs::write(&old, journal.checkpoint(&mut publisher).unwrap().as_str()).unwrap();
    fs::write(
        &detached,
        ok(
            &["prove", "detached", path, "2", ORIGIN, &public, &old],
            None,
        ),
    )
    .unwrap();
    drop(journal);
    fs::remove_file(common::file(dir.path())).unwrap();
    fs::remove_file(&old).unwrap();
    let verify = ["verify-proof", ORIGIN, &public, "2", &record, &detached];
    assert_eq!(ok(&verify, None), b"ok\n");
    rejected(&["verify-proof", ORIGIN, &public, "1", &record, &detached]);
    rejected(&[
        "verify-proof",
        ORIGIN,
        &public,
        "2",
        &record,
        &detached,
        "--quorum",
        "1",
        "w",
        &SigningKey::from_bytes(&[4; 32]).public_key().to_string(),
    ]);
    fs::write(
        &detached,
        vec![b'x'; factlog::transparency::MAX_PROOF_BYTES + 1],
    )
    .unwrap();
    rejected(&verify);
}

#[test]
fn opening_unrelated_directory_leaves_it_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let key = SigningKey::from_bytes(&[3; 32]);
    assert!(Publisher::open(dir.path(), ORIGIN, key.clone()).is_err());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    fs::create_dir(dir.path().join("latest.note")).unwrap();
    assert!(Publisher::open(dir.path(), ORIGIN, key).is_err());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn failed_publish_requires_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let journal = filled(dir.path(), 1);
    let state = dir.path().join("state");
    let key = SigningKey::from_bytes(&[15; 32]);
    let mut publisher = Publisher::create(&state, ORIGIN, key.clone()).unwrap();
    let target = state.join("latest.note");
    let saved = state.join("saved");
    fs::rename(&target, &saved).unwrap();
    fs::create_dir(&target).unwrap();
    assert!(journal.checkpoint(&mut publisher).is_err());
    assert_eq!(publisher.latest().size(), 0);
    fs::remove_dir(&target).unwrap();
    fs::rename(&saved, &target).unwrap();
    assert!(matches!(
        publisher.checkpoint(journal.tree()),
        Err(factlog::transparency::Error::PublicationUncertain)
    ));
    drop(publisher);
    let mut publisher = Publisher::open(&state, ORIGIN, key).unwrap();
    assert_eq!(publisher.latest().size(), 0);
    let next = journal.checkpoint(&mut publisher).unwrap();
    assert_eq!(next.size(), 1);
    assert_eq!(fs::read_to_string(target).unwrap(), next.as_str());
}

#[test]
fn offline_cli_and_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    let mut journal = filled(dir.path(), 3);
    let key = SigningKey::from_bytes(&[10; 32]);
    let public = key.public_key().to_string();
    let state = format!("{path}/publisher");
    let old = format!("{path}/old");
    let new = format!("{path}/new");
    let proof = format!("{path}/proof");
    let record = format!("{path}/record");
    let first = journal.head().to_string();
    fs::write(
        &old,
        ok(
            &["checkpoint", path, ORIGIN, &first, &state, "--init"],
            Some(&key),
        ),
    )
    .unwrap();
    journal.append(Fact::new("next", vec![])).unwrap();
    let output = cli(&["checkpoint", path, ORIGIN, &first, &state], None);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"");
    assert!(String::from_utf8_lossy(&output.stderr).contains("unexpected head"));
    fs::write(
        &new,
        ok(
            &[
                "checkpoint",
                path,
                ORIGIN,
                &journal.head().to_string(),
                &state,
            ],
            Some(&key),
        ),
    )
    .unwrap();
    fs::write(&proof, ok(&["prove", "consistency", path, "3", "4"], None)).unwrap();
    ok(
        &["verify-consistency", ORIGIN, &public, &old, &new, &proof],
        None,
    );
    fs::write(&proof, ok(&["prove", "inclusion", path, "2", "3"], None)).unwrap();
    let selected = ok(&["prove", "record", path, "2"], None);
    assert_eq!(selected, lines(dir.path())[1]);
    fs::write(&record, selected).unwrap();
    drop(journal);
    fs::remove_file(common::file(dir.path())).unwrap();
    let args = [
        "verify-inclusion",
        ORIGIN,
        &public,
        &old,
        "2",
        &record,
        &proof,
    ];
    assert_eq!(ok(&args, None), b"ok\n");
    rejected(&[
        "verify-checkpoint",
        ORIGIN,
        &public,
        &old,
        "--quorum",
        "1",
        "w",
        &SigningKey::from_bytes(&[4; 32]).public_key().to_string(),
    ]);
    fs::write(&proof, vec![b' '; 8193]).unwrap();
    rejected(&args);
    fs::write(&old, vec![b' '; MAX_NOTE_BYTES + 1]).unwrap();
    rejected(&["verify-checkpoint", ORIGIN, &public, &old]);
}

#[cfg(feature = "object-store")]
#[tokio::test]
async fn merge_and_takeover_preserve_tree() {
    use factlog::object::ObjectJournal;
    use std::sync::Arc;
    let store = Arc::new(object_store::memory::InMemory::new());
    let mut log = ObjectJournal::create(store.clone(), "test").await.unwrap();
    for i in 0..5 {
        log.append(Fact::new("item", vec![i])).await.unwrap();
    }
    let state = tempfile::tempdir().unwrap();
    let mut publisher = Publisher::create(
        state.path().join("state"),
        ORIGIN,
        SigningKey::from_bytes(&[3; 32]),
    )
    .unwrap();
    let first = log.checkpoint(&mut publisher).unwrap();
    let root = log.tree().root(5).unwrap();
    log.merge().await.unwrap();
    let other = ObjectJournal::open(store, "test").await.unwrap();
    assert_eq!(other.tree().root(5).unwrap(), root);
    assert_eq!(
        other.checkpoint(&mut publisher).unwrap().as_str(),
        first.as_str()
    );
    assert!(log.append(Fact::new("item", vec![])).await.is_err());
    assert_eq!(log.tree().size(), 5);
}

#[test]
#[ignore = "release measurement over one million leaves"]
fn million_leaf_paths() {
    use std::{hint::black_box, time::Instant};
    let mut tree = Tree::default();
    let start = Instant::now();
    for i in 1_u64..=1_000_000 {
        tree.append(&i.to_be_bytes());
    }
    let built = start.elapsed();
    let size = tree.size();
    let root = tree.root(size).unwrap();
    let first = tree.inclusion_proof(1, size).unwrap();
    assert_eq!(
        serde_json::to_value(&first)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        20
    );
    let start = Instant::now();
    for i in 1_u64..=10_000 {
        let seq = i * 97;
        let path = tree.inclusion_proof(seq, size).unwrap();
        black_box(path)
            .verify(&seq.to_be_bytes(), seq, size, root)
            .unwrap();
    }
    eprintln!(
        "1M eight-byte leaves {built:?}, 10k inclusion paths generated and verified {:?}",
        start.elapsed()
    );
}
