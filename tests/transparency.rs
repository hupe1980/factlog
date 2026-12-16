//! Check selective disclosure through the journal and the offline CLI.
#![cfg(feature = "transparency")]

mod common;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use common::{filled, lines};
use factlog::{
    Fact, Journal, PublicKey, SigningKey,
    transparency::{
        Checkpoint, Error, MAX_JSON_MEMBERS, MAX_NOTE_BYTES, Publisher, Tree, Vkey, log_vkeys,
        proof_note,
    },
};
use sha2::{Digest as _, Sha256};
use std::{
    fs,
    io::Write,
    process::{Command, Output, Stdio},
};

const ORIGIN: &str = "log.example";

/// The log's vkeys for `key`: ML-DSA-44, then Ed25519.
fn vkeys(key: &SigningKey) -> [Vkey; 2] {
    log_vkeys(ORIGIN, key).unwrap()
}

/// An Ed25519 witness vkey (type 0x04), as a witness operator publishes it.
fn witness(name: &str, key: PublicKey) -> Vkey {
    let material = [&[0x04][..], key.as_bytes()].concat();
    let id = Sha256::new()
        .chain_update(name.as_bytes())
        .chain_update(b"\n")
        .chain_update(&material)
        .finalize();
    format!("{name}+{}+{}", hex(&id[..4]), BASE64.encode(material))
        .parse()
        .unwrap()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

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
        let trusted = Checkpoint::verify(proof_note(&proof).unwrap(), &vkeys(&key)).unwrap();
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
    let witnesses = [witness(
        "first.example",
        SigningKey::from_bytes(&[2; 32]).public_key(),
    )];
    let log = &vkeys(&key)[..1];
    let authenticate = |text: &str| Checkpoint::verify_witnessed(text, log, &witnesses, 1);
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
    let verified = Checkpoint::verify(after.as_str(), &vkeys(&key)).unwrap();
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

fn failed(args: &[&str]) -> String {
    let output = cli(args, None);
    assert_eq!(output.stdout, b"", "{args:?}");
    assert_eq!(output.status.code(), Some(1), "{args:?}");
    String::from_utf8(output.stderr).unwrap()
}

/// A journal of three records (the third with a JSON body), two checkpoints, the log's
/// vkeys as files, and the third record with its proof; the journal file is then removed.
struct Offline {
    dir: tempfile::TempDir,
    first: String,
}

impl Offline {
    fn file(&self, name: &str) -> String {
        format!("{}/{name}", self.dir.path().to_str().unwrap())
    }

    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_str().unwrap().to_owned();
        let mut journal = filled(dir.path(), 2);
        let value = serde_json::json!({"amount": 1234, "unit": "kWh", "note": "a/b~c"});
        journal
            .append(Fact::json("reading", &value).unwrap())
            .unwrap();
        let key = SigningKey::from_bytes(&[10; 32]);
        let file = |name: &str| format!("{path}/{name}");
        let printed = ok(&["vkey", ORIGIN], Some(&key));
        fs::write(file("log.vkeys"), &printed).unwrap();
        let printed = String::from_utf8(printed).unwrap();
        let [first, second]: [&str; 2] = printed.lines().collect::<Vec<_>>().try_into().unwrap();
        assert_eq!(
            [first.parse::<Vkey>().unwrap(), second.parse().unwrap()],
            vkeys(&key)
        );
        fs::write(
            file("pq.vkey"),
            format!("# the log, post-quantum\n{first}\n"),
        )
        .unwrap();
        fs::write(file("ed.vkey"), second).unwrap();

        let state = file("publisher");
        let first_head = journal.head().to_string();
        let init = ["checkpoint", &path, ORIGIN, &first_head, &state, "--init"];
        fs::write(file("old"), ok(&init, Some(&key))).unwrap();
        journal.append(Fact::new("next", vec![])).unwrap();
        let refused = failed(&["checkpoint", &path, ORIGIN, &first_head, &state]);
        assert!(refused.contains("unexpected head"));
        let head = journal.head().to_string();
        let next = ok(&["checkpoint", &path, ORIGIN, &head, &state], Some(&key));
        fs::write(file("new"), next).unwrap();
        let consistency = ok(&["prove", "consistency", &path, "3", "4"], None);
        fs::write(file("consistency"), consistency).unwrap();
        fs::write(file("record"), ok(&["prove", "record", &path, "3"], None)).unwrap();
        let proof = ok(
            &[
                "prove",
                "detached",
                &path,
                "3",
                &file("pq.vkey"),
                &file("new"),
            ],
            None,
        );
        fs::write(file("record.tlog-proof"), proof).unwrap();
        drop(journal);
        fs::remove_file(common::file(dir.path())).unwrap();
        Self {
            dir,
            first: first.to_owned(),
        }
    }
}

#[test]
fn offline_cli_pins_either_vkey() {
    let t = Offline::new();
    let f = |name| t.file(name);
    for trust in ["pq.vkey", "ed.vkey", "log.vkeys"] {
        assert_eq!(
            ok(&["verify-checkpoint", &f(trust), &f("new")], None),
            b"ok\n"
        );
    }
    let consistency = [
        "verify-consistency",
        &f("pq.vkey"),
        &f("old"),
        &f("new"),
        &f("consistency"),
    ];
    assert_eq!(ok(&consistency, None), b"ok\n");
    let verify = [
        "verify-proof",
        &f("pq.vkey"),
        "3",
        &f("record"),
        &f("record.tlog-proof"),
    ];
    assert_eq!(ok(&verify, None), b"ok\n");
    failed(&[
        "verify-proof",
        &f("pq.vkey"),
        "2",
        &f("record"),
        &f("record.tlog-proof"),
    ]);

    let witness = witness("w.example", SigningKey::from_bytes(&[4; 32]).public_key());
    fs::write(f("witnesses"), format!("{witness}\n")).unwrap();
    failed(&[
        "verify-checkpoint",
        &f("pq.vkey"),
        &f("new"),
        "--quorum",
        "1",
        &f("witnesses"),
    ]);
    let first = &t.first;
    for bad in [
        "",
        "# only a comment\n",
        "log.example+00000000+AAAA\n",
        &first[..first.len() - 4],
    ] {
        fs::write(f("ed.vkey"), bad).unwrap();
        failed(&["verify-checkpoint", &f("ed.vkey"), &f("new")]);
    }
    fs::write(f("ed.vkey"), vec![b'x'; 64 * 1024 + 1]).unwrap();
    failed(&["verify-checkpoint", &f("ed.vkey"), &f("new")]);
    fs::write(
        f("record.tlog-proof"),
        vec![b'x'; factlog::transparency::MAX_PROOF_BYTES + 1],
    )
    .unwrap();
    failed(&verify);
    fs::write(f("old"), vec![b' '; MAX_NOTE_BYTES + 1]).unwrap();
    failed(&["verify-checkpoint", &f("pq.vkey"), &f("old")]);
}

#[test]
fn offline_cli_names_doctored_fields() {
    let t = Offline::new();
    let (record, proof, trust) = (
        t.file("record"),
        t.file("record.tlog-proof"),
        t.file("pq.vkey"),
    );
    let line = fs::read_to_string(&record).unwrap();
    for (edit, named) in [
        (line.replace("1234", "4321"), "at /json/amount"),
        (
            line.replace("\"time\":\"2026", "\"time\":\"2025"),
            "at /time",
        ),
        (
            line.replace(",\"unit\":\"kWh\"", ""),
            "at /json; 1 logged field missing",
        ),
        (line.replace("a/b~c", "a/b~d"), "at /json/note"),
    ] {
        fs::write(&record, edit).unwrap();
        let message = failed(&["verify-proof", &trust, "3", &record, &proof]);
        assert!(
            message.contains(&format!("record differs from the logged one {named}")),
            "{message}"
        );
    }
}

/// A signed journal of varied records, its checkpoint and a verifier trusting it.
fn tamper_fixture() -> (tempfile::TempDir, Journal, Checkpoint) {
    let dir = tempfile::tempdir().unwrap();
    let mut log = Journal::options()
        .create(true)
        .sign_with(SigningKey::from_bytes(&[2; 32]))
        .open(dir.path())
        .unwrap();
    let members = |n| {
        (0..n)
            .map(|i| (format!("k{i}"), serde_json::json!(i)))
            .collect::<serde_json::Map<_, _>>()
    };
    log.append_all([
        Fact::new("bytes", b"hello".to_vec()),
        Fact::json(
            "obj",
            &serde_json::json!({"a": 1, "b": [1, 2], "c/~": {"d": "x"}}),
        )
        .unwrap(),
        Fact::json("wide", &members(MAX_JSON_MEMBERS)).unwrap(),
        Fact::json("over", &members(MAX_JSON_MEMBERS + 1)).unwrap(),
        Fact::json("list", &serde_json::json!([1, 2])).unwrap(),
        Fact::new("owing", vec![7]).owe("sink"),
    ])
    .unwrap();
    let key = SigningKey::from_bytes(&[9; 32]);
    let mut publisher = Publisher::create(dir.path().join("state"), ORIGIN, key.clone()).unwrap();
    let head = log.checkpoint(&mut publisher).unwrap();
    let trusted = Checkpoint::verify(head.as_str(), &vkeys(&key)[..1]).unwrap();
    (dir, log, trusted)
}

fn line_of(log: &Journal, seq: u64) -> String {
    String::from_utf8(log.record(seq).unwrap().into_line().unwrap()).unwrap()
}

/// The fields named for a doctored copy of record `seq`, and how many it lacks.
fn altered(log: &Journal, trusted: &Checkpoint, seq: u64, copy: &str) -> (Vec<String>, usize) {
    let proof = log.tlog_proof(seq, trusted).unwrap();
    match trusted.verify_proof(seq, copy.as_bytes(), &proof) {
        Err(Error::Altered { fields, missing }) => (fields, missing),
        other => panic!("record {seq}: {other:?} for {copy}"),
    }
}

/// Every record member of every record, edited alone, is named exactly (SC-001, SR-004).
#[test]
fn each_record_member_is_named() {
    let (_dir, log, trusted) = tamper_fixture();
    for seq in 1..=trusted.size() {
        let line = line_of(&log, seq);
        let proof = log.tlog_proof(seq, &trusted).unwrap();
        trusted.verify_proof(seq, line.as_bytes(), &proof).unwrap();
        let swap = |from: &str, to: &str| {
            assert!(line.contains(from), "{from} in {line}");
            line.replacen(from, to, 1)
        };
        let digit = &line[line.find("\"prev\":\"").unwrap() + 8..][..1];
        let other = if digit == "0" { "1" } else { "0" };
        let mut edits = vec![
            (
                swap(&format!("\"seq\":{seq},"), &format!("\"seq\":{},", seq + 1)),
                "/seq",
            ),
            (swap("\"term\":1,", "\"term\":2,"), "/term"),
            (swap("\"time\":\"2026", "\"time\":\"2025"), "/time"),
            (swap("\"kind\":\"", "\"kind\":\"x"), "/kind"),
            (
                swap(
                    &format!("\"prev\":\"{digit}"),
                    &format!("\"prev\":\"{other}"),
                ),
                "/prev",
            ),
        ];
        if line.contains("\"owes\"") {
            edits.push((swap("[\"sink\"]", "[\"tap\"]"), "/owes"));
        }
        for (edit, pointer) in edits {
            assert_eq!(
                altered(&log, &trusted, seq, &edit),
                (vec![pointer.to_owned()], 0)
            );
        }
    }
    // Base64 bodies are one field.
    let body = line_of(&log, 1).replace("aGVsbG8=", "aGVsbA==");
    assert_eq!(altered(&log, &trusted, 1, &body).0, ["/body"]);
    // A copy of another record gets the fields that differ; a non-canonical copy none.
    let other = altered(&log, &trusted, 1, &line_of(&log, 2)).0;
    assert!(
        ["/seq", "/kind", "/prev"]
            .iter()
            .all(|p| other.iter().any(|o| o == p))
    );
    assert!(
        !other.iter().any(|p| p == "/v" || p == "/term"),
        "{other:?}"
    );
    let spaced = line_of(&log, 1).replace(':', ": ");
    let proof = log.tlog_proof(1, &trusted).unwrap();
    assert!(matches!(
        trusted.verify_proof(1, spaced.as_bytes(), &proof),
        Err(Error::Invalid(_))
    ));
}

/// Top-level JSON members are named, escaped, added, removed and capped (SC-001, SR-004).
#[test]
fn json_members_are_named() {
    let (_dir, log, trusted) = tamper_fixture();
    let named = |seq, from: &str, to: &str| {
        altered(&log, &trusted, seq, &line_of(&log, seq).replace(from, to))
    };
    let pointers = |v: &[&str]| v.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>();
    assert_eq!(named(2, "[1,2]", "[1,3]").0, pointers(&["/json/b"]));
    assert_eq!(named(2, "\"x\"", "\"y\"").0, pointers(&["/json/c~1~0"]));
    assert_eq!(
        named(2, "\"a\":1", "\"a\":1,\"z\":0").0,
        pointers(&["/json/z"])
    );
    assert_eq!(named(2, "\"a\":1,", ""), (pointers(&["/json"]), 1));
    // A renamed key is a new field and a missing one.
    assert_eq!(named(2, "\"a\":1", "\"y\":1"), (pointers(&["/json/y"]), 0));
    // The same key spelled with an escape is the same field: only the body text changed.
    assert_eq!(named(2, "\"a\":1", "\"\\u0061\":1").0, pointers(&["/json"]));
    // The 64th member is named; one more member folds the body into one field.
    assert_eq!(
        named(3, "\"k63\":63", "\"k63\":0").0,
        pointers(&["/json/k63"])
    );
    assert_eq!(named(4, "\"k64\":64", "\"k64\":0").0, pointers(&["/json"]));
    assert_eq!(named(5, "[1,2]", "[1,3]").0, pointers(&["/json"]));
    // A tree-only proof has no field list: a mismatch names nothing.
    let plain = log.tree().tlog_proof(2, &trusted).unwrap();
    let copy = line_of(&log, 2).replace("[1,2]", "[1,3]");
    assert!(matches!(
        trusted.verify_proof(2, copy.as_bytes(), &plain),
        Err(Error::Invalid(_))
    ));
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
