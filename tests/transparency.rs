//! Check selective disclosure through the journal and the offline CLI.
#![cfg(feature = "transparency")]

mod common;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use common::{filled, lines};
use factlog::{
    Fact, Journal, PublicKey, SigningKey,
    transparency::{
        Checkpoint, Error, MAX_JSON_MEMBERS, MAX_NOTE_BYTES, MAX_REQUEST_BYTES, Publisher, Tree,
        Vkey, Witness, log_vkeys, proof_note,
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

/// The evidence was refused.
fn failed(args: &[&str]) -> String {
    exits(args, 1)
}

/// Nothing was judged: the caller's own keys, ranges or files are unusable.
fn misused(args: &[&str]) -> String {
    exits(args, 2)
}

fn exits(args: &[&str], code: i32) -> String {
    let output = cli(args, None);
    assert_eq!(output.stdout, b"", "{args:?}");
    assert_eq!(output.status.code(), Some(code), "{args:?}");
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
        let print = |args: &[&str]| String::from_utf8(ok(args, Some(&key))).unwrap();
        let first = print(&["vkey", ORIGIN]);
        let second = print(&["vkey", ORIGIN, "--ed25519"]);
        fs::write(file("log.vkeys"), format!("{first}{second}")).unwrap();
        let (first, second) = (first.trim_end(), second.trim_end());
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
        misused(&["verify-checkpoint", &f("ed.vkey"), &f("new")]);
    }
    fs::write(f("ed.vkey"), vec![b'x'; 64 * 1024 + 1]).unwrap();
    misused(&["verify-checkpoint", &f("ed.vkey"), &f("new")]);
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

/// Every record member of every record, edited alone, is named exactly.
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

/// Top-level JSON members are named, escaped, added, removed and capped.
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
    // Crossing the limit either way names the body, not members that never changed.
    assert_eq!(
        named(3, "\"k63\":63", "\"k63\":63,\"k64\":64"),
        (pointers(&["/json"]), 0)
    );
    assert_eq!(named(4, ",\"k64\":64", ""), (pointers(&["/json"]), 0));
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

/// A log and its publisher, to witness.
struct Log {
    dir: tempfile::TempDir,
    key: SigningKey,
    tree: Tree,
    publisher: Publisher,
}

impl Log {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[21; 32]);
        let publisher = Publisher::create(dir.path().join("log"), ORIGIN, key.clone()).unwrap();
        Self {
            dir,
            key,
            tree: Tree::default(),
            publisher,
        }
    }

    fn grow(&mut self, leaves: impl IntoIterator<Item = u8>) -> Checkpoint {
        for leaf in leaves {
            self.tree.append(&[leaf]);
        }
        self.publisher.checkpoint(&self.tree).unwrap()
    }

    /// The same key signing a tree of its own choice: what a dishonest log does.
    fn forked(&self, name: &str, leaves: &[u8]) -> (Tree, Checkpoint) {
        let mut tree = Tree::default();
        for leaf in leaves {
            tree.append(&[*leaf]);
        }
        let mut other =
            Publisher::create(self.dir.path().join(name), ORIGIN, self.key.clone()).unwrap();
        let note = other.checkpoint(&tree).unwrap();
        (tree, note)
    }

    fn witness(&self) -> (std::path::PathBuf, SigningKey, Witness) {
        let state = self.dir.path().join("witness");
        let key = SigningKey::from_bytes(&[22; 32]);
        let witness = Witness::create(&state, "w.example", key.clone(), &vkeys(&self.key)).unwrap();
        (state, key, witness)
    }
}

#[test]
fn witness_follows_a_growing_log() {
    let mut log = Log::new();
    let trust = vkeys(&log.key);
    let (state, key, mut witness) = log.witness();
    assert_eq!(witness.latest().size(), 0);
    let pinned = [witness.vkey().clone()];
    assert_eq!(pinned[0], log_vkeys("w.example", &key).unwrap()[0]);

    // An empty log, a first checkpoint, growth across a restart, and the same size again.
    let empty = log.grow([]);
    witness
        .cosign(&log.tree.witness_request(0, &empty).unwrap())
        .unwrap();
    let first = log.grow(1..=3);
    let line = witness
        .cosign(&log.tree.witness_request(0, &first).unwrap())
        .unwrap();
    let note = format!("{}{line}", first.as_str());
    let trusted = Checkpoint::verify_witnessed(&note, &trust, &pinned, 1).unwrap();
    assert!(trusted.witnessed_at().unwrap() > 1_700_000_000);
    assert_eq!(witness.latest().as_str(), note);
    assert!(Witness::open(&state, "w.example", key.clone(), &trust).is_err());
    drop(witness);

    // Pinning fewer of the log's keys later keeps the state.
    let mut witness = Witness::open(&state, "w.example", key, &trust[..1]).unwrap();
    assert_eq!(witness.latest().as_str(), note);
    let next = log.grow(4..=7);
    let request = log.tree.witness_request(3, &next).unwrap();
    witness.cosign(&request).unwrap();
    assert_eq!(witness.latest().size(), 7);
    witness
        .cosign(&log.tree.witness_request(7, &next).unwrap())
        .unwrap();
    // The request is the C2SP body: old size, base64 hashes, a blank line and the note.
    let (head, body) = request.split_once("\n\n").unwrap();
    assert_eq!(body, next.as_str());
    let lines = head.lines().collect::<Vec<_>>();
    assert_eq!(lines[0], "old 3");
    assert_eq!(lines.len(), 1 + 4);
    assert!(
        lines[1..]
            .iter()
            .all(|l| BASE64.decode(l).unwrap().len() == 32)
    );
    // The pinned keys' lines survive in the state, all others do not.
    let last = log.grow([8]);
    let stranger = format!("{}— other.example AAAAAAAA\n", last.as_str());
    let noisy = log
        .tree
        .witness_request(7, &last)
        .unwrap()
        .replace(last.as_str(), &stranger);
    let line = witness.cosign(&noisy).unwrap();
    let saved = fs::read_to_string(state.join("latest.note")).unwrap();
    let kept = last
        .as_str()
        .lines()
        .filter(|l| !l.starts_with('—') || *l == log_line(&last, &trust[0]))
        .fold(String::new(), |note, l| note + l + "\n");
    assert_eq!(saved, format!("{kept}{line}"));
}

/// The signature line `key` wrote on `note`.
fn log_line<'a>(note: &'a Checkpoint, key: &Vkey) -> &'a str {
    note.as_str()
        .lines()
        .find(|l| {
            let one = format!("{}\n\n{l}\n", note.as_str().split_once("\n\n").unwrap().0);
            Checkpoint::verify(&one, std::slice::from_ref(key)).is_ok()
        })
        .unwrap()
}

/// A crash while the state directory is made leaves no directory of that name.
#[test]
fn state_appears_whole_or_not_at_all() {
    let log = Log::new();
    let (state, key, witness) = log.witness();
    drop(witness);
    // What an interrupted replacement leaves is gone after the next open.
    let names = |dir: &std::path::Path| {
        let mut names = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        names.sort();
        names
    };
    let clean = names(&state);
    fs::write(state.join(".tmp-00112233aabbccdd"), "half").unwrap();
    let trust = vkeys(&log.key);
    drop(Witness::open(&state, "w.example", key.clone(), &trust).unwrap());
    assert_eq!(names(&state), clean);
    // A directory with no note was never a state: neither open nor create takes it.
    let half = log.dir.path().join("half");
    fs::create_dir(&half).unwrap();
    assert!(Witness::open(&half, "w.example", key.clone(), &trust).is_err());
    assert!(Witness::create(&half, "w.example", key, &trust).is_err());
    assert_eq!(names(&half), Vec::<String>::new());
}

#[test]
fn witness_refusals_change_nothing() {
    let mut log = Log::new();
    let (state, _, mut witness) = log.witness();
    let first = log.grow(1..=3);
    witness
        .cosign(&log.tree.witness_request(0, &first).unwrap())
        .unwrap();
    let next = log.grow(4..=7);
    let good = log.tree.witness_request(3, &next).unwrap();
    let saved = fs::read(state.join("latest.note")).unwrap();

    let (fork3, note3) = log.forked("fork3", &[1, 2, 9]);
    let (fork2, note2) = log.forked("fork2", &[1, 2]);
    let (fork5, note5) = log.forked("fork5", &[1, 2, 9, 4, 5]);
    // Two roots at one size prove a fork, whatever old size the request names.
    for old in [0, 3] {
        assert!(matches!(
            witness.cosign(&fork3.witness_request(old, &note3).unwrap()),
            Err(Error::Fork { size: 3 })
        ));
    }
    // A stale start names the right one.
    for old in [0, 2, 4] {
        assert!(matches!(
            witness.cosign(&log.tree.witness_request(old, &next).unwrap()),
            Err(Error::Conflict { cosigned: 3 })
        ));
    }
    let shrunk = fork2
        .witness_request(2, &note2)
        .unwrap()
        .replace("old 2", "old 3");
    let hash = good.lines().nth(1).unwrap();
    let other = BASE64.encode([7; 32]);
    let stranger = {
        let key = SigningKey::from_bytes(&[23; 32]);
        let mut publisher = Publisher::create(log.dir.path().join("s"), ORIGIN, key).unwrap();
        publisher.checkpoint(&log.tree).unwrap()
    };
    let renamed = {
        let dir = log.dir.path().join("r");
        let mut publisher = Publisher::create(dir, "other.example", log.key.clone()).unwrap();
        publisher.checkpoint(&log.tree).unwrap()
    };
    // Without the log's Ed25519 line, then without its ML-DSA-44 line.
    let signatures = next.as_str().lines().skip(4).collect::<Vec<_>>();
    let [no_ed25519, no_ml_dsa] =
        [0, 1].map(|i| next.as_str().replace(&format!("{}\n", signatures[i]), ""));
    let many = format!("{other}\n").repeat(60);
    for bad in [
        shrunk,
        fork5.witness_request(3, &note5).unwrap(),
        good.replacen(hash, &other, 1),
        good.replacen(&format!("{hash}\n"), "", 1),
        good.replacen(hash, &format!("{hash}\n{hash}"), 1),
        good.replacen(hash, &format!("{many}{hash}"), 1),
        good.replacen(hash, "AAAA", 1),
        good.replacen("old 3", "old 03", 1),
        good.replacen("old 3", "old +3", 1),
        good.replacen("old 3", "old", 1),
        good.replacen("old 3\n", "", 1),
        good.replace(next.as_str(), stranger.as_str()),
        good.replace(next.as_str(), renamed.as_str()),
        good.replace(next.as_str(), &no_ed25519),
        good.replace(next.as_str(), &no_ml_dsa),
        good.replace("\n7\n", "\n8\n"),
        good[..good.len() - 1].to_owned(),
        String::new(),
        format!("{good}{}", "x".repeat(MAX_REQUEST_BYTES)),
    ] {
        let refused = witness.cosign(&bad);
        assert!(
            matches!(refused, Err(Error::Invalid(_))),
            "{refused:?} for {bad:.60}"
        );
    }
    // Limits apply before any hash or signature is checked.
    let oversized = "x".repeat(MAX_REQUEST_BYTES + 1);
    let lines = |n| format!("old 3\n{}\nnot a note", format!("{other}\n").repeat(n));
    for (bad, reason) in [
        (oversized, "oversized witness request"),
        (lines(64), "invalid witness request"),
        (lines(63), "invalid checkpoint framing"),
    ] {
        assert_eq!(witness.cosign(&bad).unwrap_err().to_string(), reason);
    }
    assert_eq!(fs::read(state.join("latest.note")).unwrap(), saved);
    assert_eq!(witness.latest().as_str().as_bytes(), saved);
    witness.cosign(&good).unwrap();
}

#[test]
fn witness_state_is_its_own_and_never_restarts() {
    let mut log = Log::new();
    let trust = vkeys(&log.key);
    let first = log.grow(1..=3);
    let request = log.tree.witness_request(0, &first).unwrap();
    let new = log.dir.path().join("new");
    // Not the log's name, nor its secret under another name, whichever of its keys is pinned.
    let key = SigningKey::from_bytes(&[22; 32]);
    assert!(Witness::create(&new, ORIGIN, key.clone(), &trust).is_err());
    assert!(Witness::create(&new, "bad name", key.clone(), &trust).is_err());
    assert!(Witness::create(&new, "w.example", key.clone(), &[]).is_err());
    for pinned in &trust {
        let pinned = std::slice::from_ref(pinned);
        assert!(Witness::create(&new, "w.example", log.key.clone(), pinned).is_err());
    }
    assert!(!new.exists());

    let (state, key, mut witness) = log.witness();
    let open = |name: &str, key: &SigningKey, trust: &[Vkey]| {
        Witness::open(&state, name, key.clone(), trust).map(drop)
    };
    assert!(Witness::create(&state, "w.example", key.clone(), &trust).is_err());
    witness.cosign(&request).unwrap();
    drop(witness);
    let other = SigningKey::from_bytes(&[24; 32]);
    assert!(open("w2.example", &key, &trust).is_err());
    assert!(open("w.example", &other, &trust).is_err());
    assert!(
        open(
            "w.example",
            &key,
            &log_vkeys("other.example", &log.key).unwrap()
        )
        .is_err()
    );

    let target = state.join("latest.note");
    let saved = fs::read_to_string(&target).unwrap();
    for bad in [
        "",
        first.as_str(),
        &saved.replace("\n3\n", "\n2\n"),
        &saved[..90],
    ] {
        fs::write(&target, bad).unwrap();
        assert!(open("w.example", &key, &trust).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), bad);
    }
    fs::remove_file(&target).unwrap();
    assert!(open("w.example", &key, &trust).is_err());
    fs::write(&target, saved).unwrap();
    open("w.example", &key, &trust).unwrap();
}

#[test]
fn witness_gives_no_line_without_saving() {
    let mut log = Log::new();
    let (state, key, mut witness) = log.witness();
    let first = log.grow(1..=3);
    let request = log.tree.witness_request(0, &first).unwrap();
    let (target, saved) = (state.join("latest.note"), state.join("saved"));
    fs::rename(&target, &saved).unwrap();
    fs::create_dir(&target).unwrap();
    assert!(matches!(witness.cosign(&request), Err(Error::Journal(_))));
    fs::remove_dir(&target).unwrap();
    fs::rename(&saved, &target).unwrap();
    assert!(matches!(
        witness.cosign(&request),
        Err(Error::PublicationUncertain)
    ));
    drop(witness);
    let mut witness = Witness::open(&state, "w.example", key, &vkeys(&log.key)).unwrap();
    assert_eq!(witness.latest().size(), 0);
    witness.cosign(&request).unwrap();
}

#[test]
fn requests_need_a_checkpoint_of_this_history() {
    let mut log = Log::new();
    let first = log.grow(1..=3);
    let (_, foreign) = log.forked("fork", &[1, 2, 9]);
    assert!(log.tree.witness_request(0, &foreign).is_err());
    assert!(log.tree.witness_request(4, &first).is_err());
    let mut short = Tree::default();
    short.append(&[1]);
    assert!(short.witness_request(0, &first).is_err());
}

/// Request, cosign and verify: three commands from a checkpoint to a quorum.
#[test]
fn witness_cli() {
    let dir = tempfile::tempdir().unwrap();
    let f = |name: &str| format!("{}/{name}", dir.path().to_str().unwrap());
    let (journal, trust, state, request) = (f("j"), f("trust"), f("state"), f("request"));
    let (log, key) = (
        SigningKey::from_bytes(&[10; 32]),
        SigningKey::from_bytes(&[11; 32]),
    );
    fs::write(&trust, ok(&["vkey", ORIGIN], Some(&log))).unwrap();
    fs::write(f("witnesses"), ok(&["vkey", "w.example"], Some(&key))).unwrap();
    let writer = filled(dir.path().join("j").as_path(), 3);
    let head = writer.head().to_string();
    let publisher = f("publisher");
    let checkpoint = ["checkpoint", &journal, ORIGIN, &head, &publisher, "--init"];
    fs::write(f("note"), ok(&checkpoint, Some(&log))).unwrap();

    let prove =
        |old: &str, note: &str| ok(&["prove", "extension", &journal, old, &trust, note], None);
    fs::write(&request, prove("0", &f("note"))).unwrap();
    let cosign = ["cosign", "w.example", &trust, &state, &request];
    let init = [&cosign[..], &["--init"]].concat();
    let line = ok(&init, Some(&key));
    let note = [fs::read(f("note")).unwrap(), line].concat();
    fs::write(f("witnessed"), note).unwrap();
    let (pinned, witnessed) = (f("witnesses"), f("witnessed"));
    let quorum = ["--quorum", "1", &pinned];
    let verify = [&["verify-checkpoint", &trust, &witnessed][..], &quorum].concat();
    assert_eq!(ok(&verify, None), b"ok\n");
    assert_eq!(
        ok(&[&verify[..], &["--max-age", "3600"]].concat(), None),
        b"ok\n"
    );

    // The same request again starts too early; the message says where to start.
    let again = cli(&cosign, Some(&key));
    assert_eq!((again.status.code(), again.stdout.len()), (Some(2), 0));
    assert!(String::from_utf8_lossy(&again.stderr).contains("last cosigned size 3"));
}

/// `--max-age` judges the newest note only: the vector's cosignature is from 2023.
#[test]
fn a_quorum_can_be_required_to_be_recent() {
    let dir = tempfile::tempdir().unwrap();
    let f = |name: &str| format!("{}/{name}", dir.path().to_str().unwrap());
    let vector = |name: &str| format!("{}/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let (old, trust) = (vector("checkpoint.cosigned"), vector("checkpoint.vkeys"));
    let policy = ["--quorum", "1", &vector("cosigner.vkey")];
    let hour = [&policy[..], &["--max-age", "3600"]].concat();
    let verify = ["verify-checkpoint", &trust, &old];
    ok(&[&verify[..], &policy].concat(), None);
    assert!(failed(&[&verify[..], &hour].concat()).contains("the witness quorum is too old"));

    fs::create_dir(f("j")).unwrap();
    fs::copy(vector("intact.jsonl"), f("j/journal.jsonl")).unwrap();
    let mut journal = Journal::open(f("j")).unwrap();
    journal.append(Fact::new("more", vec![])).unwrap();
    let log = SigningKey::from_bytes(&[0x42; 32]);
    let mut publisher = Publisher::create(f("log"), ORIGIN, log.clone()).unwrap();
    let note = journal.checkpoint(&mut publisher).unwrap();
    let key = SigningKey::from_bytes(&[0x43; 32]);
    let mut witness = Witness::create(f("w"), "w3.example", key, &vkeys(&log)).unwrap();
    let request = journal.tree().witness_request(0, &note).unwrap();
    witness.cosign(&request).unwrap();
    fs::write(f("next"), witness.latest().as_str()).unwrap();
    let growth = journal.consistency_proof(6, 7).unwrap();
    fs::write(f("growth"), serde_json::to_vec(&growth).unwrap()).unwrap();
    let (next, growth) = (f("next"), f("growth"));
    let grown = ["verify-consistency", &trust, &old, &next, &growth];
    ok(&[&grown[..], &hour].concat(), None);
}

#[test]
fn wrong_arguments_print_readable_usage() {
    for args in [
        &["cosign"][..],
        &["prove", "inclusion"],
        &["vkey"],
        &["verify-checkpoint", "a"],
    ] {
        let out = cli(args, None);
        assert_eq!(
            (out.status.code(), out.stdout.len()),
            (Some(2), 0),
            "{args:?}"
        );
        let message = String::from_utf8(out.stderr).unwrap();
        assert!(
            message.lines().count() > 10 && !message.contains("\\n"),
            "{message}"
        );
    }
}

#[test]
#[ignore = "release measurement over one million leaves"]
fn million_leaf_cosignatures() {
    let mut log = Log::new();
    let (_, _, mut witness) = log.witness();
    for i in 0_u64..1_000_000 {
        log.tree.append(&i.to_be_bytes());
    }
    let mut old = 0;
    let (mut requests, mut cosigned) = (std::time::Duration::ZERO, std::time::Duration::ZERO);
    for _ in 0..100 {
        log.tree.append(b"next");
        let note = log.publisher.checkpoint(&log.tree).unwrap();
        let start = std::time::Instant::now();
        let request = log.tree.witness_request(old, &note).unwrap();
        requests += start.elapsed();
        let start = std::time::Instant::now();
        witness.cosign(&request).unwrap();
        cosigned += start.elapsed();
        old = note.size();
    }
    // What the durable save alone costs here: a synced file, a rename and a synced directory.
    let start = std::time::Instant::now();
    for _ in 0..100 {
        let temp = log.dir.path().join("temp");
        let mut file = fs::File::create(&temp).unwrap();
        file.write_all(&[0; 6700]).unwrap();
        file.sync_all().unwrap();
        fs::rename(&temp, log.dir.path().join("saved")).unwrap();
        fs::File::open(log.dir.path()).unwrap().sync_all().unwrap();
    }
    eprintln!(
        "per checkpoint at 1M leaves: request {:?}, cosign {:?}, of which saving about {:?}",
        requests / 100,
        cosigned / 100,
        start.elapsed() / 100
    );
}
