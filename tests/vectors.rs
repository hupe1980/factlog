//! The published test vectors in `vectors/`: the writer reproduces them byte for byte, and
//! every file verifies exactly as `vectors/MANIFEST` says.
//!
//! `FACTLOG_BLESS=1 cargo test --test vectors` rewrites them. A change to these files is a
//! format change: a new major version if an existing file changes.

mod common;

use std::{fs, path::PathBuf};

use factlog::{Digest, Error, Fact, Reason, verify};

fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors")
}

/// Two writer sessions (terms 1 and 2) with every kind of body.
fn intact() -> Vec<Vec<u8>> {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = common::writer(dir.path(), 0);
    journal
        .append(Fact::new("example.bytes", b"hello".to_vec()))
        .unwrap();
    journal
        .append(
            Fact::json(
                "example.json",
                &serde_json::json!({"n": 1, "s": "ä\n\"q\""}),
            )
            .unwrap(),
        )
        .unwrap();
    journal
        .append(
            Fact::new("example.empty", Vec::new())
                .owe("mailer")
                .owe("audit"),
        )
        .unwrap();
    drop(journal);
    let mut journal = common::writer(dir.path(), 61);
    journal
        .append_all([
            Fact::new("example.binary", (0..=255).collect::<Vec<u8>>()),
            Fact::json("example.string", &"x").unwrap(),
        ])
        .unwrap();
    let mailer = journal
        .owed()
        .into_iter()
        .find(|o| o.to() == "mailer")
        .unwrap();
    journal
        .settle(&mailer, factlog::Outcome::Delivered)
        .unwrap();
    drop(journal);
    common::lines(dir.path())
}

fn text(line: &[u8]) -> String {
    String::from_utf8(line.to_vec()).unwrap()
}

fn edit(line: &[u8], from: &str, to: &str) -> Vec<u8> {
    let before = text(line);
    let after = before.replacen(from, to, 1);
    assert_ne!(before, after, "{from:?} not in {before}");
    after.into_bytes()
}

/// Recomputes every `prev` so only the intended defect remains.
fn relink(lines: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev = Digest::ZERO;
    for line in lines {
        let line = text(line);
        let at = line.find("\"prev\":\"").unwrap() + 8;
        let line = format!("{}{prev}{}", &line[..at], &line[at + 64..]);
        prev = Digest::of(line.as_bytes());
        out.extend_from_slice(line.as_bytes());
    }
    out
}

/// The same digest in uppercase hex: lenient parsers accept it, the format does not.
fn uppercase_prev(line: &[u8]) -> Vec<u8> {
    let line = text(line);
    let at = line.find("\"prev\":\"").unwrap() + 8;
    let upper = line[at..at + 64].to_uppercase();
    assert_ne!(upper, line[at..at + 64]);
    format!("{}{upper}{}", &line[..at], &line[at + 64..]).into_bytes()
}

/// The published test key: never use it for anything else.
fn test_key() -> factlog::SigningKey {
    factlog::SigningKey::from_bytes(&[0x42; 32])
}

/// A journal signed with the test key: two signed appends.
fn signed() -> Vec<Vec<u8>> {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = factlog::Journal::options()
        .create(true)
        .clock(|| common::at(0))
        .sign_with(test_key())
        .open(dir.path())
        .unwrap();
    journal
        .append(Fact::new("example.signed", b"one".to_vec()))
        .unwrap();
    journal
        .append(Fact::new("example.signed", b"two".to_vec()).owe("mailer"))
        .unwrap();
    drop(journal);
    common::lines(dir.path())
}

/// Signed appends cut after record 7, where record 3's delivery was still owed; record 11
/// settles it and record 13 confirms the cut.
fn pruned() -> Vec<Vec<u8>> {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = factlog::Journal::options()
        .create(true)
        .clock(|| common::at(0))
        .sign_with(test_key())
        .open(dir.path())
        .unwrap();
    for n in 1..=5u8 {
        let fact = Fact::new("example.count", vec![n]);
        journal
            .append(if n == 2 { fact.owe("mailer") } else { fact })
            .unwrap();
    }
    let mailer = journal.owed().remove(0);
    journal
        .settle(&mailer, factlog::Outcome::Delivered)
        .unwrap();
    journal.prune(7, b"count 4").unwrap();
    drop(journal);
    common::lines(dir.path())
}

/// Every vector file and its bytes.
#[allow(clippy::too_many_lines)] // one entry per file
fn files() -> Vec<(&'static str, Vec<u8>)> {
    let l = intact();
    let s = signed();
    let mut forged_tail = s.clone();
    let tail = text(&s[2])
        .replace("\"seq\":3", "\"seq\":5")
        .replace(
            "\"kind\":\"example.signed\",\"owes\":[\"mailer\"]",
            "\"kind\":\"factlog.delivered\"",
        )
        .replace(
            "\"body\":\"dHdv\"",
            "\"json\":{\"seq\":3,\"to\":\"mailer\"}",
        );
    forged_tail.push(tail.into_bytes());
    let mut bad_signature = s.clone();
    let line = text(&s[1]);
    let at = line.find("\"sig\":\"").unwrap() + 7;
    let flipped = if &line[at..=at] == "0" { "1" } else { "0" };
    bad_signature[1] = format!("{}{flipped}{}", &line[..at], &line[at + 1..]).into_bytes();
    let with = |i: usize, line: Vec<u8>| {
        let mut lines = l.clone();
        lines[i] = line;
        lines.concat()
    };
    let torn = [l.concat(), l[0][..20].to_vec()].concat();
    let mut sequence = l.clone();
    sequence.remove(2);
    let mut term = l.clone();
    term[4] = edit(&l[4], "\"term\":2", "\"term\":1");
    let p = pruned();
    let rebased = |from: &str, to: &str| {
        let mut lines = p.clone();
        lines[0] = edit(&p[0], from, to);
        lines.concat()
    };
    let owed = text(&p[0]);
    let owed = &owed[owed.find("\"owed\":[").unwrap()..owed.find("],\"state\"").unwrap()];
    let (mut announced, last) = (p.clone(), p.len() - 1);
    announced.pop();
    announced[last - 1] = edit(&p[last - 1], "\"json\":{\"seq\":7", "\"json\":{\"seq\":13");
    vec![
        ("pruned.jsonl", p.concat()),
        ("pruned-unconfirmed.jsonl", p[..last - 1].concat()),
        ("pruned-without-base.jsonl", p[1..].concat()),
        (
            "pruned-state.jsonl",
            rebased("Y291bnQgNA==", "Y291bnQgNQ=="),
        ),
        ("pruned-owed.jsonl", rebased(owed, "\"owed\":[")),
        ("pruned-term.jsonl", rebased("\"term\":1", "\"term\":2")),
        ("pruned-base.jsonl", rebased("\"base\":7", "\"base\": 7")),
        ("pruned-ahead.jsonl", announced.concat()),
        ("intact.jsonl", l.concat()),
        ("signed.jsonl", s.concat()),
        ("signed-forged-tail.jsonl", relink(&forged_tail)),
        ("signed-bad-signature.jsonl", relink(&bad_signature)),
        (
            "settled-twice.jsonl",
            relink(&[l.clone(), vec![edit(&l[5], "\"seq\":6,", "\"seq\":7,")]].concat()),
        ),
        (
            "outcome-not-owed.jsonl",
            with(5, edit(&l[5], "\"to\":\"mailer\"", "\"to\":\"nobody\"")),
        ),
        (
            "duplicate-destination.jsonl",
            relink(&[
                l[0].clone(),
                l[1].clone(),
                edit(&l[2], "\"audit\"", "\"mailer\""),
                l[3].clone(),
            ]),
        ),
        (
            "reserved-kind.jsonl",
            with(0, edit(&l[0], "example.bytes", "factlog.bytes")),
        ),
        ("torn.jsonl", torn),
        (
            "prev.jsonl",
            with(2, edit(&l[2], "\"body\":\"\"", "\"body\":\"AA==\"")),
        ),
        ("sequence.jsonl", sequence.concat()),
        ("term.jsonl", relink(&term)),
        (
            "version.jsonl",
            with(0, edit(&l[0], "{\"v\":1", "{\"v\":2")),
        ),
        (
            "unknown-field.jsonl",
            with(0, edit(&l[0], ",\"body\"", ",\"x\":0,\"body\"")),
        ),
        (
            "whitespace.jsonl",
            with(0, edit(&l[0], "\"seq\":1", "\"seq\": 1")),
        ),
        ("crlf.jsonl", with(0, edit(&l[0], "}\n", "}\r\n"))),
        ("uppercase-prev.jsonl", with(1, uppercase_prev(&l[1]))),
        (
            "time.jsonl",
            with(0, edit(&l[0], "2026-12-01", "2026-02-30")),
        ),
        (
            "kind.jsonl",
            with(0, edit(&l[0], "example.bytes", "example bytes")),
        ),
        (
            "base64-trailing-bits.jsonl",
            with(0, edit(&l[0], "aGVsbG8=", "aGVsbG9=")),
        ),
        (
            "json-adds-field.jsonl",
            with(
                4,
                edit(&l[4], "\"json\":\"x\"}", "\"json\":\"x\",\"y\":\"z\"}"),
            ),
        ),
    ]
}

fn reason(keyword: &str) -> fn(&Reason) -> bool {
    match keyword {
        "prev" => |r| *r == Reason::Prev,
        "sequence" => |r| matches!(r, Reason::Sequence { .. }),
        "term" => |r| matches!(r, Reason::Term { .. }),
        "version" => |r| matches!(r, Reason::Version(_)),
        "malformed" => |r| matches!(r, Reason::Malformed(_)),
        "time" => |r| *r == Reason::Time,
        "kind" => |r| *r == Reason::Kind,
        "body" => |r| *r == Reason::Body,
        "json" => |r| *r == Reason::Json,
        "notowed" => |r| *r == Reason::NotOwed,
        "reserved" => |r| *r == Reason::Reserved,
        "base" => |r| *r == Reason::Base,
        "unconfirmed" => |r| *r == Reason::Unconfirmed,
        "signature" => |r| *r == Reason::Signature,
        other => panic!("unknown reason {other} in MANIFEST"),
    }
}

/// A message signature by the test key: `SigningKey::sign`'s bytes, for peers without factlog.
fn message_sig() -> String {
    let hex = |b: &[u8]| {
        b.iter().fold(String::new(), |mut s, b| {
            std::fmt::Write::write_fmt(&mut s, format_args!("{b:02x}")).unwrap();
            s
        })
    };
    let (context, message) = ("example.report", &b"load 0.42"[..]);
    let mut signed = b"factlog/v1/sign\n".to_vec();
    signed.extend_from_slice(&(context.len() as u64).to_be_bytes());
    signed.extend_from_slice(context.as_bytes());
    signed.extend_from_slice(message);
    let signature = test_key().sign(context, message);
    test_key()
        .public_key()
        .verify(context, message, &signature)
        .unwrap();
    format!(
        "context   {context}\nmessage   {}\nsigned    {}\nsignature {signature}\n",
        hex(message),
        hex(&signed)
    )
}

#[test]
fn message_signature_is_reproduced() {
    let path = vectors().join("message.sig");
    if std::env::var_os("FACTLOG_BLESS").is_some() {
        fs::write(&path, message_sig()).unwrap();
    }
    assert_eq!(fs::read_to_string(path).unwrap(), message_sig());
}

#[test]
fn vectors_are_reproduced_and_verify_as_listed() {
    let dir = vectors();
    let files = files();
    if std::env::var_os("FACTLOG_BLESS").is_some() {
        fs::create_dir_all(&dir).unwrap();
        for (name, data) in &files {
            fs::write(dir.join(name), data).unwrap();
        }
        let mut heads = String::new();
        for (i, line) in intact().iter().enumerate() {
            heads.push_str(
                &factlog::Head {
                    seq: i as u64 + 1,
                    digest: Digest::of(line),
                }
                .to_string(),
            );
            heads.push('\n');
        }
        fs::write(dir.join("intact.heads"), heads).unwrap();
        fs::write(
            dir.join("signed.pub"),
            format!("{}\n", test_key().public_key()),
        )
        .unwrap();
    }

    for (name, data) in &files {
        let published = fs::read(dir.join(name)).unwrap();
        assert!(
            published == *data,
            "{name} differs from what the writer produces"
        );
    }

    let manifest = fs::read_to_string(dir.join("MANIFEST")).unwrap();
    let public: factlog::PublicKey = fs::read_to_string(dir.join("signed.pub"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(public, test_key().public_key());
    let mut listed = std::collections::HashSet::new();
    for line in manifest
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
    {
        let fields: Vec<_> = line.split_whitespace().collect();
        let data = fs::read(dir.join(fields[0])).unwrap();
        let seq: u64 = fields[2].parse().unwrap();
        if fields[1] == "trusted" {
            let verified = factlog::Verifier::new()
                .trust(public)
                .verify(&data[..])
                .unwrap();
            assert_eq!(verified.head.seq, seq, "{line}");
            assert_eq!(
                verified.unsigned,
                fields[3].parse::<u64>().unwrap(),
                "{line}"
            );
            listed.insert(fields[0]);
            continue;
        }
        match (fields[1], verify(&data[..])) {
            ("ok", Ok(verified)) => {
                assert_eq!(verified.head.seq, seq, "{line}");
                let dropped: u64 = fields.get(3).map_or(0, |d| d.parse().unwrap());
                assert_eq!(verified.dropped_bytes, dropped, "{line}");
            }
            ("broken", Err(Error::Broken { seq: at, reason: r })) => {
                assert_eq!(at, seq, "{line}");
                assert!(reason(fields[3])(&r), "{line}: {r:?}");
            }
            (_, result) => panic!("{line}: {result:?}"),
        }
        listed.insert(fields[0]);
    }
    assert_eq!(listed.len(), files.len(), "every vector is in MANIFEST");

    let heads = fs::read_to_string(dir.join("intact.heads")).unwrap();
    let last = heads
        .lines()
        .last()
        .unwrap()
        .parse::<factlog::Head>()
        .unwrap();
    assert_eq!(verify(&intact().concat()[..]).unwrap().head, last);
}
