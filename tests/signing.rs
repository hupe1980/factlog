//! Signed heads on the file journal: stories 1 (sign), 2 (trust), 3 (snapshots).

mod common;

use common::{bytes, file, lines};
use factlog::{
    Digest, Error, Fact, Journal, Outcome, PublicKey, Reason, SigningKey, Verifier, verify,
};

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn signed(dir: &std::path::Path, key: &SigningKey) -> Journal {
    Journal::options()
        .create(true)
        .clock(|| common::at(0))
        .sign_with(key.clone())
        .open(dir)
        .unwrap()
}

fn trusting(dir: &std::path::Path, keys: &[PublicKey]) -> Result<Journal, Error> {
    keys.iter()
        .fold(Journal::options().read_only(true), |o, k| o.trust(*k))
        .open(dir)
}

fn text(lines: &[Vec<u8>]) -> Vec<String> {
    lines
        .iter()
        .map(|l| String::from_utf8(l.clone()).unwrap())
        .collect()
}

/// Recomputes every `prev` after editing lines.
fn relink(lines: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev = Digest::ZERO;
    for line in lines {
        let at = line.find("\"prev\":\"").unwrap() + 8;
        let line = format!("{}{prev}{}", &line[..at], &line[at + 64..]);
        prev = Digest::of(line.as_bytes());
        out.extend_from_slice(line.as_bytes());
    }
    out
}

#[test]
fn every_append_ends_with_a_signature() {
    let dir = tempfile::tempdir().unwrap();
    let k = key(1);
    let mut journal = signed(dir.path(), &k);
    assert_eq!(
        bytes(dir.path()),
        b"",
        "an empty journal is signed on its first append"
    );
    let first = journal.append(Fact::new("k", b"a".to_vec())).unwrap();
    let second = journal
        .append_all([Fact::new("k", b"b".to_vec()), Fact::new("k", b"c".to_vec())])
        .unwrap();
    assert_eq!((first.seq, second.seq), (2, 5));
    assert_eq!(journal.signed_head(), second);
    let lines = text(&lines(dir.path()));
    assert!(lines[1].contains(r#""kind":"factlog.signed""#));
    assert!(lines[1].contains(&format!(r#"{{"key":"{}","sig":""#, k.public_key())));
    let records: Vec<_> = journal.records().unwrap().map(Result::unwrap).collect();
    assert_eq!(records.iter().filter(|r| !r.is_reserved()).count(), 3);

    let verified = Verifier::new()
        .trust(k.public_key())
        .verify(&bytes(dir.path())[..])
        .unwrap();
    assert_eq!((verified.signed_head, verified.unsigned), (second, 0));
}

#[test]
fn a_signing_writer_adopts_an_unsigned_journal() {
    let dir = tempfile::tempdir().unwrap();
    drop(common::filled(dir.path(), 2));
    let journal = signed(dir.path(), &key(1));
    assert_eq!(journal.head().seq, 3);
    assert_eq!(journal.signed_head(), journal.head());
    let reader = trusting(dir.path(), &[key(1).public_key()]).unwrap();
    assert_eq!(reader.head(), journal.head());
}

#[test]
fn once_signed_a_writer_needs_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = signed(dir.path(), &key(1));
    journal.append(Fact::new("k", Vec::new())).unwrap();
    drop(journal);
    assert!(matches!(
        Journal::open(dir.path()),
        Err(Error::SigningRequired)
    ));
    Journal::open_read_only(dir.path()).unwrap();
}

#[test]
fn a_forged_tail_is_not_read_by_a_trusting_reader() {
    let dir = tempfile::tempdir().unwrap();
    let k = key(1);
    let mut journal = signed(dir.path(), &k);
    let head = journal
        .append(Fact::new("k", b"x".to_vec()).owe("mailer"))
        .unwrap();
    drop(journal);

    // Anyone who can write the file appends a well-chained outcome.
    let mut lines = text(&lines(dir.path()));
    let forged = lines[1]
        .replace("\"seq\":2", "\"seq\":3")
        .replace("factlog.signed", "factlog.delivered");
    let body = forged.find("\"json\":").unwrap();
    lines.push(format!(
        "{}\"json\":{{\"seq\":1,\"to\":\"mailer\"}}}}\n",
        &forged[..body]
    ));
    std::fs::write(file(dir.path()), relink(&lines)).unwrap();

    let naive = Journal::open_read_only(dir.path()).unwrap();
    assert_eq!(naive.owed(), [], "an untrusting reader sees the forgery");

    let reader = trusting(dir.path(), &[k.public_key()]).unwrap();
    assert_eq!(reader.head(), head);
    assert_eq!(reader.unsigned(), 1);
    assert_eq!(reader.owed().len(), 1, "the delivery is still owed");
    assert_eq!(reader.records().unwrap().count(), 2);
    let verified = Verifier::new()
        .trust(k.public_key())
        .verify(&bytes(dir.path())[..])
        .unwrap();
    assert_eq!(
        (verified.head, verified.unsigned, verified.owed.len()),
        (head, 1, 1)
    );

    // The signing writer drops the forgery: no trusted writer acknowledged it.
    let mut writer = signed(dir.path(), &k);
    assert_eq!((writer.head(), writer.unsigned()), (head, 1));
    writer
        .settle(&writer.owed()[0], Outcome::Delivered)
        .unwrap();
    verify(&bytes(dir.path())[..]).unwrap();
}

#[test]
fn a_bad_or_untrusted_signature_breaks_the_journal() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = signed(dir.path(), &key(1));
    journal.append(Fact::new("k", Vec::new())).unwrap();
    journal.append(Fact::new("k", Vec::new())).unwrap();
    drop(journal);
    let good = bytes(dir.path());

    assert!(matches!(
        trusting(dir.path(), &[key(2).public_key()]),
        Err(Error::Broken {
            seq: 2,
            reason: Reason::Untrusted
        })
    ));

    let mut lines = text(&lines(dir.path()));
    let at = lines[1].find("\"sig\":\"").unwrap() + 7;
    let flipped = if &lines[1][at..=at] == "0" { "1" } else { "0" };
    lines[1].replace_range(at..=at, flipped);
    let tampered = relink(&lines);
    assert!(matches!(
        verify(&tampered[..]),
        Err(Error::Broken {
            seq: 2,
            reason: Reason::Signature
        })
    ));

    // A valid signature moved to another place signs the wrong head.
    let mut moved = text(&factlog_lines(&good));
    let copy = moved[1].replace("\"seq\":2", "\"seq\":5");
    moved.push(copy);
    assert!(matches!(
        verify(&relink(&moved)[..]),
        Err(Error::Broken {
            seq: 5,
            reason: Reason::Signature
        })
    ));
}

fn factlog_lines(data: &[u8]) -> Vec<Vec<u8>> {
    data.split_inclusive(|&b| b == b'\n')
        .map(<[u8]>::to_vec)
        .collect()
}

#[test]
fn a_crash_before_the_signature_drops_the_unacknowledged_batch() {
    let dir = tempfile::tempdir().unwrap();
    let k = key(1);
    let mut journal = signed(dir.path(), &k);
    let acknowledged = journal.append(Fact::new("k", b"kept".to_vec())).unwrap();
    journal
        .append_all([
            Fact::new("k", b"lost".to_vec()).owe("d"),
            Fact::new("k", b"lost".to_vec()),
        ])
        .unwrap();
    drop(journal);
    // The crash: both records of the batch reached the disk, its signature line did not.
    let mut lines = lines(dir.path());
    lines.pop();
    std::fs::write(file(dir.path()), lines.concat()).unwrap();

    let mut journal = signed(dir.path(), &k);
    assert_eq!((journal.head(), journal.unsigned()), (acknowledged, 2));
    assert_eq!(journal.owed(), []);
    journal.append(Fact::new("k", b"next".to_vec())).unwrap();
    drop(journal);
    let verified = Verifier::new()
        .trust(k.public_key())
        .verify(&bytes(dir.path())[..])
        .unwrap();
    assert_eq!(verified.unsigned, 0);
}

#[test]
fn instances_with_their_own_keys_are_attributable() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (key(1), key(2));
    let mut first = signed(dir.path(), &a);
    first.append(Fact::new("k", Vec::new())).unwrap();
    drop(first);
    let mut second = Journal::options()
        .sign_with(b.clone())
        .trust(a.public_key())
        .open(dir.path())
        .unwrap();
    second.append(Fact::new("k", Vec::new())).unwrap();
    drop(second);
    let lines = text(&lines(dir.path()));
    assert!(lines[1].contains(&a.public_key().to_string()));
    assert!(lines[3].contains(&b.public_key().to_string()));
    trusting(dir.path(), &[a.public_key(), b.public_key()]).unwrap();
}

#[test]
fn trusting_readers_load_only_trusted_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let k = key(1);
    let mut journal = signed(dir.path(), &k);
    journal.append(Fact::new("k", Vec::new())).unwrap();
    journal.snapshot(b"state").unwrap();
    drop(journal);
    let reader = trusting(dir.path(), &[k.public_key()]).unwrap();
    assert_eq!(reader.latest_snapshot().unwrap().unwrap().state(), b"state");

    // The same snapshot with its signature removed, or by another key.
    let path = std::fs::read_dir(dir.path().join("snapshots"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let data = std::fs::read(&path).unwrap();
    let header_end = data.iter().position(|&b| b == b'\n').unwrap();
    let header = String::from_utf8(data[..header_end].to_vec()).unwrap();
    let unsigned = format!("{}}}", &header[..header.find(",\"key\"").unwrap()]);
    for replaced in [
        unsigned,
        header.replace(
            &k.public_key().to_string(),
            &key(2).public_key().to_string(),
        ),
    ] {
        std::fs::write(&path, [replaced.as_bytes(), &data[header_end..]].concat()).unwrap();
        assert_eq!(reader.latest_snapshot().unwrap(), None);
    }
    let naive = Journal::open_read_only(dir.path()).unwrap();
    assert_eq!(
        naive.latest_snapshot().unwrap(),
        None,
        "a signature that does not verify is never accepted"
    );
}

#[test]
fn keys_never_show_their_secret() {
    let k = SigningKey::generate().unwrap();
    let secret = k.to_hex();
    assert_eq!(secret.len(), 64);
    assert_eq!(
        secret.parse::<SigningKey>().unwrap().public_key(),
        k.public_key()
    );
    let dir = tempfile::tempdir().unwrap();
    let options = Journal::options().create(true).sign_with(k.clone());
    let journal = options.clone().open(dir.path()).unwrap();
    for shown in [
        format!("{k:?}"),
        format!("{options:?}"),
        format!("{journal:?}"),
    ] {
        assert!(!shown.contains(&secret), "{shown}");
    }
    assert!(format!("{k:?}").contains(&k.public_key().to_string()));
    assert!("x".repeat(64).parse::<SigningKey>().is_err());
}

/// Two well-chained records forged after the last signature.
fn forged_tail(dir: &std::path::Path, k: &SigningKey) -> factlog::Head {
    let mut journal = signed(dir, k);
    let head = journal.append(Fact::new("k", b"x".to_vec())).unwrap();
    drop(journal);
    let mut lines = text(&lines(dir));
    for seq in [3, 4] {
        lines.push(format!(
            "{{\"v\":1,\"seq\":{seq},\"term\":1,\"time\":\"2026-12-01T00:00:00.000Z\",\"kind\":\"forged\",\"prev\":\"{}\",\"json\":1}}\n",
            "0".repeat(64)
        ));
    }
    std::fs::write(file(dir), relink(&lines)).unwrap();
    head
}

#[test]
fn every_reader_counts_the_same_unsigned_records_and_signers() {
    let dir = tempfile::tempdir().unwrap();
    let k = key(1);
    let signed_head = forged_tail(dir.path(), &k);
    let signers = [k.public_key()];

    // Without trusted keys every reader reads the tail and counts it.
    let directory = Journal::open_read_only(dir.path()).unwrap();
    let copy = Journal::options().open_bytes(bytes(dir.path())).unwrap();
    let stream = verify(&bytes(dir.path())[..]).unwrap();
    for (head, signed, unsigned, keys) in [
        (
            directory.head(),
            directory.signed_head(),
            directory.unsigned(),
            directory.signers(),
        ),
        (
            copy.head(),
            copy.signed_head(),
            copy.unsigned(),
            copy.signers(),
        ),
        (
            stream.head,
            stream.signed_head,
            stream.unsigned,
            &stream.signers[..],
        ),
    ] {
        assert_eq!(
            (head.seq, signed, unsigned, keys),
            (4, signed_head, 2, &signers[..])
        );
    }

    // With them every reader ends at the signature and counts what it left out.
    let directory = trusting(dir.path(), &signers).unwrap();
    let copy = Journal::options()
        .trust(signers[0])
        .open_bytes(bytes(dir.path()))
        .unwrap();
    let stream = Verifier::new()
        .trust(signers[0])
        .verify(&bytes(dir.path())[..])
        .unwrap();
    for (head, unsigned, keys) in [
        (directory.head(), directory.unsigned(), directory.signers()),
        (copy.head(), copy.unsigned(), copy.signers()),
        (stream.head, stream.unsigned, &stream.signers[..]),
    ] {
        assert_eq!((head, unsigned, keys), (signed_head, 2, &signers[..]));
    }
}

#[test]
fn a_writer_without_a_key_counts_its_appends_as_unsigned() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = common::filled(dir.path(), 2);
    assert_eq!(journal.unsigned(), 2);
    journal.append(Fact::new("k", Vec::new())).unwrap();
    assert_eq!((journal.unsigned(), journal.signers().len()), (3, 0));

    // A signing writer adopts them: nothing is unsigned any more.
    drop(journal);
    let k = key(1);
    let journal = signed(dir.path(), &k);
    assert_eq!(
        (journal.unsigned(), journal.signers()),
        (0, &[k.public_key()][..])
    );
}

#[test]
fn a_reader_ignores_its_signing_key() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (key(1), key(2));
    signed(dir.path(), &a)
        .append(Fact::new("k", Vec::new()))
        .unwrap();
    let reader = Journal::options()
        .read_only(true)
        .sign_with(b)
        .open(dir.path())
        .unwrap();
    assert_eq!(reader.signers(), [a.public_key()]);
}

#[test]
fn audit_policies_leave_recovery_prefix_readable() {
    let key = include_str!("../vectors/signed.pub")
        .trim()
        .parse()
        .unwrap();
    let unsigned = &include_bytes!("../vectors/intact.jsonl")[..];
    let verifier = Verifier::new().trust(key);
    assert_eq!(verifier.verify(unsigned).unwrap().head.seq, 0);
    assert!(matches!(
        verifier.clone().require_signature().verify(unsigned),
        Err(Error::MissingSignature { unsigned: 6, .. })
    ));
    let tail = &include_bytes!("../vectors/signed-forged-tail.jsonl")[..];
    assert!(verifier.verify(tail).unwrap().unsigned > 0);
    assert!(matches!(
        verifier.strict().verify(tail),
        Err(Error::Incomplete { .. })
    ));
}
