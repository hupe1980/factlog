//! Story 3: detect a cut tail with a published head.

mod common;

use common::{bytes, file, filled, lines};
use factlog::{Digest, Error, Fact, Head, Journal, Verifier};

#[test]
fn a_cut_journal_is_truncated() {
    let dir = tempfile::tempdir().unwrap();
    let published = filled(dir.path(), 5).head();
    let lines = lines(dir.path());
    std::fs::write(file(dir.path()), lines[..3].concat()).unwrap();

    let journal = Journal::open_read_only(dir.path()).unwrap();
    let err = journal.check(&published).unwrap_err();
    assert!(
        matches!(err, Error::Truncated { published: p, journal: j } if p == published && j.seq == 3)
    );
    assert!(err.is_integrity());
    assert!(matches!(
        Verifier::new()
            .head(published)
            .verify(&bytes(dir.path())[..]),
        Err(Error::Truncated { .. })
    ));
}

#[test]
fn a_rewritten_journal_is_forked() {
    let dir = tempfile::tempdir().unwrap();
    let published = filled(dir.path(), 5).head();

    // Rewrite every record with recomputed digests: the chain verifies, the head does not.
    let other = tempfile::tempdir().unwrap();
    let mut forged = common::writer(other.path(), 0);
    forged
        .append_all((0..5).map(|i| Fact::new("test.fact", format!("forged {i}"))))
        .unwrap();
    drop(forged);
    std::fs::copy(file(other.path()), file(dir.path())).unwrap();

    let journal = Journal::open_read_only(dir.path()).unwrap();
    let err = journal.check(&published).unwrap_err();
    assert!(matches!(err, Error::Forked { seq: 5, .. }), "{err}");
    assert!(matches!(
        Verifier::new()
            .head(published)
            .verify(&bytes(dir.path())[..]),
        Err(Error::Forked { seq: 5, .. })
    ));
}

#[test]
fn a_replaced_last_record_is_forked() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 4);
    let published = journal.head();
    drop(journal);
    let mut lines = lines(dir.path());
    lines.pop();
    std::fs::write(file(dir.path()), lines.concat()).unwrap();
    journal = Journal::open(dir.path()).unwrap();
    journal
        .append(Fact::new("test.fact", "another ending"))
        .unwrap();
    assert!(matches!(
        journal.check(&published),
        Err(Error::Forked { seq: 4, .. })
    ));
}

#[test]
fn a_grown_journal_still_holds_its_head() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 5);
    let published = journal.head();
    journal.append(Fact::new("k", Vec::new())).unwrap();
    journal.check(&published).unwrap();
    journal.check(&Head::EMPTY).unwrap();
    Verifier::new()
        .head(published)
        .verify(&bytes(dir.path())[..])
        .unwrap();
    Verifier::new()
        .head(Head::EMPTY)
        .verify(&bytes(dir.path())[..])
        .unwrap();
    let bogus = Head {
        seq: 0,
        digest: Digest::of(b"x"),
    };
    assert!(matches!(
        journal.check(&bogus),
        Err(Error::Forked { seq: 0, .. })
    ));
}

#[test]
fn heads_round_trip_as_text() {
    let head = Head {
        seq: 42,
        digest: Digest::of(b"x"),
    };
    assert_eq!(head.to_string().parse::<Head>().unwrap(), head);
    assert_eq!(Head::EMPTY.to_string(), format!("0:{}", "0".repeat(64)));
    let json = serde_json::to_string(&head).unwrap();
    assert_eq!(json, format!("\"{head}\""));
    assert_eq!(serde_json::from_str::<Head>(&json).unwrap(), head);

    let digest = Digest::of(b"x").to_string();
    for bad in [
        String::new(),
        "42".into(),
        format!("042:{digest}"),
        format!("-1:{digest}"),
        format!(" 42:{digest}"),
        format!("42:{}", digest.to_uppercase()),
        format!("42:{}", &digest[1..]),
        format!("42:{digest}0"),
        format!("18446744073709551616:{digest}"),
    ] {
        assert!(bad.parse::<Head>().is_err(), "{bad:?}");
    }
}
