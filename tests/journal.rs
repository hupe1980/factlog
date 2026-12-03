//! Story 1 (append and fold back) and story 4 (crash mid-append).

mod common;

use common::{bytes, file, filled, writer};
use factlog::{Digest, Error, Fact, Journal, MAX_BODY_BYTES};

#[test]
fn appended_facts_read_back_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = writer(dir.path(), 0);
    let first = journal.append(Fact::new("a.one", b"1".to_vec())).unwrap();
    assert_eq!(first.seq, 1);
    journal
        .append(Fact::json("a.two", &serde_json::json!({"n": 2})).unwrap())
        .unwrap();
    let head = journal.append(Fact::new("a.three", Vec::new())).unwrap();
    drop(journal);

    let journal = Journal::open(dir.path()).unwrap();
    assert_eq!(journal.head(), head);
    assert_eq!(journal.len(), 3);
    let records: Vec<_> = journal.records().unwrap().map(Result::unwrap).collect();
    let kinds: Vec<_> = records.iter().map(factlog::Record::kind).collect();
    assert_eq!(kinds, ["a.one", "a.two", "a.three"]);
    assert_eq!(records[0].body(), b"1");
    assert_eq!(records[1].body(), br#"{"n":2}"#);
    assert!(records[1].is_json());
    assert_eq!(records[1].json::<serde_json::Value>().unwrap()["n"], 2);
    assert_eq!(records[2].body(), b"");
    assert_eq!(records[0].prev(), Digest::ZERO);
    assert_eq!(records[1].prev(), records[0].digest());
    assert_eq!(records[2].digest(), head.digest);
    assert_eq!(records[0].time(), common::at(0));
}

#[test]
fn json_bodies_are_readable_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = writer(dir.path(), 0);
    journal
        .append(Fact::json("a", &serde_json::json!({"who": "u-1"})).unwrap())
        .unwrap();
    let text = String::from_utf8(bytes(dir.path())).unwrap();
    assert!(text.ends_with(",\"json\":{\"who\":\"u-1\"}}\n"), "{text}");
}

#[test]
fn a_batch_is_one_append() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = writer(dir.path(), 0);
    let head = journal
        .append_all((0..100).map(|i| Fact::new("b", vec![i])))
        .unwrap();
    assert_eq!(head.seq, 100);
    assert_eq!(journal.append_all([]).unwrap(), head);
    let bodies: Vec<_> = journal
        .records_after(98)
        .unwrap()
        .map(|r| r.unwrap().into_body())
        .collect();
    assert_eq!(bodies, [vec![98], vec![99]]);
}

#[test]
fn an_invalid_fact_in_a_batch_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 2);
    let before = bytes(dir.path());
    let head = journal.head();
    for bad in [
        Fact::new("has space", Vec::new()),
        Fact::new("escape\u{1b}[2J", Vec::new()),
        Fact::new("new\nline", Vec::new()),
        Fact::new("", Vec::new()),
        Fact::new("k".repeat(129), Vec::new()),
        Fact::new("k", vec![0; MAX_BODY_BYTES + 1]),
    ] {
        let err = journal
            .append_all([Fact::new("fine", Vec::new()), bad])
            .unwrap_err();
        assert!(
            matches!(err, Error::InvalidKind(_) | Error::TooLarge { .. }),
            "{err}"
        );
    }
    assert_eq!(journal.head(), head);
    assert_eq!(bytes(dir.path()), before);
}

#[test]
fn one_writer_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let journal = filled(dir.path(), 1);
    assert!(matches!(Journal::open(dir.path()), Err(Error::Locked(_))));
    let reader = Journal::open_read_only(dir.path()).unwrap();
    assert_eq!(reader.head(), journal.head());
    let mut reader = reader;
    assert!(matches!(
        reader.append(Fact::new("k", Vec::new())),
        Err(Error::ReadOnly)
    ));
    drop(journal);
    Journal::open(dir.path()).unwrap();
}

#[test]
fn open_and_create_never_guess() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("not-mounted");
    assert!(matches!(Journal::open(&missing), Err(Error::NotFound(_))));
    assert!(matches!(
        Journal::open_read_only(&missing),
        Err(Error::NotFound(_))
    ));
    assert!(!missing.exists());

    drop(Journal::create(&missing).unwrap());
    assert!(matches!(
        Journal::create(&missing),
        Err(Error::AlreadyExists(_))
    ));
    Journal::options().create(true).open(&missing).unwrap();
}

#[test]
fn each_writer_session_has_the_next_term() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = writer(dir.path(), 0);
    assert_eq!(journal.term(), 1);
    journal.append(Fact::new("k", Vec::new())).unwrap();
    drop(journal);
    let mut journal = writer(dir.path(), 1);
    assert_eq!(journal.term(), 2);
    journal.append(Fact::new("k", Vec::new())).unwrap();
    drop(journal);
    let journal = Journal::open_read_only(dir.path()).unwrap();
    assert_eq!(journal.term(), 2);
    let terms: Vec<_> = journal
        .records()
        .unwrap()
        .map(|r| r.unwrap().term())
        .collect();
    assert_eq!(terms, [1, 2]);
}

#[test]
fn reading_beyond_the_head_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let journal = filled(dir.path(), 2);
    assert_eq!(journal.records_after(2).unwrap().count(), 0);
    assert!(matches!(
        journal.records_after(3),
        Err(Error::OutOfRange { seq: 3, head: 2 })
    ));
}

#[test]
fn every_cut_inside_the_last_record_reopens_at_the_previous_head() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 2);
    let previous = journal.head();
    let kept = bytes(dir.path()).len();
    journal
        .append(Fact::new("last", b"the one that tears".to_vec()))
        .unwrap();
    drop(journal);
    let full = bytes(dir.path());

    for cut in kept + 1..full.len() {
        let copy = tempfile::tempdir().unwrap();
        std::fs::write(file(copy.path()), &full[..cut]).unwrap();

        let reader = Journal::open_read_only(copy.path()).unwrap();
        assert_eq!(reader.head(), previous, "cut at {cut}");
        assert_eq!(reader.dropped_bytes(), (cut - kept) as u64);
        assert_eq!(bytes(copy.path()).len(), cut, "a reader never modifies");
        drop(reader);

        let mut writer = Journal::open(copy.path()).unwrap();
        assert_eq!(writer.head(), previous);
        assert_eq!(writer.dropped_bytes(), (cut - kept) as u64);
        assert_eq!(bytes(copy.path()).len(), kept);
        writer.append(Fact::new("again", Vec::new())).unwrap();
        drop(writer);
        let verified = factlog::verify(std::fs::File::open(file(copy.path())).unwrap()).unwrap();
        assert_eq!(verified.head.seq, 3);
    }
}

#[test]
fn a_reader_beside_a_writer_sees_a_verified_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let mut writer = filled(dir.path(), 3);
    let reader = Journal::open_read_only(dir.path()).unwrap();
    writer
        .append_all([Fact::new("k", b"4".to_vec()), Fact::new("k", b"5".to_vec())])
        .unwrap();
    let seqs: Vec<_> = reader
        .records()
        .unwrap()
        .map(|r| r.unwrap().seq())
        .collect();
    assert_eq!(seqs, [1, 2, 3]);
    reader.check(&reader.head()).unwrap();
    let later = Journal::open_read_only(dir.path()).unwrap();
    assert_eq!(later.head(), writer.head());
}

#[test]
fn a_clock_that_goes_backwards_is_recorded_as_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = writer(dir.path(), 10);
    journal.append(Fact::new("k", Vec::new())).unwrap();
    drop(journal);
    let mut journal = writer(dir.path(), 0);
    journal.append(Fact::new("k", Vec::new())).unwrap();
    drop(journal);
    let journal = Journal::open_read_only(dir.path()).unwrap();
    let times: Vec<_> = journal
        .records()
        .unwrap()
        .map(|r| r.unwrap().time())
        .collect();
    assert_eq!(times, [common::at(10), common::at(0)]);
}
