//! Owed deliveries on the file journal: stories 1 (owe), 2 (settle) and 3 (resume).

mod common;

use common::{bytes, file, filled, writer};
use factlog::{Digest, Error, Fact, Journal, Outcome, Reason, verify};

fn owing(kind: &str, body: &str, to: &[&str]) -> Fact {
    to.iter()
        .fold(Fact::new(kind, body), |fact, to| fact.owe(*to))
}

#[test]
fn a_fact_owes_its_destinations() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 1);
    journal
        .append(owing("seats.granted", "3", &["mailer", "audit"]))
        .unwrap();
    let owed = journal.owed();
    let pairs: Vec<_> = owed.iter().map(|o| (o.seq(), o.to(), o.kind())).collect();
    assert_eq!(
        pairs,
        [
            (2, "audit", "seats.granted"),
            (2, "mailer", "seats.granted")
        ]
    );
    assert_ne!(owed[0].id(), owed[1].id());
    let record = journal.record(2).unwrap();
    assert_eq!(record.owes(), ["mailer", "audit"]);
    assert_eq!(record.body(), b"3");
    assert!(!record.is_reserved());
    assert!(
        String::from_utf8(bytes(dir.path()))
            .unwrap()
            .contains(r#""owes":["mailer","audit"],"prev""#)
    );
}

#[test]
fn a_settled_delivery_is_no_longer_owed_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = writer(dir.path(), 0);
    journal
        .append(owing("k", "x", &["mailer", "audit"]))
        .unwrap();
    let ids: Vec<Digest> = journal.owed().iter().map(factlog::Owed::id).collect();
    let mailer = journal
        .owed()
        .into_iter()
        .find(|o| o.to() == "mailer")
        .unwrap();
    journal.settle(&mailer, Outcome::Delivered).unwrap();
    drop(journal);

    let journal = Journal::open(dir.path()).unwrap();
    let owed = journal.owed();
    assert_eq!(owed.len(), 1);
    assert_eq!(owed[0].to(), "audit");
    assert_eq!(owed[0].id(), ids[0], "the identity survives the restart");
    let outcome = journal.record(2).unwrap();
    assert!(outcome.is_reserved());
    assert_eq!(outcome.kind(), "factlog.delivered");
    assert_eq!(outcome.body(), br#"{"seq":1,"to":"mailer"}"#);
}

#[test]
fn settle_all_is_one_append_and_refuses_what_is_not_owed() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = writer(dir.path(), 0);
    for i in 0..3 {
        journal.append(owing("k", &i.to_string(), &["d"])).unwrap();
    }
    let owed = journal.owed();
    journal.settle(&owed[0], Outcome::Abandoned).unwrap();
    let before = bytes(dir.path());
    let head = journal.head();

    for items in [
        vec![
            (owed[1].clone(), Outcome::Delivered),
            (owed[0].clone(), Outcome::Delivered),
        ],
        vec![
            (owed[1].clone(), Outcome::Delivered),
            (owed[1].clone(), Outcome::Delivered),
        ],
    ] {
        let err = journal.settle_all(items).unwrap_err();
        assert!(matches!(err, Error::NotOwed { .. }), "{err}");
    }
    assert_eq!(journal.head(), head);
    assert_eq!(bytes(dir.path()), before, "nothing was written");
    assert_eq!(journal.owed().len(), 2);

    let settled = journal
        .settle_all(journal.owed().into_iter().map(|o| (o, Outcome::Delivered)))
        .unwrap();
    assert_eq!(settled.seq, head.seq + 2);
    assert_eq!(journal.owed(), []);
}

#[test]
fn only_factlog_writes_reserved_kinds() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 1);
    let before = bytes(dir.path());
    for kind in ["factlog.delivered", "factlog.anything"] {
        let err = journal
            .append(Fact::json(kind, &serde_json::json!({"seq":1,"to":"d"})).unwrap())
            .unwrap_err();
        assert!(matches!(err, Error::ReservedKind(_)), "{err}");
    }
    assert_eq!(bytes(dir.path()), before);
}

#[test]
fn destinations_follow_the_rules() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 0);
    let many: Vec<String> = (0..17).map(|i| format!("d{i}")).collect();
    let cases: Vec<Fact> = vec![
        Fact::new("k", "").owe("has space"),
        Fact::new("k", "").owe(""),
        Fact::new("k", "").owe("d".repeat(65)),
        Fact::new("k", "").owe("esc\u{1b}[2J"),
        Fact::new("k", "").owe("d").owe("d"),
        many.iter()
            .fold(Fact::new("k", ""), |f, d| f.owe(d.as_str())),
    ];
    for fact in cases {
        let err = journal.append(fact).unwrap_err();
        assert!(matches!(err, Error::InvalidDestinations(_)), "{err}");
    }
    journal
        .append(Fact::new("k", "").owe("d".repeat(64)).owe("a.b_c:d/e-F"))
        .unwrap();
    let sixteen = many[..16]
        .iter()
        .fold(Fact::new("k", ""), |f, d| f.owe(d.as_str()));
    journal.append(sixteen).unwrap();
    assert_eq!(journal.owed().len(), 18);
}

#[test]
fn every_cut_of_an_owing_append_owes_both_or_neither() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 2);
    let kept = bytes(dir.path()).len();
    journal.append(owing("k", "decided", &["a", "b"])).unwrap();
    drop(journal);
    let full = bytes(dir.path());
    for cut in kept..=full.len() {
        let copy = tempfile::tempdir().unwrap();
        std::fs::write(file(copy.path()), &full[..cut]).unwrap();
        let journal = Journal::open(copy.path()).unwrap();
        let expected = if cut == full.len() { 2 } else { 0 };
        assert_eq!(journal.owed().len(), expected, "cut at {cut}");
    }
}

#[test]
fn verify_reports_what_is_owed() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 1);
    journal.append(owing("k", "x", &["d"])).unwrap();
    let owed = journal.owed();
    let verified = verify(&bytes(dir.path())[..]).unwrap();
    assert_eq!(verified.owed, owed);
}

#[test]
fn a_reader_cannot_settle() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 0);
    journal.append(owing("k", "x", &["d"])).unwrap();
    let mut reader = Journal::open_read_only(dir.path()).unwrap();
    let owed = reader.owed();
    assert!(matches!(
        reader.settle(&owed[0], Outcome::Delivered),
        Err(Error::ReadOnly)
    ));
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
fn an_outcome_for_nothing_owed_breaks_the_journal() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = writer(dir.path(), 0);
    journal.append(owing("k", "x", &["d"])).unwrap();
    let owed = journal.owed();
    journal.settle(&owed[0], Outcome::Delivered).unwrap();
    drop(journal);
    let lines: Vec<String> = String::from_utf8(bytes(dir.path()))
        .unwrap()
        .split_inclusive('\n')
        .map(str::to_owned)
        .collect();

    // Settled twice.
    let twice = [
        lines[0].clone(),
        lines[1].clone(),
        lines[1].replace("\"seq\":2,", "\"seq\":3,"),
    ];
    match verify(&relink(&twice)[..]) {
        Err(Error::Broken {
            seq: 3,
            reason: Reason::NotOwed,
        }) => {}
        other => panic!("{other:?}"),
    }
    // Never owed.
    let never = [
        lines[0].clone(),
        lines[1].replace(r#""to":"d""#, r#""to":"e""#),
    ];
    assert!(matches!(
        verify(&relink(&never)[..]),
        Err(Error::Broken {
            seq: 2,
            reason: Reason::NotOwed
        })
    ));
    // A reserved kind that is not an outcome.
    let unknown = [
        lines[0].clone(),
        lines[1].replace("factlog.delivered", "factlog.other"),
    ];
    assert!(matches!(
        verify(&relink(&unknown)[..]),
        Err(Error::Broken {
            seq: 2,
            reason: Reason::Reserved
        })
    ));
}

#[test]
fn settlement_matches_identity_before_writing_any_outcome() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Journal::create(dir.path().join("a")).unwrap();
    let mut b = Journal::create(dir.path().join("b")).unwrap();
    a.append(owing("k", "other", &["a", "b", "c"])).unwrap();
    let head = b.append(owing("k", "original", &["a", "b", "c"])).unwrap();
    let owed = b.owed();
    for outcome in [Outcome::Delivered, Outcome::Abandoned] {
        for index in 0..3 {
            let mut items = owed.clone();
            items[index] = a.owed()[index].clone();
            assert!(matches!(
                b.settle_all(items.into_iter().map(|o| (o, outcome))),
                Err(Error::NotOwed { .. })
            ));
            assert_eq!(b.head(), head);
            assert_eq!(b.owed(), owed);
        }
    }
    drop(b);
    let mut reopened = Journal::open(dir.path().join("b")).unwrap();
    reopened.settle(&owed[0], Outcome::Delivered).unwrap();
    assert_eq!(reopened.owed(), owed[1..]);
}
