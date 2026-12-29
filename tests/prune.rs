//! Pruning: the base takes the place of the dropped records, and a record confirms it.

mod common;

use std::{fs, path::Path};

use common::{bytes, file, filled, lines, writer};
use factlog::{Error, Fact, Head, Journal, Outcome, Reason, SigningKey, Verifier, verify};

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn signed(dir: &Path) -> Journal {
    Journal::options()
        .create(true)
        .clock(|| common::at(0))
        .sign_with(key(1))
        .open(dir)
        .unwrap()
}

fn bodies(journal: &Journal, after: u64) -> Vec<Vec<u8>> {
    journal
        .records_after(after)
        .unwrap()
        .map(|r| r.unwrap().body().to_vec())
        .collect()
}

#[test]
fn the_kept_records_and_later_heads_are_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 10);
    let before = lines(dir.path());
    let heads: Vec<Head> = journal
        .records()
        .unwrap()
        .map(|r| r.unwrap())
        .map(|r| Head {
            seq: r.seq(),
            digest: r.digest(),
        })
        .collect();
    let head = journal.prune(6, b"state").unwrap();
    assert_eq!((head.seq, journal.len()), (11, 11));
    assert_eq!(journal.pruned(), heads[5]);

    let after = lines(dir.path());
    assert!(after[0].starts_with(b"{\"v\":1,\"base\":6,"));
    assert_eq!(&after[1..5], &before[6..]);
    assert_eq!(after.len(), 6);
    assert_eq!(journal.size_bytes(), bytes(dir.path()).len() as u64);

    let check = |journal: &Journal| {
        assert_eq!(bodies(journal, 6)[0], b"fact 6");
        assert_eq!(bodies(journal, 8).len(), 3);
        assert_eq!(journal.record(7).unwrap().body(), b"fact 6");
        for (i, published) in heads.iter().enumerate() {
            match (i + 1 < 6, journal.check(published)) {
                (true, Err(Error::Pruned { seq: 6 })) | (false, Ok(())) => {}
                (_, other) => panic!("{}: {other:?}", i + 1),
            }
        }
        for result in [
            journal.records().map(drop),
            journal.records_after(5).map(drop),
            journal.record(6).map(drop),
            journal.record(1).map(drop),
        ] {
            assert!(
                matches!(result, Err(Error::Pruned { seq: 6 })),
                "{result:?}"
            );
        }
        let snapshot = journal.latest_snapshot().unwrap().unwrap();
        assert_eq!(
            (snapshot.head(), snapshot.state()),
            (heads[5], &b"state"[..])
        );
    };
    check(&journal);
    drop(journal);
    check(&Journal::open_read_only(dir.path()).unwrap());
    check(&Journal::options().open_bytes(bytes(dir.path())).unwrap());
    let mut journal = Journal::open(dir.path()).unwrap();
    check(&journal);

    let next = journal.append(Fact::new("k", b"on".to_vec())).unwrap();
    assert_eq!((next.seq, journal.term()), (12, 2));
    let verified = Verifier::new()
        .head(heads[7])
        .verify(&bytes(dir.path())[..])
        .unwrap();
    assert_eq!((verified.head, verified.pruned), (next, heads[5]));
    for (published, wanted) in [(heads[5], true), (heads[4], false)] {
        let result = Verifier::new()
            .head(published)
            .verify(&bytes(dir.path())[..]);
        assert!(match result {
            Ok(_) => wanted,
            Err(Error::Pruned { seq: 6 }) => !wanted,
            _ => false,
        });
    }
}

#[test]
fn prune_again_and_to_the_head() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 5);
    assert!(matches!(
        journal.prune(6, b""),
        Err(Error::OutOfRange { seq: 6, head: 5 })
    ));
    let first = journal.prune(3, b"three").unwrap();
    let image = bytes(dir.path());
    // The same prune again does nothing, and an earlier one is too late.
    assert_eq!(journal.prune(3, b"three").unwrap(), first);
    assert!(matches!(
        journal.prune(2, b"two"),
        Err(Error::Pruned { seq: 3 })
    ));
    assert_eq!(bytes(dir.path()), image);
    // Up to the head, over the first prune's record.
    let head = journal.prune(6, b"six").unwrap();
    assert_eq!((head.seq, journal.pruned()), (7, first));
    assert_eq!(lines(dir.path()).len(), 2);
    drop(journal);
    let journal = Journal::open(dir.path()).unwrap();
    assert_eq!(journal.head(), head);
    let snapshot = journal.latest_snapshot().unwrap().unwrap();
    assert_eq!(snapshot.state(), b"six");
}

#[test]
fn an_empty_journal_has_nothing_to_prune() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = writer(dir.path(), 0);
    assert_eq!(journal.prune(0, b"").unwrap(), Head::EMPTY);
    assert_eq!(bytes(dir.path()), b"");
}

#[test]
fn owed_deliveries_are_never_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = writer(dir.path(), 0);
    journal
        .append_all([
            Fact::new("a", vec![1]).owe("x").owe("y"),
            Fact::new("b", vec![2]),
            Fact::new("c", vec![3]).owe("x"),
        ])
        .unwrap();
    let image = bytes(dir.path());
    assert!(matches!(
        journal.prune(2, b""),
        Err(Error::Owing { seq: 1 })
    ));
    assert_eq!(bytes(dir.path()), image, "a refusal writes nothing");
    let owed = journal.owed();
    journal
        .settle_all([
            (owed[0].clone(), Outcome::Delivered),
            (owed[1].clone(), Outcome::Abandoned),
        ])
        .unwrap();
    // Settled after the cut: the base still carries them, for the outcomes that remain.
    journal.prune(2, b"").unwrap();
    assert_eq!(journal.owed(), owed[2..]);
    drop(journal);
    let mut journal = Journal::open(dir.path()).unwrap();
    assert_eq!(journal.owed(), owed[2..]);
    assert_eq!(verify(&bytes(dir.path())[..]).unwrap().owed, owed[2..]);
    journal.settle(&owed[2], Outcome::Delivered).unwrap();
    // The outcomes are dropped with the records they settle.
    journal.prune(7, b"").unwrap();
    assert!(
        !String::from_utf8(lines(dir.path())[0].clone())
            .unwrap()
            .contains("\"to\"")
    );
}

/// The directory as a crash leaves it after each durable step of a prune.
#[test]
fn a_crash_at_any_step_leaves_the_old_or_the_new_journal() {
    for signing in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let open = |dir: &Path| {
            if signing { signed(dir) } else { writer(dir, 0) }
        };
        let mut journal = open(dir.path());
        for n in 0..6u8 {
            journal.append(Fact::new("n", vec![n])).unwrap();
        }
        drop(journal);
        let old = bytes(dir.path());
        let mut journal = open(dir.path());
        let pruned = journal.prune(4, b"four").unwrap();
        drop(journal);
        let new = lines(dir.path());
        let base = new[0].clone();
        let announced = [
            &old[..],
            &new[new.len() - 1 - usize::from(signing)..].concat(),
        ]
        .concat();
        let kept = Journal::options()
            .open_bytes(bytes(dir.path()))
            .unwrap()
            .pruned();

        // (journal file, base.next, whether the prune is decided)
        let torn = announced.len() - 5;
        for (step, (journal, next, decided)) in [
            (old.clone(), Some(base.clone()), false),
            (announced[..torn].to_vec(), Some(base.clone()), false),
            (announced.clone(), Some(base.clone()), true),
            (bytes(dir.path()), Some(base.clone()), true),
            (bytes(dir.path()), None, true),
        ]
        .into_iter()
        .enumerate()
        {
            let crash = tempfile::tempdir().unwrap();
            fs::write(file(crash.path()), &journal).unwrap();
            if let Some(next) = next {
                fs::write(crash.path().join("base.next"), next).unwrap();
            }
            // A reader never changes anything, and reads the journal at every step.
            let reader = Journal::open_read_only(crash.path()).unwrap();
            assert_eq!(bytes(crash.path()), journal);
            drop(reader);
            let writer = open(crash.path());
            assert_eq!(writer.pruned() == kept, decided, "step {step}");
            if decided {
                assert_eq!(writer.head(), pruned);
                assert_eq!(bytes(crash.path()), bytes(dir.path()), "step {step}");
            } else {
                assert_eq!(bytes(crash.path()), old);
            }
            assert!(!crash.path().join("base.next").exists());
        }
    }
}

/// A later prune that failed half-way took the place of the first one's base.
#[test]
fn a_prune_whose_base_was_lost_can_be_repeated() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 6);
    let old = bytes(dir.path());
    let head = journal.prune(4, b"four").unwrap();
    drop(journal);
    let new = lines(dir.path());
    fs::write(file(dir.path()), [&old[..], new.last().unwrap()].concat()).unwrap();
    let mut journal = Journal::open(dir.path()).unwrap();
    assert_eq!((journal.head(), journal.pruned()), (head, Head::EMPTY));
    assert_eq!(journal.prune(4, b"four").unwrap(), head);
    assert_eq!(lines(dir.path()), new);
    assert_eq!(journal.pruned().seq, 4);
}

#[test]
fn a_reader_beside_the_writer_keeps_what_it_opened() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 8);
    let reader = Journal::open_read_only(dir.path()).unwrap();
    let mut records = reader.records().unwrap();
    records.next().unwrap().unwrap();
    journal.prune(7, b"").unwrap();
    assert_eq!(records.map(Result::unwrap).count(), 7);
    assert_eq!(reader.record(2).unwrap().body(), b"fact 1");
}

fn reason(result: Result<impl Sized, Error>) -> Option<Reason> {
    match result {
        Err(Error::Broken { reason, .. }) => Some(reason),
        _ => None,
    }
}

#[test]
fn a_base_nobody_confirmed_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 9);
    journal.prune(4, b"mine").unwrap();
    let all = lines(dir.path());
    let unconfirmed = all[..all.len() - 1].concat();
    assert_eq!(reason(verify(&unconfirmed[..])), Some(Reason::Unconfirmed));
    assert_eq!(
        reason(Journal::options().open_bytes(unconfirmed)),
        Some(Reason::Unconfirmed)
    );
    // Without the base the chain does not start.
    assert!(reason(verify(&all[1..].concat()[..])).is_some());
    // A base in the middle is no record.
    let middle = [&all[1..2], &all[..1]].concat().concat();
    assert!(reason(verify(&middle[..])).is_some());
}

/// Every single-byte change of a pruned journal is found.
#[test]
fn no_byte_of_a_pruned_journal_can_change() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = writer(dir.path(), 0);
    journal
        .append_all([
            Fact::new("a", vec![1]).owe("x"),
            Fact::new("b", vec![2]),
            Fact::new("c", vec![3]),
        ])
        .unwrap();
    let owed = journal.owed();
    journal.settle(&owed[0], Outcome::Delivered).unwrap();
    let head = journal.prune(3, b"state").unwrap();
    let good = bytes(dir.path());
    let anchored = Verifier::new().exact_head(head);
    anchored.verify(&good[..]).unwrap();
    for i in 0..good.len() {
        for bit in 0..8 {
            let mut bad = good.clone();
            bad[i] ^= 1 << bit;
            assert!(anchored.verify(&bad[..]).is_err(), "byte {i} bit {bit}");
        }
    }
}

#[test]
fn a_trusting_reader_wants_the_prune_signed() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = signed(dir.path());
    for n in 0..5u8 {
        journal.append(Fact::new("n", vec![n])).unwrap();
    }
    let head = journal.prune(6, b"s").unwrap();
    assert_eq!(journal.unsigned(), 0);
    drop(journal);
    let image = bytes(dir.path());
    let trusting = Verifier::new().trust(key(1).public_key());
    assert_eq!(trusting.verify(&image[..]).unwrap().signed_head, head);
    assert_eq!(
        reason(
            Verifier::new()
                .trust(key(2).public_key())
                .verify(&image[..])
        ),
        Some(Reason::Untrusted)
    );
    // Cut off the last signature: the prune record is no longer covered by one.
    let all = lines(dir.path());
    let cut = all[..all.len() - 1].concat();
    assert_eq!(reason(trusting.verify(&cut[..])), Some(Reason::Unconfirmed));
    assert!(
        verify(&cut[..]).is_ok(),
        "without keys there is nothing to miss"
    );
    let reopened = signed(dir.path());
    assert_eq!(reopened.pruned().seq, 6);
    assert_eq!(reopened.signers(), [key(1).public_key()]);
}

#[test]
fn snapshots_before_the_cut_give_way_to_the_base() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 3);
    journal.snapshot(b"at 3").unwrap();
    journal
        .append_all((0..4).map(|n| Fact::new("n", vec![n])))
        .unwrap();
    journal.prune(5, b"at 5").unwrap();
    let files = std::fs::read_dir(dir.path().join("snapshots")).unwrap();
    assert_eq!(files.count(), 0, "a dropped record's state is gone too");
    let state = |journal: &Journal| journal.latest_snapshot().unwrap().unwrap().into_state();
    assert_eq!(state(&journal), b"at 5");
    journal.snapshot(b"at 8").unwrap();
    assert_eq!(state(&journal), b"at 8");
}

#[test]
fn a_reader_and_an_oversized_state_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 3);
    let image = bytes(dir.path());
    assert!(matches!(
        journal.prune(2, &vec![0; factlog::MAX_BODY_BYTES + 1]),
        Err(Error::TooLarge { .. })
    ));
    let mut reader = Journal::open_read_only(dir.path()).unwrap();
    assert!(matches!(reader.prune(2, b""), Err(Error::ReadOnly)));
    let mut copy = Journal::options().open_bytes(image.clone()).unwrap();
    assert!(matches!(copy.prune(2, b""), Err(Error::ReadOnly)));
    assert_eq!(bytes(dir.path()), image);
}

#[test]
fn callers_cannot_write_a_prune_record() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = writer(dir.path(), 0);
    assert!(matches!(
        journal.append(Fact::json("factlog.pruned", &1).unwrap()),
        Err(Error::ReservedKind(_))
    ));
}

#[cfg(feature = "transparency")]
#[test]
fn proofs_after_the_cut_are_the_same_as_without_it() {
    use factlog::transparency::{self, Publisher};

    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(&dir.path().join("j"), 20);
    let mut publisher = Publisher::create(dir.path().join("p"), "log.example", key(3)).unwrap();
    let first = journal.checkpoint(&mut publisher).unwrap();
    journal.append(Fact::new("n", vec![1])).unwrap();
    let whole = journal.tree().clone();
    journal.prune(13, b"").unwrap();
    drop(journal);
    let journal = Journal::open(dir.path().join("j")).unwrap();
    let note = journal.checkpoint(&mut publisher).unwrap();
    for seq in 14..=20 {
        let line = journal.record(seq).unwrap().into_line().unwrap();
        let proof = journal.tlog_proof(seq, &first).unwrap();
        first.verify_proof(seq, &line, &proof).unwrap();
        assert_eq!(
            journal.tree().inclusion_proof(seq, 21).unwrap(),
            whole.inclusion_proof(seq, 21).unwrap()
        );
    }
    let growth = journal.consistency_proof(20, note.size()).unwrap();
    note.verify_extension(&first, &growth).unwrap();
    assert!(matches!(
        journal.tlog_proof(13, &first),
        Err(transparency::Error::Pruned { seq: 13 })
    ));
}
