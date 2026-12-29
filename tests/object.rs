//! The object-store backend: stories 1 (journal in a store), 2 (takeover) and 4 (snapshots
//! and spool), on the in-memory store, a local directory and a fault-injecting store.

#[path = "support/faulty.rs"]
mod faulty;

use std::{sync::Arc, time::Duration};

use factlog::{
    Digest, Error, Fact, Head, MAX_BODY_BYTES, MAX_SEGMENT_BYTES, Reason, object::ObjectJournal,
};
use faulty::{Faults, Faulty};
use futures_util::TryStreamExt;
use object_store::{
    ObjectStore, ObjectStoreExt, PutPayload, local::LocalFileSystem, memory::InMemory, path::Path,
};

const PREFIX: &str = "journals/test";

fn memory() -> Arc<dyn ObjectStore> {
    Arc::new(InMemory::new())
}

async fn created(store: &Arc<dyn ObjectStore>) -> ObjectJournal {
    ObjectJournal::create(store.clone(), PREFIX).await.unwrap()
}

fn segment(n: u64) -> Path {
    Path::from(format!("{PREFIX}/segments/{n:020}.jsonl"))
}

async fn bodies(journal: &ObjectJournal) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut records = journal.records().unwrap();
    while let Some(record) = records.next().await {
        out.push(record.unwrap().into_body());
    }
    out
}

async fn put(store: &Arc<dyn ObjectStore>, path: &Path, bytes: Vec<u8>) {
    store.put(path, PutPayload::from(bytes)).await.unwrap();
}

async fn get(store: &Arc<dyn ObjectStore>, path: &Path) -> Vec<u8> {
    store
        .get(path)
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap()
        .to_vec()
}

async fn round_trip(store: Arc<dyn ObjectStore>) {
    let mut journal = created(&store).await;
    journal
        .append(Fact::new("k", b"one".to_vec()))
        .await
        .unwrap();
    let head = journal
        .append_all([
            Fact::new("k", b"two".to_vec()),
            Fact::new("k", b"three".to_vec()),
        ])
        .await
        .unwrap();
    assert_eq!(head.seq, 3);
    assert_eq!(journal.segments(), 3, "a claim and two batches");
    drop(journal);

    let journal = ObjectJournal::open(store, PREFIX).await.unwrap();
    assert_eq!(journal.head(), head);
    assert_eq!(
        bodies(&journal).await,
        [b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]
    );
    let mut after = journal.records_after(1).unwrap();
    assert_eq!(after.next().await.unwrap().unwrap().seq(), 2);
}

#[tokio::test]
async fn round_trip_in_memory() {
    round_trip(memory()).await;
}

#[tokio::test]
async fn round_trip_on_a_local_directory() {
    let dir = tempfile::tempdir().unwrap();
    round_trip(Arc::new(
        LocalFileSystem::new_with_prefix(dir.path()).unwrap(),
    ))
    .await;
}

#[tokio::test]
async fn concatenated_segments_are_a_journal() {
    let store = memory();
    let mut journal = created(&store).await;
    journal.append(Fact::new("k", b"a".to_vec())).await.unwrap();
    let head = journal
        .append(Fact::json("k", &"b").unwrap())
        .await
        .unwrap();
    let mut paths: Vec<Path> = store
        .list(Some(&Path::from(format!("{PREFIX}/segments"))))
        .map_ok(|m| m.location)
        .try_collect()
        .await
        .unwrap();
    paths.sort();
    let mut all = Vec::new();
    for path in &paths {
        all.extend(get(&store, path).await);
    }
    assert_eq!(factlog::verify(&all[..]).unwrap().head, head);
}

#[tokio::test]
async fn open_and_create_never_guess() {
    let store = memory();
    assert!(matches!(
        ObjectJournal::open(store.clone(), PREFIX).await,
        Err(Error::NotFound(_))
    ));
    assert!(matches!(
        ObjectJournal::open_read_only(store.clone(), PREFIX).await,
        Err(Error::NotFound(_))
    ));
    drop(created(&store).await);
    assert!(matches!(
        ObjectJournal::create(store.clone(), PREFIX).await,
        Err(Error::AlreadyExists(_))
    ));
    ObjectJournal::options()
        .create(true)
        .open(store, PREFIX)
        .await
        .unwrap();
}

#[tokio::test]
async fn foreign_objects_under_the_prefix_are_ignored() {
    let store = memory();
    let mut journal = created(&store).await;
    let head = journal.append(Fact::new("k", Vec::new())).await.unwrap();
    for path in [
        format!("{PREFIX}/segments/README.txt"),
        format!("{PREFIX}/segments/nested/00000000000000000009.jsonl"),
        format!("{PREFIX}/other"),
    ] {
        put(&store, &Path::from(path), b"noise".to_vec()).await;
    }
    let reader = ObjectJournal::open_read_only(store, PREFIX).await.unwrap();
    assert_eq!(reader.head(), head);
}

async fn three_batches(store: &Arc<dyn ObjectStore>) -> Head {
    let mut journal = created(store).await;
    for i in 0..3u8 {
        journal.append(Fact::new("k", vec![i])).await.unwrap();
    }
    journal.head()
}

async fn broken(store: Arc<dyn ObjectStore>) -> (u64, Reason) {
    match ObjectJournal::open_read_only(store, PREFIX).await {
        Err(Error::Broken { seq, reason }) => (seq, reason),
        other => panic!("expected broken, got {other:?}"),
    }
}

#[tokio::test]
async fn a_missing_segment_is_named() {
    let store = memory();
    three_batches(&store).await;
    store.delete(&segment(3)).await.unwrap();
    assert_eq!(
        broken(store).await,
        (2, Reason::MissingSegment { number: 3 })
    );
}

#[tokio::test]
async fn an_edited_segment_is_named() {
    let store = memory();
    three_batches(&store).await;
    let mut bytes = get(&store, &segment(2)).await;
    let at = bytes.len() - 4;
    bytes[at] ^= 1;
    put(&store, &segment(2), bytes).await;
    let (seq, _) = broken(store).await;
    assert!(seq == 1 || seq == 2, "{seq}");
}

#[tokio::test]
async fn a_segment_must_end_with_a_complete_line() {
    let store = memory();
    three_batches(&store).await;
    let mut bytes = get(&store, &segment(4)).await;
    bytes.pop();
    put(&store, &segment(4), bytes).await;
    assert_eq!(
        broken(store).await,
        (
            3,
            Reason::Malformed("a segment that ends with a complete line")
        )
    );
}

#[tokio::test]
async fn an_oversized_segment_is_refused_unread() {
    let store = memory();
    three_batches(&store).await;
    put(&store, &segment(5), vec![b'\n'; MAX_SEGMENT_BYTES + 1]).await;
    assert_eq!(
        broken(store).await,
        (4, Reason::SegmentTooLarge { number: 5 })
    );
}

#[tokio::test]
async fn a_batch_over_the_segment_limit_writes_nothing() {
    let store = memory();
    let mut journal = created(&store).await;
    // Six full binary bodies exceed 64 MiB with base64 and framing.
    let mut facts = (0..9).map(|_| Fact::new("k", vec![0; MAX_BODY_BYTES]));
    let err = journal.append_all(&mut facts).await.unwrap_err();
    assert_eq!(facts.len(), 3);
    assert!(
        matches!(
            err,
            Error::TooLarge {
                limit: MAX_SEGMENT_BYTES,
                ..
            }
        ),
        "{err}"
    );
    assert_eq!(journal.segments(), 1);
    journal.append(Fact::new("k", Vec::new())).await.unwrap();
}

#[tokio::test]
async fn a_segment_changed_after_open_fails_the_read() {
    let store = memory();
    three_batches(&store).await;
    let reader = ObjectJournal::open_read_only(store.clone(), PREFIX)
        .await
        .unwrap();

    // Rewrite segments 3 and 4 as a consistent but different chain.
    let other = memory();
    let mut forged = created(&other).await;
    forged.append(Fact::new("k", vec![0])).await.unwrap();
    forged.append(Fact::new("k", vec![9])).await.unwrap();
    forged.append(Fact::new("k", vec![9])).await.unwrap();
    for n in [3, 4] {
        put(&store, &segment(n), get(&other, &segment(n)).await).await;
    }

    let mut records = reader.records().unwrap();
    assert_eq!(records.next().await.unwrap().unwrap().seq(), 1);
    assert!(matches!(
        records.next().await,
        Some(Err(Error::Broken { seq: 2, .. }))
    ));
    assert!(records.next().await.is_none());
}

#[tokio::test]
async fn a_reader_beside_a_writer_sees_a_verified_prefix() {
    let store = memory();
    let head = three_batches(&store).await;
    let reader = ObjectJournal::open_read_only(store.clone(), PREFIX)
        .await
        .unwrap();
    let mut writer = ObjectJournal::open(store, PREFIX).await.unwrap();
    writer.append(Fact::new("k", vec![3])).await.unwrap();
    assert_eq!(reader.head(), head);
    assert_eq!(bodies(&reader).await.len(), 3);
}

#[tokio::test]
async fn a_new_writer_deposes_the_old_one() {
    let store = memory();
    let mut a = created(&store).await;
    a.append(Fact::new("k", b"a1".to_vec())).await.unwrap();
    assert_eq!(a.term(), 1);

    let mut b = ObjectJournal::open(store.clone(), PREFIX).await.unwrap();
    assert_eq!(b.term(), 3, "the claimed segment number");
    let err = a.append(Fact::new("k", b"a2".to_vec())).await.unwrap_err();
    assert!(matches!(err, Error::Deposed { segment: 3 }), "{err}");
    assert!(matches!(
        a.append(Fact::new("k", Vec::new())).await,
        Err(Error::Deposed { .. })
    ));
    b.append(Fact::new("k", b"b1".to_vec())).await.unwrap();

    let reader = ObjectJournal::open_read_only(store, PREFIX).await.unwrap();
    assert_eq!(bodies(&reader).await, [b"a1".to_vec(), b"b1".to_vec()]);
    let mut records = reader.records().unwrap();
    let mut terms = Vec::new();
    while let Some(r) = records.next().await {
        terms.push(r.unwrap().term());
    }
    assert_eq!(terms, [1, 3]);
}

fn faulty(faults: Faults) -> (Arc<Faulty>, Arc<dyn ObjectStore>) {
    let store = Faulty::new(7, faults);
    let dynamic: Arc<dyn ObjectStore> = store.clone();
    (store, dynamic)
}

#[tokio::test]
async fn an_applied_but_unacknowledged_write_succeeds() {
    let (control, store) = faulty(Faults::default());
    let mut journal = created(&store).await;
    control.set(Faults {
        put_unacknowledged: 1000,
        ..Faults::default()
    });
    let head = journal.append(Fact::new("k", b"x".to_vec())).await.unwrap();
    control.set(Faults::default());
    assert_eq!(head.seq, 1);
    journal.append(Fact::new("k", b"y".to_vec())).await.unwrap();
    let reader = ObjectJournal::open_read_only(store, PREFIX).await.unwrap();
    assert_eq!(bodies(&reader).await, [b"x".to_vec(), b"y".to_vec()]);
}

#[tokio::test]
async fn a_lost_write_is_ruled_out_or_stays_in_doubt() {
    let (control, store) = faulty(Faults::default());
    let mut journal = created(&store).await;
    let lost = Faults {
        put_lost: 1000,
        ..Faults::default()
    };
    // Nothing answers: the write is in doubt until the store does.
    control.set(lost.clone());
    for _ in 0..2 {
        assert!(matches!(
            journal.append(Fact::new("k", b"x".to_vec())).await,
            Err(Error::InDoubt(_))
        ));
        assert!(matches!(journal.refresh().await, Err(Error::InDoubt(_))));
    }
    control.set(Faults::default());
    assert_eq!(journal.refresh().await.unwrap(), Head::EMPTY);

    // The slot of the lost write is taken, so it can never land; the handle goes on.
    let late = Path::from(segment(2).to_string());
    let create = object_store::PutOptions {
        mode: object_store::PutMode::Create,
        ..Default::default()
    };
    assert!(store.put_opts(&late, "late".into(), create).await.is_err());
    journal.append(Fact::new("k", b"z".to_vec())).await.unwrap();
    let reader = ObjectJournal::open_read_only(store, PREFIX).await.unwrap();
    assert_eq!(bodies(&reader).await, [b"z".to_vec()]);
}

#[tokio::test]
async fn a_failed_write_that_did_not_land_can_be_repeated() {
    let (control, store) = faulty(Faults::default());
    let mut journal = created(&store).await;
    for (fault, landed) in [("late", false), ("repeated", true), ("unread", true)] {
        let before = journal.head();
        control.set(Faults {
            put_late: if fault == "late" { 300 } else { 0 },
            put_repeated: if fault == "repeated" { 1000 } else { 0 },
            put_unacknowledged: if fault == "unread" { 1000 } else { 0 },
            read_fails: if fault == "unread" { 1000 } else { 0 },
            ..Faults::default()
        });
        let mut result = journal.append(Fact::new("k", b"x".to_vec())).await;
        while fault == "late" && result.is_ok() {
            result = journal.append(Fact::new("k", b"x".to_vec())).await;
        }
        let expected = journal.head();
        match fault {
            "late" => assert!(matches!(result, Err(Error::Store(_) | Error::InDoubt(_)))),
            "repeated" => assert_eq!(result.unwrap(), expected),
            _ => assert!(matches!(result, Err(Error::InDoubt(_)))),
        }
        control.set(Faults::default());
        control.deliver(true).await;
        let head = journal.refresh().await.unwrap();
        assert_eq!(
            head.seq > before.seq,
            landed || expected != before,
            "{fault}"
        );
        let reader = ObjectJournal::open_read_only(store.clone(), PREFIX)
            .await
            .unwrap();
        assert_eq!(reader.head(), head, "{fault}");
    }
}

#[tokio::test]
async fn a_cancelled_append_is_resolved_not_mistaken_for_a_takeover() {
    let (control, store) = faulty(Faults::default());
    let mut journal = created(&store).await;
    control.set(Faults {
        hang_next_put: true,
        ..Faults::default()
    });
    let cancelled = tokio::time::timeout(
        Duration::from_millis(50),
        journal.append(Fact::new("k", b"x".to_vec())),
    )
    .await;
    assert!(cancelled.is_err(), "the append was cancelled");

    let head = journal.append(Fact::new("k", b"y".to_vec())).await.unwrap();
    assert_eq!(head.seq, 2, "the cancelled write landed and was adopted");
    let reader = ObjectJournal::open_read_only(store, PREFIX).await.unwrap();
    assert_eq!(bodies(&reader).await, [b"x".to_vec(), b"y".to_vec()]);
}

#[tokio::test]
async fn a_store_that_ignores_conditional_create_is_refused() {
    let (_, store) = faulty(Faults {
        ignore_create: true,
        ..Faults::default()
    });
    let err = ObjectJournal::options()
        .create(true)
        .open(store, PREFIX)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Unsupported(_)), "{err}");
}

#[tokio::test]
async fn a_writer_that_never_wins_a_claim_gives_up() {
    let (control, store) = faulty(Faults::default());
    drop(created(&store).await);
    control.set(Faults {
        refuse_creates: true,
        ..Faults::default()
    });
    assert!(matches!(
        ObjectJournal::open(store, PREFIX).await,
        Err(Error::Busy)
    ));
}

#[tokio::test]
async fn a_cut_or_rewritten_journal_fails_the_head_check() {
    let store = memory();
    let published = three_batches(&store).await;
    let journal = ObjectJournal::open_read_only(store.clone(), PREFIX)
        .await
        .unwrap();
    journal.check(&published).await.unwrap();
    journal.check(&Head::EMPTY).await.unwrap();
    let middle = Head {
        seq: 2,
        ..published
    };
    assert!(matches!(
        journal.check(&middle).await,
        Err(Error::Forked { seq: 2, .. })
    ));

    store.delete(&segment(4)).await.unwrap();
    let cut = ObjectJournal::open_read_only(store.clone(), PREFIX)
        .await
        .unwrap();
    assert!(matches!(
        cut.check(&published).await,
        Err(Error::Truncated { .. })
    ));

    let other = memory();
    let mut forged = created(&other).await;
    for i in 0..3u8 {
        forged.append(Fact::new("k", vec![i + 10])).await.unwrap();
    }
    for n in 1..=4 {
        put(&store, &segment(n), get(&other, &segment(n)).await).await;
    }
    let rewritten = ObjectJournal::open_read_only(store, PREFIX).await.unwrap();
    assert!(matches!(
        rewritten.check(&published).await,
        Err(Error::Forked { seq: 3, .. })
    ));
}

#[tokio::test]
async fn snapshots_bound_the_replay_and_fall_back() {
    let store = memory();
    let mut journal = created(&store).await;
    journal
        .append_all((0..10u8).map(|i| Fact::new("k", vec![i])))
        .await
        .unwrap();
    journal.snapshot(b"older").await.unwrap();
    journal.append(Fact::new("k", vec![10])).await.unwrap();
    journal.snapshot(b"at 11").await.unwrap();
    journal.append(Fact::new("k", vec![11])).await.unwrap();
    journal.snapshot(b"at 12").await.unwrap();
    drop(journal);

    let journal = ObjectJournal::open(store.clone(), PREFIX).await.unwrap();
    let snapshot = journal.latest_snapshot().await.unwrap().unwrap();
    assert_eq!((snapshot.seq(), snapshot.state()), (12, &b"at 12"[..]));
    let snapshots: Vec<_> = store
        .list(Some(&Path::from(format!("{PREFIX}/snapshots"))))
        .try_collect()
        .await
        .unwrap();
    assert_eq!(snapshots.len(), 2, "the newest two are kept");

    let newest = Path::from(format!("{PREFIX}/snapshots/{:020}.snap", 12));
    let mut bytes = get(&store, &newest).await;
    *bytes.last_mut().unwrap() ^= 1;
    put(&store, &newest, bytes).await;
    let snapshot = journal.latest_snapshot().await.unwrap().unwrap();
    assert_eq!(snapshot.seq(), 11);
    let mut after = journal.records_after(snapshot.seq()).unwrap();
    assert_eq!(after.next().await.unwrap().unwrap().body(), [11]);
    assert!(after.next().await.is_none());
}

#[tokio::test]
async fn the_spool_erases_and_never_returns_changed_bytes() {
    let store = memory();
    let mut journal = created(&store).await;
    let person = journal.spool().put(b"Ada, ada@example.org").await.unwrap();
    journal
        .append(Fact::new("contact.added", person.to_string()))
        .await
        .unwrap();
    assert_eq!(
        journal.spool().get(&person).await.unwrap().as_deref(),
        Some(&b"Ada, ada@example.org"[..])
    );
    let again = journal.spool().put(b"Ada, ada@example.org").await.unwrap();
    assert_ne!(person, again);
    assert_ne!(
        person.to_string(),
        Digest::of(b"Ada, ada@example.org").to_string()
    );

    let path = Path::from(format!("{PREFIX}/spool/{again}"));
    let mut bytes = get(&store, &path).await;
    *bytes.last_mut().unwrap() ^= 1;
    put(&store, &path, bytes).await;
    assert!(matches!(
        journal.spool().get(&again).await,
        Err(Error::SpoolCorrupt(_))
    ));

    assert!(journal.spool().erase(&person).await.unwrap());
    assert!(!journal.spool().erase(&person).await.unwrap());
    assert_eq!(journal.spool().get(&person).await.unwrap(), None);
    assert!(
        store
            .head(&Path::from(format!("{PREFIX}/spool/{person}")))
            .await
            .is_err()
    );

    let head = journal.head();
    let reader = ObjectJournal::open_read_only(store, PREFIX).await.unwrap();
    assert_eq!(reader.head(), head, "the journal still verifies");
    assert!(matches!(
        reader.spool().put(b"x").await,
        Err(Error::ReadOnly)
    ));
}

#[tokio::test]
async fn a_takeover_resumes_every_owed_delivery() {
    let store = memory();
    let mut a = created(&store).await;
    a.append(Fact::new("k", b"x".to_vec()).owe("mailer").owe("audit"))
        .await
        .unwrap();
    a.append(Fact::new("k", b"y".to_vec()).owe("mailer"))
        .await
        .unwrap();
    let owed = a.owed();
    a.settle(&owed[0], factlog::Outcome::Delivered)
        .await
        .unwrap();
    let before: Vec<_> = a.owed();
    assert_eq!(before.len(), 2);

    let mut b = ObjectJournal::open(store.clone(), PREFIX).await.unwrap();
    assert_eq!(b.owed(), before, "the same deliveries, with the same ids");
    assert!(matches!(
        a.settle(&before[0], factlog::Outcome::Delivered).await,
        Err(Error::Deposed { .. })
    ));

    let segments = b.segments();
    b.settle_all(before.into_iter().map(|o| (o, factlog::Outcome::Delivered)))
        .await
        .unwrap();
    assert_eq!(
        b.segments(),
        segments + 1,
        "one segment for the whole settlement"
    );
    assert_eq!(b.owed(), []);
    assert_eq!(b.record(1).await.unwrap().owes(), ["mailer", "audit"]);
    assert!(matches!(b.record(99).await, Err(Error::OutOfRange { .. })));

    let reader = ObjectJournal::open_read_only(store, PREFIX).await.unwrap();
    assert_eq!(reader.owed(), []);
}

#[tokio::test]
async fn an_unacknowledged_settlement_is_adopted() {
    let (control, store) = faulty(Faults::default());
    let mut journal = created(&store).await;
    journal
        .append(Fact::new("k", b"x".to_vec()).owe("d"))
        .await
        .unwrap();
    let owed = journal.owed();
    control.set(Faults {
        put_unacknowledged: 1000,
        ..Faults::default()
    });
    journal
        .settle(&owed[0], factlog::Outcome::Delivered)
        .await
        .unwrap();
    control.set(Faults::default());
    assert_eq!(journal.owed(), []);
    let reader = ObjectJournal::open_read_only(store, PREFIX).await.unwrap();
    assert_eq!(reader.owed(), []);
}

#[tokio::test]
async fn signed_object_journals_cut_and_refuse_forged_tails() {
    let store = memory();
    let k = factlog::SigningKey::from_bytes(&[1; 32]);
    let open = |key: Option<&factlog::SigningKey>| {
        let options = ObjectJournal::options().create(true);
        match key {
            Some(key) => options.sign_with(key.clone()),
            None => options,
        }
    };
    let mut writer = open(Some(&k)).open(store.clone(), PREFIX).await.unwrap();
    let head = writer
        .append(Fact::new("k", b"x".to_vec()).owe("mailer"))
        .await
        .unwrap();
    assert_eq!(writer.signed_head(), head);
    drop(writer);

    // A forged, well-chained outcome in a segment of its own.
    let reader = ObjectJournal::open_read_only(store.clone(), PREFIX)
        .await
        .unwrap();
    let next = reader.segments() + 1;
    let forged = format!(
        "{{\"v\":1,\"seq\":{},\"term\":9,\"time\":\"2026-12-01T00:00:00.000Z\",\"kind\":\"factlog.delivered\",\"prev\":\"{}\",\"json\":{{\"seq\":1,\"to\":\"mailer\"}}}}\n",
        head.seq + 1,
        head.digest
    );
    put(&store, &segment(next), forged.into_bytes()).await;

    let naive = ObjectJournal::open_read_only(store.clone(), PREFIX)
        .await
        .unwrap();
    assert_eq!(
        (naive.head().seq, naive.unsigned(), naive.signers()),
        (head.seq + 1, 1, &[k.public_key()][..])
    );

    let trusting = ObjectJournal::options()
        .read_only(true)
        .trust(k.public_key())
        .open(store.clone(), PREFIX)
        .await
        .unwrap();
    assert_eq!(
        (trusting.head(), trusting.unsigned(), trusting.owed().len()),
        (head, 1, 1)
    );
    let mut records = trusting.records().unwrap();
    let mut n = 0;
    while let Some(r) = records.next().await {
        r.unwrap();
        n += 1;
    }
    assert_eq!(n, 2, "the fact and its signature, not the forgery");

    assert!(matches!(
        open(Some(&k)).open(store.clone(), PREFIX).await,
        Err(Error::Broken {
            reason: Reason::Unsigned,
            ..
        })
    ));
    assert!(matches!(
        open(None).open(store, PREFIX).await,
        Err(Error::SigningRequired)
    ));
}

#[tokio::test]
async fn a_takeover_between_signing_instances() {
    let store = memory();
    let (a, b) = (
        factlog::SigningKey::from_bytes(&[1; 32]),
        factlog::SigningKey::from_bytes(&[2; 32]),
    );
    let mut first = ObjectJournal::options()
        .create(true)
        .sign_with(a.clone())
        .open(store.clone(), PREFIX)
        .await
        .unwrap();
    first.append(Fact::new("k", b"a".to_vec())).await.unwrap();
    let mut second = ObjectJournal::options()
        .sign_with(b.clone())
        .trust(a.public_key())
        .open(store.clone(), PREFIX)
        .await
        .unwrap();
    second.append(Fact::new("k", b"b".to_vec())).await.unwrap();
    assert!(matches!(
        first.append(Fact::new("k", Vec::new())).await,
        Err(Error::Deposed { .. })
    ));
    second.snapshot(b"state").await.unwrap();

    let reader = ObjectJournal::options()
        .read_only(true)
        .trust(a.public_key())
        .trust(b.public_key())
        .open(store.clone(), PREFIX)
        .await
        .unwrap();
    assert_eq!(
        (reader.unsigned(), reader.signed_head()),
        (0, reader.head())
    );
    assert_eq!(reader.signers(), [a.public_key(), b.public_key()]);
    assert_eq!(second.signers(), [a.public_key(), b.public_key()]);
    assert_eq!(
        reader.latest_snapshot().await.unwrap().unwrap().state(),
        b"state"
    );
    let only_a = ObjectJournal::options()
        .read_only(true)
        .trust(a.public_key())
        .open(store, PREFIX)
        .await;
    assert!(matches!(
        only_a,
        Err(Error::Broken {
            reason: Reason::Untrusted,
            ..
        })
    ));
}

#[tokio::test]
async fn a_merged_journal_opens_from_a_few_objects() {
    let (control, store) = faulty(Faults::default());
    let mut journal = created(&store).await;
    for i in 1..=2_500u32 {
        journal
            .append(Fact::new("k", i.to_be_bytes().to_vec()))
            .await
            .unwrap();
        if i % 100 == 0 {
            journal.merge().await.unwrap();
        }
    }
    assert!(chunks(&store).await.len() <= 6, "replaced chunks are gone");
    let head = journal.head();
    drop(journal);

    control.take_gets();
    let reader = ObjectJournal::open_read_only(store.clone(), PREFIX)
        .await
        .unwrap();
    let read = control.take_gets();
    assert_eq!(reader.head(), head);
    assert!(read <= 6, "opening read {read} objects");
    assert_eq!(bodies(&reader).await.len(), 2_500);

    // Every segment is still there, and the segments alone are still the journal.
    let mut paths: Vec<Path> = store
        .list(Some(&Path::from(format!("{PREFIX}/segments"))))
        .map_ok(|m| m.location)
        .try_collect()
        .await
        .unwrap();
    assert_eq!(paths.len() as u64, reader.segments());
    paths.sort();
    let mut all = Vec::new();
    for path in &paths {
        all.extend(get(&store, path).await);
    }
    assert_eq!(factlog::verify(&all[..]).unwrap().head, head);
}

async fn chunks(store: &Arc<dyn ObjectStore>) -> Vec<Path> {
    let mut paths: Vec<Path> = store
        .list(Some(&Path::from(format!("{PREFIX}/chunks"))))
        .map_ok(|m| m.location)
        .try_collect()
        .await
        .unwrap();
    paths.sort();
    paths
}

#[tokio::test]
async fn a_merge_runs_when_asked() {
    let store = memory();
    let mut journal = created(&store).await;
    for i in 0..5u8 {
        journal.append(Fact::new("k", vec![i])).await.unwrap();
    }
    assert_eq!(chunks(&store).await, Vec::<Path>::new());
    assert_eq!(journal.merge().await.unwrap(), Some((1, 6)));
    assert_eq!(
        journal.merge().await.unwrap(),
        None,
        "nothing left to merge"
    );
    journal.append(Fact::new("k", vec![5])).await.unwrap();
    assert_eq!(bodies(&journal).await.len(), 6);
    let reader = ObjectJournal::open_read_only(store, PREFIX).await.unwrap();
    assert_eq!(reader.head(), journal.head());
}

#[tokio::test]
async fn a_chunk_that_lies_breaks_the_journal() {
    let store = memory();
    let mut journal = created(&store).await;
    for i in 0..3u8 {
        journal.append(Fact::new("k", vec![i])).await.unwrap();
    }
    journal.merge().await.unwrap();
    journal.append(Fact::new("k", vec![3])).await.unwrap();
    let head = journal.head();
    drop(journal);
    let chunk = chunks(&store).await.remove(0);
    let original = get(&store, &chunk).await;

    let mut flipped = original.clone();
    let at = flipped.len() / 2;
    flipped[at] ^= 1;
    put(&store, &chunk, flipped).await;
    assert!(matches!(
        ObjectJournal::open_read_only(store.clone(), PREFIX).await,
        Err(Error::Broken { .. })
    ));

    // A consistent chunk of another history: the next real segment does not link to it.
    let other = memory();
    let mut forged = created(&other).await;
    for i in 0..3u8 {
        forged.append(Fact::new("k", vec![i + 100])).await.unwrap();
    }
    forged.merge().await.unwrap();
    put(&store, &chunk, get(&other, &chunks(&other).await[0]).await).await;
    assert!(matches!(
        ObjectJournal::open_read_only(store.clone(), PREFIX).await,
        Err(Error::Broken {
            seq: 4,
            reason: Reason::Prev
        })
    ));

    // Without the chunk, the segments are read.
    store.delete(&chunk).await.unwrap();
    let reader = ObjectJournal::open_read_only(store, PREFIX).await.unwrap();
    assert_eq!(reader.head(), head);
}

#[tokio::test]
async fn an_oversized_chunk_is_ignored() {
    let store = memory();
    let mut journal = created(&store).await;
    journal.append(Fact::new("k", Vec::new())).await.unwrap();
    drop(journal);
    let path = Path::from(format!("{PREFIX}/chunks/{:020}-{:020}.jsonl", 1, 2));
    put(&store, &path, vec![b'\n'; factlog::MAX_CHUNK_BYTES + 1]).await;
    let reader = ObjectJournal::open_read_only(store, PREFIX).await.unwrap();
    assert_eq!(reader.len(), 1, "read from the segments");
}

#[tokio::test]
async fn merging_writers_agree_or_refuse() {
    let store = memory();
    let mut a = created(&store).await;
    for i in 0..3u8 {
        a.append(Fact::new("k", vec![i])).await.unwrap();
    }
    // Someone else's chunk for the exact range, with other bytes: the merge refuses it.
    let range = Path::from(format!("{PREFIX}/chunks/{:020}-{:020}.jsonl", 1, 4));
    put(&store, &range, b"not these bytes\n".to_vec()).await;
    assert!(matches!(a.merge().await, Err(Error::Broken { .. })));
    store.delete(&range).await.unwrap();

    // A former writer that does not know it yet and its successor both merge.
    let mut b = ObjectJournal::open(store.clone(), PREFIX).await.unwrap();
    a.merge().await.unwrap();
    b.merge().await.unwrap();
    b.append(Fact::new("k", vec![3])).await.unwrap();
    let reader = ObjectJournal::open_read_only(store, PREFIX).await.unwrap();
    assert_eq!(reader.head(), b.head());
    assert_eq!(bodies(&reader).await.len(), 4);
}

#[tokio::test]
async fn a_foreign_delivery_cannot_settle_an_object_obligation() {
    let mut a = created(&memory()).await;
    let mut b = created(&memory()).await;
    a.append(Fact::new("k", vec![1]).owe("dest")).await.unwrap();
    let head = b.append(Fact::new("k", vec![2]).owe("dest")).await.unwrap();
    for outcome in [factlog::Outcome::Delivered, factlog::Outcome::Abandoned] {
        assert!(matches!(
            b.settle(&a.owed()[0], outcome).await,
            Err(Error::NotOwed { .. })
        ));
        assert_eq!(b.head(), head);
        assert_eq!(b.owed().len(), 1);
    }
}

#[tokio::test]
async fn inconsistent_piece_responses_fail_before_exposing_records() {
    let store = Faulty::new(1, Faults::default());
    let backend: Arc<dyn ObjectStore> = store.clone();
    let mut writer = created(&backend).await;
    writer.append(Fact::new("k", vec![1])).await.unwrap();
    for fault in ["size", "range", "short", "long"] {
        store.set(Faults {
            bad_get: Some(fault),
            ..Faults::default()
        });
        assert!(
            matches!(
                writer.record(1).await,
                Err(Error::Broken {
                    reason: Reason::Changed,
                    ..
                })
            ),
            "{fault}"
        );
        assert!(
            ObjectJournal::open_read_only(backend.clone(), PREFIX)
                .await
                .is_err(),
            "{fault}"
        );
    }
}

#[tokio::test]
async fn stalled_first_piece_retains_request_and_byte_reservations() {
    use futures_util::FutureExt;
    let (control, store) = faulty(Faults::default());
    let mut writer = created(&store).await;
    for n in 0..20 {
        writer.append(Fact::new("k", vec![n])).await.unwrap();
    }
    control.take_gets();
    for (mode, expected) in [("stall", 16), ("large", 4)] {
        control.set(Faults {
            bad_get: Some(mode),
            ..Faults::default()
        });
        for _ in 0..3 {
            // Later GETs can finish, but the first claim stays pending. Drop
            // the entire window at that point and retry from scratch.
            let open = ObjectJournal::open_read_only(store.clone(), PREFIX);
            assert!(open.now_or_never().is_none());
            assert_eq!(control.take_gets(), expected);
        }
    }
    control.set(Faults::default());
    let reader = ObjectJournal::open_read_only(store, PREFIX).await.unwrap();
    assert_eq!(reader.head(), writer.head());
    assert_eq!(control.take_gets(), writer.segments() - 1, "not the claim");
}

#[tokio::test]
async fn inconsistent_readback_never_confirms_or_reuses_a_pending_slot() {
    for fault in ["size", "range", "short", "long"] {
        let (control, store) = faulty(Faults::default());
        let mut writer = created(&store).await;
        control.set(Faults {
            bad_get: Some(fault),
            put_unacknowledged: 1000,
            ..Faults::default()
        });
        assert!(matches!(
            writer.append(Fact::new("one", vec![1])).await,
            Err(Error::InDoubt(_))
        ));
        control.set(Faults::default());
        assert_eq!(writer.refresh().await.unwrap().seq, 1);
        let reopened = ObjectJournal::open_read_only(store, PREFIX).await.unwrap();
        assert_eq!(bodies(&reopened).await, vec![vec![1]]);
    }
}

#[tokio::test]
async fn reverse_completion_reports_the_first_corruption_in_order() {
    let (control, store) = faulty(Faults::default());
    three_batches(&store).await;
    put(&store, &segment(2), b"unfinished".to_vec()).await;
    put(&store, &segment(3), b"invalid\n".to_vec()).await;
    control.set(Faults {
        bad_get: Some("reverse"),
        ..Faults::default()
    });
    let failure = tokio::time::timeout(Duration::from_secs(3), broken(store))
        .await
        .unwrap();
    assert_eq!(
        failure,
        (
            1,
            Reason::Malformed("a segment that ends with a complete line")
        )
    );
}

#[tokio::test]
async fn object_reopen_preserves_raw_json_spelling() {
    let store = memory();
    let mut journal = created(&store).await;
    let value = r#"{ "n": -0.00e+2 }"#;
    journal
        .append(Fact::raw_json("k", value).unwrap())
        .await
        .unwrap();
    drop(journal);
    let journal = ObjectJournal::open(store, PREFIX).await.unwrap();
    let record = journal.record(1).await.unwrap();
    assert!(record.is_json());
    assert_eq!(record.body(), value.as_bytes());
}

#[tokio::test]
#[ignore = "timing trial with simulated remote latency"]
async fn maintenance_latency() {
    use std::time::Instant;
    let (control, store) = faulty(Faults {
        latency: Duration::from_millis(2),
        ..Faults::default()
    });
    let mut journal = created(&store).await;
    let (mut writes, mut merges) = (Vec::new(), Vec::new());
    for i in 1..=2_000 {
        let start = Instant::now();
        let fact = Fact::new("one", vec![42; 256]);
        journal.append(fact).await.unwrap();
        writes.push(start.elapsed());
        if i % 100 == 0 {
            let start = Instant::now();
            journal.merge().await.unwrap().unwrap();
            merges.push(start.elapsed());
        }
    }
    writes.sort();
    merges.sort();
    control.take_gets();
    let start = Instant::now();
    let reopened = ObjectJournal::open_read_only(store, PREFIX).await.unwrap();
    let opened = start.elapsed();
    let gets = control.take_gets();
    let start = Instant::now();
    reopened.record(1_000).await.unwrap();
    eprintln!(
        "2000 writes p50 {:?}, p99 {:?}; 20 merges p50 {:?}, max {:?}; open {opened:?} with {gets} GETs; one record {:?}",
        writes[999],
        writes[1979],
        merges[9],
        merges[19],
        start.elapsed()
    );
}

#[tokio::test]
async fn terminal_chunk_index_never_wraps() {
    let store = memory();
    let path = Path::from(format!("{PREFIX}/chunks/{:020}-{:020}.jsonl", 1, u64::MAX));
    put(&store, &path, Vec::new()).await;
    ObjectJournal::open_read_only(store.clone(), PREFIX)
        .await
        .unwrap();
    assert!(matches!(
        ObjectJournal::open(store.clone(), PREFIX).await,
        Err(Error::Exhausted)
    ));
    assert!(store.head(&segment(0)).await.is_err());
}

#[tokio::test]
async fn exhausted_term_refuses_a_claim_before_writing() {
    let store = memory();
    let mut journal = created(&store).await;
    journal.append(Fact::new("one", vec![])).await.unwrap();
    let bytes = String::from_utf8(get(&store, &segment(2)).await).unwrap();
    let changed = bytes.replace("\"term\":1,", &format!("\"term\":{},", u64::MAX));
    put(&store, &segment(2), changed.into_bytes()).await;
    ObjectJournal::open_read_only(store.clone(), PREFIX)
        .await
        .unwrap();
    assert!(matches!(
        ObjectJournal::open(store.clone(), PREFIX).await,
        Err(Error::Exhausted)
    ));
    assert!(store.head(&segment(3)).await.is_err());
}

#[tokio::test]
async fn last_slot_remains_auditable_after_merge() {
    let store = memory();
    let path = Path::from(format!(
        "{PREFIX}/chunks/{:020}-{:020}.jsonl",
        1,
        u64::MAX - 2
    ));
    put(&store, &path, Vec::new()).await;
    let mut writer = ObjectJournal::open(store.clone(), PREFIX).await.unwrap();
    let head = writer.append(Fact::new("last", vec![])).await.unwrap();
    assert!(matches!(
        writer.append(Fact::new("extra", vec![])).await,
        Err(Error::Exhausted)
    ));
    assert_eq!(writer.merge().await.unwrap(), Some((1, u64::MAX)));
    let reader = ObjectJournal::open_read_only(store.clone(), PREFIX)
        .await
        .unwrap();
    assert_eq!(reader.segments(), u64::MAX);
    assert_eq!(reader.unmerged_segments(), 0);
    assert_eq!(reader.head(), head);
    assert!(store.head(&segment(0)).await.is_err());
}

#[tokio::test]
async fn default_appends_leave_maintenance_to_the_caller() {
    let (control, store) = faulty(Faults::default());
    let mut writer = created(&store).await;
    control.take_gets();
    control.set(Faults {
        bad_get: Some("stall"),
        ..Faults::default()
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        for _ in 0..1001 {
            writer.append(Fact::new("k", vec![])).await.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(control.take_gets(), 0);
    assert_eq!(writer.unmerged_segments(), 1002);
    control.set(Faults::default());
    assert_eq!(writer.merge().await.unwrap(), Some((1, 1002)));
    assert_eq!(writer.unmerged_segments(), 0);
}

#[tokio::test]
async fn cancelled_merge_is_bounded_and_retries_only_identical_bytes() {
    use futures_util::FutureExt;
    let (control, store) = faulty(Faults::default());
    let mut writer = created(&store).await;
    for i in 0..20 {
        writer.append(Fact::new("k", vec![i])).await.unwrap();
    }
    control.take_gets();
    control.set(Faults {
        bad_get: Some("stall"),
        ..Faults::default()
    });
    assert!(writer.merge().now_or_never().is_none());
    assert_eq!(control.take_gets(), 16);
    assert_eq!(chunks(&store).await, [] as [Path; 0]);
    control.set(Faults {
        hang_next_put: true,
        ..Faults::default()
    });
    assert!(writer.merge().now_or_never().is_none());
    assert_eq!(writer.unmerged_segments(), 21);
    control.set(Faults::default());
    let paths = chunks(&store).await;
    assert_eq!(paths.len(), 1);
    let mut bytes = get(&store, &paths[0]).await;
    bytes[0] ^= 1;
    put(&store, &paths[0], bytes.clone()).await;
    assert!(matches!(
        writer.merge().await,
        Err(Error::Broken {
            reason: Reason::Changed,
            ..
        })
    ));
    assert_eq!(writer.unmerged_segments(), 21);
    bytes[0] ^= 1;
    put(&store, &paths[0], bytes).await;
    control.set(Faults {
        bad_get: Some("reverse"),
        ..Faults::default()
    });
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), writer.merge())
            .await
            .unwrap()
            .unwrap(),
        Some((1, 21))
    );
    assert_eq!(writer.unmerged_segments(), 0);
    control.set(Faults::default());
    assert_eq!(
        ObjectJournal::open_read_only(store, PREFIX)
            .await
            .unwrap()
            .head(),
        writer.head()
    );
}

/// Every object under a directory of the journal, by name.
async fn names(store: &Arc<dyn ObjectStore>, dir: &str) -> Vec<Path> {
    let dir = Path::from(format!("{PREFIX}/{dir}"));
    let list = store.list(Some(&dir)).map_ok(|m| m.location);
    let mut paths: Vec<Path> = list.try_collect().await.unwrap();
    paths.sort();
    paths
}

/// What `cat bases/*.jsonl segments/*.jsonl` prints.
async fn concatenated(store: &Arc<dyn ObjectStore>) -> Vec<u8> {
    let mut all = Vec::new();
    for dir in ["bases", "segments"] {
        for path in names(store, dir).await {
            if path.extension() == Some("jsonl") {
                all.extend(get(store, &path).await);
            }
        }
    }
    all
}

fn numbered(range: std::ops::Range<u8>) -> impl Iterator<Item = Fact> {
    range.map(|i| Fact::new("k", vec![i]))
}

#[tokio::test]
async fn a_pruned_journal_goes_on_where_it_was_cut() {
    for merged in [false, true] {
        let store = memory();
        let mut journal = created(&store).await;
        for i in 0..5u8 {
            let batch = numbered(i * 10..i * 10 + 10);
            journal.append_all(batch).await.unwrap();
            if i == 1 {
                journal.snapshot(b"an old state").await.unwrap();
            }
        }
        if merged {
            journal.merge().await.unwrap();
        }
        let published = journal.head();
        let size = journal.size_bytes();
        let cut = journal.records_after(24).unwrap().next().await;
        let cut = cut.unwrap().unwrap();
        let cut = Head {
            seq: cut.seq(),
            digest: cut.digest(),
        };

        let head = journal.prune(25, b"25 facts").await.unwrap();
        assert_eq!(
            (head.seq, journal.len()),
            (51, 51),
            "one record confirms it"
        );
        assert_eq!(journal.pruned(), cut);
        assert!(journal.size_bytes() < size);
        assert_eq!(journal.prune(25, b"other").await.unwrap(), head);
        assert!(matches!(
            journal.prune(24, b"").await,
            Err(Error::Pruned { seq: 25 })
        ));
        assert!(matches!(
            journal.prune(99, b"").await,
            Err(Error::OutOfRange { seq: 99, head: 51 })
        ));
        journal.append_all(numbered(50..53)).await.unwrap();
        journal.merge().await.unwrap();

        let reader = ObjectJournal::open_read_only(store.clone(), PREFIX)
            .await
            .unwrap();
        for journal in [&journal, &reader] {
            assert_eq!((journal.pruned(), journal.len()), (cut, 54));
            let snapshot = journal.latest_snapshot().await.unwrap().unwrap();
            assert_eq!((snapshot.head(), snapshot.state()), (cut, &b"25 facts"[..]));
            let mut records = journal.records_after(snapshot.seq()).unwrap();
            let mut seen = Vec::new();
            while let Some(record) = records.next().await {
                let record = record.unwrap();
                if !record.is_reserved() {
                    seen.extend(record.into_body());
                }
            }
            assert_eq!(seen, (25..53).collect::<Vec<u8>>());
            assert_eq!(journal.record(26).await.unwrap().body(), [25]);
            for seq in [1, 25] {
                assert!(matches!(
                    journal.record(seq).await,
                    Err(Error::Pruned { seq: 25 })
                ));
            }
            assert!(matches!(journal.records(), Err(Error::Pruned { seq: 25 })));
            journal.check(&published).await.unwrap();
            journal.check(&cut).await.unwrap();
        }

        // The store holds the dropped records nowhere, and what is left is a journal.
        let all = concatenated(&store).await;
        let verified = factlog::verify(&all[..]).unwrap();
        assert_eq!((verified.pruned, verified.head), (cut, reader.head()));
        assert_eq!(
            names(&store, "segments").await.len() as u64,
            reader.segments()
        );
        assert_eq!(names(&store, "snapshots").await, [] as [Path; 0]);
        // Segments up to 4, or the whole chunk up to 6, went into the base.
        for path in names(&store, "chunks").await {
            assert!(path.filename().unwrap() > "00000000000000000004-");
        }

        // Prune again, everything there is, and take over.
        let last = journal.head();
        journal.prune(last.seq, b"all").await.unwrap();
        let mut next = ObjectJournal::open(store.clone(), PREFIX).await.unwrap();
        assert_eq!((next.pruned(), next.len()), (last, 55));
        assert_eq!(names(&store, "bases").await.len(), 2, "one base, one mark");
        next.append(Fact::new("k", vec![9])).await.unwrap();
        assert!(factlog::verify(&concatenated(&store).await[..]).is_ok());
    }
}

#[tokio::test]
async fn an_owed_delivery_is_never_pruned() {
    let store = memory();
    let mut journal = created(&store).await;
    journal.append_all(numbered(0..3)).await.unwrap();
    let fact = Fact::new("k", vec![3]).owe("mailer");
    journal.append(fact).await.unwrap();
    assert!(matches!(
        journal.prune(4, b"").await,
        Err(Error::Owing { seq: 4 })
    ));
    journal.prune(3, b"").await.unwrap();
    let owed = journal.owed();
    journal
        .settle(&owed[0], factlog::Outcome::Delivered)
        .await
        .unwrap();
    // Record 4 goes, and the outcome in record 6 settles what the base says is owed.
    journal.prune(4, b"").await.unwrap();
    let reader = ObjectJournal::open_read_only(store, PREFIX).await.unwrap();
    assert_eq!((reader.pruned().seq, reader.owed().len()), (4, 0));
}

#[tokio::test]
async fn a_prune_interrupted_at_any_store_call_loses_nothing() {
    let key = factlog::SigningKey::from_bytes(&[1; 32]);
    let open = |store: &Arc<dyn ObjectStore>| {
        ObjectJournal::options()
            .create(true)
            .sign_with(key.clone())
            .open(store.clone(), PREFIX)
    };
    let mut interrupted = 0;
    for writes in 0.. {
        let (control, store) = faulty(Faults::default());
        let mut journal = open(&store).await.unwrap();
        for i in 0..4u8 {
            journal
                .append_all(numbered(i * 3..i * 3 + 3))
                .await
                .unwrap();
        }
        journal.merge().await.unwrap();
        journal.append_all(numbered(12..15)).await.unwrap();
        let before = journal.head();
        control.set(Faults {
            writes_left: Some(writes),
            ..Faults::default()
        });
        let result = journal.prune(8, b"state").await;
        control.set(Faults::default());

        for repeat_on_the_handle in [true, false] {
            // A reader meets whatever the prune left.
            let reader = ObjectJournal::options()
                .read_only(true)
                .trust(key.public_key())
                .open(store.clone(), PREFIX)
                .await
                .unwrap();
            reader.check(&before).await.unwrap();
            let first = reader.pruned().seq;
            assert!(first == 0 || first == 8, "{first}");
            let mut records = reader.records_after(first).unwrap();
            let mut count = 0;
            while let Some(record) = records.next().await {
                record.unwrap();
                count += 1;
            }
            assert_eq!(count, reader.len() - first);
            if repeat_on_the_handle {
                journal.prune(8, b"state").await.unwrap();
                journal.append(Fact::new("k", vec![99])).await.unwrap();
            } else {
                assert_eq!(first, 8);
            }
        }
        let next = open(&store).await.unwrap();
        assert_eq!(next.pruned().seq, 8);
        let state = next.latest_snapshot().await.unwrap().unwrap();
        assert_eq!(state.state(), b"state");
        assert_eq!(names(&store, "bases").await.len(), 2);
        assert_eq!(names(&store, "chunks").await, [] as [Path; 0]);
        let all = concatenated(&store).await;
        assert_eq!(factlog::verify(&all[..]).unwrap().pruned.seq, 8);
        if result.is_ok() {
            break;
        }
        interrupted += 1;
    }
    assert!(interrupted >= 6, "{interrupted}");
}

#[tokio::test]
async fn the_next_writer_finishes_a_prune() {
    for writes in 0..12 {
        let (control, store) = faulty(Faults::default());
        let mut journal = created(&store).await;
        for i in 0..4u8 {
            journal
                .append_all(numbered(i * 3..i * 3 + 3))
                .await
                .unwrap();
        }
        control.set(Faults {
            writes_left: Some(writes),
            ..Faults::default()
        });
        let _ = journal.prune(6, b"state").await;
        control.set(Faults::default());
        let next = ObjectJournal::open(store.clone(), PREFIX).await.unwrap();
        let bases = names(&store, "bases").await.len();
        if next.pruned().seq == 6 {
            assert_eq!(bases, 2, "one base, one mark");
            assert_eq!(get(&store, &segment(2)).await.len(), 0);
        } else {
            assert_eq!(
                (next.pruned().seq, bases),
                (0, 0),
                "an unannounced base goes"
            );
            assert_eq!(bodies(&next).await.len(), 12);
        }
        // The former writer is out, whatever became of its segments.
        assert!(matches!(
            journal.append(Fact::new("k", vec![])).await,
            Err(Error::Deposed { .. })
        ));
    }
}

#[tokio::test]
async fn a_reader_follows_appends_merges_and_prunes() {
    let store = memory();
    let mut writer = created(&store).await;
    for i in 0..4u8 {
        writer.append_all(numbered(i * 3..i * 3 + 3)).await.unwrap();
    }
    writer.merge().await.unwrap();
    let mut reader = ObjectJournal::open_read_only(store.clone(), PREFIX)
        .await
        .unwrap();
    assert_eq!(reader.refresh().await.unwrap(), writer.head());
    for i in 4..8u8 {
        writer.append_all(numbered(i * 3..i * 3 + 3)).await.unwrap();
    }
    writer.merge().await.unwrap();
    assert_eq!(chunks(&store).await.len(), 1);

    // The chunk it opened is merged away: its segments still serve.
    assert_eq!(reader.record(5).await.unwrap().body(), [4]);
    assert_eq!(bodies(&reader).await.len(), 12);
    assert_eq!(reader.refresh().await.unwrap(), writer.head());
    assert_eq!(bodies(&reader).await.len(), 24);

    writer.prune(10, b"ten").await.unwrap();
    writer.append(Fact::new("k", vec![24])).await.unwrap();
    assert!(matches!(
        reader.record(5).await,
        Err(Error::Pruned { seq: 10 })
    ));
    let mut records = reader.records().unwrap();
    let mut last = records.next().await;
    while let Some(Ok(_)) = last {
        last = records.next().await;
    }
    assert!(matches!(last, Some(Err(Error::Pruned { seq: 10 }))));
    drop(records);
    assert_eq!(reader.refresh().await.unwrap(), writer.head());
    assert_eq!(reader.pruned().seq, 10);
    assert_eq!(reader.latest_snapshot().await.unwrap().unwrap().seq(), 10);

    // A broken tail is reported, and the handle stays as it was.
    let head = reader.head();
    let next = segment(reader.segments() + 1);
    put(&store, &next, b"not a record\n".to_vec()).await;
    for _ in 0..2 {
        assert!(matches!(reader.refresh().await, Err(Error::Broken { .. })));
        assert_eq!(reader.head(), head);
        assert_eq!(reader.record(20).await.unwrap().body(), [19]);
    }
}

#[tokio::test]
async fn a_forged_base_is_refused() {
    let at_noon = |store: &Arc<dyn ObjectStore>| {
        ObjectJournal::options()
            .create(true)
            .clock(|| std::time::UNIX_EPOCH + Duration::from_secs(1_796_083_200))
            .open(store.clone(), PREFIX)
    };
    let store = memory();
    let mut journal = at_noon(&store).await.unwrap();
    journal.append_all(numbered(0..6)).await.unwrap();
    journal.prune(3, b"state").await.unwrap();
    let path = names(&store, "bases").await.remove(0);
    let base = get(&store, &path).await;
    for at in [0, 20, base.len() / 2, base.len() - 2] {
        let mut forged = base.clone();
        forged[at] ^= 1;
        put(&store, &path, forged).await;
        let result = ObjectJournal::open_read_only(store.clone(), PREFIX).await;
        assert!(matches!(result, Err(Error::Broken { .. })), "{at}");
    }
    // A base that is what its name says, but that no record confirms.
    let other = memory();
    let mut forged = at_noon(&other).await.unwrap();
    forged.append_all(numbered(0..6)).await.unwrap();
    forged.prune(3, b"forged").await.unwrap();
    let forged = names(&other, "bases").await.remove(0);
    store.delete(&path).await.unwrap();
    put(&store, &forged, get(&other, &forged).await).await;
    assert!(matches!(
        ObjectJournal::open_read_only(store, PREFIX).await,
        Err(Error::Broken {
            seq: 4,
            reason: Reason::Unconfirmed
        })
    ));
}

#[tokio::test]
async fn a_former_writer_never_reuses_a_pruned_number() {
    let store = memory();
    let mut a = created(&store).await;
    a.append(Fact::new("k", vec![0])).await.unwrap();
    let mut b = ObjectJournal::open(store.clone(), PREFIX).await.unwrap();
    b.append_all(numbered(1..5)).await.unwrap();
    b.prune(5, b"").await.unwrap();
    assert!(matches!(
        a.append(Fact::new("k", vec![9])).await,
        Err(Error::Deposed { segment: 3 })
    ));
    // Nor does it write anything else once it knows.
    assert!(matches!(a.snapshot(b"").await, Err(Error::Deposed { .. })));
    assert!(matches!(a.merge().await, Err(Error::Deposed { .. })));
    assert!(matches!(a.prune(1, b"").await, Err(Error::Deposed { .. })));
    let reader = ObjectJournal::open_read_only(store, PREFIX).await.unwrap();
    assert_eq!(reader.head(), b.head());
}

#[tokio::test]
async fn every_condition_of_an_open_holds_after_a_lost_claim() {
    let k = factlog::SigningKey::from_bytes(&[1; 32]);
    // Another writer creates the journal just before our claim.
    let (control, store) = faulty(Faults::default());
    let inner = store.clone();
    control.before_next_put(async move {
        created(&inner).await;
    });
    assert!(matches!(
        ObjectJournal::create(store, PREFIX).await,
        Err(Error::AlreadyExists(_))
    ));
    // Another writer signs it.
    let (control, store) = faulty(Faults::default());
    three_batches(&store).await;
    let inner = store.clone();
    control.before_next_put(async move {
        let options = ObjectJournal::options().sign_with(k);
        options.open(inner, PREFIX).await.unwrap();
    });
    assert!(matches!(
        ObjectJournal::open(store, PREFIX).await,
        Err(Error::SigningRequired)
    ));
}

#[tokio::test]
async fn a_store_error_is_never_reported_as_contention() {
    let (_, store) = faulty(Faults {
        fail_puts_to: Some("segments"),
        ..Faults::default()
    });
    assert!(matches!(
        ObjectJournal::create(store, PREFIX).await,
        Err(Error::Store(_))
    ));
}

#[tokio::test]
async fn a_listing_that_misses_a_segment_is_not_a_missing_segment() {
    let (control, store) = faulty(Faults::default());
    let head = three_batches(&store).await;
    control.set(Faults {
        unlisted: Some("segments/00000000000000000003.jsonl"),
        ..Faults::default()
    });
    let reader = ObjectJournal::open_read_only(store, PREFIX).await.unwrap();
    assert_eq!(reader.head(), head);
}

#[tokio::test]
async fn one_record_costs_its_own_bytes() {
    let (control, store) = faulty(Faults::default());
    let mut journal = created(&store).await;
    for _ in 0..50 {
        let fact = Fact::new("k", vec![7; 30_000]);
        journal.append(fact).await.unwrap();
    }
    journal.merge().await.unwrap();
    control.take_bytes();
    control.take_gets();
    journal.record(20).await.unwrap();
    assert_eq!(control.take_gets(), 1);
    assert!(control.take_bytes() < 50_000);
    assert_eq!(bodies(&journal).await.len(), 50);
}

#[tokio::test]
async fn long_records_are_read_in_ranges() {
    let store = memory();
    let mut journal = created(&store).await;
    // Bodies around the size of one request, and one far above it.
    let sizes = [1, 3 << 20, 1, 2 << 20, 2 << 20, 7 << 20, 0, 1 << 20, 5];
    let facts = sizes.map(|size| Fact::new("k", vec![1; size]));
    journal.append_all(facts).await.unwrap();
    for from in 0..=sizes.len() {
        let mut records = journal.records_after(from as u64).unwrap();
        let mut seen = Vec::new();
        while let Some(record) = records.next().await {
            seen.push(record.unwrap().body().len());
        }
        assert_eq!(seen, sizes[from..]);
    }
}

#[tokio::test]
async fn a_failed_spool_write_names_what_to_erase() {
    let (control, store) = faulty(Faults::default());
    let journal = created(&store).await;
    control.set(Faults {
        put_repeated: 1000,
        ..Faults::default()
    });
    let entry = journal.spool().put(b"Ada").await.unwrap();
    assert!(journal.spool().get(&entry).await.unwrap().is_some());
    control.set(Faults {
        put_unacknowledged: 1000,
        ..Faults::default()
    });
    let Err(Error::SpoolInDoubt { entry, .. }) = journal.spool().put(b"Ada").await else {
        panic!("the outcome is unknown");
    };
    control.set(Faults::default());
    assert!(journal.spool().erase(&entry).await.unwrap());
}
