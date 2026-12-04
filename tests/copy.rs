//! A journal opened from the bytes of a copy: read-only, no key, the same verification.

mod common;

use std::path::Path;

use common::{at, bytes};
use factlog::{Error, Fact, Head, Journal, Outcome, Reason, SigningKey};

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

/// Two facts signed by A, then one by B after a rotation; returns the published head.
fn rotated(dir: &Path) -> Head {
    let (a, b) = (key(1), key(2));
    let mut first = Journal::options()
        .create(true)
        .clock(|| at(0))
        .sign_with(a.clone())
        .open(dir)
        .unwrap();
    let person = first.spool().put(b"Ada Lovelace").unwrap();
    first
        .append(Fact::new("contact.added", person.to_string()).owe("mailer"))
        .unwrap();
    first.append(Fact::new("k", b"two".to_vec())).unwrap();
    drop(first);
    let mut second = Journal::options()
        .clock(|| at(1))
        .sign_with(b)
        .trust(a.public_key())
        .open(dir)
        .unwrap();
    second.append(Fact::new("k", b"three".to_vec())).unwrap()
}

#[test]
fn a_rotated_copy_opens_from_its_bytes_without_a_key() {
    let dir = tempfile::tempdir().unwrap();
    let published = rotated(dir.path());

    let copy = Journal::options().open_bytes(bytes(dir.path())).unwrap();
    let kinds: Vec<String> = copy
        .records()
        .unwrap()
        .map(|r| r.unwrap().kind().to_owned())
        .collect();
    assert_eq!(
        kinds,
        [
            "contact.added",
            "factlog.signed",
            "k",
            "factlog.signed",
            "k",
            "factlog.signed"
        ]
    );
    assert_eq!(copy.head(), published);
    assert_eq!(copy.signed_head(), published);
    assert_eq!(copy.signers(), [key(1).public_key(), key(2).public_key()]);
    assert_eq!((copy.unsigned(), copy.dropped_bytes()), (0, 0));
    assert_eq!(copy.owed().len(), 1);
    assert_eq!(copy.record(3).unwrap().body(), b"two");
    assert_eq!(copy.dir(), None);
    copy.check(&published).unwrap();

    let original = Journal::open_read_only(dir.path()).unwrap();
    assert_eq!(
        (original.head(), original.signers(), original.owed()),
        (copy.head(), copy.signers(), copy.owed())
    );
}

#[test]
fn a_copy_refuses_every_write() {
    let dir = tempfile::tempdir().unwrap();
    rotated(dir.path());
    let spool = dir.path().join("spool");
    let entries = || std::fs::read_dir(&spool).unwrap().count();
    let before = entries();

    let mut copy = Journal::options()
        .spool(&spool)
        .sign_with(key(1))
        .open_bytes(bytes(dir.path()))
        .unwrap();
    let head = copy.head();
    let owed = copy.owed()[0].clone();
    let person: factlog::SpoolRef = String::from_utf8(copy.record(1).unwrap().into_body())
        .unwrap()
        .parse()
        .unwrap();

    assert!(matches!(
        copy.append(Fact::new("k", Vec::new())),
        Err(Error::ReadOnly)
    ));
    assert!(matches!(
        copy.settle(&owed, Outcome::Delivered),
        Err(Error::ReadOnly)
    ));
    assert!(matches!(copy.snapshot(b"state"), Err(Error::ReadOnly)));
    assert!(matches!(copy.spool().put(b"x"), Err(Error::ReadOnly)));
    assert!(matches!(copy.spool().erase(&person), Err(Error::ReadOnly)));
    assert_eq!(copy.head(), head);
    assert_eq!(entries(), before);
    assert_eq!(copy.latest_snapshot().unwrap(), None);
}

#[test]
fn a_copy_reads_its_spool_only_when_given() {
    let dir = tempfile::tempdir().unwrap();
    rotated(dir.path());
    let reference = |journal: &Journal| -> factlog::SpoolRef {
        String::from_utf8(journal.record(1).unwrap().into_body())
            .unwrap()
            .parse()
            .unwrap()
    };

    let with = Journal::options()
        .spool(dir.path().join("spool"))
        .open_bytes(bytes(dir.path()))
        .unwrap();
    assert_eq!(
        with.spool().get(&reference(&with)).unwrap().as_deref(),
        Some(&b"Ada Lovelace"[..])
    );

    let without = Journal::options().open_bytes(bytes(dir.path())).unwrap();
    assert_eq!(without.spool().dir(), None);
    assert_eq!(without.spool().get(&reference(&without)).unwrap(), None);
}

/// Every single-byte change (flipped, inserted, removed) anywhere in the copy is caught:
/// by the open, naming the changed record or the next one, whose link to it breaks; or,
/// for the last record, which no later link covers, by the check against the published head.
#[test]
fn every_changed_byte_is_caught() {
    let dir = tempfile::tempdir().unwrap();
    let published = rotated(dir.path());
    let original = bytes(dir.path());
    let line_of = |at: usize| original[..at].split(|&b| b == b'\n').count() as u64;

    let mut changes: Vec<(usize, Vec<u8>)> = Vec::new();
    for at in 0..original.len() {
        let mut flipped = original.clone();
        flipped[at] ^= 0x01;
        changes.push((at, flipped));
        let mut inserted = original.clone();
        inserted.insert(at, b'0');
        changes.push((at, inserted));
        let mut removed = original.clone();
        removed.remove(at);
        changes.push((at, removed));
    }
    for (at, changed) in changes {
        let seq = line_of(at);
        match Journal::options().open_bytes(changed) {
            Err(Error::Broken { seq: found, .. }) => {
                assert!(
                    found == seq || found == seq + 1,
                    "byte {at}: broken at {found}, changed {seq}"
                );
            }
            Ok(copy) => assert!(
                copy.check(&published).is_err(),
                "byte {at} of record {seq} went unnoticed"
            ),
            Err(other) => panic!("byte {at}: {other}"),
        }
    }
}

#[test]
fn a_cut_copy_fails_the_published_head() {
    let dir = tempfile::tempdir().unwrap();
    let published = rotated(dir.path());
    let all = bytes(dir.path());
    let cut: usize = all
        .split_inclusive(|&b| b == b'\n')
        .take(3)
        .map(<[u8]>::len)
        .sum();
    let copy = Journal::options().open_bytes(&all[..cut]).unwrap();
    assert_eq!(copy.head().seq, 3);
    assert!(matches!(
        copy.check(&published),
        Err(Error::Truncated { .. })
    ));
}

#[test]
fn trusted_keys_apply_to_a_copy() {
    let dir = tempfile::tempdir().unwrap();
    let published = rotated(dir.path());
    let (a, b) = (key(1).public_key(), key(2).public_key());

    let both = Journal::options()
        .trust(a)
        .trust(b)
        .open_bytes(bytes(dir.path()))
        .unwrap();
    assert_eq!(both.head(), published);
    assert!(matches!(
        Journal::options().trust(a).open_bytes(bytes(dir.path())),
        Err(Error::Broken {
            seq: 6,
            reason: Reason::Untrusted
        })
    ));
}

#[test]
fn a_copy_resigned_by_another_key_names_that_key() {
    let dir = tempfile::tempdir().unwrap();
    rotated(dir.path());
    let forger = key(9);
    let elsewhere = tempfile::tempdir().unwrap();
    let mut journal = Journal::options()
        .create(true)
        .clock(|| at(0))
        .sign_with(forger.clone())
        .open(elsewhere.path())
        .unwrap();
    journal.append(Fact::new("k", b"forged".to_vec())).unwrap();

    let copy = Journal::options()
        .open_bytes(bytes(elsewhere.path()))
        .unwrap();
    assert_eq!(copy.signers(), [forger.public_key()]);
    assert!(matches!(
        Journal::options()
            .trust(key(1).public_key())
            .open_bytes(bytes(elsewhere.path())),
        Err(Error::Broken {
            seq: 2,
            reason: Reason::Untrusted
        })
    ));
}

#[test]
fn empty_and_torn_copies() {
    let empty = Journal::options().open_bytes(Vec::new()).unwrap();
    assert_eq!(
        (empty.head(), empty.signers().len(), empty.unsigned()),
        (Head::EMPTY, 0, 0)
    );
    assert_eq!(empty.records().unwrap().count(), 0);

    let dir = tempfile::tempdir().unwrap();
    rotated(dir.path());
    let mut torn = bytes(dir.path());
    torn.extend_from_slice(b"{\"v\":1,\"seq\"");
    let copy = Journal::options().open_bytes(torn).unwrap();
    assert_eq!((copy.head().seq, copy.dropped_bytes()), (6, 12));
}
