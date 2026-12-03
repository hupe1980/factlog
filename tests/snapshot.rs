//! Story 5: start fast from a snapshot.

mod common;

use common::{file, filled};
use factlog::{Error, Fact, Journal};

fn snapshot_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut files: Vec<_> = std::fs::read_dir(dir.join("snapshots"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    files
}

#[test]
fn replay_starts_after_the_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 100);
    let at = journal.snapshot(b"state at 100").unwrap();
    assert_eq!(at.seq, 100);
    journal
        .append_all((0..10).map(|i| Fact::new("later", vec![i])))
        .unwrap();
    drop(journal);

    let journal = Journal::open(dir.path()).unwrap();
    let snapshot = journal.latest_snapshot().unwrap().unwrap();
    assert_eq!(snapshot.head(), at);
    assert_eq!(snapshot.state(), b"state at 100");
    let seqs: Vec<_> = journal
        .records_after(snapshot.seq())
        .unwrap()
        .map(|r| r.unwrap().seq())
        .collect();
    assert_eq!(seqs, (101..=110).collect::<Vec<_>>());
}

#[test]
fn no_snapshot_is_none() {
    let dir = tempfile::tempdir().unwrap();
    let journal = filled(dir.path(), 1);
    assert_eq!(journal.latest_snapshot().unwrap(), None);
}

#[test]
fn the_newest_two_are_kept() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 1);
    for i in 0..4 {
        journal.append(Fact::new("k", vec![i])).unwrap();
        journal.snapshot(&[i]).unwrap();
    }
    let files = snapshot_files(dir.path());
    let names: Vec<_> = files
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        names,
        ["00000000000000000004.snap", "00000000000000000005.snap"]
    );
}

#[test]
fn a_corrupt_newest_snapshot_falls_back_to_the_older() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 3);
    journal.snapshot(b"older").unwrap();
    journal.append(Fact::new("k", Vec::new())).unwrap();
    journal.snapshot(b"newer").unwrap();
    let newest = snapshot_files(dir.path()).pop().unwrap();
    let mut data = std::fs::read(&newest).unwrap();
    let last = data.len() - 1;
    data[last] ^= 1;
    std::fs::write(&newest, data).unwrap();

    let snapshot = journal.latest_snapshot().unwrap().unwrap();
    assert_eq!(snapshot.state(), b"older");
    assert_eq!(snapshot.seq(), 3);
}

#[test]
fn a_snapshot_of_another_journal_is_skipped() {
    let ours = tempfile::tempdir().unwrap();
    let theirs = tempfile::tempdir().unwrap();
    let journal = filled(ours.path(), 3);
    let mut other = common::writer(theirs.path(), 0);
    other
        .append_all((0..3).map(|i| Fact::new("other", vec![i])))
        .unwrap();
    other.snapshot(b"their state").unwrap();
    std::fs::create_dir_all(ours.path().join("snapshots")).unwrap();
    for path in snapshot_files(theirs.path()) {
        std::fs::copy(
            &path,
            ours.path()
                .join("snapshots")
                .join(path.file_name().unwrap()),
        )
        .unwrap();
    }
    assert_eq!(journal.latest_snapshot().unwrap(), None);
}

#[test]
fn a_snapshot_beyond_a_cut_journal_is_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 3);
    journal.snapshot(b"at 3").unwrap();
    drop(journal);
    let lines = common::lines(dir.path());
    std::fs::write(file(dir.path()), lines[..2].concat()).unwrap();
    let journal = Journal::open(dir.path()).unwrap();
    assert_eq!(journal.latest_snapshot().unwrap(), None);
}

#[test]
fn a_journal_changed_after_open_fails_the_read() {
    let dir = tempfile::tempdir().unwrap();
    drop(filled(dir.path(), 10));
    let journal = Journal::open_read_only(dir.path()).unwrap();

    let mut lines = common::lines(dir.path());
    // "fact 4" in base64 becomes "fact 5": a valid record with another body.
    let changed = String::from_utf8(lines[4].clone())
        .unwrap()
        .replace("ZmFjdCA0", "ZmFjdCA1")
        .into_bytes();
    assert_ne!(changed, lines[4]);
    lines[4] = changed;
    std::fs::write(file(dir.path()), lines.concat()).unwrap();

    let results: Vec<_> = journal.records().unwrap().collect();
    assert_eq!(results.len(), 5, "reading stops at the first failure");
    assert!(results[..4].iter().all(Result::is_ok));
    assert!(matches!(results[4], Err(Error::Broken { seq: 5, .. })));
    assert!(matches!(
        journal.records_after(5),
        Err(Error::Broken { seq: 5, .. })
    ));
}
