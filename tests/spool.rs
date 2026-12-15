//! Story 6: erase personal data without rewriting the chain.

mod common;

use common::filled;
use factlog::{Digest, Error, Fact, Journal, SpoolRef};

fn spool_files(dir: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(dir.join("spool"))
        .map(|entries| {
            entries
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn put_get_erase() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 1);
    let person = journal.spool().put(b"Ada, ada@example.org").unwrap();
    journal
        .append(Fact::new("contact.added", person.to_string()))
        .unwrap();
    assert_eq!(
        journal.spool().get(&person).unwrap().as_deref(),
        Some(&b"Ada, ada@example.org"[..])
    );

    assert!(journal.spool().erase(&person).unwrap());
    assert!(!journal.spool().erase(&person).unwrap());
    assert_eq!(journal.spool().get(&person).unwrap(), None);
    assert!(spool_files(dir.path()).is_empty(), "no copy is left behind");

    let head = journal.head();
    drop(journal);
    let journal = Journal::open(dir.path()).unwrap();
    assert_eq!(journal.head(), head, "the chain still verifies");
}

#[test]
fn a_reference_reveals_nothing_about_the_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let journal = filled(dir.path(), 0);
    let a = journal.spool().put(b"ada@example.org").unwrap();
    let b = journal.spool().put(b"ada@example.org").unwrap();
    assert_ne!(a, b);
    assert_ne!(a.to_string(), Digest::of(b"ada@example.org").to_string());
}

#[test]
fn a_changed_entry_is_corrupt_never_returned() {
    let dir = tempfile::tempdir().unwrap();
    let journal = filled(dir.path(), 0);
    let r = journal.spool().put(b"Ada").unwrap();
    let path = dir.path().join("spool").join(r.to_string());
    let mut data = std::fs::read(&path).unwrap();
    *data.last_mut().unwrap() = b'b';
    std::fs::write(&path, &data).unwrap();
    assert!(matches!(journal.spool().get(&r), Err(Error::SpoolCorrupt(x)) if x == r));
    std::fs::write(&path, b"short").unwrap();
    assert!(matches!(
        journal.spool().get(&r),
        Err(Error::SpoolCorrupt(_))
    ));
}

#[test]
fn references_parse_only_from_64_hex_digits() {
    let good = "a".repeat(64);
    assert_eq!(good.parse::<SpoolRef>().unwrap().to_string(), good);
    for bad in [
        "../journal.jsonl".to_owned(),
        "a".repeat(63),
        "A".repeat(64),
        format!("{good}/"),
    ] {
        assert!(bad.parse::<SpoolRef>().is_err(), "{bad}");
    }
    let json = serde_json::to_string(&good.parse::<SpoolRef>().unwrap()).unwrap();
    assert_eq!(
        serde_json::from_str::<SpoolRef>(&json).unwrap().to_string(),
        good
    );
}

#[test]
fn a_reader_cannot_write_the_spool() {
    let dir = tempfile::tempdir().unwrap();
    let writer = filled(dir.path(), 0);
    let r = writer.spool().put(b"x").unwrap();
    let reader = Journal::open_read_only(dir.path()).unwrap();
    assert_eq!(reader.spool().get(&r).unwrap().as_deref(), Some(&b"x"[..]));
    assert!(matches!(reader.spool().put(b"y"), Err(Error::ReadOnly)));
    assert!(matches!(reader.spool().erase(&r), Err(Error::ReadOnly)));
}

#[test]
fn a_writer_open_removes_temporary_leftovers() {
    let dir = tempfile::tempdir().unwrap();
    let journal = filled(dir.path(), 0);
    journal.spool().put(b"x").unwrap();
    drop(journal);
    for sub in ["spool", "snapshots"] {
        std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        std::fs::write(dir.path().join(sub).join(".tmp-0011223344556677"), b"Ada").unwrap();
    }
    drop(Journal::open(dir.path()).unwrap());
    assert_eq!(spool_files(dir.path()).len(), 1);
    assert!(
        std::fs::read_dir(dir.path().join("snapshots"))
            .unwrap()
            .next()
            .is_none()
    );
}

#[cfg(unix)]
#[test]
fn everything_factlog_creates_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("journal");
    let mut journal = Journal::create(&root).unwrap();
    journal.append(Fact::new("k", Vec::new())).unwrap();
    journal.snapshot(b"s").unwrap();
    let r = journal.spool().put(b"Ada").unwrap();

    let mode = |p: std::path::PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    for d in [root.clone(), root.join("snapshots"), root.join("spool")] {
        assert_eq!(mode(d.clone()), 0o700, "{}", d.display());
    }
    for f in [
        common::file(&root),
        root.join("LOCK"),
        root.join("snapshots").join("00000000000000000001.snap"),
        root.join("spool").join(r.to_string()),
    ] {
        assert_eq!(mode(f.clone()), 0o600, "{}", f.display());
    }
}

#[test]
fn recovery_preserves_unrelated_temporary_entries() {
    let dir = tempfile::tempdir().unwrap();
    drop(filled(dir.path(), 1));
    let spool = dir.path().join("spool");
    std::fs::create_dir_all(&spool).unwrap();
    let keep = [
        ".tmp-",
        ".tmp-work",
        ".tmp-0123456789abcde",
        ".tmp-0123456789abcdef0",
        ".tmp-0123456789ABCDE0",
        ".tmp-0123456789abcdeg",
    ];
    for name in keep {
        std::fs::write(spool.join(name), b"keep").unwrap();
    }
    let stale = spool.join(".tmp-1234567890abcdef");
    std::fs::write(&stale, b"stale").unwrap();
    let folder = spool.join(".tmp-aaaaaaaaaaaaaaaa");
    std::fs::create_dir(&folder).unwrap();
    #[cfg(unix)]
    let link = spool.join(".tmp-bbbbbbbbbbbbbbbb");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&stale, &link).unwrap();
    drop(Journal::open_read_only(dir.path()).unwrap());
    assert!(stale.is_file());
    drop(Journal::open(dir.path()).unwrap());
    assert!(!stale.exists());
    assert!(folder.is_dir());
    #[cfg(unix)]
    assert!(link.is_symlink());
    for name in keep {
        assert_eq!(std::fs::read(spool.join(name)).unwrap(), b"keep");
    }
}
