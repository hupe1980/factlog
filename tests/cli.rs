//! The `factlog` command, through the built binary.

mod common;

use std::{
    io::Write,
    process::{Command, Output, Stdio},
};

use common::{file, filled};

fn factlog(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_factlog"))
        .args(args)
        .output()
        .unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

#[test]
fn verify_an_intact_journal() {
    let dir = tempfile::tempdir().unwrap();
    let head = filled(dir.path(), 3).head();
    let path = dir.path().to_str().unwrap();
    for target in [
        path.to_owned(),
        file(dir.path()).to_str().unwrap().to_owned(),
    ] {
        let out = factlog(&["verify", &target]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert_eq!(stdout(&out), format!("ok: 3 records, head {head}\n"));
    }
}

#[test]
fn head_prints_only_the_head() {
    let dir = tempfile::tempdir().unwrap();
    let head = filled(dir.path(), 2).head();
    let out = factlog(&["head", dir.path().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), format!("{head}\n"));
}

#[test]
fn verify_holds_a_published_head() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 3);
    let published = journal.head();
    journal.append(factlog::Fact::new("k", Vec::new())).unwrap();
    let path = dir.path().to_str().unwrap();
    let head = published.to_string();

    let out = factlog(&["verify", path, "--head", &head]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains(&format!("holds the published head {head}")));
    assert_eq!(
        factlog(&["verify", "--head", &head, path]).status.code(),
        Some(0)
    );

    let forked = format!("3:{}", factlog::Digest::of(b"other"));
    let out = factlog(&["verify", path, "--head", &forked]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("forked at record 3"),
        "{}",
        stderr(&out)
    );

    let ahead = format!("9:{}", published.digest);
    let out = factlog(&["verify", path, "--head", &ahead]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("truncated"), "{}", stderr(&out));
}

#[test]
fn a_broken_journal_exits_1_and_names_the_record() {
    let out = factlog(&[
        "verify",
        concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/prev.jsonl"),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(
        err.starts_with(
            "factlog: record 4 is broken: prev is not the digest of the record before it\n"
        ),
        "{err}"
    );
    assert!(err.contains("do not fold or extend this journal"), "{err}");
}

#[test]
fn a_torn_tail_is_reported() {
    let out = factlog(&[
        "verify",
        concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/torn.jsonl"),
    ]);
    assert_eq!(out.status.code(), Some(0));
    assert!(
        stdout(&out).contains("note: ignored 20 bytes"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn verify_reads_stdin() {
    let data = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/intact.jsonl")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_factlog"))
        .args(["verify", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&data).unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).starts_with("ok: 6 records, head 6:"));
}

#[test]
fn usage_and_io_errors_exit_2() {
    for args in [
        &[][..],
        &["verify"],
        &["frobnicate", "x"],
        &["verify", "x", "--head", "not-a-head"],
        &["verify", "/no/such/journal"],
    ] {
        let out = factlog(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
    }
    let out = factlog(&["--version"]);
    assert_eq!(
        stdout(&out),
        format!("factlog {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(factlog(&["--help"]).status.code(), Some(0));
}

#[test]
fn control_characters_are_escaped() {
    let out = factlog(&["verify", "/no/such/\u{1b}[31mjournal\u{7}"]);
    assert_eq!(out.status.code(), Some(2));
    let err = stderr(&out);
    assert!(!err.chars().any(|c| c.is_control() && c != '\n'), "{err:?}");
    assert!(err.contains("\\u{1b}[31mjournal\\u{7}"), "{err:?}");
}

#[test]
fn owed_lists_what_is_still_owed() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/intact.jsonl");
    let out = factlog(&["owed", path]);
    assert_eq!(out.status.code(), Some(0));
    let lines: Vec<String> = stdout(&out).lines().map(str::to_owned).collect();
    assert_eq!(lines.len(), 1);
    let fields: Vec<&str> = lines[0].split('\t').collect();
    assert_eq!(&fields[..3], ["3", "audit", "example.empty"]);
    assert_eq!(fields[3].len(), 64);
    assert!(stdout(&factlog(&["verify", path])).contains("owed: 1 delivery"));

    let dir = tempfile::tempdir().unwrap();
    drop(filled(dir.path(), 2));
    let out = factlog(&["owed", dir.path().to_str().unwrap()]);
    assert_eq!((out.status.code(), stdout(&out)), (Some(0), String::new()));
}

#[test]
fn keys_from_the_command_line() {
    let key = factlog(&["keygen"]);
    assert_eq!(key.status.code(), Some(0));
    let secret = stdout(&key).trim().to_owned();
    assert_eq!(secret.len(), 64);

    let mut child = Command::new(env!("CARGO_BIN_EXE_factlog"))
        .arg("pubkey")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{secret}\n").as_bytes())
        .unwrap();
    let public = stdout(&child.wait_with_output().unwrap()).trim().to_owned();
    let signing: factlog::SigningKey = secret.parse().unwrap();
    assert_eq!(public, signing.public_key().to_string());

    let dir = tempfile::tempdir().unwrap();
    let mut journal = factlog::Journal::options()
        .create(true)
        .sign_with(signing)
        .open(dir.path())
        .unwrap();
    let head = journal.append(factlog::Fact::new("k", Vec::new())).unwrap();
    let path = dir.path().to_str().unwrap();

    let out = factlog(&["verify", path, "--key", &public]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains(&format!("signed by a trusted key up to {head}")));
    assert!(stdout(&out).contains(&format!("\nsigner: {public}\n")));
    let out = factlog(&["verify", path]);
    assert_eq!(
        stdout(&out),
        format!(
            "ok: 2 records, head {head}\nnote: signed up to {head}, by no trusted key: a \
             signature proves origin only if you trust its key (--key)\nsigner: {public}\n"
        )
    );
    let other = factlog::SigningKey::from_bytes(&[9; 32])
        .public_key()
        .to_string();
    let out = factlog(&["verify", "--key", &other, path]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("not trusted"), "{}", stderr(&out));
    assert_eq!(
        factlog(&["verify", path, "--key", "nope"]).status.code(),
        Some(2)
    );
    assert_eq!(
        stdout(&factlog(&["head", path, "--key", &public])).trim(),
        head.to_string()
    );
}
