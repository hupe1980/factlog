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
fn verify_says_where_a_journal_was_cut() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 3);
    let cut = journal.head();
    journal.append(factlog::Fact::new("k", Vec::new())).unwrap();
    let head = journal.prune(3, b"three").unwrap();
    let out = factlog(&["verify", dir.path().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!(
            "ok: 5 records, head {head}\nnote: pruned: the writer dropped the records up to {cut}\n"
        )
    );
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

#[test]
fn demanding_a_signature_requires_positive_evidence() {
    let key = include_str!("../vectors/signed.pub").trim();
    let empty = tempfile::NamedTempFile::new().unwrap();
    for cmd in ["verify", "owed", "head"] {
        for input in ["vectors/intact.jsonl", empty.path().to_str().unwrap()] {
            let out = factlog(&[cmd, input, "--key", key]);
            assert_eq!(out.status.code(), Some(1));
            assert_eq!(out.stdout, b"");
            assert!(stderr(&out).contains("no signature"));
        }
    }
}

#[test]
fn strict_audits_distinguish_prefix_and_complete_input() {
    let key = include_str!("../vectors/signed.pub").trim();
    let tail = "vectors/signed-forged-tail.jsonl";
    assert!(factlog(&["verify", tail, "--key", key]).status.success());
    assert_eq!(
        factlog(&["verify", tail, "--key", key, "--strict"])
            .status
            .code(),
        Some(1)
    );
    for (name, code) in [("intact", 0), ("torn", 1)] {
        assert_eq!(
            factlog(&["verify", "--strict", &format!("vectors/{name}.jsonl")])
                .status
                .code(),
            Some(code)
        );
    }
    let h = include_str!("../vectors/intact.heads")
        .lines()
        .next()
        .unwrap();
    let wrong = format!("1:{}", factlog::Digest::ZERO);
    for (a, b) in [(h, h), (h, &wrong[..]), (&wrong[..], h)] {
        let out = factlog(&[
            "verify",
            "vectors/intact.jsonl",
            "--head",
            a,
            "--head",
            b,
            "--json",
        ]);
        assert_eq!(out.status.code(), Some(2));
        assert_eq!(out.stdout, b"");
    }
}

#[test]
fn machine_verdicts_are_stable_and_omit_input() {
    let key = include_str!("../vectors/signed.pub").trim();
    let other = factlog::SigningKey::from_bytes(&[9; 32])
        .public_key()
        .to_string();
    let fork = format!("1:{}", factlog::Digest::ZERO);
    let cut = format!("99:{}", factlog::Digest::ZERO);
    for (name, opts, code, reason) in [
        ("intact", vec![], 0, "ok"),
        ("signed", vec!["--key", key, "--key", &other], 0, "ok"),
        ("signed", vec!["--key", &other], 1, "untrusted"),
        ("intact", vec!["--key", key], 1, "unsigned"),
        ("signed-bad-signature", vec![], 1, "broken"),
        (
            "signed-forged-tail",
            vec!["--key", key, "--strict"],
            1,
            "incomplete",
        ),
        ("torn", vec!["--strict"], 1, "incomplete"),
        ("intact", vec!["--head", &fork], 1, "forked"),
        ("intact", vec!["--head", &cut], 1, "truncated"),
        ("pruned", vec!["--key", key], 0, "ok"),
        ("pruned-unconfirmed", vec![], 1, "unconfirmed"),
        ("pruned", vec!["--head", &fork], 2, "pruned"),
        ("absent\u{1b}", vec![], 2, "io"),
    ] {
        let path = format!("vectors/{name}.jsonl");
        let mut args = vec!["verify", "--json", &path];
        args.extend(opts);
        let out = factlog(&args);
        assert_eq!(out.status.code(), Some(code), "{name} {reason}");
        assert_eq!(stdout(&out).lines().count(), 1);
        assert_eq!(out.stderr, b"");
        assert!(!stdout(&out).contains(&path));
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["version"], 1);
        assert_eq!(v["reason"], reason);
        assert_eq!(v["accepted_head"].is_null(), code != 0);
        if reason == "unsigned" {
            assert_eq!(v["unsigned_records"], 6);
        }
        let cut = name == "pruned" && code == 0;
        assert_eq!(!v["pruned_head"].is_null(), cut, "{name} {reason}");
        if name == "signed" && code == 0 {
            assert_eq!(v["trusted_signature"], true);
        }
    }
}

#[cfg(unix)]
#[test]
fn non_unicode_paths_and_closed_output_do_not_panic() {
    use std::os::unix::ffi::OsStrExt;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(std::ffi::OsStr::from_bytes(b"bad\xff"));
    // Some filesystems reject non-Unicode names. Either way parse the OS path.
    let created = std::fs::write(&file, include_bytes!("../vectors/intact.jsonl")).is_ok();
    let out = Command::new(env!("CARGO_BIN_EXE_factlog"))
        .args(["verify", "--json"])
        .arg(file)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(if created { 0 } else { 2 }));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["reason"], if created { "ok" } else { "io" });
    let mut child = Command::new(env!("CARGO_BIN_EXE_factlog"))
        .args(["verify", "--json", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(!stderr(&out).contains("panicked"));
}

#[test]
fn keyed_audits_agree_on_files_and_pipes() {
    let key = include_str!("../vectors/signed.pub").trim();
    for cmd in ["head", "owed", "verify"] {
        for fixture in [
            "intact",
            "signed",
            "signed-bad-signature",
            "signed-forged-tail",
        ] {
            let path = format!("vectors/{fixture}.jsonl");
            let file = factlog(&[cmd, &path, "--key", key]);
            let mut child = Command::new(env!("CARGO_BIN_EXE_factlog"))
                .args([cmd, "-", "--key", key])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(&std::fs::read(path).unwrap())
                .unwrap();
            let pipe = child.wait_with_output().unwrap();
            assert_eq!(file.status, pipe.status);
            assert_eq!(file.stdout, pipe.stdout);
            assert_eq!(file.stderr, pipe.stderr);
        }
    }
}

#[test]
fn exact_head_distinguishes_a_valid_extension() {
    let path = "vectors/intact.jsonl";
    let heads = include_str!("../vectors/intact.heads");
    let first = heads.lines().next().unwrap();
    let last = heads.lines().last().unwrap();
    for cmd in ["verify", "owed", "head"] {
        let out = factlog(&[cmd, path, "--exact-head", last]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_ne!(out.stdout, b"");
        for flags in [
            vec!["--exact-head", first],
            vec!["--head", first, "--exact-head", last],
            vec!["--exact-head", last, "--head", first],
        ] {
            let mut args = vec![cmd, path];
            args.extend(&flags);
            let out = factlog(&args);
            assert_eq!(
                out.status.code(),
                Some(if flags.len() == 2 { 1 } else { 2 })
            );
            assert_eq!(out.stdout, b"");
        }
        let torn = factlog(&[cmd, "vectors/torn.jsonl", "--strict"]);
        assert_eq!(torn.status.code(), Some(1));
        assert_eq!(torn.stdout, b"");
    }
    let out = factlog(&["verify", path, "--exact-head", first, "--json"]);
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["reason"], "extended");
    assert!(json["accepted_head"].is_null());
}

#[test]
fn exact_verification_requires_complete_matching_history() {
    use factlog::{Digest, Error, Head, Verifier};
    let bytes = include_bytes!("../vectors/intact.jsonl").as_slice();
    let head = factlog::verify(bytes).unwrap().head;
    let check = Verifier::new().exact_head(head);
    assert_eq!(check.verify(bytes).unwrap().head, head);
    assert!(matches!(
        check.verify(&b""[..]),
        Err(Error::Truncated { .. })
    ));
    assert!(matches!(
        check.verify(&bytes[..bytes.len() - 1]),
        Err(Error::Incomplete { .. })
    ));
    let wrong = Head {
        seq: 1,
        digest: Digest::ZERO,
    };
    assert!(matches!(
        Verifier::new().exact_head(wrong).verify(bytes),
        Err(Error::Forked { .. })
    ));
    let empty = Verifier::new().exact_head(Head::EMPTY);
    assert!(empty.verify(&b""[..]).is_ok());
    assert!(matches!(empty.verify(bytes), Err(Error::Extended { .. })));
    let key = include_str!("../vectors/signed.pub")
        .trim()
        .parse()
        .unwrap();
    let signed = include_bytes!("../vectors/signed.jsonl").as_slice();
    let trusted = Verifier::new()
        .trust(key)
        .require_signature()
        .exact_head(factlog::verify(signed).unwrap().head);
    assert!(trusted.verify(signed).is_ok());
    assert!(matches!(
        trusted.verify(include_bytes!("../vectors/signed-forged-tail.jsonl").as_slice()),
        Err(Error::Incomplete { .. })
    ));
}

#[test]
fn bounded_key_and_ordered_delivery_output() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_factlog"))
        .arg("pubkey")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{}   ", "1".repeat(64)).as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(out.stdout, b"");
    let dir = tempfile::tempdir().unwrap();
    let mut journal = filled(dir.path(), 0);
    journal
        .append_all((0..256).map(|_| factlog::Fact::new("k", vec![]).owe("z").owe("a")))
        .unwrap();
    let verified = factlog::verify(&common::bytes(dir.path())[..]).unwrap();
    assert_eq!(verified.owed.len(), 512);
    assert_eq!(verified.owed, journal.owed());
}
