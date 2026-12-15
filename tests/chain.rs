//! Story 2: trust the chain without trusting the service.

mod common;

use common::{bytes, filled, lines, writer};
use factlog::{Digest, Error, Fact, Journal, MAX_LINE_BYTES, Reason, verify};
use proptest::prelude::*;

fn broken_at(journal: &[u8]) -> Option<(u64, Reason)> {
    match verify(journal) {
        Err(Error::Broken { seq, reason }) => Some((seq, reason)),
        Ok(_) => None,
        Err(e) => panic!("unexpected error: {e}"),
    }
}

#[test]
fn each_prev_is_the_sha256_of_the_line_before() {
    let dir = tempfile::tempdir().unwrap();
    drop(filled(dir.path(), 5));
    let lines = lines(dir.path());
    let mut expected = Digest::ZERO;
    for line in &lines {
        let value: serde_json::Value = serde_json::from_slice(line).unwrap();
        assert_eq!(value["prev"], expected.to_string());
        expected = Digest::of(line);
    }
    let head = Journal::open_read_only(dir.path()).unwrap().head();
    assert_eq!(head.digest, expected);
}

#[test]
fn a_standard_sha256_tool_checks_a_link() {
    let dir = tempfile::tempdir().unwrap();
    drop(filled(dir.path(), 2));
    let lines = lines(dir.path());
    let tool = [("sha256sum", &[][..]), ("shasum", &["-a", "256"][..])]
        .into_iter()
        .find(|(cmd, _)| {
            std::process::Command::new(cmd)
                .arg("--version")
                .output()
                .is_ok()
        });
    let Some((cmd, args)) = tool else {
        eprintln!("no sha256sum or shasum on this machine; skipped");
        return;
    };
    let path = dir.path().join("line1");
    std::fs::write(&path, &lines[0]).unwrap();
    // A bare name: GNU sha256sum escapes the output of paths with `\` (Windows).
    let out = std::process::Command::new(cmd)
        .args(args)
        .arg("line1")
        .current_dir(dir.path())
        .output()
        .unwrap();
    let printed = String::from_utf8(out.stdout).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&lines[1]).unwrap();
    assert_eq!(printed.split_whitespace().next(), value["prev"].as_str());
}

#[test]
fn an_empty_journal_verifies() {
    let verified = verify(&b""[..]).unwrap();
    assert_eq!(verified.head, factlog::Head::EMPTY);
}

#[test]
fn a_broken_chain_refuses_to_open_and_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    drop(filled(dir.path(), 3));
    let mut data = bytes(dir.path());
    let at = data.iter().position(|&b| b == b'\n').unwrap() - 5;
    data[at] ^= 1;
    std::fs::write(common::file(dir.path()), &data).unwrap();
    for result in [
        Journal::open(dir.path()),
        Journal::open_read_only(dir.path()),
    ] {
        let err = result.unwrap_err();
        assert!(err.is_integrity(), "{err}");
        assert!(matches!(err, Error::Broken { seq: 1 | 2, .. }), "{err}");
    }
    assert_eq!(bytes(dir.path()), data);
}

#[test]
fn a_deleted_record_is_named() {
    let dir = tempfile::tempdir().unwrap();
    drop(filled(dir.path(), 4));
    let mut lines = lines(dir.path());
    lines.remove(1);
    let (seq, reason) = broken_at(&lines.concat()).unwrap();
    assert_eq!(seq, 2);
    assert_eq!(reason, Reason::Sequence { found: 3 });
}

#[test]
fn a_term_going_back_is_broken() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = writer(dir.path(), 0);
    journal.append(Fact::new("k", Vec::new())).unwrap();
    drop(journal);
    let mut journal = writer(dir.path(), 0);
    journal.append(Fact::new("k", Vec::new())).unwrap();
    drop(journal);
    // Forge terms 1, 3, 1 with every link intact: the third record is broken.
    let lines = lines(dir.path());
    let second = String::from_utf8(lines[1].clone())
        .unwrap()
        .replace("\"term\":2", "\"term\":3");
    let third = String::from_utf8(lines[1].clone())
        .unwrap()
        .replace("\"seq\":2", "\"seq\":3")
        .replace("\"term\":2", "\"term\":1")
        .replace(
            &Digest::of(&lines[0]).to_string(),
            &Digest::of(second.as_bytes()).to_string(),
        );
    let forged = [lines[0].clone(), second.into_bytes(), third.into_bytes()].concat();
    assert_eq!(
        broken_at(&forged),
        Some((
            3,
            Reason::Term {
                found: 1,
                previous: 3
            }
        ))
    );
}

#[test]
fn only_the_canonical_encoding_is_a_record() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = writer(dir.path(), 0);
    journal.append(Fact::new("k", b"hi".to_vec())).unwrap();
    journal
        .append(Fact::json("k", &serde_json::json!({"a": 1})).unwrap())
        .unwrap();
    drop(journal);
    let lines = lines(dir.path());
    let raw = String::from_utf8(lines[0].clone()).unwrap();
    let json = String::from_utf8(lines[1].clone()).unwrap();
    let zero = "0".repeat(64);
    let variants = [
        raw.replacen('{', "{ ", 1),
        raw.replace("\"seq\":1", "\"seq\":01"),
        raw.replace("\"seq\":1", "\"seq\":+1"),
        raw.replace("\"v\":1", "\"v\":2"),
        raw.replace("\"body\"", "\"extra\":0,\"body\""),
        raw.replace(",\"kind\":\"k\"", ",\"kind\":\"k\",\"kind\":\"k\""),
        raw.replace("aGk=", "aGk"),
        raw.replace("aGk=", "aGl="),
        raw.replace(&zero, &zero.to_uppercase().replace('0', "A")),
        raw.replace("\"}\n", "\"}\r\n"),
        raw.replace(
            "\"time\":\"2026-12-01T00:00:00.000Z\",\"kind\":\"k\"",
            "\"kind\":\"k\",\"time\":\"2026-12-01T00:00:00.000Z\"",
        ),
        raw.replace(".000Z", "Z"),
        raw.replace("\"term\":1", "\"term\":0"),
    ];
    for variant in &variants {
        assert_ne!(variant, &raw, "the variant must change the line");
        assert_eq!(
            broken_at(variant.as_bytes()).map(|(seq, _)| seq),
            Some(1),
            "{variant}"
        );
    }
    let json_variants = [
        json.replace("\"json\":{", "\"json\": {"),
        json.replace("{\"a\":1}}", "{\"a\":1} }"),
        json.replace("{\"a\":1}}", "{\"a\":1},\"x\":{}}"),
        json.replace("{\"a\":1}}", "{\"a\":}}"),
    ];
    for variant in &json_variants {
        let journal = [lines[0].clone(), variant.clone().into_bytes()].concat();
        assert_eq!(
            broken_at(&journal).map(|(seq, _)| seq),
            Some(2),
            "{variant}"
        );
    }
}

#[test]
fn an_over_long_line_is_broken_not_buffered() {
    let mut journal = vec![b'a'; MAX_LINE_BYTES + 1];
    journal.push(b'\n');
    assert_eq!(broken_at(&journal), Some((1, Reason::TooLong)));
}

fn journal_of(bodies: &[Vec<u8>]) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = writer(dir.path(), 0);
    journal
        .append_all(bodies.iter().map(|b| Fact::new("p", b.clone())))
        .unwrap();
    drop(journal);
    bytes(dir.path())
}

/// The byte range of each line (with its `\n`).
fn spans(journal: &[u8]) -> Vec<std::ops::Range<usize>> {
    let mut start = 0;
    journal
        .split_inclusive(|&b| b == b'\n')
        .map(|line| {
            let span = start..start + line.len();
            start = span.end;
            span
        })
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn any_changed_byte_before_the_last_record_is_named(
        bodies in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..40), 2..6),
        pick in any::<prop::sample::Index>(),
        within in any::<prop::sample::Index>(),
        flip in 1u8..=255,
    ) {
        let mut journal = journal_of(&bodies);
        let spans = spans(&journal);
        let k = pick.index(spans.len() - 1);
        let at = spans[k].start + within.index(spans[k].len());
        journal[at] ^= flip;
        let (seq, _) = broken_at(&journal).expect("a change before the last record is found");
        let k = k as u64 + 1;
        prop_assert!(seq == k || seq == k + 1, "changed record {k}, named {seq}");
    }

    #[test]
    fn an_inserted_or_removed_byte_is_named(
        bodies in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..40), 2..6),
        pick in any::<prop::sample::Index>(),
        within in any::<prop::sample::Index>(),
        byte in any::<u8>(),
        insert in any::<bool>(),
    ) {
        let mut journal = journal_of(&bodies);
        let spans = spans(&journal);
        let k = pick.index(spans.len() - 1);
        let at = spans[k].start + within.index(spans[k].len());
        if insert {
            journal.insert(at, byte);
        } else {
            journal.remove(at);
        }
        let (seq, _) = broken_at(&journal).expect("a length change before the last record is found");
        let k = k as u64 + 1;
        prop_assert!(seq == k || seq == k + 1, "changed record {k}, named {seq}");
    }

    #[test]
    fn arbitrary_bytes_never_panic(data in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = verify(&data[..]);
    }

    #[test]
    fn mangled_journals_never_panic(
        bodies in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..20), 1..4),
        cuts in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
    ) {
        let mut journal = journal_of(&bodies);
        for (at, byte) in cuts {
            let at = at.index(journal.len());
            journal[at] = byte;
        }
        let _ = verify(&journal[..]);
    }
}

#[test]
fn decoded_body_limit_includes_the_final_base64_quantum() {
    use factlog::MAX_BODY_BYTES;
    let dir = tempfile::tempdir().unwrap();
    let mut journal = Journal::create(dir.path()).unwrap();
    journal
        .append(Fact::new("bytes", vec![0; MAX_BODY_BYTES]))
        .unwrap();
    let mut data = bytes(dir.path());
    assert!(data.ends_with(b"=\"}\n"));
    assert_eq!(verify(data.as_slice()).unwrap().head, journal.head());
    // Replacing padding adds a decoded byte without growing the line.
    let padding = data.len() - 4;
    data[padding] = b'A';
    assert_eq!(broken_at(&data), Some((1, Reason::Body)));
}

#[test]
fn json_text_requires_utf8_even_in_skipped_strings() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = Journal::create(dir.path()).unwrap();
    journal.append(Fact::json("k", &["~"]).unwrap()).unwrap();
    let mut data = bytes(dir.path());
    let at = data.iter().position(|&b| b == b'~').unwrap();
    data[at] = 0xff;
    assert_eq!(broken_at(&data), Some((1, Reason::Json)));
}

#[test]
fn serialized_json_cannot_split_a_record() {
    let multiline = serde_json::value::RawValue::from_string("[1,\n2]".into()).unwrap();
    assert!(matches!(Fact::json("k", &multiline), Err(Error::Json(_))));
}

#[test]
fn raw_json_preserves_spelling_and_refuses_ambiguous_values() {
    let dir = tempfile::tempdir().unwrap();
    let mut journal = Journal::create(dir.path()).unwrap();
    let value = r#"{ "b":1.2300, "a":[ "ä\n", 1e+2 ] }"#;
    let fact = Fact::raw_json("value", value).unwrap();
    assert_eq!(fact.body(), value.as_bytes());
    journal.append(fact).unwrap();
    drop(journal);
    let read = Journal::open_read_only(dir.path())
        .unwrap()
        .record(1)
        .unwrap();
    assert!(read.is_json());
    assert_eq!(read.body(), value.as_bytes());
    for bad in [
        "",
        " {}",
        "[] ",
        "[1,\n2]",
        "1 2",
        "1,",
        "[",
        "null\r",
        "{\"a\":true}\n",
    ] {
        assert!(
            matches!(Fact::raw_json("k", bad), Err(Error::Json(_))),
            "{bad:?}"
        );
    }
    assert!(matches!(
        Fact::raw_json("k", vec![b'"', 255, b'"']),
        Err(Error::Json(_))
    ));
    assert!(matches!(
        Fact::raw_json("k", vec![0; factlog::MAX_BODY_BYTES + 1]),
        Err(Error::TooLarge { .. })
    ));
}

#[test]
fn fragmented_line_scans_preserve_offsets_and_errors() {
    struct Small<'a>(&'a [u8], usize);
    impl std::io::Read for Small<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let count = self.1.min(buf.len());
            self.0.read(&mut buf[..count])
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let mut journal = Journal::create(dir.path()).unwrap();
    let head = journal
        .append_all([
            Fact::new("large", vec![42; 65536]),
            Fact::raw_json("k", "null").unwrap(),
        ])
        .unwrap();
    let mut data = bytes(dir.path());
    let last = data.len();
    data.extend_from_slice(b"unfinished");
    for width in [1, 7, 65535, 65536, 65537] {
        let v = verify(Small(&data, width)).unwrap();
        assert_eq!((v.head, v.dropped_bytes), (head, 10));
    }
    data[last - 2] = b'!';
    assert!(matches!(
        verify(Small(&data, 7)),
        Err(Error::Broken { seq: 2, .. })
    ));
}
