//! Record leaves that commit to named fields, so a verifier can say which field of a copy
//! differs from the logged record.
//!
//! A journal record's leaf is `SHA-256(0x00 ‖ d₁ ‖ … ‖ dₙ)` (RFC 9162 over the field list),
//! one digest per field in line order: `/v`, `/seq`, `/term`, `/time`, `/kind`, `/owes` (if
//! present), `/prev`, `/body` or `/json`, then `/json/<key>` for each top-level member of a
//! JSON object body of at most [`MAX_JSON_MEMBERS`] members. A field digest is
//! `SHA-256(u32be(len(pointer)) ‖ pointer ‖ value text)`: the JSON Pointer (RFC 6901) and the
//! exact bytes of the value in the line.

use std::borrow::Cow;

use sha2::{Digest as _, Sha256};

use crate::Digest;

/// Top-level members of a JSON object body that get their own field. A larger object is
/// one field, `/json`.
pub const MAX_JSON_MEMBERS: usize = 64;
/// Fields of one record at most: eight record members and the JSON members.
#[cfg(feature = "transparency")]
pub(crate) const MAX_FIELDS: usize = 8 + MAX_JSON_MEMBERS;

/// The RFC 9162 leaf of exact bytes.
pub(crate) fn leaf(bytes: &[u8]) -> Digest {
    Digest::from_bytes(
        Sha256::new()
            .chain_update([0])
            .chain_update(bytes)
            .finalize()
            .into(),
    )
}

fn field_digest(pointer: &str, value: &[u8]) -> Digest {
    let len = u32::try_from(pointer.len()).unwrap_or(u32::MAX);
    Digest::from_bytes(
        Sha256::new()
            .chain_update(len.to_be_bytes())
            .chain_update(pointer.as_bytes())
            .chain_update(value)
            .finalize()
            .into(),
    )
}

/// Call `f` with each field's pointer and value text of a canonical record line (without
/// its LF). Returns false for a line that is not a record.
fn visit(line: &[u8], mut f: impl FnMut(&str, &[u8])) -> bool {
    let Some(mut rest) = line.strip_prefix(b"{").and_then(|l| l.strip_suffix(b"}")) else {
        return false;
    };
    while !rest.is_empty() {
        let Some((pointer, after)) = member_name(rest) else {
            return false;
        };
        if pointer == "/json" {
            f(pointer, after);
            json_members(after, &mut f);
            return true;
        }
        let end = if after.first() == Some(&b'[') {
            memchr::memchr(b']', after).map(|i| i + 1)
        } else {
            Some(memchr::memchr(b',', after).unwrap_or(after.len()))
        };
        let Some(end) = end else { return false };
        f(pointer, &after[..end]);
        rest = match &after[end..] {
            [] => &[],
            [b',', next @ ..] => next,
            _ => return false,
        };
    }
    true
}

fn member_name(rest: &[u8]) -> Option<(&'static str, &[u8])> {
    let rest = rest.strip_prefix(b"\"")?;
    let end = memchr::memchr(b'"', rest)?;
    let pointer = match &rest[..end] {
        b"v" => "/v",
        b"seq" => "/seq",
        b"term" => "/term",
        b"time" => "/time",
        b"kind" => "/kind",
        b"owes" => "/owes",
        b"prev" => "/prev",
        b"body" => "/body",
        b"json" => "/json",
        _ => return None,
    };
    Some((pointer, rest[end + 1..].strip_prefix(b":")?))
}

/// The top-level members of a JSON object, as raw key text (between its quotes) and value
/// text (without surrounding whitespace). Bodies in the journal are valid JSON; on any other
/// input the split ends early and [`Members::failed`] says so.
struct Members<'a> {
    text: &'a [u8],
    at: usize,
    failed: bool,
}

const fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

impl<'a> Members<'a> {
    fn new(text: &'a [u8]) -> Self {
        let mut members = Self {
            text,
            at: 1,
            failed: text.len() < 2 || text[0] != b'{' || text[text.len() - 1] != b'}',
        };
        members.skip_space();
        if members.text.get(members.at) == Some(&b'}') {
            members.at = members.text.len();
        }
        members
    }

    fn skip_space(&mut self) {
        while self.text.get(self.at).copied().is_some_and(is_space) {
            self.at += 1;
        }
    }

    /// The index after the string whose opening quote is at `self.at`.
    fn string_end(&self) -> Option<usize> {
        let mut i = self.at + 1;
        loop {
            match *self.text.get(i)? {
                b'"' => return Some(i + 1),
                b'\\' => i += 2,
                _ => i += 1,
            }
        }
    }

    fn member(&mut self) -> Option<(&'a [u8], &'a [u8])> {
        if self.text.get(self.at) != Some(&b'"') {
            return None;
        }
        let key_end = self.string_end()?;
        let key = &self.text[self.at + 1..key_end - 1];
        self.at = key_end;
        self.skip_space();
        if self.text.get(self.at) != Some(&b':') {
            return None;
        }
        self.at += 1;
        self.skip_space();
        let start = self.at;
        let mut depth = 0usize;
        loop {
            match *self.text.get(self.at)? {
                b'"' => {
                    self.at = self.string_end()?;
                    continue;
                }
                b'{' | b'[' => depth += 1,
                b'}' | b']' if depth > 0 => depth -= 1,
                b',' | b'}' if depth == 0 => break,
                _ => {}
            }
            self.at += 1;
        }
        let mut end = self.at;
        while end > start && is_space(self.text[end - 1]) {
            end -= 1;
        }
        let value = &self.text[start..end];
        self.at += 1;
        if self.text[self.at - 1] == b',' {
            self.skip_space();
        } else if self.at != self.text.len() {
            return None;
        }
        (!value.is_empty()).then_some((key, value))
    }
}

impl<'a> Iterator for Members<'a> {
    type Item = (&'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.at >= self.text.len() {
            return None;
        }
        let member = self.member();
        self.failed = member.is_none();
        member
    }
}

/// The JSON Pointer of a member: `/json/` and its decoded key, with `~` and `/` escaped. A
/// key that does not decode (only in a doctored copy) is taken as its raw text.
fn member_pointer(pointer: &mut String, raw_key: &[u8]) {
    pointer.truncate("/json/".len());
    if memchr::memchr3(b'\\', b'~', b'/', raw_key).is_none() {
        pointer.push_str(&String::from_utf8_lossy(raw_key));
        return;
    }
    let key = if raw_key.contains(&b'\\') {
        serde_json::from_slice::<String>(&[b"\"", raw_key, b"\""].concat())
            .map_or_else(|_| String::from_utf8_lossy(raw_key), Cow::Owned)
    } else {
        String::from_utf8_lossy(raw_key)
    };
    for c in key.chars() {
        match c {
            '~' => pointer.push_str("~0"),
            '/' => pointer.push_str("~1"),
            c => pointer.push(c),
        }
    }
}

fn json_members(value: &[u8], f: &mut impl FnMut(&str, &[u8])) {
    // A body that is not an object of at most MAX_JSON_MEMBERS members is one field.
    let mut spans: [(&[u8], &[u8]); MAX_JSON_MEMBERS] = [(&[], &[]); MAX_JSON_MEMBERS];
    let mut members = Members::new(value);
    let mut n = 0;
    for member in members.by_ref() {
        let Some(span) = spans.get_mut(n) else { return };
        *span = member;
        n += 1;
    }
    if members.failed {
        return;
    }
    let mut pointer = String::from("/json/");
    for &(key, raw) in &spans[..n] {
        member_pointer(&mut pointer, key);
        f(&pointer, raw);
    }
}

/// The leaf of a record line (with or without its LF). Journal lines are validated before
/// they reach the tree; anything else gets the plain RFC 9162 leaf of its bytes.
pub(crate) fn record_leaf(line: &[u8]) -> Digest {
    let body = line.strip_suffix(b"\n").unwrap_or(line);
    let mut outer = Sha256::new().chain_update([0]);
    if visit(body, |p, v| outer.update(field_digest(p, v).as_bytes())) {
        Digest::from_bytes(outer.finalize().into())
    } else {
        leaf(line)
    }
}

/// The field list of a record line: each pointer and its digest, in order.
#[cfg(feature = "transparency")]
pub(crate) fn fields(line: &[u8]) -> Option<Vec<(String, Digest)>> {
    let body = line.strip_suffix(b"\n").unwrap_or(line);
    let mut fields = Vec::new();
    visit(body, |p, v| fields.push((p.to_owned(), field_digest(p, v)))).then_some(fields)
}

/// The leaf over a list of field digests.
#[cfg(feature = "transparency")]
pub(crate) fn leaf_of(digests: &[Digest]) -> Digest {
    let mut hasher = Sha256::new().chain_update([0]);
    for digest in digests {
        hasher.update(digest.as_bytes());
    }
    Digest::from_bytes(hasher.finalize().into())
}

/// Compares a copy's fields with the authenticated digests of the logged record.
///
/// Returns the pointers of the copy that changed, and how many fewer fields it has. A
/// changed member explains the changed body, so `/json` is named only when no member can
/// be: also when only one of the two bodies is split into members.
#[cfg(feature = "transparency")]
pub(crate) fn compare(copy: &[(String, Digest)], original: &[Digest]) -> (Vec<String>, usize) {
    let mut unmatched = original.to_vec();
    let mut changed = Vec::new();
    for (pointer, digest) in copy {
        if let Some(i) = unmatched.iter().position(|d| d == digest) {
            unmatched.swap_remove(i);
        } else {
            changed.push(pointer.clone());
        }
    }
    // `/v` to `/kind`, perhaps `/owes`, `/prev` and the body come before the members.
    let split = |fields: usize, prev: usize| fields > prev + 2;
    let prev = copy.iter().position(|(p, _)| p == "/prev").unwrap_or(5);
    let logged_prev = copy
        .get(prev)
        .and_then(|(_, digest)| original.iter().position(|d| d == digest))
        .unwrap_or(prev);
    if changed.iter().any(|p| p == "/json")
        && split(copy.len(), prev) != split(original.len(), logged_prev)
    {
        changed.retain(|p| !p.starts_with("/json/"));
        return (changed, 0);
    }
    if changed.iter().any(|p| p.starts_with("/json/")) {
        changed.retain(|p| p != "/json");
    }
    (changed, original.len().saturating_sub(copy.len()))
}

#[cfg(feature = "transparency")]
#[cfg(test)]
mod tests {
    use super::*;

    fn pointers(line: &str) -> Vec<String> {
        fields(line.as_bytes())
            .unwrap()
            .into_iter()
            .map(|(p, _)| p)
            .collect()
    }

    const PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn names_record_and_json_members() {
        let line = format!(
            r#"{{"v":1,"seq":1,"term":1,"time":"2026-12-01T10:00:00.000Z","kind":"k","owes":["a","b"],"prev":"{PREV}","json":{{"a/b":1,"c~":[1,{{"x":2}}],"A":"s"}}}}"#
        );
        assert_eq!(
            pointers(&line),
            [
                "/v",
                "/seq",
                "/term",
                "/time",
                "/kind",
                "/owes",
                "/prev",
                "/json",
                "/json/a~1b",
                "/json/c~0",
                "/json/A"
            ]
        );
        let body = format!(
            r#"{{"v":1,"seq":2,"term":1,"time":"2026-12-01T10:00:00.000Z","kind":"k","prev":"{PREV}","body":"AAE="}}"#
        );
        assert_eq!(
            pointers(&body),
            ["/v", "/seq", "/term", "/time", "/kind", "/prev", "/body"]
        );
        assert_eq!(
            record_leaf(body.as_bytes()),
            record_leaf(format!("{body}\n").as_bytes())
        );
    }

    #[test]
    fn member_limit_and_non_objects() {
        let object = |n: usize| {
            let members: Vec<String> = (0..n).map(|i| format!("\"k{i}\":{i}")).collect();
            format!(
                r#"{{"v":1,"seq":1,"term":1,"time":"2026-12-01T10:00:00.000Z","kind":"k","prev":"{PREV}","json":{{{}}}}}"#,
                members.join(",")
            )
        };
        assert_eq!(
            pointers(&object(MAX_JSON_MEMBERS)).len(),
            7 + MAX_JSON_MEMBERS
        );
        assert_eq!(pointers(&object(MAX_JSON_MEMBERS + 1)).len(), 7);
        assert_eq!(pointers(&object(0)).len(), 7);
        for json in ["[1,2]", "\"s\"", "null"] {
            let line = format!(
                r#"{{"v":1,"seq":1,"term":1,"time":"2026-12-01T10:00:00.000Z","kind":"k","prev":"{PREV}","json":{json}}}"#
            );
            assert_eq!(pointers(&line).len(), 7);
        }
    }

    fn split(json: &str) -> Option<Vec<(String, String)>> {
        let mut members = Members::new(json.as_bytes());
        let mut out = Vec::new();
        let mut pointer = String::from("/json/");
        for (key, value) in members.by_ref() {
            member_pointer(&mut pointer, key);
            out.push((pointer.clone(), String::from_utf8(value.to_vec()).unwrap()));
        }
        (!members.failed).then_some(out)
    }

    #[test]
    fn splits_members_like_a_json_parser() {
        let pair = |p: &str, v: &str| (p.to_owned(), v.to_owned());
        assert_eq!(
            split(r#"{ "a" : [1, {"}": "],"}] ,"b\"c":"x\\","\u0041/~":{} }"#).unwrap(),
            [
                pair("/json/a", r#"[1, {"}": "],"}]"#),
                pair("/json/b\"c", r#""x\\""#),
                pair("/json/A~1~0", "{}")
            ]
        );
        // Duplicate keys (valid JSON) are two fields of the same name.
        assert_eq!(
            split(r#"{"a":1,"a":2}"#).unwrap(),
            [pair("/json/a", "1"), pair("/json/a", "2")]
        );
        assert_eq!(split("{}").unwrap(), []);
        assert_eq!(split("{ }").unwrap(), []);
        for bad in [
            "{",
            "{\"a\"}",
            "{\"a\":}",
            "{\"a\":1",
            "{\"a\":1}x",
            "{\"a\":\"1}",
            "[1]",
            "",
        ] {
            assert_eq!(split(bad), None, "{bad}");
        }
    }

    /// vectors/intact.leaves: every field of vectors/intact.jsonl with its digest, each
    /// record's leaf, and the tree root, for other implementations of the leaf.
    fn leaves_vector() -> String {
        use std::fmt::Write as _;
        let data = include_bytes!("../vectors/intact.jsonl");
        let mut tree = crate::transparency::Tree::default();
        let mut out = String::from(
            "# factlog record leaves v1: seq, JSON Pointer and field digest per field;\n\
             # seq, \"leaf\" and the record's leaf; then the tree size and root.\n",
        );
        for (i, line) in data.split_inclusive(|&b| b == b'\n').enumerate() {
            let seq = i + 1;
            for (pointer, digest) in fields(line).unwrap() {
                writeln!(out, "{seq} {pointer} {digest}").unwrap();
            }
            let leaf = record_leaf(line);
            writeln!(out, "{seq} leaf {leaf}").unwrap();
            tree.push(leaf);
        }
        writeln!(
            out,
            "root {} {}",
            tree.size(),
            tree.root(tree.size()).unwrap()
        )
        .unwrap();
        out
    }

    #[test]
    fn leaves_vector_is_reproduced() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/intact.leaves");
        if std::env::var_os("FACTLOG_BLESS").is_some() {
            std::fs::write(&path, leaves_vector()).unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            leaves_vector(),
            "run `just bless`"
        );
        // By hand: a field digest is SHA-256(u32be(len(pointer)) ‖ pointer ‖ value text), the
        // leaf SHA-256(0x00 ‖ field digests).
        let vector = leaves_vector();
        let record_1: Vec<&str> = vector
            .lines()
            .filter_map(|l| l.strip_prefix("1 "))
            .collect();
        let v: [u8; 32] = Sha256::new()
            .chain_update([0, 0, 0, 2])
            .chain_update("/v1")
            .finalize()
            .into();
        assert_eq!(record_1[0], format!("/v {}", Digest::from_bytes(v)));
        let mut leaf = Sha256::new().chain_update([0]);
        for field in &record_1[..record_1.len() - 1] {
            let hex = field.rsplit(' ').next().unwrap();
            leaf.update(<[u8; 32]>::try_from(hex_bytes(hex)).unwrap());
        }
        let leaf: [u8; 32] = leaf.finalize().into();
        assert_eq!(
            record_1[record_1.len() - 1],
            format!("leaf {}", Digest::from_bytes(leaf))
        );
    }

    fn hex_bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn compare_names_changes_and_missing_fields() {
        let digest = |s: &str| field_digest(s, b"x");
        let original = [digest("/a"), digest("/b"), digest("/c")];
        let copy = vec![
            ("/a".to_owned(), digest("/a")),
            ("/b".to_owned(), field_digest("/b", b"y")),
        ];
        assert_eq!(compare(&copy, &original), (vec!["/b".to_owned()], 1));
        // A value moved to another name is a change of that name.
        assert_ne!(field_digest("/ab", b"c"), field_digest("/a", b"bc"));
    }
}
