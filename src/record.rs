//! Facts in, records out, and the one canonical line between them.

use std::time::SystemTime;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::{Serialize, de::DeserializeOwned};

use crate::{
    Digest, Error, MAX_BODY_BYTES, MAX_DESTINATION_BYTES, MAX_KIND_BYTES, MAX_OWES, Reason,
    digest::{parse_hex32, push_hex},
    time,
};

/// What a service decided: a kind and the bytes of the body.
///
/// [`Fact::json`] serializes a value. [`Fact::raw_json`] preserves an encoded JSON
/// value. Both store it inline. [`Fact::new`] stores opaque bytes as base64.
/// Reading returns the same body bytes in every case.
///
/// ```
/// # use factlog::Fact;
/// #[derive(serde::Serialize)]
/// struct Reserved { slot: u32 }
///
/// let raw = Fact::new("slot.reserved", b"slot 7".to_vec());
/// let json = Fact::json("slot.reserved", &Reserved { slot: 7 })?;
/// assert_eq!(json.body(), br#"{"slot":7}"#);
/// # Ok::<(), factlog::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact {
    kind: String,
    body: Vec<u8>,
    json: bool,
    owes: Vec<String>,
    /// The delivery an outcome fact settles; only factlog builds these.
    pub(crate) settles: Option<(u64, String)>,
}

/// A fact's kind, body, JSON flag, obligations and settlement, as a replicated log carries them.
#[cfg_attr(not(feature = "raft"), allow(dead_code))]
pub(crate) type Parts<'a> = (
    &'a str,
    &'a [u8],
    bool,
    &'a [String],
    Option<&'a (u64, String)>,
);

/// The prefix of kinds only factlog writes.
pub(crate) const RESERVED: &str = "factlog.";

impl Fact {
    /// A fact with an opaque body, stored as base64.
    pub fn new(kind: impl Into<String>, body: impl Into<Vec<u8>>) -> Fact {
        Fact {
            kind: kind.into(),
            body: body.into(),
            json: false,
            owes: Vec::new(),
            settles: None,
        }
    }

    /// A fact whose body is `value` serialized as compact JSON and stored readable in place.
    ///
    /// # Errors
    ///
    /// [`Error::Json`] when `value` cannot be serialized as one single-line value,
    /// or [`Error::TooLarge`] above [`MAX_BODY_BYTES`].
    pub fn json(kind: impl Into<String>, value: &impl Serialize) -> Result<Fact, Error> {
        Self::raw_json(kind, serde_json::to_vec(value).map_err(Error::Json)?)
    }

    /// Store one already encoded UTF-8 JSON value without reformatting it.
    /// Use [`Fact::new`] for opaque bytes including a JSONL line terminator.
    ///
    /// ```
    /// let body = br#"{ "amount": 1.00 }"#;
    /// let fact = factlog::Fact::raw_json("event", body.as_slice())?;
    /// assert_eq!(fact.body(), body);
    /// # Ok::<(), factlog::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`] above [`MAX_BODY_BYTES`]. [`Error::Json`] for invalid
    /// JSON, invalid UTF-8, outer whitespace or a literal line feed.
    pub fn raw_json(kind: impl Into<String>, body: impl Into<Vec<u8>>) -> Result<Fact, Error> {
        let body = body.into();
        check_json(&body)?;
        Ok(Fact {
            json: true,
            ..Self::new(kind, body)
        })
    }

    /// The parts a replicated log carries.
    #[cfg_attr(not(feature = "raft"), allow(dead_code))]
    pub(crate) fn parts(&self) -> Parts<'_> {
        (
            &self.kind,
            &self.body,
            self.json,
            &self.owes,
            self.settles.as_ref(),
        )
    }

    /// A fact rebuilt from the parts a replicated log carried; checked at apply.
    #[cfg_attr(not(feature = "raft"), allow(dead_code))]
    pub(crate) fn from_parts(
        kind: String,
        body: Vec<u8>,
        json: bool,
        owes: Vec<String>,
        settles: Option<(u64, String)>,
    ) -> Result<Fact, Error> {
        if json {
            check_json(&body)?;
        }
        Ok(Fact {
            kind,
            body,
            json,
            owes,
            settles,
        })
    }

    /// A signature record; only the journal writes these, after checking its facts.
    pub(crate) fn signature(body: String) -> Fact {
        Fact {
            kind: crate::keys::SIGNED.to_owned(),
            body: body.into_bytes(),
            json: true,
            owes: Vec::new(),
            settles: None,
        }
    }

    pub(crate) fn outcome(kind: &str, body: String, settles: (u64, String)) -> Fact {
        Fact {
            kind: kind.to_owned(),
            body: body.into_bytes(),
            json: true,
            owes: Vec::new(),
            settles: Some(settles),
        }
    }

    /// Owes a delivery of this fact to `destination`, stored in the fact's own record: the
    /// fact and its obligations are written together or not at all. See
    /// [`Journal::owed`](crate::Journal::owed).
    ///
    /// A destination is 1 to 64 bytes of `A-Z a-z 0-9 . _ : / -`, unique within the fact;
    /// a fact owes at most 16.
    #[must_use]
    pub fn owe(mut self, destination: impl Into<String>) -> Fact {
        self.owes.push(destination.into());
        self
    }

    /// The destinations this fact owes.
    #[must_use]
    pub fn owes(&self) -> &[String] {
        &self.owes
    }

    /// The kind.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// The body bytes.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub(crate) fn check(&self) -> Result<(), Error> {
        if !valid_kind(self.kind.as_bytes()) {
            return Err(Error::InvalidKind(self.kind.clone()));
        }
        if self.settles.is_none() && self.kind.starts_with(RESERVED) {
            return Err(Error::ReservedKind(self.kind.clone()));
        }
        if self.owes.len() > MAX_OWES
            || self
                .owes
                .iter()
                .enumerate()
                .any(|(i, to)| !valid_destination(to.as_bytes()) || self.owes[..i].contains(to))
        {
            return Err(Error::InvalidDestinations(self.owes.clone()));
        }
        if self.body.len() > MAX_BODY_BYTES {
            return Err(Error::TooLarge {
                size: self.body.len(),
                limit: MAX_BODY_BYTES,
            });
        }
        Ok(())
    }
}

/// A fact as the journal holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub(crate) seq: u64,
    pub(crate) term: u64,
    pub(crate) time: SystemTime,
    pub(crate) kind: String,
    pub(crate) prev: Digest,
    pub(crate) digest: Digest,
    pub(crate) body: Vec<u8>,
    pub(crate) json: bool,
    pub(crate) owes: Vec<String>,
}

impl Record {
    /// Export one canonical record including its newline for an inclusion proof.
    /// Preserves the original JSON spelling, including whitespace within the value.
    ///
    /// # Errors
    /// Fails if the exported bytes disagree with the original line digest.
    #[cfg(feature = "transparency")]
    pub fn into_line(self) -> Result<Vec<u8>, Error> {
        let fact = Fact {
            kind: self.kind,
            body: self.body,
            json: self.json,
            owes: self.owes,
            settles: None,
        };
        let mut line = Vec::new();
        let time = time::format(self.time).ok_or(Error::Clock)?;
        encode(&mut line, self.seq, self.term, &time, &self.prev, &fact);
        if Digest::of(&line) != self.digest {
            return Err(Error::Broken {
                seq: self.seq,
                reason: Reason::Changed,
            });
        }
        Ok(line)
    }

    /// The destinations this record owes (see [`Fact::owe`]).
    #[must_use]
    pub fn owes(&self) -> &[String] {
        &self.owes
    }

    /// Whether factlog wrote this record (kind `factlog.…`, such as a delivery outcome).
    /// A fold usually skips these.
    #[must_use]
    pub fn is_reserved(&self) -> bool {
        self.kind.starts_with(RESERVED)
    }

    /// The sequence number, from 1.
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// The term of the writer session that appended it.
    #[must_use]
    pub fn term(&self) -> u64 {
        self.term
    }

    /// When it was appended, to the millisecond, by the writer's clock.
    #[must_use]
    pub fn time(&self) -> SystemTime {
        self.time
    }

    /// The kind.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// The digest of the record before it ([`Digest::ZERO`] for the first).
    #[must_use]
    pub fn prev(&self) -> Digest {
        self.prev
    }

    /// The SHA-256 of this record's line, including its `\n`.
    #[must_use]
    pub fn digest(&self) -> Digest {
        self.digest
    }

    /// The body bytes, exactly as appended.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Takes the body bytes.
    #[must_use]
    pub fn into_body(self) -> Vec<u8> {
        self.body
    }

    /// Whether the body was appended with [`Fact::json`].
    #[must_use]
    pub fn is_json(&self) -> bool {
        self.json
    }

    /// Deserializes the body as JSON.
    ///
    /// # Errors
    ///
    /// [`Error::Json`] when the body is not JSON of type `T`.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, Error> {
        serde_json::from_slice(&self.body).map_err(Error::Json)
    }
}

/// `A-Z a-z 0-9 . _ : / -`, 1 to 128 bytes. Excludes quotes, backslashes, controls and spaces.
pub(crate) fn valid_kind(kind: &[u8]) -> bool {
    (1..=MAX_KIND_BYTES).contains(&kind.len())
        && kind
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

/// `A-Z a-z 0-9 . _ : / -`, 1 to 64 bytes.
pub(crate) fn valid_destination(to: &[u8]) -> bool {
    to.len() <= MAX_DESTINATION_BYTES && valid_kind(to)
}

/// Appends the canonical line for a checked fact, including `\n`.
pub(crate) fn encode(
    out: &mut Vec<u8>,
    seq: u64,
    term: u64,
    time: &str,
    prev: &Digest,
    fact: &Fact,
) {
    out.extend_from_slice(b"{\"v\":1,\"seq\":");
    out.extend_from_slice(seq.to_string().as_bytes());
    out.extend_from_slice(b",\"term\":");
    out.extend_from_slice(term.to_string().as_bytes());
    out.extend_from_slice(b",\"time\":\"");
    out.extend_from_slice(time.as_bytes());
    out.extend_from_slice(b"\",\"kind\":\"");
    out.extend_from_slice(fact.kind.as_bytes());
    out.push(b'"');
    if !fact.owes.is_empty() {
        out.extend_from_slice(b",\"owes\":[");
        for (i, to) in fact.owes.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            out.push(b'"');
            out.extend_from_slice(to.as_bytes());
            out.push(b'"');
        }
        out.push(b']');
    }
    out.extend_from_slice(b",\"prev\":\"");
    push_hex(out, prev.as_bytes());
    if fact.json {
        out.extend_from_slice(b"\",\"json\":");
        out.extend_from_slice(&fact.body);
        out.extend_from_slice(b"}\n");
    } else {
        out.extend_from_slice(b"\",\"body\":\"");
        out.extend_from_slice(BASE64.encode(&fact.body).as_bytes());
        out.extend_from_slice(b"\"}\n");
    }
}

/// A record line parsed, before its place in the chain is checked.
pub(crate) struct Parsed {
    pub seq: u64,
    pub term: u64,
    pub time: SystemTime,
    pub kind: String,
    pub prev: Digest,
    pub body: Vec<u8>,
    pub json: bool,
    pub owes: Vec<String>,
}

impl Parsed {
    pub(crate) fn into_record(self, digest: Digest) -> Record {
        Record {
            seq: self.seq,
            term: self.term,
            time: self.time,
            kind: self.kind,
            prev: self.prev,
            digest,
            body: self.body,
            json: self.json,
            owes: self.owes,
        }
    }
}

pub(crate) struct Cursor<'a> {
    line: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(line: &'a [u8]) -> Self {
        Cursor { line, at: 0 }
    }

    /// What is left after the cursor.
    pub(crate) fn rest(&self) -> &'a [u8] {
        &self.line[self.at..]
    }

    pub(crate) fn literal(&mut self, expected: &[u8], what: &'static str) -> Result<(), Reason> {
        if self.line[self.at..].starts_with(expected) {
            self.at += expected.len();
            Ok(())
        } else {
            Err(Reason::Malformed(what))
        }
    }

    /// A decimal without sign or leading zeros that fits a `u64`.
    pub(crate) fn number(&mut self, what: &'static str) -> Result<u64, Reason> {
        let rest = &self.line[self.at..];
        let len = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        if len == 0 || (len > 1 && rest[0] == b'0') {
            return Err(Reason::Malformed(what));
        }
        let n = rest[..len]
            .iter()
            .try_fold(0u64, |n, &b| {
                n.checked_mul(10)?.checked_add(u64::from(b - b'0'))
            })
            .ok_or(Reason::Malformed(what))?;
        self.at += len;
        Ok(n)
    }

    /// The bytes up to the next `"`, which is consumed.
    pub(crate) fn string(&mut self, what: &'static str) -> Result<&'a [u8], Reason> {
        let rest = &self.line[self.at..];
        let len = rest
            .iter()
            .position(|&b| b == b'"')
            .ok_or(Reason::Malformed(what))?;
        self.at += len + 1;
        Ok(&rest[..len])
    }
}

/// Parses one line without its `\n`. Accepts exactly what [`encode`] writes.
pub(crate) fn parse(line: &[u8]) -> Result<Parsed, Reason> {
    let mut c = Cursor::new(line);
    c.literal(b"{\"v\":", "{\"v\":")?;
    let version = c.number("a version number")?;
    if version != 1 {
        return Err(Reason::Version(version));
    }
    c.literal(b",\"seq\":", ",\"seq\":")?;
    let seq = c.number("a sequence number")?;
    c.literal(b",\"term\":", ",\"term\":")?;
    let term = c.number("a term")?;
    if term == 0 {
        return Err(Reason::Malformed("a term of at least 1"));
    }
    c.literal(b",\"time\":\"", ",\"time\":\"")?;
    let time = time::parse(c.string("a time")?).ok_or(Reason::Time)?;
    c.literal(b",\"kind\":\"", ",\"kind\":\"")?;
    let kind = c.string("a kind")?;
    if !valid_kind(kind) {
        return Err(Reason::Kind);
    }
    let owes = owes(&mut c)?;
    if kind.starts_with(RESERVED.as_bytes())
        && (!owes.is_empty() || !crate::ledger::is_reserved_kind(kind))
    {
        return Err(Reason::Reserved);
    }
    c.literal(b",\"prev\":\"", ",\"prev\":\"")?;
    let prev = parse_hex32(c.string("a prev digest")?)
        .map(Digest::from_bytes)
        .ok_or(Reason::Malformed("prev as 64 lowercase hex digits"))?;
    let rest = c.rest();
    let (body, json) = if let Some(rest) = rest.strip_prefix(b",\"body\":\"") {
        let encoded = rest
            .strip_suffix(b"\"}")
            .ok_or(Reason::Malformed("\"} after the body"))?;
        if encoded.len() > base64::encoded_len(MAX_BODY_BYTES, true).unwrap_or(0) {
            return Err(Reason::Body);
        }
        // The last quantum can encode up to three bytes at the same width.
        let decoded = BASE64.decode(encoded).map_err(|_| Reason::Body)?;
        if decoded.len() > MAX_BODY_BYTES {
            return Err(Reason::Body);
        }
        (decoded, false)
    } else if let Some(rest) = rest.strip_prefix(b",\"json\":") {
        let value = rest
            .strip_suffix(b"}")
            .ok_or(Reason::Malformed("} after the json"))?;
        check_json(value).map_err(|_| Reason::Json)?;
        (value.to_vec(), true)
    } else {
        return Err(Reason::Malformed(",\"body\": or ,\"json\":"));
    };
    Ok(Parsed {
        seq,
        term,
        time,
        kind: String::from_utf8_lossy(kind).into_owned(),
        prev,
        body,
        json,
        owes,
    })
}

/// The optional `,"owes":["a","b"]` member: 1 to 16 unique destinations.
fn owes(c: &mut Cursor<'_>) -> Result<Vec<String>, Reason> {
    const WHAT: &str = "owes as 1 to 16 unique destinations";
    if c.literal(b",\"owes\":[", "").is_err() {
        return Ok(Vec::new());
    }
    let mut owes: Vec<String> = Vec::new();
    loop {
        c.literal(b"\"", WHAT)?;
        let to = c.string(WHAT)?;
        if !valid_destination(to) || owes.len() == MAX_OWES {
            return Err(Reason::Malformed(WHAT));
        }
        let to = String::from_utf8_lossy(to).into_owned();
        if owes.contains(&to) {
            return Err(Reason::Malformed(WHAT));
        }
        owes.push(to);
        if c.literal(b"]", "").is_ok() {
            return Ok(owes);
        }
        c.literal(b",", WHAT)?;
    }
}

/// Exactly one JSON value, without surrounding whitespace, within the body limit.
fn check_json(value: &[u8]) -> Result<(), Error> {
    use serde::de::{Error as _, IgnoredAny};

    if value.len() > MAX_BODY_BYTES {
        return Err(Error::TooLarge {
            size: value.len(),
            limit: MAX_BODY_BYTES,
        });
    }
    let invalid = |message| Error::Json(serde_json::Error::custom(message));
    if value.first().is_some_and(u8::is_ascii_whitespace)
        || value.last().is_some_and(u8::is_ascii_whitespace)
        || memchr::memchr(b'\n', value).is_some()
    {
        return Err(invalid("expected a single line without outer whitespace"));
    }
    // IgnoredAny skips strings without decoding their contents.
    let text = std::str::from_utf8(value).map_err(|_| invalid("expected UTF-8"))?;
    serde_json::from_str::<IgnoredAny>(text).map_err(Error::Json)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIME: &str = "2026-12-01T10:00:00.000Z";

    fn line(fact: &Fact) -> Vec<u8> {
        let mut out = Vec::new();
        encode(&mut out, 1, 1, TIME, &Digest::ZERO, fact);
        out
    }

    #[test]
    fn encodes_bytes_as_base64() {
        let out = line(&Fact::new("a.b", b"hi".to_vec()));
        assert_eq!(
            out,
            format!(
                "{{\"v\":1,\"seq\":1,\"term\":1,\"time\":\"{TIME}\",\"kind\":\"a.b\",\"prev\":\"{}\",\"body\":\"aGk=\"}}\n",
                "0".repeat(64)
            )
            .as_bytes()
        );
    }

    #[test]
    fn parse_inverts_encode() {
        for fact in [
            Fact::new("k", Vec::new()),
            Fact::new("k", (0..=255).collect::<Vec<u8>>()),
            Fact::json("k", &serde_json::json!({"a": [1, "x\n"], "b": null})).unwrap(),
            Fact::json("k", &"just a string").unwrap(),
        ] {
            let out = line(&fact);
            let parsed = parse(&out[..out.len() - 1]).unwrap();
            assert_eq!(parsed.body, fact.body);
            assert_eq!(parsed.json, fact.json);
            assert_eq!(parsed.kind, "k");
        }
    }

    #[test]
    fn rejects_json_that_adds_fields() {
        let bad = format!(
            "{{\"v\":1,\"seq\":1,\"term\":1,\"time\":\"{TIME}\",\"kind\":\"k\",\"prev\":\"{}\",\"json\":1,\"x\":2}}",
            "0".repeat(64)
        );
        assert_eq!(parse(bad.as_bytes()).err(), Some(Reason::Json));
    }

    #[test]
    fn kinds() {
        assert!(valid_kind(b"a.b_c:d/e-F9"));
        for bad in [&b""[..], b"a b", b"a\"", b"a\\", b"a\x1b", b"\xc3\xa4"] {
            assert!(!valid_kind(bad));
        }
        assert!(valid_kind(&[b'a'; 128]));
        assert!(!valid_kind(&[b'a'; 129]));
    }
}
