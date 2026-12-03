//! Snapshots: the caller's folded state at a head, shared by every backend.

use crate::{
    Digest, Head, PublicKey, SigningKey,
    digest::{parse_hex32, push_hex},
    keys::{Trust, parse_signature},
    record::Cursor,
};

/// How many snapshots a writer keeps.
pub(crate) const KEEP_SNAPSHOTS: usize = 2;

/// A snapshot: the caller's folded state at a head.
///
/// A snapshot is a cache; the journal stays the record. Load the newest valid one and replay
/// the records after its sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    head: Head,
    state: Vec<u8>,
}

impl Snapshot {
    pub(crate) fn new(head: Head, state: Vec<u8>) -> Snapshot {
        Snapshot { head, state }
    }

    /// The head the state was folded to.
    #[must_use]
    pub fn head(&self) -> Head {
        self.head
    }

    /// The sequence the state was folded to; replay the records after it.
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.head.seq
    }

    /// The state bytes, as given when the snapshot was taken.
    #[must_use]
    pub fn state(&self) -> &[u8] {
        &self.state
    }

    /// Takes the state bytes.
    #[must_use]
    pub fn into_state(self) -> Vec<u8> {
        self.state
    }
}

/// The name of the snapshot at `seq`.
pub(crate) fn name(seq: u64) -> String {
    format!("{seq:020}.snap")
}

/// The sequence a snapshot name stands for: `<20 digits>.snap`.
pub(crate) fn seq_of(name: &str) -> Option<u64> {
    let stem = name.strip_suffix(".snap")?;
    (stem.len() == 20 && stem.bytes().all(|b| b.is_ascii_digit()))
        .then(|| stem.parse().ok())
        .flatten()
}

/// `{"v":1,"seq":N,"digest":"<hex>","state":"<hex>"}\n` followed by the state bytes; a
/// signing writer adds `,"key":"<hex>","sig":"<hex>"` before the `}`.
pub(crate) fn encode(head: Head, state: &[u8], key: Option<&SigningKey>) -> Vec<u8> {
    let state_digest = Digest::of(state);
    let signature = key.map(|key| {
        let mut sig = Vec::with_capacity(128);
        push_hex(&mut sig, &key.sign_snapshot(&head, &state_digest));
        format!(
            ",\"key\":\"{}\",\"sig\":\"{}\"",
            key.public_key(),
            String::from_utf8_lossy(&sig)
        )
    });
    let mut data = format!(
        "{{\"v\":1,\"seq\":{},\"digest\":\"{}\",\"state\":\"{}\"{}}}\n",
        head.seq,
        head.digest,
        state_digest,
        signature.unwrap_or_default()
    )
    .into_bytes();
    data.extend_from_slice(state);
    data
}

/// Parses what [`encode`] writes and checks the state against its digest, and the
/// signature: required by a key in `trust` when keys are trusted, else checked if present.
pub(crate) fn parse<'a>(data: &'a [u8], trust: &Trust) -> Option<(Head, &'a [u8])> {
    let end = data.iter().take(512).position(|&b| b == b'\n')?;
    let mut c = Cursor::new(&data[..end]);
    c.literal(b"{\"v\":1,\"seq\":", "").ok()?;
    let seq = c.number("").ok()?;
    c.literal(b",\"digest\":\"", "").ok()?;
    let digest = Digest::from_bytes(parse_hex32(c.string("").ok()?)?);
    c.literal(b",\"state\":\"", "").ok()?;
    let state_digest = Digest::from_bytes(parse_hex32(c.string("").ok()?)?);
    let signature = if c.literal(b",\"key\":\"", "").is_ok() {
        let key = PublicKey::from_bytes(parse_hex32(c.string("").ok()?)?);
        c.literal(b",\"sig\":\"", "").ok()?;
        Some((key, parse_signature(c.string("").ok()?)?))
    } else {
        None
    };
    c.literal(b"}", "").ok()?;
    let state = &data[end + 1..];
    let head = Head { seq, digest };
    let signed = match signature {
        Some((key, sig)) => trust.trusts(&key) && key.verifies_snapshot(&head, &state_digest, &sig),
        None => !trust.required(),
    };
    (c.rest().is_empty() && Digest::of(state) == state_digest && signed).then_some((head, state))
}
