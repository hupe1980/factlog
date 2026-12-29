//! Reading lines with a bound, and checking the chain line by line.

use std::io::{self, BufRead, BufReader, Read};

use crate::{
    Digest, Error, Head, MAX_LINE_BYTES, Owed, PublicKey, Reason, SigningKey,
    base::{self, Base, Cut, PRUNED},
    digest::parse_hex32,
    keys::{SIGNED, Signature, Signers, Trust},
    ledger::Ledger,
    record::{self, Cursor, Parsed},
};

/// What a bounded read found next.
pub(crate) enum Line<'a> {
    /// A whole line, including its `\n`.
    Complete(&'a [u8]),
    /// Bytes after the last `\n`: an append that never finished.
    Torn(u64),
    /// A line longer than [`MAX_LINE_BYTES`]; nothing past the limit was buffered.
    TooLong,
    End,
}

/// Reads lines without ever buffering more than [`MAX_LINE_BYTES`].
pub(crate) struct LineReader<R> {
    inner: BufReader<R>,
    line: Vec<u8>,
    /// Bytes consumed so far.
    pub offset: u64,
}

impl<R: Read> LineReader<R> {
    pub(crate) fn new(inner: R) -> Self {
        LineReader {
            inner: BufReader::with_capacity(1 << 16, inner),
            line: Vec::new(),
            offset: 0,
        }
    }

    pub(crate) fn next_line(&mut self) -> io::Result<Line<'_>> {
        self.line.clear();
        loop {
            let available = self.inner.fill_buf()?;
            if available.is_empty() {
                return Ok(if self.line.is_empty() {
                    Line::End
                } else {
                    Line::Torn(self.line.len() as u64)
                });
            }
            let (take, done) = match memchr::memchr(b'\n', available) {
                Some(i) => (i + 1, true),
                None => (available.len(), false),
            };
            if self.line.len() + take > MAX_LINE_BYTES {
                return Ok(Line::TooLong);
            }
            self.line.extend_from_slice(&available[..take]);
            self.inner.consume(take);
            self.offset += take as u64;
            if done {
                return Ok(Line::Complete(&self.line));
            }
        }
    }
}

/// The running end of a chain.
#[derive(Clone, Copy)]
pub(crate) struct Chain {
    pub head: Head,
    pub term: u64,
}

impl Chain {
    pub(crate) const EMPTY: Chain = Chain {
        head: Head::EMPTY,
        term: 0,
    };

    /// Checks that `line` (with its `\n`) is the next record and moves the end to it.
    pub(crate) fn accept(&mut self, line: &[u8]) -> Result<(Parsed, Digest), Error> {
        let seq = self.head.seq + 1;
        let broken = |reason| Error::Broken { seq, reason };
        let parsed = record::parse(&line[..line.len() - 1]).map_err(broken)?;
        if parsed.seq != seq {
            return Err(broken(Reason::Sequence { found: parsed.seq }));
        }
        if parsed.prev != self.head.digest {
            return Err(broken(Reason::Prev));
        }
        if parsed.term < self.term {
            return Err(broken(Reason::Term {
                found: parsed.term,
                previous: self.term,
            }));
        }
        let digest = Digest::of(line);
        self.head = Head { seq, digest };
        self.term = parsed.term;
        Ok((parsed, digest))
    }
}

/// What [`verify`] found in an intact journal.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Verified {
    /// The last record read: with trusted keys, the signed head.
    pub head: Head,
    /// That record's term (0 for an empty journal).
    pub term: u64,
    /// The last record its writer dropped by pruning: the journal starts after it.
    /// [`Head::EMPTY`] when it starts at the first record.
    pub pruned: Head,
    /// Bytes after the last complete line: an append that never finished. Ignored.
    pub dropped_bytes: u64,
    /// The deliveries still owed at the head, oldest first.
    pub owed: Vec<Owed>,
    /// The head after the last signature record ([`Head::EMPTY`] when none).
    pub signed_head: Head,
    /// Records after the last signature record: read without trusted keys, not read with
    /// them.
    pub unsigned: u64,
    /// The distinct keys that signed, in order of first signature. Without trusted keys a
    /// signature proves only that the records are as the key holder signed them; compare
    /// these keys with the ones you expect.
    pub signers: Vec<PublicKey>,
}

/// The state after the last signature record.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Seal {
    pub head: Head,
    pub term: u64,
}

/// Replays records: the chain, the owed deliveries and the signatures.
pub(crate) struct Replay {
    pub chain: Chain,
    pub ledger: Ledger,
    pub trust: Trust,
    pub seal: Option<Seal>,
    pub signers: Signers,
    /// The base of a pruned journal, and the digest of its line.
    pub base: Option<(Base, Digest)>,
    /// The last cut a record announced, and the last before the last signature.
    pub cut: Option<Cut>,
    sealed_cut: Option<Cut>,
    /// The record that confirmed the base.
    confirmed: Option<u64>,
    /// The term of the record that must confirm it, when that is known: writers that prune
    /// alike store the same base twice, and only one announces its own.
    pub announcer: Option<u64>,
}

impl Replay {
    pub(crate) fn new(trust: Trust) -> Replay {
        Replay {
            chain: Chain::EMPTY,
            ledger: Ledger::default(),
            trust,
            seal: None,
            signers: Signers::default(),
            base: None,
            cut: None,
            sealed_cut: None,
            confirmed: None,
            announcer: None,
        }
    }

    /// Starts at the base in `line` (with its `\n`), in place of the records it stands for.
    pub(crate) fn start_at(&mut self, line: &[u8]) -> Result<(), Error> {
        let base = Base::parse(line).map_err(|reason| Error::Broken { seq: 1, reason })?;
        self.chain = base.chain();
        self.ledger = Ledger::from_owed(&base.owed);
        self.base = Some((base, Digest::of(line)));
        Ok(())
    }

    /// Refuses a journal that starts at a base no accepted record confirms.
    pub(crate) fn check_base(&self) -> Result<(), Error> {
        match &self.base {
            Some((base, _)) if self.confirmed.is_none_or(|at| at > self.chain.head.seq) => {
                Err(Error::Broken {
                    seq: base.head.seq + 1,
                    reason: Reason::Unconfirmed,
                })
            }
            _ => Ok(()),
        }
    }

    /// The last dropped record; [`Head::EMPTY`] when none was.
    pub(crate) fn start(&self) -> Head {
        self.base
            .as_ref()
            .map_or(Head::EMPTY, |(base, _)| base.head)
    }

    /// Checks that `line` (with its `\n`) is the next record and applies it.
    pub(crate) fn accept(&mut self, line: &[u8]) -> Result<(Parsed, Digest), Error> {
        let before = self.chain.head;
        let (parsed, digest) = self.chain.accept(line)?;
        let broken = |reason| Error::Broken {
            seq: parsed.seq,
            reason,
        };
        if parsed.kind == SIGNED {
            let key = signature(&parsed, &before).map_err(broken)?;
            if !self.trust.trusts(&key) {
                return Err(broken(Reason::Untrusted));
            }
            self.signers.add(key);
            self.seal = Some(Seal {
                head: self.chain.head,
                term: self.chain.term,
            });
            self.sealed_cut = self.cut;
            self.ledger.checkpoint();
        } else if parsed.kind == PRUNED {
            let cut = parsed
                .json
                .then(|| base::parse_pruned(&parsed.body, parsed.seq, parsed.term))
                .flatten()
                .ok_or(broken(Reason::Reserved))?;
            if self
                .base
                .as_ref()
                .is_some_and(|(base, digest)| (base.head.seq, *digest) == (cut.seq, cut.base))
                && self.announcer.is_none_or(|term| term == cut.term)
            {
                self.confirmed.get_or_insert(cut.at);
            }
            self.cut = Some(cut);
        } else {
            self.ledger.apply(&parsed, &digest).map_err(broken)?;
        }
        Ok((parsed, digest))
    }

    /// What [`reset`](Self::reset) returns to: everything but the base.
    #[cfg(feature = "object-store")]
    pub(crate) fn mark(&self) -> Mark {
        Mark(Replay {
            chain: self.chain,
            ledger: self.ledger.clone(),
            trust: self.trust.clone(),
            seal: self.seal,
            signers: self.signers.clone(),
            base: None,
            cut: self.cut,
            sealed_cut: self.sealed_cut,
            confirmed: self.confirmed,
            announcer: self.announcer,
        })
    }

    /// Undoes the records accepted since `mark`.
    #[cfg(feature = "object-store")]
    pub(crate) fn reset(&mut self, mark: Mark) {
        let base = self.base.take();
        *self = Replay { base, ..mark.0 };
    }

    /// Goes on over records this writer just wrote: `cut` is the prune they announce, and
    /// `key` signed them.
    #[cfg(feature = "object-store")]
    pub(crate) fn wrote(
        &mut self,
        end: Chain,
        effects: Vec<crate::ledger::Effect>,
        cut: Option<Cut>,
        key: Option<PublicKey>,
    ) {
        self.chain = end;
        self.ledger.commit(effects);
        self.cut = cut.or(self.cut);
        if let Some(key) = key {
            self.signers.add(key);
            self.seal = Some(Seal {
                head: end.head,
                term: end.term,
            });
            self.sealed_cut = self.cut;
            self.ledger.checkpoint();
        }
    }

    /// Starts at `base` from now on, which the last cut announced.
    #[cfg(feature = "object-store")]
    pub(crate) fn rebase(&mut self, base: Base) {
        if let Some(cut) = self.cut {
            self.base = Some((base, cut.base));
            self.confirmed = Some(cut.at);
        }
    }

    /// The head after the last signature record.
    pub(crate) fn signed_head(&self) -> Head {
        self.seal.map_or(Head::EMPTY, |seal| seal.head)
    }

    /// Ends the journal at the last signature record and rolls the owed deliveries back
    /// to it.
    pub(crate) fn cut(&mut self) -> Seal {
        self.ledger.rollback();
        self.cut = self.sealed_cut;
        let seal = self.seal.unwrap_or(Seal {
            head: self.start(),
            term: self.base.as_ref().map_or(0, |(base, _)| base.term),
        });
        self.chain = Chain {
            head: seal.head,
            term: seal.term,
        };
        seal
    }

    pub(crate) fn unsigned(&self) -> u64 {
        self.chain.head.seq - self.signed_head().seq.max(self.start().seq)
    }

    fn verified(self, dropped_bytes: u64, unsigned: u64) -> Verified {
        let signed_head = self.signed_head();
        Verified {
            head: self.chain.head,
            term: self.chain.term,
            pruned: self.start(),
            dropped_bytes,
            owed: self.ledger.into_owed(),
            signed_head,
            unsigned,
            signers: self.signers.into_keys(),
        }
    }
}

/// A point a replay can go back to.
#[cfg(feature = "object-store")]
pub(crate) struct Mark(Replay);

/// The key a signature record names, if its signature over `before` verifies strictly.
fn signature(record: &Parsed, before: &Head) -> Result<PublicKey, Reason> {
    let body = if record.json {
        &record.body[..]
    } else {
        return Err(Reason::Reserved);
    };
    let mut c = Cursor::new(body);
    let parsed = (|| {
        c.literal(b"{\"key\":\"", "").ok()?;
        let key = parse_hex32(c.string("").ok()?)?;
        c.literal(b",\"sig\":\"", "").ok()?;
        let sig = Signature::parse(c.string("").ok()?)?;
        c.literal(b"}", "").ok()?;
        c.rest()
            .is_empty()
            .then_some((PublicKey::from_bytes(key), sig))
    })();
    let (key, sig) = parsed.ok_or(Reason::Reserved)?;
    if key.verifies_head(before, &sig) {
        Ok(key)
    } else {
        Err(Reason::Signature)
    }
}

/// The body of a signature record by `key` over `head`.
pub(crate) fn signature_body(key: &SigningKey, head: &Head) -> String {
    format!(
        "{{\"key\":\"{}\",\"sig\":\"{}\"}}",
        key.public_key(),
        key.sign_head(head)
    )
}

/// What a scan came across.
pub(crate) enum Found<'a> {
    /// The base of a pruned journal, before any record.
    #[cfg_attr(not(feature = "transparency"), allow(dead_code))]
    Base(&'a Base),
    Record {
        offset: u64,
        seq: u64,
        digest: Digest,
        #[cfg_attr(not(feature = "transparency"), allow(dead_code))]
        line: &'a [u8],
    },
}

/// Scans a journal, calling `each` with everything in it. With `until`, it ends at that
/// record and what follows, damaged or not, is not read.
/// Returns the uncut replay, complete byte length and dropped tail length.
pub(crate) fn scan<R: Read>(
    reader: R,
    trust: Trust,
    until: Option<u64>,
    mut each: impl FnMut(Found<'_>),
) -> Result<(Replay, u64, u64), Error> {
    let mut lines = LineReader::new(reader);
    let mut replay = Replay::new(trust);
    loop {
        let start = lines.offset;
        if until.is_some_and(|seq| replay.chain.head.seq >= seq) {
            return Ok((replay, start, 0));
        }
        match lines.next_line()? {
            Line::Complete(line) if start == 0 && line.starts_with(base::PREFIX) => {
                replay.start_at(line)?;
                if let Some((base, _)) = &replay.base {
                    each(Found::Base(base));
                }
            }
            Line::Complete(line) => {
                let (parsed, digest) = replay.accept(line)?;
                each(Found::Record {
                    offset: start,
                    seq: parsed.seq,
                    digest,
                    line,
                });
            }
            Line::TooLong => {
                return Err(Error::Broken {
                    seq: replay.chain.head.seq + 1,
                    reason: Reason::TooLong,
                });
            }
            Line::Torn(dropped) => return Ok((replay, start, dropped)),
            Line::End => return Ok((replay, start, 0)),
        }
    }
}

/// Verifies a journal read from `reader`: a file, stdin, a download.
///
/// Every line is hashed as stored and checked against the next record's `prev`, and every
/// signature record against the key it names. An incomplete last line (an append that
/// never finished) is ignored and counted.
///
/// ```
/// # fn main() -> Result<(), factlog::Error> {
/// # let dir = tempfile::tempdir()?;
/// # let mut journal = factlog::Journal::create(dir.path())?;
/// # journal.append(factlog::Fact::new("k", b"x".to_vec()))?;
/// let file = std::fs::File::open(dir.path().join("journal.jsonl"))?;
/// let verified = factlog::verify(file)?;
/// assert_eq!(verified.head, journal.head());
/// # Ok(()) }
/// ```
///
/// # Errors
///
/// [`Error::Broken`] naming the first broken record, or [`Error::Io`].
pub fn verify(reader: impl Read) -> Result<Verified, Error> {
    Verifier::new().verify(reader)
}

/// Verification with conditions: a published head to hold, keys to trust.
///
/// ```
/// # fn main() -> Result<(), factlog::Error> {
/// # let dir = tempfile::tempdir()?;
/// use factlog::{Fact, Journal, SigningKey, Verifier};
///
/// let key = SigningKey::generate()?;
/// let public = key.public_key();
/// let mut journal = Journal::options().create(true).sign_with(key).open(dir.path())?;
/// let published = journal.append(Fact::new("k", b"x".to_vec()))?;
///
/// let file = std::fs::File::open(dir.path().join("journal.jsonl"))?;
/// let verified = Verifier::new().trust(public).head(published).verify(file)?;
/// assert_eq!(verified.signed_head, published);
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Default)]
#[must_use]
pub struct Verifier {
    require_signature: bool,
    strict: bool,
    head: Option<Head>,
    exact: bool,
    trust: Vec<PublicKey>,
}

impl Verifier {
    /// No conditions: the same as [`verify`].
    pub fn new() -> Verifier {
        Verifier::default()
    }

    /// The journal must still hold this head, published earlier: not truncated, not forked.
    pub fn head(mut self, head: Head) -> Verifier {
        self.exact = false;
        self.head = Some(head);
        self
    }

    /// Require complete input ending at `head`. Implies [strict verification](Self::strict).
    /// A valid extension returns [`Error::Extended`]. The last call to
    /// [`head`](Self::head) or `exact_head` selects the anchor policy.
    pub fn exact_head(mut self, head: Head) -> Self {
        self.exact = true;
        self.head = Some(head);
        self
    }

    /// Trust signatures by `key`; call once per key. The journal then ends at the last
    /// trusted signature: records after it are counted in [`Verified::unsigned`] and not
    /// read, and a signature by any other key is [`Error::Broken`].
    pub fn trust(mut self, key: PublicKey) -> Verifier {
        self.trust.push(key);
        self
    }

    /// Require at least one valid signature. Also use [`trust`](Self::trust) to
    /// restrict which public keys may sign the journal.
    pub fn require_signature(mut self) -> Self {
        self.require_signature = true;
        self
    }

    /// Reject unfinished lines and, with trusted keys, records beyond the signed
    /// prefix. Use [`require_signature`](Self::require_signature) to reject empty input.
    pub fn strict(mut self) -> Self {
        self.strict = true;
        self
    }

    /// Verifies the journal read from `reader`.
    ///
    /// # Errors
    ///
    /// [`Error::MissingSignature`] or [`Error::Incomplete`] if a requested policy fails.
    /// As [`verify`], plus [`Error::Truncated`], [`Error::Forked`] or [`Error::Extended`]
    /// against the head, or [`Error::Pruned`] for a head before the first record kept.
    pub fn verify(&self, reader: impl Read) -> Result<Verified, Error> {
        let mut at = None;
        let wanted = self.head.map(|h| h.seq);
        let (mut replay, _, dropped_bytes) = scan(
            reader,
            Trust(self.trust.clone()),
            None,
            |found| match found {
                Found::Record { seq, digest, .. } if Some(seq) == wanted => at = Some(digest),
                _ => {}
            },
        )?;
        let unsigned = replay.unsigned();
        if self.require_signature && replay.signed_head() == Head::EMPTY {
            return Err(Error::MissingSignature {
                unsigned,
                dropped_bytes,
            });
        }
        if (self.strict || self.exact)
            && (dropped_bytes != 0 || (!self.trust.is_empty() && unsigned != 0))
        {
            return Err(Error::Incomplete {
                unsigned,
                dropped_bytes,
            });
        }
        if !self.trust.is_empty() {
            replay.cut();
        }
        replay.check_base()?;
        let journal = replay.chain.head;
        if let Some(head) = &self.head {
            let pruned = replay.start();
            if (1..pruned.seq).contains(&head.seq) {
                return Err(Error::Pruned { seq: pruned.seq });
            }
            let found = if head.seq == 0 {
                Some(Digest::ZERO)
            } else if head.seq == pruned.seq {
                Some(pruned.digest)
            } else if head.seq <= journal.seq {
                at
            } else {
                None
            };
            match found {
                None => {
                    return Err(Error::Truncated {
                        published: *head,
                        journal,
                    });
                }
                Some(digest) if digest != head.digest => {
                    return Err(Error::Forked {
                        seq: head.seq,
                        published: head.digest,
                        journal: digest,
                    });
                }
                Some(_) if self.exact && journal.seq > head.seq => {
                    return Err(Error::Extended {
                        expected: *head,
                        journal,
                    });
                }
                Some(_) => {}
            }
        }
        Ok(replay.verified(dropped_bytes, unsigned))
    }
}

/// Verifies the lines of one segment onto `replay`, calling `each` with the offset and
/// digest of every record.
///
/// A segment is written in one piece, so it must end with a complete line.
#[cfg_attr(not(feature = "object-store"), allow(dead_code))]
pub(crate) fn segment(
    bytes: &[u8],
    replay: &mut Replay,
    mut each: impl FnMut(u64, Digest),
) -> Result<(), Error> {
    let mut offset = 0;
    for line in bytes.split_inclusive(|&b| b == b'\n') {
        let seq = replay.chain.head.seq + 1;
        if line.len() > MAX_LINE_BYTES {
            return Err(Error::Broken {
                seq,
                reason: Reason::TooLong,
            });
        }
        if line.last() != Some(&b'\n') {
            return Err(Error::Broken {
                seq,
                reason: Reason::Malformed("a segment that ends with a complete line"),
            });
        }
        let (_, digest) = replay.accept(line)?;
        each(offset, digest);
        offset += line.len() as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::{Fact, record::encode};

    /// `n` signature records, each by key `key(i)`.
    fn signatures(n: u32, key: impl Fn(u32) -> SigningKey) -> Vec<u8> {
        let mut out = Vec::new();
        let mut head = Head::EMPTY;
        for i in 0..n {
            let start = out.len();
            let fact = Fact::signature(signature_body(&key(i), &head));
            encode(
                &mut out,
                head.seq + 1,
                1,
                "2026-12-01T00:00:00.000Z",
                &head.digest,
                &fact,
            );
            head = Head {
                seq: head.seq + 1,
                digest: Digest::of(&out[start..]),
            };
        }
        out
    }

    #[test]
    fn a_flood_of_signers_stays_linear() {
        let n: u32 = 20_000;
        let keys: Vec<SigningKey> = (0..n)
            .map(|i| {
                let mut secret = [0u8; 32];
                secret[..4].copy_from_slice(&i.to_be_bytes());
                SigningKey::from_bytes(&secret)
            })
            .collect();
        let one = signatures(n, |_| keys[0].clone());
        let many = signatures(n, |i| keys[i as usize].clone());

        let start = Instant::now();
        assert_eq!(verify(&one[..]).unwrap().signers.len(), 1);
        let baseline = start.elapsed();
        let start = Instant::now();
        let signers = verify(&many[..]).unwrap().signers;
        let flood = start.elapsed();

        assert!(
            signers
                .into_iter()
                .eq(keys.iter().map(SigningKey::public_key))
        );
        assert!(
            flood <= baseline + std::time::Duration::from_secs(2),
            "{flood:?} against {baseline:?}"
        );
    }
}
