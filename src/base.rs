//! The base: the first line of a pruned journal, which stands for the records dropped.
//!
//! A `factlog.pruned` record further on commits to its digest, so whoever trusts a later
//! head or signature trusts the base.

use std::io::Read;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use sha2::{Digest as _, Sha256};

use crate::{
    Digest, Error, Head, MAX_BODY_BYTES, MAX_LINE_BYTES, Owed, Reason,
    digest::parse_hex32,
    fields, journal,
    ledger::Ledger,
    record::{Cursor, valid_destination, valid_kind},
    verify::Chain,
};

/// The kind of the record that confirms a base.
pub(crate) const PRUNED: &str = "factlog.pruned";
/// What tells a base from a record.
pub(crate) const PREFIX: &[u8] = b"{\"v\":1,\"base\":";

/// Everything a reader needs from the dropped records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Base {
    /// The last dropped record.
    pub head: Head,
    /// Its term.
    pub term: u64,
    /// The roots of the complete subtrees up to it, largest first.
    pub tree: Vec<Digest>,
    /// The deliveries owed there, oldest first; records kept settle them.
    pub owed: Vec<Owed>,
    /// The caller's state there.
    pub state: Vec<u8>,
}

/// The number of complete subtrees in a tree of `size` leaves.
fn subtrees(size: u64) -> usize {
    size.count_ones() as usize
}

impl Base {
    /// Where the chain goes on.
    pub(crate) fn chain(&self) -> Chain {
        Chain {
            head: self.head,
            term: self.term,
        }
    }

    /// The canonical line, including `\n`.
    pub(crate) fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.state.len() > MAX_BODY_BYTES {
            return Err(Error::TooLarge {
                size: self.state.len(),
                limit: MAX_BODY_BYTES,
            });
        }
        let mut line = PREFIX.to_vec();
        line.extend_from_slice(
            format!(
                "{},\"digest\":\"{}\",\"term\":{},\"tree\":[",
                self.head.seq, self.head.digest, self.term
            )
            .as_bytes(),
        );
        for (i, root) in self.tree.iter().enumerate() {
            let comma = if i == 0 { "" } else { "," };
            line.extend_from_slice(format!("{comma}\"{root}\"").as_bytes());
        }
        line.extend_from_slice(b"],\"owed\":[");
        for (i, owed) in self.owed.iter().enumerate() {
            let comma = if i == 0 { "" } else { "," };
            line.extend_from_slice(
                format!(
                    "{comma}{{\"seq\":{},\"to\":\"{}\",\"kind\":\"{}\",\"id\":\"{}\"}}",
                    owed.seq(),
                    owed.to(),
                    owed.kind(),
                    owed.id()
                )
                .as_bytes(),
            );
        }
        line.extend_from_slice(b"],\"state\":\"");
        line.extend_from_slice(BASE64.encode(&self.state).as_bytes());
        line.extend_from_slice(b"\"}\n");
        if line.len() > MAX_LINE_BYTES {
            return Err(Error::TooLarge {
                size: line.len(),
                limit: MAX_LINE_BYTES,
            });
        }
        Ok(line)
    }

    /// Parses exactly what [`encode`](Self::encode) writes, `\n` included.
    pub(crate) fn parse(line: &[u8]) -> Result<Base, Reason> {
        const BAD: Reason = Reason::Base;
        let mut c = Cursor::new(line);
        let hex = |c: &mut Cursor<'_>| {
            parse_hex32(c.string("")?)
                .map(Digest::from_bytes)
                .ok_or(BAD)
        };
        let parsed = (|| {
            c.literal(PREFIX, "")?;
            let seq = c.number("")?;
            c.literal(b",\"digest\":\"", "")?;
            let digest = hex(&mut c)?;
            c.literal(b",\"term\":", "")?;
            let term = c.number("")?;
            if seq == 0 || term == 0 {
                return Err(BAD);
            }
            c.literal(b",\"tree\":[", "")?;
            let mut tree = Vec::with_capacity(subtrees(seq));
            for i in 0..subtrees(seq) {
                c.literal(if i == 0 { b"\"" } else { b",\"" }, "")?;
                tree.push(hex(&mut c)?);
            }
            c.literal(b"],\"owed\":[", "")?;
            let mut owed: Vec<Owed> = Vec::new();
            while c.rest().first() != Some(&b']') {
                c.literal(
                    if owed.is_empty() {
                        b"{\"seq\":"
                    } else {
                        b",{\"seq\":"
                    },
                    "",
                )?;
                let at = c.number("")?;
                c.literal(b",\"to\":\"", "")?;
                let to = c.string("")?;
                c.literal(b",\"kind\":\"", "")?;
                let kind = c.string("")?;
                c.literal(b",\"id\":\"", "")?;
                let id = hex(&mut c)?;
                c.literal(b"}", "")?;
                let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
                if at == 0 || at > seq || !valid_destination(to) || !valid_kind(kind) {
                    return Err(BAD);
                }
                let next = Owed::new(at, text(to), text(kind), id);
                if owed
                    .last()
                    .is_some_and(|last| (last.seq(), last.to()) >= (next.seq(), next.to()))
                {
                    return Err(BAD);
                }
                owed.push(next);
            }
            c.literal(b"],\"state\":\"", "")?;
            let state = BASE64.decode(c.string("")?).map_err(|_| BAD)?;
            c.literal(b"}\n", "")?;
            if !c.rest().is_empty() || state.len() > MAX_BODY_BYTES {
                return Err(BAD);
            }
            Ok(Base {
                head: Head { seq, digest },
                term,
                tree,
                owed,
                state,
            })
        })();
        parsed.map_err(|_| BAD)
    }
}

/// The body of the record that confirms a base with this digest.
pub(crate) fn pruned_body(seq: u64, base: &Digest) -> String {
    format!("{{\"seq\":{seq},\"base\":\"{base}\"}}")
}

/// What a `factlog.pruned` record at `at` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cut {
    /// The last dropped record.
    pub seq: u64,
    /// The digest of the base line.
    pub base: Digest,
    /// The record that says so, and its term.
    pub at: u64,
    pub term: u64,
}

/// Parses the body of a `factlog.pruned` record at `at` with `term`; it can only drop records before it.
pub(crate) fn parse_pruned(body: &[u8], at: u64, term: u64) -> Option<Cut> {
    let mut c = Cursor::new(body);
    c.literal(b"{\"seq\":", "").ok()?;
    let seq = c.number("").ok()?;
    c.literal(b",\"base\":\"", "").ok()?;
    let base = Digest::from_bytes(parse_hex32(c.string("").ok()?)?);
    c.literal(b"}", "").ok()?;
    (c.rest().is_empty() && seq > 0 && seq < at).then_some(Cut {
        seq,
        base,
        at,
        term,
    })
}

/// The hash of a tree node over its two children (RFC 9162).
pub(crate) fn node(left: Digest, right: Digest) -> Digest {
    Digest::from_bytes(
        Sha256::new()
            .chain_update([1])
            .chain_update(left.as_bytes())
            .chain_update(right.as_bytes())
            .finalize()
            .into(),
    )
}

/// The roots of the complete subtrees of a growing tree, largest first.
#[derive(Debug, Clone, Default)]
pub(crate) struct Frontier {
    size: u64,
    pub roots: Vec<Digest>,
}

impl Frontier {
    pub(crate) fn push(&mut self, mut hash: Digest) {
        for _ in 0..self.size.trailing_ones() {
            if let Some(left) = self.roots.pop() {
                hash = node(left, hash);
            }
        }
        self.roots.push(hash);
        self.size += 1;
    }
}

/// Whether pruning up to `seq` drops anything, or why it must not. `cut` is the last prune
/// the journal records and `kept` the sequences it holds. Every replica decides the same.
pub(crate) fn prunable(
    seq: u64,
    cut: Option<Cut>,
    pruned: Head,
    head: Head,
    ledger: &Ledger,
) -> Result<bool, Error> {
    let last = cut.map_or(0, |cut| cut.seq);
    if seq < last {
        return Err(Error::Pruned { seq: last });
    }
    if seq > head.seq {
        return Err(Error::OutOfRange {
            seq,
            head: head.seq,
        });
    }
    match ledger.oldest() {
        Some(owing) if owing <= seq => Err(Error::Owing { seq: owing }),
        _ => Ok(seq > pruned.seq),
    }
}

/// Folds the records to drop into the base that stands for them.
pub(crate) struct Fold {
    chain: Chain,
    ledger: Ledger,
    tree: Frontier,
}

impl Fold {
    /// Goes on from the journal's own base, if it has one.
    pub(crate) fn new(base: Option<&Base>) -> Self {
        match base {
            Some(base) => Self {
                chain: base.chain(),
                ledger: Ledger::from_owed(&base.owed),
                tree: Frontier {
                    size: base.head.seq,
                    roots: base.tree.clone(),
                },
            },
            None => Self {
                chain: Chain::EMPTY,
                ledger: Ledger::default(),
                tree: Frontier::default(),
            },
        }
    }

    /// Takes the record `cursor` reads next.
    pub(crate) fn add<R: Read>(
        &mut self,
        cursor: &mut journal::Cursor<R>,
        end: Head,
        tag: impl FnOnce(u64) -> Option<[u8; 8]>,
    ) -> Result<(), Error> {
        let tree = &mut self.tree;
        let (parsed, digest) =
            cursor.read(end, tag, |line| tree.push(fields::record_leaf(line)))?;
        self.chain = cursor.chain();
        if parsed.kind == crate::keys::SIGNED || parsed.kind == PRUNED {
            return Ok(());
        }
        let seq = parsed.seq;
        self.ledger
            .apply(&parsed, &digest)
            .map_err(|reason| Error::Broken { seq, reason })
    }

    pub(crate) fn finish(self, state: &[u8]) -> Base {
        Base {
            head: self.chain.head,
            term: self.chain.term,
            tree: self.tree.roots,
            owed: self.ledger.into_owed(),
            state: state.to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Base {
        let mut tree = Frontier::default();
        for i in 0..7u8 {
            tree.push(Digest::of(&[i]));
        }
        Base {
            head: Head {
                seq: 7,
                digest: Digest::of(b"seven"),
            },
            term: 3,
            tree: tree.roots,
            owed: ["a", "b"]
                .map(|to| Owed::new(5, to.into(), "k".into(), Digest::of(to.as_bytes())))
                .to_vec(),
            state: b"state".to_vec(),
        }
    }

    #[test]
    fn one_encoding() {
        let base = base();
        let line = base.encode().unwrap();
        assert_eq!(Base::parse(&line).unwrap(), base);
        for i in 0..line.len() {
            for change in [1u8, 0x20, 0x80] {
                let mut bad = line.clone();
                bad[i] ^= change;
                // A change either fails to parse or reads as another base.
                assert!(Base::parse(&bad).map_or(true, |other| other != base), "{i}");
            }
            assert!(Base::parse(&line[..i]).is_err());
        }
        let text = String::from_utf8(line).unwrap();
        for (from, to) in [
            ("\"term\":3", "\"term\":03"),
            ("\"term\":3", "\"term\":0"),
            ("\"base\":7", "\"base\":6"),
            ("\"to\":\"b\"", "\"to\":\"a\""),
            ("\"seq\":5,\"to\":\"b\"", "\"seq\":8,\"to\":\"b\""),
            ("\"seq\":5,\"to\":\"b\"", "\"seq\":4,\"to\":\"b\""),
            ("}\n", "} \n"),
            ("}\n", "}\n\n"),
        ] {
            assert!(text.contains(from));
            let bad = text.replacen(from, to, 1);
            assert_eq!(Base::parse(bad.as_bytes()), Err(Reason::Base), "{to}");
        }
    }

    #[test]
    fn a_state_above_the_limit_is_refused() {
        let mut base = base();
        base.state = vec![0; MAX_BODY_BYTES];
        assert!(Base::parse(&base.encode().unwrap()).is_ok());
        base.state.push(0);
        assert!(matches!(base.encode(), Err(Error::TooLarge { .. })));
    }
}
