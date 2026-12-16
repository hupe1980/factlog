//! Selective disclosure over journal records or arbitrary leaves using [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162#section-2).
//!
//! Every checkpoint carries two log signatures under its origin: Ed25519 and ML-DSA-44
//! ([C2SP tlog-cosignature](https://c2sp.org/tlog-cosignature)). Verifiers pin keys as
//! [`Vkey`]s obtained independently; every pinned key must sign. Pin the ML-DSA-44 vkey and
//! drop the Ed25519 one as soon as your tools verify ML-DSA-44: a verifier that still
//! accepts Ed25519 alone is only as strong as Ed25519. Retain checkpoints to check growth.
//!
//! A journal record's leaf commits to its fields, so [`Checkpoint::verify_proof`] on a
//! changed copy names the changed fields ([`Error::Altered`]).
//!
//! ```
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use factlog::{Fact, Journal, SigningKey};
//! use factlog::transparency::{self, Checkpoint, Publisher, Vkey};
//! let dir = tempfile::tempdir()?;
//! let mut journal = Journal::create(dir.path().join("journal"))?;
//! journal.append(Fact::json("payment", &serde_json::json!({"amount": 1250}))?)?;
//! let key = SigningKey::generate()?;
//! let mut publisher = Publisher::create(dir.path().join("state"), "log.example", key)?;
//! let [ml_dsa, _ed25519] = publisher.vkeys(); // publish; verifiers pin the first
//! let note = journal.checkpoint(&mut publisher)?;
//! let proof = journal.tlog_proof(1, &note)?;
//! let line = journal.record(1)?.into_line()?;
//!
//! let pinned: Vkey = ml_dsa.to_string().parse()?;
//! let trusted = Checkpoint::verify(note.as_str(), &[pinned])?;
//! trusted.verify_proof(1, &line, &proof)?;
//! let copy = String::from_utf8(line)?.replace("1250", "125");
//! match trusted.verify_proof(1, copy.as_bytes(), &proof) {
//!     Err(transparency::Error::Altered { fields, .. }) => assert_eq!(fields, ["/json/amount"]),
//!     other => panic!("{other:?}"),
//! }
//! # Ok(()) }
//! ```
//!
//! # External logs
//!
//! Validate and persist each entry before publishing. Append the exact bytes
//! once per leaf. The first leaf has sequence 1, encoded as index 0 on the wire.
//!
//! ```
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use factlog::{SigningKey, transparency::{Checkpoint, Publisher, Tree, proof_note}};
//!
//! let dir = tempfile::tempdir()?;
//! let key = SigningKey::generate()?;
//! let mut publisher = Publisher::create(dir.path().join("state"), "log.example", key)?;
//! let pinned = publisher.vkeys();
//! let mut tree = Tree::default();
//! let bytes = b"{\"event\":1}\n";
//! tree.append(bytes);
//! tree.append(b"\x00\xff");
//! let head = publisher.checkpoint(&tree)?;
//! let proof = tree.tlog_proof(1, &head)?;
//!
//! // The recipient gets the vkeys and expected position independently.
//! let trusted = Checkpoint::verify(proof_note(&proof)?, &pinned)?;
//! trusted.verify_leaf_proof(1, bytes, &proof)?;
//! let path = tree.inclusion_proof(1, head.size())?;
//! trusted.verify_leaf(1, bytes, &path)?;
//! # Ok(()) }
//! ```
//!
//! For a witness quorum, authenticate the cosigned note with
//! [`Checkpoint::verify_witnessed`] before verifying inclusion.

mod fields;
mod note;
mod proof;
mod publisher;
mod tree;
mod vkey;

use crate::Journal;
pub use fields::MAX_JSON_MEMBERS;
pub(crate) use fields::record_leaf;
pub use note::{Checkpoint, MAX_NOTE_BYTES};
pub use proof::{MAX_PROOF_BYTES, proof_note};
pub use publisher::Publisher;
pub use tree::{ConsistencyProof, InclusionProof, Tree};
pub use vkey::{Algorithm, Vkey, log_vkeys};

/// A malformed proof, invalid checkpoint or unavailable journal.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Input or trust policy failed validation.
    Invalid(&'static str),
    /// A record copy differs from the logged record: the JSON Pointers of the fields it
    /// changed or added, and how many logged fields it lacks.
    Altered {
        /// Changed or added fields of the copy, in its order (`/time`, `/json/amount`).
        fields: Vec<String>,
        /// Logged fields the copy does not have.
        missing: usize,
    },
    /// Reopen the publisher after an uncertain storage outcome.
    PublicationUncertain,
    /// Journal or publisher storage failed.
    Journal(crate::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PublicationUncertain => {
                f.write_str("checkpoint write failed, reopen the publisher")
            }
            Self::Invalid(reason) => f.write_str(reason),
            Self::Altered { fields, missing } => {
                f.write_str("record differs from the logged one")?;
                if !fields.is_empty() {
                    write!(f, " at {}", fields.join(", "))?;
                }
                match missing {
                    0 => Ok(()),
                    1 => f.write_str("; 1 logged field missing"),
                    n => write!(f, "; {n} logged fields missing"),
                }
            }
            Self::Journal(error) => error.fmt(f),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Journal(err) => Some(err),
            Self::Invalid(_) | Self::Altered { .. } | Self::PublicationUncertain => None,
        }
    }
}
impl From<crate::Error> for Error {
    fn from(error: crate::Error) -> Self {
        Self::Journal(error)
    }
}
impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Journal(error.into())
    }
}

/// Outcome of a transparency operation.
pub type Result<T> = std::result::Result<T, Error>;

impl Tree {
    pub(crate) fn append_batch(&mut self, bytes: &[u8]) {
        let mut start = 0;
        for end in memchr::memchr_iter(b'\n', bytes) {
            self.push(record_leaf(&bytes[start..=end]));
            start = end + 1;
        }
        debug_assert_eq!(start, bytes.len());
    }
}

impl Checkpoint {
    /// Restore a proof index exported by [`Tree::write_index`]. Reads at most
    /// one byte past the authenticated length and checks the root before use.
    /// Memory use is proportional to the checkpoint size.
    ///
    /// # Errors
    /// Rejects unreadable, incomplete, extended or inconsistent indexes.
    pub fn read_index(&self, reader: impl std::io::Read) -> std::io::Result<Tree> {
        use std::io::ErrorKind;
        let invalid =
            || std::io::Error::new(ErrorKind::InvalidData, "index does not match checkpoint");
        let length = self.size().checked_mul(32).ok_or_else(invalid)?;
        let tree = Tree::read_index(reader.take(length + 1))?;
        if tree.size() != self.size() || tree.root(self.size()).ok() != Some(self.root()) {
            return Err(invalid());
        }
        Ok(tree)
    }

    /// Verify exact leaf bytes at a one-based position in this checkpoint.
    /// No framing or record validation is applied. Use [`Self::verify_record`]
    /// to also check a journal record and its embedded sequence.
    ///
    /// # Errors
    /// Rejects invalid positions, malformed paths and mismatched leaves.
    pub fn verify_leaf(&self, seq: u64, bytes: &[u8], proof: &InclusionProof) -> Result<()> {
        proof.verify(bytes, seq, self.size(), self.root())
    }

    /// Verify the exact version 1 line including LF and its one-based position.
    /// This does not verify surrounding chain links or delivery state. Use
    /// [`Self::verify_proof`] to learn which fields a different copy changed.
    ///
    /// # Errors
    /// Rejects malformed records, wrong positions and mismatched proofs.
    pub fn verify_record(&self, seq: u64, line: &[u8], proof: &InclusionProof) -> Result<()> {
        proof::check_line(line)?;
        if !crate::record::parse(&line[..line.len() - 1]).is_ok_and(|record| record.seq == seq) {
            return Err(Error::Invalid("invalid record or sequence"));
        }
        proof.verify_hash(record_leaf(line), seq, self.size(), self.root())
    }

    /// Check that this authenticated checkpoint extends an earlier one.
    ///
    /// # Errors
    /// Rejects different origins, forks and invalid paths.
    pub fn verify_extension(&self, old: &Self, proof: &ConsistencyProof) -> Result<()> {
        if old.origin() != self.origin() {
            return Err(Error::Invalid("different checkpoint origins"));
        }
        proof.verify(old.size(), self.size(), old.root(), self.root())
    }
}

macro_rules! journal_tree {
    ($journal:ty) => {
        impl $journal {
            /// The tree of all accepted lines, including signatures and outcomes.
            #[must_use]
            pub fn tree(&self) -> &Tree {
                &self.tree
            }

            /// Prove membership at a historical size.
            ///
            /// # Errors
            /// Rejects positions outside the accepted prefix.
            pub fn inclusion_proof(&self, seq: u64, size: u64) -> Result<InclusionProof> {
                self.tree.inclusion_proof(seq, size)
            }

            /// Prove growth between two accepted sizes.
            ///
            /// # Errors
            /// Rejects decreasing or unavailable sizes.
            pub fn consistency_proof(&self, old: u64, new: u64) -> Result<ConsistencyProof> {
                self.tree.consistency_proof(old, new)
            }

            /// Persist a signed checkpoint of the accepted head before returning it.
            ///
            /// # Errors
            /// Refuses a rollback, divergent prefix or failed publication.
            pub fn checkpoint(&self, publisher: &mut Publisher) -> Result<Checkpoint> {
                publisher.checkpoint(&self.tree)
            }
        }
    };
}
journal_tree!(Journal);
#[cfg(feature = "object-store")]
journal_tree!(crate::object::ObjectJournal);

impl Journal {
    /// A C2SP detached proof of record `seq` at `checkpoint`, carrying the record's field
    /// list so a verifier can name what a different copy changed.
    ///
    /// Share it as you share the record: a field with few possible values can be guessed
    /// from its digest. [`Tree::tlog_proof`] on [`Self::tree`] gives a proof without the list.
    ///
    /// # Errors
    /// Rejects positions outside the checkpoint and checkpoints of another history.
    pub fn tlog_proof(&self, seq: u64, checkpoint: &Checkpoint) -> Result<String> {
        let line = self.record(seq)?.into_line()?;
        self.tree.record_proof(seq, checkpoint, &line)
    }
}

#[cfg(feature = "object-store")]
impl crate::object::ObjectJournal {
    /// A detached proof of record `seq` with its field list. See [`Journal::tlog_proof`].
    ///
    /// # Errors
    /// Rejects positions outside the checkpoint, checkpoints of another history and
    /// failed reads.
    pub async fn tlog_proof(&self, seq: u64, checkpoint: &Checkpoint) -> Result<String> {
        let line = self.record(seq).await?.into_line()?;
        self.tree.record_proof(seq, checkpoint, &line)
    }
}

#[cfg(feature = "raft")]
impl crate::raft::RaftJournal {
    /// Sign this node's committed, applied prefix. A follower can lag the leader.
    ///
    /// # Errors
    /// Refuses unavailable state, rollback, divergence or failed publication.
    pub fn checkpoint(&self, publisher: &mut Publisher) -> Result<Checkpoint> {
        let candidate = self.applied_tree(|tree| publisher.candidate(tree))?;
        publisher.publish(candidate)
    }

    /// A detached proof of record `seq`, with its field list, at an authenticated,
    /// locally applied checkpoint. See [`Journal::tlog_proof`].
    ///
    /// # Errors
    /// Rejects unavailable state, incompatible roots and invalid positions.
    pub fn tlog_proof(&self, seq: u64, checkpoint: &Checkpoint) -> Result<String> {
        let line = self.record(seq)?.into_line()?;
        self.applied_tree(|tree| tree.record_proof(seq, checkpoint, &line))
    }

    /// Prove membership in an applied prefix.
    ///
    /// # Errors
    /// Rejects unavailable state and out-of-range positions.
    pub fn inclusion_proof(&self, seq: u64, size: u64) -> Result<InclusionProof> {
        self.applied_tree(|tree| tree.inclusion_proof(seq, size))
    }

    /// Prove growth between two applied prefixes.
    ///
    /// # Errors
    /// Rejects unavailable state and invalid sizes.
    pub fn consistency_proof(&self, old: u64, new: u64) -> Result<ConsistencyProof> {
        self.applied_tree(|tree| tree.consistency_proof(old, new))
    }
}
