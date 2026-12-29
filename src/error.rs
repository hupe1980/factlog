//! Errors and the reasons a record is broken.

use std::{fmt, io, path::PathBuf};

use crate::{Digest, Head, SpoolRef};

/// Everything that can go wrong in factlog.
///
/// Errors that concern the chain ([`Broken`](Error::Broken),
/// [`Truncated`](Error::Truncated), [`Forked`](Error::Forked)) are what factlog exists to
/// report; [`Error::is_integrity`] tells them apart from operational errors.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// An I/O error, with the path it concerns when there is one.
    Io {
        /// The file or directory, when known.
        path: Option<PathBuf>,
        /// The underlying error.
        source: io::Error,
    },
    /// [`Journal::open`](crate::Journal::open) found no journal at this path.
    NotFound(PathBuf),
    /// [`Journal::create`](crate::Journal::create) found a journal at this path already.
    AlreadyExists(PathBuf),
    /// Another writer holds the journal in this directory.
    Locked(PathBuf),
    /// The journal was opened read-only.
    ReadOnly,
    /// The journal is signed: open it with a signing key (`sign_with`).
    SigningRequired,
    /// An earlier write failed in a way that leaves the file uncertain. Reopen the journal:
    /// the open verifies what reached the disk.
    Poisoned,
    /// The record at `seq` breaks the chain. Nothing after it can be trusted.
    Broken {
        /// The first broken record.
        seq: u64,
        /// What is wrong with it.
        reason: Reason,
    },
    /// An audit required a signature but found none.
    MissingSignature {
        /// Complete records with no signature.
        unsigned: u64,
        /// Bytes after the final complete line.
        dropped_bytes: u64,
    },
    /// A strict audit could only accept a prefix.
    Incomplete {
        /// Records following the last signature.
        unsigned: u64,
        /// Bytes after the last complete line.
        dropped_bytes: u64,
    },
    /// The journal ends before a published head: records were cut from the end.
    Truncated {
        /// The head that was published.
        published: Head,
        /// The journal's own head.
        journal: Head,
    },
    /// A valid journal continues beyond the exact head requested.
    Extended {
        /// The expected final record.
        expected: Head,
        /// The actual last record.
        journal: Head,
    },
    /// The journal's record at `seq` is not the one a published head names.
    Forked {
        /// The sequence of the published head.
        seq: u64,
        /// The digest the published head names.
        published: Digest,
        /// The digest of the journal's record at `seq`.
        journal: Digest,
    },
    /// `seq` is beyond the journal's head.
    OutOfRange {
        /// The sequence asked for.
        seq: u64,
        /// The journal's head sequence.
        head: u64,
    },
    /// The records up to `seq` were pruned. Load [`latest_snapshot`], which holds the state
    /// there, and read on from its sequence.
    ///
    /// [`latest_snapshot`]: crate::Journal::latest_snapshot
    Pruned {
        /// The last dropped record.
        seq: u64,
    },
    /// A record that still owes a delivery cannot be pruned: settle it first, or prune
    /// before `seq`.
    Owing {
        /// The oldest record that owes one.
        seq: u64,
    },
    /// A kind must be 1 to 128 bytes of `A-Z a-z 0-9 . _ : / -`.
    InvalidKind(String),
    /// Kinds starting with `factlog.` are written only by factlog itself.
    ReservedKind(String),
    /// Destinations must be 1 to 64 bytes of `A-Z a-z 0-9 . _ : / -`, unique, at most 16.
    InvalidDestinations(Vec<String>),
    /// The delivery is not owed: it was never owed, or it is already settled.
    NotOwed {
        /// The owing record.
        seq: u64,
        /// The destination.
        to: String,
    },
    /// A body or a batch is larger than its limit
    /// ([`MAX_BODY_BYTES`](crate::MAX_BODY_BYTES), [`MAX_SEGMENT_BYTES`](crate::MAX_SEGMENT_BYTES)).
    TooLarge {
        /// The size in bytes.
        size: usize,
        /// The limit in bytes.
        limit: usize,
    },
    /// Another writer took over this object journal: it wrote `segment`. This handle never
    /// writes again; stop, or reopen to take over in turn.
    Deposed {
        /// The segment the other writer holds.
        segment: u64,
    },
    /// An object journal has no remaining writer term or segment slot.
    Exhausted,
    /// Other writers kept claiming or pruning the object journal while this handle tried to
    /// open or refresh it. Try again.
    Busy,
    /// This Raft node is not the leader; append on the leader (if one is known).
    NotLeader {
        /// The current leader's node id, if known.
        leader: Option<u64>,
    },
    /// A replicated append was not committed in time. Its outcome is unknown: it may still
    /// be committed. Check the journal, or retry with facts the fold can recognise twice.
    TimedOut,
    /// A conditional append lost a race. No fact in the batch was written.
    HeadChanged {
        /// The journal head when the condition was checked.
        actual: Head,
    },
    /// The replicated journal rejected a batch when applying it (every node did).
    Rejected(String),
    /// An error from the Raft group.
    Raft(String),
    /// The store lacks something factlog needs to stay safe, so the journal is not opened.
    Unsupported(&'static str),
    /// An error from the object store. A write that returns it wrote nothing.
    #[cfg(feature = "object-store")]
    Store(object_store::Error),
    /// The store failed during a write and has not said since whether the batch is in the
    /// journal. Do not append it again yet:
    /// [`refresh`](crate::object::ObjectJournal::refresh) finds out, and returns a head
    /// that includes the batch or does not.
    #[cfg(feature = "object-store")]
    InDoubt(object_store::Error),
    /// The store failed while a spool entry was written, so its bytes may be there. Erase
    /// the entry, or they stay without a record that names them.
    #[cfg(feature = "object-store")]
    SpoolInDoubt {
        /// The entry the write was for.
        entry: SpoolRef,
        /// What the store said.
        source: object_store::Error,
    },
    /// A value could not be serialized to JSON, or a body could not be deserialized.
    Json(serde_json::Error),
    /// The clock is before 1970 or after 9999.
    Clock,
    /// A spool entry's bytes do not match its reference.
    SpoolCorrupt(SpoolRef),
    /// Text is not a valid head, digest, key, signature or spool reference.
    Parse(&'static str),
    /// A message signature does not verify ([`PublicKey::verify`](crate::PublicKey::verify)).
    Signature,
}

impl Error {
    /// Whether the input failed an integrity or verification policy check,
    /// as opposed to an operational error such as I/O or a lock.
    #[must_use]
    pub fn is_integrity(&self) -> bool {
        matches!(
            self,
            Error::MissingSignature { .. }
                | Error::Incomplete { .. }
                | Error::Broken { .. }
                | Error::Extended { .. }
                | Error::Truncated { .. }
                | Error::Forked { .. }
        )
    }

    pub(crate) fn io(path: impl Into<PathBuf>) -> impl FnOnce(io::Error) -> Error {
        let path = path.into();
        move |source| Error::Io {
            path: Some(path),
            source,
        }
    }
}

impl From<io::Error> for Error {
    fn from(source: io::Error) -> Self {
        Error::Io { path: None, source }
    }
}

impl fmt::Display for Error {
    #[allow(clippy::too_many_lines)] // One arm per public error.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io {
                path: Some(path),
                source,
            } => write!(f, "{}: {source}", path.display()),
            Error::Io { path: None, source } => write!(f, "{source}"),
            Error::NotFound(path) => write!(
                f,
                "no journal at {} (use Journal::create, or options().create(true))",
                path.display()
            ),
            Error::AlreadyExists(path) => write!(
                f,
                "a journal already exists at {} (use Journal::open)",
                path.display()
            ),
            Error::Locked(path) => write!(
                f,
                "the journal at {} is held by another writer (open it read-only to read)",
                path.display()
            ),
            Error::ReadOnly => f.write_str("the journal is open read-only"),
            Error::SigningRequired => f.write_str(
                "the journal is signed: open it with its signing key (options().sign_with(key))",
            ),
            Error::Poisoned => f.write_str(
                "an earlier write failed and could not be rolled back; reopen the journal",
            ),
            Error::Broken { seq, reason } => write!(f, "record {seq} is broken: {reason}"),
            Error::MissingSignature { .. } => f.write_str("no signature found in the journal"),
            Error::Incomplete {
                unsigned,
                dropped_bytes,
            } => write!(
                f,
                "incomplete journal: {unsigned} unsigned records, {dropped_bytes} trailing bytes"
            ),
            Error::Extended { expected, journal } => write!(
                f,
                "extended: expected the journal to end at {expected}, found {journal}"
            ),
            Error::Truncated { published, journal } => write!(
                f,
                "truncated: the published head is {published} but the journal ends at {journal}"
            ),
            Error::Forked {
                seq,
                published,
                journal,
            } => write!(
                f,
                "forked at record {seq}: the published head names {published}, the journal holds {journal}"
            ),
            Error::OutOfRange { seq, head } => {
                write!(f, "record {seq} is beyond the head ({head})")
            }
            Error::Pruned { seq } => write!(
                f,
                "records up to {seq} were pruned: start from the newest snapshot"
            ),
            Error::Owing { seq } => write!(
                f,
                "record {seq} still owes a delivery: settle it, or prune before it"
            ),
            Error::InvalidKind(kind) => write!(
                f,
                "invalid kind {kind:?}: use 1 to 128 bytes of A-Z a-z 0-9 . _ : / -"
            ),
            Error::ReservedKind(kind) => write!(
                f,
                "kind {kind:?} is reserved: kinds starting with factlog. are written by factlog"
            ),
            Error::InvalidDestinations(owes) => write!(
                f,
                "invalid destinations {owes:?}: use at most 16 unique names of 1 to 64 bytes of A-Z a-z 0-9 . _ : / -"
            ),
            Error::NotOwed { seq, to } => {
                write!(
                    f,
                    "record {seq} owes nothing to {to:?} (never owed, or already settled)"
                )
            }
            Error::TooLarge { size, limit } => {
                write!(f, "{size} bytes exceed the limit of {limit} bytes")
            }
            Error::Deposed { segment } => write!(
                f,
                "deposed: another writer took over at segment {segment}; stop, or reopen to take over"
            ),
            Error::NotLeader {
                leader: Some(leader),
            } => {
                write!(f, "not the leader: append on node {leader}")
            }
            Error::NotLeader { leader: None } => {
                f.write_str("not the leader, and no leader is known yet: retry shortly")
            }
            Error::HeadChanged { actual } => write!(f, "journal head changed to {actual}"),
            Error::Rejected(why) => write!(f, "rejected by the replicated journal: {why}"),
            Error::TimedOut => f.write_str(
                "the append was not committed in time; it may still be (check before retrying)",
            ),
            Error::Raft(why) => write!(f, "raft: {why}"),
            Error::Exhausted => f.write_str("object journal has no remaining term or segment slot"),
            Error::Busy => f.write_str("other writers kept claiming the journal; try again later"),
            Error::Unsupported(what) => write!(
                f,
                "the store does not support {what}; refusing to open rather than risk a fork"
            ),
            #[cfg(feature = "object-store")]
            Error::Store(e) => write!(f, "store: {e}"),
            #[cfg(feature = "object-store")]
            Error::InDoubt(e) => write!(
                f,
                "the store failed during the write, which may have landed; refresh the journal to find out: {e}"
            ),
            #[cfg(feature = "object-store")]
            Error::SpoolInDoubt { entry, source } => write!(
                f,
                "the store failed while writing spool entry {entry}, which may be there; erase it: {source}"
            ),
            Error::Json(e) => write!(f, "json: {e}"),
            Error::Clock => f.write_str("the clock is outside 1970..9999"),
            Error::SpoolCorrupt(r) => write!(f, "spool entry {r} does not match its reference"),
            Error::Parse(what) => write!(f, "not a valid {what}"),
            Error::Signature => {
                f.write_str("the signature does not verify for this key, context and message")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { source, .. } => Some(source),
            Error::Json(e) => Some(e),
            #[cfg(feature = "object-store")]
            Error::Store(e) | Error::InDoubt(e) | Error::SpoolInDoubt { source: e, .. } => Some(e),
            _ => None,
        }
    }
}

/// Why a record is broken. Messages never quote the record's bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reason {
    /// The line is longer than [`MAX_LINE_BYTES`](crate::MAX_LINE_BYTES).
    TooLong,
    /// The line is not in the canonical encoding; the text says what was expected.
    Malformed(&'static str),
    /// The record has a format version this crate does not read.
    Version(u64),
    /// The sequence number does not follow the previous record's.
    Sequence {
        /// The sequence number found.
        found: u64,
    },
    /// `prev` is not the digest of the previous line.
    Prev,
    /// The term is lower than the previous record's.
    Term {
        /// The term found.
        found: u64,
        /// The previous record's term.
        previous: u64,
    },
    /// The time is not `YYYY-MM-DDTHH:MM:SS.mmmZ` between 1970 and 9999.
    Time,
    /// The kind is outside the allowed characters or length.
    Kind,
    /// The base64 body is not canonical, or is too large.
    Body,
    /// The JSON body is not exactly one JSON value, or is too large.
    Json,
    /// The file or segment changed after the open verified it.
    Changed,
    /// A `factlog.` kind that is not an outcome, an outcome with an obligation, or an
    /// outcome whose body is not `{"seq":N,"to":"…"}`.
    Reserved,
    /// The first line is not a valid base.
    Base,
    /// The journal starts after its first record, and no record in the accepted part
    /// confirms that its writer cut it there with this base.
    Unconfirmed,
    /// An outcome settles a delivery that is not owed.
    NotOwed,
    /// A signature record whose signature does not verify against the key it names.
    Signature,
    /// A signature by a key the reader does not trust.
    Untrusted,
    /// Records after the last signature in a journal a signing writer must continue.
    Unsigned,
    /// A segment number between two others is missing.
    MissingSegment {
        /// The missing segment's number.
        number: u64,
    },
    /// A segment is larger than [`MAX_SEGMENT_BYTES`](crate::MAX_SEGMENT_BYTES).
    SegmentTooLarge {
        /// The segment's number.
        number: u64,
    },
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Reason::TooLong => write!(f, "line exceeds {} bytes", crate::MAX_LINE_BYTES),
            Reason::Malformed(what) => write!(f, "malformed, expected {what}"),
            Reason::Version(v) => write!(f, "format version {v} is not supported (expected 1)"),
            Reason::Sequence { found } => write!(f, "sequence number {found} does not follow"),
            Reason::Prev => f.write_str("prev is not the digest of the record before it"),
            Reason::Term { found, previous } => {
                write!(f, "term {found} is below the previous term {previous}")
            }
            Reason::Time => f.write_str("time is not YYYY-MM-DDTHH:MM:SS.mmmZ in 1970..9999"),
            Reason::Kind => f.write_str("kind is not 1 to 128 bytes of A-Z a-z 0-9 . _ : / -"),
            Reason::Body => f.write_str("body is not canonical base64 within the size limit"),
            Reason::Json => f.write_str("json is not one JSON value within the size limit"),
            Reason::Changed => f.write_str("the journal changed after it was verified"),
            Reason::MissingSegment { number } => write!(f, "segment {number} is missing"),
            Reason::Reserved => f.write_str("a factlog. kind with an invalid body"),
            Reason::Signature => f.write_str("the signature does not verify"),
            Reason::Untrusted => f.write_str("signed by a key that is not trusted"),
            Reason::Unsigned => {
                f.write_str("records after the last signature (not written by a trusted writer)")
            }
            Reason::Base => f.write_str("the first line is not a valid base of a pruned journal"),
            Reason::Unconfirmed => {
                f.write_str("the journal was cut here, and no accepted record confirms it")
            }
            Reason::NotOwed => f.write_str("an outcome for a delivery that is not owed"),
            Reason::SegmentTooLarge { number } => write!(
                f,
                "segment {number} exceeds {} bytes",
                crate::MAX_SEGMENT_BYTES
            ),
        }
    }
}
