//! The journal on an object store: failover without a protocol of its own.
//!
//! An [`ObjectJournal`] keeps its records in numbered **segments** under a prefix of any
//! [`ObjectStore`] (S3 and compatibles, GCS, Azure, local files):
//!
//! ```text
//! <prefix>/segments/00000000000000000001.jsonl
//! <prefix>/segments/00000000000000000002.jsonl
//! ```
//!
//! Each append writes one new segment with a create-only conditional write
//! (`If-None-Match: *`), and the store decides the one writer: a writer that opens the
//! journal claims the next segment number, so an older writer's next append is refused and
//! it is [deposed](Error::Deposed). The chain never forks and no acknowledged record is
//! lost. The segments, concatenated in order, are a journal in the published format:
//! `cat segments/*.jsonl | factlog verify -`. Writers can copy runs of segments into
//! chunks (see [`ObjectJournal::merge`]), so a long-lived journal opens from a few objects.
//!
//! ```
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> Result<(), factlog::Error> {
//! use std::sync::Arc;
//! use factlog::{Fact, object::ObjectJournal};
//!
//! let store = Arc::new(object_store::memory::InMemory::new()); // or AmazonS3Builder, …
//! let mut journal = ObjectJournal::options().create(true).open(store.clone(), "journals/seats").await?;
//! journal.append(Fact::new("seats.granted", b"3".to_vec())).await?;
//!
//! // Another instance takes over …
//! let mut successor = ObjectJournal::open(store, "journals/seats").await?;
//! // … and the old writer can no longer write.
//! assert!(matches!(
//!     journal.append(Fact::new("seats.granted", b"4".to_vec())).await,
//!     Err(factlog::Error::Deposed { .. })
//! ));
//! successor.append(Fact::new("seats.granted", b"4".to_vec())).await?;
//! # Ok(()) }
//! ```

use std::{collections::VecDeque, fmt, sync::Arc, time::SystemTime};

use bytes::Bytes;
use futures_util::{StreamExt, TryStreamExt, stream};
use object_store::{ObjectStore, ObjectStoreExt, PutMode, PutOptions, PutPayload, path::Path};

use crate::{
    Digest, Error, Fact, Head, MAX_CHUNK_BYTES, MAX_SEGMENT_BYTES, Outcome, Owed, PublicKey,
    Reason, Record, SigningKey, Snapshot, SpoolRef,
    keys::{Signers, Trust},
    ledger::{self, Effect, Ledger},
    record,
    snapshot::{self, KEEP_SNAPSHOTS},
    spool, time,
    verify::{self, Chain, Replay, Seal},
};

const SEGMENTS: &str = "segments";
const CHUNKS: &str = "chunks";
const SNAPSHOTS: &str = "snapshots";
const SPOOL: &str = "spool";
/// Segments read at once while opening.
const PARALLEL_READS: usize = 16;
/// Claims a writer open tries before it gives up as [`Error::Busy`].
const MAX_CLAIMS: usize = 8;

type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// What the open verified about one piece of the journal: a segment, or a chunk that
/// holds the bytes of a run of segments.
#[derive(Clone)]
struct Segment {
    size: u64,
    /// The segment or chunk object.
    path: Path,
    /// The last segment number it covers.
    last: u64,
    /// Whether it is a chunk.
    chunk: bool,
    /// The head after it (the previous head for an empty segment).
    end: Head,
    /// The term of the last record up to and including it.
    term: u64,
}

/// A piece found in a listing, before it is read.
struct Listed {
    path: Path,
    first: u64,
    last: u64,
    size: u64,
    chunk: bool,
}

/// A segment write whose outcome is not known yet.
struct Pending {
    number: u64,
    bytes: Bytes,
    head: Head,
    effects: Vec<Effect>,
}

enum Put {
    Done,
    Refused,
    Failed(object_store::Error),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Create {
    No,
    IfMissing,
    New,
}

/// Options for opening an object journal; start with [`ObjectJournal::options`].
#[derive(Clone)]
#[must_use]
pub struct ObjectOptions {
    create: Create,
    read_only: bool,
    clock: Clock,
    key: Option<SigningKey>,
    trust: Vec<PublicKey>,
    merge_every: u64,
}

impl ObjectOptions {
    /// Opt into inline merges after `segments` unmerged slots, including claims.
    /// The default (zero) leaves maintenance to [`ObjectJournal::merge`].
    ///
    /// Inline maintenance delays acknowledgement after the segment is durable.
    /// Failures leave the backlog for a later attempt. Use explicit merges to
    /// control when this work runs and receive any error directly.
    pub fn merge_every(mut self, segments: u64) -> Self {
        self.merge_every = segments;
        self
    }

    /// Create the journal if the prefix holds none. Off by default, so a wrong prefix fails
    /// instead of starting a new, empty journal.
    pub fn create(mut self, create: bool) -> Self {
        self.create = if create {
            Create::IfMissing
        } else {
            Create::No
        };
        self
    }

    /// Open without claiming: appends, snapshots and spool writes fail, and no writer is
    /// deposed.
    pub fn read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// The clock that stamps records. Defaults to [`SystemTime::now`].
    pub fn clock(mut self, clock: impl Fn() -> SystemTime + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// Sign every segment with `key`, as [`OpenOptions::sign_with`](crate::OpenOptions::sign_with).
    /// A signing writer refuses to open a journal with records after its last signature:
    /// segments are atomic, so such records were written by no trusted writer.
    pub fn sign_with(mut self, key: SigningKey) -> Self {
        self.key = Some(key);
        self
    }

    /// Trust signatures by `key`, as [`OpenOptions::trust`](crate::OpenOptions::trust).
    pub fn trust(mut self, key: PublicKey) -> Self {
        self.trust.push(key);
        self
    }

    /// The configured keys and, for a writer, its own; a reader ignores `sign_with`.
    fn trust_set(&self) -> Trust {
        let mut keys = self.trust.clone();
        if let Some(key) = self.key.as_ref().filter(|_| !self.read_only) {
            keys.push(key.public_key());
        }
        Trust(keys)
    }

    /// Opens the journal under `prefix` in `store`.
    ///
    /// # Errors
    ///
    /// As [`ObjectJournal::open`].
    pub async fn open(
        self,
        store: Arc<dyn ObjectStore>,
        prefix: impl Into<Path>,
    ) -> Result<ObjectJournal, Error> {
        ObjectJournal::open_with(store, prefix.into(), self).await
    }
}

impl fmt::Debug for ObjectOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectOptions")
            .field("create", &(self.create != Create::No))
            .field("read_only", &self.read_only)
            .finish_non_exhaustive()
    }
}

/// A journal in an object store; see the [module docs](self).
///
/// The same API as [`Journal`](crate::Journal), with `.await`. Appends are durable when the
/// store acknowledged them. A handle that another writer deposed, or whose write had an
/// unknown outcome that could not be resolved, refuses every later write: reopen it.
pub struct ObjectJournal {
    store: Arc<dyn ObjectStore>,
    prefix: Path,
    clock: Clock,
    read_only: bool,
    deposed: Option<u64>,
    poisoned: bool,
    pending: Option<Pending>,
    /// Verified pieces in journal order. A chunk can cover multiple slots.
    segments: Vec<Segment>,
    /// Index immediately after the last verified chunk.
    merge_start: usize,
    term: u64,
    spool: ObjectSpool,
    #[cfg(feature = "transparency")]
    pub(crate) tree: crate::transparency::Tree,
    ledger: Ledger,
    key: Option<SigningKey>,
    trust: Trust,
    seal: Option<Seal>,
    signers: Signers,
    /// Records after the last signature that the open left out.
    left_out: u64,
    merge_every: u64,
}

impl fmt::Debug for ObjectJournal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectJournal")
            .field("prefix", &self.prefix.as_ref())
            .field("head", &self.head())
            .field("term", &self.term)
            .field("segments", &self.segments())
            .field("pieces", &self.segments.len())
            .field("read_only", &self.read_only)
            .field("deposed", &self.deposed)
            .finish_non_exhaustive()
    }
}

impl ObjectJournal {
    /// Options for opening: create if missing, read-only, clock.
    pub fn options() -> ObjectOptions {
        ObjectOptions {
            create: Create::No,
            read_only: false,
            clock: Arc::new(SystemTime::now),
            key: None,
            trust: Vec::new(),
            merge_every: 0,
        }
    }

    /// Creates a new journal under `prefix` and opens it for writing.
    ///
    /// # Errors
    ///
    /// [`Error::AlreadyExists`], else as [`open`](Self::open).
    pub async fn create(
        store: Arc<dyn ObjectStore>,
        prefix: impl Into<Path>,
    ) -> Result<ObjectJournal, Error> {
        let mut options = ObjectJournal::options();
        options.create = Create::New;
        options.open(store, prefix).await
    }

    /// Opens the journal under `prefix` for writing, taking it over from any other writer.
    ///
    /// The open reads and verifies every segment, claims the next segment number and checks
    /// that the store refuses a second create of it.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`], [`Error::Broken`] naming the first broken record,
    /// [`Error::Busy`] when other writers kept claiming, [`Error::Unsupported`] when the
    /// store ignores conditional create, [`Error::Exhausted`] when there is no room
    /// for a new writer term or a claim followed by a write, [`Error::Store`].
    pub async fn open(
        store: Arc<dyn ObjectStore>,
        prefix: impl Into<Path>,
    ) -> Result<ObjectJournal, Error> {
        ObjectJournal::options().open(store, prefix).await
    }

    /// Opens the journal under `prefix` for reading, without disturbing its writer.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`], [`Error::Broken`], [`Error::Store`].
    pub async fn open_read_only(
        store: Arc<dyn ObjectStore>,
        prefix: impl Into<Path>,
    ) -> Result<ObjectJournal, Error> {
        ObjectJournal::options()
            .read_only(true)
            .open(store, prefix)
            .await
    }

    async fn open_with(
        store: Arc<dyn ObjectStore>,
        prefix: Path,
        options: ObjectOptions,
    ) -> Result<ObjectJournal, Error> {
        let spool = ObjectSpool {
            store: Arc::clone(&store),
            dir: prefix.clone().join(SPOOL),
            read_only: options.read_only,
        };
        let mut journal = ObjectJournal {
            store,
            prefix,
            clock: Arc::clone(&options.clock),
            read_only: options.read_only,
            deposed: None,
            poisoned: false,
            pending: None,
            segments: Vec::new(),
            merge_start: 0,
            term: 0,
            spool,
            #[cfg(feature = "transparency")]
            tree: crate::transparency::Tree::default(),
            ledger: Ledger::default(),
            trust: options.trust_set(),
            key: options.key.clone().filter(|_| !options.read_only),
            seal: None,
            signers: Signers::default(),
            left_out: 0,
            merge_every: options.merge_every,
        };
        journal.catch_up().await?;
        let exists = !journal.segments.is_empty();
        let location = || std::path::PathBuf::from(journal.prefix.as_ref());
        match options.create {
            Create::New if exists => return Err(Error::AlreadyExists(location())),
            Create::No if !exists => return Err(Error::NotFound(location())),
            _ if options.read_only && !exists => return Err(Error::NotFound(location())),
            _ => {}
        }
        let signed = journal.seal.is_some();
        let unsigned = journal.len() - journal.signed_head().seq;
        if options.read_only {
            if !options.trust.is_empty() && unsigned > 0 {
                journal.cut();
                journal.left_out = unsigned;
            }
        } else if signed && options.key.is_none() {
            return Err(Error::SigningRequired);
        } else if signed && unsigned > 0 {
            return Err(Error::Broken {
                seq: journal.signed_head().seq + 1,
                reason: Reason::Unsigned,
            });
        }
        journal.term = journal.last_term();
        if !options.read_only {
            journal.claim().await?;
            if !signed && journal.key.is_some() && !journal.is_empty() {
                journal.write_batch(Vec::new(), true).await?;
            }
        }
        Ok(journal)
    }

    /// Ends the journal at the last signature: drops later segments from the index and
    /// rolls the owed deliveries back.
    fn cut(&mut self) {
        let signed = self.signed_head();
        self.segments.retain(|s| s.end.seq <= signed.seq);
        self.merge_start = self
            .segments
            .iter()
            .rposition(|s| s.chunk)
            .map_or(0, |i| i + 1);
        self.ledger.rollback();
    }

    /// The head after the last signature record ([`Head::EMPTY`] when unsigned).
    #[must_use]
    pub fn signed_head(&self) -> Head {
        self.seal.map_or(Head::EMPTY, |seal| seal.head)
    }

    /// Records after the last signature: those this journal holds (`head - signed_head`)
    /// and those a reader with trusted keys left out at open.
    #[must_use]
    pub fn unsigned(&self) -> u64 {
        self.left_out + (self.head().seq - self.signed_head().seq)
    }

    /// The distinct keys that signed this journal, in order of first signature. Without
    /// trusted keys, compare them with the keys you expect.
    #[must_use]
    pub fn signers(&self) -> &[PublicKey] {
        self.signers.keys()
    }

    /// The prefix.
    #[must_use]
    pub fn prefix(&self) -> &Path {
        &self.prefix
    }

    /// The last record's sequence and digest. Publish it outside the writer.
    #[must_use]
    pub fn head(&self) -> Head {
        self.segments.last().map_or(Head::EMPTY, |s| s.end)
    }

    /// The number of records.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.head().seq
    }

    /// Whether the journal holds no record.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The number of segments, including the empty ones writers claimed.
    #[must_use]
    pub fn segments(&self) -> u64 {
        self.segments.last().map_or(0, |s| s.last)
    }

    /// Number of individual segment objects following the last verified chunk,
    /// including empty claims. Call [`Self::merge`] at a convenient boundary
    /// when at least two are waiting.
    #[must_use]
    pub fn unmerged_segments(&self) -> usize {
        self.segments.len() - self.merge_start
    }

    /// This writer's term: unique to its session. For a reader, the last record's.
    #[must_use]
    pub fn term(&self) -> u64 {
        self.term
    }

    /// The spool for bytes that name a person.
    #[must_use]
    pub fn spool(&self) -> &ObjectSpool {
        &self.spool
    }

    fn last_term(&self) -> u64 {
        self.segments.last().map_or(0, |s| s.term)
    }

    fn segment_path(&self, number: u64) -> Path {
        self.prefix
            .clone()
            .join(SEGMENTS)
            .join(format!("{number:020}.jsonl"))
    }

    fn chunk_path(&self, first: u64, last: u64) -> Path {
        self.prefix
            .clone()
            .join(CHUNKS)
            .join(format!("{first:020}-{last:020}.jsonl"))
    }

    fn next_number(&self) -> Result<u64, Error> {
        self.segments().checked_add(1).ok_or(Error::Exhausted)
    }

    /// Reads and verifies what follows the pieces already verified: chunks first, then
    /// only the segments after the last one a chunk covers.
    async fn catch_up(&mut self) -> Result<(), Error> {
        let known = self.segments();
        let mut found = self.chunks_after(known).await?;
        let covered = found.last().map_or(known, |c| c.last);
        let dir = self.prefix.clone().join(SEGMENTS);
        let mut metas = if covered == 0 {
            self.store.list(Some(&dir))
        } else {
            self.store
                .list_with_offset(Some(&dir), &self.segment_path(covered))
        };
        let mut segments = Vec::new();
        while let Some(meta) = metas.try_next().await.map_err(Error::Store)? {
            let Some(number) = meta.location.filename().and_then(segment_number) else {
                continue;
            };
            if number > covered && meta.location == self.segment_path(number) {
                segments.push(Listed {
                    path: meta.location,
                    first: number,
                    last: number,
                    size: meta.size,
                    chunk: false,
                });
            }
        }
        segments.sort_unstable_by_key(|s| s.first);
        found.extend(segments);

        let mut replay = Replay {
            chain: Chain {
                head: self.head(),
                term: self.last_term(),
            },
            ledger: Some(std::mem::take(&mut self.ledger)),
            trust: self.trust.clone(),
            seal: self.seal,
            signers: std::mem::take(&mut self.signers),
        };
        let result = self.verify_new(found, known, &mut replay).await;
        self.ledger = replay.ledger.take().unwrap_or_default();
        self.seal = replay.seal;
        self.signers = replay.signers;
        result
    }

    /// The chunks that continue from segment `known + 1`, longest first at each step.
    async fn chunks_after(&self, known: u64) -> Result<Vec<Listed>, Error> {
        let dir = self.prefix.clone().join(CHUNKS);
        let mut all: Vec<Listed> = Vec::new();
        let mut metas = self.store.list(Some(&dir));
        while let Some(meta) = metas.try_next().await.map_err(Error::Store)? {
            let Some((first, last)) = meta.location.filename().and_then(chunk_range) else {
                continue;
            };
            if first > known && meta.location == self.chunk_path(first, last) {
                all.push(Listed {
                    path: meta.location,
                    first,
                    last,
                    size: meta.size,
                    chunk: true,
                });
            }
        }
        // A single ordered pass also handles overlapping chunks from racing writers.
        all.sort_unstable_by_key(|c| (c.first, std::cmp::Reverse(c.last)));
        let mut covered = known;
        all.retain(|chunk| {
            if covered.checked_add(1) != Some(chunk.first) {
                return false;
            }
            covered = chunk.last;
            true
        });
        Ok(all)
    }

    async fn verify_new(
        &mut self,
        mut found: Vec<Listed>,
        known: u64,
        replay: &mut Replay,
    ) -> Result<(), Error> {
        // Verify every piece up to the first defect, so the error names the record after
        // the last good one.
        let mut covered = known;
        let mut defect = None;
        let mut good = 0;
        for piece in &found {
            let limit = if piece.chunk {
                MAX_CHUNK_BYTES
            } else {
                MAX_SEGMENT_BYTES
            };
            let expected = covered.checked_add(1).ok_or(Error::Exhausted)?;
            if piece.first != expected {
                defect = Some(Reason::MissingSegment { number: expected });
                break;
            }
            if piece.size > limit as u64 {
                defect = Some(Reason::SegmentTooLarge {
                    number: piece.first,
                });
                break;
            }
            covered = piece.last;
            good += 1;
        }
        found.truncate(good);
        let store = &self.store;
        let mut pieces = found.into_iter().peekable();
        let mut bodies = stream::FuturesOrdered::new();
        let mut available = MAX_CHUNK_BYTES as u64;
        loop {
            // Ordered futures retain completed bodies until their turn. Charge those
            // bodies too, and only refill after verification has dropped the bytes.
            while bodies.len() < PARALLEL_READS
                && pieces.peek().is_some_and(|p| p.size <= available)
            {
                let Some(piece) = pieces.next() else { break };
                available -= piece.size;
                bodies.push_back(async move {
                    let result = read_piece(store, &piece.path, Some(piece.size)).await;
                    (piece, result)
                });
            }
            let Some((piece, result)) = bodies.next().await else {
                break;
            };
            available += piece.size;
            let bytes = match result? {
                Body::Complete(bytes) => bytes,
                other => {
                    return Err(Error::Broken {
                        seq: replay.chain.head.seq + 1,
                        reason: match other {
                            Body::Missing => Reason::MissingSegment {
                                number: piece.first,
                            },
                            _ => Reason::Changed,
                        },
                    });
                }
            };
            let start = replay.chain.head.seq;
            verify::segment(&bytes, replay, |_, _| {})?;
            // A signing writer ends its segment with the signature; records after the last
            // signature inside one atomic piece were written by no trusted writer.
            if let Some(seal) = replay.seal
                && seal.head.seq > start
                && seal.head != replay.chain.head
            {
                return Err(Error::Broken {
                    seq: seal.head.seq + 1,
                    reason: Reason::Unsigned,
                });
            }
            #[cfg(feature = "transparency")]
            self.tree.append_batch(&bytes);
            if piece.chunk {
                self.merge_start = self.segments.len() + 1;
            }
            self.segments.push(Segment {
                size: piece.size,
                path: piece.path,
                last: piece.last,
                chunk: piece.chunk,
                end: replay.chain.head,
                term: replay.chain.term,
            });
        }
        match defect {
            Some(reason) => Err(Error::Broken {
                seq: replay.chain.head.seq + 1,
                reason,
            }),
            None => Ok(()),
        }
    }

    /// Claims the next segment number with an empty create-only segment, then checks that
    /// the store refuses a second create of it.
    async fn claim(&mut self) -> Result<(), Error> {
        for _ in 0..MAX_CLAIMS {
            let number = self.next_number()?;
            // A claim needs both a new term and room for a subsequent write.
            number.checked_add(1).ok_or(Error::Exhausted)?;
            let term = self
                .last_term()
                .checked_add(1)
                .ok_or(Error::Exhausted)?
                .max(number);
            match self.put_create(number, Bytes::new()).await {
                Put::Done => {
                    match self.put_create(number, Bytes::new()).await {
                        Put::Refused => {}
                        Put::Done => {
                            return Err(Error::Unsupported("conditional create (If-None-Match)"));
                        }
                        Put::Failed(e) => return Err(Error::Store(e)),
                    }
                    self.segments.push(Segment {
                        size: 0,
                        path: self.segment_path(number),
                        last: number,
                        chunk: false,
                        end: self.head(),
                        term: self.last_term(),
                    });
                    self.term = term;
                    return Ok(());
                }
                Put::Failed(object_store::Error::NotImplemented { .. }) => {
                    return Err(Error::Unsupported("conditional create (If-None-Match)"));
                }
                // Another writer holds this number, or our claim may have landed: read on.
                Put::Refused | Put::Failed(_) => self.catch_up().await?,
            }
        }
        Err(Error::Busy)
    }

    async fn put_create(&self, number: u64, bytes: Bytes) -> Put {
        self.put_create_at(&self.segment_path(number), bytes.into())
            .await
    }

    async fn put_create_at(&self, path: &Path, payload: PutPayload) -> Put {
        let options = PutOptions {
            mode: PutMode::Create,
            ..PutOptions::default()
        };
        let result = self.store.put_opts(path, payload, options).await;
        match result {
            Ok(_) => Put::Done,
            Err(
                object_store::Error::AlreadyExists { .. }
                | object_store::Error::Precondition { .. },
            ) => Put::Refused,
            Err(e) => Put::Failed(e),
        }
    }

    /// Appends one fact as one segment. It is durable when this returns.
    ///
    /// # Errors
    ///
    /// As [`append_all`](Self::append_all).
    pub async fn append(&mut self, fact: Fact) -> Result<Head, Error> {
        self.append_all([fact]).await
    }

    /// Appends facts in order as one segment: one store round trip for the batch.
    ///
    /// Encoding stops at the first record that exceeds the segment limit. The
    /// reported size includes that record. No part of a rejected batch is written.
    ///
    /// If this future is dropped after the write was sent, the next call finds out whether
    /// the store applied it, so a cancelled append is never mistaken for a takeover.
    ///
    /// # Errors
    ///
    /// [`Error::Deposed`] when another writer took over, [`Error::Poisoned`] after a write
    /// whose outcome could not be resolved, [`Error::InvalidKind`], [`Error::TooLarge`],
    /// [`Error::Exhausted`] when no segment slot remains, [`Error::ReadOnly`],
    /// [`Error::Clock`], [`Error::Store`].
    pub async fn append_all(
        &mut self,
        facts: impl IntoIterator<Item = Fact>,
    ) -> Result<Head, Error> {
        self.write_batch(facts, false).await
    }

    /// Writes `facts` as one segment, ending with a signature when the journal signs (or
    /// a signature alone when `seal_only`).
    async fn write_batch(
        &mut self,
        facts: impl IntoIterator<Item = Fact>,
        seal_only: bool,
    ) -> Result<Head, Error> {
        self.writable().await?;
        let time = time::format((self.clock)()).ok_or(Error::Clock)?;
        let mut bytes = Vec::new();
        let mut effects = Vec::new();
        let mut head = self.head();
        for fact in facts {
            fact.check()?;
            let start = bytes.len();
            let seq = head.seq + 1;
            record::encode(&mut bytes, seq, self.term, &time, &head.digest, &fact);
            check_segment_size(bytes.len())?;
            let digest = Digest::of(&bytes[start..]);
            effects.extend(ledger::effects(seq, &fact, &digest));
            head = Head { seq, digest };
        }
        if bytes.is_empty() && !seal_only {
            return Ok(head);
        }
        if let Some(key) = &self.key {
            let start = bytes.len();
            let seq = head.seq + 1;
            let fact = Fact::signature(verify::signature_body(key, &head));
            record::encode(&mut bytes, seq, self.term, &time, &head.digest, &fact);
            check_segment_size(bytes.len())?;
            head = Head {
                seq,
                digest: Digest::of(&bytes[start..]),
            };
        }
        let result = self.write_segment(bytes.into(), head, effects).await;
        if result.is_ok() {
            self.merge_if_due().await;
        }
        result
    }

    async fn write_segment(
        &mut self,
        bytes: Bytes,
        head: Head,
        effects: Vec<Effect>,
    ) -> Result<Head, Error> {
        let number = self.next_number()?;
        self.pending = Some(Pending {
            number,
            bytes: bytes.clone(),
            head,
            effects,
        });
        match self.put_create(number, bytes).await {
            Put::Done => {
                self.commit();
                Ok(head)
            }
            Put::Refused => {
                self.pending = None;
                Err(self.depose(number))
            }
            Put::Failed(e) => match self.resolve().await {
                Ok(()) if self.head() == head => Ok(head),
                // Not applied (and now poisoned): report the store's own error.
                Ok(()) | Err(Error::Poisoned) => Err(Error::Store(e)),
                Err(other) => Err(other),
            },
        }
    }

    fn depose(&mut self, segment: u64) -> Error {
        self.deposed = Some(segment);
        Error::Deposed { segment }
    }

    fn commit(&mut self) {
        if let Some(pending) = self.pending.take() {
            #[cfg(feature = "transparency")]
            self.tree.append_batch(&pending.bytes);
            self.segments.push(Segment {
                size: pending.bytes.len() as u64,
                path: self.segment_path(pending.number),
                last: pending.number,
                chunk: false,
                end: pending.head,
                term: self.term,
            });
            self.ledger.commit(pending.effects);
            if let Some(key) = &self.key {
                self.signers.add(key.public_key());
                self.seal = Some(Seal {
                    head: pending.head,
                    term: self.term,
                });
                self.ledger.checkpoint();
            }
        }
    }

    /// The deliveries facts owe and nobody has settled, oldest first. After a takeover, the
    /// new writer owes exactly what the old one did.
    #[must_use]
    pub fn owed(&self) -> Vec<Owed> {
        self.ledger.owed()
    }

    /// Records how an owed delivery ended; it is no longer owed.
    ///
    /// # Errors
    ///
    /// [`Error::NotOwed`], else as [`append`](Self::append), including
    /// [`Error::Deposed`] after a takeover.
    pub async fn settle(&mut self, owed: &Owed, outcome: Outcome) -> Result<Head, Error> {
        self.settle_all([(owed.clone(), outcome)]).await
    }

    /// Settles many owed deliveries in one segment. Nothing is written unless every one is
    /// owed.
    ///
    /// # Errors
    ///
    /// As [`settle`](Self::settle).
    pub async fn settle_all(
        &mut self,
        items: impl IntoIterator<Item = (Owed, Outcome)>,
    ) -> Result<Head, Error> {
        self.writable().await?;
        let facts = self.ledger.settlements(items)?;
        self.append_all(facts).await
    }

    /// Reads record `seq`, checked against the open.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] when there is no such record, or a read error.
    pub async fn record(&self, seq: u64) -> Result<Record, Error> {
        let missing = Error::OutOfRange {
            seq,
            head: self.len(),
        };
        if seq == 0 || seq > self.len() {
            return Err(missing);
        }
        self.records_after(seq - 1)?
            .next()
            .await
            .unwrap_or(Err(missing))
    }

    async fn writable(&mut self) -> Result<(), Error> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        if let Some(segment) = self.deposed {
            return Err(Error::Deposed { segment });
        }
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        self.resolve().await
    }

    /// Finds out what became of a pending write by reading its segment back.
    async fn resolve(&mut self) -> Result<(), Error> {
        let Some(pending) = &self.pending else {
            return Ok(());
        };
        let number = pending.number;
        match read_piece(&self.store, &self.segment_path(number), None).await {
            Ok(Body::Complete(stored)) if stored == pending.bytes => {
                self.commit();
                Ok(())
            }
            Ok(Body::Complete(_)) => {
                self.pending = None;
                Err(self.depose(number))
            }
            Ok(Body::Missing | Body::Changed) => {
                // Missing or inconsistent evidence cannot rule out a late write.
                self.pending = None;
                self.poisoned = true;
                Err(Error::Poisoned)
            }
            Err(e) => Err(e),
        }
    }

    /// Reads every record from the first.
    ///
    /// # Errors
    ///
    /// None yet; each item fails with [`Error::Broken`] or [`Error::Store`].
    pub fn records(&self) -> Result<ObjectRecords<'_>, Error> {
        self.records_after(0)
    }

    /// Reads the records after `seq`; pass a snapshot's sequence to replay what follows it.
    ///
    /// ```
    /// # async fn replay(journal: &factlog::object::ObjectJournal) -> Result<(), factlog::Error> {
    /// let mut records = journal.records_after(0)?;
    /// while let Some(record) = records.next().await {
    ///     let record = record?;
    ///     // fold it
    /// }
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] when `seq` is beyond the head.
    pub fn records_after(&self, seq: u64) -> Result<ObjectRecords<'_>, Error> {
        let head = self.head();
        if seq > head.seq {
            return Err(Error::OutOfRange {
                seq,
                head: head.seq,
            });
        }
        let next = self.segments.partition_point(|s| s.end.seq <= seq);
        Ok(ObjectRecords {
            journal: self,
            next,
            after: seq,
            chain: self.chain_before(next),
            buffer: VecDeque::new(),
            done: false,
        })
    }

    fn chain_before(&self, index: usize) -> Chain {
        match index.checked_sub(1).and_then(|i| self.segments.get(i)) {
            Some(s) => Chain {
                head: s.end,
                term: s.term,
            },
            None => Chain::EMPTY,
        }
    }

    /// Reads a verified piece again and checks it ends where the open verified it.
    async fn reread(
        &self,
        expected: &Segment,
        chain: &mut Chain,
        mut each: impl FnMut(Record),
    ) -> Result<Vec<u8>, Error> {
        let body = read_piece(&self.store, &expected.path, Some(expected.size)).await?;
        Self::verify_piece(expected, body, chain, &mut each)
    }

    fn verify_piece(
        expected: &Segment,
        body: Body,
        chain: &mut Chain,
        mut each: impl FnMut(Record),
    ) -> Result<Vec<u8>, Error> {
        let changed = Error::Broken {
            seq: chain.head.seq + 1,
            reason: Reason::Changed,
        };
        let Body::Complete(bytes) = body else {
            return Err(changed);
        };
        let mut replay = Replay::rereading(*chain);
        verify::segment(&bytes, &mut replay, |parsed, digest| {
            each(parsed.into_record(digest));
        })?;
        *chain = replay.chain;
        if chain.head == expected.end {
            Ok(bytes)
        } else {
            Err(changed)
        }
    }

    /// Merges the segments after the last chunk into one chunk, up to
    /// [`MAX_CHUNK_BYTES`], so the next open reads one object
    /// instead of many. Returns the segment range merged, if there were at least two.
    ///
    /// The chunk holds exactly the segments' bytes and is written create-only; segments are
    /// never deleted. At most sixteen reads run concurrently. This method borrows
    /// the writer until it returns. Schedule it between batches or opt into
    /// [`merge_every`](ObjectOptions::merge_every) for inline maintenance.
    ///
    /// # Errors
    ///
    /// [`Error::ReadOnly`], [`Error::Store`], or [`Error::Broken`] when a segment changed
    /// or another chunk for the same range holds other bytes.
    pub async fn merge(&mut self) -> Result<Option<(u64, u64)>, Error> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let start = self.merge_start;
        let (count, size) = chunk_prefix(self.segments[start..].iter().map(|piece| piece.size));
        let end = start + count;
        if count < 2 {
            return Ok(None);
        }
        let payload = self.chunk_payload(start, end).await?;
        let first = self.segments[start].last;
        let last_piece = self.segments[end - 1].clone();
        let path = self.chunk_path(first, last_piece.last);
        match self.put_create_at(&path, payload.clone()).await {
            Put::Done => {}
            // Another writer merged the same range: it must hold the same bytes.
            Put::Refused => {
                if !matches!(read_piece(&self.store, &path, Some(size)).await?, Body::Complete(other) if same_payload(&payload, &other))
                {
                    return Err(Error::Broken {
                        seq: self.chain_before(start).head.seq + 1,
                        reason: Reason::Changed,
                    });
                }
            }
            Put::Failed(e) => return Err(Error::Store(e)),
        }
        self.segments.splice(
            start..end,
            [Segment {
                size,
                path,
                last: last_piece.last,
                chunk: true,
                end: last_piece.end,
                term: last_piece.term,
            }],
        );
        self.merge_start = start + 1;
        Ok(Some((first, last_piece.last)))
    }

    // The full range already fits the chunk limit, including any completed
    // out-of-order reads. Move the verified buffers into the upload in order.
    async fn chunk_payload(&self, start: usize, end: usize) -> Result<PutPayload, Error> {
        let mut chain = self.chain_before(start);
        let mut reads = stream::iter(start..end)
            .map(|index| {
                let piece = &self.segments[index];
                read_piece(&self.store, &piece.path, Some(piece.size))
            })
            .buffered(PARALLEL_READS);
        let mut parts = Vec::new();
        for piece in &self.segments[start..end] {
            let body = reads.try_next().await?.ok_or(Error::Broken {
                seq: chain.head.seq + 1,
                reason: Reason::Changed,
            })?;
            let bytes = Self::verify_piece(piece, body, &mut chain, |_| {})?;
            if !bytes.is_empty() {
                parts.push(Bytes::from(bytes));
            }
        }
        Ok(parts.into_iter().collect())
    }

    /// Merges when enough segments follow the last chunk; never fails the caller.
    async fn merge_if_due(&mut self) {
        if self.merge_every == 0 {
            return;
        }
        let since = self.unmerged_segments() as u64;
        if since >= self.merge_every {
            // A failed merge leaves the segments as they are: the next one tries again.
            let _ = self.merge().await;
        }
    }

    /// Checks the journal against a head published earlier.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`], [`Error::Forked`], or a read error.
    pub async fn check(&self, head: &Head) -> Result<(), Error> {
        let own = self.head();
        if head.seq > own.seq {
            return Err(Error::Truncated {
                published: *head,
                journal: own,
            });
        }
        let journal = self.digest_at(head.seq).await?;
        if journal == head.digest {
            Ok(())
        } else {
            Err(Error::Forked {
                seq: head.seq,
                published: head.digest,
                journal,
            })
        }
    }

    /// The digest of record `seq`, as the open verified it.
    async fn digest_at(&self, seq: u64) -> Result<Digest, Error> {
        if seq == 0 {
            return Ok(Digest::ZERO);
        }
        let index = self.segments.partition_point(|s| s.end.seq < seq);
        match self.segments.get(index) {
            Some(s) if s.end.seq == seq => Ok(s.end.digest),
            Some(segment) => {
                let mut chain = self.chain_before(index);
                let mut found = None;
                self.reread(segment, &mut chain, |record| {
                    if record.seq == seq {
                        found = Some(record.digest);
                    }
                })
                .await?;
                found.ok_or(Error::OutOfRange {
                    seq,
                    head: self.len(),
                })
            }
            None => Err(Error::OutOfRange {
                seq,
                head: self.len(),
            }),
        }
    }

    /// Stores `state`, the caller's fold of every record up to the head, as a snapshot.
    /// The newest two are kept.
    ///
    /// # Errors
    ///
    /// [`Error::ReadOnly`], [`Error::Store`].
    pub async fn snapshot(&mut self, state: &[u8]) -> Result<Head, Error> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let head = self.head();
        let dir = self.prefix.clone().join(SNAPSHOTS);
        self.store
            .put(
                &dir.clone().join(snapshot::name(head.seq)),
                PutPayload::from(snapshot::encode(head, state, self.key.as_ref())),
            )
            .await
            .map_err(Error::Store)?;
        for (_, path) in self
            .snapshot_objects()
            .await?
            .into_iter()
            .skip(KEEP_SNAPSHOTS)
        {
            match self.store.delete(&path).await {
                Ok(()) | Err(object_store::Error::NotFound { .. }) => {}
                Err(e) => return Err(Error::Store(e)),
            }
        }
        Ok(head)
    }

    /// The newest snapshot that belongs to this chain and is intact, if any.
    ///
    /// # Errors
    ///
    /// [`Error::Store`], or [`Error::Broken`] if a segment changed after the open.
    pub async fn latest_snapshot(&self) -> Result<Option<Snapshot>, Error> {
        let head = self.head();
        for (seq, path) in self.snapshot_objects().await? {
            if seq > head.seq {
                continue;
            }
            let Some(data) = read(&self.store, &path).await? else {
                continue;
            };
            let Some((at, state)) = snapshot::parse(&data, &self.trust) else {
                continue;
            };
            if at.seq == seq && self.digest_at(seq).await? == at.digest {
                return Ok(Some(Snapshot::new(at, state.to_vec())));
            }
        }
        Ok(None)
    }

    /// Snapshot objects, newest first.
    async fn snapshot_objects(&self) -> Result<Vec<(u64, Path)>, Error> {
        let dir = self.prefix.clone().join(SNAPSHOTS);
        let mut objects: Vec<(u64, Path)> = self
            .store
            .list(Some(&dir))
            .try_filter_map(|meta| async move {
                Ok(meta
                    .location
                    .filename()
                    .and_then(snapshot::seq_of)
                    .map(|seq| (seq, meta.location.clone())))
            })
            .try_collect()
            .await
            .map_err(Error::Store)?;
        objects.retain(|(seq, path)| *path == dir.clone().join(snapshot::name(*seq)));
        objects.sort_unstable_by_key(|(seq, _)| std::cmp::Reverse(*seq));
        Ok(objects)
    }
}

fn check_segment_size(size: usize) -> Result<(), Error> {
    if size > MAX_SEGMENT_BYTES {
        return Err(Error::TooLarge {
            size,
            limit: MAX_SEGMENT_BYTES,
        });
    }
    Ok(())
}

fn chunk_prefix(sizes: impl Iterator<Item = u64>) -> (usize, u64) {
    let mut size = 0;
    let mut count = 0;
    for next in sizes {
        if next > MAX_CHUNK_BYTES as u64 - size {
            break;
        }
        size += next;
        count += 1;
    }
    (count, size)
}

#[test]
fn chunk_prefix_keeps_claims_and_stops_at_the_first_overflow() {
    let limit = MAX_CHUNK_BYTES as u64;
    let slot = limit / 4;
    assert_eq!(
        chunk_prefix([slot, slot, slot, slot, 0, 1, 0].into_iter()),
        (5, limit)
    );
    assert_eq!(chunk_prefix([1, u64::MAX, 1].into_iter()), (1, 1));
}

fn same_payload(payload: &PutPayload, mut other: &[u8]) -> bool {
    for part in payload {
        let Some(rest) = other.strip_prefix(part.as_ref()) else {
            return false;
        };
        other = rest;
    }
    other.is_empty()
}

/// `<20 digits>-<20 digits>.jsonl`, first ≤ last.
fn chunk_range(name: &str) -> Option<(u64, u64)> {
    let (first, last) = name.strip_suffix(".jsonl")?.split_once('-')?;
    let number = |s: &str| {
        (s.len() == 20 && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u64>().ok())
            .flatten()
    };
    let (first, last) = (number(first)?, number(last)?);
    (first <= last).then_some((first, last))
}

/// `<20 digits>.jsonl`.
fn segment_number(name: &str) -> Option<u64> {
    let stem = name.strip_suffix(".jsonl")?;
    (stem.len() == 20 && stem.bytes().all(|b| b.is_ascii_digit()))
        .then(|| stem.parse().ok())
        .flatten()
}

/// An object's bytes, or `None` when it does not exist.
enum Body {
    Complete(Vec<u8>),
    Changed,
    Missing,
}

/// Only pending writes lack a pinned size. A competitor may have won the
/// slot with a different length. Verify its complete segment before deciding.
async fn read_piece(
    store: &Arc<dyn ObjectStore>,
    path: &Path,
    pinned: Option<u64>,
) -> Result<Body, Error> {
    let result = match store.get(path).await {
        Ok(result) => result,
        Err(object_store::Error::NotFound { .. }) => return Ok(Body::Missing),
        Err(e) => return Err(Error::Store(e)),
    };
    let size = result.meta.size;
    let limit = if pinned.is_some() {
        MAX_CHUNK_BYTES
    } else {
        MAX_SEGMENT_BYTES
    };
    if pinned.is_some_and(|expected| size != expected)
        || result.range != (0..size)
        || size > limit as u64
    {
        return Ok(Body::Changed);
    }
    let Ok(cap) = usize::try_from(size) else {
        return Ok(Body::Changed);
    };
    let mut bytes = Vec::with_capacity(cap);
    let mut fragments = result.into_stream();
    while let Some(fragment) = fragments.try_next().await.map_err(Error::Store)? {
        if fragment.len() > cap - bytes.len() {
            return Ok(Body::Changed);
        }
        bytes.extend_from_slice(&fragment);
    }
    if bytes.len() == cap {
        Ok(Body::Complete(bytes))
    } else {
        Ok(Body::Changed)
    }
}

async fn read(store: &Arc<dyn ObjectStore>, path: &Path) -> Result<Option<Vec<u8>>, Error> {
    match store.get(path).await {
        Ok(result) => Ok(Some(result.bytes().await.map_err(Error::Store)?.to_vec())),
        Err(object_store::Error::NotFound { .. }) => Ok(None),
        Err(e) => Err(Error::Store(e)),
    }
}

/// The records of an object journal in order; see [`ObjectJournal::records`].
///
/// Each segment is read again and checked against what the open verified, so a segment
/// changed after the open fails instead of yielding forged records.
pub struct ObjectRecords<'a> {
    journal: &'a ObjectJournal,
    next: usize,
    after: u64,
    chain: Chain,
    buffer: VecDeque<Record>,
    done: bool,
}

impl fmt::Debug for ObjectRecords<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectRecords")
            .field("after", &self.after)
            .field("segment", &(self.next + 1))
            .finish_non_exhaustive()
    }
}

impl ObjectRecords<'_> {
    /// The next record, or `None` at the head.
    pub async fn next(&mut self) -> Option<Result<Record, Error>> {
        loop {
            if let Some(record) = self.buffer.pop_front() {
                return Some(Ok(record));
            }
            let segment = self.journal.segments.get(self.next)?;
            if self.done {
                return None;
            }
            // An empty segment (a writer's claim) holds no record: skip the read.
            if segment.end == self.chain.head {
                self.next += 1;
                continue;
            }
            let (after, buffer) = (self.after, &mut self.buffer);
            let result = self
                .journal
                .reread(segment, &mut self.chain, |record| {
                    if record.seq > after {
                        buffer.push_back(record);
                    }
                })
                .await;
            self.next += 1;
            if let Err(e) = result {
                self.done = true;
                self.buffer.clear();
                return Some(Err(e));
            }
        }
    }
}

/// The spool of an object journal: `<prefix>/spool/<reference>`.
///
/// The same contract as [`Spool`](crate::Spool). In a **versioned** bucket an erased entry
/// survives as an old version: disable versioning for the prefix, or expire noncurrent
/// versions with a lifecycle rule.
pub struct ObjectSpool {
    store: Arc<dyn ObjectStore>,
    dir: Path,
    read_only: bool,
}

impl fmt::Debug for ObjectSpool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectSpool")
            .field("dir", &self.dir.as_ref())
            .finish_non_exhaustive()
    }
}

impl ObjectSpool {
    fn path(&self, r: &SpoolRef) -> Path {
        self.dir.clone().join(r.file_name())
    }

    /// Stores `bytes` and returns their reference.
    ///
    /// # Errors
    ///
    /// [`Error::ReadOnly`], [`Error::Store`].
    pub async fn put(&self, bytes: &[u8]) -> Result<SpoolRef, Error> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let salt = spool::salt()?;
        let r = spool::reference(&salt, bytes);
        let mut data = salt.to_vec();
        data.extend_from_slice(bytes);
        let options = PutOptions {
            mode: PutMode::Create,
            ..PutOptions::default()
        };
        self.store
            .put_opts(&self.path(&r), PutPayload::from(data), options)
            .await
            .map_err(Error::Store)?;
        Ok(r)
    }

    /// The bytes of an entry, or `None` when it was erased or never existed.
    ///
    /// # Errors
    ///
    /// [`Error::SpoolCorrupt`], [`Error::Store`].
    pub async fn get(&self, r: &SpoolRef) -> Result<Option<Vec<u8>>, Error> {
        match read(&self.store, &self.path(r)).await? {
            Some(data) => spool::open_entry(r, data).map(Some),
            None => Ok(None),
        }
    }

    /// Erases an entry and confirms it is gone. Returns whether it existed.
    ///
    /// # Errors
    ///
    /// [`Error::ReadOnly`], [`Error::Store`].
    pub async fn erase(&self, r: &SpoolRef) -> Result<bool, Error> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let path = self.path(r);
        let existed = match self.store.head(&path).await {
            Ok(_) => true,
            Err(object_store::Error::NotFound { .. }) => false,
            Err(e) => return Err(Error::Store(e)),
        };
        match self.store.delete(&path).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => {}
            Err(e) => return Err(Error::Store(e)),
        }
        match self.store.head(&path).await {
            Err(object_store::Error::NotFound { .. }) => Ok(existed),
            Ok(_) => Err(Error::Unsupported(
                "deleting objects (the entry is still there)",
            )),
            Err(e) => Err(Error::Store(e)),
        }
    }
}
