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
//! `cat segments/*.jsonl | factlog verify -`.
//!
//! Two calls keep a long-lived journal small and quick to open. Run them when it suits you:
//!
//! - [`merge`](ObjectJournal::merge) copies runs of segments into chunks, so an open reads
//!   a few objects instead of thousands.
//! - [`prune`](ObjectJournal::prune) drops the oldest records and keeps your state in
//!   their place. `cat bases/*.jsonl segments/*.jsonl` is then the journal.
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

mod records;
mod spool;
mod state;
mod store;

use std::{fmt, ops::Range, path::PathBuf, sync::Arc, time::SystemTime};

use bytes::Bytes;
use futures_util::{StreamExt, TryStreamExt, stream};
use object_store::{ObjectStore, ObjectStoreExt, PutPayload, path::Path};

use self::{
    records::Lines,
    state::{Piece, State},
    store::{BaseId, Body, Kind, Layout, Object, Put, REQUESTS},
};
pub use self::{records::ObjectRecords, spool::ObjectSpool};
use crate::{
    Digest, Error, Fact, Head, MAX_CHUNK_BYTES, MAX_SEGMENT_BYTES, Outcome, Owed, PublicKey,
    Reason, Record, SigningKey, Snapshot,
    base::{self, Cut, Fold},
    journal::Entry,
    keys::Trust,
    ledger::{self, Effect},
    record,
    snapshot::{self, KEEP_SNAPSHOTS},
    time,
    verify::{self, Chain},
};

const SNAPSHOTS: &str = "snapshots";
/// Claims a writer open tries before it gives up as [`Error::Busy`].
const MAX_CLAIMS: usize = 8;

type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// A segment write whose outcome is not known yet.
struct Pending {
    number: u64,
    bytes: Bytes,
    entries: Vec<Entry>,
    head: Head,
    effects: Vec<Effect>,
    cut: Option<Cut>,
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
}

impl ObjectOptions {
    /// Creates the journal if the prefix holds none. Off by default, so a wrong prefix fails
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
/// store acknowledged them. A handle that another writer deposed refuses every later write:
/// reopen it to take over in turn.
pub struct ObjectJournal {
    layout: Layout,
    clock: Clock,
    read_only: bool,
    /// Whether to leave out records after the last trusted signature.
    signed_only: bool,
    key: Option<SigningKey>,
    deposed: Option<u64>,
    pending: Option<Pending>,
    state: State,
    /// Whether the records before the base are known to be gone from the store.
    swept: bool,
    term: u64,
    spool: ObjectSpool,
}

impl fmt::Debug for ObjectJournal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectJournal")
            .field("prefix", &self.prefix().as_ref())
            .field("head", &self.head())
            .field("pruned", &self.pruned().seq)
            .field("term", &self.term)
            .field("segments", &self.segments())
            .field("read_only", &self.read_only)
            .field("deposed", &self.deposed)
            .finish_non_exhaustive()
    }
}

impl ObjectJournal {
    /// Options for opening: create if missing, read-only, clock, keys.
    pub fn options() -> ObjectOptions {
        ObjectOptions {
            create: Create::No,
            read_only: false,
            clock: Arc::new(SystemTime::now),
            key: None,
            trust: Vec::new(),
        }
    }

    /// Creates a new journal under `prefix` and opens it for writing.
    ///
    /// # Errors
    ///
    /// [`Error::AlreadyExists`], also when the store lost the answer to this very call and
    /// its client repeated it; else as [`open`](Self::open).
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
    /// The open reads and verifies the whole journal, claims the next segment number and
    /// checks that the store refuses a second create of it.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`], [`Error::Broken`] naming the first broken record,
    /// [`Error::Busy`] when other writers kept claiming, [`Error::Unsupported`] when the
    /// store ignores conditional create, [`Error::Exhausted`] when there is no room
    /// for a new writer term or a claim followed by a write, [`Error::Store`]. After a store
    /// error the claim may have landed, which deposes the former writer: open again.
    pub async fn open(
        store: Arc<dyn ObjectStore>,
        prefix: impl Into<Path>,
    ) -> Result<ObjectJournal, Error> {
        ObjectJournal::options().open(store, prefix).await
    }

    /// Opens the journal under `prefix` for reading, without disturbing its writer.
    /// [`refresh`](Self::refresh) follows what is written later.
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
        let layout = Layout { store, prefix };
        let mut journal = ObjectJournal {
            clock: Arc::clone(&options.clock),
            read_only: options.read_only,
            signed_only: options.read_only && !options.trust.is_empty(),
            deposed: None,
            pending: None,
            state: State::new(options.trust_set()),
            swept: true,
            term: 0,
            spool: ObjectSpool {
                layout: layout.clone(),
                read_only: options.read_only,
            },
            layout,
            key: options.key.filter(|_| !options.read_only),
        };
        if options.read_only {
            journal.load().await?;
            if journal.state.pieces.is_empty() {
                return Err(Error::NotFound(journal.location()));
            }
            return Ok(journal);
        }
        journal.claim(options.create).await?;
        journal.tidy().await;
        let signed = journal.state.replay.seal.is_some();
        if !signed && journal.key.is_some() && !journal.is_empty() {
            let signature = journal.encode([], true, None)?;
            journal.write(signature).await?;
        }
        Ok(journal)
    }

    fn location(&self) -> PathBuf {
        PathBuf::from(self.prefix().as_ref())
    }

    /// Reads and verifies what the store holds beyond what this handle has.
    async fn load(&mut self) -> Result<store::Bases, Error> {
        let bases = self.state.load(&self.layout, self.signed_only).await?;
        self.swept = self.state.base().is_none_or(|base| bases.is_swept(base));
        if self.read_only {
            self.term = self.state.replay.chain.term;
        }
        Ok(bases)
    }

    /// Whether a writer with these options may go on from what the store holds.
    fn admit(&self, create: Create) -> Result<(), Error> {
        let exists = !self.state.pieces.is_empty();
        match create {
            Create::New if exists => return Err(Error::AlreadyExists(self.location())),
            Create::No if !exists => return Err(Error::NotFound(self.location())),
            _ => {}
        }
        if self.state.replay.seal.is_none() {
            Ok(())
        } else if self.key.is_none() {
            Err(Error::SigningRequired)
        } else if self.unsigned() > 0 {
            Err(Error::Broken {
                seq: self.signed_head().seq.max(self.pruned().seq) + 1,
                reason: Reason::Unsigned,
            })
        } else {
            Ok(())
        }
    }

    /// Claims the next segment number with an empty create-only segment, then checks that
    /// the store refuses a second create of it.
    async fn claim(&mut self, create: Create) -> Result<(), Error> {
        const CONDITIONAL_CREATE: Error = Error::Unsupported("conditional create (If-None-Match)");
        for _ in 0..MAX_CLAIMS {
            self.load().await?;
            // Another writer may have created or signed the journal since the last try.
            self.admit(create)?;
            let number = self.next_number()?;
            // A claim needs both a new term and room for a subsequent write.
            number.checked_add(1).ok_or(Error::Exhausted)?;
            let last = self.state.replay.chain.term;
            let term = last.checked_add(1).ok_or(Error::Exhausted)?.max(number);
            let claim = self.layout.segment(number, 0);
            match self.layout.create(&claim.path, PutPayload::new()).await {
                Put::Done => {}
                Put::Refused(_) => continue,
                Put::Failed(object_store::Error::NotImplemented { .. }) => {
                    return Err(CONDITIONAL_CREATE);
                }
                Put::Failed(e) => return Err(Error::Store(e)),
            }
            match self.layout.create(&claim.path, PutPayload::new()).await {
                Put::Refused(_) => {}
                Put::Done => return Err(CONDITIONAL_CREATE),
                Put::Failed(e) => return Err(Error::Store(e)),
            }
            self.push_piece(claim);
            self.term = term;
            return Ok(());
        }
        Err(Error::Busy)
    }

    /// Adds a segment that ends at the current head.
    fn push_piece(&mut self, object: Object) {
        let Chain { head: end, term } = self.state.replay.chain;
        self.state.pieces.push(Piece { object, end, term });
    }

    /// Brings this handle up to date and returns its head: a reader reads what was written
    /// since, a writer finds out whether a write that ended [`Error::InDoubt`] landed.
    ///
    /// # Errors
    ///
    /// For a reader as [`open_read_only`](Self::open_read_only), and the handle stays as it
    /// was. For a writer [`Error::InDoubt`] while the store does not answer, or
    /// [`Error::Deposed`].
    pub async fn refresh(&mut self) -> Result<Head, Error> {
        if self.read_only {
            self.load().await?;
        } else {
            self.writable().await?;
        }
        Ok(self.head())
    }

    /// The head after the last signature record ([`Head::EMPTY`] when unsigned).
    #[must_use]
    pub fn signed_head(&self) -> Head {
        self.state.replay.signed_head()
    }

    /// Records after the last signature: those this journal holds and those a reader with
    /// trusted keys left out.
    #[must_use]
    pub fn unsigned(&self) -> u64 {
        self.state.left_out + self.state.replay.unsigned()
    }

    /// The distinct keys that signed the records kept, in order of first signature. Without
    /// trusted keys, compare them with the keys you expect.
    #[must_use]
    pub fn signers(&self) -> &[PublicKey] {
        self.state.replay.signers.keys()
    }

    /// The prefix.
    #[must_use]
    pub fn prefix(&self) -> &Path {
        &self.layout.prefix
    }

    /// The last record's sequence and digest. Publish it outside the writer.
    #[must_use]
    pub fn head(&self) -> Head {
        self.state.head()
    }

    /// The number of records appended, dropped ones included.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.head().seq
    }

    /// Whether no record was ever appended.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The last record dropped by [`prune`](Self::prune): the journal holds the records
    /// after it. [`Head::EMPTY`] when it holds all.
    #[must_use]
    pub fn pruned(&self) -> Head {
        self.state.replay.start()
    }

    /// The journal's size in bytes, without copies in chunks. Watch it to decide when to
    /// [`prune`](Self::prune).
    #[must_use]
    pub fn size_bytes(&self) -> u64 {
        self.state.pieces.iter().map(|p| p.object.size).sum()
    }

    /// The number of segments, including the empty ones writers claimed.
    #[must_use]
    pub fn segments(&self) -> u64 {
        self.state.last_segment()
    }

    /// The number of single segments an open reads after the last chunk. Call
    /// [`merge`](Self::merge) when it grows into the hundreds.
    #[must_use]
    pub fn unmerged_segments(&self) -> usize {
        self.state.pieces.len() - self.unmerged_from()
    }

    fn unmerged_from(&self) -> usize {
        let last = |p: &Piece| p.object.kind != Kind::Segment;
        self.state
            .pieces
            .iter()
            .rposition(last)
            .map_or(0, |i| i + 1)
    }

    /// This writer's term, above that of every record before it. For a reader, the last
    /// record's.
    #[must_use]
    pub fn term(&self) -> u64 {
        self.term
    }

    /// The spool for bytes that name a person.
    #[must_use]
    pub fn spool(&self) -> &ObjectSpool {
        &self.spool
    }

    #[cfg(feature = "transparency")]
    pub(crate) fn tree_ref(&self) -> &crate::transparency::Tree {
        &self.state.tree
    }

    fn next_number(&self) -> Result<u64, Error> {
        self.segments().checked_add(1).ok_or(Error::Exhausted)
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
    /// If this future is dropped after the write was sent, the batch may land. The next
    /// write, or [`refresh`](Self::refresh), finds out first.
    ///
    /// # Errors
    ///
    /// [`Error::Store`] when the store failed and nothing was written: append again.
    /// [`Error::InDoubt`] when it is not known yet whether the batch was written.
    /// [`Error::Deposed`] when another writer took over, [`Error::InvalidKind`],
    /// [`Error::TooLarge`], [`Error::Exhausted`] when no segment slot remains,
    /// [`Error::ReadOnly`], [`Error::Clock`].
    pub async fn append_all(
        &mut self,
        facts: impl IntoIterator<Item = Fact>,
    ) -> Result<Head, Error> {
        self.writable().await?;
        let batch = self.encode(facts, false, None)?;
        self.write(batch).await
    }

    /// Encodes `facts` as the next segment, ending with a signature when the journal signs.
    /// `None` when there is nothing to write; `sign_only` signs the records before it.
    fn encode(
        &self,
        facts: impl IntoIterator<Item = Fact>,
        sign_only: bool,
        cut: Option<Cut>,
    ) -> Result<Option<Pending>, Error> {
        let time = time::format((self.clock)()).ok_or(Error::Clock)?;
        let mut bytes = Vec::new();
        let mut entries = Vec::new();
        let mut effects = Vec::new();
        let mut head = self.head();
        let mut append = |head: Head, fact: &Fact| {
            let start = bytes.len();
            let seq = head.seq + 1;
            record::encode(&mut bytes, seq, self.term, &time, &head.digest, fact);
            if bytes.len() > MAX_SEGMENT_BYTES {
                return Err(Error::TooLarge {
                    size: bytes.len(),
                    limit: MAX_SEGMENT_BYTES,
                });
            }
            let digest = Digest::of(&bytes[start..]);
            entries.push(Entry {
                offset: start as u64,
                tag: digest.tag(),
            });
            Ok(Head { seq, digest })
        };
        for fact in facts {
            if cut.is_none() {
                fact.check()?;
            }
            head = append(head, &fact)?;
            effects.extend(ledger::effects(head.seq, &fact, &head.digest));
        }
        if head == self.head() && !sign_only {
            return Ok(None);
        }
        if let Some(key) = &self.key {
            let signature = Fact::signature(verify::signature_body(key, &head));
            head = append(head, &signature)?;
        }
        Ok(Some(Pending {
            number: self.next_number()?,
            bytes: bytes.into(),
            entries,
            head,
            effects,
            cut,
        }))
    }

    async fn write(&mut self, batch: Option<Pending>) -> Result<Head, Error> {
        let Some(batch) = batch else {
            return Ok(self.head());
        };
        let path = self.layout.segment(batch.number, 0).path;
        let (head, payload) = (batch.head, batch.bytes.clone().into());
        // From here on a dropped future leaves the batch pending.
        self.pending = Some(batch);
        match self.layout.create(&path, payload).await {
            Put::Done => {
                self.commit();
                Ok(head)
            }
            // A refusal can be the answer to our own write, repeated by the store client.
            Put::Refused(e) | Put::Failed(e) => match self.resolve().await {
                Ok(true) => Ok(head),
                Ok(false) => Err(Error::Store(e)),
                Err(Error::InDoubt(_)) => Err(Error::InDoubt(e)),
                Err(other) => Err(other),
            },
        }
    }

    /// Finds out whether the pending segment is in the journal. If it is not, an empty
    /// segment takes its number, so a write still on its way can never land.
    async fn resolve(&mut self) -> Result<bool, Error> {
        let Some(pending) = &self.pending else {
            return Ok(true);
        };
        let segment = self.layout.segment(pending.number, 0);
        let mut doubt = object_store::Error::Generic {
            store: "factlog",
            source: "the store answers inconsistently".into(),
        };
        for _ in 0..2 {
            match self.layout.read_any(&segment.path, MAX_SEGMENT_BYTES).await {
                Ok(Body::Complete(stored)) if stored == pending.bytes => {
                    self.commit();
                    return Ok(true);
                }
                // Also when it is empty: that may be another writer's claim.
                Ok(Body::Complete(_)) => {
                    self.deposed = Some(pending.number);
                    let segment = pending.number;
                    self.pending = None;
                    return Err(Error::Deposed { segment });
                }
                Ok(Body::Changed) => break,
                Ok(Body::Missing) => {}
                Err(Error::Store(e)) => return Err(Error::InDoubt(e)),
                Err(e) => return Err(e),
            }
            match self.layout.create(&segment.path, PutPayload::new()).await {
                Put::Done => {
                    self.pending = None;
                    self.push_piece(segment);
                    return Ok(false);
                }
                Put::Refused(e) => doubt = e,
                Put::Failed(e) => return Err(Error::InDoubt(e)),
            }
        }
        Err(Error::InDoubt(doubt))
    }

    /// Takes the pending segment, which the store holds, into the journal.
    fn commit(&mut self) {
        if let Some(pending) = self.pending.take() {
            #[cfg(feature = "transparency")]
            self.state.tree.append_batch(&pending.bytes);
            self.state.index.extend(pending.entries);
            let end = Chain {
                head: pending.head,
                term: self.term,
            };
            let key = self.key.as_ref().map(SigningKey::public_key);
            let replay = &mut self.state.replay;
            replay.wrote(end, pending.effects, pending.cut, key);
            let size = pending.bytes.len() as u64;
            self.push_piece(self.layout.segment(pending.number, size));
        }
    }

    /// Refuses a handle that must not write, and settles a write in doubt first.
    async fn writable(&mut self) -> Result<(), Error> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        if let Some(segment) = self.deposed {
            return Err(Error::Deposed { segment });
        }
        self.resolve().await.map(|_| ())
    }

    /// The deliveries facts owe and nobody has settled, oldest first. After a takeover, the
    /// new writer owes exactly what the old one did.
    #[must_use]
    pub fn owed(&self) -> Vec<Owed> {
        self.state.replay.ledger.owed()
    }

    /// Records how an owed delivery ended; it is no longer owed.
    ///
    /// # Errors
    ///
    /// [`Error::NotOwed`], else as [`append_all`](Self::append_all), including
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
        let facts = self.state.replay.ledger.settlements(items)?;
        self.append_all(facts).await
    }

    /// Reads one record with one request, checked against the open.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] when there is no such record, [`Error::Pruned`] when it was
    /// dropped, or a read error.
    pub async fn record(&self, seq: u64) -> Result<Record, Error> {
        if seq == 0 {
            return Err(Error::OutOfRange {
                seq,
                head: self.len(),
            });
        }
        self.in_range(seq)?;
        if seq == self.pruned().seq {
            return Err(Error::Pruned { seq });
        }
        let (line, digest) = self.line(seq).await?;
        let parsed = record::parse(&line[..line.len() - 1])
            .map_err(|reason| Error::Broken { seq, reason })?;
        Ok(parsed.into_record(digest))
    }

    /// The bytes of a record that is kept, and their digest.
    async fn line(&self, seq: u64) -> Result<(Bytes, Digest), Error> {
        let state = &self.state;
        let missing = Error::OutOfRange {
            seq,
            head: self.len(),
        };
        let piece = state.pieces.get(state.piece_of(seq)).ok_or(missing)?;
        let bytes = state.offset(piece, seq)..state.offset(piece, seq + 1);
        let line = self.fetch(piece, bytes).await?;
        let digest = Digest::of(&line);
        if state.tag(seq) == Some(digest.tag()) {
            Ok((line, digest))
        } else {
            Err(self.gone(seq).await)
        }
    }

    /// Reads a part of a verified piece. Whether it is still what the open verified shows
    /// only in its records.
    async fn fetch(&self, piece: &Piece, bytes: Range<u64>) -> Result<Bytes, Error> {
        match self.layout.read(&piece.object, bytes).await? {
            Body::Complete(bytes) => Ok(bytes),
            Body::Changed | Body::Missing => Err(self.gone(piece.end.seq).await),
        }
    }

    /// Why a verified piece that ends with record `seq` is not there any more.
    async fn gone(&self, seq: u64) -> Error {
        let own = self.state.base().map(Object::rank);
        match self.layout.bases().await.map(|bases| bases.newest()) {
            Ok(Some((last, id))) if own < Some((last, Some(id))) => Error::Pruned { seq: id.seq },
            Err(e) => e,
            _ => Error::Broken {
                seq,
                reason: Reason::Changed,
            },
        }
    }

    /// Refuses a sequence outside `pruned..=head`.
    fn in_range(&self, seq: u64) -> Result<(), Error> {
        let pruned = self.pruned().seq;
        if seq < pruned {
            return Err(Error::Pruned { seq: pruned });
        }
        if seq > self.len() {
            return Err(Error::OutOfRange {
                seq,
                head: self.len(),
            });
        }
        Ok(())
    }

    /// Reads every record from the first.
    ///
    /// # Errors
    ///
    /// [`Error::Pruned`] when the first records were dropped: start from
    /// [`latest_snapshot`](Self::latest_snapshot). Each item fails with [`Error::Broken`],
    /// [`Error::Store`], or [`Error::Pruned`] when the writer pruned since this handle was
    /// opened or [refreshed](Self::refresh).
    pub fn records(&self) -> Result<ObjectRecords<'_>, Error> {
        self.records_after(0)
    }

    /// Reads the records after `seq`; pass a snapshot's sequence to replay what follows it.
    /// Reads ahead with up to sixteen requests of 4 MiB; use [`record`](Self::record) for a
    /// single one.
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
    /// [`Error::OutOfRange`] when `seq` is beyond the head, else as
    /// [`records`](Self::records).
    pub fn records_after(&self, seq: u64) -> Result<ObjectRecords<'_>, Error> {
        self.in_range(seq)?;
        Ok(ObjectRecords::new(Lines::new(self, seq, self.len())))
    }

    /// Merges the segments after the last chunk into one chunk, so the next open reads one
    /// object instead of many. Returns the segments merged, or `None` when there is nothing
    /// to do. Smaller chunks before them are merged in too, so a journal of `n` bytes keeps
    /// about `n / 64 MiB` full chunks and a few growing ones, whenever you call this.
    ///
    /// The chunk holds exactly the segments' bytes, at most [`MAX_CHUNK_BYTES`], which this
    /// holds in memory. Segments are never deleted by a merge. Call it between batches; it
    /// borrows the writer until it returns.
    ///
    /// # Errors
    ///
    /// [`Error::Broken`] when a segment changed or another chunk for the same range holds
    /// other bytes, [`Error::ReadOnly`], [`Error::Deposed`], [`Error::InDoubt`] of an
    /// earlier write, or [`Error::Store`]. The journal is as it was, and the merge can be
    /// repeated.
    pub async fn merge(&mut self) -> Result<Option<(u64, u64)>, Error> {
        self.writable().await?;
        let pieces = &self.state.pieces;
        let range = merge_range(
            |i| pieces[i].object.size,
            usize::from(self.state.base().is_some()),
            self.unmerged_from(),
            pieces.len(),
        );
        if range.len() < 2 {
            return Ok(None);
        }
        let payload = self.merged(range.clone()).await?;
        let (first, last) = (&pieces[range.start], &pieces[range.end - 1]);
        let (end, term) = (last.end, last.term);
        let size = payload.content_length() as u64;
        let object = self
            .layout
            .chunk(first.object.first, last.object.last, size);
        self.create_or_same(&object, payload, first).await?;
        let merged = (object.first, object.last);
        self.state.join(range.clone());
        let replaced = self
            .state
            .pieces
            .splice(range, [Piece { object, end, term }]);
        self.state.spare = replaced
            .map(|piece| piece.object)
            .filter(|object| object.kind == Kind::Chunk)
            .collect();
        self.drop_spare_chunks().await;
        Ok(Some(merged))
    }

    /// The verified bytes of a run of pieces.
    async fn merged(&self, range: Range<usize>) -> Result<PutPayload, Error> {
        let mut seq = self.state.first_of(range.start);
        let mut reads = stream::iter(&self.state.pieces[range])
            .map(|piece| async move {
                let bytes = self.fetch(piece, 0..piece.object.size).await?;
                Ok::<_, Error>((piece.end.seq, bytes))
            })
            .buffered(REQUESTS);
        let mut parts = Vec::new();
        while let Some((end, bytes)) = reads.try_next().await? {
            for line in bytes.split_inclusive(|b| *b == b'\n') {
                if seq > end || self.state.tag(seq) != Some(Digest::of(line).tag()) {
                    return Err(self.gone(seq).await);
                }
                seq += 1;
            }
            if seq != end + 1 {
                return Err(self.gone(seq).await);
            }
            if !bytes.is_empty() {
                parts.push(bytes);
            }
        }
        Ok(parts.into_iter().collect())
    }

    /// Creates `object`, or accepts the one that is there if it holds the same bytes.
    async fn create_or_same(
        &self,
        object: &Object,
        payload: PutPayload,
        first: &Piece,
    ) -> Result<(), Error> {
        match self.layout.create(&object.path, payload.clone()).await {
            Put::Done => Ok(()),
            Put::Failed(e) => Err(Error::Store(e)),
            Put::Refused(e) => match self.layout.read(object, 0..object.size).await? {
                Body::Complete(other) if same_payload(&payload, &other) => Ok(()),
                // A writer that took over removed it.
                Body::Missing => Err(Error::Store(e)),
                _ => Err(Error::Broken {
                    seq: first.end.seq,
                    reason: Reason::Changed,
                }),
            },
        }
    }

    /// Deletes chunks that others made superfluous. They cost space, nothing else, and the
    /// next writer tries again: failures are ignored.
    async fn drop_spare_chunks(&mut self) {
        for chunk in std::mem::take(&mut self.state.spare) {
            let _ = self.layout.delete(&chunk.path).await;
        }
    }

    /// Drops the records up to `seq` and keeps `state`, your fold of them, in their place.
    ///
    /// The rest verifies as before: a new first line, the base, stands for the dropped
    /// records, and a record in the chain confirms it. [`latest_snapshot`] returns `state`
    /// until a newer snapshot is taken, so a replay goes on where it did before. Nothing
    /// that is still owed can be dropped. Prune no further than the heads and checkpoints
    /// your verifiers hold, or they cannot follow.
    ///
    /// Segments up to `seq` stay as empty objects, so a former writer can never reuse
    /// their numbers. A bucket that keeps old versions keeps the dropped records too: expire
    /// noncurrent versions with a lifecycle rule. Pruning reads the dropped records once.
    ///
    /// Returns the head, which moves by the confirming record. Does nothing when `seq` is
    /// pruned already.
    ///
    /// [`latest_snapshot`]: Self::latest_snapshot
    ///
    /// # Errors
    ///
    /// [`Error::Owing`] when a record up to `seq` still owes a delivery, [`Error::Pruned`]
    /// when more was pruned already, [`Error::OutOfRange`], [`Error::TooLarge`] when
    /// `state` exceeds [`MAX_BODY_BYTES`](crate::MAX_BODY_BYTES), or as
    /// [`append_all`](Self::append_all). After [`Error::Store`] the journal is intact,
    /// but dropped records may still be in the store: prune again.
    pub async fn prune(&mut self, seq: u64, state: &[u8]) -> Result<Head, Error> {
        self.writable().await?;
        let replay = &self.state.replay;
        if replay.cut.is_some_and(|cut| cut.seq > self.pruned().seq) {
            // Announced by a write that ended in doubt: go on from its base. A segment that
            // is not ours belongs to a writer that took over.
            let segment = self.next_number()?;
            self.load().await?;
            if self.segments() >= segment {
                self.deposed = Some(segment);
                return Err(Error::Deposed { segment });
            }
        }
        let replay = &self.state.replay;
        if base::prunable(seq, replay.cut, self.pruned(), self.head(), &replay.ledger)? {
            self.cut_at(seq, state).await?;
        }
        if !self.swept {
            self.sweep().await?;
        }
        Ok(self.head())
    }

    /// Stores the base and what follows it in its last piece, announces it and goes on from
    /// there.
    async fn cut_at(&mut self, seq: u64, state: &[u8]) -> Result<(), Error> {
        let mut fold = Fold::new(self.state.replay.base.as_ref().map(|(base, _)| base));
        let lines = Lines::new(self, self.pruned().seq, seq);
        let add = |cursor: &mut _| fold.add(cursor, self.head(), |seq| self.state.tag(seq));
        lines.for_each(add).await?;
        let base = fold.finish(state);
        let line = base.encode()?;
        let id = BaseId {
            seq,
            term: self.term,
            digest: Digest::of(&line),
        };
        let at = self.state.piece_of(seq);
        let piece = self
            .state
            .pieces
            .get(at)
            .cloned()
            .ok_or(Error::OutOfRange {
                seq,
                head: self.len(),
            })?;
        let from = self.state.offset(&piece, seq + 1);
        let rest = self.fetch(&piece, from..piece.object.size).await?;
        let start = line.len() as u64;
        let size = start + rest.len() as u64;
        let object = self.layout.base(piece.object.last, id, size);
        let payload: PutPayload = [Bytes::from(line), rest].into_iter().collect();
        self.create_or_same(&object, payload, &piece).await?;

        let body = base::pruned_body(seq, &id.digest);
        let cut = base::parse_pruned(body.as_bytes(), self.len() + 1, self.term);
        let fact = Fact::reserved(base::PRUNED, body);
        let announcement = self.encode([fact], false, cut)?;
        self.write(announcement).await?;

        let dropped = self.state.position(seq) + 1;
        let kept = self.state.position(piece.end.seq) + 1 - dropped;
        self.state.index.drain(..dropped);
        self.state.index.shrink_to_fit();
        for entry in &mut self.state.index[..kept] {
            entry.offset = entry.offset - from + start;
        }
        let first = Piece { object, ..piece };
        self.state.pieces.splice(..=at, [first]);
        self.state.replay.rebase(base);
        #[cfg(feature = "transparency")]
        self.state.tree.prune(seq);
        self.swept = false;
        Ok(())
    }

    /// Removes the dropped records from the store: empties their segments and deletes
    /// everything else that holds them. Safe to repeat, and also from a writer that is
    /// deposed: whoever took over read the same announced base.
    async fn sweep(&mut self) -> Result<(), Error> {
        let Some(base) = self.state.base().cloned() else {
            return Ok(());
        };
        let Kind::Base(id) = base.kind else {
            return Ok(());
        };
        let layout = &self.layout;
        let mut full = layout.segments(0, base.last).await?;
        full.retain(|segment| segment.size > 0);
        stream::iter(full)
            .map(|segment| async move {
                // Never deleted: a former writer that lags could create the number anew.
                let empty = layout.store.put(&segment.path, PutPayload::new());
                empty.await.map(drop).map_err(Error::Store)
            })
            .buffer_unordered(REQUESTS)
            .try_collect::<()>()
            .await?;
        let mut stale: Vec<Path> = layout
            .chunks()
            .await?
            .into_iter()
            .filter(|chunk| chunk.first <= base.last)
            .map(|chunk| chunk.path)
            .collect();
        for (seq, path) in self.snapshot_objects().await? {
            if seq < id.seq {
                stale.push(path);
            }
        }
        // Only older ones: a newer one can belong to a writer that took over.
        stale.extend(layout.bases().await?.before(layout, base.last, id));
        for path in stale {
            layout.delete(&path).await?;
        }
        let done = layout.swept_path(base.last, id);
        layout
            .store
            .put(&done, PutPayload::new())
            .await
            .map_err(Error::Store)?;
        self.swept = true;
        Ok(())
    }

    /// Finishes what former writers left behind. The journal is complete without it, so
    /// failures wait for the next writer, or for [`prune`](Self::prune), which reports them.
    async fn tidy(&mut self) {
        self.drop_spare_chunks().await;
        if !self.swept {
            let _ = self.sweep().await;
        }
        // Bases of writers that our claim deposed before they announced them. The one the
        // journal names is never among them, even if this open could not use it.
        let announced = self.state.replay.cut.map(|cut| (cut.base, cut.term));
        let own = self.state.base().map(Object::rank);
        if let Ok(bases) = self.layout.bases().await {
            for base in bases.newest_first(&self.layout) {
                if let Kind::Base(id) = base.kind
                    && id.term < self.term
                    && Some((id.digest, id.term)) != announced
                    && Some(base.rank()) != own
                {
                    let _ = self.layout.delete(&base.path).await;
                }
            }
        }
    }

    /// Checks the journal against a head published earlier.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`], [`Error::Forked`], [`Error::Pruned`] when that record was
    /// dropped, or a read error.
    pub async fn check(&self, head: &Head) -> Result<(), Error> {
        if head.seq > self.len() {
            return Err(Error::Truncated {
                published: *head,
                journal: self.head(),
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
        self.in_range(seq)?;
        match records::known_head(self, seq) {
            Some(head) => Ok(head.digest),
            None => Ok(self.line(seq).await?.1),
        }
    }

    /// Stores `state`, the caller's fold of every record up to the head, as a snapshot.
    /// The newest two are kept.
    ///
    /// # Errors
    ///
    /// [`Error::ReadOnly`], [`Error::Deposed`], [`Error::InDoubt`] of an earlier write, or
    /// [`Error::Store`].
    pub async fn snapshot(&mut self, state: &[u8]) -> Result<Head, Error> {
        self.writable().await?;
        let head = self.head();
        let path = self.layout.dir(SNAPSHOTS).join(snapshot::name(head.seq));
        let data = snapshot::encode(head, state, self.key.as_ref());
        let put = self.layout.store.put(&path, data.into()).await;
        put.map_err(Error::Store)?;
        let objects = self.snapshot_objects().await?;
        for (_, path) in objects.into_iter().skip(KEEP_SNAPSHOTS) {
            self.layout.delete(&path).await?;
        }
        Ok(head)
    }

    /// The newest snapshot that belongs to this chain and is intact, if any. In a pruned
    /// journal that is at least the state given to [`prune`](Self::prune).
    ///
    /// # Errors
    ///
    /// [`Error::Store`], or [`Error::Broken`] if a segment changed after the open.
    pub async fn latest_snapshot(&self) -> Result<Option<Snapshot>, Error> {
        for (seq, path) in self.snapshot_objects().await? {
            if self.in_range(seq).is_err() {
                continue;
            }
            let Some(data) = self.layout.fetch(&path).await? else {
                continue;
            };
            let Some((at, state)) = snapshot::parse(&data, &self.state.replay.trust) else {
                continue;
            };
            if at.seq == seq && self.digest_at(seq).await? == at.digest {
                return Ok(Some(Snapshot::new(at, state.to_vec())));
            }
        }
        let base = self.state.replay.base.as_ref();
        Ok(base.map(|(base, _)| Snapshot::new(base.head, base.state.clone())))
    }

    /// Snapshot objects, newest first.
    async fn snapshot_objects(&self) -> Result<Vec<(u64, Path)>, Error> {
        let mut all = self
            .layout
            .list(SNAPSHOTS, |name, _| {
                let seq = snapshot::seq_of(name)?;
                let path = self.layout.dir(SNAPSHOTS).join(name);
                Some((path.clone(), (seq, path)))
            })
            .await?;
        all.sort_unstable_by_key(|(seq, _)| std::cmp::Reverse(*seq));
        Ok(all)
    }
}

/// The pieces to merge: those from `unmerged` on that fit into one chunk, and before them,
/// down to `lowest`, every chunk no larger than what is merged into it. Chunks so at least
/// double, which bounds both their number and how often a byte is copied.
fn merge_range(
    size: impl Fn(usize) -> u64,
    lowest: usize,
    unmerged: usize,
    pieces: usize,
) -> Range<usize> {
    let limit = MAX_CHUNK_BYTES as u64;
    let (mut start, mut end, mut total) = (unmerged, unmerged, 0);
    while end < pieces && size(end) <= limit - total {
        total += size(end);
        end += 1;
    }
    while start > lowest && end > unmerged {
        let before = size(start - 1);
        if before > total || before > limit - total {
            break;
        }
        total += before;
        start -= 1;
    }
    start..end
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_merge_keeps_claims_and_stops_at_the_first_overflow() {
        let limit = MAX_CHUNK_BYTES as u64;
        let slot = limit / 4;
        let range = |sizes: &[u64], unmerged| merge_range(|i| sizes[i], 0, unmerged, sizes.len());
        assert_eq!(range(&[slot, slot, slot, slot, 0, 1, 0], 0), 0..5);
        assert_eq!(range(&[1, u64::MAX, 1], 0), 0..1);
        // Chunks of 8, 3 and 2 and segments of 1 and 1: the 8 stays.
        assert_eq!(range(&[8, 3, 2, 1, 1], 3), 1..5);
        assert_eq!(range(&[8, 3, 2], 3), 3..3, "nothing new, nothing merged");
        assert_eq!(range(&[limit, 1, limit], 2), 2..3);
    }

    #[test]
    fn merging_often_copies_little_and_keeps_few_chunks() {
        let (mut sizes, mut copied) = (Vec::new(), 0);
        for _ in 0..10_000 {
            let unmerged = sizes.len();
            sizes.extend([100u64; 10]);
            let range = merge_range(|i| sizes[i], 0, unmerged, sizes.len());
            let size: u64 = sizes[range.clone()].iter().sum();
            copied += size;
            sizes.splice(range, [size]);
        }
        let total: u64 = sizes.iter().sum();
        assert!(sizes.len() <= 14, "{sizes:?}");
        assert!(copied <= 14 * total, "{copied} for {total}");
    }
}
