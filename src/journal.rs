//! The journal: a directory with one chained file, a lock, snapshots and a spool; or the
//! bytes of a copy, read-only.

use std::{
    fmt,
    fs::{self, File, TryLockError},
    io::{self, Read},
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};

use crate::{
    Digest, Error, Fact, Head, Outcome, Owed, PublicKey, Reason, Record, SigningKey, Snapshot,
    Spool,
    base::{self, Base, Cut, Fold},
    fsutil,
    fsutil::ReadFrom,
    keys::{Signers, Trust},
    ledger::{self, Ledger},
    record::{self, Parsed},
    snapshot::{self, KEEP_SNAPSHOTS},
    time,
    verify::{self, Chain, Found, Line, LineReader, Replay},
};

const JOURNAL: &str = "journal.jsonl";
/// The next base, until the journal starts at it.
const NEXT_BASE: &str = "base.next";
const LOCK: &str = "LOCK";
const SNAPSHOTS: &str = "snapshots";
const SPOOL: &str = "spool";

type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// Where a verified record starts, and the first 8 bytes of its digest.
#[derive(Clone, Copy)]
pub(crate) struct Entry {
    pub offset: u64,
    pub tag: [u8; 8],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Create {
    No,
    IfMissing,
    New,
}

/// Options for opening a journal; start with [`Journal::options`].
///
/// ```
/// # fn main() -> Result<(), factlog::Error> {
/// # let dir = tempfile::tempdir()?;
/// use std::time::{Duration, UNIX_EPOCH};
///
/// let journal = factlog::Journal::options()
///     .create(true)
///     .clock(|| UNIX_EPOCH + Duration::from_secs(1_796_083_200))
///     .open(dir.path())?;
/// # Ok(()) }
/// ```
#[derive(Clone)]
#[must_use]
pub struct OpenOptions {
    create: Create,
    read_only: bool,
    clock: Clock,
    key: Option<SigningKey>,
    trust: Vec<PublicKey>,
    spool: Option<PathBuf>,
    /// The head to end at: what follows is dropped unread.
    until: Option<Head>,
}

impl OpenOptions {
    /// Create the journal (and its directory) if it does not exist. Off by default, so a
    /// missing mount fails instead of starting a new, empty journal.
    pub fn create(mut self, create: bool) -> Self {
        self.create = if create {
            Create::IfMissing
        } else {
            Create::No
        };
        self
    }

    /// Open without the writer lock. Appends, snapshots and spool writes fail. No signing
    /// key is needed.
    pub fn read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// The clock that stamps records. Defaults to [`SystemTime::now`].
    pub fn clock(mut self, clock: impl Fn() -> SystemTime + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// Sign every append with `key`. A writer with a key signs an unsigned journal's head
    /// at open, drops records a crash left without their signature, and trusts its own
    /// key (add the keys of other instances with [`trust`](Self::trust)). Once a journal
    /// is signed, writers without a key cannot open it. A read-only open ignores it.
    pub fn sign_with(mut self, key: SigningKey) -> Self {
        self.key = Some(key);
        self
    }

    /// Trust signatures by `key`; call once per key. A reader with trusted keys ends the
    /// journal at the last trusted signature: records after it are not read (see
    /// [`Journal::unsigned`]), and a signature by any other key breaks the journal.
    ///
    /// Without trusted keys every signature is still checked against the key it names, and
    /// one that does not verify breaks the journal; but anyone can sign with a key of their
    /// own. Compare [`Journal::signers`] with the keys you expect, or trust them here.
    pub fn trust(mut self, key: PublicKey) -> Self {
        self.trust.push(key);
        self
    }

    /// The spool directory. Default: `spool` in the journal's directory; none for a journal
    /// opened from bytes, whose spool then finds no entry.
    pub fn spool(mut self, dir: impl Into<PathBuf>) -> Self {
        self.spool = Some(dir.into());
        self
    }

    /// End the journal at `head`, whose later records a replicated log writes again.
    #[cfg(feature = "raft")]
    pub(crate) fn until(mut self, head: Head) -> Self {
        self.until = Some(head);
        self
    }

    /// Opens the journal in `dir`.
    ///
    /// # Errors
    ///
    /// As [`Journal::open`].
    pub fn open(self, dir: impl AsRef<Path>) -> Result<Journal, Error> {
        Journal::open_with(dir.as_ref(), &self, None)
    }

    /// Opens a journal from its bytes, read-only: a copy, a download, a backup. It verifies
    /// as [`open`](Self::open) does, trusted keys included, and keeps the bytes to read the
    /// records from. `create`, `read_only` and `sign_with` do not apply; the journal has no
    /// snapshots, and a spool only with [`spool`](Self::spool).
    ///
    /// ```
    /// # fn main() -> Result<(), factlog::Error> {
    /// # let dir = tempfile::tempdir()?;
    /// # let mut journal = factlog::Journal::create(dir.path())?;
    /// # let published = journal.append(factlog::Fact::new("k", b"x".to_vec()))?;
    /// let bytes = std::fs::read(dir.path().join("journal.jsonl"))?;
    /// let copy = factlog::Journal::options().open_bytes(bytes)?;
    /// copy.check(&published)?;
    /// assert_eq!(copy.records()?.count(), 1);
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Broken`] naming the first broken record.
    pub fn open_bytes(self, bytes: impl Into<Vec<u8>>) -> Result<Journal, Error> {
        let spool = self.spool.clone();
        Journal::load(Backing::Bytes(bytes.into()), &self, spool)
    }
}

impl fmt::Debug for OpenOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenOptions")
            .field("create", &(self.create != Create::No))
            .field("read_only", &self.read_only)
            .field("signing", &self.key.as_ref().map(SigningKey::public_key))
            .field("trust", &self.trust)
            .field("spool", &self.spool)
            .finish_non_exhaustive()
    }
}

/// A journal of decided facts in one directory.
///
/// A writer holds the directory's lock until it is dropped. Opening verifies the whole
/// chain and refuses a broken one; an append that never finished (a crash mid-write) is
/// dropped by a writer and ignored by a reader, and [`dropped_bytes`](Self::dropped_bytes)
/// says how much.
///
/// ```
/// # fn main() -> Result<(), factlog::Error> {
/// # let dir = tempfile::tempdir()?;
/// use factlog::{Fact, Journal};
///
/// let mut journal = Journal::create(dir.path())?;
/// journal.append(Fact::new("door.opened", b"front".to_vec()))?;
/// drop(journal);
///
/// let journal = Journal::open(dir.path())?;
/// for record in journal.records()? {
///     let record = record?;
///     assert_eq!(record.body(), b"front");
/// }
/// # Ok(()) }
/// ```
#[cfg_attr(test, allow(clippy::struct_excessive_bools))] // one more injects failures
pub struct Journal {
    backing: Backing,
    clock: Clock,
    read_only: bool,
    poisoned: bool,
    head: Head,
    term: u64,
    end: u64,
    #[cfg(feature = "transparency")]
    pub(crate) tree: crate::transparency::Tree,
    /// The records from the one after `base` on.
    index: Vec<Entry>,
    /// What stands for the records dropped by pruning.
    base: Option<Base>,
    /// The last prune the chain records; the file follows it.
    cut: Option<Cut>,
    /// Whether an append waits for the disk. A replicated journal does not: its log does.
    sync: bool,
    dropped_bytes: u64,
    spool: Spool,
    ledger: Ledger,
    key: Option<SigningKey>,
    trust: Trust,
    signed_head: Head,
    signers: Signers,
    /// Records after the last signature that the open left out.
    left_out: u64,
    #[cfg(test)]
    fail_next_write: bool,
}

/// Where the records are.
enum Backing {
    /// The chained file in a directory, and the writer's lock.
    Dir {
        dir: PathBuf,
        file: Arc<File>,
        _lock: Option<Arc<File>>,
    },
    /// The bytes of a copy: read-only.
    Bytes(Vec<u8>),
}

impl fmt::Debug for Journal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Journal")
            .field("dir", &self.dir())
            .field("head", &self.head)
            .field("term", &self.term)
            .field("read_only", &self.read_only)
            .finish_non_exhaustive()
    }
}

impl Journal {
    /// Options for opening a journal: create if missing, read-only, clock.
    pub fn options() -> OpenOptions {
        OpenOptions {
            create: Create::No,
            read_only: false,
            clock: Arc::new(SystemTime::now),
            key: None,
            trust: Vec::new(),
            spool: None,
            until: None,
        }
    }

    /// Creates a new journal in `dir` (created if missing) and opens it for writing.
    ///
    /// # Errors
    ///
    /// [`Error::AlreadyExists`] when `dir` holds a journal, [`Error::Locked`], [`Error::Io`].
    pub fn create(dir: impl AsRef<Path>) -> Result<Journal, Error> {
        let mut options = Journal::options();
        options.create = Create::New;
        options.open(dir)
    }

    /// Opens the existing journal in `dir` for writing.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`], [`Error::Locked`] when another writer holds it,
    /// [`Error::Broken`] naming the first broken record, [`Error::Io`].
    pub fn open(dir: impl AsRef<Path>) -> Result<Journal, Error> {
        Journal::options().open(dir)
    }

    /// Opens the existing journal in `dir` for reading, beside a writer if there is one.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`], [`Error::Broken`] naming the first broken record, [`Error::Io`].
    pub fn open_read_only(dir: impl AsRef<Path>) -> Result<Journal, Error> {
        Journal::options().read_only(true).open(dir)
    }

    pub(crate) fn open_with(
        dir: &Path,
        options: &OpenOptions,
        owner: Option<Arc<File>>,
    ) -> Result<Journal, Error> {
        let path = dir.join(JOURNAL);
        let exists = path.try_exists().map_err(Error::io(&path))?;
        match options.create {
            Create::New if exists => return Err(Error::AlreadyExists(dir.to_path_buf())),
            Create::No if !exists => return Err(Error::NotFound(dir.to_path_buf())),
            _ if options.read_only && !exists => {
                return Err(Error::NotFound(dir.to_path_buf()));
            }
            _ => {}
        }
        if !exists {
            fsutil::create_dir_all(dir).map_err(Error::io(dir))?;
        }
        let lock = if options.read_only {
            None
        } else {
            Some(match owner {
                Some(guard) => guard,
                None => lock(dir)?,
            })
        };
        let file = if options.read_only {
            File::open(&path)
        } else {
            // Not append mode: on Windows it forbids the truncation that undoes a failed write.
            fsutil::private()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)
        }
        .map(Arc::new)
        .map_err(Error::io(&path))?;
        if !exists {
            fsutil::sync_dir(dir).map_err(Error::io(dir))?;
        }

        let spool = options.spool.clone().unwrap_or_else(|| dir.join(SPOOL));
        let backing = Backing::Dir {
            dir: dir.to_path_buf(),
            file,
            _lock: lock,
        };
        let mut journal = Journal::load(backing, options, Some(spool))?;
        if options.read_only {
            return Ok(journal);
        }
        let adopt =
            journal.signed_head == Head::EMPTY && journal.key.is_some() && !journal.is_empty();
        if let Backing::Dir { file, .. } = &journal.backing {
            // Also when nothing was dropped: a writer that died before its sync may have
            // left whole records in the page cache only.
            let end = journal.end;
            let cut = if journal.dropped_bytes > 0 || options.until.is_some() {
                file.set_len(end)
            } else {
                Ok(())
            };
            cut.and_then(|()| file.sync_data())
                .map_err(Error::io(&path))?;
        }
        fsutil::remove_temp_files(dir).map_err(Error::io(dir))?;
        journal.finish_prune()?;
        let snapshots = dir.join(SNAPSHOTS);
        for sub in [Some(snapshots.as_path()), journal.spool.dir()]
            .into_iter()
            .flatten()
        {
            fsutil::remove_temp_files(sub).map_err(Error::io(sub))?;
        }
        journal.term = journal.term.checked_add(1).ok_or(Error::Broken {
            seq: journal.head.seq,
            reason: Reason::Malformed("a term below the maximum"),
        })?;
        journal.adopted(adopt)
    }

    /// Opens a file that is to take the journal's name in `dir` once it is found good.
    #[cfg(feature = "raft")]
    pub(crate) fn staged(
        dir: &Path,
        file: Arc<File>,
        options: &OpenOptions,
        owner: Arc<File>,
    ) -> Result<Journal, Error> {
        let backing = Backing::Dir {
            dir: dir.to_path_buf(),
            file,
            _lock: Some(owner),
        };
        let spool = options.spool.clone().unwrap_or_else(|| dir.join(SPOOL));
        Journal::load(backing, options, Some(spool))
    }

    /// Verifies the records of `backing` and builds the journal on them. A writer repairs
    /// and claims it afterwards.
    fn load(
        backing: Backing,
        options: &OpenOptions,
        spool: Option<PathBuf>,
    ) -> Result<Journal, Error> {
        let read_only = options.read_only || matches!(backing, Backing::Bytes(_));
        // A reader ignores `sign_with`: it trusts only the keys it was given.
        let trust = if read_only {
            Trust(options.trust.clone())
        } else {
            options.trust_set()
        };
        let (mut replay, mut end, mut dropped_bytes, mut scanned) = match &backing {
            Backing::Dir { dir, file, .. } => {
                scan_indexed(ReadFrom::new(file, 0), &trust, options.until)
                    .map_err(|e| with_path(e, &dir.join(JOURNAL)))?
            }
            Backing::Bytes(bytes) => scan_indexed(&bytes[..], &trust, None)?,
        };
        let signed = replay.seal.is_some();
        if !read_only && signed && options.key.is_none() {
            return Err(Error::SigningRequired);
        }
        // A trusting reader, or a signing writer of a signed journal, ends at the last
        // signature: later records were never acknowledged by a trusted writer.
        let unsigned = replay.unsigned();
        let left_out = if signed_cut(options, read_only, signed, unsigned) {
            cut_at_seal(
                &mut replay,
                &mut dropped_bytes,
                &mut end,
                &mut scanned.entries,
            );
            #[cfg(feature = "transparency")]
            scanned.tree.truncate(replay.chain.head.seq);
            unsigned
        } else {
            0
        };
        replay.check_base()?;
        if let Some(head) = options.until.filter(|head| *head != replay.chain.head) {
            return Err(Error::Broken {
                seq: head.seq,
                reason: Reason::Changed,
            });
        }
        Ok(Journal {
            backing,
            clock: Arc::clone(&options.clock),
            read_only,
            poisoned: false,
            head: replay.chain.head,
            term: replay.chain.term,
            end,
            index: scanned.entries,
            cut: replay.cut,
            base: replay.base.take().map(|(base, _)| base),
            sync: true,
            #[cfg(feature = "transparency")]
            tree: scanned.tree,
            dropped_bytes,
            spool: Spool::new(spool, read_only),
            ledger: std::mem::take(&mut replay.ledger),
            key: if read_only { None } else { options.key.clone() },
            trust,
            signed_head: replay.signed_head(),
            signers: std::mem::take(&mut replay.signers),
            left_out,
            #[cfg(test)]
            fail_next_write: false,
        })
    }

    /// Signs the head of an unsigned journal a signing writer just opened.
    fn adopted(mut self, adopt: bool) -> Result<Journal, Error> {
        if adopt {
            self.write_batch(Vec::new(), true)?;
        }
        Ok(self)
    }

    /// The head after the last signature record ([`Head::EMPTY`] when the journal is
    /// unsigned). With a signing writer or trusted keys, this is [`head`](Self::head).
    #[must_use]
    pub fn signed_head(&self) -> Head {
        self.signed_head
    }

    /// Records after the last signature: those this journal holds (`head - signed_head`:
    /// read without trusted keys, or appended by a writer without a key) and those the open
    /// left out (not read by a reader with trusted keys, dropped by a signing writer: a
    /// crash between a batch and its signature, or records no trusted writer wrote).
    #[must_use]
    pub fn unsigned(&self) -> u64 {
        self.left_out + (self.head.seq - self.signed_head.seq.max(self.pruned().seq))
    }

    /// The distinct keys that signed this journal, in order of first signature. Without
    /// trusted keys, compare them with the keys you expect (see [`OpenOptions::trust`]).
    #[must_use]
    pub fn signers(&self) -> &[PublicKey] {
        self.signers.keys()
    }

    /// The directory; `None` for a journal opened from bytes.
    #[must_use]
    pub fn dir(&self) -> Option<&Path> {
        match &self.backing {
            Backing::Dir { dir, .. } => Some(dir),
            Backing::Bytes(_) => None,
        }
    }

    /// The last record's sequence and digest. Publish it outside the writer.
    #[must_use]
    pub fn head(&self) -> Head {
        self.head
    }

    /// The number of records appended, dropped ones included.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.head.seq
    }

    /// The last record dropped by [`prune`](Self::prune): the journal holds the records
    /// after it. [`Head::EMPTY`] when it holds all.
    #[must_use]
    pub fn pruned(&self) -> Head {
        self.base.as_ref().map_or(Head::EMPTY, |base| base.head)
    }

    /// The journal's size in bytes, without a scan. Watch it to decide when to
    /// [`prune`](Self::prune).
    #[must_use]
    pub fn size_bytes(&self) -> u64 {
        self.end
    }

    /// Whether the journal holds no record.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.head.seq == 0
    }

    /// This writer's term: one above the last record's. For a reader, the last record's.
    #[must_use]
    pub fn term(&self) -> u64 {
        self.term
    }

    /// Bytes of an unfinished append found at open: dropped by a writer, ignored by a
    /// reader. Non-zero means a crash mid-append, or a cut tail; check the head.
    #[must_use]
    pub fn dropped_bytes(&self) -> u64 {
        self.dropped_bytes
    }

    /// The spool for bytes that name a person.
    #[must_use]
    pub fn spool(&self) -> &Spool {
        &self.spool
    }

    /// Appends one fact. It is durable when this returns.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKind`], [`Error::TooLarge`], [`Error::ReadOnly`],
    /// [`Error::Poisoned`], [`Error::Clock`], [`Error::Io`]. After an error the journal is
    /// at its previous head.
    pub fn append(&mut self, fact: Fact) -> Result<Head, Error> {
        self.append_all([fact])
    }

    /// Appends facts in order with one durability barrier: much faster than one by one.
    ///
    /// Every fact is checked before anything is written. The records share one time.
    ///
    /// # Errors
    ///
    /// As [`append`](Self::append). After an error the journal is at its previous head.
    pub fn append_all(&mut self, facts: impl IntoIterator<Item = Fact>) -> Result<Head, Error> {
        let facts: Vec<Fact> = facts.into_iter().collect();
        self.write_batch(facts, false)
    }

    /// Writes `facts`, and a signature over them when the journal signs (or `seal_only`).
    fn write_batch(&mut self, facts: Vec<Fact>, seal_only: bool) -> Result<Head, Error> {
        facts.iter().try_for_each(Fact::check)?;
        let now = (self.clock)();
        self.write_at(facts, seal_only, self.term, now)
    }

    /// Applies a batch a replicated log committed: stamped with the entry's term and the
    /// leader's time, and checked against this journal's own state only, so every replica
    /// writes the same bytes or rejects the same batch.
    #[cfg_attr(not(feature = "raft"), allow(dead_code))]
    pub(crate) fn apply_batch(
        &mut self,
        facts: Vec<Fact>,
        term: u64,
        time: SystemTime,
    ) -> Result<Head, Error> {
        facts.iter().try_for_each(Fact::check)?;
        self.write_at(facts, false, term, time)
    }

    /// Writes checked facts, or a reserved one of the journal's own.
    fn write_at(
        &mut self,
        facts: Vec<Fact>,
        seal_only: bool,
        term: u64,
        now: SystemTime,
    ) -> Result<Head, Error> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        let time = time::format(now).ok_or(Error::Clock)?;
        let mut buf = Vec::new();
        let mut entries = Vec::new();
        let mut effects = Vec::new();
        let mut head = self.head;
        for fact in facts {
            let start = buf.len();
            let seq = head.seq + 1;
            record::encode(&mut buf, seq, term, &time, &head.digest, &fact);
            let digest = Digest::of(&buf[start..]);
            entries.push(Entry {
                offset: self.end + start as u64,
                tag: digest.tag(),
            });
            effects.extend(ledger::effects(seq, &fact, &digest));
            head = Head { seq, digest };
        }
        if entries.is_empty() && !seal_only {
            return Ok(self.head);
        }
        if let Some(key) = &self.key {
            let start = buf.len();
            let seq = head.seq + 1;
            let fact = Fact::signature(verify::signature_body(key, &head));
            record::encode(&mut buf, seq, term, &time, &head.digest, &fact);
            let digest = Digest::of(&buf[start..]);
            entries.push(Entry {
                offset: self.end + start as u64,
                tag: digest.tag(),
            });
            head = Head { seq, digest };
        }
        self.write(&buf)?;
        #[cfg(feature = "transparency")]
        self.tree.append_batch(&buf);
        self.index.extend(entries);
        self.ledger.commit(effects);
        if let Some(key) = &self.key {
            self.signed_head = head;
            self.signers.add(key.public_key());
            self.ledger.checkpoint();
        }
        self.head = head;
        self.end += buf.len() as u64;
        Ok(head)
    }

    #[cfg_attr(not(feature = "raft"), allow(dead_code))]
    pub(crate) fn ledger_ref(&self) -> &Ledger {
        &self.ledger
    }

    /// Makes what this reader read durable. Its writer may have crashed between a write and
    /// its sync, and a checkpoint must not cover records a power loss can still take.
    #[cfg(feature = "transparency")]
    pub(crate) fn settle_disk(&self) -> Result<(), Error> {
        match &self.backing {
            #[cfg(unix)]
            Backing::Dir { dir, file, .. } if self.read_only => {
                file.sync_data().map_err(Error::io(dir.join(JOURNAL)))
            }
            _ => Ok(()),
        }
    }

    #[cfg(feature = "transparency")]
    pub(crate) fn tree_ref(&self) -> &crate::transparency::Tree {
        &self.tree
    }

    /// The deliveries facts owe and nobody has settled, oldest first.
    ///
    /// ```
    /// # fn main() -> Result<(), factlog::Error> {
    /// # let dir = tempfile::tempdir()?;
    /// use factlog::{Fact, Journal, Outcome};
    ///
    /// let mut journal = Journal::create(dir.path())?;
    /// journal.append(Fact::new("seats.granted", b"3".to_vec()).owe("mailer"))?;
    ///
    /// for owed in journal.owed() {
    ///     let record = journal.record(owed.seq())?;
    ///     // send record.body() to owed.to(), keyed by owed.id() …
    ///     journal.settle(&owed, Outcome::Delivered)?;
    /// }
    /// assert!(journal.owed().is_empty());
    /// # Ok(()) }
    /// ```
    #[must_use]
    pub fn owed(&self) -> Vec<Owed> {
        self.ledger.owed()
    }

    /// Records how an owed delivery ended; it is no longer owed. Durable when this returns.
    ///
    /// # Errors
    ///
    /// [`Error::NotOwed`] when it is not owed (never, or settled already), else as
    /// [`append`](Self::append).
    pub fn settle(&mut self, owed: &Owed, outcome: Outcome) -> Result<Head, Error> {
        self.settle_all([(owed.clone(), outcome)])
    }

    /// Settles many owed deliveries with one durability barrier. Nothing is written unless
    /// every one is owed.
    ///
    /// # Errors
    ///
    /// As [`settle`](Self::settle).
    pub fn settle_all(
        &mut self,
        items: impl IntoIterator<Item = (Owed, Outcome)>,
    ) -> Result<Head, Error> {
        let facts = self.ledger.settlements(items)?;
        self.append_all(facts)
    }

    /// Reads record `seq`, checked against the open like every read.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] when there is no such record, [`Error::Pruned`] when it was
    /// dropped, or a read error.
    pub fn record(&self, seq: u64) -> Result<Record, Error> {
        let missing = Error::OutOfRange {
            seq,
            head: self.head.seq,
        };
        if seq == 0 || seq > self.head.seq {
            return Err(missing);
        }
        if seq == self.pruned().seq {
            return Err(Error::Pruned { seq });
        }
        self.records_after(seq - 1)?.next().unwrap_or(Err(missing))
    }

    fn write(&mut self, buf: &[u8]) -> Result<(), Error> {
        #[cfg(test)]
        let fail = std::mem::take(&mut self.fail_next_write);
        #[cfg(not(test))]
        let fail = false;
        let end = self.end;
        let Backing::Dir { dir, file, .. } = &self.backing else {
            return Err(Error::ReadOnly);
        };
        if let Err(e) = write_at(file, end, buf, fail) {
            // Back to the last verified end, or refuse further writes until reopened.
            if file.set_len(end).and_then(|()| file.sync_data()).is_err() {
                self.poisoned = true;
            }
            return Err(Error::io(dir.join(JOURNAL))(e));
        }
        if self.sync {
            self.flush()?;
        }
        Ok(())
    }

    /// Makes every record durable.
    pub(crate) fn flush(&mut self) -> Result<(), Error> {
        let Backing::Dir { dir, file, .. } = &self.backing else {
            return Err(Error::ReadOnly);
        };
        if let Err(e) = file.sync_data() {
            // After a failed sync the page cache cannot be trusted; only a reopen can.
            self.poisoned = true;
            return Err(Error::io(dir.join(JOURNAL))(e));
        }
        Ok(())
    }

    /// Appends without waiting for the disk, for a caller that can apply again whatever
    /// was not [flushed](Self::flush).
    #[cfg(feature = "raft")]
    pub(crate) fn defer_sync(&mut self) {
        self.sync = false;
    }

    /// Drops the records up to `seq` for good. `state` is your fold of them: it takes their
    /// place in the journal, and [`latest_snapshot`](Self::latest_snapshot) returns it when
    /// there is no later snapshot. Archive a copy of the journal first if you need them.
    ///
    /// The records after `seq` keep their bytes, and heads published at or after it still
    /// check. The journal records the prune, so a reader can tell it from a cut by someone
    /// else. Merkle proofs then reach back to size `seq`: prune no further than the
    /// checkpoints your verifiers and witnesses hold.
    ///
    /// The state outlives spool erasure: keep [`SpoolRef`](crate::SpoolRef)s in it, never the
    /// personal bytes themselves. It holds at most [`MAX_BODY_BYTES`](crate::MAX_BODY_BYTES);
    /// keep a larger one in a file of your own and its digest here.
    ///
    /// ```
    /// # fn main() -> Result<(), factlog::Error> {
    /// # let dir = tempfile::tempdir()?;
    /// # let mut journal = factlog::Journal::create(dir.path())?;
    /// use factlog::Fact;
    ///
    /// for n in 1..=100u64 {
    ///     journal.append(Fact::json("n", &n)?)?;
    /// }
    /// let sum: u64 = (1..=90).sum(); // the state after record 90
    /// journal.prune(90, &sum.to_be_bytes())?;
    ///
    /// let snapshot = journal.latest_snapshot()?.expect("the state given to prune");
    /// assert_eq!(snapshot.seq(), 90);
    /// assert_eq!(journal.records_after(snapshot.seq())?.count(), 11); // and the prune itself
    /// # Ok(()) }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Owing`] when a record up to `seq` still owes a delivery, [`Error::Pruned`]
    /// when `seq` is before an earlier prune, [`Error::OutOfRange`], [`Error::TooLarge`], else
    /// as [`append`](Self::append); nothing is dropped then. An [`Error::Io`] after the prune
    /// was recorded leaves the journal complete, and the next writer drops the records.
    pub fn prune(&mut self, seq: u64, state: &[u8]) -> Result<Head, Error> {
        let now = (self.clock)();
        self.record_prune(seq, state, self.term, now)?;
        self.finish_prune()?;
        Ok(self.head)
    }

    /// Whether pruning up to `seq` drops anything, or why it must not.
    pub(crate) fn prunable(&self, seq: u64) -> Result<bool, Error> {
        base::prunable(seq, self.cut, self.pruned(), self.head, &self.ledger)
    }

    /// Appends the record that announces a prune, once its base is durable beside the
    /// journal. Decides by the journal's records alone, as every replica must.
    pub(crate) fn record_prune(
        &mut self,
        seq: u64,
        state: &[u8],
        term: u64,
        now: SystemTime,
    ) -> Result<Head, Error> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        if !self.prunable(seq)? {
            return Ok(self.head);
        }
        let line = self.base_at(seq, state)?.encode()?;
        let Backing::Dir { dir, .. } = &self.backing else {
            return Err(Error::ReadOnly);
        };
        if let Some(cut) = self.cut.filter(|cut| cut.seq == seq) {
            // Announced before, but the file could not follow: only its own base can help.
            if cut.base == Digest::of(&line) {
                fsutil::write_atomic(dir, NEXT_BASE, &[&line]).map_err(Error::io(dir))?;
            }
            return Ok(self.head);
        }
        let body = base::pruned_body(seq, &Digest::of(&line));
        fsutil::write_atomic(dir, NEXT_BASE, &[&line]).map_err(Error::io(dir))?;
        self.write_at(
            vec![Fact::reserved(base::PRUNED, body.clone())],
            false,
            term,
            now,
        )?;
        let at = self.head.seq - u64::from(self.key.is_some());
        self.cut = base::parse_pruned(body.as_bytes(), at, term);
        self.flush()?;
        Ok(self.head)
    }

    /// What stands for the records up to `seq`, from reading them once more.
    fn base_at(&self, seq: u64, state: &[u8]) -> Result<Base, Error> {
        let mut fold = Fold::new(self.base.as_ref());
        let mut cursor = self.cursor_after(self.pruned().seq)?;
        while cursor.seq() < seq {
            fold.add(&mut cursor, self.head, |seq| self.tag(seq))?;
        }
        Ok(fold.finish(state))
    }

    /// Makes the file follow the last recorded prune: a new file with the base and the
    /// records after it takes the journal's name. Does nothing when it already does.
    pub(crate) fn finish_prune(&mut self) -> Result<(), Error> {
        let Backing::Dir { dir, file, .. } = &self.backing else {
            return Ok(());
        };
        let (next, snapshots) = (dir.join(NEXT_BASE), dir.join(SNAPSHOTS));
        let line = match fs::read(&next) {
            Ok(line) => line,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(Error::io(&next)(e)),
        };
        let wanted = self
            .cut
            .filter(|cut| cut.seq > self.pruned().seq && cut.base == Digest::of(&line));
        if let Some(cut) = wanted {
            let base = Base::parse(&line).map_err(|reason| Error::Broken { seq: 1, reason })?;
            let kept = usize::try_from(cut.seq - self.pruned().seq).unwrap_or(usize::MAX);
            let from = self.index.get(kept).map_or(self.end, |entry| entry.offset);
            let (temp, mut new) = fsutil::TempPath::create(dir).map_err(Error::io(dir))?;
            io::Write::write_all(&mut new, &line)
                .and_then(|()| {
                    let rest = ReadFrom::new(file, from).take(self.end - from);
                    io::copy(&mut io::BufReader::with_capacity(1 << 18, rest), &mut new)
                })
                .and_then(|copied| {
                    if copied == self.end - from {
                        new.sync_all()
                    } else {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    }
                })
                .map_err(Error::io(dir))?;
            temp.publish(&dir.join(JOURNAL)).map_err(Error::io(dir))?;
            let synced = fsutil::sync_dir(dir).map_err(Error::io(dir));
            let start = line.len() as u64;
            self.index.drain(..kept);
            self.index.shrink_to_fit();
            for entry in &mut self.index {
                entry.offset = entry.offset - from + start;
            }
            self.end = self.end - from + start;
            self.base = Some(base);
            #[cfg(feature = "transparency")]
            self.tree.prune(cut.seq);
            if let Backing::Dir { file, .. } = &mut self.backing {
                *file = Arc::new(new);
            }
            if synced.is_err() {
                // Until the directory is durable a crash could bring the old file back.
                self.poisoned = true;
                return synced;
            }
        }
        // Older snapshots stand for dropped records. What cannot be removed here is no
        // harm: no reader accepts it, and the next writer tries again.
        let pruned = self.pruned().seq;
        let stale = snapshot_files(&snapshots).unwrap_or_default();
        let kept = stale
            .iter()
            .filter(|(seq, _)| *seq < pruned)
            .filter(|(_, path)| fs::remove_file(path).is_err())
            .count();
        if kept == 0 {
            let _ = fs::remove_file(&next);
        }
        Ok(())
    }

    /// The records from `offset` on: the file this journal opened, or the bytes.
    fn reader_at(&self, offset: u64) -> Box<dyn Read + Send + Sync + '_> {
        match &self.backing {
            Backing::Dir { file, .. } => Box::new(ReadFrom::new(file, offset)),
            Backing::Bytes(bytes) => Box::new(
                usize::try_from(offset)
                    .ok()
                    .and_then(|at| bytes.get(at..))
                    .unwrap_or_default(),
            ),
        }
    }

    /// Refuses a sequence outside `pruned..=head`.
    fn in_range(&self, seq: u64) -> Result<(), Error> {
        let pruned = self.pruned().seq;
        if seq < pruned {
            return Err(Error::Pruned { seq: pruned });
        }
        if seq > self.head.seq {
            return Err(Error::OutOfRange {
                seq,
                head: self.head.seq,
            });
        }
        Ok(())
    }

    /// Reads every record from the first.
    ///
    /// # Errors
    ///
    /// [`Error::Pruned`] when the first records were dropped: start from
    /// [`latest_snapshot`](Self::latest_snapshot). Each item fails with [`Error::Broken`] if the file
    /// changed after the open verified it.
    pub fn records(&self) -> Result<Records<'_>, Error> {
        self.records_after(0)
    }

    /// Reads the records after `seq`; pass a snapshot's sequence to replay what follows it.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] when `seq` is beyond the head, else as [`records`](Self::records).
    pub fn records_after(&self, seq: u64) -> Result<Records<'_>, Error> {
        Ok(Records {
            journal: self,
            cursor: self.cursor_after(seq)?,
            done: false,
        })
    }

    fn cursor_after(&self, seq: u64) -> Result<Cursor<Box<dyn Read + Send + Sync + '_>>, Error> {
        let start = self.start_after(seq)?;
        Cursor::new(self.reader_at(start.offset()), start)
    }

    /// Where to read from to get the records after `seq`.
    fn start_after(&self, seq: u64) -> Result<Start, Error> {
        self.in_range(seq)?;
        if seq > self.pruned().seq {
            let entry = self.entry(seq).ok_or(Error::OutOfRange {
                seq,
                head: self.head.seq,
            })?;
            return Ok(Start::Record(seq, entry));
        }
        Ok(Start::Chain(
            self.index.first().map_or(self.end, |entry| entry.offset),
            self.base.as_ref().map_or(Chain::EMPTY, Base::chain),
        ))
    }

    /// The first bytes of a record's digest; `None` for a record this journal dropped.
    pub(crate) fn tag(&self, seq: u64) -> Option<[u8; 8]> {
        self.entry(seq).map(|entry| entry.tag)
    }

    /// The records after `seq`, readable without this journal, up to the head as it is now.
    #[cfg(feature = "raft")]
    pub(crate) fn pin_after(&self, seq: u64) -> Result<Option<Pinned>, Error> {
        let start = self.start_after(seq)?;
        let Backing::Dir { file, .. } = &self.backing else {
            return Err(Error::ReadOnly);
        };
        Ok((seq < self.head.seq).then(|| Pinned {
            source: ReadFrom::new(file, start.offset()).take(self.end - start.offset()),
            start,
        }))
    }

    /// The file as it is now, and its length up to and including record `seq`.
    #[cfg(feature = "raft")]
    pub(crate) fn image(&self, seq: u64) -> Result<(Arc<File>, u64), Error> {
        self.in_range(seq)?;
        match &self.backing {
            Backing::Dir { file, .. } => {
                let end = self.entry(seq + 1).map_or(self.end, |next| next.offset);
                Ok((Arc::clone(file), end))
            }
            Backing::Bytes(_) => Err(Error::ReadOnly),
        }
    }

    fn entry(&self, seq: u64) -> Option<Entry> {
        let i = seq.checked_sub(self.pruned().seq)?.checked_sub(1)?;
        self.index.get(usize::try_from(i).ok()?).copied()
    }

    /// The digest of record `seq`, re-read from disk and checked against the open.
    fn digest_at(&self, seq: u64) -> Result<Digest, Error> {
        if seq == 0 {
            return Ok(Digest::ZERO);
        }
        self.in_range(seq)?;
        let Some(entry) = self.entry(seq) else {
            return Ok(self.pruned().digest);
        };
        let mut lines = LineReader::new(self.reader_at(entry.offset));
        let digest = match lines.next_line()? {
            Line::Complete(line) => Some(Digest::of(line)),
            _ => None,
        };
        let expected = if seq == self.head.seq {
            digest == Some(self.head.digest)
        } else {
            digest.map(|d| d.tag()) == Some(entry.tag)
        };
        match digest {
            Some(digest) if expected => Ok(digest),
            _ => Err(Error::Broken {
                seq,
                reason: Reason::Changed,
            }),
        }
    }

    /// Checks the journal against a head published earlier.
    ///
    /// Passes when the journal still holds that record, also after it has grown.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when the journal ends before `head`, [`Error::Forked`] when
    /// its record at `head.seq` has another digest, [`Error::Pruned`] when that record was
    /// dropped, [`Error::Io`].
    pub fn check(&self, head: &Head) -> Result<(), Error> {
        if head.seq > self.head.seq {
            return Err(Error::Truncated {
                published: *head,
                journal: self.head,
            });
        }
        let journal = self.digest_at(head.seq)?;
        if journal != head.digest {
            return Err(Error::Forked {
                seq: head.seq,
                published: head.digest,
                journal,
            });
        }
        Ok(())
    }

    /// Stores `state`, the caller's fold of every record up to the head, as a snapshot.
    /// The newest two snapshots are kept.
    ///
    /// Folded state outlives spool erasure: keep [`SpoolRef`](crate::SpoolRef)s in it,
    /// never the personal bytes themselves.
    ///
    /// # Errors
    ///
    /// [`Error::ReadOnly`], [`Error::Io`].
    pub fn snapshot(&mut self, state: &[u8]) -> Result<Head, Error> {
        self.snapshot_target(self.head.seq)?.write(state)
    }

    /// Where a snapshot of the state folded to `seq` goes, so it can be written without
    /// holding the journal.
    pub(crate) fn snapshot_target(&self, seq: u64) -> Result<SnapshotTarget, Error> {
        let Some(dir) = self.dir().filter(|_| !self.read_only) else {
            return Err(Error::ReadOnly);
        };
        self.in_range(seq)?;
        let digest = if seq == self.head.seq {
            self.head.digest
        } else {
            self.digest_at(seq)?
        };
        Ok(SnapshotTarget {
            dir: dir.join(SNAPSHOTS),
            head: Head { seq, digest },
            key: self.key.clone(),
        })
    }

    /// The newest snapshot that belongs to this chain and is intact, if any: a later
    /// [`snapshot`](Self::snapshot), or the state given to [`prune`](Self::prune).
    ///
    /// A snapshot is skipped when its state does not match its digest, or when its head is
    /// not a record of this journal (a copy from another journal, or a cut journal).
    ///
    /// # Errors
    ///
    /// [`Error::Io`], or [`Error::Broken`] if the journal changed after the open.
    pub fn latest_snapshot(&self) -> Result<Option<Snapshot>, Error> {
        let files = match self.dir() {
            Some(dir) => snapshot_files(&dir.join(SNAPSHOTS))?,
            None => Vec::new(),
        };
        for (seq, path) in files {
            if self.in_range(seq).is_err() {
                continue;
            }
            let data = match fs::read(&path) {
                Ok(data) => data,
                // The writer replaced it since the listing.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(Error::io(&path)(e)),
            };
            let Some((head, state)) = snapshot::parse(&data, &self.trust) else {
                continue;
            };
            if head.seq == seq && self.digest_at(seq)? == head.digest {
                return Ok(Some(Snapshot::new(head, state.to_vec())));
            }
        }
        Ok(self
            .base
            .as_ref()
            .map(|base| Snapshot::new(base.head, base.state.clone())))
    }
}

/// Writes `buf` at `end`; `fail` (tests) writes half and fails.
fn write_at(file: &File, end: u64, buf: &[u8], fail: bool) -> io::Result<()> {
    if fail {
        fsutil::write_all_at(file, &buf[..buf.len() / 2], end)?;
        return Err(io::Error::other("injected failure"));
    }
    fsutil::write_all_at(file, buf, end)
}

pub(crate) fn lock(dir: &Path) -> Result<Arc<File>, Error> {
    let path = dir.join(LOCK);
    let file = fsutil::private()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(Error::io(&path))?;
    // A process being spawned holds a copy of every descriptor, this lock included, until
    // it execs: a lock released a moment ago can still be held. Retry for up to 100 ms.
    for _ in 0..20 {
        match file.try_lock() {
            Ok(()) => return Ok(Arc::new(file)),
            Err(TryLockError::WouldBlock) => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(TryLockError::Error(e)) => return Err(Error::io(path)(e)),
        }
    }
    Err(Error::Locked(dir.to_path_buf()))
}

fn with_path(error: Error, path: &Path) -> Error {
    match error {
        Error::Io { path: None, source } => Error::Io {
            path: Some(path.to_path_buf()),
            source,
        },
        other => other,
    }
}

/// A snapshot to write: its directory, its head and the key that signs it.
pub(crate) struct SnapshotTarget {
    dir: PathBuf,
    head: Head,
    key: Option<SigningKey>,
}

impl SnapshotTarget {
    /// Writes `state` at the head and keeps the newest snapshots.
    pub(crate) fn write(self, state: &[u8]) -> Result<Head, Error> {
        let SnapshotTarget { dir, head, key } = self;
        fsutil::create_dir_all(&dir).map_err(Error::io(&dir))?;
        let data = snapshot::encode(head, state, key.as_ref());
        fsutil::write_atomic(&dir, &snapshot::name(head.seq), &[&data]).map_err(Error::io(&dir))?;
        let old: Vec<_> = snapshot_files(&dir)?
            .into_iter()
            .skip(KEEP_SNAPSHOTS)
            .collect();
        for (_, path) in &old {
            fs::remove_file(path).map_err(Error::io(path))?;
        }
        if !old.is_empty() {
            fsutil::sync_dir(&dir).map_err(Error::io(&dir))?;
        }
        Ok(head)
    }
}

/// `<20 digits>.snap` files in `dir`, newest first.
fn snapshot_files(dir: &Path) -> Result<Vec<(u64, PathBuf)>, Error> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(Error::io(dir)(e)),
    };
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(Error::io(dir))?;
        if let Some(seq) = entry.file_name().to_str().and_then(snapshot::seq_of) {
            files.push((seq, entry.path()));
        }
    }
    files.sort_unstable_by_key(|(seq, _)| std::cmp::Reverse(*seq));
    Ok(files)
}

/// Where a read begins.
#[derive(Clone, Copy)]
pub(crate) enum Start {
    /// At a record the index holds, which is read first to check the place.
    Record(u64, Entry),
    /// At an offset where the chain continues.
    Chain(u64, Chain),
}

impl Start {
    fn offset(&self) -> u64 {
        match self {
            Start::Record(_, entry) => entry.offset,
            Start::Chain(offset, _) => *offset,
        }
    }
}

#[cfg(feature = "raft")]
pub(crate) struct Pinned {
    source: io::Take<ReadFrom>,
    start: Start,
}

#[cfg(feature = "raft")]
impl Pinned {
    pub(crate) fn open(self) -> Result<Cursor<io::Take<ReadFrom>>, Error> {
        Cursor::new(self.source, self.start)
    }
}

/// One bounded decoder shared by borrowed journals and pinned Raft prefixes.
pub(crate) struct Cursor<R> {
    lines: LineReader<R>,
    chain: Chain,
}

impl<R: Read> Cursor<R> {
    pub(crate) fn new(source: R, start: Start) -> Result<Self, Error> {
        let mut lines = LineReader::new(source);
        let (seq, entry) = match start {
            Start::Chain(_, chain) => return Ok(Self { lines, chain }),
            Start::Record(seq, entry) => (seq, entry),
        };
        let changed = || Error::Broken {
            seq,
            reason: Reason::Changed,
        };
        let Line::Complete(line) = lines.next_line()? else {
            return Err(changed());
        };
        let digest = Digest::of(line);
        let parsed = record::parse(&line[..line.len() - 1]).map_err(|_| changed())?;
        if digest.tag() != entry.tag || parsed.seq != seq {
            return Err(changed());
        }
        let chain = Chain {
            head: Head { seq, digest },
            term: parsed.term,
        };
        Ok(Self { lines, chain })
    }

    pub(crate) fn seq(&self) -> u64 {
        self.chain.head.seq
    }

    pub(crate) fn chain(&self) -> Chain {
        self.chain
    }

    /// The next record. `tag` gives what the open saw of it, if that is still known; the
    /// link to the next record and `end` check it in any case.
    pub(crate) fn read(
        &mut self,
        end: Head,
        tag: impl FnOnce(u64) -> Option<[u8; 8]>,
        line_read: impl FnOnce(&[u8]),
    ) -> Result<(Parsed, Digest), Error> {
        let seq = self.seq() + 1;
        let changed = Error::Broken {
            seq,
            reason: Reason::Changed,
        };
        let Line::Complete(line) = self.lines.next_line()? else {
            return Err(changed);
        };
        let (parsed, digest) = self.chain.accept(line)?;
        let expected = if seq == end.seq {
            digest == end.digest
        } else {
            tag(seq).is_none_or(|tag| tag == digest.tag())
        };
        if !expected {
            return Err(changed);
        }
        line_read(line);
        Ok((parsed, digest))
    }
}

/// The records of a journal in order; see [`Journal::records`].
///
/// Each line is hashed again and checked against its link and against what the open
/// verified, so a file changed after the open fails instead of yielding forged records.
pub struct Records<'a> {
    journal: &'a Journal,
    cursor: Cursor<Box<dyn Read + Send + Sync + 'a>>,
    done: bool,
}

impl fmt::Debug for Records<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Records")
            .field("next", &(self.cursor.seq() + 1))
            .finish_non_exhaustive()
    }
}

impl Iterator for Records<'_> {
    type Item = Result<Record, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.cursor.seq() >= self.journal.head.seq {
            return None;
        }
        let result = self
            .cursor
            .read(self.journal.head, |seq| self.journal.tag(seq), |_| {})
            .map(|(parsed, digest)| parsed.into_record(digest));
        self.done = result.is_err();
        Some(result)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = usize::try_from(self.journal.head.seq - self.cursor.seq()).ok();
        (0, left)
    }
}

impl OpenOptions {
    /// The keys whose signatures this open trusts: the configured ones and the writer's own.
    /// Empty: any signature that verifies against the key it names.
    pub(crate) fn trust_set(&self) -> Trust {
        let mut keys = self.trust.clone();
        if let Some(key) = &self.key {
            keys.push(key.public_key());
        }
        Trust(keys)
    }
}

/// Scans a whole journal and indexes every record.
#[derive(Default)]
struct Scanned {
    entries: Vec<Entry>,
    #[cfg(feature = "transparency")]
    tree: crate::transparency::Tree,
}

fn scan_indexed(
    reader: impl Read,
    trust: &Trust,
    until: Option<Head>,
) -> Result<(Replay, u64, u64, Scanned), Error> {
    let mut index = Scanned::default();
    let (replay, end, dropped_bytes) = verify::scan(
        reader,
        trust.clone(),
        until.map(|h| h.seq),
        |found| match found {
            #[cfg(feature = "transparency")]
            Found::Base(base) => {
                index.tree = crate::transparency::Tree::from_frontier(base.head.seq, &base.tree);
            }
            #[cfg(not(feature = "transparency"))]
            Found::Base(_) => {}
            Found::Record {
                offset,
                digest,
                #[cfg(feature = "transparency")]
                line,
                ..
            } => {
                #[cfg(feature = "transparency")]
                index.tree.push(crate::fields::record_leaf(line));
                index.entries.push(Entry {
                    offset,
                    tag: digest.tag(),
                });
            }
        },
    )?;
    Ok((replay, end, dropped_bytes, index))
}

/// Ends a scanned journal at its last signature: index, end, head and owed deliveries.
fn cut_at_seal(
    replay: &mut Replay,
    dropped_bytes: &mut u64,
    end: &mut u64,
    index: &mut Vec<Entry>,
) {
    let seal = replay.cut();
    let keep = usize::try_from(seal.head.seq.saturating_sub(replay.start().seq));
    let keep = keep.unwrap_or(usize::MAX);
    if let Some(entry) = index.get(keep) {
        *dropped_bytes += *end - entry.offset;
        *end = entry.offset;
    }
    index.truncate(keep);
}

/// Whether the open ends the journal at the last trusted signature.
fn signed_cut(options: &OpenOptions, read_only: bool, signed: bool, unsigned: u64) -> bool {
    unsigned > 0
        && if read_only {
            !options.trust.is_empty()
        } else {
            signed && options.key.is_some()
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    const _: fn() = || {
        fn shareable<T: Send + Sync>() {}
        shareable::<Journal>();
        shareable::<OpenOptions>();
    };

    #[test]
    fn failed_write_leaves_the_previous_head() {
        let dir = tempfile::tempdir().unwrap();
        let mut journal = Journal::create(dir.path()).unwrap();
        let head = journal.append(Fact::new("k", b"one".to_vec())).unwrap();
        journal.fail_next_write = true;
        assert!(journal.append(Fact::new("k", b"two".to_vec())).is_err());
        assert_eq!(journal.head(), head);
        let next = journal.append(Fact::new("k", b"three".to_vec())).unwrap();
        assert_eq!(next.seq, 2);
        drop(journal);
        let journal = Journal::open_read_only(dir.path()).unwrap();
        assert_eq!(journal.head(), next);
        assert_eq!(journal.dropped_bytes(), 0);
    }
}
