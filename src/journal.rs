//! The journal: a directory with one chained file, a lock, snapshots and a spool.

use std::{
    fmt,
    fs::{self, File, TryLockError},
    io::{self, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};

use crate::{
    Digest, Error, Fact, Head, Outcome, Owed, PublicKey, Reason, Record, SigningKey, Snapshot,
    Spool, fsutil,
    keys::Trust,
    ledger::{self, Ledger},
    record,
    snapshot::{self, KEEP_SNAPSHOTS},
    time,
    verify::{self, Chain, Line, LineReader, Replay, Verified},
};

const JOURNAL: &str = "journal.jsonl";
const LOCK: &str = "LOCK";
const SNAPSHOTS: &str = "snapshots";
const SPOOL: &str = "spool";

type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// Where a verified record starts, and the first 8 bytes of its digest.
#[derive(Clone, Copy)]
struct Entry {
    offset: u64,
    tag: [u8; 8],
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

    /// Open without the writer lock. Appends, snapshots and spool writes fail.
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
    /// is signed, writers without a key cannot open it.
    pub fn sign_with(mut self, key: SigningKey) -> Self {
        self.key = Some(key);
        self
    }

    /// Trust signatures by `key`; call once per key. A reader with trusted keys ends the
    /// journal at the last trusted signature: records after it are not read (see
    /// [`Journal::unsigned`]), and a signature by any other key breaks the journal.
    pub fn trust(mut self, key: PublicKey) -> Self {
        self.trust.push(key);
        self
    }

    /// Opens the journal in `dir`.
    ///
    /// # Errors
    ///
    /// As [`Journal::open`].
    pub fn open(self, dir: impl AsRef<Path>) -> Result<Journal, Error> {
        Journal::open_with(dir.as_ref(), &self)
    }
}

impl fmt::Debug for OpenOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenOptions")
            .field("create", &(self.create != Create::No))
            .field("read_only", &self.read_only)
            .field("signing", &self.key.as_ref().map(SigningKey::public_key))
            .field("trust", &self.trust)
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
pub struct Journal {
    dir: PathBuf,
    file: File,
    _lock: Option<File>,
    clock: Clock,
    read_only: bool,
    poisoned: bool,
    head: Head,
    term: u64,
    end: u64,
    index: Vec<Entry>,
    dropped_bytes: u64,
    spool: Spool,
    ledger: Ledger,
    key: Option<SigningKey>,
    trust: Trust,
    signed_head: Head,
    unsigned: u64,
    #[cfg(test)]
    fail_next_write: bool,
}

impl fmt::Debug for Journal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Journal")
            .field("dir", &self.dir)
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

    fn open_with(dir: &Path, options: &OpenOptions) -> Result<Journal, Error> {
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
            Some(lock(dir)?)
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
        .map_err(Error::io(&path))?;
        if !exists {
            fsutil::sync_dir(dir).map_err(Error::io(dir))?;
        }

        let trust = options.trust_set();
        let mut index = Vec::new();
        let (mut verified, mut end, mut replay) =
            verify::scan(&file, trust.clone(), |offset, _, digest| {
                index.push(Entry {
                    offset,
                    tag: digest.tag(),
                });
            })
            .map_err(|e| with_path(e, &path))?;

        let signed = replay.seal.is_some();
        if !options.read_only && signed && options.key.is_none() {
            return Err(Error::SigningRequired);
        }
        let adopt = !options.read_only && !signed && options.key.is_some() && verified.head.seq > 0;
        // A trusting reader, or a signing writer of a signed journal, ends at the last
        // signature: later records were never acknowledged by a trusted writer.
        let cut = signed_cut(options, signed, verified.unsigned);
        let unsigned = verified.unsigned;
        if cut {
            cut_at_seal(&mut replay, &mut verified, &mut end, &mut index);
        }
        let ledger = replay.ledger.take().unwrap_or_default();

        let mut term = verified.term;
        if !options.read_only {
            if verified.dropped_bytes > 0 {
                file.set_len(end)
                    .and_then(|()| file.sync_data())
                    .map_err(Error::io(&path))?;
            }
            for sub in [SNAPSHOTS, SPOOL] {
                let sub = dir.join(sub);
                fsutil::remove_temp_files(&sub).map_err(Error::io(sub))?;
            }
            term = term.checked_add(1).ok_or(Error::Broken {
                seq: verified.head.seq,
                reason: Reason::Malformed("a term below the maximum"),
            })?;
        }

        Journal {
            dir: dir.to_path_buf(),
            file,
            _lock: lock,
            clock: Arc::clone(&options.clock),
            read_only: options.read_only,
            poisoned: false,
            head: verified.head,
            term,
            end,
            index,
            dropped_bytes: verified.dropped_bytes,
            spool: Spool::new(dir.join(SPOOL), options.read_only),
            ledger,
            key: options.key.clone(),
            trust,
            signed_head: replay.signed_head(),
            unsigned: if options.read_only && !cut {
                0
            } else {
                unsigned
            },
            #[cfg(test)]
            fail_next_write: false,
        }
        .adopted(adopt)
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

    /// Records after the last trusted signature that this journal did not read (a reader
    /// with trusted keys) or dropped at open (a signing writer: a crash between a batch
    /// and its signature, or records no trusted writer wrote).
    #[must_use]
    pub fn unsigned(&self) -> u64 {
        self.unsigned
    }

    /// The directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The last record's sequence and digest. Publish it outside the writer.
    #[must_use]
    pub fn head(&self) -> Head {
        self.head
    }

    /// The number of records.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.head.seq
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
        self.ledger
            .check_settles(facts.iter().filter_map(|f| f.settles.as_ref()))?;
        self.write_at(facts, false, term, time)
    }

    /// The bytes of verified records.
    #[cfg_attr(not(feature = "raft"), allow(dead_code))]
    pub(crate) fn len_bytes(&self) -> u64 {
        self.end
    }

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
            fact.check()?;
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
        self.index.extend(entries);
        self.ledger.commit(effects);
        if self.key.is_some() {
            self.signed_head = head;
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
    /// [`Error::OutOfRange`] when there is no such record, or a read error.
    pub fn record(&self, seq: u64) -> Result<Record, Error> {
        let missing = Error::OutOfRange {
            seq,
            head: self.head.seq,
        };
        if seq == 0 || seq > self.head.seq {
            return Err(missing);
        }
        self.records_after(seq - 1)?.next().unwrap_or(Err(missing))
    }

    fn write(&mut self, buf: &[u8]) -> Result<(), Error> {
        let path = self.dir.join(JOURNAL);
        if let Err(e) = self.write_all(buf) {
            // Back to the last verified end, or refuse further writes until reopened.
            if self
                .file
                .set_len(self.end)
                .and_then(|()| self.file.sync_data())
                .is_err()
            {
                self.poisoned = true;
            }
            return Err(Error::io(path)(e));
        }
        if let Err(e) = self.file.sync_data() {
            // After a failed sync the page cache cannot be trusted; only a reopen can.
            self.poisoned = true;
            return Err(Error::io(path)(e));
        }
        Ok(())
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(self.end))?;
        #[cfg(test)]
        if std::mem::take(&mut self.fail_next_write) {
            self.file.write_all(&buf[..buf.len() / 2])?;
            return Err(io::Error::other("injected failure"));
        }
        self.file.write_all(buf)
    }

    /// Reads every record from the first.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] opening the file. Each item fails with [`Error::Broken`] if the file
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
        if seq > self.head.seq {
            return Err(Error::OutOfRange {
                seq,
                head: self.head.seq,
            });
        }
        let path = self.dir.join(JOURNAL);
        let mut file = File::open(&path).map_err(Error::io(&path))?;
        let chain = if seq == 0 {
            Chain::EMPTY
        } else {
            let entry = self.entry(seq)?;
            file.seek(SeekFrom::Start(entry.offset))
                .map_err(Error::io(&path))?;
            let mut lines = LineReader::new(&mut file);
            let changed = Error::Broken {
                seq,
                reason: Reason::Changed,
            };
            let Line::Complete(line) = lines.next_line().map_err(Error::io(&path))? else {
                return Err(changed);
            };
            let digest = Digest::of(line);
            let parsed = record::parse(&line[..line.len() - 1]).map_err(|_| Error::Broken {
                seq,
                reason: Reason::Changed,
            })?;
            if digest.tag() != entry.tag || parsed.seq != seq {
                return Err(changed);
            }
            let consumed = lines.offset;
            drop(lines);
            file.seek(SeekFrom::Start(entry.offset + consumed))
                .map_err(Error::io(&path))?;
            Chain {
                head: Head { seq, digest },
                term: parsed.term,
            }
        };
        Ok(Records {
            journal: self,
            lines: LineReader::new(file),
            chain,
            done: false,
        })
    }

    fn entry(&self, seq: u64) -> Result<Entry, Error> {
        usize::try_from(seq - 1)
            .ok()
            .and_then(|i| self.index.get(i).copied())
            .ok_or(Error::OutOfRange {
                seq,
                head: self.head.seq,
            })
    }

    /// The digest of record `seq`, re-read from disk and checked against the open.
    fn digest_at(&self, seq: u64) -> Result<Digest, Error> {
        if seq == 0 {
            return Ok(Digest::ZERO);
        }
        let entry = self.entry(seq)?;
        let path = self.dir.join(JOURNAL);
        let mut file = File::open(&path).map_err(Error::io(&path))?;
        file.seek(SeekFrom::Start(entry.offset))
            .map_err(Error::io(&path))?;
        let mut lines = LineReader::new(file);
        let digest = match lines.next_line().map_err(Error::io(&path))? {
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
    /// its record at `head.seq` has another digest, [`Error::Io`].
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
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let dir = self.dir.join(SNAPSHOTS);
        fsutil::create_dir_all(&dir).map_err(Error::io(&dir))?;
        let head = self.head;
        let data = snapshot::encode(head, state, self.key.as_ref());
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

    /// The newest snapshot that belongs to this chain and is intact, if any.
    ///
    /// A snapshot is skipped when its state does not match its digest, or when its head is
    /// not a record of this journal (a copy from another journal, or a cut journal).
    ///
    /// # Errors
    ///
    /// [`Error::Io`], or [`Error::Broken`] if the journal changed after the open.
    pub fn latest_snapshot(&self) -> Result<Option<Snapshot>, Error> {
        let dir = self.dir.join(SNAPSHOTS);
        for (seq, path) in snapshot_files(&dir)? {
            if seq > self.head.seq {
                continue;
            }
            let data = fs::read(&path).map_err(Error::io(&path))?;
            let Some((head, state)) = snapshot::parse(&data, &self.trust) else {
                continue;
            };
            if head.seq == seq && self.digest_at(seq)? == head.digest {
                return Ok(Some(Snapshot::new(head, state.to_vec())));
            }
        }
        Ok(None)
    }
}

fn lock(dir: &Path) -> Result<File, Error> {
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
            Ok(()) => return Ok(file),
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

/// The records of a journal in order; see [`Journal::records`].
///
/// Each line is hashed again and checked against its link and against what the open
/// verified, so a file changed after the open fails instead of yielding forged records.
pub struct Records<'a> {
    journal: &'a Journal,
    lines: LineReader<File>,
    chain: Chain,
    done: bool,
}

impl fmt::Debug for Records<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Records")
            .field("next", &(self.chain.head.seq + 1))
            .finish_non_exhaustive()
    }
}

impl Records<'_> {
    fn read(&mut self, seq: u64) -> Result<Record, Error> {
        let changed = Error::Broken {
            seq,
            reason: Reason::Changed,
        };
        let Line::Complete(line) = self.lines.next_line()? else {
            return Err(changed);
        };
        let (parsed, digest) = self.chain.accept(line)?;
        let expected = if seq == self.journal.head.seq {
            digest == self.journal.head.digest
        } else {
            self.journal.entry(seq)?.tag == digest.tag()
        };
        if !expected {
            return Err(changed);
        }
        Ok(parsed.into_record(digest))
    }
}

impl Iterator for Records<'_> {
    type Item = Result<Record, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.chain.head.seq >= self.journal.head.seq {
            return None;
        }
        let result = self.read(self.chain.head.seq + 1);
        self.done = result.is_err();
        Some(result)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = usize::try_from(self.journal.head.seq - self.chain.head.seq).ok();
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

/// Ends a scanned journal at its last signature: index, end, head and owed deliveries.
fn cut_at_seal(
    replay: &mut Replay,
    verified: &mut Verified,
    end: &mut u64,
    index: &mut Vec<Entry>,
) {
    let seal = replay.cut();
    let keep = usize::try_from(seal.head.seq).unwrap_or(usize::MAX);
    if let Some(entry) = index.get(keep) {
        verified.dropped_bytes += *end - entry.offset;
        *end = entry.offset;
    }
    index.truncate(keep);
    verified.head = seal.head;
    verified.term = seal.term;
}

/// Whether the open ends the journal at the last trusted signature.
fn signed_cut(options: &OpenOptions, signed: bool, unsigned: u64) -> bool {
    unsigned > 0
        && if options.read_only {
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
