//! The Raft log store and the state machine: a file journal on every node.

// openraft's storage traits are async; these files are written synchronously and fsynced.
#![allow(clippy::unused_async_trait_impl)]

use std::{
    collections::BTreeMap,
    fmt::Debug,
    fs::{self, File},
    io::{self, BufRead, BufReader, Cursor, Read, Seek, SeekFrom, Write},
    ops::RangeBounds,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, UNIX_EPOCH},
};

use futures_util::TryStreamExt;
use openraft::{
    EntryPayload, OptionalSend,
    alias::{EntryOf, LogIdOf, SnapshotMetaOf, SnapshotOf, StoredMembershipOf, VoteOf},
    entry::RaftEntry,
    storage::{
        EntryResponder, IOFlushed, LogState, RaftLogReader, RaftLogStorage, RaftSnapshotBuilder,
        RaftStateMachine,
    },
};
use serde::{Deserialize, Serialize};

use super::{Applied, Batch, Payload, TypeConfig};
use crate::{Error, Head, Journal, PublicKey, SigningKey, Verifier, fsutil, record::Fact};

const JOURNAL: &str = "journal.jsonl";
const LOG: &str = "log.jsonl";
const VOTE: &str = "vote.json";
const PURGED: &str = "purged.json";
const SNAPSHOT: &str = "snapshot.json";
const COMMITTED: &str = "committed.json";

type Entry = EntryOf<TypeConfig>;
type LogId = LogIdOf<TypeConfig>;

fn invalid(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> io::Result<Option<T>> {
    match fs::read(path) {
        Ok(data) => serde_json::from_slice(&data).map(Some).map_err(invalid),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn write_json(dir: &Path, name: &str, value: &impl Serialize) -> io::Result<()> {
    let data = serde_json::to_vec(value).map_err(invalid)?;
    fsutil::write_atomic(dir, name, &[&data])
}

/// The Raft log, vote and purge point of one node, in `raft/`.
#[derive(Clone)]
pub(crate) struct LogStore {
    inner: Arc<Mutex<LogInner>>,
    pub(super) worker: Option<tokio::sync::watch::Receiver<()>>,
}

pub(super) fn ownership(dir: &Path) -> Result<Arc<File>, Error> {
    fsutil::create_dir_all(dir).map_err(Error::io(dir))?;
    crate::journal::lock(dir)
}

struct LogInner {
    _owner: Arc<File>,
    dir: PathBuf,
    file: File,
    /// Index → (byte offset of its line, entry).
    entries: BTreeMap<u64, (u64, Entry)>,
    end: u64,
    vote: Option<VoteOf<TypeConfig>>,
    purged: Option<LogId>,
}

/// Stable boundaries observed under the node writer lock, before replay.
#[derive(Clone, Copy, Default)]
pub(super) struct LogBounds {
    pristine: bool,
    purged: Option<LogId>,
}

impl LogStore {
    pub(crate) fn open(dir: &Path, owner: Arc<File>) -> io::Result<LogStore> {
        fsutil::create_dir_all(dir)?;
        fsutil::remove_temp_files(dir)?;
        let vote = read_json(&dir.join(VOTE))?;
        let purged: Option<LogId> = read_json(&dir.join(PURGED))?;
        // An established voter must never restart as a blank log store.
        if vote.is_none() && purged.is_some() {
            return Err(invalid("missing Raft vote after purge"));
        }
        let mut next = match purged {
            Some(id) => id
                .index()
                .checked_add(1)
                .ok_or_else(|| invalid("purge index exhausted"))?,
            None => 0,
        };
        let path = dir.join(LOG);
        let file = fsutil::private()
            .read(true)
            .write(true) // not append: on Windows it forbids truncating the log
            .create(vote.is_none())
            .truncate(false)
            .open(&path)?;
        let mut entries = BTreeMap::new();
        let mut end = 0u64;
        let mut reader = BufReader::new(&file);
        let mut line = Vec::new();
        loop {
            line.clear();
            let n = reader.read_until(b'\n', &mut line)?;
            if n == 0 {
                break;
            }
            if line.last() != Some(&b'\n') {
                // An append that never finished: it was never acknowledged.
                break;
            }
            let entry: Entry = serde_json::from_slice(&line[..n - 1]).map_err(invalid)?;
            let index = entry.index();
            // The marker is durable before purge replaces the file. A crash
            // between those writes leaves an obsolete prefix at real offsets.
            if entries.is_empty() && purged.is_some_and(|id| index <= id.index()) {
                end += n as u64;
                continue;
            }
            if index != next {
                return Err(invalid(format!(
                    "expected Raft log index {next}, found {index}"
                )));
            }
            next = index
                .checked_add(1)
                .ok_or_else(|| invalid("Raft log index exhausted"))?;
            entries.insert(index, (end, entry));
            end += n as u64;
        }
        if vote.is_none() && !entries.is_empty() {
            return Err(invalid("missing Raft vote for an existing log"));
        }
        if file.metadata()?.len() != end {
            file.set_len(end)?;
            file.sync_data()?;
        }
        Ok(LogStore {
            worker: None,
            inner: Arc::new(Mutex::new(LogInner {
                _owner: owner,
                dir: dir.to_path_buf(),
                file,
                entries,
                end,
                vote,
                purged,
            })),
        })
    }

    fn lock(&self) -> io::Result<std::sync::MutexGuard<'_, LogInner>> {
        self.inner
            .lock()
            .map_err(|_| io::Error::other("the log store lock is poisoned"))
    }

    pub(super) fn bounds(&self) -> io::Result<LogBounds> {
        let inner = self.lock()?;
        Ok(LogBounds {
            pristine: inner.entries.is_empty() && inner.vote.is_none() && inner.purged.is_none(),
            purged: inner.purged,
        })
    }
}

impl RaftLogReader<TypeConfig> for LogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry>, io::Error> {
        let inner = self.lock()?;
        Ok(inner
            .entries
            .range(range)
            .map(|(_, (_, entry))| entry.clone())
            .collect())
    }

    async fn read_vote(&mut self) -> Result<Option<VoteOf<TypeConfig>>, io::Error> {
        Ok(self.lock()?.vote)
    }
}

impl RaftLogStorage<TypeConfig> for LogStore {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<TypeConfig>, io::Error> {
        let inner = self.lock()?;
        let last = inner
            .entries
            .values()
            .next_back()
            .map(|(_, entry)| entry.log_id())
            .or(inner.purged);
        Ok(LogState {
            last_purged_log_id: inner.purged,
            last_log_id: last,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    // A hint, not fsynced: a lost or stale marker only means learning the commit from the
    // leader again; it names entries the log already holds durably.
    async fn save_committed(&mut self, committed: Option<LogId>) -> Result<(), io::Error> {
        let inner = self.lock()?;
        let data = serde_json::to_vec(&committed).map_err(invalid)?;
        fsutil::write_replace(&inner.dir, COMMITTED, &data)
    }

    // An unreadable marker, or one naming an entry this log does not hold, is ignored.
    async fn read_committed(&mut self) -> Result<Option<LogId>, io::Error> {
        let inner = self.lock()?;
        let Ok(Some(Some(committed))) = read_json::<Option<LogId>>(&inner.dir.join(COMMITTED))
        else {
            return Ok(None);
        };
        let held = inner
            .entries
            .get(&committed.index())
            .is_some_and(|(_, entry)| entry.log_id() == committed)
            || inner.purged.as_ref() == Some(&committed);
        Ok(held.then_some(committed))
    }

    async fn save_vote(&mut self, vote: &VoteOf<TypeConfig>) -> Result<(), io::Error> {
        let mut inner = self.lock()?;
        write_json(&inner.dir, VOTE, vote)?;
        inner.vote = Some(*vote);
        Ok(())
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: IOFlushed<TypeConfig>,
    ) -> Result<(), io::Error>
    where
        I: IntoIterator<Item = Entry> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let mut inner = self.lock()?;
        let mut buf = Vec::new();
        let mut added = Vec::new();
        for entry in entries {
            let offset = inner.end + buf.len() as u64;
            serde_json::to_writer(&mut buf, &entry).map_err(invalid)?;
            buf.push(b'\n');
            added.push((entry.index(), (offset, entry)));
        }
        let end = inner.end;
        let result = inner
            .file
            .seek(SeekFrom::Start(end))
            .and_then(|_| inner.file.write_all(&buf))
            .and_then(|()| inner.file.sync_data());
        if let Err(e) = result {
            let _ = inner.file.set_len(end);
            callback.io_completed(Err(io::Error::new(e.kind(), e.to_string())));
            return Err(e);
        }
        inner.end += buf.len() as u64;
        inner.entries.extend(added);
        drop(inner);
        callback.io_completed(Ok(()));
        Ok(())
    }

    async fn truncate_after(&mut self, last_log_id: Option<LogId>) -> Result<(), io::Error> {
        let mut inner = self.lock()?;
        let start = last_log_id.map_or(0, |id| id.index() + 1);
        let Some(&(offset, _)) = inner.entries.range(start..).next().map(|(_, v)| v) else {
            return Ok(());
        };
        inner.file.set_len(offset)?;
        inner.file.sync_data()?;
        inner.end = offset;
        inner.entries.retain(|&index, _| index < start);
        Ok(())
    }

    async fn purge(&mut self, log_id: LogId) -> Result<(), io::Error> {
        let mut inner = self.lock()?;
        write_json(&inner.dir, PURGED, &log_id)?;
        inner.purged = Some(log_id);
        inner.entries.retain(|&index, _| index > log_id.index());
        // Rewrite the log with what is left, so it does not grow without end.
        let mut buf = Vec::new();
        let mut kept = BTreeMap::new();
        for (index, (_, entry)) in std::mem::take(&mut inner.entries) {
            let offset = buf.len() as u64;
            serde_json::to_writer(&mut buf, &entry).map_err(invalid)?;
            buf.push(b'\n');
            kept.insert(index, (offset, entry));
        }
        fsutil::write_atomic(&inner.dir, LOG, &[&buf])?;
        inner.file = fsutil::private()
            .read(true)
            .write(true)
            .open(inner.dir.join(LOG))?;
        inner.end = buf.len() as u64;
        inner.entries = kept;
        Ok(())
    }
}

/// What the state machine had applied when it last recorded a snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotRecord {
    last_log_id: Option<LogId>,
    membership: StoredMembershipOf<TypeConfig>,
    /// Journal bytes the snapshot covers.
    len: u64,
    /// The journal head at `len`.
    head: Head,
}

impl SnapshotRecord {
    fn meta(&self) -> SnapshotMetaOf<TypeConfig> {
        SnapshotMetaOf::<TypeConfig> {
            last_log_id: self.last_log_id,
            last_membership: self.membership.clone(),
        }
    }
}

/// The state machine: a file journal written the same way on every node.
#[derive(Clone)]
pub(crate) struct StateMachine {
    inner: Arc<Mutex<SmInner>>,
    tip: Arc<tokio::sync::watch::Sender<Tip>>,
    pub(super) worker: Option<tokio::sync::watch::Receiver<()>>,
}

/// What a follower of the journal waits on: the head, and whether the node stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tip {
    pub(crate) head: Head,
    pub(crate) closed: bool,
}

/// The open descriptor pins the generation. A later append cannot change the
/// captured boundary and replacement cannot redirect an in-flight read.
pub(crate) struct Image {
    pub(super) reader: Box<dyn Read + Send + Sync>,
    pub(super) len: u64,
    pub(super) head: Head,
}

impl Image {
    pub(super) fn received_message(data: Vec<u8>, len: u64, head: Head) -> Self {
        // Request::decode checked the entire frame before handing off ownership.
        let start = data.len() as u64 - len;
        let mut reader = Cursor::new(data);
        reader.set_position(start);
        Self {
            len,
            head,
            reader: Box::new(reader),
        }
    }

    #[cfg(test)]
    pub(super) fn buffered(data: Vec<u8>, head: Head) -> Self {
        Self {
            len: data.len() as u64,
            head,
            reader: Box::new(Cursor::new(data)),
        }
    }

    #[cfg(test)]
    fn received(data: Vec<u8>) -> Self {
        let head = crate::verify(&data[..]).map(|v| v.head).unwrap_or_default();
        Self::buffered(data, head)
    }
}

/// A candidate is never visible by the live name before validation.
struct Stage {
    file: File,
    path: fsutil::TempPath,
}

impl Stage {
    fn receive(dir: &Path, mut source: impl Read, len: u64, quota: u64) -> io::Result<Self> {
        if quota == 0 || len > quota {
            return Err(invalid("snapshot exceeds staging quota"));
        }
        let (path, file) = fsutil::TempPath::create(dir)?;
        let mut stage = Stage { file, path };
        let mut buffer = vec![0; 128 * 1024];
        let mut remaining = len;
        while remaining != 0 {
            let limit = usize::try_from(remaining.min(buffer.len() as u64)).map_err(invalid)?;
            let n = source.read(&mut buffer[..limit])?;
            if n == 0 {
                return Err(invalid("truncated snapshot"));
            }
            #[cfg(test)]
            tests::checkpoint("write")?;
            stage.file.write_all(&buffer[..n])?;
            remaining -= n as u64;
        }
        if source.read(&mut [0])? != 0 {
            return Err(invalid("snapshot length mismatch"));
        }
        #[cfg(test)]
        tests::checkpoint("sync")?;
        stage.file.sync_all()?;
        stage.file.rewind()?;
        Ok(stage)
    }

    fn extends(&mut self, path: &Path, mut len: u64) -> io::Result<()> {
        self.file.rewind()?;
        let mut live = File::open(path)?;
        let mut left = vec![0; 64 * 1024];
        let mut right = vec![0; left.len()];
        while len > 0 {
            let count = usize::try_from(len.min(left.len() as u64)).map_err(invalid)?;
            live.read_exact(&mut left[..count])?;
            self.file.read_exact(&mut right[..count])?;
            if left[..count] != right[..count] {
                return Err(invalid("snapshot forks this node's journal"));
            }
            len -= count as u64;
        }
        Ok(())
    }
}

struct SmInner {
    // Stay exclusive even when there is no open journal during replacement.
    owner: Arc<File>,
    journal_dir: PathBuf,
    raft_dir: PathBuf,
    journal: Option<Journal>,
    applied: Option<LogId>,
    membership: StoredMembershipOf<TypeConfig>,
    snapshot: Option<SnapshotRecord>,
    key: Option<SigningKey>,
    trust: Vec<PublicKey>,
}

impl StateMachine {
    /// Opens the node's journal, cut back to the last snapshot: the committed log after it
    /// is applied again, and applying is deterministic, so no record is lost or doubled.
    pub(crate) fn open(
        journal_dir: &Path,
        raft_dir: &Path,
        key: Option<SigningKey>,
        trust: Vec<PublicKey>,
        bounds: LogBounds,
        owner: Arc<File>,
    ) -> Result<StateMachine, Error> {
        fsutil::create_dir_all(raft_dir).map_err(Error::io(raft_dir))?;
        let snapshot: Option<SnapshotRecord> =
            read_json(&raft_dir.join(SNAPSHOT)).map_err(Error::io(raft_dir))?;
        // OpenRaft checks the applied state after opening both stores. That
        // is too late here, because opening the journal rolls back its suffix.
        let applied = snapshot.as_ref().and_then(|record| record.last_log_id);
        if applied.is_some_and(|id| id.index() == u64::MAX) {
            return Err(Error::io(raft_dir)(invalid("snapshot index exhausted")));
        }
        if let Some(purged) = bounds.purged
            && !applied
                .is_some_and(|id| id == purged || (id.index() > purged.index() && id > purged))
        {
            return Err(Error::io(raft_dir)(invalid(format!(
                "Raft snapshot does not cover purged log {purged}"
            ))));
        }
        let path = journal_dir.join(JOURNAL);
        let on_disk = match fs::metadata(&path) {
            Ok(meta) => meta.len(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(Error::io(&path)(e)),
        };
        let keep = snapshot.as_ref().map_or(0, |s| s.len);
        if snapshot.is_none() && bounds.pristine && on_disk > 0 {
            return Err(Error::AlreadyExists(journal_dir.to_path_buf()));
        }
        if on_disk < keep {
            return Err(Error::Broken {
                seq: snapshot.as_ref().map_or(0, |s| s.head.seq),
                reason: crate::Reason::Changed,
            });
        }
        // Validate the claimed boundary before truncating a suffix. Never allow
        // normal writer recovery to silently trim a damaged snapshot prefix.
        if let Some(record) = &snapshot
            && on_disk > 0
        {
            let file = File::open(&path).map_err(Error::io(&path))?;
            let verified = verifier(key.as_ref(), &trust).verify(file.take(keep))?;
            if verified.head != record.head
                || verified.dropped_bytes != 0
                || ((key.is_some() || !trust.is_empty()) && verified.unsigned > 0)
            {
                return Err(Error::Broken {
                    seq: record.head.seq,
                    reason: crate::Reason::Changed,
                });
            }
        }
        if on_disk > keep {
            let file = fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .map_err(Error::io(&path))?;
            file.set_len(keep)
                .and_then(|()| file.sync_data())
                .map_err(Error::io(&path))?;
        }
        let journal = open_journal(journal_dir, key.as_ref(), &trust, &owner)?;
        if let Some(record) = &snapshot
            && journal.head() != record.head
        {
            return Err(Error::Broken {
                seq: record.head.seq,
                reason: crate::Reason::Changed,
            });
        }
        fsutil::remove_temp_files(journal_dir).map_err(Error::io(journal_dir))?;
        let tip = Tip {
            head: journal.head(),
            closed: false,
        };
        Ok(StateMachine {
            worker: None,
            tip: Arc::new(tokio::sync::watch::Sender::new(tip)),
            inner: Arc::new(Mutex::new(SmInner {
                owner,
                journal_dir: journal_dir.to_path_buf(),
                raft_dir: raft_dir.to_path_buf(),
                journal: Some(journal),
                applied,
                membership: snapshot
                    .as_ref()
                    .map(|s| s.membership.clone())
                    .unwrap_or_default(),
                snapshot,
                key,
                trust,
            })),
        })
    }

    fn lock(&self) -> io::Result<std::sync::MutexGuard<'_, SmInner>> {
        self.inner
            .lock()
            .map_err(|_| io::Error::other("the state machine lock is poisoned"))
    }

    /// The journal head, and whether the node stopped; watch it to wait for new records.
    pub(crate) fn tip(&self) -> tokio::sync::watch::Receiver<Tip> {
        self.tip.subscribe()
    }

    pub(super) fn snapshot_size(
        &self,
        vote: VoteOf<TypeConfig>,
    ) -> io::Result<super::SnapshotSize> {
        let record = self.lock()?.snapshot_record()?;
        let (_, size) = super::wire::snapshot_header(vote, record.meta(), record.head, record.len)?;
        Ok(size)
    }

    /// The journal head.
    pub(crate) fn head(&self) -> Head {
        self.tip.borrow().head
    }

    /// Marks the node stopped: followers end once they have read everything.
    pub(crate) fn close(&self) {
        self.tip.send_modify(|tip| tip.closed = true);
    }

    fn publish(&self, head: Head) {
        self.tip.send_if_modified(|tip| {
            let changed = tip.head != head;
            tip.head = head;
            changed
        });
    }

    /// Runs `f` on the node's journal.
    pub(crate) fn with_journal<T>(&self, f: impl FnOnce(&Journal) -> T) -> Result<T, Error> {
        let inner = self.lock()?;
        let journal = inner
            .journal
            .as_ref()
            .ok_or_else(|| Error::Raft("the journal is being replaced".into()))?;
        Ok(f(journal))
    }
}

fn verifier(key: Option<&SigningKey>, trust: &[PublicKey]) -> Verifier {
    trust
        .iter()
        .copied()
        .chain(key.map(SigningKey::public_key))
        .fold(Verifier::new(), Verifier::trust)
}

fn open_journal(
    dir: &Path,
    key: Option<&SigningKey>,
    trust: &[PublicKey],
    owner: &Arc<File>,
) -> Result<Journal, Error> {
    let mut options = Journal::options().create(true);
    if let Some(key) = key {
        options = options.sign_with(key.clone());
    }
    for public in trust {
        options = options.trust(*public);
    }
    Journal::open_with(dir, &options, Some(Arc::clone(owner)))
}

impl SmInner {
    fn journal(&mut self) -> io::Result<&mut Journal> {
        self.journal
            .as_mut()
            .ok_or_else(|| io::Error::other("the journal is being replaced"))
    }

    fn apply_batch(&mut self, batch: Batch, term: u64) -> io::Result<Applied> {
        // Check in committed order under the same lock as the write, including on replay.
        if let Some(expected) = batch.expected {
            let actual = self.journal()?.head();
            if actual != expected {
                return Ok(Applied::HeadChanged(actual));
            }
        }
        let time = UNIX_EPOCH + Duration::from_millis(batch.time_ms);
        let facts: Result<Vec<Fact>, Error> = match batch.payload {
            Payload::Settlements(items) => self
                .journal()?
                .ledger_ref()
                .outcomes(items)
                .map_err(Error::into_rejection),
            Payload::Entries(entries) if entries.iter().any(|e| e.settles.is_some()) => {
                return Ok(Applied::Rejected(
                    "outcome without a delivery identity".into(),
                ));
            }
            Payload::Entries(entries) | Payload::Facts(entries) => entries
                .into_iter()
                .map(super::WireFact::into_fact)
                .collect(),
        };
        let result = facts.and_then(|facts| {
            self.journal()?
                .apply_batch(facts, term, time)
                .map_err(Error::into_rejection)
        });
        match result {
            Ok(head) => Ok(Applied::Head(head)),
            Err(Error::Rejected(why)) => Ok(Applied::Rejected(why)),
            // A journal that cannot be written stops the node rather than diverge.
            Err(other) => Err(io::Error::other(other.to_string())),
        }
    }

    fn snapshot_record(&self) -> io::Result<SnapshotRecord> {
        let journal = self
            .journal
            .as_ref()
            .ok_or_else(|| io::Error::other("the journal is being replaced"))?;
        Ok(SnapshotRecord {
            last_log_id: self.applied,
            membership: self.membership.clone(),
            len: journal.len_bytes(),
            head: journal.head(),
        })
    }

    fn record_snapshot(&mut self) -> io::Result<SnapshotRecord> {
        let record = self.snapshot_record()?;
        write_json(&self.raft_dir, SNAPSHOT, &record)?;
        self.snapshot = Some(record.clone());
        Ok(record)
    }

    fn snapshot_of(&self, record: &SnapshotRecord) -> io::Result<SnapshotOf<TypeConfig, Image>> {
        Ok(SnapshotOf::<TypeConfig, Image> {
            meta: record.meta(),
            snapshot: Image {
                reader: Box::new(File::open(self.journal_dir.join(JOURNAL))?.take(record.len)),
                len: record.len,
                head: record.head,
            },
        })
    }
}

impl Error {
    /// Rules a replicated batch can break: every node rejects it the same way.
    fn into_rejection(self) -> Error {
        match self {
            Error::InvalidKind(_)
            | Error::ReservedKind(_)
            | Error::InvalidDestinations(_)
            | Error::NotOwed { .. }
            | Error::TooLarge { .. }
            | Error::Clock => Error::Rejected(self.to_string()),
            other => other,
        }
    }
}

impl RaftSnapshotBuilder<TypeConfig> for StateMachine {
    type SnapshotData = Image;

    async fn build_snapshot(&mut self) -> Result<SnapshotOf<TypeConfig, Image>, io::Error> {
        let mut inner = self.lock()?;
        let record = inner.record_snapshot()?;
        inner.snapshot_of(&record)
    }
}

impl RaftStateMachine<TypeConfig> for StateMachine {
    type SnapshotData = Image;
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogId>, StoredMembershipOf<TypeConfig>), io::Error> {
        let inner = self.lock()?;
        Ok((inner.applied, inner.membership.clone()))
    }

    async fn apply<Strm>(&mut self, mut entries: Strm) -> Result<(), io::Error>
    where
        Strm: futures_util::Stream<Item = Result<EntryResponder<TypeConfig>, io::Error>>
            + Unpin
            + OptionalSend,
    {
        while let Some((entry, responder)) = entries.try_next().await? {
            let response = {
                let mut inner = self.lock()?;
                inner.applied = Some(entry.log_id);
                match entry.payload {
                    EntryPayload::Blank => Applied::Nothing,
                    EntryPayload::Normal(batch) => {
                        inner.apply_batch(batch, entry.log_id.committed_leader_id().term)?
                    }
                    EntryPayload::Membership(membership) => {
                        inner.membership =
                            StoredMembershipOf::<TypeConfig>::new(Some(entry.log_id), membership);
                        Applied::Nothing
                    }
                }
            };
            if let Applied::Head(head) = &response {
                self.publish(*head);
            }
            if let Some(responder) = responder {
                responder.send(response);
            }
        }
        Ok(())
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMetaOf<TypeConfig>,
        snapshot: Self::SnapshotData,
    ) -> Result<(), io::Error> {
        let (dir, check, signing_group) = {
            let inner = self.lock()?;
            (
                inner.journal_dir.clone(),
                verifier(inner.key.as_ref(), &inner.trust),
                inner.key.is_some() || !inner.trust.is_empty(),
            )
        };
        let mut stage = Stage::receive(
            &dir,
            snapshot.reader,
            snapshot.len,
            super::MAX_MESSAGE_BYTES as u64,
        )?;
        let verified = check.verify(&stage.file).map_err(invalid)?;
        if verified.head != snapshot.head
            || verified.dropped_bytes > 0
            || (signing_group && verified.unsigned > 0)
        {
            return Err(invalid(
                "snapshot does not match the advertised journal head",
            ));
        }
        let mut inner = self.lock()?;
        if meta.last_log_id.map(|id| id.index) < inner.applied.map(|id| id.index) {
            return Err(invalid("stale snapshot"));
        }
        let path = dir.join(JOURNAL);
        stage.extends(&path, inner.journal()?.len_bytes())?;
        // Until metadata is durable, the previous selection still names a
        // complete prefix of either file. On uncertain publication fail closed.
        #[cfg(test)]
        tests::checkpoint("rename")?;
        drop(stage.file);
        stage.path.publish(&path)?;
        inner.journal = None;
        #[cfg(test)]
        tests::checkpoint("directory")?;
        fsutil::sync_dir(&dir)?;
        let journal =
            open_journal(&dir, inner.key.as_ref(), &inner.trust, &inner.owner).map_err(invalid)?;
        let record = SnapshotRecord {
            last_log_id: meta.last_log_id,
            membership: meta.last_membership.clone(),
            len: snapshot.len,
            head: verified.head,
        };
        #[cfg(test)]
        tests::checkpoint("metadata")?;
        write_json(&inner.raft_dir, SNAPSHOT, &record)?;
        #[cfg(test)]
        tests::checkpoint("selected")?;
        inner.journal = Some(journal);
        inner.applied = meta.last_log_id;
        inner.membership = meta.last_membership.clone();
        inner.snapshot = Some(record);
        drop(inner);
        self.publish(verified.head);
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<SnapshotOf<TypeConfig, Self::SnapshotData>>, io::Error> {
        let inner = self.lock()?;
        match inner.snapshot.clone() {
            Some(record) => inner.snapshot_of(&record).map(Some),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use openraft::{
        StorageError,
        testing::log::{StoreBuilder, Suite},
        type_config::TypeConfigExt,
    };

    use super::*;

    struct Builder;

    impl StoreBuilder<TypeConfig, LogStore, StateMachine, tempfile::TempDir> for Builder {
        async fn build(
            &self,
        ) -> Result<(tempfile::TempDir, LogStore, StateMachine), StorageError<TypeConfig>> {
            let failed = |e: String| StorageError::read(TypeConfig::err_from_string(e));
            let dir = tempfile::tempdir().map_err(|e| failed(e.to_string()))?;
            let owner =
                ownership(&dir.path().join("journal")).map_err(|e| failed(e.to_string()))?;
            let log = LogStore::open(&dir.path().join("raft"), owner.clone())
                .map_err(|e| failed(e.to_string()))?;
            let state = StateMachine::open(
                &dir.path().join("journal"),
                &dir.path().join("raft"),
                None,
                Vec::new(),
                LogBounds {
                    pristine: true,
                    purged: None,
                },
                owner,
            )
            .map_err(|e| failed(e.to_string()))?;
            Ok((dir, log, state))
        }
    }

    fn journal_of(facts: &[&str]) -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let mut journal = Journal::options()
            .create(true)
            .clock(|| UNIX_EPOCH + Duration::from_secs(1_796_083_200))
            .open(dir.path())
            .unwrap();
        for body in facts {
            journal
                .append(Fact::new("k", body.as_bytes().to_vec()))
                .unwrap();
        }
        drop(journal);
        fs::read(dir.path().join(JOURNAL)).unwrap()
    }

    #[test]
    fn both_stores_hold_the_writer_lock_across_replacement() {
        TypeConfig::run(async {
            let (dir, log, state) = Builder.build().await.unwrap();
            let path = dir.path().join("journal");
            // Stop exactly at the instant where a replacement closes the old journal.
            state.lock().unwrap().journal = None;
            assert!(matches!(Journal::open(&path), Err(Error::Locked(_))));
            drop(log);
            assert!(matches!(Journal::open(&path), Err(Error::Locked(_))));
            drop(state);
            drop(Journal::open(&path).unwrap());
            let (dir, log, state) = Builder.build().await.unwrap();
            drop(state);
            assert!(matches!(
                Journal::open(dir.path().join("journal")),
                Err(Error::Locked(_))
            ));
            drop(log);
            Journal::open(dir.path().join("journal")).unwrap();
        });
    }

    #[test]
    fn invalid_snapshot_boundaries_preserve_the_original_journal() {
        let dir = tempfile::tempdir().unwrap();
        let data = journal_of(&["a", "b"]);
        let journal = dir.path().join("journal");
        let raft = dir.path().join("raft");
        fs::create_dir_all(&journal).unwrap();
        fs::create_dir_all(&raft).unwrap();
        let path = journal.join(JOURNAL);
        fs::write(&path, &data).unwrap();
        let first = journal_of(&["a"]).len() as u64;
        for len in [first - 1, first, data.len() as u64 + 1] {
            let snapshot = SnapshotRecord {
                last_log_id: None,
                membership: StoredMembershipOf::<TypeConfig>::default(),
                len,
                head: Head::EMPTY,
            };
            write_json(&raft, SNAPSHOT, &snapshot).unwrap();
            assert!(
                StateMachine::open(
                    &journal,
                    &raft,
                    None,
                    vec![],
                    LogBounds::default(),
                    ownership(&journal).unwrap()
                )
                .is_err()
            );
            assert_eq!(fs::read(&path).unwrap(), data);
        }
    }

    thread_local! {
        static INTERRUPT: std::cell::Cell<&'static str> = const {std::cell::Cell::new("")};
    }

    pub(super) fn checkpoint(step: &str) -> io::Result<()> {
        if INTERRUPT.get() == step {
            return Err(io::Error::other("injected snapshot I/O failure"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn publication_faults_restart_at_a_complete_selection() {
        let old = journal_of(&["a"]);
        let next = journal_of(&["a", "b"]);
        let meta = SnapshotMetaOf::<TypeConfig>::default();
        for step in [
            "write",
            "sync",
            "rename",
            "directory",
            "metadata",
            "selected",
        ] {
            let (dir, log, mut state) = Builder.build().await.unwrap();
            let path = dir.path().join("journal");
            state
                .install_snapshot(&meta, Image::received(old.clone()))
                .await
                .unwrap();
            INTERRUPT.set(step);
            let result = state
                .install_snapshot(&meta, Image::received(next.clone()))
                .await;
            INTERRUPT.set("");
            assert!(result.is_err());
            assert!(matches!(Journal::open(&path), Err(Error::Locked(_))));
            assert!(ownership(&path).is_err());
            drop((state, log));
            let mut reopened = StateMachine::open(
                &path,
                &dir.path().join("raft"),
                None,
                vec![],
                LogBounds::default(),
                ownership(&path).unwrap(),
            )
            .unwrap();
            let expected = if step == "selected" { &next } else { &old };
            assert_eq!(fs::read(path.join(JOURNAL)).unwrap(), *expected, "{step}");
            assert_eq!(reopened.head(), crate::verify(&expected[..]).unwrap().head);
            reopened
                .install_snapshot(&meta, Image::received(next.clone()))
                .await
                .unwrap();
            assert_eq!(fs::read(path.join(JOURNAL)).unwrap(), next);
        }
    }

    #[tokio::test]
    async fn staged_transfer_rejects_bad_lengths_and_cancellation() {
        let (dir, _log, mut state) = Builder.build().await.unwrap();
        let meta = SnapshotMetaOf::<TypeConfig>::default();
        let old = journal_of(&["a"]);
        let next = journal_of(&["a", "b"]);
        let len = next.len() as u64;
        state
            .install_snapshot(&meta, Image::received(old.clone()))
            .await
            .unwrap();
        let path = dir.path().join("journal");
        for (declared, quota) in [(len, 0), (len, len - 1), (len + 1, len + 1), (len - 1, len)] {
            assert!(Stage::receive(&path, &next[..], declared, quota).is_err());
        }
        for at in [0, len / 2, len] {
            let failed = (&next[..]).take(at).chain(FailingReader);
            assert!(Stage::receive(&path, failed, len, len).is_err());
            assert_eq!(fs::read(path.join(JOURNAL)).unwrap(), old);
            assert!(fs::read_dir(&path).unwrap().all(|f| {
                !f.unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".tmp-")
            }));
        }
        state
            .install_snapshot(&meta, Image::received(next.clone()))
            .await
            .unwrap();
        assert_eq!(fs::read(path.join(JOURNAL)).unwrap(), next);
    }

    struct FailingReader;
    impl Read for FailingReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("transfer cancelled"))
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn a_paused_snapshot_stream_leaves_the_majority_writable() {
        use crate::raft::{LocalNetwork, RaftJournal};
        use std::os::unix::net::UnixStream;
        let dir = tempfile::tempdir().unwrap();
        let network = LocalNetwork::new();
        let key = SigningKey::from_bytes(&[7; 32]);
        let mut nodes = Vec::new();
        for id in 1..=3 {
            let node = RaftJournal::options()
                .sign_with(key.clone())
                .snapshot_every(1)
                .open(id, dir.path().join(id.to_string()), network.transport(id))
                .await
                .unwrap();
            network.add(&node);
            nodes.push(node);
        }
        let wait = Duration::from_secs(20);
        nodes[0]
            .initialize([(1, "1"), (2, "2"), (3, "3")])
            .await
            .unwrap();
        let id = nodes[0].wait_for_leader(wait).await.unwrap();
        let leader = nodes.iter().find(|node| node.id() == id).unwrap();
        let head = leader
            .append(Fact::new("one", vec![42; 64 * 1024]).owe("out"))
            .await
            .unwrap();
        let mut state = leader.state.clone();
        let mut snapshot = tokio::time::timeout(wait, async {
            loop {
                if let Some(s) = state.get_current_snapshot().await.unwrap()
                    && s.snapshot.head == head
                {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let path = dir.path().join("receiver");
        let mut receiver = StateMachine::open(
            &path,
            &dir.path().join("logs"),
            Some(key.clone()),
            vec![],
            LogBounds {
                pristine: true,
                purged: None,
            },
            ownership(&path).unwrap(),
        )
        .unwrap();
        // Connected descriptors give this private adapter one trusted stream.
        // Hold the receiver after one byte, while the sender still owns its pin.
        let (mut tx, rx) = UnixStream::pair().unwrap();
        let mut source = std::mem::replace(&mut snapshot.snapshot.reader, Box::new(rx));
        io::copy(&mut source.by_ref().take(1), &mut tx).unwrap();
        let start = std::time::Instant::now();
        let later = tokio::time::timeout(wait, leader.append(Fact::new("two", vec![])))
            .await
            .unwrap()
            .unwrap();
        eprintln!("append with paused stream {:?}", start.elapsed());
        let sender = tokio::task::spawn_blocking(move || io::copy(&mut source, &mut tx).unwrap());
        receiver
            .install_snapshot(&snapshot.meta, snapshot.snapshot)
            .await
            .unwrap();
        sender.await.unwrap();
        assert_eq!(receiver.head(), head);
        assert_ne!(head, later);
        assert_eq!(
            receiver.with_journal(Journal::owed).unwrap(),
            leader.owed().unwrap()
        );
        assert_eq!(
            receiver.with_journal(|j| j.signers().to_vec()).unwrap(),
            [key.public_key()]
        );
        let mismatched = Image::buffered(fs::read(path.join(JOURNAL)).unwrap(), later);
        assert!(
            receiver
                .install_snapshot(&snapshot.meta, mismatched)
                .await
                .is_err()
        );
        assert_eq!(receiver.head(), head);
        for node in nodes {
            node.shutdown().await.unwrap();
        }
    }

    // Make an append at the last possible moment, after the last byte
    // has reached staging but before the stream confirms EOF.
    struct AppendAtEnd(StateMachine);
    impl Read for AppendAtEnd {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.0
                .lock()?
                .journal()?
                .append(Fact::new("later", vec![]))
                .map_err(invalid)?;
            Ok(0)
        }
    }

    #[tokio::test]
    async fn a_concurrent_append_prevents_replacing_the_live_prefix() {
        let (dir, _log, mut receiver) = Builder.build().await.unwrap();
        let meta = SnapshotMetaOf::<TypeConfig>::default();
        let mut candidate = Image::received(journal_of(&["other", "future"]));
        candidate.reader = Box::new(candidate.reader.chain(AppendAtEnd(receiver.clone())));
        assert!(receiver.install_snapshot(&meta, candidate).await.is_err());
        let bytes = fs::read(dir.path().join("journal").join(JOURNAL)).unwrap();
        let verified = crate::verify(&bytes[..]).unwrap();
        assert_eq!(verified.head.seq, 1);
        assert_eq!(verified.head, receiver.with_journal(Journal::head).unwrap());
    }

    #[tokio::test]
    async fn an_untrusted_signature_cannot_select_a_generation() {
        let (dir, _log, mut receiver) = Builder.build().await.unwrap();
        receiver
            .lock()
            .unwrap()
            .trust
            .push(SigningKey::from_bytes(&[1; 32]).public_key());
        let input = tempfile::tempdir().unwrap();
        let mut journal = Journal::options()
            .create(true)
            .sign_with(SigningKey::from_bytes(&[2; 32]))
            .open(input.path())
            .unwrap();
        let head = journal.append(Fact::new("k", vec![42])).unwrap();
        let image = Image::buffered(fs::read(input.path().join(JOURNAL)).unwrap(), head);
        assert!(
            receiver
                .install_snapshot(&SnapshotMetaOf::<TypeConfig>::default(), image)
                .await
                .is_err()
        );
        assert_eq!(
            fs::metadata(dir.path().join("journal").join(JOURNAL))
                .unwrap()
                .len(),
            0
        );
    }

    #[tokio::test]
    async fn pinned_snapshot_excludes_later_appends() {
        transfer_fixture(2, 32, true).await;
    }

    #[tokio::test]
    #[ignore = "writes over 1.6 GiB; run in release mode"]
    async fn transfer_beyond_one_message() {
        transfer_fixture(100, 6 << 20, false).await;
    }

    #[tokio::test]
    #[ignore = "buffers an 800 MiB message and writes over 1.6 GiB"]
    async fn snapshot_message_beyond_base64() {
        transfer_fixture(100, 6 << 20, true).await;
    }

    async fn transfer_fixture(records: usize, size: usize, via_wire: bool) {
        let (_source, _log, mut source) = Builder.build().await.unwrap();
        let (dest, _other, mut receiver) = Builder.build().await.unwrap();
        for _ in 0..records {
            source
                .lock()
                .unwrap()
                .journal()
                .unwrap()
                .append(Fact::new("k", vec![42; size]).owe("out"))
                .unwrap();
        }
        let expected = source.with_journal(Journal::head).unwrap();
        let mut snapshot = source.build_snapshot().await.unwrap();
        let len = snapshot.snapshot.len;
        if records == 100 {
            assert!(len >= 800 << 20);
        }
        snapshot.snapshot.reader =
            Box::new(snapshot.snapshot.reader.chain(AppendAtEnd(source.clone())));
        let start = std::time::Instant::now();
        receiver
            .install_snapshot(&snapshot.meta, snapshot.snapshot)
            .await
            .unwrap();
        eprintln!("transferred {len} bytes in {:?}", start.elapsed());
        assert_eq!(receiver.head(), expected);
        assert_eq!(receiver.with_journal(Journal::owed).unwrap().len(), records);
        assert_eq!(
            fs::metadata(dest.path().join("journal").join(JOURNAL))
                .unwrap()
                .len(),
            len
        );
        let latest = source.build_snapshot().await.unwrap();
        if via_wire {
            use crate::raft::wire::{self, Request};
            let vote = VoteOf::<TypeConfig>::new(1, 1);
            let estimate = source.snapshot_size(vote).unwrap();
            let start = std::time::Instant::now();
            let message = wire::encode_image(vote, latest).await.unwrap();
            assert_eq!(estimate.message_bytes, message.len() as u64);
            let Request::Snapshot {
                meta, head, len, ..
            } = Request::decode(&message).unwrap()
            else {
                panic!("expected snapshot");
            };
            assert_eq!(len, estimate.journal_bytes);
            let image = Image::received_message(message, len, head);
            receiver.install_snapshot(&meta, image).await.unwrap();
            eprintln!(
                "{estimate:?} encoded, decoded and installed in {:?}",
                start.elapsed()
            );
        } else {
            receiver
                .install_snapshot(&latest.meta, latest.snapshot)
                .await
                .unwrap();
        }
        assert_eq!(receiver.head(), source.with_journal(Journal::head).unwrap());
        assert_eq!(
            receiver.with_journal(Journal::owed).unwrap(),
            source.with_journal(Journal::owed).unwrap()
        );
    }

    #[test]
    fn a_snapshot_must_verify_and_extend_the_journal() {
        TypeConfig::run(async {
            let dir = tempfile::tempdir().unwrap();
            let mut state = StateMachine::open(
                &dir.path().join("journal"),
                &dir.path().join("raft"),
                None,
                Vec::new(),
                LogBounds {
                    pristine: true,
                    purged: None,
                },
                ownership(&dir.path().join("journal")).unwrap(),
            )
            .unwrap();
            let meta = SnapshotMetaOf::<TypeConfig>::default();
            let good = journal_of(&["a", "b"]);
            state
                .install_snapshot(&meta, Image::received(good.clone()))
                .await
                .unwrap();
            assert_eq!(state.with_journal(Journal::len).unwrap(), 2);

            let mut flipped = journal_of(&["a", "b", "c"]);
            let at = flipped.len() / 2;
            flipped[at] ^= 1;
            let other = journal_of(&["x", "y", "z"]);
            for bad in [flipped, other, good[..good.len() - 3].to_vec()] {
                assert!(
                    state
                        .install_snapshot(&meta, Image::received(bad))
                        .await
                        .is_err()
                );
                let bytes = fs::read(dir.path().join("journal").join(JOURNAL)).unwrap();
                assert_eq!(bytes, good, "the journal is unchanged");
            }
            let longer = journal_of(&["a", "b", "c"]);
            state
                .install_snapshot(&meta, Image::received(longer))
                .await
                .unwrap();
            assert_eq!(state.with_journal(Journal::len).unwrap(), 3);
        });
    }

    #[test]
    fn the_stores_meet_openrafts_storage_contracts() {
        TypeConfig::run(async {
            Suite::test_all(Builder).await.unwrap();
        });
    }
}
