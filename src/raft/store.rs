//! The Raft log store and the state machine: a file journal on every node.

// openraft's storage traits are async; these files are written synchronously and fsynced.
#![allow(clippy::unused_async_trait_impl)]

use std::{
    collections::BTreeMap,
    fmt::Debug,
    fs::{self, File},
    io::{self, BufRead, BufReader, Read},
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
use crate::{Error, Fact, Head, Journal, OpenOptions, PublicKey, Reason, SigningKey, fsutil};

const JOURNAL: &str = "journal.jsonl";
const LOG: &str = "log.jsonl";
const VOTE: &str = "vote.json";
const PURGED: &str = "purged.json";
const SNAPSHOT: &str = "snapshot.json";
/// The snapshot being installed, until the journal has its name.
const NEXT_SNAPSHOT: &str = "snapshot.next.json";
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
        let result =
            fsutil::write_all_at(&inner.file, &buf, end).and_then(|()| inner.file.sync_data());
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
        // Rewrite the log with what is left, so it does not grow without end. Memory follows
        // the disk: after a failure readers must still find every entry.
        let mut buf = Vec::new();
        let mut kept = BTreeMap::new();
        for (&index, (_, entry)) in inner.entries.range(log_id.index() + 1..) {
            let offset = buf.len() as u64;
            serde_json::to_writer(&mut buf, entry).map_err(invalid)?;
            buf.push(b'\n');
            kept.insert(index, (offset, entry.clone()));
        }
        write_json(&inner.dir, PURGED, &log_id)?;
        fsutil::write_atomic(&inner.dir, LOG, &[&buf])?;
        inner.file = fsutil::private()
            .read(true)
            .write(true)
            .open(inner.dir.join(LOG))?;
        inner.purged = Some(log_id);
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
    /// The journal head then.
    head: Head,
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

/// A journal up to a head: the start of this node's file, or one received in full. The
/// open file pins it, so later appends, prunes and installs do not change it.
pub(crate) struct Image {
    file: Arc<File>,
    pub(super) len: u64,
    pub(super) head: Head,
    /// The name of a received file, until it is installed.
    staged: Option<fsutil::TempPath>,
}

impl Image {
    pub(super) fn received(file: File, path: fsutil::TempPath, len: u64, head: Head) -> Self {
        Self {
            file: Arc::new(file),
            len,
            head,
            staged: Some(path),
        }
    }

    /// At most `max` bytes from `offset` on; none at the end.
    pub(super) fn read(&self, offset: u64, max: usize) -> io::Result<Vec<u8>> {
        let left = self.len.saturating_sub(offset).min(max as u64);
        let mut chunk = vec![0; usize::try_from(left).map_err(invalid)?];
        fsutil::ReadFrom::new(&self.file, offset).read_exact(&mut chunk)?;
        Ok(chunk)
    }

    /// The file under a temporary name in `dir`, complete on disk.
    fn stage(self, dir: &Path) -> io::Result<(fsutil::TempPath, Arc<File>)> {
        let (path, file) = if let Some(path) = self.staged {
            (path, self.file)
        } else {
            let (path, mut file) = fsutil::TempPath::create(dir)?;
            let mut source = fsutil::ReadFrom::new(&self.file, 0).take(self.len);
            io::copy(&mut source, &mut file)?;
            (path, Arc::new(file))
        };
        file.sync_all()?;
        if file.metadata()?.len() != self.len {
            return Err(invalid("snapshot length mismatch"));
        }
        Ok((path, file))
    }
}

struct SmInner {
    owner: Arc<File>,
    journal_dir: PathBuf,
    raft_dir: PathBuf,
    journal: Journal,
    applied: Option<LogId>,
    membership: StoredMembershipOf<TypeConfig>,
    snapshot: Option<SnapshotRecord>,
    options: OpenOptions,
}

/// Whether the journal ends exactly at `head`, signed if the group signs.
fn ends_at(journal: &Journal, options: &OpenOptions, head: Head) -> Result<(), Error> {
    let unsigned = options.trust_set().required() && journal.signed_head() != head;
    if journal.head() != head || journal.dropped_bytes() > 0 || unsigned {
        return Err(Error::Broken {
            seq: head.seq,
            reason: Reason::Changed,
        });
    }
    Ok(())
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
        let at = |e: io::Error| Error::io(raft_dir)(e);
        fsutil::create_dir_all(raft_dir).map_err(at)?;
        let options = trust.into_iter().fold(
            key.into_iter()
                .fold(Journal::options().create(true), OpenOptions::sign_with),
            OpenOptions::trust,
        );
        let path = journal_dir.join(JOURNAL);
        let on_disk = match fs::metadata(&path) {
            Ok(meta) => meta.len(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(Error::io(&path)(e)),
        };
        let open = |snapshot: Option<&SnapshotRecord>| {
            // OpenRaft checks the applied state after opening both stores. That is too
            // late here: opening the journal drops what follows the snapshot.
            let applied = snapshot.and_then(|record| record.last_log_id);
            covers(applied, bounds.purged).map_err(at)?;
            if snapshot.is_none() && bounds.pristine && on_disk > 0 {
                return Err(Error::AlreadyExists(journal_dir.to_path_buf()));
            }
            let head = snapshot.map_or(Head::EMPTY, |record| record.head);
            let options = options.clone().until(head);
            let journal = Journal::open_with(journal_dir, &options, Some(Arc::clone(&owner)))?;
            ends_at(&journal, &options, head)?;
            Ok(journal)
        };
        // An install names its snapshot before the journal it belongs to takes its place.
        let next: Option<SnapshotRecord> = read_json(&raft_dir.join(NEXT_SNAPSHOT)).map_err(at)?;
        let installed = match next {
            Some(record) => match open(Some(&record)) {
                Ok(journal) => Some((journal, record)),
                Err(Error::Broken { .. }) => None,
                Err(e) => return Err(e),
            },
            None => None,
        };
        let (mut journal, snapshot) = if let Some((journal, record)) = installed {
            promote(raft_dir).map_err(at)?;
            (journal, Some(record))
        } else {
            let record: Option<SnapshotRecord> = read_json(&raft_dir.join(SNAPSHOT)).map_err(at)?;
            (open(record.as_ref())?, record)
        };
        let _ = fs::remove_file(raft_dir.join(NEXT_SNAPSHOT));
        journal.defer_sync();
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
                journal,
                applied: snapshot.as_ref().and_then(|s| s.last_log_id),
                membership: snapshot
                    .as_ref()
                    .map(|s| s.membership.clone())
                    .unwrap_or_default(),
                snapshot,
                options,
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
        Ok(f(&self.lock()?.journal))
    }

    /// A file beside the journal to receive a snapshot in.
    pub(super) fn stage(&self) -> io::Result<(fsutil::TempPath, File)> {
        let dir = self.lock()?.journal_dir.clone();
        fsutil::TempPath::create(&dir)
    }
}

/// Refuses a snapshot that leaves a gap to the purged log.
fn covers(applied: Option<LogId>, purged: Option<LogId>) -> io::Result<()> {
    if applied.is_some_and(|id| id.index() == u64::MAX) {
        return Err(invalid("snapshot index exhausted"));
    }
    match purged {
        Some(purged)
            if !applied
                .is_some_and(|id| id == purged || (id.index() > purged.index() && id > purged)) =>
        {
            Err(invalid(format!(
                "Raft snapshot does not cover purged log {purged}"
            )))
        }
        _ => Ok(()),
    }
}

/// Makes the installed snapshot the current one.
fn promote(raft_dir: &Path) -> io::Result<()> {
    fs::rename(raft_dir.join(NEXT_SNAPSHOT), raft_dir.join(SNAPSHOT))?;
    fsutil::sync_dir(raft_dir)
}

impl SmInner {
    fn apply_batch(&mut self, batch: Batch, term: u64) -> io::Result<Applied> {
        // Check in committed order under the same lock as the write, including on replay.
        if let Some(expected) = batch.expected {
            let actual = self.journal.head();
            if actual != expected {
                return Ok(Applied::HeadChanged(actual));
            }
        }
        let time = UNIX_EPOCH + Duration::from_millis(batch.time_ms);
        let result = match batch.payload {
            Payload::Entries(entries) => entries
                .into_iter()
                .map(super::WireFact::into_fact)
                .collect::<Result<Vec<Fact>, Error>>()
                .and_then(|facts| self.journal.apply_batch(facts, term, time)),
            Payload::Settlements(items) => self
                .journal
                .ledger_ref()
                .outcomes(items)
                .and_then(|facts| self.journal.apply_batch(facts, term, time)),
            Payload::Prune { seq, state } => {
                super::decode(&state).and_then(|state| self.prune(seq, &state, term, time))
            }
        };
        match result {
            Ok(head) => Ok(Applied::Head(head)),
            Err(e) if e.is_rejection() => Ok(Applied::Rejected(e.to_string())),
            // A journal that cannot be written stops the node rather than diverge.
            Err(other) => Err(io::Error::other(other.to_string())),
        }
    }

    /// Records the prune, then the snapshot that has it, and only then drops the records:
    /// a restart at any point applies the prune again or finds it done.
    fn prune(
        &mut self,
        seq: u64,
        state: &[u8],
        term: u64,
        time: std::time::SystemTime,
    ) -> Result<Head, Error> {
        let head = self.journal.record_prune(seq, state, term, time)?;
        #[cfg(test)]
        tests::checkpoint("snapshot")?;
        self.record_snapshot()?;
        #[cfg(test)]
        tests::checkpoint("rewrite")?;
        self.journal.finish_prune()?;
        Ok(head)
    }

    /// Makes what was applied so far durable. Until then the journal lives by the log.
    fn record_snapshot(&mut self) -> io::Result<()> {
        self.journal.flush().map_err(io::Error::other)?;
        let record = SnapshotRecord {
            last_log_id: self.applied,
            membership: self.membership.clone(),
            head: self.journal.head(),
        };
        write_json(&self.raft_dir, SNAPSHOT, &record)?;
        self.snapshot = Some(record);
        Ok(())
    }

    fn current_snapshot(&self) -> io::Result<Option<SnapshotOf<TypeConfig, Image>>> {
        let Some(record) = &self.snapshot else {
            return Ok(None);
        };
        let (file, len) = self
            .journal
            .image(record.head.seq)
            .map_err(io::Error::other)?;
        Ok(Some(SnapshotOf::<TypeConfig, Image> {
            meta: SnapshotMetaOf::<TypeConfig> {
                last_log_id: record.last_log_id,
                last_membership: record.membership.clone(),
            },
            snapshot: Image {
                file,
                len,
                head: record.head,
                staged: None,
            },
        }))
    }
}

impl Error {
    /// Whether a replicated batch broke a rule: every node rejects it the same way.
    fn is_rejection(&self) -> bool {
        matches!(
            self,
            Error::InvalidKind(_)
                | Error::ReservedKind(_)
                | Error::InvalidDestinations(_)
                | Error::NotOwed { .. }
                | Error::TooLarge { .. }
                | Error::Pruned { .. }
                | Error::Owing { .. }
                | Error::OutOfRange { .. }
                | Error::Clock
                | Error::Rejected(_)
        )
    }
}

impl RaftSnapshotBuilder<TypeConfig> for StateMachine {
    type SnapshotData = Image;

    async fn build_snapshot(&mut self) -> Result<SnapshotOf<TypeConfig, Image>, io::Error> {
        let mut inner = self.lock()?;
        inner.record_snapshot()?;
        inner
            .current_snapshot()?
            .ok_or_else(|| io::Error::other("no snapshot was recorded"))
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
                // An entry the log failed to return must stop the node, not be skipped.
                let next = inner.applied.map_or(0, |last| last.index + 1);
                #[cfg(test)]
                let next = if tests::SPARSE.get() {
                    entry.log_id.index
                } else {
                    next
                };
                if entry.log_id.index != next {
                    return Err(invalid("a log entry is missing"));
                }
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
        let (dir, options, owner, live) = {
            let inner = self.lock()?;
            (
                inner.journal_dir.clone(),
                inner.options.clone(),
                Arc::clone(&inner.owner),
                inner.journal.head(),
            )
        };
        let head = snapshot.head;
        // Verifying a long journal takes a while: not on a thread that serves the node.
        let verify = move || -> Result<_, Error> {
            let (path, file) = snapshot.stage(&dir)?;
            let mut journal = Journal::staged(&dir, file, &options, owner)?;
            ends_at(&journal, &options, head)?;
            match journal.check(&live) {
                // Pruned: the group moved on without this node, whose records are all in
                // the base.
                Ok(()) | Err(Error::Pruned { .. }) => {}
                Err(e) => return Err(e),
            }
            journal.defer_sync();
            Ok((path, journal, dir))
        };
        let (path, journal, dir) = tokio::task::spawn_blocking(verify)
            .await
            .map_err(io::Error::other)?
            .map_err(invalid)?;
        let mut inner = self.lock()?;
        if meta.last_log_id.map(|id| id.index) < inner.applied.map(|id| id.index)
            || inner.journal.head() != live
        {
            return Err(invalid("stale snapshot"));
        }
        let record = SnapshotRecord {
            last_log_id: meta.last_log_id,
            membership: meta.last_membership.clone(),
            head,
        };
        #[cfg(test)]
        tests::checkpoint("next")?;
        write_json(&inner.raft_dir, NEXT_SNAPSHOT, &record)?;
        #[cfg(test)]
        tests::checkpoint("journal")?;
        path.publish(&dir.join(JOURNAL))?;
        #[cfg(test)]
        tests::checkpoint("directory")?;
        fsutil::sync_dir(&dir)?;
        #[cfg(test)]
        tests::checkpoint("promote")?;
        promote(&inner.raft_dir)?;
        inner.journal = journal;
        inner.applied = record.last_log_id;
        inner.membership = record.membership.clone();
        inner.snapshot = Some(record);
        drop(inner);
        self.publish(head);
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<SnapshotOf<TypeConfig, Self::SnapshotData>>, io::Error> {
        self.lock()?.current_snapshot()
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

    /// The image of a journal with these bytes, as received from another node.
    fn image(data: &[u8], head: Head) -> Image {
        let mut file = tempfile::tempfile().unwrap();
        io::Write::write_all(&mut file, data).unwrap();
        Image {
            file: Arc::new(file),
            len: data.len() as u64,
            head,
            staged: None,
        }
    }

    fn received(data: &[u8]) -> Image {
        let head = crate::verify(data).map(|v| v.head).unwrap_or_default();
        image(data, head)
    }

    fn reopen(dir: &Path) -> Result<StateMachine, Error> {
        StateMachine::open(
            &dir.join("journal"),
            &dir.join("raft"),
            None,
            Vec::new(),
            LogBounds::default(),
            ownership(&dir.join("journal")).unwrap(),
        )
    }

    fn live(dir: &Path) -> Vec<u8> {
        fs::read(dir.join("journal").join(JOURNAL)).unwrap()
    }

    #[test]
    fn either_store_holds_the_writer_lock() {
        TypeConfig::run(async {
            for log_first in [true, false] {
                let (dir, log, state) = Builder.build().await.unwrap();
                let path = dir.path().join("journal");
                assert!(matches!(Journal::open(&path), Err(Error::Locked(_))));
                if log_first {
                    drop(log);
                    assert!(matches!(Journal::open(&path), Err(Error::Locked(_))));
                    drop(state);
                } else {
                    drop(state);
                    assert!(matches!(Journal::open(&path), Err(Error::Locked(_))));
                    drop(log);
                }
                Journal::open(&path).unwrap();
            }
        });
    }

    #[test]
    fn invalid_snapshot_boundaries_preserve_the_original_journal() {
        let dir = tempfile::tempdir().unwrap();
        let data = journal_of(&["a", "b"]);
        fs::create_dir_all(dir.path().join("journal")).unwrap();
        fs::create_dir_all(dir.path().join("raft")).unwrap();
        let path = dir.path().join("journal").join(JOURNAL);
        fs::write(&path, &data).unwrap();
        for seq in 1..=3 {
            let snapshot = SnapshotRecord {
                last_log_id: None,
                membership: StoredMembershipOf::<TypeConfig>::default(),
                head: Head {
                    seq,
                    digest: crate::Digest::ZERO,
                },
            };
            write_json(&dir.path().join("raft"), SNAPSHOT, &snapshot).unwrap();
            assert!(matches!(reopen(dir.path()), Err(Error::Broken { .. })));
            assert_eq!(fs::read(&path).unwrap(), data);
        }
    }

    thread_local! {
        static INTERRUPT: std::cell::Cell<&'static str> = const {std::cell::Cell::new("")};
        /// openraft's storage tests apply entries with gaps, which no group does.
        pub(super) static SPARSE: std::cell::Cell<bool> = const {std::cell::Cell::new(false)};
    }

    pub(super) fn checkpoint(step: &str) -> io::Result<()> {
        if INTERRUPT.get() == step {
            return Err(io::Error::other("injected I/O failure"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_interrupted_install_restarts_with_the_old_or_the_new_journal() {
        let old = journal_of(&["a"]);
        let next = journal_of(&["a", "b"]);
        // One that no longer holds the old head: the group pruned past it meanwhile.
        let pruned = {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join(JOURNAL), &next).unwrap();
            let mut journal = Journal::open(dir.path()).unwrap();
            journal.prune(2, b"ab").unwrap();
            drop(journal);
            fs::read(dir.path().join(JOURNAL)).unwrap()
        };
        let meta = SnapshotMetaOf::<TypeConfig>::default();
        for next in [&next, &pruned] {
            for (step, installed) in [
                ("next", false),
                ("journal", false),
                ("directory", true),
                ("promote", true),
            ] {
                let (dir, log, mut state) = Builder.build().await.unwrap();
                state.install_snapshot(&meta, received(&old)).await.unwrap();
                INTERRUPT.set(step);
                let result = state.install_snapshot(&meta, received(next)).await;
                INTERRUPT.set("");
                assert!(result.is_err());
                drop((state, log));
                let mut reopened = reopen(dir.path()).unwrap();
                let expected = if installed { next } else { &old };
                assert_eq!(live(dir.path()), *expected, "{step}");
                assert_eq!(reopened.head(), crate::verify(&expected[..]).unwrap().head);
                assert!(!dir.path().join("raft").join(NEXT_SNAPSHOT).exists());
                reopened
                    .install_snapshot(&meta, received(next))
                    .await
                    .unwrap();
                assert_eq!(live(dir.path()), *next);
                drop(reopened);
                reopen(dir.path()).unwrap();
            }
        }
    }

    fn id(index: u64) -> LogId {
        LogId::new(
            *VoteOf::<TypeConfig>::new_committed(1, 1).leader_id(),
            index,
        )
    }

    /// Applies three appends and a prune as entries 1 to 4, from the one after `applied`.
    fn apply_all(state: &StateMachine) -> io::Result<()> {
        let mut inner = state.lock()?;
        for index in inner.applied.map_or(0, |id| id.index()) + 1..=4 {
            inner.applied = Some(id(index));
            let payload = if index == 4 {
                Payload::Prune {
                    seq: 2,
                    state: "c3RhdGU=".into(),
                }
            } else {
                let fact = Fact::new("k", vec![7; usize::try_from(index).unwrap()]);
                Payload::Entries(vec![crate::raft::WireFact::from_fact(&fact)])
            };
            let batch = Batch {
                time_ms: 1_796_083_200_000,
                expected: None,
                payload,
            };
            assert!(matches!(inner.apply_batch(batch, 1)?, Applied::Head(_)));
        }
        Ok(())
    }

    #[test]
    fn a_prune_interrupted_anywhere_ends_in_the_same_journal() {
        TypeConfig::run(async {
            let (dir, _log, state) = Builder.build().await.unwrap();
            apply_all(&state).unwrap();
            let expected = live(dir.path());
            assert!(expected.starts_with(b"{\"v\":1,\"base\":2,"));
            for step in ["snapshot", "rewrite"] {
                let (dir, log, state) = Builder.build().await.unwrap();
                INTERRUPT.set(step);
                assert!(apply_all(&state).is_err());
                INTERRUPT.set("");
                drop((state, log));
                let state = reopen(dir.path()).unwrap();
                apply_all(&state).unwrap();
                assert_eq!(live(dir.path()), expected, "{step}");
                assert_eq!(state.with_journal(Journal::pruned).unwrap().seq, 2);
            }
        });
    }

    fn blank(index: u64) -> Entry {
        Entry {
            log_id: id(index),
            payload: EntryPayload::Blank,
        }
    }

    #[tokio::test]
    async fn a_failed_purge_leaves_every_entry_readable() {
        let (dir, mut log, _state) = Builder.build().await.unwrap();
        log.append((0..5).map(blank), IOFlushed::noop())
            .await
            .unwrap();
        fs::remove_dir_all(dir.path().join("raft")).unwrap();
        assert!(log.purge(id(2)).await.is_err());
        assert_eq!(log.try_get_log_entries(0..5).await.unwrap().len(), 5);
        assert_eq!(log.get_log_state().await.unwrap().last_purged_log_id, None);
    }

    /// Skipping one would leave this node with another journal than the group's.
    #[tokio::test]
    async fn a_missing_entry_is_never_skipped() {
        let (_dir, _log, mut state) = Builder.build().await.unwrap();
        let entries = |indexes: &[u64]| {
            let entries: Vec<_> = indexes.iter().map(|&i| Ok((blank(i), None))).collect();
            futures_util::stream::iter(entries)
        };
        assert!(state.apply(entries(&[2])).await.is_err());
        state.apply(entries(&[0, 1])).await.unwrap();
        assert!(state.apply(entries(&[2, 4])).await.is_err());
        assert_eq!(state.applied_state().await.unwrap().0, Some(id(2)));
    }

    #[tokio::test]
    async fn an_image_ends_at_its_head_whatever_happens_later() {
        let (dir, _log, mut state) = Builder.build().await.unwrap();
        state
            .install_snapshot(&SnapshotMetaOf::<TypeConfig>::default(), {
                received(&journal_of(&["a", "b"]))
            })
            .await
            .unwrap();
        let bytes = live(dir.path());
        let built = state.build_snapshot().await.unwrap().snapshot;
        {
            let journal = &mut state.lock().unwrap().journal;
            journal.append(Fact::new("later", vec![])).unwrap();
        }
        let current = state.get_current_snapshot().await.unwrap().unwrap();
        state.lock().unwrap().journal.prune(1, b"").unwrap();
        for image in [built, current.snapshot] {
            assert_eq!(image.read(0, 1 << 20).unwrap(), bytes);
            assert_eq!(image.read(5, 3).unwrap(), bytes[5..8]);
            assert_eq!(image.read(bytes.len() as u64, 9).unwrap(), b"");
        }
    }

    #[tokio::test]
    async fn an_untrusted_signature_cannot_select_a_generation() {
        let (dir, _log, mut receiver) = Builder.build().await.unwrap();
        {
            let mut inner = receiver.lock().unwrap();
            inner.options = inner
                .options
                .clone()
                .trust(SigningKey::from_bytes(&[1; 32]).public_key());
        }
        let input = tempfile::tempdir().unwrap();
        let mut journal = Journal::options()
            .create(true)
            .sign_with(SigningKey::from_bytes(&[2; 32]))
            .open(input.path())
            .unwrap();
        let head = journal.append(Fact::new("k", vec![42])).unwrap();
        for data in [
            fs::read(input.path().join(JOURNAL)).unwrap(),
            journal_of(&["unsigned"]),
        ] {
            let head = crate::verify(&data[..]).map_or(head, |v| v.head);
            assert!(
                receiver
                    .install_snapshot(&SnapshotMetaOf::<TypeConfig>::default(), image(&data, head))
                    .await
                    .is_err()
            );
            assert_eq!(live(dir.path()), b"");
        }
    }

    #[test]
    fn a_snapshot_must_verify_and_extend_the_journal() {
        TypeConfig::run(async {
            let (dir, _log, mut state) = Builder.build().await.unwrap();
            let meta = SnapshotMetaOf::<TypeConfig>::default();
            let good = journal_of(&["a", "b"]);
            state
                .install_snapshot(&meta, received(&good))
                .await
                .unwrap();
            assert_eq!(state.with_journal(Journal::len).unwrap(), 2);

            let mut flipped = journal_of(&["a", "b", "c"]);
            let at = flipped.len() / 2;
            flipped[at] ^= 1;
            let other = journal_of(&["x", "y", "z"]);
            let shorter = journal_of(&["a"]);
            let torn = [&good[..], b"{"].concat();
            for bad in [
                &flipped[..],
                &other,
                &shorter,
                &torn,
                &good[..good.len() - 3],
            ] {
                assert!(state.install_snapshot(&meta, received(bad)).await.is_err());
                assert_eq!(live(dir.path()), good, "the journal is unchanged");
            }
            let longer = journal_of(&["a", "b", "c"]);
            let wrong_head = image(&longer, crate::verify(&good[..]).unwrap().head);
            assert!(state.install_snapshot(&meta, wrong_head).await.is_err());
            state
                .install_snapshot(&meta, received(&longer))
                .await
                .unwrap();
            assert_eq!(state.with_journal(Journal::len).unwrap(), 3);
        });
    }

    #[test]
    fn the_stores_meet_openrafts_storage_contracts() {
        SPARSE.set(true);
        TypeConfig::run(async {
            Suite::test_all(Builder).await.unwrap();
        });
    }
}
