//! The Raft log store and the state machine: a file journal on every node.

// openraft's storage traits are async; these files are written synchronously and fsynced.
#![allow(clippy::unused_async_trait_impl)]

use std::{
    collections::BTreeMap,
    fmt::Debug,
    fs::{self, File},
    io::{self, BufRead, BufReader, Cursor, Seek, SeekFrom, Write},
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

use super::{Applied, Batch, TypeConfig};
use crate::{Error, Head, Journal, PublicKey, Record, SigningKey, Verifier, fsutil, record::Fact};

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
}

struct LogInner {
    dir: PathBuf,
    file: File,
    /// Index → (byte offset of its line, entry).
    entries: BTreeMap<u64, (u64, Entry)>,
    end: u64,
    vote: Option<VoteOf<TypeConfig>>,
    purged: Option<LogId>,
}

impl LogStore {
    pub(crate) fn open(dir: &Path) -> io::Result<LogStore> {
        fsutil::create_dir_all(dir)?;
        fsutil::remove_temp_files(dir)?;
        let vote = read_json(&dir.join(VOTE))?;
        let purged = read_json(&dir.join(PURGED))?;
        let path = dir.join(LOG);
        let file = fsutil::private()
            .read(true)
            .write(true) // not append: on Windows it forbids truncating the log
            .create(true)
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
            entries.insert(entry.index(), (end, entry));
            end += n as u64;
        }
        if file.metadata()?.len() != end {
            file.set_len(end)?;
            file.sync_data()?;
        }
        Ok(LogStore {
            inner: Arc::new(Mutex::new(LogInner {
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

    /// Whether the node has never taken part in a group.
    pub(crate) fn is_pristine(&self) -> io::Result<bool> {
        let inner = self.lock()?;
        Ok(inner.entries.is_empty() && inner.vote.is_none() && inner.purged.is_none())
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

/// The state machine: a file journal written the same way on every node.
#[derive(Clone)]
pub(crate) struct StateMachine {
    inner: Arc<Mutex<SmInner>>,
    tip: Arc<tokio::sync::watch::Sender<Tip>>,
}

/// What a follower of the journal waits on: the head, and whether the node stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tip {
    pub(crate) head: Head,
    pub(crate) closed: bool,
}

struct SmInner {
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
        pristine: bool,
    ) -> Result<StateMachine, Error> {
        fsutil::create_dir_all(raft_dir).map_err(Error::io(raft_dir))?;
        let snapshot: Option<SnapshotRecord> =
            read_json(&raft_dir.join(SNAPSHOT)).map_err(Error::io(raft_dir))?;
        let path = journal_dir.join(JOURNAL);
        let on_disk = match fs::metadata(&path) {
            Ok(meta) => meta.len(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(Error::io(&path)(e)),
        };
        let keep = snapshot.as_ref().map_or(0, |s| s.len);
        if snapshot.is_none() && pristine && on_disk > 0 {
            return Err(Error::AlreadyExists(journal_dir.to_path_buf()));
        }
        if on_disk < keep {
            return Err(Error::Broken {
                seq: snapshot.as_ref().map_or(0, |s| s.head.seq),
                reason: crate::Reason::Changed,
            });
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
        let journal = open_journal(journal_dir, key.as_ref(), &trust)?;
        if let Some(record) = &snapshot
            && journal.head() != record.head
        {
            return Err(Error::Broken {
                seq: record.head.seq,
                reason: crate::Reason::Changed,
            });
        }
        let tip = Tip {
            head: journal.head(),
            closed: false,
        };
        Ok(StateMachine {
            tip: Arc::new(tokio::sync::watch::Sender::new(tip)),
            inner: Arc::new(Mutex::new(SmInner {
                journal_dir: journal_dir.to_path_buf(),
                raft_dir: raft_dir.to_path_buf(),
                journal: Some(journal),
                applied: snapshot.as_ref().and_then(|s| s.last_log_id),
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

    /// Up to `max` records after `seq`; the lock is held only for this batch.
    pub(crate) fn records_after(&self, seq: u64, max: usize) -> Result<Vec<Record>, Error> {
        self.with_journal(|journal| journal.records_after(seq)?.take(max).collect())?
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

fn open_journal(
    dir: &Path,
    key: Option<&SigningKey>,
    trust: &[PublicKey],
) -> Result<Journal, Error> {
    let mut options = Journal::options().create(true);
    if let Some(key) = key {
        options = options.sign_with(key.clone());
    }
    for public in trust {
        options = options.trust(*public);
    }
    options.open(dir)
}

impl SmInner {
    fn journal(&mut self) -> io::Result<&mut Journal> {
        self.journal
            .as_mut()
            .ok_or_else(|| io::Error::other("the journal is being replaced"))
    }

    fn apply_batch(&mut self, batch: Batch, term: u64) -> io::Result<Applied> {
        let time = UNIX_EPOCH + Duration::from_millis(batch.time_ms);
        let facts: Result<Vec<Fact>, Error> = batch
            .facts
            .into_iter()
            .map(super::WireFact::into_fact)
            .collect();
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

    fn record_snapshot(&mut self) -> io::Result<SnapshotRecord> {
        let journal = self.journal()?;
        let record = SnapshotRecord {
            last_log_id: None,
            membership: StoredMembershipOf::<TypeConfig>::default(),
            len: journal.len_bytes(),
            head: journal.head(),
        };
        let record = SnapshotRecord {
            last_log_id: self.applied,
            membership: self.membership.clone(),
            ..record
        };
        write_json(&self.raft_dir, SNAPSHOT, &record)?;
        self.snapshot = Some(record.clone());
        Ok(record)
    }

    fn journal_bytes(&self, len: u64) -> io::Result<Vec<u8>> {
        let mut data = fs::read(self.journal_dir.join(JOURNAL))?;
        let len = usize::try_from(len).map_err(invalid)?;
        if data.len() < len {
            return Err(invalid("the journal is shorter than its snapshot"));
        }
        data.truncate(len);
        Ok(data)
    }

    fn snapshot_of(
        &self,
        record: &SnapshotRecord,
    ) -> io::Result<SnapshotOf<TypeConfig, Cursor<Vec<u8>>>> {
        Ok(SnapshotOf::<TypeConfig, Cursor<Vec<u8>>> {
            meta: SnapshotMetaOf::<TypeConfig> {
                last_log_id: record.last_log_id,
                last_membership: record.membership.clone(),
            },
            snapshot: Cursor::new(self.journal_bytes(record.len)?),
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
    type SnapshotData = Cursor<Vec<u8>>;

    async fn build_snapshot(
        &mut self,
    ) -> Result<SnapshotOf<TypeConfig, Cursor<Vec<u8>>>, io::Error> {
        let mut inner = self.lock()?;
        let record = inner.record_snapshot()?;
        inner.snapshot_of(&record)
    }
}

impl RaftStateMachine<TypeConfig> for StateMachine {
    type SnapshotData = Cursor<Vec<u8>>;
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
        let data = snapshot.into_inner();
        let mut inner = self.lock()?;
        // The bytes must be a journal that verifies (signatures included) …
        let mut check = Verifier::new();
        let mut signing_group = false;
        for key in inner
            .trust
            .iter()
            .copied()
            .chain(inner.key.as_ref().map(SigningKey::public_key))
        {
            check = check.trust(key);
            signing_group = true;
        }
        let verified = check.verify(&data[..]).map_err(invalid)?;
        if verified.dropped_bytes > 0 || (signing_group && verified.unsigned > 0) {
            return Err(invalid(
                "snapshot bytes end in records that are not part of the journal",
            ));
        }
        // … and extend this node's journal: committed history never changes.
        let own_len = inner.journal()?.len_bytes();
        let own = inner.journal_bytes(own_len)?;
        if !data.starts_with(&own) {
            return Err(invalid("snapshot bytes do not extend this node's journal"));
        }
        inner.journal = None;
        let dir = inner.journal_dir.clone();
        let written = fsutil::write_atomic(&dir, JOURNAL, &[&data]);
        // The write is atomic: on failure the old journal is still there, so reopen it.
        let journal = open_journal(&dir, inner.key.as_ref(), &inner.trust).map_err(invalid)?;
        inner.journal = Some(journal);
        written?;
        inner.applied = meta.last_log_id;
        inner.membership = meta.last_membership.clone();
        let record = SnapshotRecord {
            last_log_id: meta.last_log_id,
            membership: meta.last_membership.clone(),
            len: data.len() as u64,
            head: verified.head,
        };
        write_json(&inner.raft_dir, SNAPSHOT, &record)?;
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
            let log =
                LogStore::open(&dir.path().join("raft")).map_err(|e| failed(e.to_string()))?;
            let state = StateMachine::open(
                &dir.path().join("journal"),
                &dir.path().join("raft"),
                None,
                Vec::new(),
                true,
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
    fn a_snapshot_must_verify_and_extend_the_journal() {
        TypeConfig::run(async {
            let dir = tempfile::tempdir().unwrap();
            let mut state = StateMachine::open(
                &dir.path().join("journal"),
                &dir.path().join("raft"),
                None,
                Vec::new(),
                true,
            )
            .unwrap();
            let meta = SnapshotMetaOf::<TypeConfig>::default();
            let good = journal_of(&["a", "b"]);
            state
                .install_snapshot(&meta, Cursor::new(good.clone()))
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
                        .install_snapshot(&meta, Cursor::new(bad))
                        .await
                        .is_err()
                );
                let bytes = fs::read(dir.path().join("journal").join(JOURNAL)).unwrap();
                assert_eq!(bytes, good, "the journal is unchanged");
            }
            let longer = journal_of(&["a", "b", "c"]);
            state
                .install_snapshot(&meta, Cursor::new(longer))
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
