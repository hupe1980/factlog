//! A journal replicated by a Raft group: for services that must keep deciding when a node
//! or the network fails.
//!
//! Every node keeps a file journal in `<dir>/journal` and the Raft state in `<dir>/raft`.
//! The leader replicates each append through [openraft]; once a majority committed it,
//! every node writes the same records, byte for byte, so each node's journal verifies like
//! any other and has the same head. If the leader dies, the others elect a new one.
//!
//! You bring the [`Transport`]: it moves opaque bytes between nodes (HTTP, gRPC, …), and
//! you hand what arrives to [`RaftJournal::handle`]. [`LocalNetwork`] connects nodes in one
//! process.
//!
//! Apply the records to your own state with [`RaftJournal::follow`], store that state with
//! [`RaftJournal::snapshot`] so a restart replays only what follows, wait out a restart with
//! [`RaftJournal::catch_up`], watch the group with [`RaftJournal::status`], and replace a
//! voter with [`RaftJournal::set_voters`].
//!
//! ```
//! # #[tokio::main(flavor = "multi_thread")]
//! # async fn main() -> Result<(), factlog::Error> {
//! # let dir = tempfile::tempdir()?;
//! use factlog::{Fact, raft::{LocalNetwork, RaftJournal}};
//!
//! let network = LocalNetwork::new();
//! let mut nodes = Vec::new();
//! for id in 1..=3 {
//!     let node = RaftJournal::open(id, dir.path().join(id.to_string()), network.transport(id)).await?;
//!     network.add(&node);
//!     nodes.push(node);
//! }
//! nodes[0].initialize([(1, "1"), (2, "2"), (3, "3")]).await?;
//!
//! let leader = nodes[0].wait_for_leader(std::time::Duration::from_secs(10)).await?;
//! let head = nodes[usize::try_from(leader - 1).unwrap()]
//!     .append(Fact::new("seats.granted", b"3".to_vec()))
//!     .await?;
//! assert_eq!(head.seq, 1);
//! # for node in &nodes { node.shutdown().await?; }
//! # Ok(()) }
//! ```
//!
//! # Operations
//!
//! - **A node whose directory is lost rejoins under a new id.** It has forgotten its vote
//!   and could vote twice in one term. Open it empty with a new id and call
//!   [`set_voters`](RaftJournal::set_voters) on the leader without the old one.
//! - **Logs.** openraft logs every vote at `INFO` under the target `openraft`. Filter it, for
//!   example with `RUST_LOG=info,openraft=warn`.
//! - **A voter down.** The leader retries it after 200 ms, doubling to every 30 s, and logs
//!   two `WARN` lines per retry. A voter that answers heartbeats again catches up at once.
//!   Alarm on [`status`](RaftJournal::status), not on the lines.
//!
//! [openraft]: https://docs.rs/openraft

mod local;
mod status;
mod store;
mod wire;

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt,
    path::{Path, PathBuf},
    pin::pin,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use futures_util::Stream;
use openraft::{
    ChangeMembers, Config, Raft, RaftMetrics, ReadPolicy, SnapshotPolicy,
    async_runtime::watch::WatchReceiver as _, impls::BasicNode,
};
use serde::{Deserialize, Serialize};

pub use local::{LocalNetwork, LocalTransport};
pub use status::{Peer, Role, Status};
pub use wire::{MAX_MESSAGE_BYTES, Transport};

use crate::{Error, Fact, Head, Outcome, Owed, PublicKey, Record, SigningKey, Snapshot, ledger};
use store::{LogStore, StateMachine};
use wire::{Network, Request, Response};

openraft::declare_raft_types!(
    /// The Raft types of a factlog group.
    pub TypeConfig:
        D = Batch,
        R = Applied,
);

/// One append, as the Raft log carries it: the facts and the leader's time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Batch {
    time_ms: u64,
    facts: Vec<WireFact>,
}

impl fmt::Display for Batch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "batch of {} facts at {}", self.facts.len(), self.time_ms)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireFact {
    kind: String,
    body: String,
    json: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    owes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    settles: Option<(u64, String)>,
}

impl WireFact {
    fn from_fact(fact: &Fact) -> WireFact {
        let (kind, body, json, owes, settles) = fact.parts();
        WireFact {
            kind: kind.to_owned(),
            body: BASE64.encode(body),
            json,
            owes: owes.to_vec(),
            settles: settles.cloned(),
        }
    }

    fn into_fact(self) -> Result<Fact, Error> {
        let body = BASE64
            .decode(&self.body)
            .map_err(|e| Error::Rejected(format!("body is not base64: {e}")))?;
        Ok(Fact::from_parts(
            self.kind,
            body,
            self.json,
            self.owes,
            self.settles,
        ))
    }
}

/// What applying a [`Batch`] gave.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Applied {
    /// A membership change or a leader's blank entry.
    Nothing,
    /// The journal's head after the batch.
    Head(Head),
    /// Every node rejected the batch: it broke a journal rule.
    Rejected(String),
}

/// Timing and signing of a node; start with [`RaftJournal::options`].
#[derive(Clone)]
#[must_use]
pub struct RaftOptions {
    heartbeat: Duration,
    election: (Duration, Duration),
    snapshot_every: u64,
    append_timeout: Duration,
    key: Option<SigningKey>,
    trust: Vec<PublicKey>,
    clock: Arc<dyn Fn() -> SystemTime + Send + Sync>,
}

impl fmt::Debug for RaftOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RaftOptions")
            .field("heartbeat", &self.heartbeat)
            .field("election", &self.election)
            .field("snapshot_every", &self.snapshot_every)
            .field("signing", &self.key.as_ref().map(SigningKey::public_key))
            .finish_non_exhaustive()
    }
}

impl RaftOptions {
    /// How often the leader tells followers it is alive (default 100 ms), and the range a
    /// follower waits without hearing from it before it stands for election (default
    /// 300–600 ms).
    pub fn timing(mut self, heartbeat: Duration, election: (Duration, Duration)) -> Self {
        self.heartbeat = heartbeat;
        self.election = election;
        self
    }

    /// Take a snapshot after this many log entries (default 1 000), so the Raft log stays
    /// short and a restart replays little.
    pub fn snapshot_every(mut self, entries: u64) -> Self {
        self.snapshot_every = entries.max(1);
        self
    }

    /// How long an append waits to be committed (default 5 s) before it fails with
    /// [`Error::TimedOut`]: a leader cut off from its group cannot commit.
    pub fn append_timeout(mut self, timeout: Duration) -> Self {
        self.append_timeout = timeout;
        self
    }

    /// Sign every append with the group's key. Every node must use the same key: each
    /// applies the same entries, and Ed25519 signatures are deterministic, so their
    /// journals stay identical.
    pub fn sign_with(mut self, key: SigningKey) -> Self {
        self.key = Some(key);
        self
    }

    /// Trust signatures by `key` as well (an older group key, during rotation).
    pub fn trust(mut self, key: PublicKey) -> Self {
        self.trust.push(key);
        self
    }

    /// The clock the leader stamps batches with. Defaults to [`SystemTime::now`].
    pub fn clock(mut self, clock: impl Fn() -> SystemTime + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// Opens node `id` with its state in `dir`.
    ///
    /// # Errors
    ///
    /// As [`RaftJournal::open`].
    pub async fn open<T: Transport>(
        self,
        id: u64,
        dir: impl AsRef<Path>,
        transport: T,
    ) -> Result<Arc<RaftJournal>, Error> {
        RaftJournal::open_with(id, dir.as_ref(), transport, self).await
    }
}

/// One node of a replicated journal; see the [module docs](self).
pub struct RaftJournal {
    id: u64,
    ask: Ask,
    dir: PathBuf,
    raft: Raft<TypeConfig, StateMachine>,
    state: StateMachine,
    clock: Arc<dyn Fn() -> SystemTime + Send + Sync>,
    lease: Duration,
    append_timeout: Duration,
}

impl fmt::Debug for RaftJournal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RaftJournal")
            .field("id", &self.id)
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

/// Sends a request of factlog's own (a read index) through the caller's transport.
type Ask = Arc<
    dyn Fn(
            u64,
            String,
            Vec<u8>,
        ) -> futures_util::future::BoxFuture<'static, std::io::Result<Vec<u8>>>
        + Send
        + Sync,
>;

fn raft_error(e: impl fmt::Display) -> Error {
    Error::Raft(e.to_string())
}

impl RaftJournal {
    /// Options: timing, snapshots, signing, clock.
    pub fn options() -> RaftOptions {
        RaftOptions {
            heartbeat: Duration::from_millis(100),
            election: (Duration::from_millis(300), Duration::from_millis(600)),
            snapshot_every: 1_000,
            append_timeout: Duration::from_secs(5),
            key: None,
            trust: Vec::new(),
            clock: Arc::new(SystemTime::now),
        }
    }

    /// Opens node `id` with its state in `dir` (created if missing), talking to the other
    /// nodes through `transport`. A node that restarts rejoins its group.
    ///
    /// # Errors
    ///
    /// [`Error::AlreadyExists`] when `dir` holds a journal this node did not write,
    /// [`Error::Broken`], [`Error::Io`], [`Error::Raft`].
    pub async fn open<T: Transport>(
        id: u64,
        dir: impl AsRef<Path>,
        transport: T,
    ) -> Result<Arc<RaftJournal>, Error> {
        RaftJournal::options().open(id, dir, transport).await
    }

    async fn open_with<T: Transport>(
        id: u64,
        dir: &Path,
        transport: T,
        options: RaftOptions,
    ) -> Result<Arc<RaftJournal>, Error> {
        let raft_dir = dir.join("raft");
        let journal_dir = dir.join("journal");
        let log = LogStore::open(&raft_dir).map_err(Error::io(&raft_dir))?;
        let pristine = log.is_pristine().map_err(Error::io(&raft_dir))?;
        let state = StateMachine::open(
            &journal_dir,
            &raft_dir,
            options.key.clone(),
            options.trust.clone(),
            pristine,
        )?;
        let config = Config {
            cluster_name: "factlog".into(),
            heartbeat_interval: millis(options.heartbeat),
            election_timeout_min: millis(options.election.0),
            election_timeout_max: millis(options.election.1),
            snapshot_policy: SnapshotPolicy::LogsSinceLast(options.snapshot_every),
            max_in_snapshot_log_to_keep: 0,
            backoff: Some(BACKOFF.into()),
            ..Config::default()
        }
        .validate()
        .map_err(raft_error)?;
        let transport = Arc::new(transport);
        let ask: Ask = {
            let transport = Arc::clone(&transport);
            Arc::new(move |to, address, message| {
                let transport = Arc::clone(&transport);
                Box::pin(async move { transport.send(to, &address, message).await })
            })
        };
        let network = Network { transport };
        let raft = Raft::new(id, Arc::new(config), network, log, state.clone())
            .await
            .map_err(raft_error)?;
        let node = Arc::new(RaftJournal {
            id,
            ask,
            dir: dir.to_path_buf(),
            raft,
            state,
            clock: options.clock,
            // openraft's leader lease: followers refuse to vote for a rival until it ends.
            lease: options.election.1,
            append_timeout: options.append_timeout,
        });
        tokio::spawn(wake_returning_peers(
            Arc::downgrade(&node),
            node.raft.metrics(),
            options.heartbeat,
        ));
        Ok(node)
    }

    /// This node's id.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The directory of this node's journal: open it read-only, or `factlog verify` it.
    #[must_use]
    pub fn journal_dir(&self) -> PathBuf {
        self.dir.join("journal")
    }

    /// Forms the group, once, on one node: `(id, address)` of every voter, this node
    /// included. Addresses are what your [`Transport`] receives.
    ///
    /// # Errors
    ///
    /// [`Error::Raft`] when the group is already formed.
    pub async fn initialize<A: Into<String>>(
        &self,
        voters: impl IntoIterator<Item = (u64, A)>,
    ) -> Result<(), Error> {
        let voters: BTreeMap<u64, BasicNode> = voters
            .into_iter()
            .map(|(id, addr)| (id, BasicNode { addr: addr.into() }))
            .collect();
        self.raft.initialize(voters).await.map_err(raft_error)
    }

    /// Makes `voters` the group's voters, on the leader: new ids join as learners, which
    /// openraft brings up to date, before the voter set changes by joint consensus; ids left
    /// out are removed. Addresses of nodes already in the group stay as they are.
    ///
    /// To replace a node whose machine died, name the survivors and a fresh node with a new
    /// id. A call that timed out, or ran into another change, completes when called again.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for an empty set, [`Error::NotLeader`] on another node,
    /// [`Error::TimedOut`] when the change did not complete within `timeout`; while new
    /// nodes are still catching up, the voters are unchanged. [`Error::Raft`].
    pub async fn set_voters<A: Into<String>>(
        &self,
        voters: impl IntoIterator<Item = (u64, A)>,
        timeout: Duration,
    ) -> Result<(), Error> {
        let voters: BTreeMap<u64, String> = voters
            .into_iter()
            .map(|(id, addr)| (id, addr.into()))
            .collect();
        if voters.is_empty() {
            return Err(Error::Rejected("a group needs at least one voter".into()));
        }
        if !self.is_leader() {
            return Err(Error::NotLeader {
                leader: self.leader().filter(|&l| l != self.id),
            });
        }
        let change = async {
            let members: BTreeSet<u64> = self.metrics(|m| {
                m.membership_config
                    .membership()
                    .nodes()
                    .map(|(id, _)| *id)
                    .collect()
            });
            for (&id, addr) in voters.iter().filter(|(id, _)| !members.contains(id)) {
                let node = BasicNode { addr: addr.clone() };
                self.raft
                    .add_learner(id, node, true)
                    .await
                    .map_err(|e| self.write_error(&e))?;
            }
            // One target: these voters, and no other node (a learner left by a timed-out
            // call included).
            let ids: BTreeSet<u64> = voters.keys().copied().collect();
            let mut edit = vec![ChangeMembers::ReplaceAllVoters(ids.clone())];
            let others: BTreeSet<u64> = members.difference(&ids).copied().collect();
            if !others.is_empty() {
                edit.push(ChangeMembers::RemoveNodes(others));
            }
            self.raft
                .change_membership(ChangeMembers::Batch(edit), false)
                .await
                .map_err(|e| self.write_error(&e))?;
            Ok(())
        };
        tokio::time::timeout(timeout, change)
            .await
            .map_err(|_| Error::TimedOut)?
    }

    /// `NotLeader` for a write refused by a follower, else [`Error::Raft`].
    fn write_error(
        &self,
        e: &openraft::error::RaftError<TypeConfig, openraft::error::ClientWriteError<TypeConfig>>,
    ) -> Error {
        match e.forward_to_leader() {
            Some(forward) => Error::NotLeader {
                leader: forward.leader_id.filter(|&l| l != self.id),
            },
            None => raft_error(e),
        }
    }

    /// The current leader, if this node knows one.
    #[must_use]
    pub fn leader(&self) -> Option<u64> {
        self.metrics(|m| m.current_leader)
    }

    /// This node's view of its group: role, term, progress and, on the leader, which voters
    /// it reaches. Alarm on `status().spare() == Some(0)`: one more failure stops writes.
    #[must_use]
    pub fn status(&self) -> Status {
        let head = self.head();
        self.metrics(|m| Status::from_metrics(m, head, self.lease, Instant::now()))
    }

    fn metrics<T>(&self, f: impl FnOnce(&RaftMetrics<TypeConfig>) -> T) -> T {
        f(&self.raft.metrics().borrow_watched())
    }

    /// Waits until this node knows a leader, and returns it.
    ///
    /// # Errors
    ///
    /// [`Error::Raft`] when none is known within `timeout`.
    pub async fn wait_for_leader(&self, timeout: Duration) -> Result<u64, Error> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let metrics = self
                .raft
                .wait(Some(left))
                .metrics(|m| m.current_leader.is_some(), "a known leader")
                .await
                .map_err(raft_error)?;
            match metrics.current_leader {
                // A leader counts once a quorum acknowledged it, as openraft defines it.
                Some(leader) if leader != self.id || self.is_leader() => return Ok(leader),
                _ if left.is_zero() => {
                    return Err(Error::Raft(format!("no leader within {timeout:?}")));
                }
                _ => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    }

    /// Whether this node leads its group now: a quorum acknowledged it within openraft's
    /// leader lease (the longest election timeout). The followers refuse to elect a rival
    /// for as long, so a leader cut off from its group stops leading here first. Its
    /// pending appends fail with [`Error::TimedOut`] instead of hanging.
    #[must_use]
    pub fn is_leader(&self) -> bool {
        self.status().leading
    }

    /// Appends one fact. It returns once a majority committed it and this node applied it.
    ///
    /// # Errors
    ///
    /// As [`append_all`](Self::append_all).
    pub async fn append(&self, fact: Fact) -> Result<Head, Error> {
        self.append_all([fact]).await
    }

    /// Appends facts as one batch, replicated as one Raft entry.
    ///
    /// # Errors
    ///
    /// [`Error::NotLeader`] on a follower, the journal's rules ([`Error::InvalidKind`], …)
    /// before anything is sent, [`Error::Rejected`] if the batch broke a rule by the time it
    /// was applied, [`Error::Raft`].
    pub async fn append_all(&self, facts: impl IntoIterator<Item = Fact>) -> Result<Head, Error> {
        let facts: Vec<Fact> = facts.into_iter().collect();
        for fact in &facts {
            fact.check()?;
        }
        self.propose(&facts).await
    }

    async fn propose(&self, facts: &[Fact]) -> Result<Head, Error> {
        let now = (self.clock)()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Clock)?;
        let batch = Batch {
            time_ms: u64::try_from(now.as_millis()).map_err(|_| Error::Clock)?,
            facts: facts.iter().map(WireFact::from_fact).collect(),
        };
        let mut retried = false;
        loop {
            let written = self.write(batch.clone()).await?;
            let forward = match written {
                Ok(Applied::Head(head)) => return Ok(head),
                Ok(Applied::Rejected(why)) => return Err(Error::Rejected(why)),
                Ok(Applied::Nothing) => return Ok(self.head()),
                Err(e) => {
                    e.forward_to_leader()
                        .ok_or_else(|| raft_error(&e))?
                        .leader_id
                }
            };
            // Refused, so never written: wait out an election for a leader to point at.
            let leader = match forward {
                Some(leader) => Some(leader),
                None => self.wait_for_leader(self.lease * 2).await.ok(),
            };
            // This node won the election meanwhile: send the batch again, once.
            if leader == Some(self.id) && !retried {
                retried = true;
                continue;
            }
            return Err(Error::NotLeader {
                leader: leader.filter(|&l| l != self.id),
            });
        }
    }

    async fn write(
        &self,
        batch: Batch,
    ) -> Result<
        Result<
            Applied,
            openraft::error::RaftError<TypeConfig, openraft::error::ClientWriteError<TypeConfig>>,
        >,
        Error,
    > {
        // A leader cut off from its group cannot commit: fail early instead of waiting out
        // the timeout, so the caller can turn to the new leader. A loaded leader's acks are
        // merely late, so give up only after two leases without a quorum, or once deposed.
        let leading = self.is_leader();
        let write = tokio::time::timeout(self.append_timeout, self.raft.client_write(batch));
        let cut_off = async {
            loop {
                tokio::time::sleep(self.lease / 2).await;
                let status = self.status();
                let acked = status
                    .last_quorum_ack
                    .is_some_and(|at| at.elapsed() < self.lease * 2);
                if leading && (status.role != Role::Leader || !acked) {
                    return;
                }
            }
        };
        match futures_util::future::select(pin!(write), pin!(cut_off)).await {
            futures_util::future::Either::Left((Ok(written), _)) => {
                Ok(written.map(|response| response.data))
            }
            _ => Err(Error::TimedOut),
        }
    }

    /// The deliveries owed, as this node has applied them.
    ///
    /// # Errors
    ///
    /// [`Error::Raft`] while a snapshot replaces the journal.
    pub fn owed(&self) -> Result<Vec<Owed>, Error> {
        self.state.with_journal(crate::Journal::owed)
    }

    /// This node's head: what it has applied.
    #[must_use]
    pub fn head(&self) -> Head {
        self.state.head()
    }

    /// The records this node applied after `seq`, read in batches so that applying never
    /// waits long. To read new records as they commit, use [`follow`](Self::follow).
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] when `seq` is beyond this node's head, [`Error::Io`],
    /// [`Error::Broken`].
    pub fn records_after(&self, seq: u64) -> Result<Vec<Record>, Error> {
        let mut records: Vec<Record> = Vec::new();
        loop {
            let after = records.last().map_or(seq, Record::seq);
            let batch = self.state.records_after(after, READ_BATCH)?;
            let done = batch.len() < READ_BATCH;
            records.extend(batch);
            if done {
                return Ok(records);
            }
        }
    }

    /// Reads record `seq` from this node's journal.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] beyond this node's head, else as [`Journal::record`](crate::Journal::record).
    pub fn record(&self, seq: u64) -> Result<Record, Error> {
        self.state.with_journal(|journal| journal.record(seq))?
    }

    /// Checks a head published earlier against this node's journal, as
    /// [`Journal::check`](crate::Journal::check) does.
    ///
    /// # Errors
    ///
    /// As [`Journal::check`](crate::Journal::check).
    pub fn check(&self, head: &Head) -> Result<(), Error> {
        self.state.with_journal(|journal| journal.check(head))?
    }

    /// Stores `state`, your fold of every record up to `seq`, as this node's snapshot; the
    /// newest two are kept. Snapshots are this node's own: every node folds and snapshots
    /// for itself. After a restart, load [`latest_snapshot`](Self::latest_snapshot) and
    /// [`follow`](Self::follow) from its sequence.
    ///
    /// Folded state outlives spool erasure: keep [`SpoolRef`](crate::SpoolRef)s in it,
    /// never the personal bytes themselves.
    ///
    /// # Errors
    ///
    /// [`Error::OutOfRange`] when `seq` is beyond this node's head, [`Error::Io`].
    pub fn snapshot(&self, seq: u64, state: &[u8]) -> Result<Head, Error> {
        // Look up the head under the journal lock; write without holding it.
        let target = self
            .state
            .with_journal(|journal| journal.snapshot_target(seq))??;
        target.write(state)
    }

    /// This node's newest snapshot that is intact, signed when the group signs, and whose
    /// head is a record of its journal.
    ///
    /// # Errors
    ///
    /// [`Error::Io`], [`Error::Broken`].
    pub fn latest_snapshot(&self) -> Result<Option<Snapshot>, Error> {
        self.state.with_journal(crate::Journal::latest_snapshot)?
    }

    /// Every record this node applies after `seq`, in order and once: first those it has,
    /// then each new one as it commits. Apply them to your own state and remember the last
    /// sequence; after a restart, follow from there.
    ///
    /// The stream waits while `seq` is beyond this node's head, and ends after
    /// [`shutdown`](Self::shutdown) once it has yielded everything, or after an error.
    ///
    /// ```no_run
    /// # async fn demo(node: &factlog::raft::RaftJournal) -> Result<(), factlog::Error> {
    /// use futures_util::StreamExt;
    ///
    /// let mut records = std::pin::pin!(node.follow(0));
    /// while let Some(record) = records.next().await {
    ///     let record = record?;
    ///     println!("{} {}", record.seq(), record.kind());
    /// }
    /// # Ok(()) }
    /// ```
    pub fn follow(&self, seq: u64) -> impl Stream<Item = Result<Record, Error>> + Send + 'static {
        struct Follow {
            state: StateMachine,
            tip: tokio::sync::watch::Receiver<store::Tip>,
            after: u64,
            ready: VecDeque<Record>,
            done: bool,
        }
        let follow = Follow {
            tip: self.state.tip(),
            state: self.state.clone(),
            after: seq,
            ready: VecDeque::new(),
            done: false,
        };
        futures_util::stream::unfold(follow, |mut f| async move {
            loop {
                if f.done {
                    return None;
                }
                if let Some(record) = f.ready.pop_front() {
                    f.after = record.seq();
                    return Some((Ok(record), f));
                }
                // Mark the tip seen before reading: a record applied meanwhile wakes us.
                let tip = *f.tip.borrow_and_update();
                if f.after < tip.head.seq {
                    match f.state.records_after(f.after, READ_BATCH) {
                        Ok(batch) if !batch.is_empty() => {
                            f.ready.extend(batch);
                            continue;
                        }
                        Ok(_) => {}
                        Err(e) => {
                            f.done = true;
                            return Some((Err(e), f));
                        }
                    }
                }
                if tip.closed || f.tip.changed().await.is_err() {
                    return None;
                }
            }
        })
    }

    /// Waits until this node has applied everything its group committed before the call,
    /// and returns its head. The leader confirms its leadership with a quorum (openraft's
    /// `ReadIndex`); another node asks the leader for that index and applies up to it. Use it
    /// after a restart to tell "nothing journaled" from "not caught up yet".
    ///
    /// # Errors
    ///
    /// [`Error::TimedOut`] when no leader answers within `timeout`.
    pub async fn catch_up(&self, timeout: Duration) -> Result<Head, Error> {
        tokio::time::timeout(timeout, async {
            loop {
                if let Some(index) = self.read_index().await {
                    return self.applied(index).await;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .map_err(|_| Error::TimedOut)?
    }

    /// The read index from the leader, if one answers.
    async fn read_index(&self) -> Option<u64> {
        let leader = self.leader()?;
        if leader == self.id {
            let read = self.raft.ensure_linearizable(ReadPolicy::ReadIndex).await;
            return read.ok().map(|read| read.index());
        }
        let address = self.metrics(|m| {
            m.membership_config
                .membership()
                .get_node(&leader)
                .map(|node| node.addr.clone())
        })?;
        let answer = (self.ask)(leader, address, wire::encode(&Request::ReadIndex)).await;
        match serde_json::from_slice(&answer.ok()?) {
            Ok(Response::ReadIndex(index)) => Some(index),
            _ => None,
        }
    }

    /// Waits until this node applied the log up to `index`.
    async fn applied(&self, index: u64) -> Result<Head, Error> {
        let mut metrics = self.raft.metrics();
        while metrics
            .borrow_watched()
            .last_applied
            .is_none_or(|id| id.index < index)
        {
            metrics.changed().await.map_err(raft_error)?;
        }
        Ok(self.head())
    }

    /// Settles owed deliveries, replicated like an append.
    ///
    /// # Errors
    ///
    /// [`Error::NotOwed`], else as [`append_all`](Self::append_all).
    pub async fn settle_all(
        &self,
        items: impl IntoIterator<Item = (Owed, Outcome)>,
    ) -> Result<Head, Error> {
        let items: Vec<(Owed, Outcome)> = items.into_iter().collect();
        let facts = self
            .state
            .with_journal(|journal| journal.settlements(items.clone()))??;
        self.propose(&facts).await
    }

    /// Settles one owed delivery.
    ///
    /// # Errors
    ///
    /// As [`settle_all`](Self::settle_all).
    pub async fn settle(&self, owed: &Owed, outcome: Outcome) -> Result<Head, Error> {
        self.settle_all([(owed.clone(), outcome)]).await
    }

    /// Handles a message another node sent through its [`Transport`], and returns the
    /// answer to send back. Malformed input gets an error answer.
    pub async fn handle(&self, message: &[u8]) -> Vec<u8> {
        let response = match Request::decode(message) {
            Err(e) => Response::Error(e),
            Ok(Request::Append(rpc)) => match self.raft.append_entries(rpc).await {
                Ok(result) => Response::Append(result.into()),
                Err(e) => Response::Error(e.to_string()),
            },
            Ok(Request::Vote(rpc)) => match self.raft.vote(rpc).await {
                Ok(result) => Response::Vote(result),
                Err(e) => Response::Error(e.to_string()),
            },
            Ok(Request::ReadIndex) => {
                match self.raft.ensure_linearizable(ReadPolicy::ReadIndex).await {
                    Ok(read) => Response::ReadIndex(read.index()),
                    Err(e) => Response::Error(e.to_string()),
                }
            }
            Ok(Request::Snapshot { vote, meta, data }) => match Request::snapshot_data(&data) {
                Err(e) => Response::Error(e),
                Ok(data) => {
                    let snapshot =
                        openraft::alias::SnapshotOf::<TypeConfig, std::io::Cursor<Vec<u8>>> {
                            meta,
                            snapshot: std::io::Cursor::new(data),
                        };
                    match self.raft.install_full_snapshot(vote, snapshot).await {
                        Ok(result) => Response::Snapshot(result),
                        Err(e) => Response::Error(e.to_string()),
                    }
                }
            },
        };
        wire::encode(&response)
    }

    /// Stops this node. Its directory keeps everything it needs to rejoin.
    ///
    /// # Errors
    ///
    /// [`Error::Raft`] when the node's tasks did not stop cleanly.
    pub async fn shutdown(&self) -> Result<(), Error> {
        self.state.close();
        self.raft.shutdown().await.map_err(raft_error)
    }
}

impl crate::Journal {
    /// The outcome facts that settle `items` (see [`ledger::Ledger::settlements`]).
    pub(crate) fn settlements(&self, items: Vec<(Owed, Outcome)>) -> Result<Vec<Fact>, Error> {
        self.ledger_ref().settlements(items)
    }
}

/// Records read under the journal lock at a time.
const READ_BATCH: usize = 256;

impl Drop for RaftJournal {
    fn drop(&mut self) {
        self.state.close();
    }
}

/// The delays between retries to an unreachable node: doubling to 30 s, so an outage logs
/// a few of openraft's warnings rather than several a second. [`wake_returning_peers`]
/// ends the wait once the node answers heartbeats again.
const BACKOFF: &str = "200ms ...30s";

/// On the leader, ends the replication backoff of a node whose heartbeats were missed and
/// are answered again, so it catches up at once instead of after the current delay. Ends
/// with the node.
async fn wake_returning_peers(
    node: std::sync::Weak<RaftJournal>,
    mut metrics: openraft::alias::WatchReceiverOf<TypeConfig, RaftMetrics<TypeConfig>>,
    heartbeat: Duration,
) {
    let mut acks: BTreeMap<u64, openraft::alias::InstantOf<TypeConfig>> = BTreeMap::new();
    while metrics.changed().await.is_ok() && node.strong_count() > 0 {
        // A node is back when an ack follows a gap of more than two heartbeats.
        let returned: Vec<u64> = {
            let m = metrics.borrow_watched();
            let latest = m.heartbeat.iter().flat_map(|h| h.iter());
            latest
                .filter_map(|(&id, at)| {
                    let at = at.as_ref()?.into_inner();
                    let before = acks.insert(id, at)?;
                    (at > before + heartbeat * 2).then_some(id)
                })
                .collect()
        };
        if returned.is_empty() {
            continue;
        }
        let Some(node) = node.upgrade() else { return };
        if node.raft.trigger().reset_backoff(returned).await.is_err() {
            return;
        }
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

#[allow(dead_code)]
fn _assert_send(node: &RaftJournal) -> impl Send + '_ {
    node.handle(b"")
}

#[allow(dead_code)]
type _Ledger = ledger::Ledger;
