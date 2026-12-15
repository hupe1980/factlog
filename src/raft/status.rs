//! One node's view of its group: role, term, progress and, on the leader, its peers.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use openraft::{Instant as _, RaftMetrics, ServerState};

use super::TypeConfig;
use crate::Head;

/// What a node does in its group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Role {
    /// Leads: appends go here.
    Leader,
    /// Stands for election.
    Candidate,
    /// Follows a leader.
    Follower,
    /// Receives the log without a vote.
    Learner,
    /// Stopped.
    Shutdown,
}

/// A voter as the leader sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Peer {
    /// When it last acknowledged a heartbeat or an append.
    pub last_ack: Option<Instant>,
    /// The last Raft log index known to be replicated to it.
    pub matched: Option<u64>,
    /// How many log entries it is behind the leader.
    pub lag: u64,
    /// Whether it acknowledged within the leader lease.
    pub reachable: bool,
}

/// One node's view of its group, from [`RaftJournal::status`](super::RaftJournal::status).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Status {
    /// This node.
    pub id: u64,
    /// What it does now.
    pub role: Role,
    /// The current term. It only grows: pass it downstream as a fencing token, so a deposed
    /// leader's late writes are refused.
    pub term: u64,
    /// The leader this node knows.
    pub leader: Option<u64>,
    /// [`is_leader`](super::RaftJournal::is_leader): leader, and acknowledged by a quorum
    /// within the lease.
    pub leading: bool,
    /// When a quorum last acknowledged this leader.
    pub last_quorum_ack: Option<Instant>,
    /// The voting members.
    pub voters: BTreeSet<u64>,
    /// This node's journal head.
    pub head: Head,
    /// The last Raft log index applied to the journal.
    pub applied: Option<u64>,
    /// The last Raft log index this node knows committed.
    pub committed: Option<u64>,
    /// Last Raft log index included in the local replication snapshot.
    /// This is independent of the application's folded state and record sequence.
    pub snapshot: Option<u64>,
    /// Last Raft log index purged locally. The journal keeps the entire history.
    pub purged: Option<u64>,
    /// On the leader, every other voter; empty elsewhere.
    pub peers: BTreeMap<u64, Peer>,
}

/// Time until the local leadership signal expires. A single voter needs no peer ack.
pub(super) fn remaining(m: &RaftMetrics<TypeConfig>, lease: Duration) -> Duration {
    if m.state != ServerState::Leader || m.running_state.is_err() {
        return Duration::ZERO;
    }
    let configs = m.membership_config.membership().get_joint_config();
    if matches!(configs.as_slice(), [only] if only.len() == 1 && only.contains(&m.id)) {
        return lease;
    }
    m.last_quorum_acked.map_or(Duration::ZERO, |ack| {
        lease.saturating_sub(ack.into_inner().elapsed())
    })
}

impl Status {
    /// On the leader, how many voters the group can lose and still commit: `Some(0)` means
    /// one more failure stops writes. `None` on other nodes, which cannot know.
    #[must_use]
    pub fn spare(&self) -> Option<usize> {
        if !self.leading {
            return None;
        }
        let reachable = 1 + self.peers.values().filter(|p| p.reachable).count();
        Some(reachable.saturating_sub(self.voters.len() / 2 + 1))
    }

    pub(super) fn from_metrics(
        m: &RaftMetrics<TypeConfig>,
        head: Head,
        lease: Duration,
        now: Instant,
    ) -> Status {
        let voters: BTreeSet<u64> = m.membership_config.membership().voter_ids().collect();
        let within = |at: Instant| now.saturating_duration_since(at) < lease;
        // openraft's clock is tokio's; carry its instants over by their age.
        let at = |t: openraft::alias::InstantOf<TypeConfig>| now.checked_sub(t.elapsed());
        let last_quorum_ack = m.last_quorum_acked.and_then(|t| at(t.into_inner()));
        let role = match m.state {
            ServerState::Leader => Role::Leader,
            ServerState::Candidate => Role::Candidate,
            ServerState::Follower => Role::Follower,
            ServerState::Learner => Role::Learner,
            ServerState::Shutdown => Role::Shutdown,
        };
        let leading = !remaining(m, lease).is_zero();
        let last_index = m.last_log_index.unwrap_or(0);
        let mut peers = BTreeMap::new();
        if role == Role::Leader {
            for &id in voters.iter().filter(|&&id| id != m.id) {
                let last_ack = m
                    .heartbeat
                    .as_ref()
                    .and_then(|h| h.get(&id).copied().flatten())
                    .and_then(|t| at(t.into_inner()));
                let matched = m
                    .replication
                    .as_ref()
                    .and_then(|r| r.get(&id).copied().flatten())
                    .map(|log_id| log_id.index);
                peers.insert(
                    id,
                    Peer {
                        last_ack,
                        matched,
                        lag: last_index.saturating_sub(matched.unwrap_or(0)),
                        reachable: last_ack.is_some_and(within),
                    },
                );
            }
        }
        Status {
            id: m.id,
            role,
            term: m.current_term,
            leader: m.current_leader,
            leading,
            last_quorum_ack,
            voters,
            head,
            applied: m.last_applied.map(|id| id.index),
            committed: m.local_committed.map(|id| id.index),
            snapshot: m.snapshot.map(|id| id.index),
            purged: m.purged.map(|id| id.index),
            peers,
        }
    }
}
