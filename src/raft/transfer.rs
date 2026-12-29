//! Snapshots in chunks, so no message grows with the journal.
//!
//! The sender asks where to go on by sending the next chunk; the receiver answers with the
//! offset it wants. A lost message, a restarted receiver and a slow installation all end in
//! the same exchange.

use std::{fs::File, io, time::Duration};

use openraft::{
    Raft,
    alias::{SnapshotMetaOf, SnapshotOf, VoteOf},
    async_runtime::watch::WatchReceiver as _,
    raft::SnapshotResponse,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, watch};

use super::{
    TypeConfig,
    store::{Image, StateMachine},
    wire::Response,
};
use crate::{Head, fsutil};

/// The journal bytes one message carries.
pub(super) const CHUNK: usize = 4 << 20;
/// How long an answer waits for the installation; the sender asks again.
const PATIENCE: Duration = Duration::from_millis(500);

/// Names one snapshot on its way to one node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Transfer {
    pub vote: VoteOf<TypeConfig>,
    pub meta: SnapshotMetaOf<TypeConfig>,
    pub head: Head,
    /// Its bytes in all.
    pub len: u64,
}

type Outcome = Result<SnapshotResponse<TypeConfig>, String>;

enum Incoming {
    Receiving {
        transfer: Transfer,
        file: File,
        path: fsutil::TempPath,
        received: u64,
    },
    /// Being installed, or installed: a lost answer is given again.
    Installing {
        transfer: Transfer,
        outcome: watch::Receiver<Option<Outcome>>,
    },
}

impl Incoming {
    fn transfer(&self) -> &Transfer {
        match self {
            Self::Receiving { transfer, .. } | Self::Installing { transfer, .. } => transfer,
        }
    }

    fn busy(&self) -> bool {
        matches!(self, Self::Installing { outcome, .. } if outcome.borrow().is_none())
    }
}

/// The one snapshot this node receives at a time.
#[derive(Default)]
pub(super) struct Receiver {
    incoming: Mutex<Option<Incoming>>,
}

impl Receiver {
    /// Takes the chunk at `offset` and says how to go on.
    pub(super) async fn receive(
        &self,
        raft: &Raft<TypeConfig, StateMachine>,
        state: &StateMachine,
        transfer: Transfer,
        offset: u64,
        chunk: &[u8],
    ) -> Response {
        let vote = raft.metrics().borrow_watched().vote;
        if vote > transfer.vote {
            return Response::Snapshot(SnapshotResponse::new(vote));
        }
        let mut incoming = self.incoming.lock().await;
        let step = Self::store(&mut incoming, state, &transfer, offset, chunk);
        match step {
            Ok(Some(next)) => return Response::More(next),
            Ok(None) => {}
            Err(e) => {
                if !incoming.as_ref().is_some_and(Incoming::busy) {
                    *incoming = None;
                }
                return Response::Error(e.to_string());
            }
        }
        // Complete: hand it over once, then wait a moment for the outcome.
        let mut outcome = match incoming.take() {
            Some(Incoming::Receiving { file, path, .. }) => {
                let (done, outcome) = watch::channel(None);
                let snapshot = SnapshotOf::<TypeConfig, Image> {
                    meta: transfer.meta.clone(),
                    snapshot: Image::received(file, path, transfer.len, transfer.head),
                };
                let (raft, vote) = (raft.clone(), transfer.vote);
                tokio::spawn(async move {
                    let result = raft.install_full_snapshot(vote, snapshot).await;
                    done.send_replace(Some(result.map_err(|e| e.to_string())));
                });
                outcome
            }
            Some(Incoming::Installing { outcome, .. }) => outcome,
            None => return Response::More(0),
        };
        let len = transfer.len;
        *incoming = Some(Incoming::Installing {
            transfer,
            outcome: outcome.clone(),
        });
        let result = match tokio::time::timeout(PATIENCE, outcome.wait_for(Option::is_some)).await {
            Err(_) => return Response::More(len),
            Ok(Ok(result)) => result.clone(),
            Ok(Err(_)) => None,
        };
        match result {
            Some(Ok(response)) => Response::Snapshot(response),
            failed => {
                // The next attempt starts afresh.
                *incoming = None;
                let why = failed.and_then(Result::err);
                Response::Error(why.unwrap_or_else(|| "the installation stopped".into()))
            }
        }
    }

    /// Writes a chunk that fits. Returns the offset wanted next, or `None` once complete.
    fn store(
        incoming: &mut Option<Incoming>,
        state: &StateMachine,
        transfer: &Transfer,
        offset: u64,
        chunk: &[u8],
    ) -> io::Result<Option<u64>> {
        if incoming.as_ref().is_none_or(|i| i.transfer() != transfer) {
            if incoming.as_ref().is_some_and(Incoming::busy) {
                return Err(io::Error::other("installing another snapshot"));
            }
            if offset != 0 {
                return Ok(Some(0));
            }
            let (path, file) = state.stage()?;
            *incoming = Some(Incoming::Receiving {
                transfer: transfer.clone(),
                file,
                path,
                received: 0,
            });
        }
        let Some(Incoming::Receiving { file, received, .. }) = incoming else {
            return Ok(None);
        };
        if offset == *received {
            let end = offset + chunk.len() as u64;
            if end > transfer.len {
                return Err(io::Error::other("a snapshot longer than announced"));
            }
            fsutil::write_all_at(file, chunk, offset)?;
            *received = end;
        }
        Ok((*received < transfer.len).then_some(*received))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raft::store::{LogBounds, ownership};

    #[test]
    fn two_transfers_never_mix() {
        let dir = tempfile::tempdir().unwrap();
        let journal = dir.path().join("journal");
        let owner = ownership(&journal).unwrap();
        let bounds = LogBounds::default();
        let raft = dir.path().join("raft");
        let state = StateMachine::open(&journal, &raft, None, Vec::new(), bounds, owner).unwrap();
        let transfer = |term| Transfer {
            vote: VoteOf::<TypeConfig>::new_committed(term, 1),
            meta: SnapshotMetaOf::<TypeConfig>::default(),
            head: Head::EMPTY,
            len: 6,
        };
        let (old, new) = (transfer(1), transfer(2));
        let mut incoming = None;
        let mut store = |transfer: &Transfer, offset, chunk: &[u8]| {
            let next = Receiver::store(&mut incoming, &state, transfer, offset, chunk);
            let staged = match &incoming {
                Some(Incoming::Receiving { file, .. }) => {
                    let len = file.metadata().unwrap().len();
                    let mut bytes = Vec::new();
                    let from = fsutil::ReadFrom::new(&file.try_clone().unwrap().into(), 0);
                    io::Read::read_to_end(&mut io::Read::take(from, len), &mut bytes).unwrap();
                    bytes
                }
                _ => Vec::new(),
            };
            (next.map_err(drop), staged)
        };

        // A transfer starts at its first byte, and only the wanted offset is written.
        assert_eq!(store(&old, 2, b"cd"), (Ok(Some(0)), vec![]));
        assert_eq!(store(&old, 0, b"ab"), (Ok(Some(2)), b"ab".to_vec()));
        assert_eq!(store(&old, 4, b"ef"), (Ok(Some(2)), b"ab".to_vec()));
        assert_eq!(store(&old, 0, b"xy"), (Ok(Some(2)), b"ab".to_vec()));
        // A new one starts over; a late chunk of the old one changes nothing.
        assert_eq!(store(&new, 2, b"CD"), (Ok(Some(0)), b"ab".to_vec()));
        assert_eq!(store(&new, 0, b"AB"), (Ok(Some(2)), b"AB".to_vec()));
        assert_eq!(store(&old, 2, b"cd"), (Ok(Some(0)), b"AB".to_vec()));
        assert_eq!(store(&new, 2, b"CDEFG"), (Err(()), b"AB".to_vec()));
        assert_eq!(store(&new, 2, b"CDEF"), (Ok(None), b"ABCDEF".to_vec()));
    }
}
