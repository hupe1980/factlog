//! Raft messages as bytes, for the caller's transport.

// openraft's network factory is async; creating a client does not wait for anything.
#![allow(clippy::unused_async_trait_impl)]

use std::{future::Future, io, sync::Arc, time::Duration};

use openraft::{
    EntryPayload,
    alias::{EntryOf, LogIdOf, SnapshotOf, VoteOf},
    error::{NetworkError, RPCError, ReplicationClosed, StreamingError, Unreachable},
    impls::BasicNode,
    network::{RPCOption, RaftNetworkFactory, v2::RaftNetworkV2},
    raft::{
        AppendEntriesRequest, AppendError, AppendResult, SnapshotResponse, VoteRequest,
        VoteResponse,
    },
};
use serde::{Deserialize, Serialize};

use super::{
    TypeConfig,
    transfer::{CHUNK, Transfer},
};

/// The largest message a node sends or handles, in bytes (32 MiB). Longer snapshots and
/// backlogs travel in several messages; a batch must fit in one.
pub const MAX_MESSAGE_BYTES: usize = 32 << 20;

/// The room a batch leaves for the rest of its message.
const ENVELOPE: usize = 64 << 10;

/// The largest batch the log takes, as encoded.
pub(super) const MAX_BATCH_BYTES: usize = MAX_MESSAGE_BYTES - ENVELOPE;

/// How often one snapshot chunk is sent before the transfer fails, and the first pause.
const ATTEMPTS: u32 = 5;
const PAUSE: Duration = Duration::from_millis(200);

/// Moves bytes between the nodes of a group; you implement it with what you run (HTTP,
/// gRPC, a message bus). Pass what arrives to [`RaftJournal::handle`](super::RaftJournal::handle)
/// on the receiving node and return its answer.
///
/// **Authenticate and encrypt the channel** (mutual TLS, a service mesh): factlog does not
/// know who sent a message, and anyone who can reach a node's endpoint can take part in
/// its elections.
pub trait Transport: Send + Sync + 'static {
    /// Sends `message` to node `to` at `address` (as given to
    /// [`RaftJournal::initialize`](super::RaftJournal::initialize)) and returns its answer.
    fn send(
        &self,
        to: u64,
        address: &str,
        message: Vec<u8>,
    ) -> impl Future<Output = io::Result<Vec<u8>>> + Send;
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Request {
    Append(AppendEntriesRequest<TypeConfig>),
    Vote(VoteRequest<TypeConfig>),
    /// Whether a vote would be granted, asked before standing for election.
    PreVote(VoteRequest<TypeConfig>),
    /// `\n` and the snapshot's bytes from `offset` on follow the request.
    Snapshot {
        transfer: Transfer,
        offset: u64,
    },
    /// A follower asks the leader for a read index (openraft's `ReadIndex`).
    ReadIndex,
}

/// [`AppendResult`] on the wire: openraft leaves its encoding to the transport.
#[derive(Serialize, Deserialize)]
pub(crate) enum WireAppend {
    Accepted(Option<LogIdOf<TypeConfig>>),
    Conflict(LogIdOf<TypeConfig>),
    HigherVote(VoteOf<TypeConfig>),
}

impl From<AppendResult<TypeConfig>> for WireAppend {
    fn from(result: AppendResult<TypeConfig>) -> Self {
        match result {
            Ok(last) => WireAppend::Accepted(last),
            // The hint only speeds up the next probe; this format does not carry it.
            Err(AppendError::Conflict { log_id, hint: _ }) => WireAppend::Conflict(log_id),
            Err(AppendError::HigherVote(vote)) => WireAppend::HigherVote(vote),
        }
    }
}

impl From<WireAppend> for AppendResult<TypeConfig> {
    fn from(wire: WireAppend) -> Self {
        match wire {
            WireAppend::Accepted(last) => Ok(last),
            WireAppend::Conflict(log_id) => Err(AppendError::Conflict { log_id, hint: None }),
            WireAppend::HigherVote(vote) => Err(AppendError::HigherVote(vote)),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) enum Response {
    Append(WireAppend),
    Vote(VoteResponse<TypeConfig>),
    /// The offset of the snapshot chunk wanted next; its length while it is installed.
    More(u64),
    Snapshot(SnapshotResponse<TypeConfig>),
    /// The log index a reader must have applied to see everything committed.
    ReadIndex(u64),
    Error(String),
}

impl Request {
    /// The request, and the snapshot chunk that came with it.
    pub(crate) fn decode(bytes: &[u8]) -> Result<(Request, &[u8]), String> {
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err(format!(
                "message of {} bytes exceeds the limit",
                bytes.len()
            ));
        }
        let mut values = serde_json::Deserializer::from_slice(bytes).into_iter::<Request>();
        let request = values
            .next()
            .ok_or("empty Raft message")?
            .map_err(|e| format!("not a factlog raft message: {e}"))?;
        let tail = &bytes[values.byte_offset()..];
        let chunk = match &request {
            Self::Snapshot { .. } => tail
                .strip_prefix(b"\n")
                .ok_or("a snapshot request without its delimiter")?,
            _ if tail.is_empty() => tail,
            _ => return Err("unexpected trailing data".into()),
        };
        Ok((request, chunk))
    }
}

/// Keeps the first entries that fit in one message, and at least one.
fn fit(entries: &mut Vec<EntryOf<TypeConfig>>, limit: usize) {
    let mut size = 0;
    let fitting = entries
        .iter()
        .take_while(|entry| {
            size += match &entry.payload {
                EntryPayload::Normal(batch) => batch.encoded_len(),
                other => encode(other).len(),
            };
            size <= limit
        })
        .count();
    entries.truncate(fitting.max(1));
}

pub(crate) fn encode(value: &impl Serialize) -> Vec<u8> {
    serde_json::to_vec(value)
        .unwrap_or_else(|e| format!("{{\"Error\":{:?}}}", e.to_string()).into_bytes())
}

/// Creates a client per peer from the caller's transport.
pub(crate) struct Network<T> {
    pub transport: Arc<T>,
}

impl<T: Transport> RaftNetworkFactory<TypeConfig> for Network<T> {
    type Network = Client<T>;

    async fn new_client(&mut self, target: u64, node: &BasicNode) -> Self::Network {
        Client {
            target,
            address: node.addr.clone(),
            transport: Arc::clone(&self.transport),
        }
    }
}

pub(crate) struct Client<T> {
    target: u64,
    address: String,
    transport: Arc<T>,
}

impl<T: Transport> Client<T> {
    async fn call(&self, request: &Request) -> Result<Response, RPCError<TypeConfig>> {
        self.send(encode(request)).await
    }

    async fn send(&self, message: Vec<u8>) -> Result<Response, RPCError<TypeConfig>> {
        let answer = self
            .transport
            .send(self.target, &self.address, message)
            .await
            .map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))?;
        serde_json::from_slice(&answer).map_err(|e| RPCError::Network(NetworkError::new(&e)))
    }
}

fn unexpected(response: &Response) -> RPCError<TypeConfig> {
    let what = match response {
        Response::Error(e) => e.clone(),
        _ => "an answer to another request".into(),
    };
    RPCError::Network(NetworkError::new(&io::Error::other(what)))
}

impl<T: Transport> RaftNetworkV2<TypeConfig> for Client<T> {
    type SnapshotData = super::store::Image;

    async fn append_entries(
        &mut self,
        mut rpc: AppendEntriesRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<AppendResult<TypeConfig>, RPCError<TypeConfig>> {
        // The answer names the last entry sent, so openraft goes on from there.
        fit(&mut rpc.entries, MAX_BATCH_BYTES);
        match self.call(&Request::Append(rpc)).await? {
            Response::Append(result) => Ok(result.into()),
            other => Err(unexpected(&other)),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        match self.call(&Request::Vote(rpc)).await? {
            Response::Vote(result) => Ok(result),
            other => Err(unexpected(&other)),
        }
    }

    async fn pre_vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        match self.call(&Request::PreVote(rpc)).await? {
            Response::Vote(result) => Ok(result),
            other => Err(unexpected(&other)),
        }
    }

    async fn full_snapshot(
        &mut self,
        vote: VoteOf<TypeConfig>,
        snapshot: SnapshotOf<TypeConfig, Self::SnapshotData>,
        cancel: impl Future<Output = ReplicationClosed> + Send + 'static,
        _option: RPCOption,
    ) -> Result<SnapshotResponse<TypeConfig>, StreamingError<TypeConfig>> {
        use futures_util::future::{Either, select};
        let transfer = Transfer {
            vote,
            meta: snapshot.meta,
            head: snapshot.snapshot.head,
            len: snapshot.snapshot.len,
        };
        let sending = self.send_snapshot(transfer, snapshot.snapshot);
        match select(std::pin::pin!(cancel), std::pin::pin!(sending)).await {
            Either::Left((closed, _)) => Err(StreamingError::Closed(closed)),
            Either::Right((Ok(response), _)) => Ok(response),
            Either::Right((Err(RPCError::Unreachable(e)), _)) => {
                Err(StreamingError::Unreachable(e))
            }
            Either::Right((Err(e), _)) => Err(StreamingError::Network(NetworkError::new(&e))),
        }
    }
}

impl<T: Transport> Client<T> {
    /// Sends chunk after chunk from where the receiver wants to go on, until it installed
    /// the snapshot. A chunk that fails is sent again a few times.
    async fn send_snapshot(
        &self,
        transfer: Transfer,
        image: super::store::Image,
    ) -> Result<SnapshotResponse<TypeConfig>, RPCError<TypeConfig>> {
        let len = transfer.len;
        let mut offset = 0;
        let mut failures = 0;
        loop {
            let request = Request::Snapshot {
                transfer: transfer.clone(),
                offset,
            };
            let mut message = encode(&request);
            message.push(b'\n');
            let chunk = image
                .read(offset, CHUNK)
                .map_err(|e| RPCError::Network(NetworkError::new(&e)))?;
            message.extend_from_slice(&chunk);
            let failed = match self.send(message).await {
                Ok(Response::Snapshot(response)) => return Ok(response),
                Ok(Response::More(next)) if next <= len => {
                    // At the end the receiver is installing; asking again is no failure.
                    let progress = next > offset || offset == len;
                    offset = next;
                    if progress {
                        failures = 0;
                        continue;
                    }
                    unexpected(&Response::Error("the snapshot makes no progress".into()))
                }
                Ok(other) => return Err(unexpected(&other)),
                Err(e) => e,
            };
            failures += 1;
            if failures == ATTEMPTS {
                return Err(failed);
            }
            tokio::time::sleep(PAUSE * (1 << (failures - 1))).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Head,
        raft::{Batch, Payload, WireFact},
    };
    use openraft::entry::RaftEntry;

    fn entry(index: u64, size: usize) -> EntryOf<TypeConfig> {
        let fact = crate::Fact::new("k", vec![7; size]);
        let id = LogIdOf::<TypeConfig>::new(
            *VoteOf::<TypeConfig>::new_committed(1, 1).leader_id(),
            index,
        );
        EntryOf::<TypeConfig>::new_normal(
            id,
            Batch {
                time_ms: 0,
                expected: None,
                payload: Payload::Entries(vec![WireFact::from_fact(&fact)]),
            },
        )
    }

    #[test]
    fn a_backlog_is_cut_to_what_fits() {
        let all: Vec<_> = (0..10).map(|i| entry(i, 100)).collect();
        let one = match &all[0].payload {
            EntryPayload::Normal(batch) => batch.encoded_len(),
            _ => unreachable!(),
        };
        // The estimate is never below what is sent.
        assert!(one + 100 >= encode(&all[0]).len());
        for (limit, kept) in [(one * 10, 10), (one * 10 - 1, 9), (one, 1), (0, 1)] {
            let mut entries = all.clone();
            fit(&mut entries, limit);
            assert_eq!(entries.len(), kept, "{limit}");
            assert_eq!(entries[0].log_id, all[0].log_id);
        }
    }

    #[test]
    fn only_snapshots_carry_a_chunk() {
        let snapshot = encode(&Request::Snapshot {
            transfer: Transfer {
                vote: VoteOf::<TypeConfig>::new(1, 1),
                meta: openraft::alias::SnapshotMetaOf::<TypeConfig>::default(),
                head: Head::EMPTY,
                len: 2,
            },
            offset: 0,
        });
        assert!(Request::decode(&snapshot).is_err());
        let with = |tail: &[u8]| [&snapshot[..], tail].concat();
        assert!(Request::decode(&with(b"xx")).is_err());
        for chunk in [&b""[..], b"\n", b"{}"] {
            let message = with(&[b"\n", chunk].concat());
            assert_eq!(Request::decode(&message).unwrap().1, chunk);
        }
        let mut ordinary = encode(&Request::ReadIndex);
        assert!(Request::decode(&ordinary).is_ok());
        ordinary.extend_from_slice(b"\nbody");
        assert!(Request::decode(&ordinary).is_err());
        assert!(Request::decode(&vec![b' '; MAX_MESSAGE_BYTES + 1]).is_err());
    }
}
