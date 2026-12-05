//! Raft messages as bytes, for the caller's transport.

// openraft's network factory is async; creating a client does not wait for anything.
#![allow(clippy::unused_async_trait_impl)]

use std::{future::Future, io, io::Cursor, sync::Arc};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use openraft::{
    alias::{LogIdOf, SnapshotMetaOf, SnapshotOf, VoteOf},
    error::{NetworkError, RPCError, ReplicationClosed, StreamingError, Unreachable},
    impls::BasicNode,
    network::{RPCOption, RaftNetworkFactory, v2::RaftNetworkV2},
    raft::{
        AppendEntriesRequest, AppendError, AppendResult, SnapshotResponse, VoteRequest,
        VoteResponse,
    },
};
use serde::{Deserialize, Serialize};

use super::TypeConfig;

/// The largest message a node handles, in bytes (1 GiB): snapshots carry whole journals.
pub const MAX_MESSAGE_BYTES: usize = 1 << 30;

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
pub(crate) enum Request {
    Append(AppendEntriesRequest<TypeConfig>),
    Vote(VoteRequest<TypeConfig>),
    Snapshot {
        vote: VoteOf<TypeConfig>,
        meta: SnapshotMetaOf<TypeConfig>,
        data: String,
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
    Snapshot(SnapshotResponse<TypeConfig>),
    /// The log index a reader must have applied to see everything committed.
    ReadIndex(u64),
    Error(String),
}

impl Request {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Request, String> {
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err(format!(
                "message of {} bytes exceeds the limit",
                bytes.len()
            ));
        }
        serde_json::from_slice(bytes).map_err(|e| format!("not a factlog raft message: {e}"))
    }

    pub(crate) fn snapshot_data(data: &str) -> Result<Vec<u8>, String> {
        BASE64
            .decode(data)
            .map_err(|e| format!("snapshot data: {e}"))
    }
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
        let answer = self
            .transport
            .send(self.target, &self.address, encode(request))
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
    type SnapshotData = Cursor<Vec<u8>>;

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<AppendResult<TypeConfig>, RPCError<TypeConfig>> {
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

    async fn full_snapshot(
        &mut self,
        vote: VoteOf<TypeConfig>,
        snapshot: SnapshotOf<TypeConfig, Self::SnapshotData>,
        _cancel: impl Future<Output = ReplicationClosed> + Send + 'static,
        _option: RPCOption,
    ) -> Result<SnapshotResponse<TypeConfig>, StreamingError<TypeConfig>> {
        let request = Request::Snapshot {
            vote,
            meta: snapshot.meta,
            data: BASE64.encode(snapshot.snapshot.into_inner()),
        };
        match self.call(&request).await {
            Ok(Response::Snapshot(result)) => Ok(result),
            Ok(other) => Err(StreamingError::Network(NetworkError::new(
                &io::Error::other(match other {
                    Response::Error(e) => e,
                    _ => "an answer to another request".into(),
                }),
            ))),
            Err(RPCError::Unreachable(e)) => Err(StreamingError::Unreachable(e)),
            Err(e) => Err(StreamingError::Network(NetworkError::new(&e))),
        }
    }
}
