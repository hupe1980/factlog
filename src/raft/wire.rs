//! Raft messages as bytes, for the caller's transport.

// openraft's network factory is async; creating a client does not wait for anything.
#![allow(clippy::unused_async_trait_impl)]

use std::{future::Future, io, sync::Arc};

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
#[serde(deny_unknown_fields)]
pub(crate) enum Request {
    Append(AppendEntriesRequest<TypeConfig>),
    Vote(VoteRequest<TypeConfig>),
    Snapshot {
        vote: VoteOf<TypeConfig>,
        meta: SnapshotMetaOf<TypeConfig>,
        head: crate::Head,
        len: u64,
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
        let mut values = serde_json::Deserializer::from_slice(bytes).into_iter::<Request>();
        let request = values
            .next()
            .ok_or("empty Raft message")?
            .map_err(|e| format!("not a factlog raft message: {e}"))?;
        let tail = &bytes[values.byte_offset()..];
        match &request {
            Self::Snapshot { len, .. } => {
                if tail
                    .strip_prefix(b"\n")
                    .is_none_or(|body| body.len() as u64 != *len)
                {
                    return Err("invalid snapshot length or delimiter".into());
                }
            }
            _ if !tail.is_empty() => return Err("unexpected trailing data".into()),
            _ => {}
        }
        Ok(request)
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
        cancel: impl Future<Output = ReplicationClosed> + Send + 'static,
        _option: RPCOption,
    ) -> Result<SnapshotResponse<TypeConfig>, StreamingError<TypeConfig>> {
        let transfer = async {
            let message = encode_image(vote, snapshot)
                .await
                .map_err(|e| RPCError::Network(NetworkError::new(&e)))?;
            self.send(message).await
        };
        let result =
            match futures_util::future::select(std::pin::pin!(cancel), std::pin::pin!(transfer))
                .await
            {
                futures_util::future::Either::Left((closed, _)) => {
                    return Err(StreamingError::Closed(closed));
                }
                futures_util::future::Either::Right((result, _)) => result,
            };
        match result {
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

/// A local sample of the space a full-history snapshot would use now.
/// Metadata, terms and journal length can change before the next transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotSize {
    /// Last record included in this sample.
    pub head: crate::Head,
    /// Exact bytes of the journal prefix to stage on disk.
    pub journal_bytes: u64,
    /// Bytes in one transport message, including the snapshot header.
    pub message_bytes: u64,
}

impl SnapshotSize {
    /// Whether this sample fits both the given transport limit (bytes) and
    /// [`MAX_MESSAGE_BYTES`]. Exclude any host framing from the available limit.
    #[must_use]
    pub fn fits_in(self, transport_limit: usize) -> bool {
        self.message_bytes <= transport_limit.min(MAX_MESSAGE_BYTES) as u64
    }
}

// One OpenRaft request. The compact header ends in LF and the remaining
// bytes are the pinned journal, with no second encoding or length prefix.
pub(super) fn snapshot_header(
    vote: VoteOf<TypeConfig>,
    meta: SnapshotMetaOf<TypeConfig>,
    head: crate::Head,
    len: u64,
) -> io::Result<(Vec<u8>, SnapshotSize)> {
    let mut header = serde_json::to_vec(&Request::Snapshot {
        vote,
        meta,
        head,
        len,
    })?;
    header.push(b'\n');
    let message_bytes = len
        .checked_add(header.len() as u64)
        .ok_or_else(|| io::Error::other("snapshot size overflow"))?;
    Ok((
        header,
        SnapshotSize {
            head,
            journal_bytes: len,
            message_bytes,
        },
    ))
}

pub(super) async fn encode_image(
    vote: VoteOf<TypeConfig>,
    snapshot: SnapshotOf<TypeConfig, super::store::Image>,
) -> io::Result<Vec<u8>> {
    let mut image = snapshot.snapshot;
    let (mut message, size) = snapshot_header(vote, snapshot.meta, image.head, image.len)?;
    if !size.fits_in(MAX_MESSAGE_BYTES) {
        return Err(io::Error::other(format!(
            "snapshot needs {} bytes, limit is {MAX_MESSAGE_BYTES}",
            size.message_bytes
        )));
    }
    let end = usize::try_from(size.message_bytes).map_err(io::Error::other)?;
    message
        .try_reserve_exact(end - message.len())
        .map_err(io::Error::other)?;
    while message.len() < end {
        let start = message.len();
        message.resize(end.min(start + 128 * 1024), 0);
        image.reader.read_exact(&mut message[start..])?;
        tokio::task::yield_now().await;
    }
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Head, raft::store::Image};

    fn vote() -> VoteOf<TypeConfig> {
        VoteOf::<TypeConfig>::new(1, 1)
    }

    #[tokio::test]
    async fn snapshot_capacity_includes_metadata_and_exact_bytes() {
        for bytes in [vec![], b"{}\n{}\n".to_vec(), vec![42; 129 * 1024]] {
            let meta = SnapshotMetaOf::<TypeConfig>::default();
            let head = Head::EMPTY;
            let (header, size) =
                snapshot_header(vote(), meta.clone(), head, bytes.len() as u64).unwrap();
            let image = Image::buffered(bytes.clone(), head);
            let message = encode_image(
                vote(),
                SnapshotOf::<TypeConfig, Image> {
                    meta,
                    snapshot: image,
                },
            )
            .await
            .unwrap();
            assert_eq!(size.message_bytes, message.len() as u64);
            assert_eq!(&message[header.len()..], bytes);
            assert!(size.fits_in(message.len()));
            assert!(!size.fits_in(message.len() - 1));
            assert!(matches!(
                Request::decode(&message),
                Ok(Request::Snapshot { .. })
            ));
        }
        let header = |len| {
            snapshot_header(
                vote(),
                SnapshotMetaOf::<TypeConfig>::default(),
                Head::EMPTY,
                len,
            )
        };
        assert!(
            !header(MAX_MESSAGE_BYTES as u64)
                .unwrap()
                .1
                .fits_in(usize::MAX)
        );
        assert!(header(u64::MAX).is_err());
    }

    #[tokio::test]
    async fn snapshot_preparation_is_interruptible_and_checks_size_first() {
        use futures_util::FutureExt;
        // An empty reader would fail immediately if preparation tried to read.
        let snapshot = |len, bytes| SnapshotOf::<TypeConfig, Image> {
            meta: SnapshotMetaOf::<TypeConfig>::default(),
            snapshot: Image {
                len,
                ..Image::buffered(bytes, Head::EMPTY)
            },
        };
        let oversized = snapshot(MAX_MESSAGE_BYTES as u64, Vec::new());
        let err = encode_image(vote(), oversized).await.unwrap_err();
        assert_ne!(err.kind(), io::ErrorKind::UnexpectedEof);
        // Only the first block exists. Cancellation can win before the next read.
        let partial = snapshot(256 * 1024, vec![0; 128 * 1024]);
        assert!(encode_image(vote(), partial).now_or_never().is_none());
    }

    #[test]
    fn ambiguous_snapshot_boundaries_are_rejected() {
        let (header, _) = snapshot_header(
            vote(),
            SnapshotMetaOf::<TypeConfig>::default(),
            Head::EMPTY,
            2,
        )
        .unwrap();
        for suffix in [b"".as_slice(), b"x", b"xyz"] {
            let mut bytes = header.clone();
            bytes.extend_from_slice(suffix);
            assert!(Request::decode(&bytes).is_err());
        }
        let mut legacy: serde_json::Value = serde_json::from_slice(&header).unwrap();
        let fields = legacy["Snapshot"].as_object_mut().unwrap();
        fields.remove("len");
        fields.insert("data".into(), "eHg=".into());
        assert!(Request::decode(&encode(&legacy)).is_err());
        let mut missing = header;
        missing.pop();
        missing.extend_from_slice(b"xx");
        assert!(Request::decode(&missing).is_err());
        let mut ordinary = encode(&Request::ReadIndex);
        assert!(Request::decode(&ordinary).is_ok());
        ordinary.extend_from_slice(b"\nbody");
        assert!(Request::decode(&ordinary).is_err());
    }
}
