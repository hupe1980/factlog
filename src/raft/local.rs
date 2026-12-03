//! Nodes in one process: for tests, demos and drills.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    sync::{Arc, Mutex, Weak},
};

use super::{RaftJournal, Transport};

/// A network of nodes in one process that can isolate and heal nodes.
///
/// ```no_run
/// # async fn demo() -> Result<(), factlog::Error> {
/// use factlog::raft::{LocalNetwork, RaftJournal};
///
/// let network = LocalNetwork::new();
/// let mut nodes = Vec::new();
/// for id in 1..=3 {
///     let node = RaftJournal::open(id, format!("data/node-{id}"), network.transport(id)).await?;
///     network.add(&node);
///     nodes.push(node);
/// }
/// nodes[0].initialize([(1, "1"), (2, "2"), (3, "3")]).await?;
/// # Ok(()) }
/// ```
#[derive(Clone, Default)]
pub struct LocalNetwork {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Default)]
struct Inner {
    nodes: BTreeMap<u64, Weak<RaftJournal>>,
    isolated: BTreeSet<u64>,
}

impl std::fmt::Debug for LocalNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalNetwork").finish_non_exhaustive()
    }
}

impl LocalNetwork {
    /// An empty network.
    #[must_use]
    pub fn new() -> LocalNetwork {
        LocalNetwork::default()
    }

    /// The transport node `id` sends with.
    #[must_use]
    pub fn transport(&self, id: u64) -> LocalTransport {
        LocalTransport {
            from: id,
            network: self.clone(),
        }
    }

    /// Makes `node` reachable. The network holds it weakly: drop the node to kill it.
    pub fn add(&self, node: &Arc<RaftJournal>) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.nodes.insert(node.id(), Arc::downgrade(node));
        }
    }

    /// Cuts node `id` off from every other node, in both directions.
    pub fn isolate(&self, id: u64) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.isolated.insert(id);
        }
    }

    /// Reconnects node `id`.
    pub fn heal(&self, id: u64) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.isolated.remove(&id);
        }
    }

    fn route(&self, from: u64, to: u64) -> io::Result<Arc<RaftJournal>> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("network lock poisoned"))?;
        if inner.isolated.contains(&from) || inner.isolated.contains(&to) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "isolated"));
        }
        inner
            .nodes
            .get(&to)
            .and_then(Weak::upgrade)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "no such node"))
    }
}

/// A node's side of a [`LocalNetwork`].
#[derive(Clone, Debug)]
pub struct LocalTransport {
    from: u64,
    network: LocalNetwork,
}

impl Transport for LocalTransport {
    async fn send(&self, to: u64, _address: &str, message: Vec<u8>) -> io::Result<Vec<u8>> {
        let node = self.network.route(self.from, to)?;
        Ok(node.handle(&message).await)
    }
}
