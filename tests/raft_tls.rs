//! A fixed three-voter group over mutually authenticated loopback sockets.
//! The host owns the TLS policy. Each connection carries one request and response.

#[path = "support/raft_network.rs"]
mod network;

use std::{collections::BTreeMap, io, sync::Arc, time::Duration};

use factlog::{
    Fact, SigningKey, Verifier,
    raft::{RaftJournal, Transport},
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{Instant, sleep, timeout},
};
use tokio_rustls::{
    TlsAcceptor, TlsConnector,
    rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName},
        server::WebPkiClientVerifier,
    },
};

const LIMIT: usize = 8 << 20;
const DEADLINE: Duration = Duration::from_secs(5);
const WAIT: Duration = Duration::from_secs(20);
type Members = BTreeMap<u64, CertificateDer<'static>>;

#[tokio::test]
async fn admission_requires_a_listed_client_and_the_intended_server() {
    timeout(WAIT, check_identities()).await.unwrap();
}

async fn check_identities() {
    let (peers, anonymous) = identities();
    let listener = listen().await;
    let address = listener.local_addr().unwrap().to_string();
    for client in [&peers[&4].client, &anonymous] {
        let (server, response) = tokio::join!(
            peers[&1].receive(&listener),
            peers[&2].exchange(client, 1, &address, b"request")
        );
        assert!(server.is_err());
        assert!(response.is_err());
    }
    // A matching server name and chain still need the configured leaf.
    let mut stale = peers[&2].clone();
    let wrong = stale.members[&3].clone();
    Arc::make_mut(&mut stale.members).insert(1, wrong);
    let (server, response) = tokio::join!(
        peers[&1].receive(&listener),
        stale.send(1, &address, b"request".to_vec())
    );
    assert!(server.is_err());
    assert_eq!(
        response.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );

    // A real voter answering for another destination must also fail.
    let (server, response) = tokio::join!(
        peers[&1].receive(&listener),
        peers[&2].send(3, &address, b"request".to_vec())
    );
    assert!(server.is_err());
    assert!(response.is_err());
}

#[tokio::test]
async fn frames_are_bounded_and_stalled_connections_expire() {
    let huge = u32::MAX.to_be_bytes();
    assert_eq!(
        read_frame(&mut huge.as_slice()).await.unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    let short = [0, 0, 0, 2, 1];
    assert_eq!(
        read_frame(&mut short.as_slice()).await.unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    let mut bytes = vec![];
    write_frame(&mut bytes, &vec![1; LIMIT]).await.unwrap();
    assert_eq!(
        read_frame(&mut bytes.as_slice()).await.unwrap().len(),
        LIMIT
    );
    assert!(write_frame(&mut bytes, &vec![1; LIMIT + 1]).await.is_err());
    let (peers, _) = identities();
    let listener = listen().await;
    let _idle = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (socket, _) = listener.accept().await.unwrap();
    let result = peers[&1].accept(socket, Duration::from_millis(50)).await;
    assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::TimedOut));
}

#[derive(Clone)]
struct Peer {
    client: TlsConnector,
    server: TlsAcceptor,
    members: Arc<Members>,
}

struct Identity {
    leaf: CertificateDer<'static>,
    key: Vec<u8>,
}

fn issue() -> (CertificateDer<'static>, BTreeMap<u64, Identity>) {
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().unwrap();
    let root = ca.self_signed(&key).unwrap().der().clone();
    let issuer = Issuer::new(ca, key);
    let mut leaves = BTreeMap::new();
    // A fourth leaf issued by the same CA stays outside membership.
    for id in 1..=4 {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![format!("node-{id}.test")]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, format!("node-{id}"));
        let leaf = params.signed_by(&key, &issuer).unwrap().der().clone();
        leaves.insert(
            id,
            Identity {
                leaf,
                key: key.serialize_der(),
            },
        );
    }
    (root, leaves)
}

fn roots(root: CertificateDer<'static>) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(root).unwrap();
    roots
}

impl Peer {
    fn new(root: CertificateDer<'static>, members: Members, identity: Identity) -> Self {
        let roots = roots(root);
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots.clone()))
            .build()
            .unwrap();
        let private = || PrivatePkcs8KeyDer::from(identity.key.clone()).into();
        let server = ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![identity.leaf.clone()], private())
            .unwrap();
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![identity.leaf], private())
            .unwrap();
        Self {
            client: TlsConnector::from(Arc::new(config)),
            server: TlsAcceptor::from(Arc::new(server)),
            members: Arc::new(members),
        }
    }
}

fn identities() -> (BTreeMap<u64, Peer>, TlsConnector) {
    let (root, leaves) = issue();
    let members: Members = leaves
        .range(..=3)
        .map(|(&id, identity)| (id, identity.leaf.clone()))
        .collect();
    let peers = leaves
        .into_iter()
        .map(|(id, identity)| (id, Peer::new(root.clone(), members.clone(), identity)))
        .collect();
    let anonymous = ClientConfig::builder()
        .with_root_certificates(roots(root))
        .with_no_client_auth();
    (peers, TlsConnector::from(Arc::new(anonymous)))
}

async fn listen() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

fn check_size(size: usize) -> io::Result<()> {
    if size > LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    Ok(())
}

async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let len = stream.read_u32().await? as usize;
    check_size(len)?;
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

async fn write_frame(stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    check_size(bytes.len())?;
    stream
        .write_u32(u32::try_from(bytes.len()).map_err(io::Error::other)?)
        .await?;
    stream.write_all(bytes).await?;
    stream.flush().await
}

type Incoming = (tokio_rustls::server::TlsStream<TcpStream>, Vec<u8>);

impl Peer {
    async fn exchange(
        &self,
        client: &TlsConnector,
        to: u64,
        address: &str,
        message: &[u8],
    ) -> io::Result<Vec<u8>> {
        let cert = self
            .members
            .get(&to)
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let name = ServerName::try_from(format!("node-{to}.test")).map_err(io::Error::other)?;
        let socket = TcpStream::connect(address).await?;
        socket.set_nodelay(true)?;
        let mut stream = client.connect(name, socket).await?;
        if stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            != Some(cert)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        write_frame(&mut stream, message).await?;
        read_frame(&mut stream).await
    }

    async fn accept(&self, socket: TcpStream, limit: Duration) -> io::Result<Incoming> {
        timeout(limit, async {
            socket.set_nodelay(true)?;
            let mut stream = self.server.accept(socket).await?;
            let leaf = stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| chain.first());
            if !self.members.values().any(|cert| Some(cert) == leaf) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let message = read_frame(&mut stream).await?;
            Ok((stream, message))
        })
        .await?
    }

    async fn receive(&self, listener: &TcpListener) -> io::Result<Incoming> {
        self.accept(listener.accept().await?.0, DEADLINE).await
    }

    async fn serve(self, listener: TcpListener, node: Arc<RaftJournal>) {
        let mut calls = JoinSet::new();
        loop {
            while calls.len() >= 8 {
                calls.join_next().await.unwrap().unwrap();
            }
            let (socket, _) = listener.accept().await.unwrap();
            let peer = self.clone();
            let node = node.clone();
            calls.spawn(async move {
                let Ok((mut stream, message)) = peer.accept(socket, DEADLINE).await else {
                    return;
                };
                let _ = timeout(DEADLINE, async {
                    write_frame(&mut stream, &node.handle(message).await).await
                })
                .await;
            });
        }
    }
}

impl Transport for Peer {
    async fn send(&self, to: u64, address: &str, message: Vec<u8>) -> io::Result<Vec<u8>> {
        timeout(DEADLINE, self.exchange(&self.client, to, address, &message)).await?
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_history_survives_an_interrupted_transfer_after_purge() {
    timeout(WAIT, recover()).await.expect("recovery deadline");
}

async fn recover() {
    let dir = tempfile::tempdir().unwrap();
    let (peers, _) = identities();
    let key = SigningKey::from_bytes(&[31; 32]);
    let mut servers = JoinSet::new();
    let mut nodes = BTreeMap::new();
    let mut voters = BTreeMap::new();
    let mut late = None;
    for id in 1..=3 {
        let listener = listen().await;
        voters.insert(id, listener.local_addr().unwrap().to_string());
        let node = RaftJournal::options()
            .sign_with(key.clone())
            .snapshot_every(if id == 3 { 1000 } else { 3 })
            .open(id, dir.path().join(id.to_string()), peers[&id].clone())
            .await
            .unwrap();
        if id == 3 {
            // Refuse connections while disconnected, including queued handshakes.
            let (resume, mut ready) = tokio::sync::oneshot::channel::<()>();
            let offline = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = &mut ready => return listener,
                        socket = listener.accept() => drop(socket.unwrap()),
                    }
                }
            });
            late = Some((resume, offline));
        } else {
            servers.spawn(peers[&id].clone().serve(listener, node.clone()));
        }
        nodes.insert(id, node);
    }
    nodes[&1].initialize(voters).await.unwrap();
    let id = nodes[&1].wait_for_leader(WAIT).await.unwrap();
    let leader = &nodes[&id];
    leader
        .append(Fact::new("one", vec![0xff, b'\n']).owe("out"))
        .await
        .unwrap();
    let delivery = leader.owed().unwrap();
    for i in 0..8 {
        leader
            .append(Fact::new("more", vec![i; 32 * 1024]))
            .await
            .unwrap();
    }
    while leader.status().purged.unwrap_or_default() < 6 {
        sleep(Duration::from_millis(10)).await;
    }
    let progress = leader.status();
    assert!(progress.snapshot >= progress.purged);
    let (resume, offline) = late.unwrap();
    resume.send(()).unwrap();
    let late = offline.await.unwrap();
    let fresh = &nodes[&3];
    assert_eq!(fresh.head().seq, 0);
    // Drop the first large request before dispatch. The other voters must
    // keep committing, and a retry must include the newly appended suffix.
    let start = Instant::now();
    interrupt_recovery(&peers[&3], &late, fresh).await;
    // A small snapshot or append from before the purge may have arrived, never the rest.
    assert_ne!(fresh.head(), leader.head());
    let writing = Instant::now();
    let head = leader.append(Fact::new("last", vec![0])).await.unwrap();
    let ack = writing.elapsed();
    servers.spawn(peers[&3].clone().serve(late, fresh.clone()));
    let file =
        |node: &RaftJournal| std::fs::read(node.journal_dir().join("journal.jsonl")).unwrap();
    let expected = file(leader);
    for node in nodes.values() {
        assert_eq!(node.catch_up(WAIT).await.unwrap(), head);
        assert_eq!(file(node), expected);
        assert_eq!(node.owed().unwrap(), delivery);
    }
    let status = fresh.status();
    assert!(status.snapshot.is_some());
    assert_eq!(fresh.record(1).unwrap().body(), &[0xff, b'\n']);
    let verified = Verifier::new()
        .trust(key.public_key())
        .strict()
        .verify(expected.as_slice())
        .unwrap();
    assert_eq!(verified.head, head);
    eprintln!(
        "{} signed journal bytes, snapshot {:?}, append during outage {ack:?}, recovery including retry {:?}",
        expected.len(),
        status.snapshot,
        start.elapsed()
    );
    for node in nodes.values() {
        node.shutdown().await.unwrap();
    }
    servers.shutdown().await;
}

async fn interrupt_recovery(peer: &Peer, listener: &TcpListener, fresh: &RaftJournal) {
    loop {
        let Ok((mut stream, bytes)) = peer.receive(listener).await else {
            continue;
        };
        // After purge the empty voter needs a full snapshot. Leave control
        // messages alone and close the first bulk exchange before dispatch.
        if bytes.len() > 128 * 1024 {
            return;
        }
        let _ = write_frame(&mut stream, &fresh.handle(bytes).await).await;
    }
}
