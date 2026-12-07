//! Multi-node tests over real gRPC on localhost.

use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio_stream::Stream;
use tonic::{Request, Response, Status};

use ql_core::{Address, Keypair, Scheme, SignedTransfer, Transfer};
use ql_ledger::{Allocation, Block, Genesis, LedgerStore, ValidatorKey};
use ql_node::core::{CoreConfig, NodeCore, Role, Source};
use ql_node::net::{NetConfig, Network, PROTOCOL_VERSION, fetch_genesis};
use ql_node::tls::{NodeIdentity, incoming};
use ql_node::proto::node_server::{Node as NodeRpc, NodeServer};
use ql_node::proto::*;

const CHAIN: &str = "ql-net-test";

fn kp(byte: u8) -> Keypair {
    Scheme::MlDsa44.keypair_from_seed(vec![byte; 32]).unwrap()
}

fn validator() -> Keypair {
    kp(200)
}

fn genesis(chain_id: &str) -> Genesis {
    Genesis {
        chain_id: chain_id.into(),
        allowed_schemes: Scheme::ALL.to_vec(),
        validator: ValidatorKey::of(&validator()),
        allocations: vec![Allocation { address: Address::of(&kp(1)), amount: 1_000 }],
    }
}

fn signed(from: u8, to: u8, amount: u64, nonce: u64) -> SignedTransfer {
    let (f, t) = (kp(from), kp(to));
    let tr = Transfer { chain_id: CHAIN.into(), sender: Address::of(&f), recipient: Address::of(&t), amount, nonce };
    SignedTransfer::sign(tr, &f).unwrap()
}

fn fast_core_config() -> CoreConfig {
    CoreConfig { block_interval: Duration::from_millis(200), ..CoreConfig::DEFAULT }
}

struct TestNode {
    net: Arc<Network>,
    addr: String,
    _dir: tempfile::TempDir,
}

impl TestNode {
    fn core(&self) -> &Arc<NodeCore> {
        self.net.core()
    }
}

async fn start(genesis: Genesis, role: Role, peers: &[&str]) -> TestNode {
    let dir = tempfile::tempdir().unwrap();
    let store = LedgerStore::create(dir.path().join("ledger.jsonl"), genesis).unwrap();
    let core = NodeCore::new(store, role, fast_core_config()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = format!("https://{}", listener.local_addr().unwrap());
    let mut cfg = NetConfig::new(&addr, Arc::new(NodeIdentity::generate().unwrap()));
    cfg.maintenance_interval = Duration::from_millis(300);
    cfg.announce_delay = Duration::from_millis(20);
    let net = Network::new(core.clone(), cfg).unwrap();
    net.add_bootstrap(&peers.iter().map(|p| p.to_string()).collect::<Vec<_>>());
    tokio::spawn(net.clone().run(listener));
    tokio::spawn(core.run_producer());
    TestNode { net, addr, _dir: dir }
}

/// Poll `cond` until it holds or `secs` elapse.
async fn wait_until(secs: u64, what: &str, cond: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    while !cond() {
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn balance(n: &TestNode, who: u8) -> u64 {
    n.core().with_state(|l, _| l.balance(&Address::of(&kp(who))))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transfer_relays_through_middle_node_and_block_reaches_all() {
    let a = start(genesis(CHAIN), Role::Validator(validator()), &[]).await;
    let b = start(genesis(CHAIN), Role::Full, &[&a.addr]).await;
    let c = start(genesis(CHAIN), Role::Full, &[&b.addr]).await;
    wait_until(10, "c connected to b", || c.net.peers().iter().any(|p| p.addr == b.addr)).await;
    wait_until(10, "b connected to a", || b.net.peers().iter().any(|p| p.addr == a.addr)).await;

    // Submit to C, which is not connected to the validator.
    for n in 0..3 {
        c.core().submit(signed(1, 2, 10, n), Source::Local).unwrap();
    }
    wait_until(15, "block on all nodes with all 3 transfers", || {
        [&a, &b, &c].iter().all(|n| balance(n, 2) == 30)
    })
    .await;

    let tips: Vec<_> = [&a, &b, &c].iter().map(|n| n.core().tip()).collect();
    assert!(tips.iter().all(|t| *t == tips[0]), "identical tips: {tips:?}");
    assert!(!a.net.peers().iter().any(|p| p.addr == c.addr), "A never talked to C directly");
    assert!([&a, &b, &c].iter().all(|n| n.core().with_state(|_, m| m.is_empty())), "mempools drained");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transfers_pending_before_a_peer_connects_still_reach_it() {
    // B accepts a transfer while it has no peers; the validator connects later.
    let b = start(genesis(CHAIN), Role::Full, &[]).await;
    b.core().submit(signed(1, 2, 10, 0), Source::Local).unwrap();
    let a = start(genesis(CHAIN), Role::Validator(validator()), &[&b.addr]).await;
    wait_until(10, "validator received the earlier transfer and its block reached B", || {
        balance(&a, 2) == 10 && balance(&b, 2) == 10
    })
    .await;
    assert_eq!(a.core().tip(), b.core().tip());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_joiner_bootstraps_from_trusted_genesis_hash_and_syncs() {
    let a = start(genesis(CHAIN), Role::Validator(validator()), &[]).await;
    for n in 0..5 {
        a.core().submit(signed(1, 2, 1, n), Source::Local).unwrap();
        let h = n + 1;
        wait_until(10, "block produced", || a.core().tip().0 == h).await;
    }

    let trusted_hash = genesis(CHAIN).hash();
    let me = NodeIdentity::generate().unwrap();
    let fetched = fetch_genesis(&a.addr, &trusted_hash, &me).await.unwrap();
    assert!(fetch_genesis(&a.addr, &[0u8; 64], &me).await.is_err(), "wrong expected hash is refused");

    let d = start(fetched, Role::Full, &[&a.addr]).await;
    wait_until(10, "late joiner synced", || d.core().tip() == a.core().tip()).await;
    assert_eq!(balance(&d, 2), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_on_another_genesis_is_refused() {
    let a = start(genesis(CHAIN), Role::Validator(validator()), &[]).await;
    let mut other = genesis(CHAIN);
    other.allocations[0].amount = 999; // same chain id, different genesis
    let e = start(other, Role::Full, &[]).await;
    let err = e.net.connect(&a.addr).await.unwrap_err();
    assert!(err.contains("genesis"), "{err}");
    assert!(e.net.peers().is_empty());
    assert!(a.net.peers().is_empty());
}

/// A peer that passes the handshake, claims to be ahead, and serves a forged block.
struct Malicious {
    genesis: Genesis,
}

type BlockStream = Pin<Box<dyn Stream<Item = Result<BlockMessage, Status>> + Send>>;

#[tonic::async_trait]
impl NodeRpc for Malicious {
    async fn handshake(&self, _: Request<HandshakeRequest>) -> Result<Response<HandshakeResponse>, Status> {
        Ok(Response::new(HandshakeResponse {
            protocol_version: PROTOCOL_VERSION,
            chain_id: self.genesis.chain_id.clone(),
            genesis_hash: self.genesis.hash(),
            height: 1,
            tip_hash: vec![0; 64],
            listen_addr: String::new(),
        }))
    }
    async fn get_genesis(&self, _: Request<GetGenesisRequest>) -> Result<Response<GenesisResponse>, Status> {
        Err(Status::unimplemented(""))
    }
    type GetBlocksStream = BlockStream;
    async fn get_blocks(&self, _: Request<GetBlocksRequest>) -> Result<Response<BlockStream>, Status> {
        // Signed by a key that is not the genesis validator.
        let block = Block::build(1, 0, self.genesis.hash(), vec![signed(1, 9, 500, 0)], &kp(66)).unwrap();
        let msg = BlockMessage { block_json: serde_json::to_vec(&block).unwrap() };
        Ok(Response::new(Box::pin(tokio_stream::iter(vec![Ok(msg)]))))
    }
    async fn announce(&self, _: Request<AnnounceRequest>) -> Result<Response<AnnounceResponse>, Status> {
        Ok(Response::new(AnnounceResponse {}))
    }
    async fn get_transfers(&self, _: Request<GetTransfersRequest>) -> Result<Response<GetTransfersResponse>, Status> {
        Ok(Response::new(GetTransfersResponse { transfer_json: vec![] }))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_block_from_peer_is_rejected_and_struck() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_addr = format!("https://{}", listener.local_addr().unwrap());
    let bad_identity = NodeIdentity::generate().unwrap();
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(NodeServer::new(Malicious { genesis: genesis(CHAIN) }))
            .serve_with_incoming(incoming(listener, bad_identity.server_config().unwrap())),
    );

    let honest = start(genesis(CHAIN), Role::Full, &[]).await;
    honest.net.connect(&bad_addr).await.unwrap();
    wait_until(10, "strike recorded", || honest.net.peers().iter().any(|p| p.addr == bad_addr && p.strikes >= 1))
        .await;
    assert_eq!(honest.core().tip().0, 0, "forged block not applied");
    assert_eq!(balance(&honest, 9), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pinned_peer_must_present_the_pinned_node_id() {
    let a = start(genesis(CHAIN), Role::Validator(validator()), &[]).await;
    let b = start(genesis(CHAIN), Role::Full, &[]).await;
    let wrong = format!("{}#{}", a.addr, "00".repeat(32));
    let err = b.net.connect(&wrong).await.unwrap_err();
    assert!(err.contains("does not match pinned"), "{err}");
    assert!(b.net.peers().is_empty());

    let right = format!("{}#{}", a.addr, a.net.node_id());
    b.net.connect(&right).await.unwrap();
    let peer = b.net.peers().into_iter().find(|p| p.addr == a.addr).unwrap();
    assert_eq!(peer.node_id, a.net.node_id());
    // A learned B's identity from mutual TLS and connected back to the same node.
    wait_until(10, "a connected back to b", || a.net.peers().iter().any(|p| p.node_id == b.net.node_id())).await;
}
