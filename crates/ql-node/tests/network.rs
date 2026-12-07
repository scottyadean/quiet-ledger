//! Multi-node proof-of-work tests over real post-quantum TLS gRPC on localhost.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio_stream::Stream;
use tonic::{Request, Response, Status};

use ql_core::{Address, Keypair, Scheme, SignedTransfer, Transfer};
use ql_ledger::{Allocation, Block, BlockHeader, Genesis, HEADER_VERSION, LedgerStore, PowParams, mine, transfers_root};
use ql_node::core::{CoreConfig, NodeCore, Source, now_secs, work_to_bytes};
use ql_node::mining::Miner;
use ql_node::net::{NetConfig, Network, PROTOCOL_VERSION, fetch_genesis};
use ql_node::proto::node_server::{Node as NodeRpc, NodeServer};
use ql_node::proto::*;
use ql_node::tls::{NodeIdentity, incoming};

const CHAIN: &str = "ql-net-test";

fn kp(byte: u8) -> Keypair {
    Scheme::MlDsa44.keypair_from_seed(vec![byte; 32]).unwrap()
}

fn addr(byte: u8) -> Address {
    Address::of(&kp(byte))
}

/// One-second blocks and low starting difficulty so tests run quickly.
fn genesis(chain_id: &str) -> Genesis {
    Genesis {
        chain_id: chain_id.into(),
        allowed_schemes: Scheme::ALL.to_vec(),
        pow: PowParams { target_block_secs: 1, initial_difficulty: 64 },
        timestamp: 1_700_000_000, // fixed, so every node builds the same genesis
        allocations: vec![Allocation { address: addr(1), amount: 1_000 }],
    }
}

fn signed(from: u8, to: u8, amount: u64, nonce: u64) -> SignedTransfer {
    let tr = Transfer { chain_id: CHAIN.into(), sender: addr(from), recipient: addr(to), amount, nonce };
    SignedTransfer::sign(tr, &kp(from)).unwrap()
}

struct TestNode {
    net: Arc<Network>,
    addr: String,
    miner: Mutex<Option<Miner>>,
    _dir: tempfile::TempDir,
}

impl TestNode {
    fn core(&self) -> &Arc<NodeCore> {
        self.net.core()
    }

    fn start_mining(&self, miner: u8) {
        *self.miner.lock().unwrap() = Some(Miner::start(self.core().clone(), addr(miner), 1));
    }

    fn stop_mining(&self) {
        if let Some(m) = self.miner.lock().unwrap().take() {
            m.stop();
        }
    }

    /// Mine exactly one block on this node's tip.
    fn mine_one(&self, miner: u8) {
        let (mut header, transfers) = self.core().block_template(addr(miner)).unwrap();
        header.nonce = mine(&header, 0, u64::MAX).unwrap();
        self.core().submit_block(Block { header, transfers }, Source::Local).unwrap();
    }

    fn height(&self) -> u64 {
        self.core().tip().height
    }
}

impl Drop for TestNode {
    fn drop(&mut self) {
        self.stop_mining();
    }
}

async fn start(genesis: Genesis, peers: &[&str]) -> TestNode {
    let dir = tempfile::tempdir().unwrap();
    let store = LedgerStore::create(dir.path().join("ledger.jsonl"), genesis).unwrap();
    let core = NodeCore::new(store, CoreConfig::DEFAULT);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = format!("https://{}", listener.local_addr().unwrap());
    let mut cfg = NetConfig::new(&addr, Arc::new(NodeIdentity::generate().unwrap()));
    cfg.maintenance_interval = Duration::from_millis(300);
    cfg.announce_delay = Duration::from_millis(20);
    let net = Network::new(core, cfg).unwrap();
    net.add_bootstrap(&peers.iter().map(|p| p.to_string()).collect::<Vec<_>>());
    tokio::spawn(net.clone().run(listener));
    TestNode { net, addr, miner: Mutex::new(None), _dir: dir }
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
    n.core().with_state(|l, _| l.balance(&addr(who)))
}

fn same_tip(nodes: &[&TestNode]) -> bool {
    let tips: Vec<_> = nodes.iter().map(|n| n.core().tip()).collect();
    tips.iter().all(|t| *t == tips[0])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transfer_relays_to_the_miner_and_its_block_reaches_all() {
    let a = start(genesis(CHAIN), &[]).await;
    let b = start(genesis(CHAIN), &[&a.addr]).await;
    let c = start(genesis(CHAIN), &[&b.addr]).await;
    wait_until(10, "c connected to b", || c.net.peers().iter().any(|p| p.addr == b.addr)).await;
    wait_until(10, "b connected to a", || b.net.peers().iter().any(|p| p.addr == a.addr)).await;

    a.start_mining(9);
    // Submit to C, which is not connected to the miner.
    for n in 0..3 {
        c.core().submit(signed(1, 2, 10, n), Source::Local).unwrap();
    }
    wait_until(20, "all 3 transfers mined and seen everywhere", || {
        [&a, &b, &c].iter().all(|n| balance(n, 2) == 30)
    })
    .await;
    a.stop_mining();
    wait_until(10, "identical tips", || same_tip(&[&a, &b, &c])).await;
    assert!(!a.net.peers().iter().any(|p| p.addr == c.addr), "A never talked to C directly");
    assert!([&a, &b, &c].iter().all(|n| n.core().with_state(|_, m| m.is_empty())), "mempools drained");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn separate_miners_converge_on_the_most_work_chain_after_connecting() {
    let g = genesis(CHAIN);
    let a = start(g.clone(), &[]).await;
    let b = start(g, &[]).await;
    // B spends alice's coins on its own chain while the two are apart.
    b.core().submit(signed(1, 3, 100, 0), Source::Local).unwrap();
    a.start_mining(8);
    b.start_mining(9);
    wait_until(30, "both chains have blocks", || a.height() >= 4 && b.height() >= 3).await;
    a.stop_mining();
    b.stop_mining();
    assert_ne!(a.core().tip(), b.core().tip(), "two independent chains");
    // Make the outcome deterministic: A's chain has strictly more work.
    while a.core().tip().cumulative_work <= b.core().tip().cumulative_work {
        a.mine_one(8);
    }
    let winner = a.core().tip();

    b.net.connect(&a.addr).await.unwrap();
    wait_until(15, "both on A's chain", || b.core().tip() == winner && a.core().tip() == winner).await;
    // B's transfer was orphaned by the reorg and is pending again, not lost.
    assert_eq!(balance(&b, 3), 0);
    assert_eq!(b.core().with_state(|_, m| m.len()), 1);
    wait_until(10, "A learns the returned transfer", || a.core().with_state(|_, m| m.len()) == 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transfers_pending_before_a_miner_connects_still_get_mined() {
    let b = start(genesis(CHAIN), &[]).await;
    b.core().submit(signed(1, 2, 10, 0), Source::Local).unwrap();
    let a = start(genesis(CHAIN), &[&b.addr]).await;
    a.start_mining(9);
    wait_until(20, "earlier transfer mined and seen by B", || balance(&a, 2) == 10 && balance(&b, 2) == 10).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_joiner_bootstraps_from_trusted_genesis_hash_and_syncs() {
    let g = genesis(CHAIN);
    let a = start(g.clone(), &[]).await;
    for _ in 0..8 {
        a.mine_one(9);
    }
    let me = NodeIdentity::generate().unwrap();
    let fetched = fetch_genesis(&a.addr, &g.hash(), &me).await.unwrap();
    assert!(fetch_genesis(&a.addr, &[0u8; 64], &me).await.is_err(), "wrong expected hash is refused");

    let d = start(fetched, &[&a.addr]).await;
    wait_until(10, "late joiner synced", || d.core().tip() == a.core().tip()).await;
    assert_eq!(d.height(), 8);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_on_another_genesis_is_refused() {
    let a = start(genesis(CHAIN), &[]).await;
    let mut other = genesis(CHAIN);
    other.allocations[0].amount = 999; // same chain id, different genesis
    let e = start(other, &[]).await;
    let err = e.net.connect(&a.addr).await.unwrap_err();
    assert!(err.contains("genesis"), "{err}");
    assert!(e.net.peers().is_empty());
    assert!(a.net.peers().is_empty());
}

/// A peer that passes the handshake, claims enormous work, and serves a block
/// whose proof of work is fake.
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
            cumulative_work: work_to_bytes(u128::MAX),
        }))
    }
    async fn get_genesis(&self, _: Request<GetGenesisRequest>) -> Result<Response<GenesisResponse>, Status> {
        Err(Status::unimplemented(""))
    }
    type GetBlocksStream = BlockStream;
    async fn get_blocks(&self, _: Request<GetBlocksRequest>) -> Result<Response<BlockStream>, Status> {
        let header = BlockHeader {
            version: HEADER_VERSION,
            height: 1,
            prev_id: self.genesis.hash(),
            timestamp: now_secs(),
            difficulty: u64::MAX, // claims huge work without doing it
            miner: addr(66),
            reward: 1,
            transfers_root: transfers_root(&[]),
            nonce: 0,
        };
        let msg = BlockMessage { block_json: serde_json::to_vec(&Block { header, transfers: vec![] }).unwrap() };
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
    let g = genesis(CHAIN);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_addr = format!("https://{}", listener.local_addr().unwrap());
    let bad_identity = NodeIdentity::generate().unwrap();
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(NodeServer::new(Malicious { genesis: g.clone() }))
            .serve_with_incoming(incoming(listener, bad_identity.server_config().unwrap())),
    );

    let honest = start(g, &[]).await;
    honest.net.connect(&bad_addr).await.unwrap();
    wait_until(10, "strike recorded", || honest.net.peers().iter().any(|p| p.addr == bad_addr && p.strikes >= 1))
        .await;
    assert_eq!(honest.height(), 0, "forged block not applied");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pinned_peer_must_present_the_pinned_node_id() {
    let a = start(genesis(CHAIN), &[]).await;
    let b = start(genesis(CHAIN), &[]).await;
    let wrong = format!("{}#{}", a.addr, "00".repeat(32));
    let err = b.net.connect(&wrong).await.unwrap_err();
    assert!(err.contains("does not match pinned"), "{err}");
    assert!(b.net.peers().is_empty());

    let right = format!("{}#{}", a.addr, a.net.node_id());
    b.net.connect(&right).await.unwrap();
    let peer = b.net.peers().into_iter().find(|p| p.addr == a.addr).unwrap();
    assert_eq!(peer.node_id, a.net.node_id());
    wait_until(10, "a connected back to b", || a.net.peers().iter().any(|p| p.node_id == b.net.node_id())).await;
}
