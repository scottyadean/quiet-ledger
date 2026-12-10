//! Multi-node proof-of-work and finality tests over real post-quantum TLS
//! gRPC on localhost.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio_stream::Stream;
use tonic::{Request, Response, Status};

use ql_core::{Address, Keypair, Scheme, SignedTransfer, Transfer};
use ql_ledger::finality::Vote;
use ql_ledger::{
    Activation, Allocation, Block, BlockHeader, BlockId, Checkpoint, FinalityParams, Genesis, LedgerError, LedgerStore,
    PowParams, Rules, Schedule, SignedVote, SlashEvidence,
};
use ql_node::core::{CoreConfig, NodeCore, Source, now_secs, work_to_bytes};
use ql_node::mining::{Miner, MinerMode};
use ql_node::net::{MAX_MESSAGE_BYTES, NetConfig, Network, PROTOCOL_VERSION, fetch_genesis, fetch_snapshot};
use ql_node::staking::{Staker, VoteJournal, journal_path};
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
        pow: PowParams { target_block_secs: 1, initial_difficulty: 4 },
        finality: FinalityParams { checkpoint_interval: 2 },
        timestamp: 1_700_000_000, // fixed, so every node builds the same genesis
        allocations: vec![Allocation::new(addr(1), 1_000_000)],
    }
}

/// The same with key 5 as the only genesis validator.
fn validator_genesis() -> Genesis {
    let mut g = genesis(CHAIN);
    g.allocations.push(Allocation { address: addr(5), amount: 100, voting: 100 });
    g
}

fn vote(n: &TestNode, source: Checkpoint, target: Checkpoint) -> SignedVote {
    let v = Vote { genesis_id: n.core().genesis().id(), validator: addr(5), source, target };
    SignedVote::sign(v, &kp(5)).unwrap()
}

/// Checkpoint at `height` on the node's active chain.
fn cp(n: &TestNode, height: u64) -> Checkpoint {
    n.core().with_state(|l, _| Checkpoint::new(height, l.block_at(height).map_or(l.genesis_id(), Block::id)))
}

/// Mine a block on `parent` (any stored block) with `votes`, submit it, return it.
fn mine_on(n: &TestNode, parent: &BlockId, votes: Vec<SignedVote>, miner: u8, skew: u64) -> Block {
    let block = n.core().with_state(|l, _| {
        let ts = l.block(parent).map_or(l.genesis().timestamp, |b| b.header.timestamp) + 1 + skew;
        let mut h = l.header_for(parent, addr(miner), ts, &[], &votes, &[]);
        h.nonce = ql_ledger::mine(&h, &l.seed_after(parent), 0, u64::MAX).unwrap();
        Block { header: h, transfers: vec![], votes, evidence: vec![] }
    });
    let _ = n.core().submit_block(block.clone(), Source::Local);
    block
}

/// The default minimum relay fee for a test (ML-DSA) transfer.
fn relay_fee() -> u64 {
    let size = SignedTransfer::estimated_wire_size(Scheme::MlDsa44, CHAIN);
    ql_core::supply::fee_for(ql_ledger::MempoolLimits::DEFAULT.min_fee_per_byte, size).unwrap()
}

/// A transfer paying the default minimum relay fee.
fn signed(from: u8, to: u8, amount: u64, nonce: u64) -> SignedTransfer {
    signed_fee(from, to, amount, relay_fee(), nonce)
}

fn signed_fee(from: u8, to: u8, amount: u64, fee: u64, nonce: u64) -> SignedTransfer {
    let tr = Transfer::new(CHAIN, addr(from), addr(to), amount, fee, nonce);
    SignedTransfer::sign(tr, &kp(from)).unwrap()
}

struct TestNode {
    net: Arc<Network>,
    addr: String,
    miner: Mutex<Option<Miner>>,
    staker: Mutex<Option<Staker>>,
    _dir: tempfile::TempDir,
}

impl TestNode {
    fn core(&self) -> &Arc<NodeCore> {
        self.net.core()
    }

    fn start_mining(&self, miner: u8) {
        *self.miner.lock().unwrap() = Some(Miner::start(self.core().clone(), addr(miner), 1, MinerMode::Light));
    }

    fn stop_mining(&self) {
        if let Some(m) = self.miner.lock().unwrap().take() {
            m.stop();
        }
    }

    /// Run validator key 5 on this node with a fresh journal.
    fn start_staking(&self) {
        let gid = self.core().genesis().id();
        let path = journal_path(self._dir.path(), &gid, &addr(5));
        VoteJournal::init(&path, gid, addr(5)).unwrap();
        let journal = VoteJournal::open(&path, gid, addr(5)).unwrap();
        *self.staker.lock().unwrap() = Some(Staker::start(self.core().clone(), kp(5), journal));
    }

    fn finalized(&self) -> u64 {
        self.core().tip().finalized.height
    }

    /// Mine exactly one block on this node's tip.
    fn mine_one(&self, miner: u8) {
        let block = self.core().block_template(addr(miner)).unwrap().solve();
        self.core().submit_block(block, Source::Local).unwrap();
    }

    fn height(&self) -> u64 {
        self.core().tip().height
    }
}

impl Drop for TestNode {
    fn drop(&mut self) {
        self.stop_mining();
        if let Some(s) = self.staker.lock().unwrap().take() {
            s.stop();
        }
    }
}

async fn start(genesis: Genesis, peers: &[&str]) -> TestNode {
    let dir = tempfile::tempdir().unwrap();
    let store = LedgerStore::create(dir.path().join("ledger.jsonl"), genesis).unwrap();
    start_with(store, dir, peers).await
}

async fn start_with(store: LedgerStore, dir: tempfile::TempDir, peers: &[&str]) -> TestNode {
    start_configured(store, dir, peers, CoreConfig::DEFAULT).await
}

async fn start_configured(store: LedgerStore, dir: tempfile::TempDir, peers: &[&str], config: CoreConfig) -> TestNode {
    let core = NodeCore::new(store, config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = format!("https://{}", listener.local_addr().unwrap());
    let mut cfg = NetConfig::new(&addr, Arc::new(NodeIdentity::generate().unwrap()));
    cfg.maintenance_interval = Duration::from_millis(300);
    cfg.announce_delay = Duration::from_millis(20);
    let net = Network::new(core, cfg).unwrap();
    net.add_bootstrap(&peers.iter().map(|p| p.to_string()).collect::<Vec<_>>());
    tokio::spawn(net.clone().run(listener));
    TestNode { net, addr, miner: Mutex::new(None), staker: Mutex::new(None), _dir: dir }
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
            min_protocol_version: PROTOCOL_VERSION,
            chain_id: self.genesis.chain_id.clone(),
            genesis_hash: self.genesis.hash(),
            height: 1,
            tip_hash: vec![0; 64],
            listen_addr: String::new(),
            cumulative_work: work_to_bytes(u128::MAX),
            justified_height: 0,
            justified_id: self.genesis.hash(),
            finalized_height: 0,
            finalized_id: self.genesis.hash(),
        }))
    }
    async fn get_genesis(&self, _: Request<GetGenesisRequest>) -> Result<Response<GenesisResponse>, Status> {
        Err(Status::unimplemented(""))
    }
    type GetBlocksStream = BlockStream;
    async fn get_blocks(&self, _: Request<GetBlocksRequest>) -> Result<Response<BlockStream>, Status> {
        let ledger = ql_ledger::Ledger::new(self.genesis.clone()).unwrap();
        let mut header: BlockHeader = ledger.header_for(&ledger.genesis_id(), addr(66), now_secs(), &[], &[], &[]);
        header.difficulty = u64::MAX; // claims huge work without doing it
        let msg = BlockMessage { block_json: serde_json::to_vec(&Block::new(header, vec![])).unwrap() };
        Ok(Response::new(Box::pin(tokio_stream::iter(vec![Ok(msg)]))))
    }
    async fn announce(&self, _: Request<AnnounceRequest>) -> Result<Response<AnnounceResponse>, Status> {
        Ok(Response::new(AnnounceResponse {}))
    }
    async fn get_transfers(&self, _: Request<GetTransfersRequest>) -> Result<Response<GetTransfersResponse>, Status> {
        Ok(Response::new(GetTransfersResponse { transfer_json: vec![] }))
    }
    async fn get_votes(&self, _: Request<GetVotesRequest>) -> Result<Response<GetVotesResponse>, Status> {
        Ok(Response::new(GetVotesResponse { vote_json: vec![] }))
    }
    async fn get_evidence(&self, _: Request<GetEvidenceRequest>) -> Result<Response<GetEvidenceResponse>, Status> {
        Ok(Response::new(GetEvidenceResponse { evidence_json: vec![] }))
    }
    type GetSnapshotStream = Pin<Box<dyn Stream<Item = Result<SnapshotMessage, Status>> + Send>>;
    async fn get_snapshot(&self, _: Request<GetSnapshotRequest>) -> Result<Response<Self::GetSnapshotStream>, Status> {
        Err(Status::unimplemented(""))
    }
    type GetFinalityStream = Pin<Box<dyn Stream<Item = Result<FinalityMessage, Status>> + Send>>;
    async fn get_finality(&self, _: Request<GetFinalityRequest>) -> Result<Response<Self::GetFinalityStream>, Status> {
        Err(Status::unimplemented(""))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn below_minimum_fee_transfers_are_not_relayed_and_cost_the_sender_no_strike() {
    // A relays free transfers; B (the default policy) does not.
    let dir = tempfile::tempdir().unwrap();
    let store = LedgerStore::create(dir.path().join("ledger.jsonl"), genesis(CHAIN)).unwrap();
    let free = CoreConfig { limits: ql_ledger::MempoolLimits { min_fee_per_byte: 0, ..ql_ledger::MempoolLimits::DEFAULT }, ..CoreConfig::DEFAULT };
    let a = start_configured(store, dir, &[], free).await;
    let b = start(genesis(CHAIN), &[&a.addr]).await;
    wait_until(10, "b connected to a", || b.net.peers().iter().any(|p| p.addr == a.addr)).await;

    a.core().submit(signed_fee(1, 2, 10, 0, 0), Source::Local).unwrap();
    a.core().submit(signed_fee(1, 2, 10, relay_fee(), 1), Source::Local).unwrap();
    // The paying transfer needs the free one first, so B rejects both, but
    // only for policy and nonce reasons: neither is a strike.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(b.core().with_state(|_, m| m.len()), 0);
    assert!(b.net.peers().iter().all(|p| p.strikes == 0), "policy differences are not misbehaviour");

    // Fee policy is local: a block that includes the free transfer is valid
    // for B, which syncs it.
    a.mine_one(9);
    assert_eq!(a.core().with_state(|l, _| l.block_at(1).unwrap().transfers.len()), 2);
    wait_until(15, "b syncs a's block", || b.core().tip() == a.core().tip()).await;
    assert_eq!(balance(&b, 2), 20);
    assert!(b.net.peers().iter().all(|p| p.strikes == 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_without_an_upgrade_stops_at_it_warns_and_strikes_no_one() {
    // A runs a release with a version-5 upgrade at height 3; B does not know it.
    let dir = tempfile::tempdir().unwrap();
    let v2 = Rules { header_version: Rules::V1.header_version + 1, ..Rules::V1 };
    let schedule =
        Schedule::new(vec![Activation { height: 1, rules: Rules::V1 }, Activation { height: 3, rules: v2 }]).unwrap();
    let store = LedgerStore::create_with_schedule(dir.path().join("ledger.jsonl"), genesis(CHAIN), schedule).unwrap();
    let a = start_with(store, dir, &[]).await;
    let b = start(genesis(CHAIN), &[&a.addr]).await;
    wait_until(10, "b connected to a", || b.net.peers().iter().any(|p| p.addr == a.addr)).await;
    for _ in 0..4 {
        a.mine_one(9);
    }
    wait_until(15, "b reaches the activation height and notices", || b.core().upgrade_notice().is_some()).await;
    assert_eq!(b.height(), 2, "b follows up to the last block its rules cover");
    let notice = b.core().upgrade_notice().unwrap();
    assert_eq!((notice.height, notice.version, notice.max_known), (3, 5, 4));
    assert!(notice.message().contains("upgrade required"));
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(b.net.peers().iter().all(|p| p.strikes == 0), "an upgraded peer is not misbehaving");
    assert!(a.core().upgrade_notice().is_none());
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn validator_votes_relay_to_the_miner_and_finality_reaches_every_node() {
    let g = validator_genesis();
    let a = start(g.clone(), &[]).await;
    let b = start(g, &[&a.addr]).await;
    wait_until(10, "b connected to a", || b.net.peers().iter().any(|p| p.addr == a.addr)).await;
    // The validator runs on B, which does not mine; its votes reach A by gossip.
    b.start_staking();
    a.start_mining(9);
    wait_until(90, "checkpoint 4 finalized on both nodes", || a.finalized() >= 4 && b.finalized() >= 4).await;
    a.stop_mining();
    wait_until(10, "same tip", || same_tip(&[&a, &b])).await;
    let carried = a.core().with_state(|l, _| l.blocks().iter().map(|b| b.votes.len()).sum::<usize>());
    assert!(carried >= 3, "votes were mined into blocks");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_on_a_heavier_branch_adopts_the_better_justified_branch_through_sync() {
    let g = validator_genesis();
    let a = start(g.clone(), &[]).await;
    let b = start(g, &[]).await;
    // A: two blocks, then a block carrying the vote that justifies checkpoint 2.
    a.mine_one(9);
    a.mine_one(9);
    let v = vote(&a, cp(&a, 0), cp(&a, 2));
    mine_on(&a, &a.core().tip().id, vec![v], 9, 0);
    assert_eq!(a.core().tip().justified.height, 2);
    // B: more work, no votes.
    while b.core().tip().cumulative_work <= a.core().tip().cumulative_work || b.height() < 5 {
        b.mine_one(8);
    }
    let winner = a.core().tip();
    b.net.connect(&a.addr).await.unwrap();
    wait_until(15, "B adopts A's lighter, justified chain", || b.core().tip() == winner).await;
    assert_eq!(a.core().tip(), winner, "A keeps its chain");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_joiner_recovers_the_finalized_checkpoint_after_its_votes_were_orphaned() {
    let g = validator_genesis();
    let a = start(g.clone(), &[]).await;
    // Finalize checkpoint 2: votes 0 -> 2 (block 3) and 2 -> 4 (block 5).
    a.mine_one(9);
    a.mine_one(9);
    let v = vote(&a, cp(&a, 0), cp(&a, 2));
    mine_on(&a, &a.core().tip().id, vec![v], 9, 0);
    a.mine_one(9);
    let v = vote(&a, cp(&a, 2), cp(&a, 4));
    mine_on(&a, &a.core().tip().id, vec![v], 9, 0);
    assert_eq!(a.finalized(), 2);
    // A better-justified branch from block 4 orphans block 5 and its vote.
    let mut parent = cp(&a, 4).id;
    for i in 0..3 {
        let votes = if i == 2 {
            let target = Checkpoint::new(6, parent);
            vec![vote(&a, cp(&a, 2), target)]
        } else {
            vec![]
        };
        parent = mine_on(&a, &parent, votes, 7, 1).id();
    }
    assert_eq!(a.core().tip().id, parent, "side branch active");
    assert_eq!(a.core().with_state(|l, _| l.finality().finalized.height), 0, "its own votes finalize nothing");
    assert_eq!(a.finalized(), 2, "A's boundary stays");

    let d = start(g, &[&a.addr]).await;
    wait_until(15, "late joiner synced", || d.core().tip().id == a.core().tip().id).await;
    wait_until(15, "late joiner has A's finalized checkpoint", || d.core().tip().finalized == a.core().tip().finalized).await;
    // And refuses a branch that crosses it.
    let fork_parent = cp(&a, 1).id;
    let crossing = a.core().with_state(|l, _| {
        let ts = l.header_at(1).unwrap().timestamp + 9; // block 1's body is pruned; its header is kept
        let mut h = l.header_for(&fork_parent, addr(3), ts, &[], &[], &[]);
        h.nonce = ql_ledger::mine(&h, &l.seed_after(&fork_parent), 0, u64::MAX).unwrap();
        Block::new(h, vec![])
    });
    assert_eq!(d.core().submit_block(crossing, Source::Local), Err(LedgerError::ConflictsWithFinalized));
}

#[test]
fn worst_case_block_fits_the_message_limit() {
    // Largest signatures (SLH-DSA) everywhere, at every per-block limit.
    let slh = Scheme::SlhDsaSha2_128s;
    let (k1, k2) = (slh.keypair_from_seed(vec![1; slh.seed_len()]).unwrap(), slh.keypair_from_seed(vec![2; slh.seed_len()]).unwrap());
    let st = SignedTransfer::sign(Transfer::new(CHAIN, Address::of(&k1), Address::of(&k2), u64::MAX, u64::MAX, u64::MAX), &k1).unwrap();
    let c = |h: u64| Checkpoint::new(h, [0xab; 64]);
    let v = |s: u64, t: u64| {
        SignedVote::sign(Vote { genesis_id: [0xcd; 64], validator: Address::of(&k1), source: c(s), target: c(t) }, &k1).unwrap()
    };
    let ev = SlashEvidence::new(v(0, 24), v(12, 24)).unwrap();
    let g = genesis(CHAIN);
    let ledger = ql_ledger::Ledger::new(g).unwrap();
    let header = ledger.header_for(&ledger.genesis_id(), Address::of(&k1), u64::MAX, &[], &[], &[]);
    let block = Block {
        header,
        transfers: vec![st; ql_ledger::MAX_BLOCK_TRANSFERS],
        votes: vec![v(u64::MAX - 1, u64::MAX); ql_ledger::MAX_BLOCK_VOTES],
        evidence: vec![ev; ql_ledger::MAX_BLOCK_EVIDENCE],
    };
    let bytes = serde_json::to_vec(&block).unwrap().len();
    assert!(bytes + 1024 < MAX_MESSAGE_BYTES, "worst-case block is {bytes} bytes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_node_joins_from_a_snapshot_and_follows_the_chain() {
    let g = validator_genesis();
    let a = start(g.clone(), &[]).await;
    a.start_staking();
    a.start_mining(9);
    wait_until(90, "a snapshot exists on A", || {
        a.core().snapshot_bundle().ok().flatten().is_some_and(|(s, _)| s.boundary.height >= 4)
    })
    .await;

    let me = NodeIdentity::generate().unwrap();
    let (snap, finals) = fetch_snapshot(&a.addr, &me).await.unwrap();
    let boundary = snap.boundary;
    // A forged state is refused before anything is written.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    let mut forged = snap.clone();
    forged.accounts[0].1.balance += 1;
    assert!(LedgerStore::create_from_snapshot(&path, g.clone(), finals.clone(), forged).is_err());
    assert!(!path.exists());

    let store = LedgerStore::create_from_snapshot(&path, g, finals, snap).unwrap();
    assert_eq!(store.ledger().boundary(), boundary);
    assert_eq!(store.ledger().height(), boundary.height, "no blocks above the snapshot yet");
    let d = start_with(store, dir, &[&a.addr]).await;
    // It syncs above the snapshot and keeps following new blocks and finality.
    let goal = a.finalized() + 4;
    wait_until(90, "joiner follows A past a newer finalized checkpoint", || d.finalized() >= goal).await;
    a.stop_mining();
    wait_until(15, "same tip", || same_tip(&[&a, &d])).await;
    assert_eq!(d.core().storage().history_from, boundary.height.saturating_sub(60).max(1), "history only from the snapshot window");
}
