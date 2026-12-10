//! A running node as seen by the CLI and web UI: the shared `NodeCore`, the
//! peer network and an optional miner from `ql-node`, plus access to local
//! wallets for the web UI. Holds the data directory's write lock for as long
//! as it runs.

use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use ql_core::{Address, Scheme, SignedTransfer};
use ql_node::core::{CoreConfig, NodeCore, Source};
use ql_node::mining::{Miner, MinerMode};
use ql_node::staking::{Staker, VoteJournal};
use ql_node::net::{NetConfig, Network};

use crate::BoxResult;
use crate::node::{DataLock, Node, default_fee};
use crate::views::{BlockView, MiningView, Names, PeerView, Snapshot, StakerView, block_view, build_snapshot};

#[derive(Debug, Serialize, Deserialize)]
pub struct SubmitReceipt {
    pub tx_id: String,
    pub nonce: u64,
    pub pending: usize,
    pub signature_bytes: usize,
    pub wire_bytes: usize,
    pub fee: u64,
    /// Present when the node signed on the wallet's behalf (web UI).
    pub sign_ms: Option<f64>,
}

/// Fee this node relays at minimum and suggests now, per byte and per
/// signature scheme (a transfer's size depends only on its scheme).
#[derive(Debug, Serialize, Deserialize)]
pub struct FeeQuote {
    pub min_fee_per_byte: u64,
    pub suggested_fee_per_byte: u64,
    pub schemes: Vec<SchemeFee>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SchemeFee {
    pub scheme: String,
    pub wire_bytes: usize,
    pub min_fee: u64,
    pub suggested_fee: u64,
}

pub struct Service {
    node: Node,
    net: Arc<Network>,
    miner: Mutex<Option<Miner>>,
    staker: Mutex<Option<Staker>>,
    _lock: DataLock,
}

impl Service {
    /// Lock the data dir, replay the ledger, and build the node core and network.
    /// The network is not started here; call `net().run(listener)`.
    pub fn start(node: Node, core_config: CoreConfig, net_config: NetConfig) -> BoxResult<Arc<Self>> {
        let lock = node.lock()?;
        let store = node.open_writable(&lock)?;
        if let Some(note) = store.open_note() {
            println!("ledger: {note}");
        }
        let core = NodeCore::new(store, core_config);
        if let Some(note) = core.restore_note() {
            println!("mempool: {note}");
        }
        let net = Network::new(core, net_config)?;
        Ok(Arc::new(Service { node, net, miner: Mutex::new(None), staker: Mutex::new(None), _lock: lock }))
    }

    /// Start mining with `threads` CPU threads in RandomX `mode`, paying rewards to `to`.
    pub fn start_mining(&self, to: Address, threads: usize, mode: MinerMode) {
        let mut slot = self.miner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(old) = slot.take() {
            old.stop();
        }
        *slot = Some(Miner::start(self.core().clone(), to, threads, mode));
    }

    /// Vote on finality checkpoints with a genesis validator key.
    pub fn start_staking(&self, key: ql_core::Keypair, journal: VoteJournal) {
        let mut slot = self.staker.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(old) = slot.take() {
            old.stop();
        }
        *slot = Some(Staker::start(self.core().clone(), key, journal));
    }

    #[cfg(test)]
    pub fn node(&self) -> &Node {
        &self.node
    }

    pub fn net(&self) -> &Arc<Network> {
        &self.net
    }

    pub fn core(&self) -> &Arc<NodeCore> {
        self.net.core()
    }

    /// Admit an already-signed transfer (from a wallet that signed it locally).
    pub fn submit(&self, st: SignedTransfer) -> BoxResult<SubmitReceipt> {
        self.submit_timed(st, None)
    }

    fn submit_timed(&self, st: SignedTransfer, sign_ms: Option<f64>) -> BoxResult<SubmitReceipt> {
        let (signature_bytes, wire_bytes, nonce, fee) =
            (st.signature.len(), st.wire_size(), st.transfer.nonce, st.transfer.fee);
        let id = self.core().submit(st, Source::Local)?;
        let pending = self.core().with_state(|_, m| m.len());
        Ok(SubmitReceipt { tx_id: hex::encode(id), nonce, pending, signature_bytes, wire_bytes, fee, sign_ms })
    }

    /// Web UI convenience: unlock a local wallet, sign, and submit. Without
    /// `fee`, pays the currently suggested fee for the wallet's scheme.
    pub fn transfer_with_password(
        &self,
        from: &str,
        password: &str,
        to: &str,
        amount: u64,
        fee: Option<u64>,
    ) -> BoxResult<SubmitReceipt> {
        let sender = self.node.wallet(from)?.address;
        let recipient = self.node.resolve(to)?;
        let (chain_id, nonce) =
            self.core().with_state(|l, m| (l.chain_id().to_string(), m.next_nonce(l, &sender)));
        let fee = self.node.fee_or_default(from, &chain_id, fee, self.core().suggested_fee_rate())?;
        let (st, sign_ms) = self.node.sign_transfer(from, password, recipient, amount, fee, &chain_id, nonce)?;
        self.submit_timed(st, Some(sign_ms))
    }

    /// Minimum and suggested fees, per byte and for each allowed scheme.
    pub fn fee_quote(&self) -> FeeQuote {
        let (chain_id, schemes) = self.core().with_state(|l, _| (l.chain_id().to_string(), l.genesis().allowed_schemes.clone()));
        let min_rate = self.core().config().limits.min_fee_per_byte;
        let rate = self.core().suggested_fee_rate();
        let fee = |scheme: Scheme| SchemeFee {
            scheme: scheme.name().to_string(),
            wire_bytes: SignedTransfer::estimated_wire_size(scheme, &chain_id),
            min_fee: default_fee(scheme, &chain_id, min_rate),
            suggested_fee: default_fee(scheme, &chain_id, rate),
        };
        FeeQuote { min_fee_per_byte: min_rate, suggested_fee_per_byte: rate, schemes: schemes.into_iter().map(fee).collect() }
    }

    /// One active-chain block, read from disk if its body left memory.
    pub fn block(&self, height: u64) -> BoxResult<BlockView> {
        let block = self
            .core()
            .blocks_range(height, height)?
            .pop()
            .ok_or_else(|| format!("no block #{height} on this node (it joined from a snapshot, or the chain is shorter)"))?;
        let wallets = self.node.wallets()?;
        Ok(self.core().with_state(|l, _| block_view(&Names::new(&wallets), l, &block)))
    }

    pub fn snapshot(&self) -> BoxResult<Snapshot> {
        let wallets = self.node.wallets()?;
        let mut snap = self.core().with_state(|l, m| build_snapshot(l, Some(m), &wallets));
        let miner = self.miner.lock().unwrap_or_else(|e| e.into_inner());
        snap.role = if miner.is_some() { "miner" } else { "full" };
        let names = Names::new(&wallets);
        snap.mining = miner.as_ref().map(|m| MiningView::of(m, &names));
        if let Some(f) = snap.finality.as_mut() {
            (f.pending_votes, f.pending_evidence) = self.core().with_votes(|_, p| (p.len(), p.evidence().len()));
            f.needs_recovery = self.core().needs_recovery();
            let storage = self.core().storage();
            f.snapshot_height = storage.snapshot_height;
            f.history_from = storage.history_from;
            f.snapshot_error = storage.snapshot_error;
            let staker = self.staker.lock().unwrap_or_else(|e| e.into_inner());
            f.staker = staker.as_ref().map(|s| StakerView::of(&s.validator(), &s.status(), &names));
        }
        snap.upgrade_required = self.core().upgrade_notice().map(|n| n.message());
        snap.p2p_addr = self.net.listen_addr().to_string();
        snap.node_id = self.net.node_id().to_string();
        snap.peers = self
            .net
            .peers()
            .into_iter()
            .map(|p| PeerView {
                addr: p.addr,
                node_id: p.node_id,
                height: p.height,
                justified_height: p.justified_height,
                finalized_height: p.finalized_height,
                strikes: p.strikes,
            })
            .collect();
        Ok(snap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::tests::{PW, demo};
    use ql_core::Transfer;
    use ql_node::tls::NodeIdentity;

    fn net_config() -> NetConfig {
        NetConfig::new("https://127.0.0.1:1", Arc::new(NodeIdentity::generate().unwrap()))
    }

    /// No relay minimum: the demo accounts hold only a few units.
    fn free() -> CoreConfig {
        CoreConfig { limits: ql_ledger::MempoolLimits { min_fee_per_byte: 0, ..ql_ledger::MempoolLimits::DEFAULT }, ..CoreConfig::DEFAULT }
    }

    fn started(dir: &std::path::Path) -> Arc<Service> {
        started_with(dir, free())
    }

    fn started_with(dir: &std::path::Path, config: CoreConfig) -> Arc<Service> {
        Service::start(demo(dir), config, net_config()).unwrap()
    }

    fn mine_one(svc: &Service) -> ql_ledger::Block {
        let miner = svc.node().wallet("alice").unwrap().address;
        let block = svc.core().block_template(miner).unwrap().solve();
        svc.core().submit_block(block.clone(), Source::Local).unwrap();
        block
    }

    #[test]
    fn many_transfers_one_block() {
        let dir = tempfile::tempdir().unwrap();
        let svc = started(dir.path());
        for _ in 0..3 {
            svc.transfer_with_password("alice", PW, "bob", 5, None).unwrap();
        }
        let r = svc.transfer_with_password("bob", PW, "alice", 1, None).unwrap();
        assert_eq!((r.pending, r.nonce), (4, 0));

        let snap = svc.snapshot().unwrap();
        assert_eq!(snap.role, "full");
        let alice = snap.accounts.iter().find(|a| a.name.as_deref() == Some("alice")).unwrap();
        assert_eq!((alice.balance, alice.pending_balance, alice.pending_nonce), (90, 76, 4));

        let block = mine_one(&svc);
        assert_eq!((block.height(), block.transfers.len()), (2, 4));
        let snap = svc.snapshot().unwrap();
        assert!(snap.mempool.is_empty());
        let last = snap.blocks.last().unwrap();
        assert_eq!((last.transfers.len(), last.size_bytes, last.confirmations), (4, block.size_bytes(), 1));
        assert_eq!(snap.blocks[0].confirmations, 2);
    }

    #[test]
    fn submit_signed_transfer_and_survive_restart() {
        let dir = tempfile::tempdir().unwrap();
        let svc = started(dir.path());
        let node = svc.node();
        let bob = node.wallet("bob").unwrap().address;
        let (st, _) = node.sign_transfer("alice", PW, bob, 7, 0, "ql-local", 1).unwrap();
        svc.submit(st.clone()).unwrap();
        assert!(svc.submit(st).unwrap_err().to_string().contains("already pending"));
        mine_one(&svc);
        drop(svc);

        let snap = crate::node::tests::node(dir.path()).snapshot().unwrap();
        let bal = |n: &str| snap.accounts.iter().find(|a| a.name.as_deref() == Some(n)).unwrap().balance;
        assert_eq!((bal("alice"), bal("bob")), (83, 17));
    }

    #[test]
    fn mining_shows_in_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let svc = started(dir.path());
        let alice = svc.node().wallet("alice").unwrap().address;
        svc.start_mining(alice, 1, MinerMode::Light);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while svc.core().tip().height < 3 {
            assert!(std::time::Instant::now() < deadline, "no blocks mined");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let snap = svc.snapshot().unwrap();
        assert_eq!(snap.role, "miner");
        let m = snap.mining.unwrap();
        assert_eq!(m.name.as_deref(), Some("alice"));
        assert!(m.blocks_found >= 2 && m.average_hash_rate > 0.0 && m.total_hashes > 0);
        assert_eq!((m.mode, m.dataset.state), ("light", "off"));
        assert!(m.history.iter().any(|h| h.found));
        assert!(snap.generated > 100);
        let pow = snap.pow.unwrap();
        assert_eq!((pow.algorithm, pow.seed_height, pow.next_seed_change), ("RandomX", 0, 2113));
        assert_eq!(pow.seed_key, snap.genesis_hash[..64], "first epoch is keyed by genesis");
        for b in &snap.blocks {
            assert!(b.pow_difficulty >= b.difficulty, "winning hash meets the block's difficulty");
            assert_eq!(b.seed_height, 0);
        }
    }

    #[test]
    fn snapshot_shows_finality_and_the_genesis_validator() {
        let dir = tempfile::tempdir().unwrap();
        let svc = started(dir.path());
        let snap = svc.snapshot().unwrap();
        let f = snap.finality.unwrap();
        assert_eq!((f.checkpoint_interval, f.justified.height, f.finalized.height), (4, 0, 0));
        assert_eq!((f.total_weight, f.quorum_weight), (50, 34));
        assert_eq!(f.validators.len(), 1);
        assert_eq!(f.validators[0].name.as_deref(), Some("alice"));
        assert!(f.current_link.is_none(), "checkpoint 4 not mined yet");
        assert!(f.staker.is_none() && f.halted.is_none() && f.needs_recovery.is_none());
        let alice = snap.accounts.iter().find(|a| a.name.as_deref() == Some("alice")).unwrap();
        assert_eq!((alice.balance, alice.locked, alice.voting_weight, alice.slashed), (90, 50, 50, false));
        assert!(!snap.blocks[0].finalized && !snap.blocks[0].checkpoint);
    }

    #[test]
    fn single_blocks_load_by_height() {
        let dir = tempfile::tempdir().unwrap();
        let svc = started(dir.path());
        let b = svc.block(1).unwrap();
        assert_eq!((b.height, b.transfers.len()), (1, 1));
        assert!(svc.block(99).unwrap_err().to_string().contains("no block #99"));
        let f = svc.snapshot().unwrap().finality.unwrap();
        assert_eq!((f.snapshot_height, f.history_from), (0, 1), "archival, nothing finalized yet");
    }

    #[test]
    fn invalid_submissions_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let svc = started(dir.path());
        let alice = svc.node().wallet("alice").unwrap().address;
        let bob = svc.node().wallet("bob").unwrap().address;

        let (st, _) = svc.node().sign_transfer("alice", PW, bob, 1, 0, "ql-local", 0).unwrap();
        assert!(svc.submit(st).unwrap_err().to_string().contains("transaction number"));
        let (st, _) = svc.node().sign_transfer("alice", PW, bob, 1, 0, "other", 1).unwrap();
        assert!(svc.submit(st).unwrap_err().to_string().contains("wrong chain"));
        assert!(svc.transfer_with_password("alice", PW, "bob", 91, None).unwrap_err().to_string().contains("insufficient"));
        assert!(svc.transfer_with_password("alice", "nope-nope", "bob", 1, None).is_err());

        let bob_kp = svc.node().wallet("bob").unwrap().unlock(PW).unwrap();
        let t = Transfer::new("ql-local", bob, alice, 1, 0, 0);
        let mut forged = SignedTransfer::sign(t, &bob_kp).unwrap();
        forged.transfer.sender = alice;
        forged.transfer.recipient = bob;
        assert!(svc.submit(forged).is_err());
        assert!(svc.snapshot().unwrap().mempool.is_empty());
    }

    #[test]
    fn fees_are_quoted_charged_and_shown() {
        let dir = tempfile::tempdir().unwrap();
        let svc = started_with(dir.path(), CoreConfig::DEFAULT);
        let q = svc.fee_quote();
        assert_eq!((q.min_fee_per_byte, q.suggested_fee_per_byte), (1, 1));
        assert_eq!(q.schemes.len(), 2);
        for s in &q.schemes {
            assert_eq!((s.min_fee, s.suggested_fee), (s.wire_bytes as u64, s.wire_bytes as u64));
        }
        // The demo's 90 units cannot cover the default fee of about 3.8k.
        let err = svc.transfer_with_password("alice", PW, "bob", 5, None).unwrap_err().to_string();
        assert!(err.contains("amount plus fee"), "{err}");
        assert!(svc.transfer_with_password("alice", PW, "bob", 5, Some(3)).unwrap_err().to_string().contains("fee too low"));
        drop(svc);

        // With no minimum, an explicit fee is charged and shown in the block.
        let svc = Service::start(crate::node::tests::node(dir.path()), free(), net_config()).unwrap();
        let r = svc.transfer_with_password("alice", PW, "bob", 5, Some(3)).unwrap();
        assert_eq!(r.fee, 3);
        assert_eq!(svc.snapshot().unwrap().mempool[0].transfer.fee, 3);
        mine_one(&svc);
        let b = svc.block(2).unwrap();
        assert_eq!((b.fees, b.transfers[0].fee), (3, 3));
        let alice = svc.snapshot().unwrap().accounts.into_iter().find(|a| a.name.as_deref() == Some("alice")).unwrap();
        assert_eq!(alice.balance, 90 - 8);
    }

    #[test]
    fn only_one_node_per_data_dir() {
        let dir = tempfile::tempdir().unwrap();
        let svc = started(dir.path());
        let again = Service::start(crate::node::tests::node(dir.path()), CoreConfig::DEFAULT, net_config());
        assert!(again.is_err());
        drop(svc);
        assert!(Service::start(crate::node::tests::node(dir.path()), CoreConfig::DEFAULT, net_config()).is_ok());
    }
}
