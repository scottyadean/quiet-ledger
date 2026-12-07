//! A running node as seen by the CLI and web UI: the shared `NodeCore`, the
//! peer network and an optional miner from `ql-node`, plus access to local
//! wallets for the web UI. Holds the data directory's write lock for as long
//! as it runs.

use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use ql_core::{Address, SignedTransfer};
use ql_node::core::{CoreConfig, NodeCore, Source};
use ql_node::mining::Miner;
use ql_node::net::{NetConfig, Network};

use crate::BoxResult;
use crate::node::{DataLock, Node};
use crate::views::{MiningView, Names, PeerView, Snapshot, build_snapshot};

#[derive(Debug, Serialize, Deserialize)]
pub struct SubmitReceipt {
    pub tx_id: String,
    pub nonce: u64,
    pub pending: usize,
    pub signature_bytes: usize,
    pub wire_bytes: usize,
    /// Present when the node signed on the wallet's behalf (web UI).
    pub sign_ms: Option<f64>,
}

pub struct Service {
    node: Node,
    net: Arc<Network>,
    miner: Mutex<Option<Miner>>,
    _lock: DataLock,
}

impl Service {
    /// Lock the data dir, replay the ledger, and build the node core and network.
    /// The network is not started here; call `net().run(listener)`.
    pub fn start(node: Node, core_config: CoreConfig, net_config: NetConfig) -> BoxResult<Arc<Self>> {
        let lock = node.lock()?;
        let store = node.open()?;
        let core = NodeCore::new(store, core_config);
        let net = Network::new(core, net_config)?;
        Ok(Arc::new(Service { node, net, miner: Mutex::new(None), _lock: lock }))
    }

    /// Start mining with `threads` CPU threads, paying rewards to `to`.
    pub fn start_mining(&self, to: Address, threads: usize) {
        let mut slot = self.miner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(old) = slot.take() {
            old.stop();
        }
        *slot = Some(Miner::start(self.core().clone(), to, threads));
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
        let (signature_bytes, wire_bytes, nonce) = (st.signature.len(), st.wire_size(), st.transfer.nonce);
        let id = self.core().submit(st, Source::Local)?;
        let pending = self.core().with_state(|_, m| m.len());
        Ok(SubmitReceipt { tx_id: hex::encode(id), nonce, pending, signature_bytes, wire_bytes, sign_ms })
    }

    /// Web UI convenience: unlock a local wallet, sign, and submit.
    pub fn transfer_with_password(&self, from: &str, password: &str, to: &str, amount: u64) -> BoxResult<SubmitReceipt> {
        let sender = self.node.wallet(from)?.address;
        let recipient = self.node.resolve(to)?;
        let (chain_id, nonce) =
            self.core().with_state(|l, m| (l.chain_id().to_string(), m.next_nonce(l, &sender)));
        let (st, sign_ms) = self.node.sign_transfer(from, password, recipient, amount, &chain_id, nonce)?;
        self.submit_timed(st, Some(sign_ms))
    }

    pub fn snapshot(&self) -> BoxResult<Snapshot> {
        let wallets = self.node.wallets()?;
        let mut snap = self.core().with_state(|l, m| build_snapshot(l, Some(m), &wallets));
        let miner = self.miner.lock().unwrap_or_else(|e| e.into_inner());
        snap.role = if miner.is_some() { "miner" } else { "full" };
        snap.mining = miner.as_ref().map(|m| MiningView {
            address: m.address().to_hex(),
            name: Names::new(&wallets).name(&m.address()),
            threads: m.threads(),
            hash_rate: m.hash_rate(),
            blocks_found: m.blocks_found(),
        });
        snap.p2p_addr = self.net.listen_addr().to_string();
        snap.node_id = self.net.node_id().to_string();
        snap.peers = self
            .net
            .peers()
            .into_iter()
            .map(|p| PeerView { addr: p.addr, node_id: p.node_id, height: p.height, strikes: p.strikes })
            .collect();
        Ok(snap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::tests::{PW, demo};
    use ql_core::Transfer;
    use ql_ledger::{Block, mine};
    use ql_node::tls::NodeIdentity;

    fn net_config() -> NetConfig {
        NetConfig::new("https://127.0.0.1:1", Arc::new(NodeIdentity::generate().unwrap()))
    }

    fn started(dir: &std::path::Path) -> Arc<Service> {
        let node = demo(dir);
        Service::start(node, CoreConfig::DEFAULT, net_config()).unwrap()
    }

    fn mine_one(svc: &Service) -> ql_ledger::Block {
        let miner = svc.node().wallet("alice").unwrap().address;
        let (mut header, transfers) = svc.core().block_template(miner).unwrap();
        header.nonce = mine(&header, 0, u64::MAX).unwrap();
        let block = Block { header, transfers };
        svc.core().submit_block(block.clone(), Source::Local).unwrap();
        block
    }

    #[test]
    fn many_transfers_one_block() {
        let dir = tempfile::tempdir().unwrap();
        let svc = started(dir.path());
        for _ in 0..3 {
            svc.transfer_with_password("alice", PW, "bob", 5).unwrap();
        }
        let r = svc.transfer_with_password("bob", PW, "alice", 1).unwrap();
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
        let (st, _) = node.sign_transfer("alice", PW, bob, 7, "ql-local", 1).unwrap();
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
        svc.start_mining(alice, 1);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while svc.core().tip().height < 3 {
            assert!(std::time::Instant::now() < deadline, "no blocks mined");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let snap = svc.snapshot().unwrap();
        assert_eq!(snap.role, "miner");
        let m = snap.mining.unwrap();
        assert_eq!(m.name.as_deref(), Some("alice"));
        assert!(m.blocks_found >= 2 && m.hash_rate > 0.0);
        assert!(snap.generated > 100);
    }

    #[test]
    fn invalid_submissions_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let svc = started(dir.path());
        let alice = svc.node().wallet("alice").unwrap().address;
        let bob = svc.node().wallet("bob").unwrap().address;

        let (st, _) = svc.node().sign_transfer("alice", PW, bob, 1, "ql-local", 0).unwrap();
        assert!(svc.submit(st).unwrap_err().to_string().contains("transaction number"));
        let (st, _) = svc.node().sign_transfer("alice", PW, bob, 1, "other", 1).unwrap();
        assert!(svc.submit(st).unwrap_err().to_string().contains("wrong chain"));
        assert!(svc.transfer_with_password("alice", PW, "bob", 91).unwrap_err().to_string().contains("insufficient"));
        assert!(svc.transfer_with_password("alice", "nope-nope", "bob", 1).is_err());

        let bob_kp = svc.node().wallet("bob").unwrap().unlock(PW).unwrap();
        let t = Transfer { chain_id: "ql-local".into(), sender: bob, recipient: alice, amount: 1, nonce: 0 };
        let mut forged = SignedTransfer::sign(t, &bob_kp).unwrap();
        forged.transfer.sender = alice;
        forged.transfer.recipient = bob;
        assert!(svc.submit(forged).is_err());
        assert!(svc.snapshot().unwrap().mempool.is_empty());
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
