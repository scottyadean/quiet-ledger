//! A running node as seen by the CLI and web UI: the shared `NodeCore` and
//! peer network from `ql-node`, plus access to local wallets for the web UI.
//! Holds the data directory's write lock for as long as it runs.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use ql_core::SignedTransfer;
use ql_node::core::{CoreConfig, NodeCore, Role, Source};
use ql_node::net::{NetConfig, Network};

use crate::BoxResult;
use crate::node::{DataLock, Node};
use crate::views::{PeerView, ProducerView, Snapshot, build_snapshot};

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
    _lock: DataLock,
}

impl Service {
    /// Lock the data dir, replay the ledger, and build the node core and network.
    /// The network is not started here; call `net().run(listener)`.
    pub fn start(node: Node, role: Role, core_config: CoreConfig, net_config: NetConfig) -> BoxResult<Arc<Self>> {
        let lock = node.lock()?;
        let store = node.open()?;
        let core = NodeCore::new(store, role, core_config)?;
        let net = Network::new(core, net_config)?;
        Ok(Arc::new(Service { node, net, _lock: lock }))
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
        let core = self.core();
        snap.role = if core.is_validator() { "validator" } else { "full" };
        snap.p2p_addr = self.net.listen_addr().to_string();
        snap.node_id = self.net.node_id().to_string();
        snap.peers = self
            .net
            .peers()
            .into_iter()
            .map(|p| PeerView { addr: p.addr, node_id: p.node_id, height: p.height, strikes: p.strikes })
            .collect();
        snap.producer = core.is_validator().then(|| ProducerView {
            block_interval_ms: core.config().block_interval.as_millis() as u64,
            max_block_transfers: core.config().max_block_transfers,
            next_block_ms: core.next_block_ms(),
        });
        Ok(snap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::TEST_PARAMS;
    use crate::node::run_demo;
    use ql_core::{Scheme, Transfer};
    use ql_node::tls::NodeIdentity;

    const PW: &str = "password123";

    fn net_config() -> NetConfig {
        NetConfig::new("https://127.0.0.1:1", Arc::new(NodeIdentity::generate().unwrap()))
    }

    fn started(dir: &std::path::Path, validator: bool) -> Arc<Service> {
        let node = Node::new(dir).with_kdf(TEST_PARAMS);
        if !node.is_initialized() {
            run_demo(&node, Scheme::MlDsa44, Scheme::MlDsa44, PW).unwrap();
        }
        let role = if validator { Role::Validator(node.unlock_validator(PW).unwrap()) } else { Role::Full };
        Service::start(node, role, CoreConfig::DEFAULT, net_config()).unwrap()
    }

    #[test]
    fn many_transfers_one_block() {
        let dir = tempfile::tempdir().unwrap();
        let svc = started(dir.path(), true);
        for _ in 0..3 {
            svc.transfer_with_password("alice", PW, "bob", 5).unwrap();
        }
        let r = svc.transfer_with_password("bob", PW, "alice", 1).unwrap();
        assert_eq!((r.pending, r.nonce), (4, 0));

        let snap = svc.snapshot().unwrap();
        assert_eq!(snap.role, "validator");
        let alice = snap.accounts.iter().find(|a| a.name.as_deref() == Some("alice")).unwrap();
        assert_eq!((alice.balance, alice.pending_balance, alice.pending_nonce), (90, 76, 4));

        let block = svc.core().produce_block().unwrap().unwrap();
        assert_eq!((block.height, block.transfers, block.dropped), (2, 4, 0));
        assert!(svc.core().produce_block().unwrap().is_none(), "empty mempool, no block");

        let snap = svc.snapshot().unwrap();
        assert!(snap.mempool.is_empty());
        assert_eq!(snap.blocks.last().unwrap().transfers.len(), 4);
        assert_eq!(snap.blocks.last().unwrap().size_bytes, block.size_bytes);
    }

    #[test]
    fn submit_signed_transfer_and_survive_restart() {
        let dir = tempfile::tempdir().unwrap();
        let svc = started(dir.path(), true);
        let node = svc.node();
        let bob = node.wallet("bob").unwrap().address;
        let (st, _) = node.sign_transfer("alice", PW, bob, 7, "ql-local", 1).unwrap();
        svc.submit(st.clone()).unwrap();
        assert!(svc.submit(st).unwrap_err().to_string().contains("already pending"));
        svc.core().produce_block().unwrap().unwrap();
        drop(svc);

        let snap = Node::new(dir.path()).with_kdf(TEST_PARAMS).snapshot().unwrap();
        let bal = |n: &str| snap.accounts.iter().find(|a| a.name.as_deref() == Some(n)).unwrap().balance;
        assert_eq!((bal("alice"), bal("bob")), (83, 17));
    }

    #[test]
    fn full_node_accepts_but_never_produces() {
        let dir = tempfile::tempdir().unwrap();
        drop(started(dir.path(), true));
        let svc = started(dir.path(), false);
        svc.transfer_with_password("alice", PW, "bob", 1).unwrap();
        assert!(svc.core().produce_block().unwrap().is_none());
        let snap = svc.snapshot().unwrap();
        assert_eq!((snap.role, snap.mempool.len()), ("full", 1));
        assert!(snap.producer.is_none());
    }

    #[test]
    fn invalid_submissions_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let svc = started(dir.path(), true);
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
    fn only_one_node_per_data_dir_and_wrong_validator_refused() {
        let dir = tempfile::tempdir().unwrap();
        let svc = started(dir.path(), true);
        let node = Node::new(dir.path()).with_kdf(TEST_PARAMS);
        let v = node.unlock_validator(PW).unwrap();
        assert!(Service::start(node, Role::Validator(v), CoreConfig::DEFAULT, net_config()).is_err());
        drop(svc);

        let node = Node::new(dir.path()).with_kdf(TEST_PARAMS);
        let impostor = Role::Validator(Scheme::MlDsa44.generate().unwrap());
        let err = Service::start(node, impostor, CoreConfig::DEFAULT, net_config())
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("not the chain's validator"), "{err}");
    }
}
