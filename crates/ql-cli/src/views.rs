//! JSON-friendly views of ledger, mempool and wallets for the CLI and web UI.

use std::collections::BTreeMap;

use serde::Serialize;

use ql_core::{Address, SignedTransfer};
use ql_ledger::{Block, Ledger, Mempool};
use ql_node::core::block_size_bytes;

use crate::wallet::Wallet;

#[derive(Debug, Serialize)]
pub struct AccountView {
    pub address: String,
    pub name: Option<String>,
    pub scheme: Option<&'static str>,
    pub balance: u64,
    pub next_nonce: u64,
    /// Balance and next transaction number once pending transfers are included.
    pub pending_balance: u64,
    pub pending_nonce: u64,
}

#[derive(Debug, Serialize)]
pub struct TransferView {
    pub id: String,
    pub from: String,
    pub from_name: Option<String>,
    pub to: String,
    pub to_name: Option<String>,
    pub amount: u64,
    pub nonce: u64,
    pub chain_id: String,
    pub scheme: &'static str,
    pub public_key_bytes: usize,
    pub signature_bytes: usize,
    pub wire_bytes: usize,
}

#[derive(Debug, Serialize)]
pub struct PendingView {
    pub received_ms: u64,
    #[serde(flatten)]
    pub transfer: TransferView,
}

#[derive(Debug, Serialize)]
pub struct BlockView {
    pub height: u64,
    pub timestamp_ms: u64,
    pub hash: String,
    pub prev_hash: String,
    pub validator_signature_bytes: usize,
    /// Transfers plus validator signature.
    pub size_bytes: usize,
    pub transfers: Vec<TransferView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerView {
    pub addr: String,
    pub node_id: String,
    pub height: u64,
    pub strikes: u32,
}

/// Present only when a running validator (with a block producer) built the snapshot.
#[derive(Debug, Clone, Serialize)]
pub struct ProducerView {
    pub block_interval_ms: u64,
    pub max_block_transfers: usize,
    pub next_block_ms: u64,
}

#[derive(Debug, Serialize)]
pub struct Snapshot {
    pub initialized: bool,
    pub chain_id: String,
    pub height: u64,
    pub total_supply: u64,
    pub genesis_hash: String,
    pub allowed_schemes: Vec<&'static str>,
    pub validator_scheme: String,
    pub validator_public_key: String,
    pub genesis: Vec<AccountView>,
    pub accounts: Vec<AccountView>,
    pub blocks: Vec<BlockView>,
    pub mempool: Vec<PendingView>,
    pub pending_bytes: usize,
    pub producer: Option<ProducerView>,
    /// "validator", "full", or "offline" (read from disk, no node running).
    pub role: &'static str,
    pub p2p_addr: String,
    /// This node's TLS identity (hash of its certificate).
    pub node_id: String,
    pub peers: Vec<PeerView>,
}

struct Names<'a>(BTreeMap<Address, &'a Wallet>);

impl Names<'_> {
    fn name(&self, a: &Address) -> Option<String> {
        self.0.get(a).map(|w| w.name.clone())
    }
}

fn account_view(names: &Names, addr: &Address, now: (u64, u64), pending: (u64, u64)) -> AccountView {
    let wallet = names.0.get(addr);
    AccountView {
        address: addr.to_hex(),
        name: wallet.map(|w| w.name.clone()),
        scheme: wallet.map(|w| w.scheme.name()),
        balance: now.0,
        next_nonce: now.1,
        pending_balance: pending.0,
        pending_nonce: pending.1,
    }
}

fn transfer_view(names: &Names, st: &SignedTransfer) -> TransferView {
    let t = &st.transfer;
    TransferView {
        id: hex::encode(st.id()),
        from: t.sender.to_hex(),
        from_name: names.name(&t.sender),
        to: t.recipient.to_hex(),
        to_name: names.name(&t.recipient),
        amount: t.amount,
        nonce: t.nonce,
        chain_id: t.chain_id.clone(),
        scheme: st.scheme.name(),
        public_key_bytes: st.public_key.len(),
        signature_bytes: st.signature.len(),
        wire_bytes: st.wire_size(),
    }
}

fn block_view(names: &Names, b: &Block) -> BlockView {
    BlockView {
        height: b.height,
        timestamp_ms: b.timestamp_ms,
        hash: hex::encode(&b.hash),
        prev_hash: hex::encode(&b.prev_hash),
        validator_signature_bytes: b.validator_signature.len(),
        size_bytes: block_size_bytes(b),
        transfers: b.transfers.iter().map(|st| transfer_view(names, st)).collect(),
    }
}

/// Snapshot before any genesis exists: just the local wallets.
pub fn empty_snapshot(wallets: &[Wallet]) -> Snapshot {
    let names = Names(wallets.iter().map(|w| (w.address, w)).collect());
    Snapshot {
        initialized: false,
        chain_id: String::new(),
        height: 0,
        total_supply: 0,
        genesis_hash: String::new(),
        allowed_schemes: Vec::new(),
        validator_scheme: String::new(),
        validator_public_key: String::new(),
        genesis: Vec::new(),
        accounts: wallets.iter().map(|w| account_view(&names, &w.address, (0, 0), (0, 0))).collect(),
        blocks: Vec::new(),
        mempool: Vec::new(),
        pending_bytes: 0,
        producer: None,
        role: "offline",
        p2p_addr: String::new(),
        node_id: String::new(),
        peers: Vec::new(),
    }
}

pub fn build_snapshot(ledger: &Ledger, mempool: Option<&Mempool>, wallets: &[Wallet]) -> Snapshot {
    let names = Names(wallets.iter().map(|w| (w.address, w)).collect());
    let mut addrs: Vec<Address> = ledger.accounts().keys().copied().collect();
    addrs.extend(wallets.iter().map(|w| w.address).filter(|a| !ledger.accounts().contains_key(a)));
    if let Some(pool) = mempool {
        for p in pool.pending() {
            let r = p.transfer.transfer.recipient;
            if !addrs.contains(&r) {
                addrs.push(r);
            }
        }
    }

    let accounts = addrs
        .iter()
        .map(|a| {
            let now = ledger.account(a);
            let pending = mempool.map_or(now, |p| p.projected_account(ledger, a));
            account_view(&names, a, (now.balance, now.next_nonce), (pending.balance, pending.next_nonce))
        })
        .collect();
    let genesis = ledger
        .genesis()
        .allocations
        .iter()
        .map(|al| account_view(&names, &al.address, (al.amount, 0), (al.amount, 0)))
        .collect();
    let pending = mempool
        .map(|p| {
            p.pending()
                .iter()
                .map(|pt| PendingView { received_ms: pt.received_ms, transfer: transfer_view(&names, &pt.transfer) })
                .collect()
        })
        .unwrap_or_default();

    Snapshot {
        initialized: true,
        chain_id: ledger.chain_id().to_string(),
        height: ledger.blocks().len() as u64,
        total_supply: ledger.total_supply(),
        genesis_hash: hex::encode(ledger.genesis().hash()),
        allowed_schemes: ledger.genesis().allowed_schemes.iter().map(|s| s.name()).collect(),
        validator_scheme: ledger.genesis().validator.scheme.name().to_string(),
        validator_public_key: hex::encode(&ledger.genesis().validator.public_key),
        genesis,
        accounts,
        blocks: ledger.blocks().iter().map(|b| block_view(&names, b)).collect(),
        mempool: pending,
        pending_bytes: mempool.map_or(0, Mempool::pending_bytes),
        producer: None,
        role: "offline",
        p2p_addr: String::new(),
        node_id: String::new(),
        peers: Vec::new(),
    }
}
