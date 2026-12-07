//! JSON-friendly views of ledger, mempool and wallets for the CLI and web UI.

use std::collections::BTreeMap;

use serde::Serialize;

use ql_core::{Address, SignedTransfer};
use ql_ledger::{Block, Ledger, Mempool};

use crate::wallet::Wallet;

/// Confirmations after which the UI treats a block as final. Speed is not a
/// goal, so this is generous: 6 hours of 5-minute blocks.
pub const FINAL_CONFIRMATIONS: u64 = 72;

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
    /// Mined rewards not spendable until 60 blocks deep.
    pub immature: u64,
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
    pub id: String,
    pub prev_id: String,
    pub pow_hash: String,
    pub difficulty: u64,
    pub nonce: u64,
    pub miner: String,
    pub miner_name: Option<String>,
    pub reward: u64,
    pub size_bytes: usize,
    pub confirmations: u64,
    pub transfers: Vec<TransferView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerView {
    pub addr: String,
    pub node_id: String,
    pub height: u64,
    pub strikes: u32,
}

/// Present when this node is mining.
#[derive(Debug, Clone, Serialize)]
pub struct MiningView {
    pub address: String,
    pub name: Option<String>,
    pub threads: usize,
    pub hash_rate: f64,
    pub blocks_found: u64,
}

#[derive(Debug, Serialize)]
pub struct Snapshot {
    pub initialized: bool,
    pub chain_id: String,
    pub height: u64,
    pub genesis_hash: String,
    pub allowed_schemes: Vec<&'static str>,
    /// Coins issued so far (allocations plus mined rewards, mature or not).
    pub generated: u64,
    /// Spendable coins (sum of balances).
    pub total_supply: u64,
    pub target_block_secs: u64,
    /// Difficulty the next block must meet.
    pub difficulty: u64,
    pub next_reward: u64,
    /// Total work of the main chain, as a decimal string (it can exceed JSON's safe integers).
    pub cumulative_work: String,
    /// Stored blocks, side branches included.
    pub stored_blocks: usize,
    pub final_confirmations: u64,
    pub genesis: Vec<AccountView>,
    pub accounts: Vec<AccountView>,
    pub blocks: Vec<BlockView>,
    pub mempool: Vec<PendingView>,
    pub pending_bytes: usize,
    /// "miner", "full", or "offline" (read from disk, no node running).
    pub role: &'static str,
    pub mining: Option<MiningView>,
    pub p2p_addr: String,
    /// This node's TLS identity (hash of its certificate).
    pub node_id: String,
    pub peers: Vec<PeerView>,
}

pub struct Names<'a>(BTreeMap<Address, &'a Wallet>);

impl<'a> Names<'a> {
    pub fn new(wallets: &'a [Wallet]) -> Self {
        Names(wallets.iter().map(|w| (w.address, w)).collect())
    }

    pub fn name(&self, a: &Address) -> Option<String> {
        self.0.get(a).map(|w| w.name.clone())
    }
}

fn account_view(names: &Names, addr: &Address, now: (u64, u64), pending: (u64, u64), immature: u64) -> AccountView {
    let wallet = names.0.get(addr);
    AccountView {
        address: addr.to_hex(),
        name: wallet.map(|w| w.name.clone()),
        scheme: wallet.map(|w| w.scheme.name()),
        balance: now.0,
        next_nonce: now.1,
        pending_balance: pending.0,
        pending_nonce: pending.1,
        immature,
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

/// Blocks built on top of the block at `height`, counting itself.
pub fn confirmations(tip_height: u64, height: u64) -> u64 {
    (tip_height + 1).saturating_sub(height)
}

fn block_view(names: &Names, b: &Block, tip_height: u64) -> BlockView {
    let h = &b.header;
    BlockView {
        height: h.height,
        timestamp_ms: h.timestamp * 1000,
        id: hex::encode(b.id()),
        prev_id: hex::encode(&h.prev_id),
        pow_hash: hex::encode(h.pow_hash()),
        difficulty: h.difficulty,
        nonce: h.nonce,
        miner: h.miner.to_hex(),
        miner_name: names.name(&h.miner),
        reward: h.reward,
        size_bytes: b.size_bytes(),
        confirmations: confirmations(tip_height, h.height),
        transfers: b.transfers.iter().map(|st| transfer_view(names, st)).collect(),
    }
}

/// Snapshot before any genesis exists: just the local wallets.
pub fn empty_snapshot(wallets: &[Wallet]) -> Snapshot {
    let names = Names::new(wallets);
    Snapshot {
        initialized: false,
        chain_id: String::new(),
        height: 0,
        genesis_hash: String::new(),
        allowed_schemes: Vec::new(),
        generated: 0,
        total_supply: 0,
        target_block_secs: 0,
        difficulty: 0,
        next_reward: 0,
        cumulative_work: "0".into(),
        stored_blocks: 0,
        final_confirmations: FINAL_CONFIRMATIONS,
        genesis: Vec::new(),
        accounts: wallets.iter().map(|w| account_view(&names, &w.address, (0, 0), (0, 0), 0)).collect(),
        blocks: Vec::new(),
        mempool: Vec::new(),
        pending_bytes: 0,
        role: "offline",
        mining: None,
        p2p_addr: String::new(),
        node_id: String::new(),
        peers: Vec::new(),
    }
}

pub fn build_snapshot(ledger: &Ledger, mempool: Option<&Mempool>, wallets: &[Wallet]) -> Snapshot {
    let names = Names::new(wallets);
    let immature = ledger.immature_rewards();
    let mut addrs: Vec<Address> = ledger.accounts().keys().copied().collect();
    let mut add = |a: Address| {
        if !addrs.contains(&a) {
            addrs.push(a);
        }
    };
    wallets.iter().for_each(|w| add(w.address));
    immature.keys().for_each(|a| add(*a));
    if let Some(pool) = mempool {
        pool.pending().iter().for_each(|p| add(p.transfer.transfer.recipient));
    }

    let accounts = addrs
        .iter()
        .map(|a| {
            let now = ledger.account(a);
            let pending = mempool.map_or(now, |p| p.projected_account(ledger, a));
            let imm = immature.get(a).copied().unwrap_or(0);
            account_view(&names, a, (now.balance, now.next_nonce), (pending.balance, pending.next_nonce), imm)
        })
        .collect();
    let genesis = ledger
        .genesis()
        .allocations
        .iter()
        .map(|al| account_view(&names, &al.address, (al.amount, 0), (al.amount, 0), 0))
        .collect();
    let pending = mempool
        .map(|p| {
            p.pending()
                .iter()
                .map(|pt| PendingView { received_ms: pt.received_ms, transfer: transfer_view(&names, &pt.transfer) })
                .collect()
        })
        .unwrap_or_default();
    let tip = ledger.tip_id();
    let g = ledger.genesis();

    Snapshot {
        initialized: true,
        chain_id: ledger.chain_id().to_string(),
        height: ledger.height(),
        genesis_hash: hex::encode(g.id()),
        allowed_schemes: g.allowed_schemes.iter().map(|s| s.name()).collect(),
        generated: ledger.generated(),
        total_supply: ledger.total_supply(),
        target_block_secs: g.pow.target_block_secs,
        difficulty: ledger.difficulty_after(&tip),
        next_reward: ql_core::block_reward(ledger.generated(), g.pow.target_block_secs),
        cumulative_work: ledger.cumulative_work().to_string(),
        stored_blocks: ledger.stored_blocks(),
        final_confirmations: FINAL_CONFIRMATIONS,
        genesis,
        accounts,
        blocks: ledger.blocks().into_iter().map(|b| block_view(&names, b, ledger.height())).collect(),
        mempool: pending,
        pending_bytes: mempool.map_or(0, Mempool::pending_bytes),
        role: "offline",
        mining: None,
        p2p_addr: String::new(),
        node_id: String::new(),
        peers: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmation_count() {
        assert_eq!(confirmations(10, 10), 1);
        assert_eq!(confirmations(10, 1), 10);
        assert_eq!(confirmations(10, 11), 0);
    }
}
