//! JSON-friendly views of ledger, mempool and wallets for the CLI and web UI.

use std::collections::BTreeMap;

use serde::Serialize;

use ql_core::{Address, SignedTransfer};
use ql_ledger::pow::{SEED_EPOCH_BLOCKS, SEED_LAG, hash_difficulty, next_seed_change, seed_key};
use ql_ledger::randomx::{CACHE_BYTES, DATASET_BYTES};
use ql_ledger::finality::is_quorum;
use ql_ledger::{Block, Checkpoint, Ledger, Mempool};
use ql_node::mining::{DatasetState, HashSecond, Miner};
use ql_node::staking::StakerStatus;

use crate::wallet::Wallet;

#[derive(Debug, Serialize)]
pub struct AccountView {
    pub address: String,
    pub name: Option<String>,
    pub scheme: Option<&'static str>,
    /// Spendable balance.
    pub balance: u64,
    /// Genesis voting stake (locked; zero once slashed).
    pub locked: u64,
    /// Voting weight fixed at genesis (zero for non-validators).
    pub voting_weight: u64,
    pub slashed: bool,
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
    /// "transfer", "bond" or "unbond".
    pub kind: &'static str,
    pub from: String,
    pub from_name: Option<String>,
    pub to: String,
    pub to_name: Option<String>,
    pub amount: u64,
    /// Paid to the block's miner.
    pub fee: u64,
    /// Fee per byte, rounded down.
    pub fee_rate: u64,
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
    /// RandomX hash of the header.
    pub pow_hash: String,
    /// Highest difficulty that hash meets (how lucky the winning hash was).
    pub pow_difficulty: u64,
    pub difficulty: u64,
    /// Height of the block whose id keyed RandomX for this block.
    pub seed_height: u64,
    pub nonce: u64,
    pub miner: String,
    pub miner_name: Option<String>,
    pub reward: u64,
    /// Fees of the block's transfers, paid to the miner with the reward.
    pub fees: u64,
    pub size_bytes: usize,
    pub confirmations: u64,
    /// On the finalized checkpoint's ancestry (or the checkpoint itself).
    pub finalized: bool,
    /// A checkpoint height.
    pub checkpoint: bool,
    /// A justified checkpoint on the active chain.
    pub justified: bool,
    pub transfers: Vec<TransferView>,
    pub votes: Vec<VoteView>,
    pub evidence: Vec<EvidenceView>,
}

/// A finality vote carried by a block.
#[derive(Debug, Serialize)]
pub struct VoteView {
    pub validator: String,
    pub validator_name: Option<String>,
    pub source_height: u64,
    pub target_height: u64,
}

/// Slashing evidence carried by a block.
#[derive(Debug, Serialize)]
pub struct EvidenceView {
    pub validator: String,
    pub validator_name: Option<String>,
    /// "double" or "surround".
    pub kind: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckpointView {
    pub height: u64,
    pub id: String,
}

impl From<Checkpoint> for CheckpointView {
    fn from(c: Checkpoint) -> Self {
        CheckpointView { height: c.height, id: hex::encode(c.id) }
    }
}

/// Votes counted so far for the link that would justify the next checkpoint.
#[derive(Debug, Clone, Serialize)]
pub struct LinkView {
    pub source: CheckpointView,
    pub target_height: u64,
    pub weight: u64,
    /// Whether that weight reaches two thirds.
    pub quorum: bool,
    pub voters: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ValidatorView {
    pub address: String,
    pub name: Option<String>,
    pub weight: u64,
    pub locked: u64,
    pub slashed: bool,
}

/// What this node's validator service is doing.
#[derive(Debug, Clone, Serialize)]
pub struct StakerView {
    pub address: String,
    pub name: Option<String>,
    pub votes_signed: u64,
    pub last_source: Option<u64>,
    pub last_target: Option<u64>,
    pub abstaining: Option<String>,
    pub error: Option<String>,
}

impl StakerView {
    pub fn of(address: &ql_core::Address, s: &StakerStatus, names: &Names) -> Self {
        StakerView {
            address: address.to_hex(),
            name: names.name(address),
            votes_signed: s.votes_signed,
            last_source: s.last_vote.as_ref().map(|v| v.source.height),
            last_target: s.last_vote.as_ref().map(|v| v.target.height),
            abstaining: s.abstaining.clone(),
            error: s.error.clone(),
        }
    }
}

/// Checkpoint finality as this node sees it.
#[derive(Debug, Clone, Serialize)]
pub struct FinalityView {
    pub checkpoint_interval: u64,
    /// Highest checkpoint justified on the active chain.
    pub justified: CheckpointView,
    /// The node's finalized boundary (never lowered).
    pub finalized: CheckpointView,
    /// Next checkpoint height above the tip.
    pub next_checkpoint: u64,
    /// Total genesis voting weight: the quorum denominator.
    pub total_weight: u64,
    /// Weight needed for a quorum (two thirds, rounded up).
    pub quorum_weight: u64,
    pub current_link: Option<LinkView>,
    pub validators: Vec<ValidatorView>,
    pub pending_votes: usize,
    pub pending_evidence: usize,
    /// Set after a finality conflict: the node stopped following new blocks.
    pub halted: Option<String>,
    /// Set after a failed ledger write: restart to recover.
    pub needs_recovery: Option<String>,
    /// Finalized checkpoint of the snapshot on disk (0 for none).
    pub snapshot_height: u64,
    /// Lowest block height this node has a body for (1 = full history).
    pub history_from: u64,
    pub snapshot_error: Option<String>,
    pub staker: Option<StakerView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerView {
    pub addr: String,
    pub node_id: String,
    pub height: u64,
    pub justified_height: u64,
    pub finalized_height: u64,
    pub strikes: u32,
}

/// RandomX parameters and the key the next block uses.
#[derive(Debug, Clone, Serialize)]
pub struct PowView {
    pub algorithm: &'static str,
    /// Seed block for the next block, and the 32-byte key taken from its id.
    pub seed_height: u64,
    pub seed_key: String,
    /// First height that will use a different key.
    pub next_seed_change: u64,
    pub epoch_blocks: u64,
    pub seed_lag: u64,
    pub cache_bytes: u64,
    pub dataset_bytes: u64,
}

/// The fast-mode dataset's state for the UI.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DatasetView {
    /// "off" (light mode), "building", "ready" or "failed".
    pub state: &'static str,
    pub seed_height: Option<u64>,
    pub started_ms: Option<u64>,
    pub build_ms: Option<u64>,
    pub error: Option<String>,
}

impl From<DatasetState> for DatasetView {
    fn from(s: DatasetState) -> Self {
        match s {
            DatasetState::Off => DatasetView { state: "off", ..Default::default() },
            DatasetState::Building { seed_height, started_ms } => {
                DatasetView { state: "building", seed_height: Some(seed_height), started_ms: Some(started_ms), ..Default::default() }
            }
            DatasetState::Ready { seed_height, build_ms } => {
                DatasetView { state: "ready", seed_height: Some(seed_height), build_ms: Some(build_ms), ..Default::default() }
            }
            DatasetState::Failed(e) => DatasetView { state: "failed", error: Some(e), ..Default::default() },
        }
    }
}

/// One second of mining: hashes done and the best hash as a difficulty.
#[derive(Debug, Clone, Serialize)]
pub struct HashSecondView {
    pub t_ms: u64,
    pub hashes: u64,
    pub best: u64,
    pub target: u64,
    pub found: bool,
}

impl From<HashSecond> for HashSecondView {
    fn from(s: HashSecond) -> Self {
        HashSecondView { t_ms: s.unix_secs * 1000, hashes: s.hashes, best: s.best_difficulty, target: s.target, found: s.found }
    }
}

/// Present when this node is mining.
#[derive(Debug, Clone, Serialize)]
pub struct MiningView {
    pub address: String,
    pub name: Option<String>,
    /// RandomX "light" or "fast".
    pub mode: &'static str,
    pub threads: usize,
    /// Hashes per second over the last few seconds.
    pub hash_rate: f64,
    pub average_hash_rate: f64,
    pub total_hashes: u64,
    pub blocks_found: u64,
    pub dataset: DatasetView,
    /// Per-second history, oldest first.
    pub history: Vec<HashSecondView>,
}

impl MiningView {
    pub fn of(m: &Miner, names: &Names) -> Self {
        MiningView {
            address: m.address().to_hex(),
            name: names.name(&m.address()),
            mode: m.mode().name(),
            threads: m.threads(),
            hash_rate: m.hash_rate(),
            average_hash_rate: m.average_hash_rate(),
            total_hashes: m.total_hashes(),
            blocks_found: m.blocks_found(),
            dataset: m.dataset_state().into(),
            history: m.history().into_iter().map(Into::into).collect(),
        }
    }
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
    /// Proof-of-work algorithm and current RandomX key (absent before genesis).
    pub pow: Option<PowView>,
    /// Difficulty the next block must meet.
    pub difficulty: u64,
    pub next_reward: u64,
    /// Total work of the main chain, as a decimal string (it can exceed JSON's safe integers).
    pub cumulative_work: String,
    /// Stored blocks, side branches included.
    pub stored_blocks: usize,
    /// Checkpoint finality (absent before genesis).
    pub finality: Option<FinalityView>,
    pub genesis: Vec<AccountView>,
    pub accounts: Vec<AccountView>,
    /// The most recent active-chain blocks (at most `RECENT_BLOCKS`);
    /// older ones are fetched one at a time (`/api/block/<height>`).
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
    /// Header version the next block must carry (0 before genesis).
    pub rules_version: u32,
    /// Set when peers produce blocks from rules this release lacks.
    pub upgrade_required: Option<String>,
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

/// Stake details for an account view.
#[derive(Debug, Clone, Copy, Default)]
struct Stake {
    locked: u64,
    voting_weight: u64,
    slashed: bool,
}

fn stake_of(ledger: &Ledger, addr: &Address) -> Stake {
    Stake {
        locked: ledger.account(addr).locked,
        voting_weight: ledger.validators().weight(addr),
        slashed: ledger.finality().is_slashed(addr),
    }
}

fn account_view(
    names: &Names,
    addr: &Address,
    now: (u64, u64),
    pending: (u64, u64),
    immature: u64,
    stake: Stake,
) -> AccountView {
    let wallet = names.0.get(addr);
    AccountView {
        address: addr.to_hex(),
        name: wallet.map(|w| w.name.clone()),
        scheme: wallet.map(|w| w.scheme.name()),
        balance: now.0,
        locked: stake.locked,
        voting_weight: stake.voting_weight,
        slashed: stake.slashed,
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
        kind: t.kind.name(),
        from: t.sender.to_hex(),
        from_name: names.name(&t.sender),
        to: t.recipient.to_hex(),
        to_name: names.name(&t.recipient),
        amount: t.amount,
        fee: t.fee,
        fee_rate: st.fee_rate(),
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

/// Blocks the UI shows in the chain strip.
pub const RECENT_BLOCKS: usize = 50;

/// The last `RECENT_BLOCKS` active-chain blocks held in memory, oldest first.
fn recent_blocks(ledger: &Ledger) -> Vec<&Block> {
    let all = ledger.blocks();
    let skip = all.len().saturating_sub(RECENT_BLOCKS);
    all.into_iter().skip(skip).collect()
}

pub fn block_view(names: &Names, ledger: &Ledger, b: &Block) -> BlockView {
    let h = &b.header;
    let id = b.id();
    // Every stored block was validated, so its hash is recorded.
    let pow_hash = ledger.pow_hash_of(&id).unwrap_or([0xff; 32]);
    BlockView {
        height: h.height,
        timestamp_ms: h.timestamp * 1000,
        id: hex::encode(id),
        prev_id: hex::encode(&h.prev_id),
        pow_hash: hex::encode(pow_hash),
        pow_difficulty: hash_difficulty(&pow_hash),
        difficulty: h.difficulty,
        seed_height: ql_ledger::pow::seed_height(h.height),
        nonce: h.nonce,
        miner: h.miner.to_hex(),
        miner_name: names.name(&h.miner),
        reward: h.reward,
        fees: ql_ledger::transfer_fees(&b.transfers),
        size_bytes: b.size_bytes(),
        confirmations: confirmations(ledger.height(), h.height),
        finalized: ledger.is_final(h.height),
        checkpoint: ledger.genesis().finality.is_checkpoint(h.height),
        justified: ledger.finality().is_justified(&Checkpoint::new(h.height, id))
            || (ledger.is_final(h.height) && ledger.genesis().finality.is_checkpoint(h.height)),
        transfers: b.transfers.iter().map(|st| transfer_view(names, st)).collect(),
        votes: b
            .votes
            .iter()
            .map(|sv| VoteView {
                validator: sv.vote.validator.to_hex(),
                validator_name: names.name(&sv.vote.validator),
                source_height: sv.vote.source.height,
                target_height: sv.vote.target.height,
            })
            .collect(),
        evidence: b
            .evidence
            .iter()
            .map(|ev| EvidenceView {
                validator: ev.validator().to_hex(),
                validator_name: names.name(&ev.validator()),
                kind: if ev.first.vote.is_double_with(&ev.second.vote) { "double" } else { "surround" },
            })
            .collect(),
    }
}

/// Weight needed for a two-thirds quorum of `total` (the smallest w with 3w >= 2t).
pub fn quorum_weight(total: u64) -> u64 {
    (total as u128 * 2).div_ceil(3) as u64
}

/// Finality as the active chain and this node see it.
pub fn finality_view(ledger: &Ledger, names: &Names) -> FinalityView {
    let f = ledger.finality();
    let interval = ledger.genesis().finality.checkpoint_interval;
    let total = u64::try_from(ledger.validators().total()).unwrap_or(u64::MAX);
    let target_height = f.justified.height + interval;
    let current_link = ledger.id_at(target_height).map(|id| {
        let target = Checkpoint::new(target_height, id);
        let tally = f.tally(&f.justified, &target);
        let weight = tally.map_or(0, |t| u64::try_from(t.weight).unwrap_or(u64::MAX));
        LinkView {
            source: f.justified.into(),
            target_height,
            weight,
            quorum: is_quorum(weight as u128, total as u128),
            voters: tally.map(|t| t.voters.iter().map(|a| names.name(a).unwrap_or_else(|| a.to_hex())).collect()).unwrap_or_default(),
        }
    });
    let validators = ledger
        .validators()
        .iter()
        .map(|(a, w)| ValidatorView {
            address: a.to_hex(),
            name: names.name(a),
            weight: *w,
            locked: ledger.account(a).locked,
            slashed: f.is_slashed(a),
        })
        .collect();
    FinalityView {
        checkpoint_interval: interval,
        justified: f.justified.into(),
        finalized: ledger.boundary().into(),
        next_checkpoint: ledger.genesis().finality.checkpoint_at_or_below(ledger.height()) + interval,
        total_weight: total,
        quorum_weight: quorum_weight(total),
        current_link,
        validators,
        pending_votes: 0,
        pending_evidence: 0,
        halted: ledger.halted().map(str::to_string),
        needs_recovery: None,
        snapshot_height: 0,
        history_from: 1,
        snapshot_error: None,
        staker: None,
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
        pow: None,
        difficulty: 0,
        next_reward: 0,
        cumulative_work: "0".into(),
        stored_blocks: 0,
        finality: None,
        genesis: Vec::new(),
        accounts: wallets.iter().map(|w| account_view(&names, &w.address, (0, 0), (0, 0), 0, Stake::default())).collect(),
        blocks: Vec::new(),
        mempool: Vec::new(),
        pending_bytes: 0,
        role: "offline",
        mining: None,
        p2p_addr: String::new(),
        node_id: String::new(),
        peers: Vec::new(),
        rules_version: 0,
        upgrade_required: None,
    }
}

fn pow_view(ledger: &Ledger) -> PowView {
    let (seed_height, seed_id) = ledger.seed_block_after(&ledger.tip_id());
    PowView {
        algorithm: "RandomX",
        seed_height,
        seed_key: hex::encode(seed_key(&seed_id)),
        next_seed_change: next_seed_change(ledger.height() + 1),
        epoch_blocks: SEED_EPOCH_BLOCKS,
        seed_lag: SEED_LAG,
        cache_bytes: CACHE_BYTES,
        dataset_bytes: DATASET_BYTES,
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
            let stake = stake_of(ledger, a);
            account_view(&names, a, (now.balance, now.next_nonce), (pending.balance, pending.next_nonce), imm, stake)
        })
        .collect();
    let genesis = ledger
        .genesis()
        .allocations
        .iter()
        .map(|al| {
            let stake = Stake { locked: al.voting, voting_weight: al.voting, slashed: false };
            account_view(&names, &al.address, (al.spendable(), 0), (al.spendable(), 0), 0, stake)
        })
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
        pow: Some(pow_view(ledger)),
        difficulty: ledger.difficulty_after(&tip),
        next_reward: ql_core::block_reward(ledger.generated(), g.pow.target_block_secs),
        cumulative_work: ledger.cumulative_work().to_string(),
        stored_blocks: ledger.stored_blocks(),
        finality: Some(finality_view(ledger, &names)),
        genesis,
        accounts,
        blocks: recent_blocks(ledger).into_iter().map(|b| block_view(&names, ledger, b)).collect(),
        mempool: pending,
        pending_bytes: mempool.map_or(0, Mempool::pending_bytes),
        role: "offline",
        mining: None,
        p2p_addr: String::new(),
        node_id: String::new(),
        peers: Vec::new(),
        rules_version: ledger.next_rules().header_version,
        upgrade_required: None,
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

    #[test]
    fn quorum_weight_is_two_thirds_rounded_up() {
        assert_eq!(quorum_weight(3), 2);
        assert_eq!(quorum_weight(100), 67);
        assert_eq!(quorum_weight(90), 60);
        assert_eq!(quorum_weight(0), 0);
        assert!(is_quorum(quorum_weight(100) as u128, 100) && !is_quorum(quorum_weight(100) as u128 - 1, 100));
    }

    #[test]
    fn dataset_state_views() {
        let v: DatasetView = DatasetState::Off.into();
        assert_eq!(v.state, "off");
        let v: DatasetView = DatasetState::Building { seed_height: 0, started_ms: 5 }.into();
        assert_eq!((v.state, v.seed_height, v.started_ms), ("building", Some(0), Some(5)));
        let v: DatasetView = DatasetState::Ready { seed_height: 2048, build_ms: 30_000 }.into();
        assert_eq!((v.state, v.seed_height, v.build_ms), ("ready", Some(2048), Some(30_000)));
        let v: DatasetView = DatasetState::Failed("no memory".into()).into();
        assert_eq!((v.state, v.error.as_deref()), ("failed", Some("no memory")));
    }

    #[test]
    fn hash_second_view_uses_milliseconds() {
        let s = HashSecond { unix_secs: 7, hashes: 3, best_difficulty: 9, target: 4, found: true };
        let v: HashSecondView = s.into();
        assert_eq!((v.t_ms, v.hashes, v.best, v.target, v.found), (7_000, 3, 9, 4, true));
    }
}
