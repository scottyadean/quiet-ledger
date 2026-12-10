//! Proof-of-work chain state with checkpoint finality: a tree of every
//! valid block, the active chain chosen by fork choice, and account state
//! at its tip. Each active-chain block keeps undo data so the node can
//! switch branches (reorganize).
//!
//! Fork choice (Casper FFG on proof of work): a branch must contain the
//! node's finalized boundary; among those, the branch whose own votes
//! justify the highest checkpoint wins, then the one with the most work,
//! then the first seen. The boundary only ever rises.
//!
//! Adding a block is two steps so a store can persist it in between:
//! `prepare` runs every check without changing anything, and `commit`
//! stores the block and runs fork choice.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use ql_core::supply::{block_reward, credit, debit, total_debit, within_cap};
use ql_core::{Address, SignedTransfer, TxKind};

use crate::block::{
    Block, BlockHeader, BlockId, Genesis, evidence_root, transfer_bytes, transfer_fees, transfers_root, votes_root,
};
use crate::error::LedgerError;
use crate::finality::{
    CertLink, Checkpoint, FinalityCertificate, FinalityError, FinalityState, MAX_VALIDATORS, SignedVote,
    SlashEvidence, ValidatorSet, slash_reward,
};
use crate::pow::{
    COINBASE_MATURITY, FUTURE_TIME_LIMIT_SECS, LWMA_WINDOW, MEDIAN_TIME_WINDOW, meets_difficulty, median, next_difficulty,
    seed_height, seed_key,
};
use crate::randomx::Seed;
use crate::rules::{Rules, Schedule, schedule_for};
use crate::snapshot::Snapshot;
use crate::state::state_root;

/// Most transfers in one block (alongside `MAX_BLOCK_TRANSFER_BYTES`).
pub const MAX_BLOCK_TRANSFERS: usize = 256;

/// Whether `apply_transfer_rules` verifies the signature. Blocks and the
/// mempool verify once on arrival and skip it when re-applying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignatureCheck {
    Verify,
    AlreadyVerified,
}

/// Apply one transfer to `overlay`, reading accounts missing from the overlay
/// from `base`. Shared by block validation and the mempool so both enforce
/// exactly the same rules. `rules` are those of the block the transfer goes in.
pub(crate) fn apply_transfer_rules(
    genesis: &Genesis,
    rules: &Rules,
    overlay: &mut BTreeMap<Address, Account>,
    base: &dyn Fn(&Address) -> Account,
    st: &SignedTransfer,
    sig: SignatureCheck,
) -> Result<(), LedgerError> {
    let t = &st.transfer;
    check_kind(rules, t.kind)?;
    // Only plain transfers have account rules so far; an upgrade enabling
    // another kind must add its rules here.
    if t.kind != TxKind::Transfer {
        return Err(LedgerError::StakingDisabled);
    }
    if t.chain_id != genesis.chain_id {
        return Err(LedgerError::WrongChain { expected: genesis.chain_id.clone(), got: t.chain_id.clone() });
    }
    if !genesis.allowed_schemes.contains(&st.scheme) {
        return Err(LedgerError::SchemeNotAllowed(st.scheme.name()));
    }
    if t.sender == t.recipient {
        return Err(LedgerError::Transfer(ql_core::TransferError::SelfTransfer));
    }
    let lookup = |a: &Address| overlay.get(a).copied().unwrap_or_else(|| base(a));
    let sender = lookup(&t.sender);
    if t.nonce != sender.next_nonce {
        return Err(LedgerError::BadNonce { expected: sender.next_nonce, got: t.nonce });
    }
    let spend = total_debit(t.amount, t.fee).ok_or(LedgerError::BalanceOverflow)?;
    let new_sender_balance =
        debit(sender.balance, spend).ok_or(LedgerError::InsufficientFunds { balance: sender.balance, amount: spend })?;
    let recipient = lookup(&t.recipient);
    let new_recipient_balance = credit(recipient.balance, t.amount).ok_or(LedgerError::BalanceOverflow)?;
    // Signature last: it is by far the most expensive check.
    if sig == SignatureCheck::Verify {
        st.verify()?;
    }
    overlay.insert(t.sender, Account { balance: new_sender_balance, next_nonce: sender.next_nonce + 1, ..sender });
    overlay.insert(t.recipient, Account { balance: new_recipient_balance, ..recipient });
    Ok(())
}

/// Whether the rules let blocks carry this transaction kind.
fn check_kind(rules: &Rules, kind: TxKind) -> Result<(), LedgerError> {
    if rules.allows(kind) { Ok(()) } else { Err(LedgerError::StakingDisabled) }
}

/// Consensus limits on a block's transfers: count and total bytes.
fn check_transfer_limits(transfers: &[SignedTransfer], rules: &Rules) -> Result<(), LedgerError> {
    if transfers.len() > rules.max_block_transfers {
        return Err(LedgerError::TooManyTransfers);
    }
    if transfer_bytes(transfers) > rules.max_block_transfer_bytes {
        return Err(LedgerError::TooManyTransferBytes);
    }
    Ok(())
}

/// Per-account state: spendable balance, the next expected transaction
/// number, and coins locked as genesis voting stake.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub balance: u64,
    pub next_nonce: u64,
    /// Genesis voting stake: locked for this protocol version, zero once slashed.
    pub locked: u64,
}

/// What adding a block did to the active chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddOutcome {
    /// The block extended the active chain.
    Extended,
    /// The active chain switched to the block's branch. `undone` are the old
    /// active-chain blocks that left the chain (their transfers and votes
    /// can return to the pools).
    Reorganized { undone: Vec<Block>, depth: u64 },
    /// Stored on a side branch that fork choice does not prefer.
    SideBranch,
}

/// Where a block's record sits in the ledger file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordLocation {
    pub offset: u64,
    pub len: u64,
}

/// What the ledger keeps in memory for a finalized active-chain block below
/// the boundary once its body leaves memory: enough for difficulty, time,
/// RandomX seed, maturity and certificate rules. The body stays on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalHeader {
    pub header: BlockHeader,
    pub cumulative_work: u128,
    pub generated: u64,
    #[serde(with = "ql_core::hex_bytes")]
    pub pow_hash: Vec<u8>,
    /// Block reward plus slashing share, paid to the miner at maturity.
    pub payout: u64,
    /// The body's record in the ledger file; `None` on a node that started
    /// from a snapshot and never had the body.
    pub location: Option<RecordLocation>,
}

/// Header-level facts about a stored block, whether its body is in memory or not.
#[derive(Debug, Clone, Copy)]
struct Meta<'a> {
    header: &'a BlockHeader,
    cumulative_work: u128,
    generated: u64,
}

#[derive(Debug, Clone)]
struct Entry {
    block: Block,
    location: Option<RecordLocation>,
    cumulative_work: u128,
    /// Total coins issued up to and including this block (allocations included).
    generated: u64,
    /// RandomX hash, computed once when the block was validated.
    pow_hash: [u8; 32],
    /// Finality as seen by this block's branch, after this block.
    finality: Arc<FinalityState>,
    invalid: bool,
}

/// A block that passed every check that does not need the active chain
/// switched to it. Produced by `Ledger::prepare`, consumed by `Ledger::commit`.
#[derive(Debug, Clone)]
pub struct Prepared {
    id: BlockId,
    entry: Entry,
    /// Links this block justified (source, target) and finalized (source, target).
    justified: Vec<(Checkpoint, Checkpoint)>,
    finalized: Option<(Checkpoint, Checkpoint)>,
}

impl Prepared {
    pub fn id(&self) -> BlockId {
        self.id
    }

    /// Record where the store wrote this block, so its body can be read
    /// back once it leaves memory.
    pub fn set_location(&mut self, location: RecordLocation) {
        self.entry.location = Some(location);
    }

    pub fn block(&self) -> &Block {
        &self.entry.block
    }
}

/// Previous values of every account an active-chain block changed.
type Undo = Vec<(Address, Option<Account>)>;

#[derive(Debug, Clone)]
pub struct Ledger {
    genesis: Genesis,
    genesis_id: BlockId,
    /// Consensus rules by height, from this release's upgrade schedule.
    schedule: Schedule,
    validators: ValidatorSet,
    genesis_finality: Arc<FinalityState>,
    entries: HashMap<BlockId, Entry>,
    /// Finalized active-chain blocks whose bodies left memory: index i holds
    /// height i + 1, for heights 1..=finals.len().
    finals: Vec<FinalHeader>,
    final_index: HashMap<BlockId, u64>,
    /// The pruned parent of the boundary block, with its finality state: the
    /// state a snapshot at the boundary builds on, and the one pruned block
    /// a new block (the restored boundary block) may build on.
    base: Option<(BlockId, Arc<FinalityState>)>,
    /// Active chain block ids; index i holds height i + 1.
    main: Vec<BlockId>,
    accounts: BTreeMap<Address, Account>,
    undo: HashMap<BlockId, Undo>,
    /// Highest finalized checkpoint this node knows. Never lowered.
    boundary: Checkpoint,
    /// Certificate for `boundary` received from a peer, kept while stored
    /// blocks alone cannot prove it.
    external_cert: Option<Arc<FinalityCertificate>>,
    /// Every counted vote, by link, from any stored block (for certificates).
    link_votes: HashMap<(Checkpoint, Checkpoint), BTreeMap<Address, SignedVote>>,
    /// The source of the first link that justified each checkpoint.
    justifier: HashMap<Checkpoint, Checkpoint>,
    /// The successor link that finalized each checkpoint.
    finalizer: HashMap<Checkpoint, Checkpoint>,
    /// Set after a finality conflict; every later block is refused.
    halted: Option<String>,
}

/// Timestamp and cumulative work at a chain point, for difficulty and time rules.
#[derive(Debug, Clone, Copy)]
struct Point {
    timestamp: u64,
    cumulative_work: u128,
}

/// Fork-choice rank: highest justified checkpoint, then most work.
fn rank(e: Option<&Entry>, genesis: &FinalityState) -> (u64, u128) {
    e.map_or((genesis.justified.height, 0), |e| (e.finality.justified.height, e.cumulative_work))
}

impl Ledger {
    /// Validate a genesis and create the ledger at height 0, with this
    /// release's upgrade schedule for the chain.
    pub fn new(genesis: Genesis) -> Result<Self, LedgerError> {
        let schedule = schedule_for(&genesis.id());
        Self::with_schedule(genesis, schedule)
    }

    /// `new` with an explicit upgrade schedule (tests and local chains).
    pub fn with_schedule(genesis: Genesis, schedule: Schedule) -> Result<Self, LedgerError> {
        if genesis.chain_id.is_empty() {
            return Err(LedgerError::EmptyChainId);
        }
        if genesis.allowed_schemes.is_empty() {
            return Err(LedgerError::NoAllowedSchemes);
        }
        let mut schemes = BTreeSet::new();
        for s in &genesis.allowed_schemes {
            if !schemes.insert(s.tag()) {
                return Err(LedgerError::DuplicateScheme(s.name()));
            }
        }
        if genesis.pow.target_block_secs == 0 || genesis.pow.initial_difficulty == 0 {
            return Err(LedgerError::BadPowParams);
        }
        if genesis.finality.checkpoint_interval == 0 {
            return Err(LedgerError::BadFinalityParams);
        }
        let mut seen = BTreeSet::new();
        for a in &genesis.allocations {
            if !seen.insert(a.address) {
                return Err(LedgerError::DuplicateAllocation(a.address.to_hex()));
            }
            if a.voting > a.amount {
                return Err(LedgerError::BadVotingStake);
            }
        }
        if !within_cap(genesis.allocations.iter().map(|a| a.amount)) {
            return Err(LedgerError::SupplyCapExceeded);
        }
        let validators = ValidatorSet::from_genesis(&genesis);
        if validators.len() > MAX_VALIDATORS {
            return Err(LedgerError::TooManyValidators);
        }
        let accounts = genesis
            .allocations
            .iter()
            .map(|a| (a.address, Account { balance: a.spendable(), next_nonce: 0, locked: a.voting }))
            .collect();
        let genesis_id = genesis.id();
        let genesis_finality = Arc::new(FinalityState::genesis(genesis_id));
        Ok(Ledger {
            genesis,
            genesis_id,
            schedule,
            validators,
            boundary: genesis_finality.finalized,
            genesis_finality,
            entries: HashMap::new(),
            finals: Vec::new(),
            final_index: HashMap::new(),
            base: None,
            main: Vec::new(),
            accounts,
            undo: HashMap::new(),
            external_cert: None,
            link_votes: HashMap::new(),
            justifier: HashMap::new(),
            finalizer: HashMap::new(),
            halted: None,
        })
    }

    pub fn genesis(&self) -> &Genesis {
        &self.genesis
    }

    pub fn genesis_id(&self) -> BlockId {
        self.genesis_id
    }

    pub fn schedule(&self) -> &Schedule {
        &self.schedule
    }

    /// The rules for a block at `height`.
    pub fn rules_at(&self, height: u64) -> &Rules {
        self.schedule.rules_at(height)
    }

    /// The rules for the next block on the active chain (mempool and templates).
    pub fn next_rules(&self) -> &Rules {
        self.rules_at(self.height() + 1)
    }

    pub fn chain_id(&self) -> &str {
        &self.genesis.chain_id
    }

    pub fn validators(&self) -> &ValidatorSet {
        &self.validators
    }

    /// Height of the active-chain tip (0 at genesis).
    pub fn height(&self) -> u64 {
        self.main.len() as u64
    }

    pub fn tip_id(&self) -> BlockId {
        self.main.last().copied().unwrap_or(self.genesis_id)
    }

    pub fn tip_hash(&self) -> Vec<u8> {
        self.tip_id().to_vec()
    }

    /// Total difficulty of the active chain.
    pub fn cumulative_work(&self) -> u128 {
        self.main.last().and_then(|id| self.meta(id)).map_or(0, |m| m.cumulative_work)
    }

    /// Header facts for a stored block (in memory or pruned to a `FinalHeader`).
    fn meta(&self, id: &BlockId) -> Option<Meta<'_>> {
        if let Some(e) = self.entries.get(id) {
            return Some(Meta { header: &e.block.header, cumulative_work: e.cumulative_work, generated: e.generated });
        }
        let f = &self.finals[(*self.final_index.get(id)? - 1) as usize];
        Some(Meta { header: &f.header, cumulative_work: f.cumulative_work, generated: f.generated })
    }

    /// Active-chain block id at `height` (genesis for 0).
    pub fn id_at(&self, height: u64) -> Option<BlockId> {
        if height == 0 {
            return Some(self.genesis_id);
        }
        self.main.get(usize::try_from(height - 1).ok()?).copied()
    }

    /// Active-chain header at `height`, whether or not its body is in memory.
    pub fn header_at(&self, height: u64) -> Option<&BlockHeader> {
        self.meta(&self.id_at(height)?).map(|m| m.header)
    }

    /// Finalized headers whose bodies left memory (heights 1..=len).
    pub fn final_headers(&self) -> &[FinalHeader] {
        &self.finals
    }

    /// Where the body of the active-chain block at `height` is on disk.
    pub fn location_at(&self, height: u64) -> Option<RecordLocation> {
        let id = self.id_at(height)?;
        match self.entries.get(&id) {
            Some(e) => e.location,
            None => self.finals.get(usize::try_from(height.checked_sub(1)?).ok()?)?.location,
        }
    }

    /// Miner and maturity payout of the active-chain block at `height`.
    fn payout_at(&self, height: u64) -> Option<(Address, u64)> {
        let id = self.id_at(height)?;
        match self.entries.get(&id) {
            Some(e) => Some((e.block.header.miner, self.miner_payout(&e.block))),
            None => self.finals.get(usize::try_from(height - 1).ok()?).map(|f| (f.header.miner, f.payout)),
        }
    }

    /// Coins issued so far on the active chain, including immature rewards.
    pub fn generated(&self) -> u64 {
        self.generated_at(&self.tip_id())
    }

    fn generated_at(&self, id: &BlockId) -> u64 {
        self.meta(id).map_or_else(|| self.genesis.allocated(), |m| m.generated)
    }

    /// Active-chain blocks whose bodies are in memory, in order (those
    /// above the finalized headers; older bodies are on disk).
    pub fn blocks(&self) -> Vec<&Block> {
        self.main.iter().filter_map(|id| self.entries.get(id).map(|e| &e.block)).collect()
    }

    /// Active-chain block at `height` (1-based), if its body is in memory.
    pub fn block_at(&self, height: u64) -> Option<&Block> {
        self.id_at(height).and_then(|id| self.entries.get(&id)).map(|e| &e.block)
    }

    /// A stored block by id (any branch), if its body is in memory.
    pub fn block(&self, id: &BlockId) -> Option<&Block> {
        self.entries.get(id).map(|e| &e.block)
    }

    /// Height of `id` if it is on the active chain (genesis is 0).
    pub fn main_height_of(&self, id: &BlockId) -> Option<u64> {
        if *id == self.genesis_id {
            return Some(0);
        }
        if let Some(h) = self.final_index.get(id) {
            return Some(*h);
        }
        let h = self.entries.get(id)?.block.height();
        (self.id_at(h) == Some(*id)).then_some(h)
    }

    pub fn contains(&self, id: &BlockId) -> bool {
        *id == self.genesis_id || self.entries.contains_key(id) || self.final_index.contains_key(id)
    }

    /// Whether `header` builds on a stored block at the right height and
    /// difficulty with real proof of work. Used for headers this node's
    /// rules cannot validate (a newer version): valid work shows the chain
    /// really upgraded, which is costly to fake.
    pub fn has_valid_work(&self, header: &BlockHeader) -> bool {
        let parent = prev_id(header);
        self.contains(&parent)
            && header.height == self.height_of(&parent) + 1
            && header.difficulty == self.difficulty_after(&parent)
            && meets_difficulty(&header.pow_hash(&self.seed_after(&parent)), header.difficulty)
    }

    /// Number of stored blocks, including side branches and finalized headers.
    pub fn stored_blocks(&self) -> usize {
        self.entries.len() + self.finals.len()
    }

    pub fn accounts(&self) -> &BTreeMap<Address, Account> {
        &self.accounts
    }

    pub fn account(&self, addr: &Address) -> Account {
        self.accounts.get(addr).copied().unwrap_or_default()
    }

    pub fn balance(&self, addr: &Address) -> u64 {
        self.account(addr).balance
    }

    pub fn next_nonce(&self, addr: &Address) -> u64 {
        self.account(addr).next_nonce
    }

    /// Coins held in balances and locked voting stake (immature rewards excluded).
    pub fn total_supply(&self) -> u64 {
        ql_core::supply::total_supply(self.accounts.values().flat_map(|a| [a.balance, a.locked])).unwrap_or(u64::MAX)
    }

    /// Miner's share of the stake slashed by `block`'s evidence.
    fn slash_payout(&self, block: &Block) -> u64 {
        block.evidence.iter().map(|ev| slash_reward(self.validators.weight(&ev.validator()))).sum()
    }

    /// Everything a block pays its miner at maturity: the block reward, its
    /// transfers' fees, and its share of any stake the block slashed.
    fn miner_payout(&self, block: &Block) -> u64 {
        block.header.reward.saturating_add(transfer_fees(&block.transfers)).saturating_add(self.slash_payout(block))
    }

    /// Rewards mined but not yet credited, per miner address.
    pub fn immature_rewards(&self) -> BTreeMap<Address, u64> {
        let mut out = BTreeMap::new();
        let first = self.height().saturating_sub(COINBASE_MATURITY) + 1;
        for h in first..=self.height() {
            let (miner, payout) = self.payout_at(h).expect("height on active chain");
            *out.entry(miner).or_default() += payout;
        }
        out
    }

    /// Up to `n` most recent chain points ending at `id`, oldest first,
    /// including the genesis point (genesis timestamp, zero work).
    fn ancestry(&self, id: &BlockId, n: usize) -> Vec<Point> {
        let mut out = Vec::with_capacity(n);
        let mut cur = *id;
        while out.len() < n {
            match self.meta(&cur) {
                Some(m) => {
                    out.push(Point { timestamp: m.header.timestamp, cumulative_work: m.cumulative_work });
                    cur = prev_id(m.header);
                }
                None => {
                    out.push(Point { timestamp: self.genesis.timestamp, cumulative_work: 0 });
                    break;
                }
            }
        }
        out.reverse();
        out
    }

    /// Id of the block at `height` on the branch ending at `id` (genesis for 0).
    fn ancestor_at(&self, id: &BlockId, height: u64) -> BlockId {
        let mut cur = *id;
        loop {
            let Some(m) = self.meta(&cur) else { return self.genesis_id };
            if m.header.height <= height {
                return cur;
            }
            if self.main_height_of(&cur).is_some() {
                return self.id_at(height).unwrap_or(self.genesis_id);
            }
            cur = prev_id(m.header);
        }
    }

    fn height_of(&self, id: &BlockId) -> u64 {
        self.meta(id).map_or(0, |m| m.header.height)
    }

    /// True if the block `id` has `c` in its ancestry (or is `c`).
    fn descends_from(&self, id: &BlockId, c: &Checkpoint) -> bool {
        self.height_of(id) >= c.height && self.ancestor_at(id, c.height) == c.id
    }

    /// Height and id of the block whose id keys RandomX for a child of
    /// `parent`, found on `parent`'s own branch.
    pub fn seed_block_after(&self, parent: &BlockId) -> (u64, BlockId) {
        let height = seed_height(self.height_of(parent) + 1);
        (height, self.ancestor_at(parent, height))
    }

    /// RandomX key for a child of `parent`.
    pub fn seed_after(&self, parent: &BlockId) -> Seed {
        seed_key(&self.seed_block_after(parent).1)
    }

    /// RandomX hash of a stored block, as computed when it was validated.
    pub fn pow_hash_of(&self, id: &BlockId) -> Option<[u8; 32]> {
        match self.entries.get(id) {
            Some(e) => Some(e.pow_hash),
            None => self.finals[(*self.final_index.get(id)? - 1) as usize].pow_hash.as_slice().try_into().ok(),
        }
    }

    /// Difficulty a child of `parent` must have.
    pub fn difficulty_after(&self, parent: &BlockId) -> u64 {
        let pts = self.ancestry(parent, LWMA_WINDOW + 1);
        let ts: Vec<u64> = pts.iter().map(|p| p.timestamp).collect();
        let cum: Vec<u128> = pts.iter().map(|p| p.cumulative_work).collect();
        next_difficulty(&ts, &cum, self.genesis.pow.target_block_secs).unwrap_or(self.genesis.pow.initial_difficulty)
    }

    /// A child of `parent` must have a timestamp greater than this.
    pub fn median_time_after(&self, parent: &BlockId) -> u64 {
        let ts: Vec<u64> = self.ancestry(parent, MEDIAN_TIME_WINDOW).iter().map(|p| p.timestamp).collect();
        median(&ts)
    }

    // ---- finality ----

    /// Finality as seen by the branch ending at `id`.
    pub fn finality_at(&self, id: &BlockId) -> &FinalityState {
        if let Some(e) = self.entries.get(id) {
            return &e.finality;
        }
        match &self.base {
            Some((base, f)) if base == id => f,
            _ => &self.genesis_finality,
        }
    }

    /// Finality as seen by the active chain.
    pub fn finality(&self) -> &FinalityState {
        self.finality_at(&self.tip_id())
    }

    /// The node's finalized boundary: the highest finalized checkpoint it
    /// knows, from its own blocks or a verified certificate. Never lowered.
    pub fn boundary(&self) -> Checkpoint {
        self.boundary
    }

    /// Why the ledger stopped, after a finality conflict.
    pub fn halted(&self) -> Option<&str> {
        self.halted.as_deref()
    }

    /// True if the active-chain block at `height` is final: at or below the
    /// boundary, with the active chain containing the boundary.
    pub fn is_final(&self, height: u64) -> bool {
        height <= self.boundary.height && self.descends_from(&self.tip_id(), &self.boundary)
    }

    /// Id at `height` on the boundary's ancestry, from stored blocks or the certificate.
    fn boundary_ancestor(&self, height: u64) -> Option<BlockId> {
        if self.contains(&self.boundary.id) {
            return Some(self.ancestor_at(&self.boundary.id, height));
        }
        self.external_cert.as_ref().and_then(|c| c.id_at(self.genesis_id, height))
    }

    /// Branch-dependent vote checks for a vote carried by a child of
    /// `parent`, against `state` (that branch's finality so far): both
    /// checkpoints on the branch, then `FinalityState::check_vote`.
    pub fn check_vote_on(&self, parent: &BlockId, state: &FinalityState, sv: &SignedVote) -> Result<u64, FinalityError> {
        let v = &sv.vote;
        let parent_height = self.height_of(parent);
        let on_branch = |c: &Checkpoint| c.height <= parent_height && self.ancestor_at(parent, c.height) == c.id;
        if !on_branch(&v.target) || !on_branch(&v.source) {
            return Err(FinalityError::NotOnBranch);
        }
        state.check_vote(v, &self.validators)
    }

    /// Full check of a vote for inclusion in the next block on the active
    /// chain: signature, then branch and state checks. Returns its weight.
    pub fn check_vote(&self, sv: &SignedVote) -> Result<u64, FinalityError> {
        sv.verify(&self.genesis, &self.genesis_id)?;
        self.check_vote_on(&self.tip_id(), self.finality(), sv)
    }

    /// Full check of evidence for inclusion on the active chain.
    pub fn check_evidence(&self, ev: &SlashEvidence) -> Result<(), FinalityError> {
        ev.verify(&self.genesis, &self.genesis_id)?;
        self.check_evidence_against(self.finality(), ev)
    }

    fn check_evidence_against(&self, state: &FinalityState, ev: &SlashEvidence) -> Result<(), FinalityError> {
        if self.validators.weight(&ev.validator()) == 0 {
            return Err(FinalityError::NotValidator);
        }
        if state.is_slashed(&ev.validator()) {
            return Err(FinalityError::AlreadySlashed);
        }
        Ok(())
    }

    /// Votes counted for `source` -> `target` from any stored block.
    pub fn link_votes(&self, source: &Checkpoint, target: &Checkpoint) -> Vec<SignedVote> {
        self.link_votes.get(&(*source, *target)).map(|m| m.values().cloned().collect()).unwrap_or_default()
    }

    /// Every vote by `validator` found in stored blocks (any branch).
    pub fn votes_by(&self, validator: &Address) -> Vec<SignedVote> {
        self.link_votes.values().filter_map(|m| m.get(validator)).cloned().collect()
    }

    /// A certificate proving the boundary, for peers that lack the blocks.
    pub fn certificate(&self) -> FinalityCertificate {
        if let Some(c) = &self.external_cert {
            return (**c).clone();
        }
        let links = cert_chain(self.boundary, &self.justifier, &self.finalizer, |s, t| self.link_votes(s, t));
        let Some(next) = links.last().map(|l| l.target) else {
            return FinalityCertificate { links, headers: Vec::new() };
        };
        let mut headers = Vec::with_capacity(next.height as usize);
        let mut id = next.id;
        while let Some(m) = self.meta(&id) {
            headers.push(m.header.clone());
            id = prev_id(m.header);
        }
        headers.reverse();
        FinalityCertificate { links, headers }
    }

    /// The peer certificate currently backing the boundary, if any.
    pub fn external_certificate(&self) -> Option<&FinalityCertificate> {
        self.external_cert.as_deref()
    }

    fn halt(&mut self, msg: String) -> LedgerError {
        self.halted = Some(msg.clone());
        LedgerError::FinalityConflict(msg)
    }

    /// Verify a peer's certificate and raise the boundary to the checkpoint
    /// it finalizes, if higher. A certificate that conflicts with the
    /// boundary halts the ledger. Returns true if the boundary rose.
    pub fn apply_certificate(&mut self, cert: FinalityCertificate) -> Result<bool, LedgerError> {
        if let Some(h) = &self.halted {
            return Err(LedgerError::Halted(h.clone()));
        }
        let f = cert.verify(&self.genesis, self.genesis_id, &self.validators)?;
        if f.height <= self.boundary.height {
            if self.boundary_ancestor(f.height) != Some(f.id) {
                return Err(self.halt(format!("certificate finalizes #{} off our finalized chain", f.height)));
            }
            return Ok(false);
        }
        if cert.id_at(self.genesis_id, self.boundary.height) != Some(self.boundary.id) {
            return Err(self.halt(format!("certificate for #{} does not contain our finalized #{}", f.height, self.boundary.height)));
        }
        self.boundary = f;
        self.external_cert = Some(Arc::new(cert));
        self.adopt_boundary_branch();
        self.prune_to_boundary();
        Ok(true)
    }

    /// Raise the boundary to the active chain's finalized checkpoint.
    fn raise_boundary_from_chain(&mut self) -> Result<(), LedgerError> {
        let f = self.finality().finalized;
        if f.height <= self.boundary.height {
            return Ok(());
        }
        if !self.descends_from(&f.id, &self.boundary) {
            return Err(self.halt(format!("chain finalized #{} off our finalized #{}", f.height, self.boundary.height)));
        }
        self.boundary = f;
        self.external_cert = None;
        self.prune_to_boundary();
        Ok(())
    }

    /// Move finalized active-chain blocks strictly below the boundary out of
    /// memory (keeping `FinalHeader`s; bodies stay on disk, so a ledger
    /// without a store keeps them), drop stored
    /// blocks that can never become active (their branch does not contain
    /// the boundary), and drop votes no certificate needs. Does nothing
    /// while the active chain does not contain the boundary block.
    fn prune_to_boundary(&mut self) {
        let b = self.boundary;
        if !self.entries.contains_key(&b.id) || !self.descends_from(&self.tip_id(), &b) {
            return;
        }
        let doomed: Vec<BlockId> = self
            .entries
            .iter()
            .filter(|(id, e)| {
                let h = e.block.height();
                if h <= b.height { self.main_height_of(id) != Some(h) } else { !self.descends_from(id, &b) }
            })
            .map(|(id, _)| *id)
            .collect();
        for id in doomed {
            self.entries.remove(&id);
            self.undo.remove(&id);
        }
        let base_id = self.id_at(b.height - 1).expect("boundary parent on the active chain");
        let base_finality = match self.entries.get(&base_id) {
            Some(e) => Arc::clone(&e.finality),
            None => Arc::new(self.finality_at(&base_id).clone()),
        };
        self.base = Some((base_id, base_finality));
        for h in self.finals.len() as u64 + 1..b.height {
            let id = self.main[(h - 1) as usize];
            // Only bodies a store has written can leave memory.
            if self.entries.get(&id).is_none_or(|e| e.location.is_none()) {
                break;
            }
            let e = self.entries.remove(&id).expect("checked above");
            self.undo.remove(&id);
            let payout = self.miner_payout(&e.block);
            self.finals.push(FinalHeader {
                header: e.block.header,
                cumulative_work: e.cumulative_work,
                generated: e.generated,
                pow_hash: e.pow_hash.to_vec(),
                payout,
                location: e.location,
            });
            self.final_index.insert(id, h);
        }
        let needed: HashSet<(Checkpoint, Checkpoint)> = self
            .justifier
            .iter()
            .map(|(t, s)| (*s, *t))
            .chain(self.finalizer.iter().map(|(s, t)| (*s, *t)))
            .collect();
        self.link_votes.retain(|link, _| link.1.height > b.height || needed.contains(link));
    }

    /// If the active chain does not contain the boundary, switch to the best
    /// stored valid branch that does.
    fn adopt_boundary_branch(&mut self) {
        if self.descends_from(&self.tip_id(), &self.boundary) {
            return;
        }
        let best = self
            .entries
            .iter()
            .filter(|(id, e)| !e.invalid && self.descends_from(id, &self.boundary))
            .max_by_key(|(_, e)| (e.finality.justified.height, e.cumulative_work))
            .map(|(id, _)| *id);
        if let Some(id) = best {
            let _ = self.reorganize_to(id);
        }
    }

    // ---- snapshots ----

    /// Record where a stored block's body was written (a store joining from
    /// a snapshot writes the boundary block after restoring it).
    pub(crate) fn set_location(&mut self, id: &BlockId, location: RecordLocation) {
        if let Some(e) = self.entries.get_mut(id) {
            e.location = Some(location);
        } else if let Some(h) = self.final_index.get(id) {
            self.finals[(*h - 1) as usize].location = Some(location);
        }
    }

    /// Lowest active-chain height whose body this node has (1 for a full
    /// history; higher for a node that joined from a snapshot).
    pub fn history_from(&self) -> u64 {
        self.finals.iter().position(|f| f.location.is_some()).unwrap_or(self.finals.len()) as u64 + 1
    }

    /// Lowest ledger-file offset among stored blocks above the boundary:
    /// where a restart from a snapshot must start replaying.
    pub fn replay_offset(&self) -> Option<u64> {
        self.entries
            .iter()
            .filter(|(id, _)| **id != self.boundary.id)
            .filter_map(|(_, e)| e.location.map(|l| l.offset))
            .min()
    }

    /// Everything a snapshot at the boundary needs that the ledger holds;
    /// the store adds the bodies of the recent finalized blocks. `None`
    /// until the boundary block is stored, on the active chain, and its
    /// parent pruned.
    pub fn snapshot_state(&self, replay_from: u64) -> Option<Snapshot> {
        let b = self.boundary;
        let (base_id, base_finality) = self.base.as_ref()?;
        let boundary = self.entries.get(&b.id)?;
        if prev_of(&boundary.block) != *base_id || !self.descends_from(&self.tip_id(), &b) {
            return None;
        }
        // Accounts after B's parent: undo the active chain from the tip down to B.
        let mut accounts = self.accounts.clone();
        for h in (b.height..=self.height()).rev() {
            for (addr, prev) in self.undo.get(&self.main[(h - 1) as usize])? {
                match prev {
                    Some(a) => accounts.insert(*addr, *a),
                    None => accounts.remove(addr),
                };
            }
        }
        let next = self.finalizer.get(&b).copied()?;
        let above = (b.height + 1..=next.height).map(|h| self.header_at(h).cloned()).collect::<Option<Vec<_>>>()?;
        let mut links: Vec<CertLink> = self
            .justifier
            .iter()
            .map(|(t, s)| (*s, *t))
            .chain(self.finalizer.iter().map(|(s, t)| (*s, *t)))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|(source, target)| CertLink { source, target, votes: self.link_votes(&source, &target) })
            .collect();
        links.sort_by_key(|l| (l.target.height, l.source.height));
        Some(Snapshot {
            genesis_id: self.genesis_id,
            boundary: b,
            accounts: accounts.into_iter().filter(|(_, a)| *a != Account::default()).collect(),
            finality: (**base_finality).clone(),
            recent: Vec::new(),
            above,
            links,
            justifier: self.justifier.iter().map(|(t, s)| (*t, *s)).collect(),
            finalizer: self.finalizer.iter().map(|(s, t)| (*s, *t)).collect(),
            boundary_location: boundary.location,
            replay_from,
        })
    }

    /// Rebuild a ledger at a snapshot's boundary B from the finalized headers
    /// 1..B-1 and the snapshot, without replaying older blocks. Checks the
    /// header chain, the recent bodies, the state root, and (when
    /// `check_certificate`, for snapshots from a peer) that the quorum links
    /// prove B finalized. B itself is then validated and applied like any
    /// block. Blocks above B are added afterwards as usual.
    pub fn restore(
        genesis: Genesis,
        schedule: Schedule,
        mut finals: Vec<FinalHeader>,
        snap: &Snapshot,
        check_certificate: bool,
    ) -> Result<Ledger, LedgerError> {
        let bad = |m: &str| LedgerError::Corrupt { line: 0, msg: format!("snapshot: {m}") };
        let mut l = Ledger::with_schedule(genesis, schedule)?;
        if snap.genesis_id != l.genesis_id {
            return Err(bad("belongs to another genesis"));
        }
        let b = snap.boundary;
        if b.height == 0 || finals.len() as u64 != b.height - 1 {
            return Err(bad("finalized headers do not end just below the boundary"));
        }
        check_final_chain(&l.genesis, &l.schedule, l.genesis_id, &finals)?;
        let block = snap.boundary_block().ok_or_else(|| bad("no boundary block"))?.clone();
        if block.id() != b.id || prev_of(&block) != finals.last().map_or(l.genesis_id, |f| f.header.id()) {
            return Err(bad("boundary block does not follow the headers"));
        }
        let first = b.height.saturating_sub(COINBASE_MATURITY).max(1);
        if snap.recent.len() as u64 != b.height - first + 1 {
            return Err(bad("wrong number of recent bodies"));
        }
        for (i, body) in snap.recent.iter().enumerate() {
            let h = first + i as u64;
            if !body.body_matches_header() {
                return Err(bad("recent body does not match its header"));
            }
            if h < b.height {
                if body.header != finals[(h - 1) as usize].header {
                    return Err(bad("recent body is not on the finalized chain"));
                }
                finals[(h - 1) as usize].payout = l.miner_payout(body);
            }
        }
        if check_certificate {
            let link_votes: HashMap<(Checkpoint, Checkpoint), Vec<SignedVote>> =
                snap.links.iter().map(|lk| ((lk.source, lk.target), lk.votes.clone())).collect();
            let justifier: HashMap<_, _> = snap.justifier.iter().copied().collect();
            let finalizer: HashMap<_, _> = snap.finalizer.iter().copied().collect();
            let links = cert_chain(b, &justifier, &finalizer, |s, t| link_votes.get(&(*s, *t)).cloned().unwrap_or_default());
            let mut headers: Vec<BlockHeader> = finals.iter().map(|f| f.header.clone()).collect();
            headers.push(block.header.clone());
            headers.extend(snap.above.iter().cloned());
            let cert = FinalityCertificate { links, headers };
            if cert.verify(&l.genesis, l.genesis_id, &l.validators)? != b {
                return Err(bad("certificate does not finalize the boundary"));
            }
        }
        let accounts: BTreeMap<Address, Account> = snap.accounts.iter().copied().collect();
        if state_root(&accounts, &snap.finality) != block.header.state_root {
            return Err(LedgerError::BadStateRoot);
        }

        for (i, f) in finals.iter().enumerate() {
            let id = f.header.id();
            l.final_index.insert(id, i as u64 + 1);
            l.main.push(id);
        }
        let base_id = l.main.last().copied().unwrap_or(l.genesis_id);
        l.finals = finals;
        l.accounts = accounts;
        l.base = Some((base_id, Arc::new(snap.finality.clone())));
        for lk in &snap.links {
            let votes = l.link_votes.entry((lk.source, lk.target)).or_default();
            for sv in &lk.votes {
                votes.insert(sv.vote.validator, sv.clone());
            }
        }
        l.justifier = snap.justifier.iter().copied().collect();
        l.finalizer = snap.finalizer.iter().copied().collect();
        let mut prepared = l.prepare(block, None)?;
        if let Some(loc) = snap.boundary_location {
            prepared.set_location(loc);
        }
        l.commit(prepared)?;
        l.boundary = b;
        Ok(l)
    }

    // ---- building blocks ----

    /// Unmined header for a child of `parent` (nonce 0) committing to the given body.
    pub fn header_for(
        &self,
        parent: &BlockId,
        miner: Address,
        timestamp: u64,
        transfers: &[SignedTransfer],
        votes: &[SignedVote],
        evidence: &[SlashEvidence],
    ) -> BlockHeader {
        let height = self.height_of(parent) + 1;
        BlockHeader {
            version: self.rules_at(height).header_version,
            height,
            prev_id: parent.to_vec(),
            timestamp,
            difficulty: self.difficulty_after(parent),
            miner,
            reward: block_reward(self.generated_at(parent), self.genesis.pow.target_block_secs),
            transfers_root: transfers_root(transfers),
            votes_root: votes_root(votes),
            evidence_root: evidence_root(evidence),
            state_root: if self.genesis.finality.is_checkpoint(height) { self.state_root_after(parent) } else { Vec::new() },
            nonce: 0,
        }
    }

    /// State root of the active chain's tip state.
    pub fn tip_state_root(&self) -> Vec<u8> {
        state_root(&self.accounts, self.finality())
    }

    /// State root after `parent` on its own branch. Cheap for the tip; for
    /// another block it rebuilds that branch's state on a copy of the ledger
    /// (tests and side-branch tools only; miners build on the tip).
    pub fn state_root_after(&self, parent: &BlockId) -> Vec<u8> {
        if *parent == self.tip_id() {
            return self.tip_state_root();
        }
        // Pruned history has no undo data, and no valid block can build on it.
        let pruned = self.final_index.contains_key(parent) || (*parent == self.genesis_id && !self.finals.is_empty());
        if pruned {
            return Vec::new();
        }
        let mut copy = self.clone();
        match copy.reorganize_to(*parent) {
            Ok(_) => copy.tip_state_root(),
            Err(_) => Vec::new(),
        }
    }

    /// Unmined header for the next active-chain block. Transfers are checked
    /// against current state so the template is valid; votes and evidence
    /// should come from `VotePool::select`.
    pub fn template(
        &self,
        miner: Address,
        transfers: &[SignedTransfer],
        votes: &[SignedVote],
        evidence: &[SlashEvidence],
        now: u64,
    ) -> Result<BlockHeader, LedgerError> {
        let rules = self.next_rules();
        check_transfer_limits(transfers, rules)?;
        let mut overlay = BTreeMap::new();
        for st in transfers {
            apply_transfer_rules(&self.genesis, rules, &mut overlay, &|a| self.account(a), st, SignatureCheck::AlreadyVerified)?;
        }
        let tip = self.tip_id();
        let timestamp = now.max(self.median_time_after(&tip) + 1);
        Ok(self.header_for(&tip, miner, timestamp, transfers, votes, evidence))
    }

    /// Check a single transfer would be accepted on top of the current tip.
    pub fn check_transfer(&self, st: &SignedTransfer) -> Result<(), LedgerError> {
        let mut overlay = BTreeMap::new();
        apply_transfer_rules(&self.genesis, self.next_rules(), &mut overlay, &|a| self.account(a), st, SignatureCheck::Verify)
    }

    // ---- adding blocks ----

    /// Validate and add a block in one step (`prepare` then `commit`). `now`
    /// (unix seconds) enables the future-timestamp rule; pass `None` when
    /// replaying stored blocks.
    pub fn add_block(&mut self, block: Block, now: Option<u64>) -> Result<AddOutcome, LedgerError> {
        let p = self.prepare(block, now)?;
        self.commit(p)
    }

    /// Every check that can run without switching the active chain:
    /// boundary, header, proof of work, signatures, finality of the block's
    /// branch, and (when the block extends the tip) account rules. Changes nothing.
    pub fn prepare(&self, block: Block, now: Option<u64>) -> Result<Prepared, LedgerError> {
        if let Some(h) = &self.halted {
            return Err(LedgerError::Halted(h.clone()));
        }
        let id = block.id();
        if self.contains(&id) {
            return Err(LedgerError::DuplicateBlock);
        }
        let parent = prev_of(&block);
        let (parent_height, parent_work) = if parent == self.genesis_id {
            (0, 0)
        } else {
            if self.final_index.contains_key(&parent) {
                // Bodies leave memory only below the boundary, so a new child of
                // such a block would replace finalized history; the only
                // exception is the boundary block itself when restoring a snapshot.
                let is_base = self.base.as_ref().is_some_and(|(b, _)| *b == parent);
                if !is_base || (self.contains(&self.boundary.id) && self.boundary.height > 0) {
                    return Err(LedgerError::ConflictsWithFinalized);
                }
                let m = self.meta(&parent).expect("final header");
                (m.header.height, m.cumulative_work)
            } else {
                let p = self.entries.get(&parent).ok_or(LedgerError::UnknownParent)?;
                if p.invalid {
                    return Err(LedgerError::InvalidParent);
                }
                (p.block.height(), p.cumulative_work)
            }
        };
        self.check_boundary(&id, &parent, parent_height + 1)?;
        let pow_hash = self.check_header(&block, &parent, parent_height, now)?;
        let rules = self.rules_at(parent_height + 1);
        for st in &block.transfers {
            check_kind(rules, st.transfer.kind)?;
            st.verify()?;
        }

        let mut finality = self.finality_at(&parent).clone();
        for ev in &block.evidence {
            ev.verify(&self.genesis, &self.genesis_id)?;
            self.check_evidence_against(&finality, ev)?;
            finality.slash(ev.validator())?;
        }
        let mut justified = Vec::new();
        let mut finalized = None;
        let interval = self.genesis.finality.checkpoint_interval;
        for sv in &block.votes {
            sv.verify(&self.genesis, &self.genesis_id)?;
            let weight = self.check_vote_on(&parent, &finality, sv)?;
            let progress = finality.count(&sv.vote, weight, &self.validators, interval);
            if progress.newly_justified.is_some() {
                justified.push((sv.vote.source, sv.vote.target));
            }
            if progress.newly_finalized.is_some() {
                finalized = Some((sv.vote.source, sv.vote.target));
            }
        }

        if parent == self.tip_id() {
            self.state_overlay(&block)?;
        }
        let entry = Entry {
            location: None,
            cumulative_work: parent_work + block.header.difficulty as u128,
            generated: self.generated_at(&parent).saturating_add(block.header.reward),
            pow_hash,
            finality: Arc::new(finality),
            block,
            invalid: false,
        };
        Ok(Prepared { id, entry, justified, finalized })
    }

    /// Store a prepared block, then run fork choice and raise the boundary.
    /// A state failure while switching branches marks the branch invalid,
    /// restores the previous chain and is returned; the block stays stored
    /// (as invalid), so replaying the same records reaches the same result.
    pub fn commit(&mut self, p: Prepared) -> Result<AddOutcome, LedgerError> {
        if self.contains(&p.id) {
            return Err(LedgerError::DuplicateBlock);
        }
        if !self.contains(&prev_of(&p.entry.block)) {
            return Err(LedgerError::UnknownParent);
        }
        for sv in &p.entry.block.votes {
            self.link_votes.entry((sv.vote.source, sv.vote.target)).or_default().insert(sv.vote.validator, sv.clone());
        }
        for (source, target) in &p.justified {
            self.justifier.entry(*target).or_insert(*source);
        }
        if let Some((source, target)) = p.finalized {
            self.finalizer.entry(source).or_insert(target);
        }
        let id = p.id;
        self.entries.insert(id, p.entry);

        let tip = self.tip_id();
        let candidate_ok = self.descends_from(&id, &self.boundary);
        let tip_ok = self.descends_from(&tip, &self.boundary);
        let better = rank(self.entries.get(&id), &self.genesis_finality)
            > rank(self.entries.get(&tip), &self.genesis_finality);
        if !((candidate_ok && !tip_ok) || (candidate_ok == tip_ok && better)) {
            return Ok(AddOutcome::SideBranch);
        }
        let outcome = self.reorganize_to(id)?;
        self.raise_boundary_from_chain()?;
        Ok(outcome)
    }

    /// The block's branch must contain the boundary: blocks above it descend
    /// from it, blocks at or below it lie on its ancestry.
    fn check_boundary(&self, id: &BlockId, parent: &BlockId, height: u64) -> Result<(), LedgerError> {
        let b = self.boundary;
        let ok = if height > b.height {
            self.ancestor_at(parent, b.height) == b.id
        } else {
            self.boundary_ancestor(height) == Some(*id)
        };
        if ok { Ok(()) } else { Err(LedgerError::ConflictsWithFinalized) }
    }

    /// Context checks that need only the parent, not account state. Returns
    /// the block's RandomX hash.
    fn check_header(
        &self,
        block: &Block,
        parent: &BlockId,
        parent_height: u64,
        now: Option<u64>,
    ) -> Result<[u8; 32], LedgerError> {
        let h = &block.header;
        let rules = self.rules_at(parent_height + 1);
        check_version(&self.schedule, rules, h.version)?;
        if h.height != parent_height + 1 {
            return Err(LedgerError::BadHeight { expected: parent_height + 1, got: h.height });
        }
        let expected = self.difficulty_after(parent);
        if h.difficulty != expected {
            return Err(LedgerError::BadDifficulty { expected, got: h.difficulty });
        }
        if h.timestamp <= self.median_time_after(parent) {
            return Err(LedgerError::TimestampTooOld);
        }
        if let Some(now) = now
            && h.timestamp > now + FUTURE_TIME_LIMIT_SECS
        {
            return Err(LedgerError::TimestampInFuture);
        }
        let reward = block_reward(self.generated_at(parent), self.genesis.pow.target_block_secs);
        if h.reward != reward {
            return Err(LedgerError::BadReward { expected: reward, got: h.reward });
        }
        check_transfer_limits(&block.transfers, rules)?;
        if block.votes.len() > rules.max_block_votes {
            return Err(LedgerError::TooManyVotes);
        }
        if block.evidence.len() > rules.max_block_evidence {
            return Err(LedgerError::TooManyEvidence);
        }
        if !block.body_matches_header() {
            return Err(LedgerError::BadBodyRoot);
        }
        if !self.genesis.finality.is_checkpoint(h.height) && !h.state_root.is_empty() {
            return Err(LedgerError::BadStateRoot);
        }
        // Last: RandomX in light mode is by far the most expensive check.
        let pow_hash = h.pow_hash(&self.seed_after(parent));
        if !meets_difficulty(&pow_hash, h.difficulty) {
            return Err(LedgerError::InsufficientWork);
        }
        Ok(pow_hash)
    }

    /// Account changes from applying `block` on top of the current tip, in
    /// order: the checkpoint state root check, slashing evidence, the
    /// matured miner payout, then transfers.
    fn state_overlay(&self, block: &Block) -> Result<BTreeMap<Address, Account>, LedgerError> {
        if self.genesis.finality.is_checkpoint(block.height()) && block.header.state_root != self.tip_state_root() {
            return Err(LedgerError::BadStateRoot);
        }
        let mut overlay: BTreeMap<Address, Account> = BTreeMap::new();
        let base = |a: &Address| self.accounts.get(a).copied().unwrap_or_default();
        for ev in &block.evidence {
            let v = ev.validator();
            let acct = overlay.get(&v).copied().unwrap_or_else(|| base(&v));
            // The miner's share is paid at maturity; the rest is burned.
            overlay.insert(v, Account { locked: 0, ..acct });
        }
        let height = block.height();
        if height > COINBASE_MATURITY {
            let (miner, payout) = self.payout_at(height - COINBASE_MATURITY).expect("ancestor on active chain");
            let acct = overlay.get(&miner).copied().unwrap_or_else(|| base(&miner));
            let balance = credit(acct.balance, payout).ok_or(LedgerError::BalanceOverflow)?;
            overlay.insert(miner, Account { balance, ..acct });
        }
        let rules = self.rules_at(height);
        for st in &block.transfers {
            apply_transfer_rules(&self.genesis, rules, &mut overlay, &base, st, SignatureCheck::AlreadyVerified)?;
        }
        Ok(overlay)
    }

    /// Branch from the active chain to `tip`: (fork height, block ids above it in order).
    fn branch_to(&self, tip: BlockId) -> (u64, Vec<BlockId>) {
        let mut branch = Vec::new();
        let mut cur = tip;
        loop {
            if let Some(h) = self.main_height_of(&cur) {
                branch.reverse();
                return (h, branch);
            }
            branch.push(cur);
            cur = prev_of(&self.entries[&cur].block);
        }
    }

    /// Make `tip` the active-chain tip. If a block on its branch fails state
    /// validation, mark it (and the rest of the branch) invalid and restore
    /// the previous active chain.
    fn reorganize_to(&mut self, tip: BlockId) -> Result<AddOutcome, LedgerError> {
        let (fork, branch) = self.branch_to(tip);
        let old_height = self.height();
        let mut undone = Vec::new();
        while self.height() > fork {
            undone.push(self.undo_tip());
        }
        undone.reverse();

        for (i, id) in branch.iter().enumerate() {
            if let Err(e) = self.apply(*id) {
                for bad in &branch[i..] {
                    if let Some(entry) = self.entries.get_mut(bad) {
                        entry.invalid = true;
                    }
                }
                while self.height() > fork {
                    self.undo_tip();
                }
                for b in &undone {
                    self.apply(b.id()).expect("previous active chain re-applies");
                }
                return Err(e);
            }
        }

        if undone.is_empty() {
            Ok(AddOutcome::Extended)
        } else {
            Ok(AddOutcome::Reorganized { depth: old_height - fork, undone })
        }
    }

    /// Apply a stored block on top of the active chain, recording undo data.
    fn apply(&mut self, id: BlockId) -> Result<(), LedgerError> {
        let overlay = self.state_overlay(&self.entries[&id].block)?;
        let undo: Undo = overlay.keys().map(|a| (*a, self.accounts.get(a).copied())).collect();
        self.accounts.extend(overlay);
        self.undo.insert(id, undo);
        self.main.push(id);
        Ok(())
    }

    /// Remove the active-chain tip, restoring the accounts it changed.
    fn undo_tip(&mut self) -> Block {
        let id = self.main.pop().expect("undo above genesis");
        for (addr, prev) in self.undo.remove(&id).expect("active-chain block has undo data") {
            match prev {
                Some(a) => self.accounts.insert(addr, a),
                None => self.accounts.remove(&addr),
            };
        }
        self.entries[&id].block.clone()
    }

    /// Active-chain blocks after the first locator id found on our active
    /// chain, at most `limit`. Locators are tip-first; genesis is always implied.
    pub fn blocks_after_locator(&self, locator: &[BlockId], limit: usize) -> Vec<Block> {
        let start = locator.iter().find_map(|id| self.main_height_of(id)).unwrap_or(0);
        (start + 1..=self.height()).take(limit).filter_map(|h| self.block_at(h).cloned()).collect()
    }

    /// Block locator for sync: recent active-chain ids densely, then
    /// exponentially sparser back to genesis (Bitcoin's scheme).
    pub fn locator(&self) -> Vec<BlockId> {
        let mut out = Vec::new();
        let mut step = 1u64;
        let mut h = self.height();
        while h > 0 {
            out.push(self.id_at(h).expect("active height"));
            if out.len() >= 10 {
                step *= 2;
            }
            h = h.saturating_sub(step);
        }
        out.push(self.genesis_id);
        out
    }
}

/// The quorum links proving `boundary` finalized: the justification chain
/// from genesis up to it, then the link that finalized it. Empty for genesis
/// or when the finalizing link is unknown.
fn cert_chain(
    boundary: Checkpoint,
    justifier: &HashMap<Checkpoint, Checkpoint>,
    finalizer: &HashMap<Checkpoint, Checkpoint>,
    votes: impl Fn(&Checkpoint, &Checkpoint) -> Vec<SignedVote>,
) -> Vec<CertLink> {
    let Some(&next) = finalizer.get(&boundary) else { return Vec::new() };
    let mut links = vec![CertLink { source: boundary, target: next, votes: votes(&boundary, &next) }];
    let mut cur = boundary;
    while cur.height > 0 {
        let Some(&source) = justifier.get(&cur) else { break };
        links.push(CertLink { source, target: cur, votes: votes(&source, &cur) });
        cur = source;
    }
    links.reverse();
    links
}

/// A header version is the one `rules` require; a version newer than the
/// whole schedule means the chain upgraded past this release.
fn check_version(schedule: &Schedule, rules: &Rules, version: u32) -> Result<(), LedgerError> {
    if version == rules.header_version {
        return Ok(());
    }
    let max_known = schedule.max_header_version();
    if version > max_known {
        return Err(LedgerError::UnknownVersion { got: version, max_known });
    }
    Err(LedgerError::BadVersion(version))
}

/// Check that finalized headers 1..=n link from genesis, with consistent
/// cumulative work, issuance, rewards and header versions.
fn check_final_chain(
    genesis: &Genesis,
    schedule: &Schedule,
    genesis_id: BlockId,
    finals: &[FinalHeader],
) -> Result<(), LedgerError> {
    let bad = |m: String| LedgerError::Corrupt { line: 0, msg: format!("finalized headers: {m}") };
    let (mut prev, mut work, mut generated) = (genesis_id, 0u128, genesis.allocated());
    for (i, f) in finals.iter().enumerate() {
        let h = &f.header;
        if h.height != i as u64 + 1 || prev_id(h) != prev {
            return Err(bad(format!("header {} does not link", i + 1)));
        }
        if h.version != schedule.rules_at(h.height).header_version {
            return Err(bad(format!("version at {}", h.height)));
        }
        if h.reward != block_reward(generated, genesis.pow.target_block_secs) {
            return Err(bad(format!("reward at {}", h.height)));
        }
        work += h.difficulty as u128;
        generated = generated.saturating_add(h.reward);
        if f.cumulative_work != work || f.generated != generated {
            return Err(bad(format!("work or issuance at {}", h.height)));
        }
        prev = h.id();
    }
    Ok(())
}

/// A block's parent id.
fn prev_of(b: &Block) -> BlockId {
    prev_id(&b.header)
}

/// A header's parent id.
fn prev_id(h: &BlockHeader) -> BlockId {
    h.prev_id.as_slice().try_into().expect("ids are 64 bytes")
}

/// Mine the next active-chain block over `transfers`, searching nonces until
/// one meets the difficulty. For tests, demos and single-node use; a real
/// miner uses `block::mine` in bounded rounds so it can restart on new tips.
pub fn mine_next(ledger: &Ledger, transfers: Vec<SignedTransfer>, miner: Address, now: u64) -> Result<Block, LedgerError> {
    let mut header = ledger.template(miner, &transfers, &[], &[], now)?;
    let seed = ledger.seed_after(&ledger.tip_id());
    let mut start = 0u64;
    loop {
        if let Some(nonce) = crate::block::mine(&header, &seed, start, 1 << 20) {
            header.nonce = nonce;
            return Ok(Block::new(header, transfers));
        }
        start = start.wrapping_add(1 << 20);
    }
}

#[cfg(test)]
pub(crate) mod test_util {
    use super::*;
    use crate::block::{Allocation, PowParams};
    use crate::finality::FinalityParams;
    use ql_core::{Keypair, Scheme, Transfer};

    pub const CHAIN: &str = "ql-test";
    pub const T0: u64 = 1_700_000_000;

    pub fn kp(byte: u8) -> Keypair {
        Scheme::MlDsa44.keypair_from_seed(vec![byte; 32]).unwrap()
    }

    pub fn addr(byte: u8) -> Address {
        Address::of(&kp(byte))
    }

    /// Low difficulty so tests mine quickly: RandomX in light mode manages
    /// only tens of hashes per second per thread.
    pub fn genesis(allocs: &[(u8, u64)]) -> Genesis {
        Genesis {
            chain_id: CHAIN.into(),
            allowed_schemes: vec![Scheme::MlDsa44],
            pow: PowParams { target_block_secs: 60, initial_difficulty: 2 },
            finality: FinalityParams { checkpoint_interval: 2 },
            timestamp: T0,
            allocations: allocs.iter().map(|(b, a)| Allocation::new(addr(*b), *a)).collect(),
        }
    }

    pub fn signed(from: u8, to: u8, amount: u64, nonce: u64) -> SignedTransfer {
        signed_fee(from, to, amount, 0, nonce)
    }

    pub fn signed_fee(from: u8, to: u8, amount: u64, fee: u64, nonce: u64) -> SignedTransfer {
        let t = Transfer::new(CHAIN, addr(from), addr(to), amount, fee, nonce);
        SignedTransfer::sign(t, &kp(from)).unwrap()
    }

    /// Mine on the current main tip with timestamps one target apart.
    pub fn mine_on(l: &mut Ledger, txs: Vec<SignedTransfer>, miner: u8) -> Block {
        let now = l.ancestry(&l.tip_id(), 1)[0].timestamp + l.genesis.pow.target_block_secs;
        let b = mine_next(l, txs, addr(miner), now).unwrap();
        l.add_block(b.clone(), None).unwrap();
        b
    }

    /// Mine a block on `parent` (any branch; `None` = genesis) without adding it.
    pub fn mine_child(l: &Ledger, parent: Option<&Block>, txs: Vec<SignedTransfer>, miner: u8, ts_offset: u64) -> Block {
        mine_body(l, parent, txs, vec![], vec![], miner, ts_offset)
    }

    /// Mine a block with votes and evidence on `parent` without adding it.
    pub fn mine_body(
        l: &Ledger,
        parent: Option<&Block>,
        transfers: Vec<SignedTransfer>,
        votes: Vec<SignedVote>,
        evidence: Vec<SlashEvidence>,
        miner: u8,
        ts_offset: u64,
    ) -> Block {
        let (pid, ts) = match parent {
            Some(p) => (p.id(), p.header.timestamp),
            None => (l.genesis_id, l.genesis.timestamp),
        };
        let ts = ts + l.genesis.pow.target_block_secs + ts_offset;
        let mut header = l.header_for(&pid, addr(miner), ts, &transfers, &votes, &evidence);
        header.nonce = crate::block::mine(&header, &l.seed_after(&pid), 0, u64::MAX).unwrap();
        Block { header, transfers, votes, evidence }
    }

    /// Genesis with validators: (key byte, amount, voting stake).
    pub fn genesis_with_validators(allocs: &[(u8, u64, u64)]) -> Genesis {
        let mut g = genesis(&[]);
        g.allocations = allocs.iter().map(|&(b, amount, voting)| Allocation { address: addr(b), amount, voting }).collect();
        g
    }

    /// Checkpoint at `height` on the branch ending at `tip`.
    pub fn cp_on(l: &Ledger, tip: &BlockId, height: u64) -> Checkpoint {
        Checkpoint::new(height, l.ancestor_at(tip, height))
    }

    /// Checkpoint at `height` on the active chain.
    pub fn cp(l: &Ledger, height: u64) -> Checkpoint {
        cp_on(l, &l.tip_id(), height)
    }

    pub fn vote(l: &Ledger, validator: u8, source: Checkpoint, target: Checkpoint) -> SignedVote {
        let v = crate::finality::Vote { genesis_id: l.genesis_id(), validator: addr(validator), source, target };
        SignedVote::sign(v, &kp(validator)).unwrap()
    }

    /// Mine a block with `votes` on the active tip and add it.
    pub fn mine_votes(l: &mut Ledger, votes: Vec<SignedVote>, evidence: Vec<SlashEvidence>) -> Block {
        let tip = l.block_at(l.height()).cloned();
        let b = mine_body(l, tip.as_ref(), vec![], votes, evidence, 9, 0);
        l.add_block(b.clone(), None).unwrap();
        b
    }

    /// Mine empty blocks until the active chain reaches `height`.
    pub fn mine_to(l: &mut Ledger, height: u64) {
        while l.height() < height {
            mine_on(l, vec![], 9);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_util::*;
    use super::*;
    use ql_core::{MAX_SUPPLY_UNITS, TransferError};

    fn setup() -> Ledger {
        Ledger::new(genesis(&[(1, 100), (2, 0)])).unwrap()
    }

    #[test]
    fn mined_transfer_moves_balance() {
        let mut l = setup();
        mine_on(&mut l, vec![signed(1, 2, 10, 0)], 9);
        assert_eq!((l.balance(&addr(1)), l.balance(&addr(2))), (90, 10));
        assert_eq!(l.next_nonce(&addr(1)), 1);
        assert_eq!(l.height(), 1);
    }

    #[test]
    fn empty_blocks_are_valid() {
        let mut l = setup();
        mine_on(&mut l, vec![], 9);
        mine_on(&mut l, vec![], 9);
        assert_eq!(l.height(), 2);
    }

    #[test]
    fn coinbase_matures_after_60_blocks() {
        let mut l = setup();
        let first = mine_on(&mut l, vec![], 9);
        for _ in 1..COINBASE_MATURITY {
            mine_on(&mut l, vec![], 8);
        }
        assert_eq!(l.balance(&addr(9)), 0, "not spendable at depth 60");
        assert_eq!(l.immature_rewards()[&addr(9)], first.header.reward);
        mine_on(&mut l, vec![], 8);
        assert_eq!(l.balance(&addr(9)), first.header.reward);
        assert!(!l.immature_rewards().contains_key(&addr(9)));
    }

    #[test]
    fn fees_reach_the_miner_at_maturity_and_create_no_coins() {
        let mut l = Ledger::new(genesis(&[(1, 1_000_000), (2, 0)])).unwrap();
        let supply_holds = |l: &Ledger| {
            let immature: u64 = l.immature_rewards().values().sum();
            assert_eq!(l.total_supply() + immature, l.generated(), "fees move coins, never create them");
        };
        let first = mine_on(&mut l, vec![signed_fee(1, 2, 10, 7, 0)], 9);
        assert_eq!((l.balance(&addr(1)), l.balance(&addr(2))), (1_000_000 - 17, 10));
        assert_eq!(l.immature_rewards()[&addr(9)], first.header.reward + 7);
        supply_holds(&l);
        for _ in 0..COINBASE_MATURITY {
            mine_on(&mut l, vec![], 8);
        }
        assert_eq!(l.balance(&addr(9)), first.header.reward + 7);
        supply_holds(&l);
    }

    #[test]
    fn balance_must_cover_amount_plus_fee() {
        let l = setup();
        let now = l.ancestry(&l.tip_id(), 1)[0].timestamp + 60;
        assert_eq!(
            l.template(addr(9), &[signed_fee(1, 2, 95, 6, 0)], &[], &[], now),
            Err(LedgerError::InsufficientFunds { balance: 100, amount: 101 })
        );
        assert_eq!(
            l.template(addr(9), &[signed_fee(1, 2, 1, u64::MAX, 0)], &[], &[], now),
            Err(LedgerError::BalanceOverflow)
        );
    }

    #[test]
    fn block_transfer_bytes_are_capped() {
        use ql_core::{Scheme, Transfer};
        let slh = Scheme::SlhDsaSha2_128s;
        let k = slh.keypair_from_seed(vec![1; slh.seed_len()]).unwrap();
        let st = SignedTransfer::sign(Transfer::new(CHAIN, Address::of(&k), addr(2), 1, 0, 0), &k).unwrap();
        let r = &Rules::V1;
        let fits = r.max_block_transfer_bytes / st.wire_size();
        assert!(fits < r.max_block_transfers, "bytes bind before the count for SLH-DSA");
        assert_eq!(check_transfer_limits(&vec![st.clone(); fits], r), Ok(()));
        assert_eq!(check_transfer_limits(&vec![st; fits + 1], r), Err(LedgerError::TooManyTransferBytes));
        assert_eq!(check_transfer_limits(&vec![signed(1, 2, 1, 0); r.max_block_transfers + 1], r), Err(LedgerError::TooManyTransfers));
    }

    #[test]
    fn header_rules_enforced() {
        let mut l = setup();
        let g = Block::new(l.template(addr(9), &[], &[], &[], T0 + 60).unwrap(), vec![]);
        let seed = l.seed_after(&l.genesis_id());
        let mined = |mut b: Block| {
            b.header.nonce = crate::block::mine(&b.header, &seed, 0, u64::MAX).unwrap();
            b
        };
        let good = mined(g.clone());

        let mut b = g.clone();
        b.header.difficulty += 1;
        assert!(matches!(l.add_block(mined(b), None), Err(LedgerError::BadDifficulty { .. })));
        let mut b = g.clone();
        b.header.reward += 1;
        assert!(matches!(l.add_block(mined(b), None), Err(LedgerError::BadReward { .. })));
        let mut b = g.clone();
        b.header.timestamp = T0;
        assert_eq!(l.add_block(mined(b), None), Err(LedgerError::TimestampTooOld));
        let mut b = g.clone();
        b.header.timestamp = T0 + 10_000;
        assert_eq!(l.add_block(mined(b), Some(T0)), Err(LedgerError::TimestampInFuture));
        let mut b = g.clone();
        b.header.height = 5;
        assert!(matches!(l.add_block(mined(b), None), Err(LedgerError::BadHeight { .. })));
        let mut b = g.clone();
        b.header.prev_id = vec![3; 64];
        assert_eq!(l.add_block(mined(b), None), Err(LedgerError::UnknownParent));
        let mut b = good.clone();
        b.transfers.push(signed(1, 2, 1, 0));
        assert_eq!(l.add_block(b, None), Err(LedgerError::BadBodyRoot));

        // Find a nonce that fails the difficulty check.
        let mut weak = good.clone();
        while weak.header.meets_difficulty(&seed) {
            weak.header.nonce += 1;
        }
        assert_eq!(l.add_block(weak, None), Err(LedgerError::InsufficientWork));

        assert_eq!(l.add_block(good.clone(), None), Ok(AddOutcome::Extended));
        assert_eq!(l.add_block(good, None), Err(LedgerError::DuplicateBlock));
    }

    #[test]
    fn transfer_rules_enforced_in_blocks() {
        let l = setup();
        let mut bad_sig = signed(1, 2, 10, 0);
        bad_sig.transfer.amount = 50;
        assert_eq!(l.check_transfer(&bad_sig), Err(LedgerError::Transfer(TransferError::BadSignature)));
        assert_eq!(
            l.check_transfer(&signed(1, 2, 101, 0)),
            Err(LedgerError::InsufficientFunds { balance: 100, amount: 101 })
        );
        assert_eq!(l.check_transfer(&signed(1, 2, 1, 5)), Err(LedgerError::BadNonce { expected: 0, got: 5 }));
        assert!(l.template(addr(9), &[signed(1, 2, 60, 0), signed(1, 2, 60, 1)], &[], &[], T0 + 60).is_err());
    }

    #[test]
    fn heavier_branch_wins_and_state_follows() {
        let mut l = setup();
        let a1 = mine_on(&mut l, vec![signed(1, 2, 10, 0)], 9);
        let a2 = mine_on(&mut l, vec![], 9);
        assert_eq!(l.balance(&addr(2)), 10);

        // A competing branch from genesis that spends alice's nonce 0 differently.
        let b1 = mine_child(&l, None, vec![signed(1, 3, 40, 0)], 7, 0);
        assert_eq!(l.add_block(b1.clone(), None), Ok(AddOutcome::SideBranch));
        let b2 = mine_child(&l, Some(&b1), vec![], 7, 0);
        // Equal work: the first-seen branch stays.
        assert_eq!(l.add_block(b2.clone(), None), Ok(AddOutcome::SideBranch));
        assert_eq!(l.tip_id(), a2.id());
        let b3 = mine_child(&l, Some(&b2), vec![], 7, 0);
        match l.add_block(b3.clone(), None).unwrap() {
            AddOutcome::Reorganized { undone, depth } => {
                assert_eq!(depth, 2);
                assert_eq!(undone.iter().map(Block::id).collect::<Vec<_>>(), vec![a1.id(), a2.id()]);
            }
            other => panic!("expected reorg, got {other:?}"),
        }
        assert_eq!(l.tip_id(), b3.id());
        assert_eq!((l.balance(&addr(1)), l.balance(&addr(2)), l.balance(&addr(3))), (60, 0, 40));
        assert_eq!(l.stored_blocks(), 5);

        // And back again when the first branch overtakes.
        let a3 = mine_child(&l, Some(&a2), vec![], 9, 0);
        l.add_block(a3.clone(), None).unwrap();
        let a4 = mine_child(&l, Some(&a3), vec![], 9, 0);
        assert!(matches!(l.add_block(a4.clone(), None), Ok(AddOutcome::Reorganized { depth: 3, .. })));
        assert_eq!((l.balance(&addr(1)), l.balance(&addr(2)), l.balance(&addr(3))), (90, 10, 0));
    }

    #[test]
    fn invalid_heavier_branch_is_rejected_and_old_chain_restored() {
        let mut l = setup();
        let a1 = mine_on(&mut l, vec![signed(1, 2, 10, 0)], 9);
        // Side branch from genesis: b1 is fine, b2 spends more than alice has.
        let b1 = mine_child(&l, None, vec![], 7, 0);
        assert_eq!(l.add_block(b1.clone(), None), Ok(AddOutcome::SideBranch));
        let b2 = mine_child(&l, Some(&b1), vec![signed(1, 2, 500, 0)], 7, 0);
        assert!(matches!(l.add_block(b2.clone(), None), Err(LedgerError::InsufficientFunds { .. })));
        assert_eq!(l.tip_id(), a1.id(), "old main chain restored");
        assert_eq!((l.balance(&addr(1)), l.balance(&addr(2))), (90, 10));
        let child_of_bad = mine_child(&l, Some(&b2), vec![], 7, 0);
        assert_eq!(l.add_block(child_of_bad, None), Err(LedgerError::InvalidParent));
    }

    #[test]
    fn difficulty_adjusts_to_block_times() {
        let mut l = setup();
        // Blocks every 20s against a 60s target: difficulty must rise.
        let mut parent: Option<Block> = None;
        for _ in 0..20 {
            let b = match &parent {
                None => mine_on(&mut l, vec![], 9),
                Some(p) => {
                    let mut c = mine_child(&l, Some(p), vec![], 9, 0);
                    c.header.timestamp = p.header.timestamp + 20;
                    c.header.difficulty = l.difficulty_after(&p.id());
                    c.header.nonce = crate::block::mine(&c.header, &l.seed_after(&p.id()), 0, u64::MAX).unwrap();
                    l.add_block(c.clone(), None).unwrap();
                    c
                }
            };
            parent = Some(b);
        }
        assert!(l.difficulty_after(&l.tip_id()) > l.genesis().pow.initial_difficulty * 2);
    }

    #[test]
    fn locator_and_blocks_after() {
        let mut l = setup();
        let blocks: Vec<Block> = (0..30).map(|_| mine_on(&mut l, vec![], 9)).collect();
        let loc = l.locator();
        assert_eq!(loc[0], l.tip_id());
        assert_eq!(*loc.last().unwrap(), l.genesis_id());
        assert!(loc.len() < 30, "locator is sparse");
        let after = l.blocks_after_locator(&[blocks[9].id()], 5);
        assert_eq!(after.iter().map(Block::height).collect::<Vec<_>>(), vec![11, 12, 13, 14, 15]);
        assert_eq!(l.blocks_after_locator(&[[0; 64]], 2).len(), 2, "unknown locator starts at genesis");
    }

    #[test]
    fn genesis_rules() {
        assert_eq!(Ledger::new(genesis(&[(1, MAX_SUPPLY_UNITS), (2, 1)])).unwrap_err(), LedgerError::SupplyCapExceeded);
        assert!(matches!(Ledger::new(genesis(&[(1, 1), (1, 1)])), Err(LedgerError::DuplicateAllocation(_))));
        let mut g = genesis(&[]);
        g.pow.initial_difficulty = 0;
        assert_eq!(Ledger::new(g).unwrap_err(), LedgerError::BadPowParams);
        let mut g = genesis(&[]);
        g.allowed_schemes.clear();
        assert_eq!(Ledger::new(g).unwrap_err(), LedgerError::NoAllowedSchemes);
        let a = genesis(&[(1, 5)]);
        let mut b = a.clone();
        b.pow.target_block_secs += 1;
        assert_ne!(a.id(), b.id(), "genesis id commits to pow params");
    }

    #[test]
    fn early_blocks_are_keyed_by_genesis_and_hash_is_stored() {
        let mut l = setup();
        let g = l.genesis_id();
        assert_eq!(l.seed_block_after(&g), (0, g));
        let b = mine_on(&mut l, vec![], 9);
        assert_eq!(l.seed_after(&b.id()), crate::pow::seed_key(&g));
        let seed = l.seed_after(&g);
        assert_eq!(l.pow_hash_of(&b.id()), Some(b.header.pow_hash(&seed)));
        assert_eq!(l.pow_hash_of(&[1; 64]), None);
    }

    #[test]
    fn proof_of_work_under_the_wrong_seed_is_rejected() {
        let mut l = setup();
        let right = l.seed_after(&l.genesis_id());
        let wrong: Seed = [0xab; 32];
        let mut b = Block::new(l.template(addr(9), &[], &[], &[], T0 + 60).unwrap(), vec![]);
        // A nonce that is valid under the wrong key but not the right one.
        while !b.header.meets_difficulty(&wrong) || b.header.meets_difficulty(&right) {
            b.header.nonce += 1;
        }
        assert_eq!(l.add_block(b, None), Err(LedgerError::InsufficientWork));
    }

    #[test]
    fn ancestors_follow_the_branch() {
        let mut l = setup();
        let main: Vec<Block> = (0..4).map(|_| mine_on(&mut l, vec![], 9)).collect();
        let s3 = mine_child(&l, Some(&main[1]), vec![], 7, 1);
        l.add_block(s3.clone(), None).unwrap();
        let s4 = mine_child(&l, Some(&s3), vec![], 7, 1);
        assert_eq!(l.add_block(s4.clone(), None), Ok(AddOutcome::SideBranch));
        assert_eq!(l.ancestor_at(&s4.id(), 4), s4.id());
        assert_eq!(l.ancestor_at(&s4.id(), 3), s3.id());
        assert_eq!(l.ancestor_at(&s4.id(), 2), main[1].id(), "shared history comes from the main chain");
        assert_eq!(l.ancestor_at(&s4.id(), 0), l.genesis_id());
        assert_eq!(l.ancestor_at(&main[3].id(), 1), main[0].id());
    }

    #[test]
    fn rewards_follow_emission() {
        let mut l = setup();
        let b = mine_on(&mut l, vec![], 9);
        assert_eq!(b.header.reward, block_reward(100, 60));
        assert_eq!(l.generated(), 100 + b.header.reward);
    }
}

#[cfg(test)]
mod finality_tests {
    use super::test_util::*;
    use super::*;
    use crate::block::Allocation;
    use ql_core::{Transfer, TxKind};

    /// One validator (key 1) with all the voting weight.
    fn solo() -> Ledger {
        Ledger::new(genesis_with_validators(&[(1, 100, 100), (2, 50, 0)])).unwrap()
    }

    /// Finalize checkpoint 2 with validator 1: genesis -> 2 (block 3), 2 -> 4 (block 5).
    fn finalize_two(l: &mut Ledger) {
        mine_to(l, 2);
        let g = cp(l, 0);
        let c2 = cp(l, 2);
        let v = vote(l, 1, g, c2);
        mine_votes(l, vec![v], vec![]);
        mine_to(l, 4);
        let c4 = cp(l, 4);
        let v = vote(l, 1, c2, c4);
        mine_votes(l, vec![v], vec![]);
    }

    #[test]
    fn genesis_splits_voting_stake_from_spendable() {
        let l = Ledger::new(genesis_with_validators(&[(1, 100, 30), (2, 10, 0)])).unwrap();
        assert_eq!(l.account(&addr(1)), Account { balance: 70, next_nonce: 0, locked: 30 });
        assert_eq!(l.validators().weight(&addr(1)), 30);
        assert_eq!(l.validators().total(), 30);
        assert_eq!(l.total_supply(), 110);
        assert_eq!(l.genesis().allocated(), 110);

        let bad = genesis_with_validators(&[(1, 10, 11)]);
        assert_eq!(Ledger::new(bad).unwrap_err(), LedgerError::BadVotingStake);
        let a = genesis_with_validators(&[(1, 100, 30)]);
        let mut b = a.clone();
        b.allocations[0].voting = 31;
        assert_ne!(a.id(), b.id(), "genesis id commits to voting stake");
        let mut c = a.clone();
        c.finality.checkpoint_interval = 3;
        assert_ne!(a.id(), c.id(), "and to the checkpoint interval");
        let mut many = genesis(&[]);
        many.allocations = (0..=crate::finality::MAX_VALIDATORS as u32)
            .map(|i| {
                let mut a = [0u8; 32];
                a[..4].copy_from_slice(&i.to_be_bytes());
                Allocation { address: Address(a), amount: 1, voting: 1 }
            })
            .collect();
        assert_eq!(Ledger::new(many).unwrap_err(), LedgerError::TooManyValidators);
        let mut zero = genesis(&[]);
        zero.finality.checkpoint_interval = 0;
        assert_eq!(Ledger::new(zero).unwrap_err(), LedgerError::BadFinalityParams);
    }

    #[test]
    fn bond_and_unbond_are_refused() {
        let mut l = solo();
        let bond = SignedTransfer::sign(Transfer::staking(TxKind::Bond, CHAIN, addr(2), 5, 0, 0), &kp(2)).unwrap();
        assert_eq!(l.check_transfer(&bond), Err(LedgerError::StakingDisabled));
        let b = mine_child(&l, None, vec![bond], 9, 0);
        assert_eq!(l.add_block(b, None), Err(LedgerError::StakingDisabled));
    }

    #[test]
    fn quorum_link_justifies_and_successor_link_finalizes() {
        let mut l = solo();
        mine_to(&mut l, 2);
        let (g, c2) = (cp(&l, 0), cp(&l, 2));
        let v = vote(&l, 1, g, c2);
        mine_votes(&mut l, vec![v], vec![]);
        assert_eq!((l.finality().justified, l.finality().finalized), (c2, g), "genesis -> 2 justifies 2");
        mine_to(&mut l, 4);
        let c4 = cp(&l, 4);
        let v = vote(&l, 1, c2, c4);
        mine_votes(&mut l, vec![v], vec![]);
        assert_eq!((l.finality().justified, l.finality().finalized), (c4, c2), "2 -> 4 finalizes 2");
        assert_eq!(l.boundary(), c2);
        assert!(l.is_final(1) && l.is_final(2) && !l.is_final(3));
    }

    #[test]
    fn exact_quorum_counts_and_just_below_does_not() {
        let mut l = Ledger::new(genesis_with_validators(&[(1, 1, 1), (2, 1, 1), (3, 1, 1)])).unwrap();
        mine_to(&mut l, 2);
        let (g, c2) = (cp(&l, 0), cp(&l, 2));
        let v = vote(&l, 1, g, c2);
        mine_votes(&mut l, vec![v], vec![]);
        assert_eq!(l.finality().justified, g, "1 of 3 is below two thirds");
        assert_eq!(l.finality().tally(&g, &c2).unwrap().weight, 1);
        let v = vote(&l, 2, g, c2);
        mine_votes(&mut l, vec![v], vec![]);
        assert_eq!(l.finality().justified, c2, "2 of 3 is exactly two thirds");
        assert!(crate::finality::is_quorum(2, 3) && !crate::finality::is_quorum(1, 3) && !crate::finality::is_quorum(0, 0));
    }

    #[test]
    fn duplicate_votes_wrong_genesis_and_bad_links_are_rejected() {
        let mut l = Ledger::new(genesis_with_validators(&[(1, 1, 1), (2, 1, 1), (3, 1, 1)])).unwrap();
        mine_to(&mut l, 2);
        let (g, c2) = (cp(&l, 0), cp(&l, 2));
        let v = vote(&l, 1, g, c2);
        let tip = l.block_at(2).cloned();
        let twice = mine_body(&l, tip.as_ref(), vec![], vec![v.clone(), v.clone()], vec![], 9, 0);
        assert_eq!(l.add_block(twice, None), Err(LedgerError::Finality(FinalityError::AlreadyCounted)));
        mine_votes(&mut l, vec![v.clone()], vec![]);
        let tip = l.block_at(3).cloned();
        let again = mine_body(&l, tip.as_ref(), vec![], vec![v], vec![], 9, 0);
        assert_eq!(l.add_block(again, None), Err(LedgerError::Finality(FinalityError::AlreadyCounted)));

        let mut other = crate::finality::Vote { genesis_id: [7; 64], validator: addr(2), source: g, target: c2 };
        let wrong = SignedVote::sign(other.clone(), &kp(2)).unwrap();
        assert_eq!(l.check_vote(&wrong), Err(FinalityError::WrongGenesis));
        other.genesis_id = l.genesis_id();
        other.target = Checkpoint::new(3, cp(&l, 3).id);
        assert_eq!(l.check_vote(&SignedVote::sign(other.clone(), &kp(2)).unwrap()), Err(FinalityError::BadLink));
        other.target = Checkpoint::new(2, [5; 64]);
        assert_eq!(l.check_vote(&SignedVote::sign(other.clone(), &kp(2)).unwrap()), Err(FinalityError::NotOnBranch));
        let mut forged = vote(&l, 2, g, c2);
        forged.vote.validator = addr(3);
        assert!(matches!(l.check_vote(&forged), Err(FinalityError::Signature(_))));
        assert_eq!(l.check_vote(&vote(&l, 4, g, c2)), Err(FinalityError::NotValidator));
        mine_to(&mut l, 4);
        assert_eq!(l.check_vote(&vote(&l, 2, c2, cp(&l, 4))), Err(FinalityError::SourceNotJustified));
    }

    #[test]
    fn zero_voting_stake_leaves_finality_at_genesis() {
        let mut l = Ledger::new(genesis(&[(1, 100)])).unwrap();
        mine_to(&mut l, 4);
        assert_eq!(l.check_vote(&vote(&l, 1, cp(&l, 0), cp(&l, 2))), Err(FinalityError::NotValidator));
        assert_eq!(l.finality().finalized.height, 0);
        assert_eq!(l.boundary().height, 0);
    }

    #[test]
    fn skip_link_justifies_and_finality_follows_from_its_target() {
        let mut l = solo();
        mine_to(&mut l, 4);
        let (g, c4) = (cp(&l, 0), cp(&l, 4));
        let v = vote(&l, 1, g, c4);
        mine_votes(&mut l, vec![v], vec![]);
        assert_eq!((l.finality().justified, l.finality().finalized), (c4, g), "a skip link justifies only");
        mine_to(&mut l, 6);
        let c6 = cp(&l, 6);
        let v = vote(&l, 1, c4, c6);
        mine_votes(&mut l, vec![v], vec![]);
        assert_eq!((l.finality().justified, l.finality().finalized), (c6, c4));
    }

    /// Double-vote evidence by validator 1: checkpoint 2 on the active chain
    /// and a competing block 2 on a side branch (never stored here).
    fn double_vote_evidence(l: &mut Ledger) -> SlashEvidence {
        mine_to(l, 4);
        let (g, c2) = (cp(l, 0), cp(l, 2));
        let side = mine_child(l, l.block_at(1), vec![], 7, 5);
        SlashEvidence::new(vote(l, 1, g, c2), vote(l, 1, g, Checkpoint::new(2, side.id()))).expect("votes conflict")
    }

    #[test]
    fn double_vote_evidence_slashes_and_pays_the_miner_an_eighth_at_maturity() {
        let mut l = Ledger::new(genesis_with_validators(&[(1, 100, 80), (2, 40, 40)])).unwrap();
        let ev = double_vote_evidence(&mut l);
        assert!(ev.first.vote.is_double_with(&ev.second.vote));
        let supply = l.total_supply();
        let immature = l.immature_rewards().get(&addr(9)).copied().unwrap_or(0);
        let b = mine_votes(&mut l, vec![], vec![ev.clone()]);
        assert_eq!(l.account(&addr(1)).locked, 0);
        assert_eq!(l.account(&addr(1)).balance, 20, "spendable coins are not slashed");
        assert!(l.finality().is_slashed(&addr(1)));
        let paid = l.immature_rewards()[&addr(9)] - immature - b.header.reward;
        assert_eq!(paid, 10, "one eighth of 80");
        assert_eq!(supply - l.total_supply(), 80, "locked stake leaves circulation; 10 returns at maturity");
        // The same misconduct cannot be punished twice.
        let tip = l.block_at(l.height()).cloned();
        let again = mine_body(&l, tip.as_ref(), vec![], vec![], vec![ev.clone()], 9, 0);
        assert_eq!(l.add_block(again, None), Err(LedgerError::Finality(FinalityError::AlreadySlashed)));
        assert_eq!(l.check_evidence(&ev), Err(FinalityError::AlreadySlashed));
    }

    #[test]
    fn surround_vote_evidence_is_valid_and_non_conflicting_pairs_are_not() {
        let mut l = solo();
        mine_to(&mut l, 6);
        let (g, c2, c4, c6) = (cp(&l, 0), cp(&l, 2), cp(&l, 4), cp(&l, 6));
        let outer = vote(&l, 1, g, c6);
        let inner = vote(&l, 1, c2, c4);
        assert!(outer.vote.surrounds(&inner.vote));
        let ev = SlashEvidence::new(inner.clone(), outer.clone()).unwrap();
        assert_eq!(l.check_evidence(&ev), Ok(()));
        // Consecutive votes do not conflict.
        assert!(SlashEvidence::new(vote(&l, 1, g, c2), vote(&l, 1, c2, c4)).is_none());
        // Same pair, reversed order: rejected so each misconduct has one encoding.
        let reversed = SlashEvidence { first: ev.second.clone(), second: ev.first.clone() };
        assert_eq!(reversed.verify(l.genesis(), &l.genesis_id()), Err(FinalityError::NotConflicting));
    }

    #[test]
    fn evidence_stops_new_votes_but_keeps_earlier_justification() {
        let mut l = Ledger::new(genesis_with_validators(&[(1, 100, 100), (2, 1, 1)])).unwrap();
        mine_to(&mut l, 2);
        let (g, c2) = (cp(&l, 0), cp(&l, 2));
        let v = vote(&l, 1, g, c2);
        mine_votes(&mut l, vec![v], vec![]);
        assert_eq!(l.finality().justified, c2);
        mine_to(&mut l, 4);
        let c4 = cp(&l, 4);
        let side = mine_child(&l, l.block_at(1), vec![], 7, 5);
        let ev = SlashEvidence::new(vote(&l, 1, g, c2), vote(&l, 1, g, Checkpoint::new(2, side.id()))).unwrap();
        let tip = l.block_at(4).cloned();
        let both = mine_body(&l, tip.as_ref(), vec![], vec![vote(&l, 1, c2, c4)], vec![ev.clone()], 9, 0);
        assert_eq!(l.add_block(both, None), Err(LedgerError::Finality(FinalityError::Slashed)));
        mine_votes(&mut l, vec![], vec![ev]);
        assert_eq!(l.finality().justified, c2, "earlier justification stays");
        assert_eq!(l.check_vote(&vote(&l, 1, c2, c4)), Err(FinalityError::Slashed));
    }

    #[test]
    fn evidence_from_a_competing_branch_is_accepted() {
        let mut l = solo();
        let ev = double_vote_evidence(&mut l);
        // One of the two votes names a block this ledger never stored.
        assert!(!l.contains(&ev.first.vote.target.id) || !l.contains(&ev.second.vote.target.id));
        mine_votes(&mut l, vec![], vec![ev]);
        assert!(l.finality().is_slashed(&addr(1)));
    }

    #[test]
    fn better_justified_branch_beats_a_heavier_one() {
        let mut l = solo();
        mine_to(&mut l, 2);
        let (g, c2) = (cp(&l, 0), cp(&l, 2));
        // Heavier branch from block 2 without votes...
        let mut heavy = Vec::new();
        let mut parent = l.block_at(2).cloned();
        for _ in 0..3 {
            let b = mine_child(&l, parent.as_ref(), vec![], 7, 0);
            l.add_block(b.clone(), None).unwrap();
            parent = Some(b.clone());
            heavy.push(b);
        }
        assert_eq!(l.tip_id(), heavy[2].id());
        // ...loses to a single lighter block that justifies checkpoint 2.
        let light = mine_body(&l, l.block_at(2), vec![], vec![vote(&l, 1, g, c2)], vec![], 9, 3);
        assert!(matches!(l.add_block(light.clone(), None), Ok(AddOutcome::Reorganized { depth: 3, .. })));
        assert_eq!(l.tip_id(), light.id());
        assert!(l.cumulative_work() < l.entries[&heavy[2].id()].cumulative_work);
        // More work on the unjustified branch does not win it back.
        let more = mine_child(&l, Some(&heavy[2]), vec![], 7, 0);
        assert_eq!(l.add_block(more, None), Ok(AddOutcome::SideBranch));
    }

    /// Chain finalizing checkpoint 2, then a better-justified side branch
    /// from block 4 whose own votes never finalize 2.
    fn finalize_then_reorg(l: &mut Ledger) -> Vec<Block> {
        finalize_two(l);
        let c2 = cp(l, 2);
        let mut side = Vec::new();
        let mut parent = l.block_at(4).cloned();
        for i in 0..3 {
            let votes = if i == 2 { vec![vote(l, 1, c2, cp_on(l, &parent.as_ref().unwrap().id(), 6))] } else { vec![] };
            let b = mine_body(l, parent.as_ref(), vec![], votes, vec![], 7, 1);
            let _ = l.add_block(b.clone(), None);
            parent = Some(b.clone());
            side.push(b);
        }
        side
    }

    #[test]
    fn finalized_boundary_never_drops_and_blocks_crossing_it_are_refused() {
        let mut l = solo();
        let side = finalize_then_reorg(&mut l);
        let c2 = l.boundary();
        assert_eq!(c2.height, 2);
        assert_eq!(l.tip_id(), side[2].id(), "the better-justified side branch is active");
        assert_eq!(l.finality().finalized.height, 0, "its own votes finalize nothing");
        assert_eq!(l.boundary(), c2, "but the boundary stays");
        let cross = mine_child(&l, l.block_at(1), vec![], 3, 9);
        assert_eq!(l.add_block(cross, None), Err(LedgerError::ConflictsWithFinalized));
    }

    #[test]
    fn boundary_and_refusal_survive_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");
        let mut store = crate::store::LedgerStore::create(&path, genesis_with_validators(&[(1, 100, 100)])).unwrap();
        let mut l = store.ledger().clone();
        finalize_then_reorg(&mut l);
        // Replay the same acceptance order through the store.
        for b in stored_order(&l) {
            let _ = store.add_block(b, None);
        }
        let boundary = store.ledger().boundary();
        assert_eq!(boundary.height, 2);
        drop(store);
        let mut reopened = crate::store::LedgerStore::open(&path).unwrap();
        assert_eq!(reopened.ledger().boundary(), boundary);
        assert_eq!(reopened.ledger().tip_id(), l.tip_id());
        let cross = mine_child(reopened.ledger(), reopened.ledger().block_at(1), vec![], 3, 9);
        assert_eq!(reopened.add_block(cross, None), Err(LedgerError::ConflictsWithFinalized));
    }

    /// Blocks in an order that replays: by height, active-chain blocks first.
    fn stored_order(l: &Ledger) -> Vec<Block> {
        let mut all: Vec<Block> = l.entries.values().map(|e| e.block.clone()).collect();
        all.sort_by_key(|b| (b.height(), l.main_height_of(&b.id()).is_none()));
        all
    }

    #[test]
    fn certificate_lets_a_late_joiner_recover_the_boundary() {
        let mut l = solo();
        finalize_then_reorg(&mut l);
        let cert = l.certificate();
        assert_eq!(cert.finalized(l.genesis_id()), l.boundary());
        assert_eq!(cert.verify(l.genesis(), l.genesis_id(), l.validators()), Ok(l.boundary()));

        // A fresh node syncs only the active chain: the vote finalizing 2 was orphaned.
        let mut late = Ledger::new(l.genesis().clone()).unwrap();
        for b in l.blocks() {
            late.add_block(b.clone(), None).unwrap();
        }
        assert_eq!(late.boundary().height, 0);
        assert_eq!(late.apply_certificate(cert.clone()), Ok(true));
        assert_eq!(late.boundary(), l.boundary());
        assert_eq!(late.apply_certificate(cert.clone()), Ok(false), "idempotent");
        let cross = mine_child(&late, late.block_at(1), vec![], 3, 9);
        assert_eq!(late.add_block(cross, None), Err(LedgerError::ConflictsWithFinalized));
        // And a node that has nothing yet still refuses a crossing branch.
        let mut empty = Ledger::new(l.genesis().clone()).unwrap();
        empty.apply_certificate(cert.clone()).unwrap();
        let wrong = mine_child(&empty, None, vec![], 3, 9);
        assert_eq!(empty.add_block(wrong, None), Err(LedgerError::ConflictsWithFinalized));
        empty.add_block(l.block_at(1).unwrap().clone(), None).unwrap();

        // Tampering breaks verification.
        let mut bad = cert.clone();
        bad.links.last_mut().unwrap().votes.clear();
        assert!(bad.verify(l.genesis(), l.genesis_id(), l.validators()).is_err());
        let mut bad = cert;
        bad.headers.pop();
        assert!(bad.verify(l.genesis(), l.genesis_id(), l.validators()).is_err());
    }

    #[test]
    fn conflicting_finality_halts_the_ledger() {
        // Validator 1 equivocates across two forks, finalizing 2 on each.
        let g = genesis_with_validators(&[(1, 100, 100)]);
        let mut x = Ledger::new(g.clone()).unwrap();
        finalize_two(&mut x);
        let mut y = Ledger::new(g).unwrap();
        let first = mine_child(&y, None, vec![], 7, 11);
        y.add_block(first, None).unwrap();
        finalize_two(&mut y);
        assert_ne!(x.boundary(), y.boundary());
        let err = x.apply_certificate(y.certificate()).unwrap_err();
        assert!(matches!(err, LedgerError::FinalityConflict(_)));
        assert!(x.halted().is_some());
        let next = mine_child(&x, x.block_at(x.height()), vec![], 9, 0);
        assert!(matches!(x.add_block(next, None), Err(LedgerError::Halted(_))));
    }

    #[test]
    fn certificate_is_saved_and_reloaded_by_the_store() {
        let mut l = solo();
        finalize_then_reorg(&mut l);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");
        let mut store = crate::store::LedgerStore::create(&path, l.genesis().clone()).unwrap();
        for b in l.blocks() {
            store.add_block(b.clone(), None).unwrap();
        }
        assert!(store.apply_certificate(l.certificate()).unwrap());
        drop(store);
        let reopened = crate::store::LedgerStore::open(&path).unwrap();
        assert_eq!(reopened.ledger().boundary(), l.boundary());
    }
}

#[cfg(test)]
mod state_root_tests {
    use super::test_util::*;
    use super::*;

    /// Re-mine `b` after `edit` changes its header.
    fn remine(l: &Ledger, mut b: Block, edit: impl FnOnce(&mut BlockHeader)) -> Block {
        edit(&mut b.header);
        let parent = prev_of(&b);
        b.header.nonce = crate::block::mine(&b.header, &l.seed_after(&parent), 0, u64::MAX).unwrap();
        b
    }

    #[test]
    fn checkpoint_headers_commit_to_the_state_they_build_on() {
        let mut l = Ledger::new(genesis(&[(1, 100)])).unwrap();
        mine_on(&mut l, vec![signed(1, 2, 10, 0)], 9);
        let root = l.tip_state_root();
        let c2 = mine_on(&mut l, vec![], 9);
        assert_eq!(c2.header.state_root, root, "checkpoint 2 commits to the state after block 1");
        assert!(l.block_at(1).unwrap().header.state_root.is_empty(), "non-checkpoints carry none");
    }

    #[test]
    fn wrong_state_root_is_rejected_when_extending_the_tip() {
        let mut l = Ledger::new(genesis(&[(1, 100)])).unwrap();
        mine_on(&mut l, vec![], 9);
        let good = mine_child(&l, l.block_at(1), vec![], 9, 0);
        let bad = remine(&l, good.clone(), |h| h.state_root = vec![7; 64]);
        assert_eq!(l.add_block(bad, None), Err(LedgerError::BadStateRoot));
        let stray = remine(&l, mine_child(&l, None, vec![], 3, 4), |h| h.state_root = vec![7; 64]);
        assert_eq!(l.add_block(stray, None), Err(LedgerError::BadStateRoot), "height 1 is not a checkpoint");
        assert_eq!(l.add_block(good, None), Ok(AddOutcome::Extended));
    }

    #[test]
    fn wrong_state_root_on_a_side_branch_fails_when_the_branch_is_applied() {
        let mut l = Ledger::new(genesis(&[(1, 100)])).unwrap();
        mine_on(&mut l, vec![], 9);
        mine_on(&mut l, vec![], 9);
        let tip = l.tip_id();
        // A competing branch from genesis whose checkpoint 2 lies about the state.
        let s1 = mine_child(&l, None, vec![], 7, 3);
        l.add_block(s1.clone(), None).unwrap();
        let s2 = remine(&l, mine_child(&l, Some(&s1), vec![], 7, 0), |h| h.state_root = vec![7; 64]);
        assert_eq!(l.add_block(s2.clone(), None), Ok(AddOutcome::SideBranch), "equal work: not applied yet");
        // Extend the lying branch until it outweighs the active chain.
        let mut parent = s2;
        let outcome = loop {
            let next = mine_child(&l, Some(&parent), vec![], 7, 0);
            match l.add_block(next.clone(), None) {
                Ok(AddOutcome::SideBranch) => parent = next,
                other => break other,
            }
        };
        assert_eq!(outcome, Err(LedgerError::BadStateRoot), "fails when the branch is applied");
        assert_eq!(l.tip_id(), tip, "previous chain restored");
    }
}

#[cfg(test)]
mod upgrade_tests {
    use super::test_util::*;
    use super::*;
    use crate::rules::test_util::upgrade_at;

    /// Re-mine `b` after its header was edited, so only the edit is wrong.
    fn remined(l: &Ledger, mut b: Block) -> Block {
        b.header.nonce = crate::block::mine(&b.header, &l.seed_after(&prev_of(&b)), 0, u64::MAX).unwrap();
        b
    }

    fn with_version(l: &Ledger, b: &Block, version: u32) -> Block {
        let mut b = b.clone();
        b.header.version = version;
        remined(l, b)
    }

    #[test]
    fn each_block_carries_the_version_of_its_height() {
        let mut l = Ledger::with_schedule(genesis(&[]), upgrade_at(3, 1)).unwrap();
        mine_to(&mut l, 2);
        assert_eq!(l.header_at(2).unwrap().version, 4);
        let tip = l.block_at(2).cloned();
        let v5 = mine_child(&l, tip.as_ref(), vec![], 9, 0);
        assert_eq!(v5.header.version, 5, "templates use the rules at their height");
        let v4 = with_version(&l, &v5, 4);
        assert_eq!(l.add_block(v4, None), Err(LedgerError::BadVersion(4)), "old version after activation");
        l.add_block(v5, None).unwrap();

        let mut early = Ledger::with_schedule(genesis(&[]), upgrade_at(3, 1)).unwrap();
        let b1 = mine_child(&early, None, vec![], 9, 0);
        assert_eq!(early.add_block(with_version(&early, &b1, 5), None), Err(LedgerError::BadVersion(5)), "new version too early");
        early.add_block(b1, None).unwrap();
    }

    #[test]
    fn limits_switch_at_the_activation_height() {
        let mut l = Ledger::with_schedule(genesis(&[(1, 1_000)]), upgrade_at(3, 1)).unwrap();
        let two = |n: u64| vec![signed(1, 2, 1, n), signed(1, 2, 1, n + 1)];
        mine_on(&mut l, two(0), 9);
        mine_on(&mut l, two(2), 9);
        assert_eq!(l.next_rules().max_block_transfers, 1);
        assert_eq!(l.template(addr(9), &two(4), &[], &[], T0).unwrap_err(), LedgerError::TooManyTransfers);
        let tip = l.block_at(2).cloned();
        let mut b = mine_child(&l, tip.as_ref(), vec![signed(1, 2, 1, 4)], 9, 0);
        b.transfers = two(4);
        b.header.transfers_root = transfers_root(&b.transfers);
        assert_eq!(l.add_block(remined(&l, b), None), Err(LedgerError::TooManyTransfers));
        mine_on(&mut l, vec![signed(1, 2, 1, 4)], 9);
        assert_eq!(l.height(), 3);
    }

    #[test]
    fn a_node_without_the_upgrade_reports_an_unknown_version() {
        let mut new = Ledger::with_schedule(genesis(&[]), upgrade_at(3, 1)).unwrap();
        mine_to(&mut new, 3);
        let mut old = Ledger::new(genesis(&[])).unwrap();
        assert_eq!(old.genesis_id(), new.genesis_id(), "the schedule is not part of the genesis");
        for h in 1..=2 {
            old.add_block(new.block_at(h).unwrap().clone(), None).unwrap();
        }
        let b3 = new.block_at(3).unwrap().clone();
        assert_eq!(old.add_block(b3.clone(), None), Err(LedgerError::UnknownVersion { got: 5, max_known: 4 }));
        assert!(old.has_valid_work(&b3.header), "the upgraded block carries real work");
        let mut orphan = b3.header.clone();
        orphan.prev_id = vec![1; 64];
        assert!(!old.has_valid_work(&orphan), "unknown parent");
        let mut easy = b3.header;
        easy.difficulty = 1;
        assert!(!old.has_valid_work(&easy), "wrong difficulty");
    }

    #[test]
    fn finalized_headers_must_carry_their_heights_version() {
        let g = genesis(&[]);
        let schedule = upgrade_at(2, 1);
        let mut l = Ledger::with_schedule(g.clone(), schedule.clone()).unwrap();
        mine_to(&mut l, 3);
        let finals: Vec<FinalHeader> = (1..=3)
            .map(|h| {
                let header = l.header_at(h).unwrap().clone();
                FinalHeader {
                    cumulative_work: (1..=h).map(|i| l.header_at(i).unwrap().difficulty as u128).sum(),
                    generated: g.allocated() + (1..=h).map(|i| l.header_at(i).unwrap().reward).sum::<u64>(),
                    header,
                    pow_hash: Vec::new(),
                    payout: 0,
                    location: None,
                }
            })
            .collect();
        assert_eq!(check_final_chain(&g, &schedule, l.genesis_id(), &finals), Ok(()));
        let r = check_final_chain(&g, &Schedule::initial(), l.genesis_id(), &finals);
        assert!(matches!(r, Err(LedgerError::Corrupt { ref msg, .. }) if msg.contains("version at 2")), "{r:?}");
    }
}
