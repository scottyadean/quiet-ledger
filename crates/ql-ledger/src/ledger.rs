//! Proof-of-work chain state: a tree of every valid block, the branch with
//! the most cumulative work as the main chain, and account state at its tip.
//! Each main-chain block keeps undo data so the node can switch branches
//! (reorganize) when a branch with more work appears.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use ql_core::supply::{block_reward, credit, debit, within_cap};
use ql_core::{Address, SignedTransfer};

use crate::block::{Block, BlockHeader, BlockId, Genesis, HEADER_VERSION, transfers_root};
use crate::error::LedgerError;
use crate::pow::{
    COINBASE_MATURITY, FUTURE_TIME_LIMIT_SECS, LWMA_WINDOW, MEDIAN_TIME_WINDOW, median, next_difficulty,
};

/// Most transfers in one block (a fixed cap until a fee market exists).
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
/// exactly the same rules.
pub(crate) fn apply_transfer_rules(
    genesis: &Genesis,
    overlay: &mut BTreeMap<Address, Account>,
    base: &dyn Fn(&Address) -> Account,
    st: &SignedTransfer,
    sig: SignatureCheck,
) -> Result<(), LedgerError> {
    let t = &st.transfer;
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
    let new_sender_balance = debit(sender.balance, t.amount)
        .ok_or(LedgerError::InsufficientFunds { balance: sender.balance, amount: t.amount })?;
    let recipient = lookup(&t.recipient);
    let new_recipient_balance = credit(recipient.balance, t.amount).ok_or(LedgerError::BalanceOverflow)?;
    // Signature last: it is by far the most expensive check.
    if sig == SignatureCheck::Verify {
        st.verify()?;
    }
    overlay.insert(t.sender, Account { balance: new_sender_balance, next_nonce: sender.next_nonce + 1 });
    overlay.insert(t.recipient, Account { balance: new_recipient_balance, ..recipient });
    Ok(())
}

/// Per-account state: balance and the next expected transaction number.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Account {
    pub balance: u64,
    pub next_nonce: u64,
}

/// What adding a block did to the main chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddOutcome {
    /// The block extended the main chain.
    Extended,
    /// The main chain switched to the block's branch. `undone` are the old
    /// main-chain blocks that left the chain (their transfers can return to
    /// the mempool).
    Reorganized { undone: Vec<Block>, depth: u64 },
    /// Stored on a side branch with less work than the main chain.
    SideBranch,
}

#[derive(Debug, Clone)]
struct Entry {
    block: Block,
    cumulative_work: u128,
    /// Total coins issued up to and including this block (allocations included).
    generated: u64,
    invalid: bool,
}

/// Previous values of every account a main-chain block changed.
type Undo = Vec<(Address, Option<Account>)>;

#[derive(Debug, Clone)]
pub struct Ledger {
    genesis: Genesis,
    genesis_id: BlockId,
    entries: HashMap<BlockId, Entry>,
    /// Main chain block ids; index i holds height i + 1.
    main: Vec<BlockId>,
    accounts: BTreeMap<Address, Account>,
    undo: HashMap<BlockId, Undo>,
}

/// Timestamp and cumulative work at a chain point, for difficulty and time rules.
#[derive(Debug, Clone, Copy)]
struct Point {
    timestamp: u64,
    cumulative_work: u128,
}

impl Ledger {
    /// Validate a genesis and create the ledger at height 0.
    pub fn new(genesis: Genesis) -> Result<Self, LedgerError> {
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
        let mut seen = BTreeSet::new();
        for a in &genesis.allocations {
            if !seen.insert(a.address) {
                return Err(LedgerError::DuplicateAllocation(a.address.to_hex()));
            }
        }
        if !within_cap(genesis.allocations.iter().map(|a| a.amount)) {
            return Err(LedgerError::SupplyCapExceeded);
        }
        let accounts = genesis
            .allocations
            .iter()
            .map(|a| (a.address, Account { balance: a.amount, next_nonce: 0 }))
            .collect();
        let genesis_id = genesis.id();
        Ok(Ledger { genesis, genesis_id, entries: HashMap::new(), main: Vec::new(), accounts, undo: HashMap::new() })
    }

    pub fn genesis(&self) -> &Genesis {
        &self.genesis
    }

    pub fn genesis_id(&self) -> BlockId {
        self.genesis_id
    }

    pub fn chain_id(&self) -> &str {
        &self.genesis.chain_id
    }

    /// Height of the main-chain tip (0 at genesis).
    pub fn height(&self) -> u64 {
        self.main.len() as u64
    }

    pub fn tip_id(&self) -> BlockId {
        self.main.last().copied().unwrap_or(self.genesis_id)
    }

    pub fn tip_hash(&self) -> Vec<u8> {
        self.tip_id().to_vec()
    }

    /// Total difficulty of the main chain: the quantity fork choice maximizes.
    pub fn cumulative_work(&self) -> u128 {
        self.main.last().map_or(0, |id| self.entries[id].cumulative_work)
    }

    /// Coins issued so far on the main chain, including immature rewards.
    pub fn generated(&self) -> u64 {
        self.generated_at(&self.tip_id())
    }

    fn generated_at(&self, id: &BlockId) -> u64 {
        self.entries.get(id).map_or_else(|| self.genesis.allocated(), |e| e.generated)
    }

    /// Main-chain blocks in order.
    pub fn blocks(&self) -> Vec<&Block> {
        self.main.iter().map(|id| &self.entries[id].block).collect()
    }

    /// Main-chain block at `height` (1-based).
    pub fn block_at(&self, height: u64) -> Option<&Block> {
        let i = usize::try_from(height.checked_sub(1)?).ok()?;
        self.main.get(i).map(|id| &self.entries[id].block)
    }

    /// Height of `id` if it is on the main chain (genesis is 0).
    pub fn main_height_of(&self, id: &BlockId) -> Option<u64> {
        if *id == self.genesis_id {
            return Some(0);
        }
        let e = self.entries.get(id)?;
        let h = e.block.height();
        (self.block_at(h).map(Block::id) == Some(*id)).then_some(h)
    }

    pub fn contains(&self, id: &BlockId) -> bool {
        *id == self.genesis_id || self.entries.contains_key(id)
    }

    /// Number of stored blocks, including side branches.
    pub fn stored_blocks(&self) -> usize {
        self.entries.len()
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

    /// Spendable coins: the sum of all balances.
    pub fn total_supply(&self) -> u64 {
        ql_core::supply::total_supply(self.accounts.values().map(|a| a.balance)).unwrap_or(u64::MAX)
    }

    /// Rewards mined but not yet credited, per miner address.
    pub fn immature_rewards(&self) -> BTreeMap<Address, u64> {
        let mut out = BTreeMap::new();
        let first = self.height().saturating_sub(COINBASE_MATURITY) + 1;
        for h in first..=self.height() {
            let header = &self.block_at(h).expect("height on main chain").header;
            *out.entry(header.miner).or_default() += header.reward;
        }
        out
    }

    /// Up to `n` most recent chain points ending at `id`, oldest first,
    /// including the genesis point (genesis timestamp, zero work).
    fn ancestry(&self, id: &BlockId, n: usize) -> Vec<Point> {
        let mut out = Vec::with_capacity(n);
        let mut cur = *id;
        while out.len() < n {
            match self.entries.get(&cur) {
                Some(e) => {
                    out.push(Point { timestamp: e.block.header.timestamp, cumulative_work: e.cumulative_work });
                    cur = e.block.header.prev_id.as_slice().try_into().expect("ids are 64 bytes");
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

    /// Unmined header for the next main-chain block (nonce 0). Transfers are
    /// checked against current state so the template is valid.
    pub fn template(&self, miner: Address, transfers: &[SignedTransfer], now: u64) -> Result<BlockHeader, LedgerError> {
        if transfers.len() > MAX_BLOCK_TRANSFERS {
            return Err(LedgerError::TooManyTransfers);
        }
        let mut overlay = BTreeMap::new();
        for st in transfers {
            apply_transfer_rules(&self.genesis, &mut overlay, &|a| self.account(a), st, SignatureCheck::AlreadyVerified)?;
        }
        let tip = self.tip_id();
        Ok(BlockHeader {
            version: HEADER_VERSION,
            height: self.height() + 1,
            prev_id: tip.to_vec(),
            timestamp: now.max(self.median_time_after(&tip) + 1),
            difficulty: self.difficulty_after(&tip),
            miner,
            reward: block_reward(self.generated(), self.genesis.pow.target_block_secs),
            transfers_root: transfers_root(transfers),
            nonce: 0,
        })
    }

    /// Check a single transfer would be accepted on top of the current tip.
    pub fn check_transfer(&self, st: &SignedTransfer) -> Result<(), LedgerError> {
        let mut overlay = BTreeMap::new();
        apply_transfer_rules(&self.genesis, &mut overlay, &|a| self.account(a), st, SignatureCheck::Verify)
    }

    /// Validate and store a block, then switch the main chain to it if its
    /// branch now has the most work. `now` (unix seconds) enables the
    /// future-timestamp rule; pass `None` when replaying stored blocks.
    pub fn add_block(&mut self, block: Block, now: Option<u64>) -> Result<AddOutcome, LedgerError> {
        let id = block.id();
        if self.contains(&id) {
            return Err(LedgerError::DuplicateBlock);
        }
        let parent: BlockId =
            block.header.prev_id.as_slice().try_into().map_err(|_| LedgerError::UnknownParent)?;
        let (parent_height, parent_work) = if parent == self.genesis_id {
            (0, 0)
        } else {
            let p = self.entries.get(&parent).ok_or(LedgerError::UnknownParent)?;
            if p.invalid {
                return Err(LedgerError::InvalidParent);
            }
            (p.block.height(), p.cumulative_work)
        };
        self.check_header(&block, &parent, parent_height, now)?;
        for st in &block.transfers {
            st.verify()?;
        }

        let entry = Entry {
            cumulative_work: parent_work + block.header.difficulty as u128,
            generated: self.generated_at(&parent).saturating_add(block.header.reward),
            block,
            invalid: false,
        };
        let work = entry.cumulative_work;
        self.entries.insert(id, entry);
        if work > self.cumulative_work() {
            self.reorganize_to(id)
        } else {
            Ok(AddOutcome::SideBranch)
        }
    }

    /// Context checks that need only the parent, not account state.
    fn check_header(&self, block: &Block, parent: &BlockId, parent_height: u64, now: Option<u64>) -> Result<(), LedgerError> {
        let h = &block.header;
        if h.version != HEADER_VERSION {
            return Err(LedgerError::BadVersion(h.version));
        }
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
        if block.transfers.len() > MAX_BLOCK_TRANSFERS {
            return Err(LedgerError::TooManyTransfers);
        }
        if !block.transfers_root_is_valid() {
            return Err(LedgerError::BadTransfersRoot);
        }
        if !h.meets_difficulty() {
            return Err(LedgerError::InsufficientWork);
        }
        Ok(())
    }

    /// Branch from the main chain to `tip`: (fork height, block ids above it in order).
    fn branch_to(&self, tip: BlockId) -> (u64, Vec<BlockId>) {
        let mut branch = Vec::new();
        let mut cur = tip;
        loop {
            if let Some(h) = self.main_height_of(&cur) {
                branch.reverse();
                return (h, branch);
            }
            branch.push(cur);
            cur = self.entries[&cur].block.header.prev_id.as_slice().try_into().expect("ids are 64 bytes");
        }
    }

    /// Make `tip` the main-chain tip. If a block on its branch fails state
    /// validation, mark it (and the rest of the branch) invalid and restore
    /// the previous main chain.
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
                    self.apply(b.id()).expect("previous main chain re-applies");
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

    /// Apply a stored block on top of the main chain, recording undo data.
    fn apply(&mut self, id: BlockId) -> Result<(), LedgerError> {
        let block = &self.entries[&id].block;
        let height = block.height();
        let mut overlay = BTreeMap::new();
        let base = |a: &Address| self.accounts.get(a).copied().unwrap_or_default();
        for st in &block.transfers {
            apply_transfer_rules(&self.genesis, &mut overlay, &base, st, SignatureCheck::AlreadyVerified)?;
        }
        // The reward of the block COINBASE_MATURITY below becomes spendable now.
        if height > COINBASE_MATURITY {
            let matured = &self.block_at(height - COINBASE_MATURITY).expect("ancestor on main chain").header;
            let acct = overlay.get(&matured.miner).copied().unwrap_or_else(|| base(&matured.miner));
            let balance = credit(acct.balance, matured.reward).ok_or(LedgerError::BalanceOverflow)?;
            overlay.insert(matured.miner, Account { balance, ..acct });
        }

        let undo: Undo = overlay.keys().map(|a| (*a, self.accounts.get(a).copied())).collect();
        self.accounts.extend(overlay);
        self.undo.insert(id, undo);
        self.main.push(id);
        Ok(())
    }

    /// Remove the main-chain tip, restoring the accounts it changed.
    fn undo_tip(&mut self) -> Block {
        let id = self.main.pop().expect("undo above genesis");
        for (addr, prev) in self.undo.remove(&id).expect("main-chain block has undo data") {
            match prev {
                Some(a) => self.accounts.insert(addr, a),
                None => self.accounts.remove(&addr),
            };
        }
        self.entries[&id].block.clone()
    }

    /// Main-chain blocks after the first locator id found on our main chain,
    /// at most `limit`. Locators are tip-first; genesis is always implied.
    pub fn blocks_after_locator(&self, locator: &[BlockId], limit: usize) -> Vec<Block> {
        let start = locator.iter().find_map(|id| self.main_height_of(id)).unwrap_or(0);
        (start + 1..=self.height()).take(limit).filter_map(|h| self.block_at(h).cloned()).collect()
    }

    /// Block locator for sync: recent main-chain ids densely, then
    /// exponentially sparser back to genesis (Bitcoin's scheme).
    pub fn locator(&self) -> Vec<BlockId> {
        let mut out = Vec::new();
        let mut step = 1u64;
        let mut h = self.height();
        while h > 0 {
            out.push(self.block_at(h).expect("main height").id());
            if out.len() >= 10 {
                step *= 2;
            }
            h = h.saturating_sub(step);
        }
        out.push(self.genesis_id);
        out
    }
}

/// Mine the next main-chain block over `transfers`, searching nonces until
/// one meets the difficulty. For tests, demos and single-node use; a real
/// miner uses `block::mine` in bounded rounds so it can restart on new tips.
pub fn mine_next(ledger: &Ledger, transfers: Vec<SignedTransfer>, miner: Address, now: u64) -> Result<Block, LedgerError> {
    let mut header = ledger.template(miner, &transfers, now)?;
    let mut start = 0u64;
    loop {
        if let Some(nonce) = crate::block::mine(&header, start, 1 << 20) {
            header.nonce = nonce;
            return Ok(Block { header, transfers });
        }
        start = start.wrapping_add(1 << 20);
    }
}

#[cfg(test)]
pub(crate) mod test_util {
    use super::*;
    use crate::block::{Allocation, PowParams};
    use ql_core::{Keypair, Scheme, Transfer};

    pub const CHAIN: &str = "ql-test";
    pub const T0: u64 = 1_700_000_000;

    pub fn kp(byte: u8) -> Keypair {
        Scheme::MlDsa44.keypair_from_seed(vec![byte; 32]).unwrap()
    }

    pub fn addr(byte: u8) -> Address {
        Address::of(&kp(byte))
    }

    /// Low difficulty so tests mine instantly.
    pub fn genesis(allocs: &[(u8, u64)]) -> Genesis {
        Genesis {
            chain_id: CHAIN.into(),
            allowed_schemes: vec![Scheme::MlDsa44],
            pow: PowParams { target_block_secs: 60, initial_difficulty: 16 },
            timestamp: T0,
            allocations: allocs.iter().map(|(b, a)| Allocation { address: addr(*b), amount: *a }).collect(),
        }
    }

    pub fn signed(from: u8, to: u8, amount: u64, nonce: u64) -> SignedTransfer {
        let t = Transfer { chain_id: CHAIN.into(), sender: addr(from), recipient: addr(to), amount, nonce };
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
        let (pid, height, ts) = match parent {
            Some(p) => (p.id(), p.height(), p.header.timestamp),
            None => (l.genesis_id, 0, l.genesis.timestamp),
        };
        let mut header = BlockHeader {
            version: HEADER_VERSION,
            height: height + 1,
            prev_id: pid.to_vec(),
            timestamp: ts + l.genesis.pow.target_block_secs + ts_offset,
            difficulty: l.difficulty_after(&pid),
            miner: addr(miner),
            reward: block_reward(l.generated_at(&pid), l.genesis.pow.target_block_secs),
            transfers_root: transfers_root(&txs),
            nonce: 0,
        };
        header.nonce = crate::block::mine(&header, 0, u64::MAX).unwrap();
        Block { header, transfers: txs }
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
    fn header_rules_enforced() {
        let mut l = setup();
        let g = Block {
            header: l.template(addr(9), &[], T0 + 60).unwrap(),
            transfers: vec![],
        };
        let mined = |mut b: Block| {
            b.header.nonce = crate::block::mine(&b.header, 0, u64::MAX).unwrap();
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
        assert_eq!(l.add_block(b, None), Err(LedgerError::BadTransfersRoot));

        // Find a nonce that fails the difficulty check.
        let mut weak = good.clone();
        while weak.header.meets_difficulty() {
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
        assert!(l.template(addr(9), &[signed(1, 2, 60, 0), signed(1, 2, 60, 1)], T0 + 60).is_err());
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
                    c.header.nonce = crate::block::mine(&c.header, 0, u64::MAX).unwrap();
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
    fn rewards_follow_emission() {
        let mut l = setup();
        let b = mine_on(&mut l, vec![], 9);
        assert_eq!(b.header.reward, block_reward(100, 60));
        assert_eq!(l.generated(), 100 + b.header.reward);
    }
}
