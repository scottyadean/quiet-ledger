//! Pending transfers waiting for the next block.
//!
//! Admission: a transfer is admitted only if it pays at least this node's
//! minimum fee rate and is valid on top of the ledger plus every transfer
//! already pending. The pool keeps arrival order, so applying the pending
//! transfers in order is always valid. Signatures are verified once, on
//! admission.
//!
//! Block building does not take arrival order: `select` picks the highest
//! fee rate first among each sender's next transfer, simulating every pick,
//! so the result is a valid block that pays the miner as much as it can.
//!
//! When the pool is full, a transfer that pays a higher fee rate evicts the
//! lowest-rate transfer that is last in its sender's queue. A pending transfer
//! can be replaced by one with the same sender and transaction number that
//! raises the fee enough (replace-by-fee). Fee rules here are local policy:
//! consensus accepts any fee, including zero.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use ql_core::supply::{cmp_fee_rate, fee_for, fee_rate};
use ql_core::{Address, SignedTransfer};

use crate::error::LedgerError;
use crate::ledger::{Account, Ledger, SignatureCheck, apply_transfer_rules};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MempoolLimits {
    /// Total pending transfers.
    pub max_pending: usize,
    /// Pending transfers per sender, so one account cannot fill the pool.
    pub max_per_sender: usize,
    /// Lowest fee per byte this node admits and relays.
    pub min_fee_per_byte: u64,
    /// Pending transfers older than this are dropped.
    pub max_age_ms: u64,
}

impl MempoolLimits {
    pub const DEFAULT: MempoolLimits =
        MempoolLimits { max_pending: 5_000, max_per_sender: 64, min_fee_per_byte: 1, max_age_ms: 72 * 3_600_000 };
}

/// A transfer in the pool, with the time it arrived and its wire size.
#[derive(Debug, Clone)]
pub struct PendingTransfer {
    pub transfer: SignedTransfer,
    pub id: [u8; 64],
    pub received_ms: u64,
    pub size: usize,
}

impl PendingTransfer {
    pub fn new(transfer: SignedTransfer, received_ms: u64) -> Self {
        PendingTransfer { id: transfer.id(), size: transfer.wire_size(), transfer, received_ms }
    }

    fn fee(&self) -> (u64, usize) {
        (self.transfer.transfer.fee, self.size)
    }

    fn sender(&self) -> Address {
        self.transfer.transfer.sender
    }
}

/// A pending transfer as saved to disk across restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedTransfer {
    pub received_ms: u64,
    pub transfer: SignedTransfer,
}

/// Lowest fee that may replace a pending transfer paying `old_fee`: at least
/// 10% more, and at least `min_fee` (the relay minimum for its size) more,
/// so replacements cannot churn the network for free.
pub fn replacement_min_fee(old_fee: u64, min_fee: u64) -> u64 {
    old_fee.saturating_add((old_fee / 10).max(min_fee).max(1))
}

/// True when `fee` is enough to replace a pending transfer paying `old_fee`.
pub fn replacement_fee_ok(fee: u64, old_fee: u64, min_fee: u64) -> bool {
    fee >= replacement_min_fee(old_fee, min_fee)
}

#[derive(Debug, Clone)]
pub struct Mempool {
    limits: MempoolLimits,
    /// Arrival order: applying these in order on the ledger is valid.
    pending: Vec<PendingTransfer>,
    ids: HashSet<[u8; 64]>,
    /// Account state after applying every pending transfer to the ledger.
    projected: BTreeMap<Address, Account>,
    per_sender: BTreeMap<Address, usize>,
}

impl Mempool {
    pub fn new(limits: MempoolLimits) -> Self {
        Mempool {
            limits,
            pending: Vec::new(),
            ids: HashSet::new(),
            projected: BTreeMap::new(),
            per_sender: BTreeMap::new(),
        }
    }

    pub fn limits(&self) -> MempoolLimits {
        self.limits
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Pending transfers in arrival order.
    pub fn pending(&self) -> &[PendingTransfer] {
        &self.pending
    }

    /// Pending transfers in a form that can be saved and re-admitted later.
    pub fn saved(&self) -> Vec<SavedTransfer> {
        self.pending.iter().map(|p| SavedTransfer { received_ms: p.received_ms, transfer: p.transfer.clone() }).collect()
    }

    /// Account state once every pending transfer is included.
    pub fn projected_account(&self, ledger: &Ledger, addr: &Address) -> Account {
        self.projected.get(addr).copied().unwrap_or_else(|| ledger.account(addr))
    }

    /// The transaction number a new transfer from `addr` must use.
    pub fn next_nonce(&self, ledger: &Ledger, addr: &Address) -> u64 {
        self.projected_account(ledger, addr).next_nonce
    }

    /// Total on-ledger size of the pending transfers.
    pub fn pending_bytes(&self) -> usize {
        self.pending.iter().map(|p| p.size).sum()
    }

    /// Lowest fee this node relays for a transfer of `size` bytes.
    pub fn min_fee(&self, size: usize) -> u64 {
        fee_for(self.limits.min_fee_per_byte, size).unwrap_or(u64::MAX)
    }

    /// Validate `st` on top of the ledger and pending transfers, then admit it.
    /// It may replace a pending transfer with the same sender and transaction
    /// number, or evict a lower-rate transfer when the pool is full.
    pub fn add(&mut self, ledger: &Ledger, st: SignedTransfer, received_ms: u64) -> Result<[u8; 64], LedgerError> {
        let p = PendingTransfer::new(st, received_ms);
        if self.ids.contains(&p.id) {
            return Err(LedgerError::DuplicateTransfer);
        }
        let min = self.min_fee(p.size);
        if p.transfer.transfer.fee < min {
            return Err(LedgerError::FeeTooLow { min });
        }
        let t = &p.transfer.transfer;
        if let Some(i) = self.pending.iter().position(|q| q.sender() == t.sender && q.transfer.transfer.nonce == t.nonce) {
            return self.replace(ledger, i, p, min);
        }
        if self.per_sender.get(&t.sender).copied().unwrap_or(0) >= self.limits.max_per_sender {
            return Err(LedgerError::SenderLimit);
        }
        if self.pending.len() >= self.limits.max_pending {
            return self.evict_for(ledger, p);
        }
        self.admit(ledger, p, SignatureCheck::Verify)
    }

    /// Apply `p` on top of the projected state and append it.
    fn admit(&mut self, ledger: &Ledger, p: PendingTransfer, sig: SignatureCheck) -> Result<[u8; 64], LedgerError> {
        apply_transfer_rules(ledger.genesis(), ledger.next_rules(), &mut self.projected, &|a| ledger.account(a), &p.transfer, sig)?;
        *self.per_sender.entry(p.sender()).or_default() += 1;
        self.ids.insert(p.id);
        let id = p.id;
        self.pending.push(p);
        Ok(id)
    }

    /// Replace the pending transfer at `i` (same sender and nonce) with `p`.
    /// Transfers that depended on the old one and are now underfunded are
    /// dropped. If `p` itself is invalid, the pool is left unchanged.
    fn replace(&mut self, ledger: &Ledger, i: usize, p: PendingTransfer, min: u64) -> Result<[u8; 64], LedgerError> {
        let old_fee = self.pending[i].transfer.transfer.fee;
        if !replacement_fee_ok(p.transfer.transfer.fee, old_fee, min) {
            return Err(LedgerError::ReplacementFeeTooLow { min: replacement_min_fee(old_fee, min) });
        }
        p.transfer.verify()?;
        let id = p.id;
        let before = self.pending.clone();
        let mut items = before.clone();
        items[i] = PendingTransfer { received_ms: items[i].received_ms, ..p };
        if let Some(e) = self.rebuild(ledger, items, u64::MIN).remove(&id) {
            self.rebuild(ledger, before, u64::MIN);
            return Err(e);
        }
        Ok(id)
    }

    /// The pool is full: evict the lowest-rate transfer that is last in its
    /// sender's queue (so no same-sender transfer depends on it) if `p` pays a
    /// higher rate, then admit `p`. Transfers from `p`'s sender are never
    /// evicted for it, since `p` needs them.
    fn evict_for(&mut self, ledger: &Ledger, p: PendingTransfer) -> Result<[u8; 64], LedgerError> {
        let victim = self.eviction_candidate(&p.sender());
        let Some(v) = victim.filter(|&v| cmp_fee_rate(p.fee(), self.pending[v].fee()) == Ordering::Greater) else {
            let floor = victim.map_or(u64::MAX, |v| fee_rate(self.pending[v].transfer.transfer.fee, self.pending[v].size));
            return Err(LedgerError::PoolFull { min_rate: floor });
        };
        // Check `p` before evicting anything, so a bad transfer costs nobody a slot.
        p.transfer.verify()?;
        let before = self.pending.clone();
        let mut items = before.clone();
        items.remove(v);
        self.rebuild(ledger, items, u64::MIN);
        match self.admit(ledger, p, SignatureCheck::AlreadyVerified) {
            Ok(id) => Ok(id),
            Err(e) => {
                self.rebuild(ledger, before, u64::MIN);
                Err(e)
            }
        }
    }

    /// Index of the lowest-fee-rate transfer that is the last pending one from
    /// its sender, excluding `keep`'s transfers. Older transfers win ties
    /// (the newer one is evicted).
    fn eviction_candidate(&self, keep: &Address) -> Option<usize> {
        let mut last: BTreeMap<Address, usize> = BTreeMap::new();
        for (i, p) in self.pending.iter().enumerate() {
            last.insert(p.sender(), i);
        }
        last.into_iter()
            .filter(|(a, _)| a != keep)
            .map(|(_, i)| i)
            .min_by(|&a, &b| cmp_fee_rate(self.pending[a].fee(), self.pending[b].fee()).then(b.cmp(&a)))
    }

    /// Reset the pool to `items` (already verified), in order, dropping any
    /// that are now invalid, duplicated, over a limit, or received before
    /// `oldest_ms`. Returns the dropped transfers' ids with the reason.
    fn rebuild(
        &mut self,
        ledger: &Ledger,
        items: Vec<PendingTransfer>,
        oldest_ms: u64,
    ) -> BTreeMap<[u8; 64], LedgerError> {
        self.pending.clear();
        self.ids.clear();
        self.projected.clear();
        self.per_sender.clear();
        let mut dropped = BTreeMap::new();
        for p in items {
            let id = p.id;
            let full = self.pending.len() >= self.limits.max_pending
                || self.per_sender.get(&p.sender()).copied().unwrap_or(0) >= self.limits.max_per_sender;
            let result = if self.ids.contains(&id) {
                Err(LedgerError::DuplicateTransfer)
            } else if p.received_ms < oldest_ms || full {
                Err(LedgerError::PoolFull { min_rate: 0 })
            } else {
                self.admit(ledger, p, SignatureCheck::AlreadyVerified).map(|_| ())
            };
            if let Err(e) = result {
                dropped.insert(id, e);
            }
        }
        dropped
    }

    /// Up to `max_count` transfers totalling at most `max_bytes`, highest fee
    /// rate first among each sender's next transfer, as a valid block body.
    /// A sender's next transfer that is not yet valid (it spends coins from
    /// another pending transfer not yet picked) is retried after later picks.
    pub fn select(&self, ledger: &Ledger, max_count: usize, max_bytes: usize) -> Vec<SignedTransfer> {
        let mut queues: BTreeMap<Address, std::collections::VecDeque<&PendingTransfer>> = BTreeMap::new();
        for p in &self.pending {
            queues.entry(p.sender()).or_default().push_back(p);
        }
        let mut overlay = BTreeMap::new();
        let (mut out, mut bytes) = (Vec::new(), 0usize);
        while out.len() < max_count {
            // Senders whose next transfer would overflow the block can send nothing more.
            queues.retain(|_, q| q.front().is_some_and(|p| bytes + p.size <= max_bytes));
            let mut heads: Vec<&PendingTransfer> = queues.values().filter_map(|q| q.front().copied()).collect();
            heads.sort_by(|a, b| cmp_fee_rate(b.fee(), a.fee()));
            let base = |a: &Address| ledger.account(a);
            let pick = heads.into_iter().find(|p| {
                apply_transfer_rules(ledger.genesis(), ledger.next_rules(), &mut overlay, &base, &p.transfer, SignatureCheck::AlreadyVerified)
                    .is_ok()
            });
            let Some(p) = pick else { break };
            bytes += p.size;
            out.push(p.transfer.clone());
            queues.get_mut(&p.sender()).expect("picked from this queue").pop_front();
        }
        out
    }

    /// Fee per byte likely to be included in the next block: the minimum when
    /// every pending transfer fits in one block (`max_count`, `max_bytes`),
    /// otherwise one more than the rate at the cut-off.
    pub fn suggested_fee_rate(&self, max_count: usize, max_bytes: usize) -> u64 {
        let mut by_rate: Vec<&PendingTransfer> = self.pending.iter().collect();
        by_rate.sort_by(|a, b| cmp_fee_rate(b.fee(), a.fee()));
        let (mut count, mut bytes) = (0usize, 0usize);
        for p in by_rate {
            count += 1;
            bytes += p.size;
            if count > max_count || bytes > max_bytes {
                let (fee, size) = p.fee();
                return fee_rate(fee, size).saturating_add(1).max(self.limits.min_fee_per_byte);
            }
        }
        self.limits.min_fee_per_byte
    }

    /// Rebuild against the ledger after its main chain changed. Transfers in
    /// `returned` (from blocks a reorganization removed) go back in first,
    /// since they were sent earlier. Anything now invalid or older than the
    /// age limit is dropped; that includes transfers the new blocks included,
    /// whose transaction numbers are now used. Returns how many remain pending.
    pub fn reconcile(&mut self, ledger: &Ledger, returned: Vec<SignedTransfer>, now_ms: u64) -> usize {
        let returned = returned.into_iter().map(|st| PendingTransfer::new(st, now_ms));
        let items = returned.chain(std::mem::take(&mut self.pending)).collect();
        self.rebuild(ledger, items, now_ms.saturating_sub(self.limits.max_age_ms));
        self.pending.len()
    }

    /// Re-admit saved transfers (after a restart), verifying each fully since
    /// the file could have been changed. Returns (admitted, skipped).
    pub fn restore(&mut self, ledger: &Ledger, saved: Vec<SavedTransfer>, now_ms: u64) -> (usize, usize) {
        let oldest = now_ms.saturating_sub(self.limits.max_age_ms);
        let mut admitted = 0;
        for s in &saved {
            if s.received_ms >= oldest && self.add(ledger, s.transfer.clone(), s.received_ms).is_ok() {
                admitted += 1;
            }
        }
        (admitted, saved.len() - admitted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MAX_BLOCK_TRANSFER_BYTES;
    use crate::ledger::MAX_BLOCK_TRANSFERS;
    use crate::ledger::test_util::*;
    use ql_core::TransferError;

    /// No minimum fee, so the older arrival-order tests need no fees.
    const FREE: MempoolLimits = MempoolLimits { min_fee_per_byte: 0, ..MempoolLimits::DEFAULT };

    fn setup() -> (Ledger, Mempool) {
        (Ledger::new(genesis(&[(1, 100), (2, 0)])).unwrap(), Mempool::new(FREE))
    }

    /// Ledger where accounts 1..=4 each hold 1,000,000 units.
    fn rich() -> Ledger {
        Ledger::new(genesis(&[(1, 1_000_000), (2, 1_000_000), (3, 1_000_000), (4, 1_000_000)])).unwrap()
    }

    fn select_all(l: &Ledger, pool: &Mempool) -> Vec<SignedTransfer> {
        pool.select(l, MAX_BLOCK_TRANSFERS, MAX_BLOCK_TRANSFER_BYTES)
    }

    fn commit(l: &mut Ledger, pool: &mut Mempool, max: usize) {
        mine_on(l, pool.select(l, max, MAX_BLOCK_TRANSFER_BYTES), 9);
        pool.reconcile(l, vec![], 0);
    }

    fn size() -> usize {
        signed(1, 2, 1, 0).wire_size()
    }

    #[test]
    fn sequential_nonces_from_one_sender() {
        let (l, mut p) = setup();
        for n in 0..3 {
            assert_eq!(p.next_nonce(&l, &addr(1)), n);
            p.add(&l, signed(1, 2, 10, n), 0).unwrap();
        }
        assert_eq!(p.len(), 3);
        assert_eq!(p.projected_account(&l, &addr(1)).balance, 70);
        assert_eq!(p.projected_account(&l, &addr(2)).balance, 30);
        assert_eq!(l.balance(&addr(1)), 100, "ledger unchanged until mined");
    }

    #[test]
    fn nonce_gap_and_duplicate_rejected() {
        let (l, mut p) = setup();
        assert_eq!(p.add(&l, signed(1, 2, 1, 1), 0), Err(LedgerError::BadNonce { expected: 0, got: 1 }));
        let tx = signed(1, 2, 1, 0);
        p.add(&l, tx.clone(), 0).unwrap();
        assert_eq!(p.add(&l, tx, 0), Err(LedgerError::DuplicateTransfer));
    }

    #[test]
    fn overspend_across_pending_rejected() {
        let (l, mut p) = setup();
        p.add(&l, signed(1, 2, 60, 0), 0).unwrap();
        assert_eq!(p.add(&l, signed(1, 2, 60, 1), 0), Err(LedgerError::InsufficientFunds { balance: 40, amount: 60 }));
    }

    #[test]
    fn fee_counts_against_the_balance() {
        let (l, mut p) = setup();
        assert_eq!(
            p.add(&l, signed_fee(1, 2, 95, 6, 0), 0),
            Err(LedgerError::InsufficientFunds { balance: 100, amount: 101 })
        );
        p.add(&l, signed_fee(1, 2, 90, 10, 0), 0).unwrap();
        assert_eq!(p.projected_account(&l, &addr(1)).balance, 0);
        assert_eq!(p.projected_account(&l, &addr(2)).balance, 90);
    }

    #[test]
    fn spending_pending_incoming_funds_allowed() {
        let (mut l, mut p) = setup();
        p.add(&l, signed(1, 2, 10, 0), 0).unwrap();
        p.add(&l, signed(2, 3, 4, 0), 0).unwrap();
        commit(&mut l, &mut p, 100);
        assert_eq!((l.balance(&addr(2)), l.balance(&addr(3))), (6, 4));
        assert!(p.is_empty());
    }

    #[test]
    fn dependent_transfer_waits_for_its_funding_even_with_a_higher_fee() {
        // Account 2 starts empty; its transfer pays more but needs 1's transfer first.
        let l = Ledger::new(genesis(&[(1, 100), (2, 0)])).unwrap();
        let mut p = Mempool::new(FREE);
        p.add(&l, signed_fee(1, 2, 50, 1, 0), 0).unwrap();
        p.add(&l, signed_fee(2, 3, 10, 40, 0), 0).unwrap();
        let picked = select_all(&l, &p);
        assert_eq!(picked.iter().map(|t| t.transfer.sender).collect::<Vec<_>>(), [addr(1), addr(2)]);
        // A block with only room for one must take the transfer that is valid now.
        let one = p.select(&l, 1, MAX_BLOCK_TRANSFER_BYTES);
        assert_eq!(one[0].transfer.sender, addr(1));
    }

    #[test]
    fn bad_signature_rejected_on_admission() {
        let (l, mut p) = setup();
        let mut tx = signed(1, 2, 10, 0);
        tx.transfer.amount = 11;
        assert_eq!(p.add(&l, tx, 0), Err(LedgerError::Transfer(TransferError::BadSignature)));
        assert!(p.is_empty());
    }

    #[test]
    fn limits_enforced() {
        let (l, _) = setup();
        let mut p = Mempool::new(MempoolLimits { max_pending: 10, max_per_sender: 2, ..FREE });
        p.add(&l, signed(1, 2, 1, 0), 0).unwrap();
        p.add(&l, signed(1, 2, 1, 1), 0).unwrap();
        assert_eq!(p.add(&l, signed(1, 2, 1, 2), 0), Err(LedgerError::SenderLimit));
        let mut p = Mempool::new(MempoolLimits { max_pending: 1, max_per_sender: 10, ..FREE });
        p.add(&l, signed(1, 2, 1, 0), 0).unwrap();
        assert_eq!(p.add(&l, signed(1, 2, 1, 1), 0), Err(LedgerError::PoolFull { min_rate: u64::MAX }));
    }

    #[test]
    fn below_minimum_fee_rejected() {
        let l = rich();
        let mut p = Mempool::new(MempoolLimits::DEFAULT);
        let min = size() as u64;
        assert_eq!(p.min_fee(size()), min);
        assert_eq!(p.add(&l, signed_fee(1, 2, 5, min - 1, 0), 0), Err(LedgerError::FeeTooLow { min }));
        p.add(&l, signed_fee(1, 2, 5, min, 0), 0).unwrap();
    }

    #[test]
    fn select_takes_highest_fee_rate_and_keeps_nonce_order() {
        let l = rich();
        let mut p = Mempool::new(FREE);
        p.add(&l, signed_fee(1, 9, 1, 10, 0), 0).unwrap();
        p.add(&l, signed_fee(1, 9, 1, 500, 1), 0).unwrap();
        p.add(&l, signed_fee(2, 9, 1, 100, 0), 0).unwrap();
        p.add(&l, signed_fee(3, 9, 1, 50, 0), 0).unwrap();
        let fees: Vec<u64> = select_all(&l, &p).iter().map(|t| t.transfer.fee).collect();
        // Sender 1's 500 must follow its own 10, so 100 and 50 go first.
        assert_eq!(fees, [100, 50, 10, 500]);
        let two: Vec<u64> = p.select(&l, 2, MAX_BLOCK_TRANSFER_BYTES).iter().map(|t| t.transfer.fee).collect();
        assert_eq!(two, [100, 50]);
    }

    #[test]
    fn select_respects_the_byte_limit() {
        let l = rich();
        let mut p = Mempool::new(FREE);
        for n in 0..5 {
            p.add(&l, signed(1, 9, 1, n), 0).unwrap();
        }
        assert_eq!(p.select(&l, 100, size() * 3 + 10).len(), 3);
        assert_eq!(p.select(&l, 100, size() - 1).len(), 0);
    }

    #[test]
    fn select_takes_oldest_and_leaves_rest_valid() {
        let (mut l, mut p) = setup();
        for n in 0..5 {
            p.add(&l, signed(1, 2, 1, n), 0).unwrap();
        }
        commit(&mut l, &mut p, 2);
        assert_eq!(l.block_at(1).unwrap().transfers.len(), 2);
        assert_eq!(p.len(), 3);
        assert_eq!(p.next_nonce(&l, &addr(1)), 5);
        commit(&mut l, &mut p, 100);
        assert_eq!(l.balance(&addr(2)), 5);
        assert!(p.is_empty());
    }

    #[test]
    fn replace_by_fee() {
        let l = rich();
        let mut p = Mempool::new(MempoolLimits::DEFAULT);
        let min = size() as u64;
        let first = p.add(&l, signed_fee(1, 2, 5, min * 10, 0), 0).unwrap();
        let need = replacement_min_fee(min * 10, min);
        assert_eq!(need, min * 11);
        assert_eq!(
            p.add(&l, signed_fee(1, 2, 6, need - 1, 0), 0),
            Err(LedgerError::ReplacementFeeTooLow { min: need })
        );
        let second = p.add(&l, signed_fee(1, 2, 6, need, 0), 0).unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(p.pending()[0].id, second);
        assert_ne!(first, second);
        assert_eq!(p.projected_account(&l, &addr(2)).balance, 1_000_006);
    }

    #[test]
    fn replacement_drops_dependants_it_underfunds_and_keeps_pool_if_invalid() {
        // 1 sends 100 to 5; 5 spends 90 of it. Replacing 1's transfer with a
        // 10-coin one leaves 5 underfunded, so 5's transfer is dropped.
        let l = Ledger::new(genesis(&[(1, 1_000), (5, 0)])).unwrap();
        let mut p = Mempool::new(FREE);
        p.add(&l, signed_fee(1, 5, 100, 0, 0), 0).unwrap();
        p.add(&l, signed_fee(5, 2, 90, 0, 0), 0).unwrap();
        p.add(&l, signed_fee(1, 5, 10, 1, 0), 0).unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(p.pending()[0].transfer.transfer.amount, 10);
        // An overspending replacement is refused and leaves the pool as it was.
        assert_eq!(
            p.add(&l, signed_fee(1, 5, 2_000, 5, 0), 0),
            Err(LedgerError::InsufficientFunds { balance: 1_000, amount: 2_005 })
        );
        assert_eq!(p.pending()[0].transfer.transfer.amount, 10);
        assert_eq!(p.projected_account(&l, &addr(5)).balance, 10);
    }

    #[test]
    fn full_pool_evicts_the_lowest_rate_tail() {
        let l = rich();
        let mut p = Mempool::new(MempoolLimits { max_pending: 3, ..FREE });
        p.add(&l, signed_fee(1, 9, 1, 5, 0), 0).unwrap();
        p.add(&l, signed_fee(1, 9, 1, 50, 1), 0).unwrap();
        p.add(&l, signed_fee(2, 9, 1, 20, 0), 0).unwrap();
        // Sender 1's tail pays 50 and sender 2's pays 20: 2's goes.
        assert_eq!(p.add(&l, signed_fee(3, 9, 1, 20, 0), 0), Err(LedgerError::PoolFull { min_rate: 20 / size() as u64 }));
        p.add(&l, signed_fee(3, 9, 1, 21, 0), 0).unwrap();
        let fees: Vec<u64> = p.pending().iter().map(|q| q.transfer.transfer.fee).collect();
        assert_eq!(fees, [5, 50, 21]);
        // The new sender's own queue is never evicted for it.
        assert!(p.add(&l, signed_fee(3, 9, 1, 1_000, 1), 0).is_ok());
        let senders: Vec<Address> = p.pending().iter().map(|q| q.transfer.transfer.sender).collect();
        assert_eq!(senders, [addr(1), addr(3), addr(3)]);
    }

    #[test]
    fn old_transfers_expire() {
        let l = rich();
        let mut p = Mempool::new(MempoolLimits { max_age_ms: 1_000, ..FREE });
        p.add(&l, signed(1, 9, 1, 0), 0).unwrap();
        p.add(&l, signed(2, 9, 1, 0), 900).unwrap();
        assert_eq!(p.reconcile(&l, vec![], 1_500), 1);
        assert_eq!(p.pending()[0].transfer.transfer.sender, addr(2));
    }

    #[test]
    fn suggested_rate_rises_when_more_than_a_block_is_pending() {
        let l = rich();
        let mut p = Mempool::new(MempoolLimits::DEFAULT);
        assert_eq!(p.suggested_fee_rate(2, MAX_BLOCK_TRANSFER_BYTES), 1);
        let s = size() as u64;
        for (who, rate) in [(1, 5), (2, 3), (3, 2)] {
            p.add(&l, signed_fee(who, 9, 1, rate * s, 0), 0).unwrap();
        }
        assert_eq!(p.suggested_fee_rate(3, MAX_BLOCK_TRANSFER_BYTES), 1, "all fit");
        assert_eq!(p.suggested_fee_rate(2, MAX_BLOCK_TRANSFER_BYTES), 3, "beat the 2/byte cut-off");
    }

    #[test]
    fn saved_transfers_restore_and_bad_ones_are_skipped() {
        let l = rich();
        let mut p = Mempool::new(FREE);
        p.add(&l, signed(1, 9, 1, 0), 10).unwrap();
        p.add(&l, signed(1, 9, 1, 1), 20).unwrap();
        let mut saved = p.saved();
        saved[1].transfer.transfer.amount = 7;
        let mut q = Mempool::new(FREE);
        assert_eq!(q.restore(&l, saved, 30), (1, 1));
        assert_eq!(q.pending()[0].received_ms, 10, "arrival time survives a restart");
    }

    #[test]
    fn replacement_fee_rule() {
        assert_eq!(replacement_min_fee(0, 0), 1);
        assert_eq!(replacement_min_fee(1_000, 10), 1_100);
        assert_eq!(replacement_min_fee(1_000, 500), 1_500);
        assert!(replacement_fee_ok(1_100, 1_000, 10));
        assert!(!replacement_fee_ok(1_099, 1_000, 10));
        assert_eq!(replacement_min_fee(u64::MAX, 1), u64::MAX);
    }

    #[test]
    fn reorg_returns_transfers_to_the_pool() {
        let (mut l, mut p) = setup();
        p.add(&l, signed(1, 2, 10, 0), 0).unwrap();
        let txs = select_all(&l, &p);
        let a1 = mine_on(&mut l, txs, 9);
        p.reconcile(&l, vec![], 0);
        assert!(p.is_empty());

        // A heavier empty branch from genesis orphans a1.
        let b1 = mine_child(&l, None, vec![], 7, 0);
        l.add_block(b1.clone(), None).unwrap();
        let b2 = mine_child(&l, Some(&b1), vec![], 7, 0);
        let undone = match l.add_block(b2, None).unwrap() {
            crate::ledger::AddOutcome::Reorganized { undone, .. } => undone,
            other => panic!("{other:?}"),
        };
        assert_eq!(undone[0].id(), a1.id());
        let returned = undone.into_iter().flat_map(|b| b.transfers).collect();
        assert_eq!(p.reconcile(&l, returned, 0), 1, "the orphaned transfer is pending again");
        assert_eq!(l.balance(&addr(2)), 0);
    }

    #[test]
    fn reconcile_drops_transfers_invalidated_elsewhere() {
        // A block mined without this pool spends alice's nonce 0, so the pooled
        // nonce-0 transfer and the transfers depending on it become invalid.
        let (mut l, mut p) = setup();
        p.add(&l, signed(1, 2, 10, 0), 0).unwrap();
        p.add(&l, signed(1, 2, 10, 1), 0).unwrap();
        p.add(&l, signed(2, 3, 1, 0), 0).unwrap();
        mine_on(&mut l, vec![signed(1, 3, 95, 0)], 9);
        assert_eq!(p.reconcile(&l, vec![], 0), 0);
        assert_eq!(p.next_nonce(&l, &addr(1)), 1);
    }
}
