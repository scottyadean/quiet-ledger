//! Pending transfers waiting for the next block.
//!
//! Transfers are kept in arrival order. A transfer is admitted only if it is
//! valid on top of the ledger plus every transfer already pending, so any
//! prefix of the pool is a valid block. Signatures are verified once, on
//! admission.

use std::collections::{BTreeMap, HashSet};

use ql_core::{Address, SignedTransfer};

use crate::error::LedgerError;
use crate::ledger::{Account, Ledger, SignatureCheck, apply_transfer_rules};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MempoolLimits {
    /// Total pending transfers.
    pub max_pending: usize,
    /// Pending transfers per sender, so one account cannot fill the pool.
    pub max_per_sender: usize,
}

impl MempoolLimits {
    pub const DEFAULT: MempoolLimits = MempoolLimits { max_pending: 5_000, max_per_sender: 64 };
}

/// A transfer in the pool, with the time it arrived.
#[derive(Debug, Clone)]
pub struct PendingTransfer {
    pub transfer: SignedTransfer,
    pub id: [u8; 64],
    pub received_ms: u64,
}

#[derive(Debug, Clone)]
pub struct Mempool {
    limits: MempoolLimits,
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

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn pending(&self) -> &[PendingTransfer] {
        &self.pending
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
        self.pending.iter().map(|p| p.transfer.wire_size()).sum()
    }

    /// Validate `st` on top of the ledger and pending transfers, then admit it.
    pub fn add(&mut self, ledger: &Ledger, st: SignedTransfer, received_ms: u64) -> Result<[u8; 64], LedgerError> {
        let id = st.id();
        if self.ids.contains(&id) {
            return Err(LedgerError::DuplicateTransfer);
        }
        if self.pending.len() >= self.limits.max_pending {
            return Err(LedgerError::MempoolFull);
        }
        let sender = st.transfer.sender;
        if self.per_sender.get(&sender).copied().unwrap_or(0) >= self.limits.max_per_sender {
            return Err(LedgerError::SenderLimit);
        }
        apply_transfer_rules(
            ledger.genesis(),
            &mut self.projected,
            &|a| ledger.account(a),
            &st,
            SignatureCheck::Verify,
        )?;
        *self.per_sender.entry(sender).or_default() += 1;
        self.ids.insert(id);
        self.pending.push(PendingTransfer { transfer: st, id, received_ms });
        Ok(id)
    }

    /// The oldest `max` transfers. Valid as a block because of how they were admitted.
    pub fn select(&self, max: usize) -> Vec<SignedTransfer> {
        self.pending.iter().take(max).map(|p| p.transfer.clone()).collect()
    }

    /// Rebuild against the ledger after its main chain changed. Transfers in
    /// `returned` (from blocks a reorganization removed) go back in first,
    /// since they were sent earlier. Anything now invalid is dropped; that
    /// includes transfers the new blocks included, whose transaction numbers
    /// are now used. Returns how many transfers remain pending.
    pub fn reconcile(&mut self, ledger: &Ledger, returned: Vec<SignedTransfer>, now_ms: u64) -> usize {
        let old = std::mem::take(&mut self.pending);
        self.ids.clear();
        self.projected.clear();
        self.per_sender.clear();

        let returned = returned.into_iter().map(|st| PendingTransfer { id: st.id(), transfer: st, received_ms: now_ms });
        for p in returned.chain(old) {
            if self.ids.contains(&p.id) || self.pending.len() >= self.limits.max_pending {
                continue;
            }
            let ok = apply_transfer_rules(
                ledger.genesis(),
                &mut self.projected,
                &|a| ledger.account(a),
                &p.transfer,
                SignatureCheck::AlreadyVerified,
            );
            if ok.is_err() {
                continue;
            }
            *self.per_sender.entry(p.transfer.transfer.sender).or_default() += 1;
            self.ids.insert(p.id);
            self.pending.push(p);
        }
        self.pending.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::test_util::*;
    use ql_core::TransferError;

    fn setup() -> (Ledger, Mempool) {
        (Ledger::new(genesis(&[(1, 100), (2, 0)])).unwrap(), Mempool::new(MempoolLimits::DEFAULT))
    }

    fn commit(l: &mut Ledger, pool: &mut Mempool, max: usize) {
        mine_on(l, pool.select(max), 9);
        pool.reconcile(l, vec![], 0);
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
    fn spending_pending_incoming_funds_allowed() {
        let (mut l, mut p) = setup();
        p.add(&l, signed(1, 2, 10, 0), 0).unwrap();
        p.add(&l, signed(2, 3, 4, 0), 0).unwrap();
        commit(&mut l, &mut p, 100);
        assert_eq!((l.balance(&addr(2)), l.balance(&addr(3))), (6, 4));
        assert!(p.is_empty());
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
        let mut p = Mempool::new(MempoolLimits { max_pending: 10, max_per_sender: 2 });
        p.add(&l, signed(1, 2, 1, 0), 0).unwrap();
        p.add(&l, signed(1, 2, 1, 1), 0).unwrap();
        assert_eq!(p.add(&l, signed(1, 2, 1, 2), 0), Err(LedgerError::SenderLimit));
        let mut p = Mempool::new(MempoolLimits { max_pending: 1, max_per_sender: 10 });
        p.add(&l, signed(1, 2, 1, 0), 0).unwrap();
        assert_eq!(p.add(&l, signed(1, 2, 1, 1), 0), Err(LedgerError::MempoolFull));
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
    fn reorg_returns_transfers_to_the_pool() {
        let (mut l, mut p) = setup();
        p.add(&l, signed(1, 2, 10, 0), 0).unwrap();
        let a1 = mine_on(&mut l, p.select(10), 9);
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
