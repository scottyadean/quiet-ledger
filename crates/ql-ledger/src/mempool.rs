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

    /// Rebuild against the ledger after a block was appended: drop transfers the
    /// block included and any that are no longer valid. Returns how many were dropped
    /// for being invalid (not counting included ones).
    pub fn reconcile(&mut self, ledger: &Ledger) -> usize {
        let included: HashSet<[u8; 64]> =
            ledger.blocks().last().map(|b| b.transfers.iter().map(SignedTransfer::id).collect()).unwrap_or_default();
        let old = std::mem::take(&mut self.pending);
        self.ids.clear();
        self.projected.clear();
        self.per_sender.clear();

        let mut dropped = 0;
        for p in old {
            if included.contains(&p.id) {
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
                dropped += 1;
                continue;
            }
            *self.per_sender.entry(p.transfer.transfer.sender).or_default() += 1;
            self.ids.insert(p.id);
            self.pending.push(p);
        }
        dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::{Allocation, Genesis, ValidatorKey};
    use ql_core::{Keypair, Scheme, Transfer, TransferError};

    const CHAIN: &str = "ql-test";

    fn kp(byte: u8) -> Keypair {
        Scheme::MlDsa44.keypair_from_seed(vec![byte; 32]).unwrap()
    }

    fn validator() -> Keypair {
        kp(200)
    }

    fn signed(from: &Keypair, to: &Keypair, amount: u64, nonce: u64) -> SignedTransfer {
        let t = Transfer { chain_id: CHAIN.into(), sender: Address::of(from), recipient: Address::of(to), amount, nonce };
        SignedTransfer::sign(t, from).unwrap()
    }

    fn setup() -> (Ledger, Mempool, Keypair, Keypair, Keypair) {
        let (a, b, c) = (kp(1), kp(2), kp(3));
        let g = Genesis {
            chain_id: CHAIN.into(),
            allowed_schemes: vec![Scheme::MlDsa44],
            validator: ValidatorKey::of(&validator()),
            allocations: vec![
                Allocation { address: Address::of(&a), amount: 100 },
                Allocation { address: Address::of(&b), amount: 0 },
            ],
        };
        (Ledger::new(g).unwrap(), Mempool::new(MempoolLimits::DEFAULT), a, b, c)
    }

    fn commit(ledger: &mut Ledger, pool: &mut Mempool, max: usize) {
        let block = ledger.propose_block(pool.select(max), 0, &validator()).unwrap();
        ledger.append_block(block).unwrap();
        pool.reconcile(ledger);
    }

    #[test]
    fn sequential_nonces_from_one_sender() {
        let (l, mut p, a, b, _) = setup();
        for n in 0..3 {
            assert_eq!(p.next_nonce(&l, &Address::of(&a)), n);
            p.add(&l, signed(&a, &b, 10, n), 0).unwrap();
        }
        assert_eq!(p.len(), 3);
        assert_eq!(p.projected_account(&l, &Address::of(&a)).balance, 70);
        assert_eq!(p.projected_account(&l, &Address::of(&b)).balance, 30);
        // Ledger itself is unchanged until a block is committed.
        assert_eq!(l.balance(&Address::of(&a)), 100);
    }

    #[test]
    fn nonce_gap_and_duplicate_rejected() {
        let (l, mut p, a, b, _) = setup();
        assert_eq!(p.add(&l, signed(&a, &b, 1, 1), 0), Err(LedgerError::BadNonce { expected: 0, got: 1 }));
        let tx = signed(&a, &b, 1, 0);
        p.add(&l, tx.clone(), 0).unwrap();
        assert_eq!(p.add(&l, tx, 0), Err(LedgerError::DuplicateTransfer));
    }

    #[test]
    fn overspend_across_pending_rejected() {
        let (l, mut p, a, b, _) = setup();
        p.add(&l, signed(&a, &b, 60, 0), 0).unwrap();
        assert_eq!(p.add(&l, signed(&a, &b, 60, 1), 0), Err(LedgerError::InsufficientFunds { balance: 40, amount: 60 }));
    }

    #[test]
    fn spending_pending_incoming_funds_allowed() {
        let (mut l, mut p, a, b, c) = setup();
        p.add(&l, signed(&a, &b, 10, 0), 0).unwrap();
        p.add(&l, signed(&b, &c, 4, 0), 0).unwrap();
        commit(&mut l, &mut p, 100);
        assert_eq!(l.balance(&Address::of(&b)), 6);
        assert_eq!(l.balance(&Address::of(&c)), 4);
        assert!(p.is_empty());
    }

    #[test]
    fn bad_signature_rejected_on_admission() {
        let (l, mut p, a, b, _) = setup();
        let mut tx = signed(&a, &b, 10, 0);
        tx.transfer.amount = 11;
        assert_eq!(p.add(&l, tx, 0), Err(LedgerError::Transfer(TransferError::BadSignature)));
        assert!(p.is_empty());
    }

    #[test]
    fn limits_enforced() {
        let (l, _, a, b, _) = setup();
        let mut p = Mempool::new(MempoolLimits { max_pending: 10, max_per_sender: 2 });
        p.add(&l, signed(&a, &b, 1, 0), 0).unwrap();
        p.add(&l, signed(&a, &b, 1, 1), 0).unwrap();
        assert_eq!(p.add(&l, signed(&a, &b, 1, 2), 0), Err(LedgerError::SenderLimit));

        let mut p = Mempool::new(MempoolLimits { max_pending: 1, max_per_sender: 10 });
        p.add(&l, signed(&a, &b, 1, 0), 0).unwrap();
        assert_eq!(p.add(&l, signed(&a, &b, 1, 1), 0), Err(LedgerError::MempoolFull));
    }

    #[test]
    fn select_takes_oldest_and_leaves_rest_valid() {
        let (mut l, mut p, a, b, _) = setup();
        for n in 0..5 {
            p.add(&l, signed(&a, &b, 1, n), 0).unwrap();
        }
        commit(&mut l, &mut p, 2);
        assert_eq!(l.blocks()[0].transfers.len(), 2);
        assert_eq!(p.len(), 3);
        assert_eq!(p.next_nonce(&l, &Address::of(&a)), 5);
        commit(&mut l, &mut p, 100);
        assert_eq!(l.balance(&Address::of(&b)), 5);
        assert!(p.is_empty());
    }

    #[test]
    fn reconcile_drops_transfers_invalidated_elsewhere() {
        // A block produced without this pool (e.g. by another path) spends a's
        // nonce 0, so the pooled nonce-0 transfer and its dependants become invalid.
        let (mut l, mut p, a, b, c) = setup();
        p.add(&l, signed(&a, &b, 10, 0), 0).unwrap();
        p.add(&l, signed(&a, &b, 10, 1), 0).unwrap();
        p.add(&l, signed(&b, &c, 1, 0), 0).unwrap();
        let other = l.propose_block(vec![signed(&a, &c, 95, 0)], 0, &validator()).unwrap();
        l.append_block(other).unwrap();
        let dropped = p.reconcile(&l);
        assert_eq!(dropped, 3);
        assert!(p.is_empty());
        assert_eq!(p.next_nonce(&l, &Address::of(&a)), 1);
    }
}
