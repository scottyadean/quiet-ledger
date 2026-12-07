//! In-memory ledger state and validation rules.

use std::collections::{BTreeMap, BTreeSet};

use ql_core::supply::{credit, debit, within_cap};
use ql_core::{Address, Keypair, SignedTransfer};

use crate::block::{Block, Genesis};
use crate::error::LedgerError;

/// Whether `apply_transfer_rules` verifies the signature. The mempool verifies
/// once on admission and skips it when re-checking already-admitted transfers.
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

/// A block that passed `Ledger::check_block`, with the account state it produces.
#[derive(Debug, Clone)]
pub struct CheckedBlock {
    block: Block,
    accounts: BTreeMap<Address, Account>,
}

impl CheckedBlock {
    pub fn block(&self) -> &Block {
        &self.block
    }
}

/// Per-account state: balance and the next expected transaction number.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Account {
    pub balance: u64,
    pub next_nonce: u64,
}

#[derive(Debug, Clone)]
pub struct Ledger {
    genesis: Genesis,
    blocks: Vec<Block>,
    accounts: BTreeMap<Address, Account>,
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
        Ok(Ledger { genesis, blocks: Vec::new(), accounts })
    }

    pub fn genesis(&self) -> &Genesis {
        &self.genesis
    }

    pub fn chain_id(&self) -> &str {
        &self.genesis.chain_id
    }

    pub fn blocks(&self) -> &[Block] {
        &self.blocks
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

    /// Height the next block must have (genesis is height 0).
    pub fn next_height(&self) -> u64 {
        self.blocks.len() as u64 + 1
    }

    pub fn tip_hash(&self) -> Vec<u8> {
        self.blocks.last().map_or_else(|| self.genesis.hash(), |b| b.hash.clone())
    }

    /// Total coins in existence. Transfers move value, so this equals the genesis total.
    pub fn total_supply(&self) -> u64 {
        ql_core::supply::total_supply(self.accounts.values().map(|a| a.balance)).unwrap_or(u64::MAX)
    }

    /// Validate `st` against `accounts` and apply it in place.
    fn apply_transfer(
        genesis: &Genesis,
        accounts: &mut BTreeMap<Address, Account>,
        st: &SignedTransfer,
    ) -> Result<(), LedgerError> {
        apply_transfer_rules(genesis, accounts, &|_| Account::default(), st, SignatureCheck::Verify)
    }

    /// Validate a list of transfers against current state without changing it.
    fn simulate(&self, transfers: &[SignedTransfer]) -> Result<BTreeMap<Address, Account>, LedgerError> {
        if transfers.is_empty() {
            return Err(LedgerError::EmptyBlock);
        }
        let mut accounts = self.accounts.clone();
        for st in transfers {
            Self::apply_transfer(&self.genesis, &mut accounts, st)?;
        }
        Ok(accounts)
    }

    /// Check a single transfer would be accepted now.
    pub fn check_transfer(&self, st: &SignedTransfer) -> Result<(), LedgerError> {
        self.simulate(std::slice::from_ref(st)).map(|_| ())
    }

    /// Validator role: build and sign the next block from `transfers`. Does not append it.
    pub fn propose_block(
        &self,
        transfers: Vec<SignedTransfer>,
        timestamp_ms: u64,
        validator: &Keypair,
    ) -> Result<Block, LedgerError> {
        if !self.genesis.validator.matches(validator) {
            return Err(LedgerError::NotValidator);
        }
        self.simulate(&transfers)?;
        Block::build(self.next_height(), timestamp_ms, self.tip_hash(), transfers, validator)
            .map_err(|e| LedgerError::Signing(e.to_string()))
    }

    /// Fully validate `block` against the current tip without changing state.
    pub fn check_block(&self, block: &Block) -> Result<CheckedBlock, LedgerError> {
        let expected = self.next_height();
        if block.height != expected {
            return Err(LedgerError::BadHeight { expected, got: block.height });
        }
        if block.prev_hash != self.tip_hash() {
            return Err(LedgerError::BadPrevHash);
        }
        if !block.hash_is_valid() {
            return Err(LedgerError::BadBlockHash);
        }
        if !block.signature_is_valid(&self.genesis.validator) {
            return Err(LedgerError::BadValidatorSignature);
        }
        let accounts = self.simulate(&block.transfers)?;
        Ok(CheckedBlock { block: block.clone(), accounts })
    }

    /// Apply a block validated by `check_block`. Fails if the tip moved since.
    pub fn apply_checked(&mut self, checked: CheckedBlock) -> Result<(), LedgerError> {
        if checked.block.prev_hash != self.tip_hash() {
            return Err(LedgerError::BadPrevHash);
        }
        self.accounts = checked.accounts;
        self.blocks.push(checked.block);
        Ok(())
    }

    /// Verify `block` links to the tip and all its transfers are valid, then append it.
    pub fn append_block(&mut self, block: Block) -> Result<(), LedgerError> {
        let checked = self.check_block(&block)?;
        self.apply_checked(checked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::{Allocation, ValidatorKey};
    use ql_core::{MAX_SUPPLY_UNITS, Scheme, Transfer, TransferError};

    const CHAIN: &str = "ql-test";

    fn kp(byte: u8) -> Keypair {
        Scheme::MlDsa44.keypair_from_seed(vec![byte; 32]).unwrap()
    }

    fn validator() -> Keypair {
        kp(200)
    }

    fn genesis(allocs: &[(&Keypair, u64)]) -> Genesis {
        Genesis {
            chain_id: CHAIN.into(),
            allowed_schemes: vec![Scheme::MlDsa44],
            validator: ValidatorKey::of(&validator()),
            allocations: allocs.iter().map(|(k, a)| Allocation { address: Address::of(k), amount: *a }).collect(),
        }
    }

    fn signed(from: &Keypair, to: &Keypair, amount: u64, nonce: u64, chain: &str) -> SignedTransfer {
        let t = Transfer { chain_id: chain.into(), sender: Address::of(from), recipient: Address::of(to), amount, nonce };
        SignedTransfer::sign(t, from).unwrap()
    }

    fn setup() -> (Ledger, Keypair, Keypair) {
        let (a, b) = (kp(1), kp(2));
        (Ledger::new(genesis(&[(&a, 100), (&b, 0)])).unwrap(), a, b)
    }

    fn commit(l: &mut Ledger, txs: Vec<SignedTransfer>) -> Result<(), LedgerError> {
        let block = l.propose_block(txs, 0, &validator())?;
        l.append_block(block)
    }

    #[test]
    fn transfer_moves_balance() {
        let (mut l, a, b) = setup();
        commit(&mut l, vec![signed(&a, &b, 10, 0, CHAIN)]).unwrap();
        assert_eq!(l.balance(&Address::of(&a)), 90);
        assert_eq!(l.balance(&Address::of(&b)), 10);
        assert_eq!(l.next_nonce(&Address::of(&a)), 1);
        assert_eq!(l.total_supply(), 100);
    }

    #[test]
    fn replay_rejected() {
        let (mut l, a, b) = setup();
        let tx = signed(&a, &b, 10, 0, CHAIN);
        commit(&mut l, vec![tx.clone()]).unwrap();
        assert_eq!(commit(&mut l, vec![tx.clone()]), Err(LedgerError::BadNonce { expected: 1, got: 0 }));
        // Replay inside the same block is also rejected.
        let (l2, a, b) = setup();
        let tx = signed(&a, &b, 10, 0, CHAIN);
        assert!(matches!(l2.propose_block(vec![tx.clone(), tx], 0, &validator()), Err(LedgerError::BadNonce { .. })));
    }

    #[test]
    fn future_nonce_rejected() {
        let (l, a, b) = setup();
        assert_eq!(l.check_transfer(&signed(&a, &b, 10, 5, CHAIN)), Err(LedgerError::BadNonce { expected: 0, got: 5 }));
    }

    #[test]
    fn wrong_chain_rejected() {
        let (l, a, b) = setup();
        assert!(matches!(l.check_transfer(&signed(&a, &b, 10, 0, "other-chain")), Err(LedgerError::WrongChain { .. })));
    }

    #[test]
    fn overspend_rejected() {
        let (mut l, a, b) = setup();
        assert_eq!(
            l.check_transfer(&signed(&a, &b, 101, 0, CHAIN)),
            Err(LedgerError::InsufficientFunds { balance: 100, amount: 101 })
        );
        // Two transfers that together overspend.
        assert!(matches!(
            commit(&mut l, vec![signed(&a, &b, 60, 0, CHAIN), signed(&a, &b, 60, 1, CHAIN)]),
            Err(LedgerError::InsufficientFunds { balance: 40, amount: 60 })
        ));
        assert_eq!(l.balance(&Address::of(&a)), 100, "failed block must not change state");
    }

    #[test]
    fn modified_transfer_rejected() {
        let (l, a, b) = setup();
        let mut tx = signed(&a, &b, 10, 0, CHAIN);
        tx.transfer.amount = 50;
        assert_eq!(l.check_transfer(&tx), Err(LedgerError::Transfer(TransferError::BadSignature)));
    }

    #[test]
    fn stolen_funds_rejected() {
        // b tries to spend a's balance by naming a as sender with b's key.
        let (l, a, b) = setup();
        let mut tx = signed(&b, &a, 1, 0, CHAIN);
        tx.transfer.sender = Address::of(&a);
        tx.transfer.recipient = Address::of(&b);
        assert_eq!(l.check_transfer(&tx), Err(LedgerError::Transfer(TransferError::KeyMismatch)));
    }

    #[test]
    fn genesis_rules() {
        let (a, b) = (kp(1), kp(2));
        assert_eq!(Ledger::new(genesis(&[(&a, MAX_SUPPLY_UNITS), (&b, 1)])).unwrap_err(), LedgerError::SupplyCapExceeded);
        assert_eq!(Ledger::new(genesis(&[(&a, u64::MAX), (&b, 1)])).unwrap_err(), LedgerError::SupplyCapExceeded);
        assert!(Ledger::new(genesis(&[(&a, MAX_SUPPLY_UNITS)])).is_ok());
        assert!(matches!(Ledger::new(genesis(&[(&a, 1), (&a, 1)])), Err(LedgerError::DuplicateAllocation(_))));
        let mut g = genesis(&[(&a, 1)]);
        g.chain_id.clear();
        assert_eq!(Ledger::new(g).unwrap_err(), LedgerError::EmptyChainId);
    }

    #[test]
    fn block_link_rules() {
        let (mut l, a, b) = setup();
        let good = l.propose_block(vec![signed(&a, &b, 10, 0, CHAIN)], 0, &validator()).unwrap();

        let mut bad = good.clone();
        bad.height = 5;
        assert!(matches!(l.append_block(bad), Err(LedgerError::BadHeight { .. })));

        let mut bad = good.clone();
        bad.prev_hash = vec![0; 64];
        assert_eq!(l.append_block(bad), Err(LedgerError::BadPrevHash));

        let mut bad = good.clone();
        bad.timestamp_ms = 99;
        assert_eq!(l.append_block(bad), Err(LedgerError::BadBlockHash));

        assert_eq!(l.propose_block(vec![], 0, &validator()), Err(LedgerError::EmptyBlock));

        l.append_block(good.clone()).unwrap();
        assert_eq!(l.tip_hash(), good.hash);
        assert_eq!(good.prev_hash, l.genesis().hash());
    }

    #[test]
    fn disallowed_scheme_rejected() {
        let a = Scheme::SlhDsaSha2_128s.keypair_from_seed(vec![3; 48]).unwrap();
        let b = kp(2);
        let l = Ledger::new(genesis(&[(&a, 100)])).unwrap();
        let tx = signed(&a, &b, 10, 0, CHAIN);
        assert_eq!(l.check_transfer(&tx), Err(LedgerError::SchemeNotAllowed("SLH-DSA-SHA2-128s")));
    }

    #[test]
    fn allowlist_rules() {
        let a = kp(1);
        let mut g = genesis(&[(&a, 1)]);
        g.allowed_schemes.clear();
        assert_eq!(Ledger::new(g.clone()).unwrap_err(), LedgerError::NoAllowedSchemes);
        g.allowed_schemes = vec![Scheme::MlDsa44, Scheme::MlDsa44];
        assert_eq!(Ledger::new(g).unwrap_err(), LedgerError::DuplicateScheme("ML-DSA-44"));
    }

    #[test]
    fn only_validator_can_produce_blocks() {
        let (mut l, a, b) = setup();
        let tx = signed(&a, &b, 10, 0, CHAIN);
        // A wallet key cannot propose.
        assert_eq!(l.propose_block(vec![tx.clone()], 0, &a), Err(LedgerError::NotValidator));

        // A block built and signed by an impostor fails on append.
        let forged = Block::build(1, 0, l.tip_hash(), vec![tx.clone()], &kp(201)).unwrap();
        assert_eq!(l.append_block(forged), Err(LedgerError::BadValidatorSignature));

        // Tampered signature.
        let mut good = l.propose_block(vec![tx], 0, &validator()).unwrap();
        good.validator_signature[5] ^= 1;
        assert_eq!(l.append_block(good.clone()), Err(LedgerError::BadValidatorSignature));
        good.validator_signature[5] ^= 1;
        l.append_block(good).unwrap();
    }

    #[test]
    fn genesis_hash_commits_to_validator_and_allowlist() {
        let a = kp(1);
        let g = genesis(&[(&a, 1)]);
        let mut g2 = g.clone();
        g2.validator = ValidatorKey::of(&kp(201));
        assert_ne!(g.hash(), g2.hash());
        let mut g3 = g.clone();
        g3.allowed_schemes.push(Scheme::SlhDsaSha2_128s);
        assert_ne!(g.hash(), g3.hash());
    }
}
