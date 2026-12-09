//! State commitments. A checkpoint block's header commits to the state it
//! builds on (accounts and finality after its parent). Validators sign
//! checkpoint ids, so once a checkpoint is finalized its state is proven by
//! the validator quorum, and a node can start from that state instead of
//! replaying every block (see `LedgerStore` snapshots).

use std::collections::BTreeMap;

use ql_core::Address;
use ql_core::hash::sha512;

use crate::finality::FinalityState;
use crate::ledger::Account;

const STATE_DOMAIN: &[u8] = b"QL-STATE-v1";

/// SHA-512 over the canonical encoding of every non-empty account (address
/// order) and the full finality state. Empty accounts are skipped so the
/// root does not depend on whether a node happens to keep them.
pub fn state_root(accounts: &BTreeMap<Address, Account>, finality: &FinalityState) -> Vec<u8> {
    let mut body = Vec::with_capacity(accounts.len() * 56 + 256);
    let live: Vec<(&Address, &Account)> = accounts.iter().filter(|(_, a)| **a != Account::default()).collect();
    body.extend_from_slice(&(live.len() as u64).to_be_bytes());
    for (addr, a) in live {
        body.extend_from_slice(&addr.0);
        body.extend_from_slice(&a.balance.to_be_bytes());
        body.extend_from_slice(&a.next_nonce.to_be_bytes());
        body.extend_from_slice(&a.locked.to_be_bytes());
    }
    body.extend_from_slice(&finality.commitment_bytes());
    sha512(&[STATE_DOMAIN, &body]).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finality::{Checkpoint, ValidatorSet, Vote};

    fn accounts() -> BTreeMap<Address, Account> {
        BTreeMap::from([
            (Address([1; 32]), Account { balance: 10, next_nonce: 1, locked: 0 }),
            (Address([2; 32]), Account { balance: 0, next_nonce: 0, locked: 5 }),
        ])
    }

    #[test]
    fn root_changes_with_every_field_and_ignores_empty_accounts() {
        let f = FinalityState::genesis([9; 64]);
        let base = state_root(&accounts(), &f);
        assert_eq!(base.len(), 64);
        let mut with_empty = accounts();
        with_empty.insert(Address([3; 32]), Account::default());
        assert_eq!(state_root(&with_empty, &f), base, "empty accounts do not count");
        for change in 0..3 {
            let mut a = accounts();
            let acct = a.get_mut(&Address([1; 32])).unwrap();
            match change {
                0 => acct.balance += 1,
                1 => acct.next_nonce += 1,
                _ => acct.locked += 1,
            }
            assert_ne!(state_root(&a, &f), base, "account field {change}");
        }
        let mut slashed = f.clone();
        slashed.slash(Address([2; 32])).unwrap();
        assert_ne!(state_root(&accounts(), &slashed), base, "slashing");
        // A counted vote changes the link tallies.
        let g = Checkpoint::new(0, [9; 64]);
        let vote = Vote { genesis_id: [9; 64], validator: Address([2; 32]), source: g, target: Checkpoint::new(2, [4; 64]) };
        let mut tallied = f.clone();
        tallied.count(&vote, 1, &ValidatorSet::default(), 2);
        assert_ne!(state_root(&accounts(), &tallied), base, "vote tallies");
    }

    #[test]
    fn finality_state_roundtrips_through_json() {
        let mut f = FinalityState::genesis([9; 64]);
        f.slash(Address([2; 32])).unwrap();
        let back: FinalityState = serde_json::from_str(&serde_json::to_string(&f).unwrap()).unwrap();
        assert_eq!(back, f);
        assert_eq!(state_root(&accounts(), &back), state_root(&accounts(), &f));
    }
}
