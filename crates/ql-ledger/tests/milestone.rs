//! First milestone, end to end with SLH-DSA-SHA2-128s:
//! two wallets at 100 / 0, one signed transfer of 10, balances 90 / 10,
//! still 90 / 10 after reopening the file and replaying from genesis.

use ql_core::{Address, Keypair, Scheme, SignedTransfer, Transfer};
use ql_ledger::{Allocation, Genesis, LedgerError, LedgerStore, ValidatorKey};

fn genesis(chain_id: &str, validator: &Keypair, allocations: Vec<Allocation>) -> Genesis {
    Genesis {
        chain_id: chain_id.into(),
        allowed_schemes: Scheme::ALL.to_vec(),
        validator: ValidatorKey::of(validator),
        allocations,
    }
}

#[test]
fn transfer_survives_restart_and_replay() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");

    let alice = Scheme::SlhDsaSha2_128s.generate().unwrap();
    let bob = Scheme::SlhDsaSha2_128s.generate().unwrap();
    let (a, b) = (Address::of(&alice), Address::of(&bob));

    let validator = Scheme::MlDsa44.generate().unwrap();
    let g = genesis(
        "ql-local",
        &validator,
        vec![Allocation { address: a, amount: 100 }, Allocation { address: b, amount: 0 }],
    );
    let mut store = LedgerStore::create(&path, g).unwrap();

    let t = Transfer { chain_id: "ql-local".into(), sender: a, recipient: b, amount: 10, nonce: 0 };
    let st = SignedTransfer::sign(t, &alice).unwrap();
    store.commit(vec![st.clone()], 1, &validator).unwrap();
    assert_eq!((store.ledger().balance(&a), store.ledger().balance(&b)), (90, 10));

    // Replay of the same signed transfer is rejected and not persisted.
    assert!(matches!(store.commit(vec![st], 2, &validator), Err(LedgerError::BadNonce { .. })));
    drop(store);

    let reopened = LedgerStore::open(&path).unwrap();
    assert_eq!((reopened.ledger().balance(&a), reopened.ledger().balance(&b)), (90, 10));
    assert_eq!(reopened.ledger().blocks().len(), 1);
}

#[test]
fn tampered_file_fails_replay() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    let alice = Scheme::MlDsa44.generate().unwrap();
    let bob = Scheme::MlDsa44.generate().unwrap();
    let (a, b) = (Address::of(&alice), Address::of(&bob));
    let validator = Scheme::MlDsa44.generate().unwrap();
    let g = genesis("c", &validator, vec![Allocation { address: a, amount: 100 }]);
    let mut store = LedgerStore::create(&path, g).unwrap();
    let t = Transfer { chain_id: "c".into(), sender: a, recipient: b, amount: 10, nonce: 0 };
    store.commit(vec![SignedTransfer::sign(t, &alice).unwrap()], 1, &validator).unwrap();
    drop(store);

    // Change the amount on disk from 10 to 99.
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replace("\"amount\":10", "\"amount\":99")).unwrap();
    assert!(matches!(LedgerStore::open(&path), Err(LedgerError::Corrupt { line: 2, .. })));

    // Raising a genesis allocation is also detected: it breaks block 1's prev_hash link.
    std::fs::write(&path, text.replace("\"amount\":100", "\"amount\":1000")).unwrap();
    assert!(matches!(LedgerStore::open(&path), Err(LedgerError::Corrupt { line: 2, .. })));
}

#[test]
fn create_refuses_to_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    let g = genesis("c", &Scheme::MlDsa44.generate().unwrap(), vec![]);
    LedgerStore::create(&path, g.clone()).unwrap();
    assert!(LedgerStore::create(&path, g).is_err());
}

#[test]
fn unfinished_last_line_is_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    let alice = Scheme::MlDsa44.generate().unwrap();
    let bob = Scheme::MlDsa44.generate().unwrap();
    let validator = Scheme::MlDsa44.generate().unwrap();
    let (a, b) = (Address::of(&alice), Address::of(&bob));
    let g = genesis("c", &validator, vec![Allocation { address: a, amount: 100 }]);
    let mut store = LedgerStore::create(&path, g).unwrap();
    let t = Transfer { chain_id: "c".into(), sender: a, recipient: b, amount: 10, nonce: 0 };
    store.commit(vec![SignedTransfer::sign(t, &alice).unwrap()], 1, &validator).unwrap();
    drop(store);

    // Simulate a reader catching a block half-written.
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str("{\"height\":2,\"timest");
    std::fs::write(&path, text).unwrap();
    let store = LedgerStore::open(&path).unwrap();
    assert_eq!(store.ledger().blocks().len(), 1);
    assert_eq!(store.ledger().balance(&b), 10);
}

#[test]
fn append_rejects_invalid_block_without_writing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    let alice = Scheme::MlDsa44.generate().unwrap();
    let bob = Scheme::MlDsa44.generate().unwrap();
    let validator = Scheme::MlDsa44.generate().unwrap();
    let (a, b) = (Address::of(&alice), Address::of(&bob));
    let g = genesis("c", &validator, vec![Allocation { address: a, amount: 100 }]);
    let mut store = LedgerStore::create(&path, g).unwrap();
    let t = Transfer { chain_id: "c".into(), sender: a, recipient: b, amount: 10, nonce: 0 };
    let block = store.ledger().propose_block(vec![SignedTransfer::sign(t, &alice).unwrap()], 1, &validator).unwrap();

    let before = std::fs::read_to_string(&path).unwrap();
    let mut bad = block.clone();
    bad.validator_signature[0] ^= 1;
    assert_eq!(store.append(bad), Err(LedgerError::BadValidatorSignature));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);

    store.append(block).unwrap();
    drop(store);
    assert_eq!(LedgerStore::open(&path).unwrap().ledger().balance(&b), 10);
}
