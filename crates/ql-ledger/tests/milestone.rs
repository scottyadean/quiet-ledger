//! First milestone on proof of work, end to end with SLH-DSA-SHA2-128s:
//! two wallets at 100 / 0, one signed transfer of 10 mined into a block,
//! balances 90 / 10, still 90 / 10 after reopening the file and replaying
//! from genesis. Plus persistence of side branches and tamper detection.

use ql_core::{Address, Keypair, Scheme, SignedTransfer, Transfer};
use ql_ledger::{AddOutcome, Allocation, Block, FinalityParams, Genesis, LedgerError, LedgerStore, PowParams, mine_next};

const T0: u64 = 1_700_000_000;

fn genesis(chain_id: &str, allocations: Vec<Allocation>) -> Genesis {
    Genesis {
        chain_id: chain_id.into(),
        allowed_schemes: Scheme::ALL.to_vec(),
        pow: PowParams { target_block_secs: 60, initial_difficulty: 4 },
        finality: FinalityParams::MAINNET,
        timestamp: T0,
        allocations,
    }
}

fn transfer(chain: &str, from: &Keypair, to: Address, amount: u64, nonce: u64) -> SignedTransfer {
    let t = Transfer::new(chain, Address::of(from), to, amount, 0, nonce);
    SignedTransfer::sign(t, from).unwrap()
}

/// Mine the next block on the store's main chain and add it.
fn mine(store: &mut LedgerStore, txs: Vec<SignedTransfer>, miner: Address) -> Block {
    let now = T0 + 60 * (store.ledger().height() + 1);
    let block = mine_next(store.ledger(), txs, miner, now).unwrap();
    store.add_block(block.clone(), None).unwrap();
    block
}

#[test]
fn transfer_survives_restart_and_replay() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    let alice = Scheme::SlhDsaSha2_128s.generate().unwrap();
    let bob = Scheme::SlhDsaSha2_128s.generate().unwrap();
    let (a, b) = (Address::of(&alice), Address::of(&bob));

    let g = genesis("ql-local", vec![Allocation::new(a, 100), Allocation::new(b, 0)]);
    let mut store = LedgerStore::create(&path, g).unwrap();
    let st = transfer("ql-local", &alice, b, 10, 0);
    mine(&mut store, vec![st.clone()], a);
    assert_eq!((store.ledger().balance(&a), store.ledger().balance(&b)), (90, 10));

    // Replaying the same signed transfer is rejected.
    assert!(matches!(store.ledger().check_transfer(&st), Err(LedgerError::BadNonce { .. })));
    let tip = store.ledger().tip_id();
    drop(store);

    let reopened = LedgerStore::open(&path).unwrap();
    assert_eq!((reopened.ledger().balance(&a), reopened.ledger().balance(&b)), (90, 10));
    assert_eq!(reopened.ledger().tip_id(), tip);
}

#[test]
fn side_branches_and_fork_choice_survive_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    let alice = Scheme::MlDsa44.generate().unwrap();
    let a = Address::of(&alice);
    let mut store = LedgerStore::create(&path, genesis("c", vec![Allocation::new(a, 100)])).unwrap();

    let main1 = mine(&mut store, vec![], a);
    mine(&mut store, vec![], a);

    // A competing branch from block 1, built on a copy of the ledger.
    let mut fork = store.ledger().clone();
    let side = {
        // Mine the competing branch on a ledger that only has block 1.
        let mut l = ql_ledger::Ledger::new(store.ledger().genesis().clone()).unwrap();
        l.add_block(main1.clone(), None).unwrap();
        let mut out = Vec::new();
        for i in 0..3 {
            let b = mine_next(&l, vec![], Address([9; 32]), T0 + 60 * (2 + i) + 7).unwrap();
            l.add_block(b.clone(), None).unwrap();
            out.push(b);
        }
        out
    };
    let mut outcomes = Vec::new();
    for b in &side {
        outcomes.push(store.add_block(b.clone(), None).unwrap());
        fork.add_block(b.clone(), None).unwrap();
    }
    // Equal work stays on the first-seen branch; one more block switches.
    assert_eq!(outcomes[0], AddOutcome::SideBranch);
    assert!(matches!(outcomes[1], AddOutcome::Reorganized { depth: 1, .. }));
    assert_eq!(outcomes[2], AddOutcome::Extended);
    let tip = store.ledger().tip_id();
    assert_eq!(tip, side[2].id());
    let stored = store.ledger().stored_blocks();
    drop(store);

    let reopened = LedgerStore::open(&path).unwrap();
    assert_eq!(reopened.ledger().tip_id(), tip);
    assert_eq!(reopened.ledger().stored_blocks(), stored);
    assert_eq!(fork.tip_id(), tip);
}

#[test]
fn tampered_file_fails_replay() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    let alice = Scheme::MlDsa44.generate().unwrap();
    let bob = Address::of(&Scheme::MlDsa44.generate().unwrap());
    let a = Address::of(&alice);
    let mut store = LedgerStore::create(&path, genesis("c", vec![Allocation::new(a, 100)])).unwrap();
    mine(&mut store, vec![transfer("c", &alice, bob, 10, 0)], a);
    drop(store);

    // Change the amount on disk from 10 to 99: the signature no longer verifies.
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replace("\"amount\":10", "\"amount\":99")).unwrap();
    assert!(matches!(LedgerStore::open(&path), Err(LedgerError::Corrupt { line: 2, .. })));

    // Raising a genesis allocation changes the genesis id, so block 1 no longer links.
    std::fs::write(&path, text.replace("\"amount\":100", "\"amount\":1000")).unwrap();
    assert!(matches!(LedgerStore::open(&path), Err(LedgerError::Corrupt { line: 2, .. })));

    // Raising the miner's reward breaks the proof of work and the reward rule.
    std::fs::write(&path, text.replacen("\"reward\":", "\"reward\":1", 1)).unwrap();
    assert!(matches!(LedgerStore::open(&path), Err(LedgerError::Corrupt { line: 2, .. })));
}

#[test]
fn create_refuses_to_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    LedgerStore::create(&path, genesis("c", vec![])).unwrap();
    assert!(LedgerStore::create(&path, genesis("c", vec![])).is_err());
}

#[test]
fn unfinished_last_line_is_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    let mut store = LedgerStore::create(&path, genesis("c", vec![])).unwrap();
    mine(&mut store, vec![], Address([1; 32]));
    drop(store);

    let mut text = std::fs::read_to_string(&path).unwrap();
    let complete = text.len();
    text.push_str("{\"header\":{\"version\":1,\"hei");
    std::fs::write(&path, text).unwrap();
    assert_eq!(LedgerStore::open(&path).unwrap().ledger().height(), 1);
    assert_eq!(std::fs::read(&path).unwrap().len(), complete, "unfinished record truncated on open");
}

#[test]
fn invalid_block_is_not_written() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    let mut store = LedgerStore::create(&path, genesis("c", vec![])).unwrap();
    let mut block = mine_next(store.ledger(), vec![], Address([1; 32]), T0 + 60).unwrap();
    block.header.reward += 1;
    let before = std::fs::read_to_string(&path).unwrap();
    assert!(store.add_block(block, None).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
}
