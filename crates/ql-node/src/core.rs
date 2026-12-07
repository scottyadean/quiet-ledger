//! Chain state of a running node: the proof-of-work ledger, the mempool, and
//! recently seen transfer ids. Every change is published on an event channel
//! that the network layer gossips to peers, and bumps a generation counter
//! that miners watch so they restart on a new tip.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::broadcast;

use ql_core::{Address, SignedTransfer};
use ql_ledger::{
    AddOutcome, Block, BlockHeader, BlockId, Genesis, Ledger, LedgerError, LedgerStore, MAX_BLOCK_TRANSFERS, Mempool,
    MempoolLimits,
};

use crate::seen::{Id, SeenSet};

/// Where a transfer or block came from. Gossip never sends an item back to its source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Local,
    Peer(String),
}

#[derive(Debug, Clone)]
pub enum Event {
    NewTransfer { id: Id, source: Source },
    /// The main chain has a new tip (extended or reorganized).
    NewTip { height: u64, source: Source },
}

#[derive(Debug, Clone, Copy)]
pub struct CoreConfig {
    pub limits: MempoolLimits,
    pub seen_capacity: usize,
}

impl CoreConfig {
    pub const DEFAULT: CoreConfig = CoreConfig { limits: MempoolLimits::DEFAULT, seen_capacity: 100_000 };
}

/// Main-chain tip summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tip {
    pub height: u64,
    pub id: BlockId,
    pub cumulative_work: u128,
}

struct State {
    store: LedgerStore,
    mempool: Mempool,
    seen: SeenSet,
}

pub struct NodeCore {
    config: CoreConfig,
    state: Mutex<State>,
    events: broadcast::Sender<Event>,
    /// Bumped whenever the tip or the mempool changes.
    generation: AtomicU64,
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

pub fn now_secs() -> u64 {
    now_ms() / 1000
}

/// 16-byte big-endian encoding of cumulative work for the wire.
pub fn work_to_bytes(work: u128) -> Vec<u8> {
    work.to_be_bytes().to_vec()
}

/// Inverse of `work_to_bytes`; malformed input reads as zero work.
pub fn work_from_bytes(bytes: &[u8]) -> u128 {
    <[u8; 16]>::try_from(bytes).map(u128::from_be_bytes).unwrap_or(0)
}

impl NodeCore {
    pub fn new(store: LedgerStore, config: CoreConfig) -> Arc<Self> {
        let (events, _) = broadcast::channel(4096);
        let state = State { store, mempool: Mempool::new(config.limits), seen: SeenSet::new(config.seen_capacity) };
        Arc::new(NodeCore { config, state: Mutex::new(state), events, generation: AtomicU64::new(0) })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // Every update is applied atomically, so state stays consistent even if
        // a holder panicked; recover instead of failing every later call.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn publish(&self, e: Event) {
        self.generation.fetch_add(1, Ordering::Relaxed);
        // No subscribers (e.g. no network running) is fine.
        let _ = self.events.send(e);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    /// Changes whenever the tip or the mempool changes; miners rebuild templates on change.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    pub fn config(&self) -> &CoreConfig {
        &self.config
    }

    /// Read ledger and mempool together under one lock.
    pub fn with_state<R>(&self, f: impl FnOnce(&Ledger, &Mempool) -> R) -> R {
        let s = self.state();
        f(s.store.ledger(), &s.mempool)
    }

    pub fn genesis(&self) -> Genesis {
        self.state().store.ledger().genesis().clone()
    }

    pub fn tip(&self) -> Tip {
        let s = self.state();
        let l = s.store.ledger();
        Tip { height: l.height(), id: l.tip_id(), cumulative_work: l.cumulative_work() }
    }

    pub fn locator(&self) -> Vec<BlockId> {
        self.state().store.ledger().locator()
    }

    pub fn blocks_after(&self, locator: &[BlockId], limit: usize) -> Vec<Block> {
        self.state().store.ledger().blocks_after_locator(locator, limit)
    }

    /// True if this transfer id was already processed (accepted, rejected or included).
    pub fn has_seen(&self, id: &Id) -> bool {
        self.state().seen.contains(id)
    }

    /// Admit a transfer to the mempool and announce it.
    pub fn submit(&self, st: SignedTransfer, source: Source) -> Result<Id, LedgerError> {
        let id = {
            let mut guard = self.state();
            let State { store, mempool, seen } = &mut *guard;
            seen.insert(st.id());
            mempool.add(store.ledger(), st, now_ms())?
        };
        self.publish(Event::NewTransfer { id, source });
        Ok(id)
    }

    /// Pending transfers with the given ids (for peers fetching after an announce).
    pub fn pending_by_id(&self, ids: &[Id]) -> Vec<SignedTransfer> {
        let s = self.state();
        s.mempool.pending().iter().filter(|p| ids.contains(&p.id)).map(|p| p.transfer.clone()).collect()
    }

    /// Validate and add a block mined here or received from a peer. On a new
    /// tip, transfers from blocks a reorganization removed go back to the
    /// mempool and the tip is announced.
    pub fn submit_block(&self, block: Block, source: Source) -> Result<AddOutcome, LedgerError> {
        let (outcome, height) = {
            let mut guard = self.state();
            let State { store, mempool, seen } = &mut *guard;
            for st in &block.transfers {
                seen.insert(st.id());
            }
            let outcome = store.add_block(block, Some(now_secs()))?;
            let returned = match &outcome {
                AddOutcome::Reorganized { undone, .. } => undone.iter().flat_map(|b| b.transfers.clone()).collect(),
                _ => Vec::new(),
            };
            if outcome != AddOutcome::SideBranch {
                mempool.reconcile(store.ledger(), returned, now_ms());
            }
            (outcome, store.ledger().height())
        };
        if outcome != AddOutcome::SideBranch {
            self.publish(Event::NewTip { height, source });
        }
        Ok(outcome)
    }

    /// Header (nonce 0) and transfers for the next block paying `miner`.
    pub fn block_template(&self, miner: Address) -> Result<(BlockHeader, Vec<SignedTransfer>), LedgerError> {
        let s = self.state();
        let transfers = s.mempool.select(MAX_BLOCK_TRANSFERS);
        let header = s.store.ledger().template(miner, &transfers, now_secs())?;
        Ok((header, transfers))
    }
}

#[cfg(test)]
pub(crate) mod test_util {
    use super::*;
    use ql_core::{Keypair, Scheme, Transfer};
    use ql_ledger::{Allocation, PowParams, mine_next};

    pub const CHAIN: &str = "ql-test";

    pub fn kp(byte: u8) -> Keypair {
        Scheme::MlDsa44.keypair_from_seed(vec![byte; 32]).unwrap()
    }

    pub fn addr(byte: u8) -> Address {
        Address::of(&kp(byte))
    }

    pub fn genesis() -> Genesis {
        Genesis {
            chain_id: CHAIN.into(),
            allowed_schemes: Scheme::ALL.to_vec(),
            pow: PowParams { target_block_secs: 1, initial_difficulty: 16 },
            timestamp: now_secs() - 1_000,
            allocations: vec![Allocation { address: addr(1), amount: 1_000 }],
        }
    }

    pub fn signed(from: u8, to: u8, amount: u64, nonce: u64) -> SignedTransfer {
        let tr = Transfer { chain_id: CHAIN.into(), sender: addr(from), recipient: addr(to), amount, nonce };
        SignedTransfer::sign(tr, &kp(from)).unwrap()
    }

    pub fn core(dir: &std::path::Path, g: Genesis) -> Arc<NodeCore> {
        NodeCore::new(LedgerStore::create(dir.join("ledger.jsonl"), g).unwrap(), CoreConfig::DEFAULT)
    }

    /// Mine one block with the core's mempool and submit it.
    pub fn mine_one(c: &NodeCore, miner: u8) -> Block {
        let (header, transfers) = c.block_template(addr(miner)).unwrap();
        let block = c.with_state(|l, _| mine_next(l, transfers, header.miner, header.timestamp)).unwrap();
        c.submit_block(block.clone(), Source::Local).unwrap();
        block
    }
}

#[cfg(test)]
mod tests {
    use super::test_util::*;
    use super::*;

    #[test]
    fn mined_block_drains_mempool_and_announces() {
        let d = tempfile::tempdir().unwrap();
        let c = core(d.path(), genesis());
        let mut events = c.subscribe();
        c.submit(signed(1, 2, 10, 0), Source::Local).unwrap();
        assert!(matches!(events.try_recv().unwrap(), Event::NewTransfer { source: Source::Local, .. }));
        let g0 = c.generation();
        let b = mine_one(&c, 9);
        assert!(c.generation() > g0);
        assert!(matches!(events.try_recv().unwrap(), Event::NewTip { height: 1, .. }));
        assert_eq!(b.transfers.len(), 1);
        assert!(c.with_state(|_, m| m.is_empty()));
        assert_eq!(c.with_state(|l, _| l.balance(&addr(2))), 10);
    }

    #[test]
    fn blocks_from_another_node_apply_and_reorg_returns_transfers() {
        let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let g = genesis();
        let a = core(d1.path(), g.clone());
        let b = core(d2.path(), g);

        // B has a pending transfer and mines it; A mines a longer empty chain.
        b.submit(signed(1, 2, 10, 0), Source::Local).unwrap();
        mine_one(&b, 8);
        let a_blocks: Vec<Block> = (0..3).map(|_| mine_one(&a, 9)).collect();

        let mut outcomes = Vec::new();
        for blk in a_blocks {
            outcomes.push(b.submit_block(blk, Source::Peer("a".into())).unwrap());
        }
        assert!(outcomes.iter().any(|o| matches!(o, AddOutcome::Reorganized { .. })));
        assert_eq!(a.tip(), b.tip());
        assert_eq!(b.with_state(|_, m| m.len()), 1, "orphaned transfer is pending again");
        assert_eq!(b.with_state(|l, _| l.balance(&addr(2))), 0);
    }

    #[test]
    fn locator_sync_between_cores() {
        let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let g = genesis();
        let a = core(d1.path(), g.clone());
        let b = core(d2.path(), g);
        for _ in 0..5 {
            mine_one(&a, 9);
        }
        let blocks = a.blocks_after(&b.locator(), 100);
        assert_eq!(blocks.len(), 5);
        for blk in blocks {
            b.submit_block(blk, Source::Peer("a".into())).unwrap();
        }
        assert_eq!(a.tip(), b.tip());
        assert!(a.blocks_after(&b.locator(), 100).is_empty());
    }

    #[test]
    fn work_encoding_roundtrip() {
        assert_eq!(work_from_bytes(&work_to_bytes(123_456_789_000)), 123_456_789_000);
        assert_eq!(work_from_bytes(&[1, 2]), 0);
    }
}
