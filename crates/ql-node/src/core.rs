//! Chain state of a running node: the ledger, mempool, recently seen transfer
//! ids, and (on the validator) block production. Every change is published on
//! an event channel that the network layer gossips to peers.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::broadcast;

use ql_core::{Keypair, SignedTransfer};
use ql_ledger::{Block, Genesis, Ledger, LedgerError, LedgerStore, Mempool, MempoolLimits};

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
    NewBlock { height: u64, hash: Vec<u8>, source: Source },
}

/// Validators produce blocks; full nodes verify, store and relay them.
pub enum Role {
    Validator(Keypair),
    Full,
}

#[derive(Debug, Clone, Copy)]
pub struct CoreConfig {
    pub block_interval: Duration,
    pub max_block_transfers: usize,
    pub limits: MempoolLimits,
    pub seen_capacity: usize,
}

impl CoreConfig {
    pub const DEFAULT: CoreConfig = CoreConfig {
        block_interval: Duration::from_secs(5),
        max_block_transfers: 256,
        limits: MempoolLimits::DEFAULT,
        seen_capacity: 100_000,
    };
}

#[derive(Debug, Clone)]
pub struct BlockReceipt {
    pub height: u64,
    pub transfers: usize,
    pub size_bytes: usize,
    pub commit_ms: f64,
    pub dropped: usize,
}

struct State {
    store: LedgerStore,
    mempool: Mempool,
    seen: SeenSet,
    last_block_ms: u64,
}

pub struct NodeCore {
    role: Role,
    config: CoreConfig,
    state: Mutex<State>,
    events: broadcast::Sender<Event>,
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// On-ledger size of a block's transfers plus its validator signature.
pub fn block_size_bytes(b: &Block) -> usize {
    b.transfers.iter().map(SignedTransfer::wire_size).sum::<usize>() + b.validator_signature.len()
}

/// Next time the producer will run: one interval after the last attempt.
pub fn next_block_ms(last_block_ms: u64, interval: Duration) -> u64 {
    last_block_ms.saturating_add(interval.as_millis() as u64)
}

impl NodeCore {
    pub fn new(store: LedgerStore, role: Role, config: CoreConfig) -> Result<Arc<Self>, String> {
        if let Role::Validator(kp) = &role
            && !store.ledger().genesis().validator.matches(kp) {
                return Err("this key is not the chain's validator (genesis names a different key)".into());
            }
        let (events, _) = broadcast::channel(4096);
        let state = State {
            store,
            mempool: Mempool::new(config.limits),
            seen: SeenSet::new(config.seen_capacity),
            last_block_ms: now_ms(),
        };
        Ok(Arc::new(NodeCore { role, config, state: Mutex::new(state), events }))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // Every update is applied atomically, so state stays consistent even if
        // a holder panicked; recover instead of failing every later call.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn publish(&self, e: Event) {
        // No subscribers (e.g. no network running) is fine.
        let _ = self.events.send(e);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    pub fn is_validator(&self) -> bool {
        matches!(self.role, Role::Validator(_))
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

    /// (height, tip hash)
    pub fn tip(&self) -> (u64, Vec<u8>) {
        let s = self.state();
        let l = s.store.ledger();
        (l.blocks().len() as u64, l.tip_hash())
    }

    pub fn next_block_ms(&self) -> u64 {
        next_block_ms(self.state().last_block_ms, self.config.block_interval)
    }

    /// True if this transfer id was already processed (accepted, rejected or included).
    pub fn has_seen(&self, id: &Id) -> bool {
        self.state().seen.contains(id)
    }

    /// Admit a transfer to the mempool and announce it.
    pub fn submit(&self, st: SignedTransfer, source: Source) -> Result<Id, LedgerError> {
        let id = {
            let mut guard = self.state();
            let State { store, mempool, seen, .. } = &mut *guard;
            let id = st.id();
            seen.insert(id);
            mempool.add(store.ledger(), st, now_ms())?
        };
        self.publish(Event::NewTransfer { id, source });
        Ok(id)
    }

    /// Mark ids as processed without admitting them (e.g. fetched but invalid).
    pub fn mark_seen(&self, id: Id) {
        self.state().seen.insert(id);
    }

    /// Pending transfers with the given ids (for peers fetching after an announce).
    pub fn pending_by_id(&self, ids: &[Id]) -> Vec<SignedTransfer> {
        let s = self.state();
        s.mempool.pending().iter().filter(|p| ids.contains(&p.id)).map(|p| p.transfer.clone()).collect()
    }

    /// Blocks from `from_height` (1-based, inclusive), at most `limit`.
    pub fn blocks_from(&self, from_height: u64, limit: usize) -> Vec<Block> {
        let s = self.state();
        let start = from_height.saturating_sub(1) as usize;
        s.store.ledger().blocks().iter().skip(start).take(limit).cloned().collect()
    }

    /// Full node path: validate, persist and apply a block received from a peer.
    pub fn apply_block(&self, block: Block, source: Source) -> Result<(), LedgerError> {
        let (height, hash) = (block.height, block.hash.clone());
        {
            let mut guard = self.state();
            let State { store, mempool, seen, .. } = &mut *guard;
            for st in &block.transfers {
                seen.insert(st.id());
            }
            store.append(block)?;
            mempool.reconcile(store.ledger());
        }
        self.publish(Event::NewBlock { height, hash, source });
        Ok(())
    }

    /// Validator path: cut a block from the oldest pending transfers, if any.
    pub fn produce_block(&self) -> Result<Option<BlockReceipt>, LedgerError> {
        let Role::Validator(validator) = &self.role else {
            return Ok(None);
        };
        let receipt = {
            let mut guard = self.state();
            let State { store, mempool, last_block_ms, .. } = &mut *guard;
            *last_block_ms = now_ms();
            if mempool.is_empty() {
                return Ok(None);
            }
            let batch = mempool.select(self.config.max_block_transfers);
            let start = std::time::Instant::now();
            let block = match store.commit(batch, now_ms(), validator) {
                Ok(b) => b,
                Err(e) => {
                    // Should not happen given admission rules; drop anything now invalid.
                    mempool.reconcile(store.ledger());
                    return Err(e);
                }
            };
            let commit_ms = start.elapsed().as_secs_f64() * 1000.0;
            let dropped = mempool.reconcile(store.ledger());
            (
                BlockReceipt {
                    height: block.height,
                    transfers: block.transfers.len(),
                    size_bytes: block_size_bytes(&block),
                    commit_ms,
                    dropped,
                },
                block.hash,
            )
        };
        let (r, hash) = receipt;
        self.publish(Event::NewBlock { height: r.height, hash, source: Source::Local });
        Ok(Some(r))
    }

    /// Run block production on the configured interval (validators only).
    pub async fn run_producer(self: Arc<Self>) {
        if !self.is_validator() {
            return;
        }
        let mut tick = tokio::time::interval(self.config.block_interval);
        tick.tick().await;
        loop {
            tick.tick().await;
            let core = self.clone();
            match tokio::task::spawn_blocking(move || core.produce_block()).await {
                Ok(Ok(Some(r))) => println!(
                    "block #{}: {} transfers, {} B, committed in {:.1} ms{}",
                    r.height,
                    r.transfers,
                    r.size_bytes,
                    r.commit_ms,
                    if r.dropped > 0 { format!(", dropped {} invalid", r.dropped) } else { String::new() }
                ),
                Ok(Ok(None)) => {}
                Ok(Err(e)) => eprintln!("block production failed: {e}"),
                Err(e) => eprintln!("block producer task failed: {e}"),
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod test_util {
    use super::*;
    use ql_core::{Address, Scheme, Transfer};
    use ql_ledger::{Allocation, ValidatorKey};

    pub const CHAIN: &str = "ql-test";

    pub fn kp(byte: u8) -> Keypair {
        Scheme::MlDsa44.keypair_from_seed(vec![byte; 32]).unwrap()
    }

    pub fn validator() -> Keypair {
        kp(200)
    }

    pub fn genesis() -> Genesis {
        Genesis {
            chain_id: CHAIN.into(),
            allowed_schemes: Scheme::ALL.to_vec(),
            validator: ValidatorKey::of(&validator()),
            allocations: vec![Allocation { address: Address::of(&kp(1)), amount: 1_000 }],
        }
    }

    pub fn signed(from: u8, to: u8, amount: u64, nonce: u64) -> SignedTransfer {
        let (f, t) = (kp(from), kp(to));
        let tr = Transfer { chain_id: CHAIN.into(), sender: Address::of(&f), recipient: Address::of(&t), amount, nonce };
        SignedTransfer::sign(tr, &f).unwrap()
    }

    pub fn core(dir: &std::path::Path, role: Role, config: CoreConfig) -> Arc<NodeCore> {
        let store = LedgerStore::create(dir.join("ledger.jsonl"), genesis()).unwrap();
        NodeCore::new(store, role, config).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::test_util::*;
    use super::*;

    #[test]
    fn validator_produces_full_node_applies() {
        let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let v = core(d1.path(), Role::Validator(validator()), CoreConfig::DEFAULT);
        let f = core(d2.path(), Role::Full, CoreConfig::DEFAULT);

        let tx = signed(1, 2, 10, 0);
        let mut events = f.subscribe();
        f.submit(tx.clone(), Source::Local).unwrap();
        assert!(matches!(events.try_recv().unwrap(), Event::NewTransfer { source: Source::Local, .. }));
        assert!(f.produce_block().unwrap().is_none(), "full nodes never produce");

        v.submit(tx, Source::Peer("f".into())).unwrap();
        let r = v.produce_block().unwrap().unwrap();
        assert_eq!((r.height, r.transfers), (1, 1));

        let block = v.blocks_from(1, 10).remove(0);
        f.apply_block(block, Source::Peer("v".into())).unwrap();
        assert_eq!(f.tip(), v.tip());
        assert!(f.with_state(|_, m| m.is_empty()), "included transfer leaves the mempool");
    }

    #[test]
    fn impostor_validator_refused() {
        let d = tempfile::tempdir().unwrap();
        let store = LedgerStore::create(d.path().join("l.jsonl"), genesis()).unwrap();
        assert!(NodeCore::new(store, Role::Validator(kp(9)), CoreConfig::DEFAULT).is_err());
    }

    #[test]
    fn blocks_from_and_pending_by_id() {
        let d = tempfile::tempdir().unwrap();
        let v = core(d.path(), Role::Validator(validator()), CoreConfig::DEFAULT);
        for n in 0..3 {
            v.submit(signed(1, 2, 1, n), Source::Local).unwrap();
            v.produce_block().unwrap();
        }
        assert_eq!(v.blocks_from(2, 10).iter().map(|b| b.height).collect::<Vec<_>>(), vec![2, 3]);
        assert_eq!(v.blocks_from(1, 1).len(), 1);
        assert!(v.blocks_from(4, 10).is_empty());

        let tx = signed(1, 2, 1, 3);
        let id = v.submit(tx.clone(), Source::Local).unwrap();
        assert!(v.has_seen(&id));
        assert_eq!(v.pending_by_id(&[id]), vec![tx]);
        assert!(v.pending_by_id(&[[0; 64]]).is_empty());
    }

    #[test]
    fn next_block_time() {
        assert_eq!(next_block_ms(1_000, Duration::from_secs(5)), 6_000);
        assert_eq!(next_block_ms(u64::MAX, Duration::from_secs(5)), u64::MAX);
    }
}
