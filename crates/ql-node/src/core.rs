//! Chain state of a running node: the ledger (proof of work plus checkpoint
//! finality), the transfer mempool, the finality vote pool, and recently seen
//! ids. Every change is published on an event channel that the network layer
//! gossips to peers, and bumps a generation counter that miners watch so they
//! restart on a new tip.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::broadcast;

use ql_core::{Address, SignedTransfer};
use ql_ledger::{
    AddOutcome, Block, BlockHeader, BlockId, Checkpoint, FinalityCertificate, Genesis, Ledger, LedgerError, LedgerStore,
    Mempool, MempoolLimits, Seed, SignedVote, SlashEvidence, VoteAdmit, VotePool, mine,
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
    NewVote { id: Id, source: Source },
    NewEvidence { id: Id, source: Source },
    /// The active chain has a new tip (extended or reorganized).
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

/// Everything a miner needs for the next block: the header (nonce 0), the
/// transfers it commits to, and the RandomX key its proof of work uses.
#[derive(Debug, Clone)]
pub struct BlockTemplate {
    pub header: BlockHeader,
    pub transfers: Vec<SignedTransfer>,
    pub votes: Vec<SignedVote>,
    pub evidence: Vec<SlashEvidence>,
    pub seed: Seed,
}

impl BlockTemplate {
    /// Search nonces in RandomX light mode until one meets the difficulty.
    /// For tests and one-off blocks; `Miner` works in short rounds instead.
    pub fn solve(mut self) -> Block {
        self.header.nonce = mine(&self.header, &self.seed, 0, u64::MAX).expect("some nonce meets the difficulty");
        self.into_block()
    }

    /// The block this template describes, with whatever nonce the header has.
    pub fn into_block(self) -> Block {
        Block { header: self.header, transfers: self.transfers, votes: self.votes, evidence: self.evidence }
    }
}

/// How this node stores the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Storage {
    /// Height of the snapshot on disk (0 for none).
    pub snapshot_height: u64,
    /// Lowest height whose block body this node has: 1 for a full history,
    /// higher for a node that joined from a snapshot.
    pub history_from: u64,
    pub snapshot_error: Option<String>,
}

/// Peers are building blocks with a header version newer than this node's
/// rules: the chain upgraded and this release cannot follow it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeNotice {
    pub height: u64,
    pub version: u32,
    pub max_known: u32,
    pub peer: String,
}

impl UpgradeNotice {
    pub fn message(&self) -> String {
        format!(
            "peers are producing version-{} blocks from height {}; this node's rules stop at version {} - upgrade required",
            self.version, self.height, self.max_known
        )
    }
}

/// Main-chain tip summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tip {
    pub height: u64,
    pub id: BlockId,
    pub cumulative_work: u128,
    /// Highest checkpoint the active chain justifies.
    pub justified: Checkpoint,
    /// The node's finalized boundary.
    pub finalized: Checkpoint,
}

impl Tip {
    /// Fork-choice rank as peers compare it: justified height, then work.
    pub fn rank(&self) -> (u64, u128) {
        (self.justified.height, self.cumulative_work)
    }
}

struct State {
    store: LedgerStore,
    mempool: Mempool,
    votes: VotePool,
    seen: SeenSet,
}

pub struct NodeCore {
    config: CoreConfig,
    state: Mutex<State>,
    events: broadcast::Sender<Event>,
    /// Bumped whenever the tip or the mempool changes.
    generation: AtomicU64,
    /// `generation` when the mempool was last saved to disk.
    saved_generation: AtomicU64,
    /// What restoring the saved mempool did at startup, for the operator.
    restore_note: Option<String>,
    /// Set once a peer serves a valid-work block from rules this release lacks.
    upgrade_notice: Mutex<Option<UpgradeNotice>>,
}

/// Re-admit the transfers saved before the last shutdown. Returns a note
/// for the operator when there was anything to restore.
fn restore_mempool(store: &LedgerStore, mempool: &mut Mempool) -> Option<String> {
    match store.load_mempool() {
        Ok(saved) if saved.is_empty() => None,
        Ok(saved) => {
            let (admitted, skipped) = mempool.restore(store.ledger(), saved, now_ms());
            Some(format!("restored {admitted} pending transfers ({skipped} no longer valid)"))
        }
        Err(e) => Some(format!("ignored the saved mempool: {e}")),
    }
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
        let mut mempool = Mempool::new(config.limits);
        let restore_note = restore_mempool(&store, &mut mempool);
        let state = State { store, mempool, votes: VotePool::new(), seen: SeenSet::new(config.seen_capacity) };
        Arc::new(NodeCore {
            config,
            state: Mutex::new(state),
            events,
            generation: AtomicU64::new(0),
            saved_generation: AtomicU64::new(0),
            restore_note,
            upgrade_notice: Mutex::new(None),
        })
    }

    /// Whether peers have moved to rules this release does not know.
    pub fn upgrade_notice(&self) -> Option<UpgradeNotice> {
        self.upgrade_notice.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Record a block whose version is newer than this node's rules, if it
    /// carries real proof of work on a block we have (so it cannot be faked
    /// cheaply). Logs the first time. Returns whether a notice is now set.
    fn note_unknown_version(&self, header: &BlockHeader, max_known: u32, source: &Source) -> bool {
        let Source::Peer(peer) = source else {
            return false;
        };
        if !self.state().store.ledger().has_valid_work(header) {
            return false;
        }
        let mut notice = self.upgrade_notice.lock().unwrap_or_else(|e| e.into_inner());
        if notice.is_none() {
            let n = UpgradeNotice { height: header.height, version: header.version, max_known, peer: peer.clone() };
            eprintln!("{}", n.message());
            *notice = Some(n);
        }
        true
    }

    /// What restoring the saved mempool did at startup, if there was one.
    pub fn restore_note(&self) -> Option<&str> {
        self.restore_note.as_deref()
    }

    /// Save pending transfers if anything changed since the last save.
    /// Returns true if it wrote.
    pub fn save_mempool(&self) -> Result<bool, LedgerError> {
        let generation = self.generation();
        if generation == self.saved_generation.load(Ordering::Relaxed) {
            return Ok(false);
        }
        {
            let s = self.state();
            s.store.save_mempool(&s.mempool.saved())?;
        }
        self.saved_generation.store(generation, Ordering::Relaxed);
        Ok(true)
    }

    /// Save the mempool every `every` while it changes. Runs until the task is dropped.
    pub async fn run_mempool_saver(self: Arc<Self>, every: Duration) {
        let mut tick = tokio::time::interval(every);
        let mut failing = false;
        loop {
            tick.tick().await;
            match self.save_mempool() {
                Err(e) if !failing => {
                    eprintln!("cannot save the mempool: {e}");
                    failing = true;
                }
                Err(_) => {}
                Ok(_) => failing = false,
            }
        }
    }

    /// Fee per byte likely to get a transfer into the next block.
    pub fn suggested_fee_rate(&self) -> u64 {
        let s = self.state();
        let rules = s.store.ledger().next_rules();
        s.mempool.suggested_fee_rate(rules.max_block_transfers, rules.max_block_transfer_bytes)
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
        Tip {
            height: l.height(),
            id: l.tip_id(),
            cumulative_work: l.cumulative_work(),
            justified: l.finality().justified,
            finalized: l.boundary(),
        }
    }

    /// Active-chain blocks in `from..=to`, reading finalized bodies from disk.
    pub fn blocks_range(&self, from: u64, to: u64) -> Result<Vec<Block>, LedgerError> {
        self.state().store.blocks_range(from, to)
    }

    /// Storage status: snapshot height (0 for none), the lowest height
    /// whose body this node has (1 for a full history), and whether
    /// snapshots stopped being written.
    pub fn storage(&self) -> Storage {
        let s = self.state();
        let history_from = s.store.ledger().history_from();
        Storage {
            snapshot_height: s.store.snapshot_height(),
            history_from,
            snapshot_error: s.store.snapshot_error().map(str::to_string),
        }
    }

    /// Read the vote pool together with the ledger.
    pub fn with_votes<R>(&self, f: impl FnOnce(&Ledger, &VotePool) -> R) -> R {
        let s = self.state();
        f(s.store.ledger(), &s.votes)
    }

    /// Why the store refuses blocks after a failed write, if it does.
    pub fn needs_recovery(&self) -> Option<String> {
        self.state().store.needs_recovery().map(str::to_string)
    }

    /// Admit a finality vote to the pool and announce it. Conflicting votes
    /// are relayed too (so peers can detect them) and produce evidence.
    pub fn submit_vote(&self, sv: SignedVote, source: Source) -> Result<VoteAdmit, LedgerError> {
        let id = sv.id();
        let (admit, new_evidence) = {
            let mut guard = self.state();
            let State { store, votes, seen, .. } = &mut *guard;
            seen.insert(id);
            let before = votes.evidence().len();
            let admit = votes.add_vote(store.ledger(), sv)?;
            let new: Vec<Id> = votes.evidence()[before..].iter().map(SlashEvidence::id).collect();
            for e in &new {
                seen.insert(*e);
            }
            (admit, new)
        };
        self.publish(Event::NewVote { id, source: source.clone() });
        for e in new_evidence {
            self.publish(Event::NewEvidence { id: e, source: Source::Local });
        }
        Ok(admit)
    }

    /// Admit slashing evidence and announce it.
    pub fn submit_evidence(&self, ev: SlashEvidence, source: Source) -> Result<bool, LedgerError> {
        let id = ev.id();
        let new = {
            let mut guard = self.state();
            let State { store, votes, seen, .. } = &mut *guard;
            seen.insert(id);
            votes.add_evidence(store.ledger(), ev)?
        };
        if new {
            self.publish(Event::NewEvidence { id, source });
        }
        Ok(new)
    }

    pub fn votes_by_id(&self, ids: &[Id]) -> Vec<SignedVote> {
        self.state().votes.votes().iter().filter(|v| ids.contains(&v.id())).cloned().collect()
    }

    pub fn evidence_by_id(&self, ids: &[Id]) -> Vec<SlashEvidence> {
        self.state().votes.evidence().iter().filter(|e| ids.contains(&e.id())).cloned().collect()
    }

    /// Ids of every pending vote and evidence item (offered to new peers).
    pub fn pending_vote_ids(&self) -> (Vec<Id>, Vec<Id>) {
        let s = self.state();
        (s.votes.votes().iter().map(SignedVote::id).collect(), s.votes.evidence().iter().map(SlashEvidence::id).collect())
    }

    /// Our snapshot at the finalized boundary and the finalized headers
    /// below it, for peers joining without history.
    pub fn snapshot_bundle(&self) -> Result<Option<(ql_ledger::Snapshot, Vec<ql_ledger::FinalHeader>)>, LedgerError> {
        let s = self.state();
        Ok(s.store.snapshot()?.map(|snap| {
            let n = snap.boundary.height.saturating_sub(1) as usize;
            (snap, s.store.ledger().final_headers()[..n].to_vec())
        }))
    }

    /// Certificate proving our finalized boundary, for peers.
    pub fn certificate(&self) -> FinalityCertificate {
        self.state().store.ledger().certificate()
    }

    /// Verify a peer's certificate and raise the boundary if it is higher.
    pub fn apply_certificate(&self, cert: FinalityCertificate) -> Result<bool, LedgerError> {
        let raised = {
            let mut guard = self.state();
            let State { store, mempool, votes, .. } = &mut *guard;
            let raised = store.apply_certificate(cert)?;
            if raised {
                mempool.reconcile(store.ledger(), Vec::new(), now_ms());
                votes.reconcile(store.ledger(), &[]);
            }
            raised
        };
        if raised {
            let height = self.tip().height;
            self.publish(Event::NewTip { height, source: Source::Local });
        }
        Ok(raised)
    }

    pub fn locator(&self) -> Vec<BlockId> {
        self.state().store.ledger().locator()
    }

    pub fn blocks_after(&self, locator: &[BlockId], limit: usize) -> Vec<Block> {
        self.state().store.blocks_after_locator(locator, limit).unwrap_or_else(|e| {
            eprintln!("cannot read blocks for a peer: {e}");
            Vec::new()
        })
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

    /// Validate, persist and add a block mined here or received from a peer.
    /// Its votes are checked for conflicts with votes seen before (any
    /// branch). On a new tip, transfers and votes from blocks a
    /// reorganization removed go back to the pools and the tip is announced.
    pub fn submit_block(&self, block: Block, source: Source) -> Result<AddOutcome, LedgerError> {
        let (outcome, height, new_evidence) = {
            let mut guard = self.state();
            let State { store, mempool, votes, seen } = &mut *guard;
            for id in block.transfers.iter().map(SignedTransfer::id).chain(block.votes.iter().map(SignedVote::id)) {
                seen.insert(id);
            }
            let outcome = match store.add_block(block.clone(), Some(now_secs())) {
                Err(e @ LedgerError::UnknownVersion { max_known, .. }) => {
                    drop(guard);
                    self.note_unknown_version(&block.header, max_known, &source);
                    return Err(e);
                }
                other => other?,
            };
            let evidence: Vec<Id> = votes.observe_block(store.ledger(), &block).iter().map(SlashEvidence::id).collect();
            let undone: &[Block] = match &outcome {
                AddOutcome::Reorganized { undone, .. } => undone,
                _ => &[],
            };
            if outcome != AddOutcome::SideBranch {
                let returned = undone.iter().flat_map(|b| b.transfers.clone()).collect();
                mempool.reconcile(store.ledger(), returned, now_ms());
                votes.reconcile(store.ledger(), undone);
            }
            (outcome, store.ledger().height(), evidence)
        };
        for id in new_evidence {
            self.publish(Event::NewEvidence { id, source: Source::Local });
        }
        if outcome != AddOutcome::SideBranch {
            self.publish(Event::NewTip { height, source });
        }
        Ok(outcome)
    }

    /// Template for the next block on the current tip, paying `miner`, with
    /// pending transfers, votes and evidence.
    pub fn block_template(&self, miner: Address) -> Result<BlockTemplate, LedgerError> {
        let s = self.state();
        let ledger = s.store.ledger();
        if let Some(m) = s.store.needs_recovery() {
            return Err(LedgerError::NeedsRecovery(m.to_string()));
        }
        if let Some(h) = ledger.halted() {
            return Err(LedgerError::Halted(h.to_string()));
        }
        let rules = ledger.next_rules();
        let transfers = s.mempool.select(ledger, rules.max_block_transfers, rules.max_block_transfer_bytes);
        let (votes, evidence) = s.votes.select(ledger);
        let header = ledger.template(miner, &transfers, &votes, &evidence, now_secs())?;
        let seed = ledger.seed_after(&ledger.tip_id());
        Ok(BlockTemplate { header, transfers, votes, evidence, seed })
    }
}

#[cfg(test)]
pub(crate) mod test_util {
    use super::*;
    use ql_core::{Keypair, Scheme, Transfer};
    use ql_ledger::{Allocation, FinalityParams, PowParams};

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
            pow: PowParams { target_block_secs: 1, initial_difficulty: 2 },
            finality: FinalityParams { checkpoint_interval: 2 },
            timestamp: now_secs() - 1_000,
            allocations: vec![Allocation::new(addr(1), 1_000_000), Allocation { address: addr(5), amount: 100, voting: 100 }],
        }
    }

    /// The default minimum relay fee for a test (ML-DSA) transfer.
    pub fn relay_fee() -> u64 {
        let size = SignedTransfer::estimated_wire_size(Scheme::MlDsa44, CHAIN);
        ql_core::supply::fee_for(MempoolLimits::DEFAULT.min_fee_per_byte, size).unwrap()
    }

    /// A transfer paying the default minimum relay fee.
    pub fn signed(from: u8, to: u8, amount: u64, nonce: u64) -> SignedTransfer {
        signed_fee(from, to, amount, relay_fee(), nonce)
    }

    pub fn signed_fee(from: u8, to: u8, amount: u64, fee: u64, nonce: u64) -> SignedTransfer {
        let tr = Transfer::new(CHAIN, addr(from), addr(to), amount, fee, nonce);
        SignedTransfer::sign(tr, &kp(from)).unwrap()
    }

    pub fn core(dir: &std::path::Path, g: Genesis) -> Arc<NodeCore> {
        NodeCore::new(LedgerStore::create(dir.join("ledger.jsonl"), g).unwrap(), CoreConfig::DEFAULT)
    }

    /// Mine one block with the core's mempool and submit it.
    pub fn mine_one(c: &NodeCore, miner: u8) -> Block {
        let block = c.block_template(addr(miner)).unwrap().solve();
        c.submit_block(block.clone(), Source::Local).unwrap();
        block
    }
}

#[cfg(test)]
mod tests {
    use super::test_util::*;
    use super::*;
    use ql_ledger::Allocation;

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
    fn mempool_survives_a_restart_and_skips_tampered_entries() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("ledger.jsonl");
        let c = NodeCore::new(LedgerStore::create(&path, genesis()).unwrap(), CoreConfig::DEFAULT);
        assert!(!c.save_mempool().unwrap(), "nothing changed yet");
        c.submit(signed(1, 2, 10, 0), Source::Local).unwrap();
        c.submit(signed(1, 3, 10, 1), Source::Local).unwrap();
        assert!(c.save_mempool().unwrap());
        assert!(!c.save_mempool().unwrap(), "unchanged since the last save");
        drop(c);

        let c = NodeCore::new(LedgerStore::open(&path).unwrap(), CoreConfig::DEFAULT);
        assert_eq!(c.restore_note(), Some("restored 2 pending transfers (0 no longer valid)"));
        assert_eq!(c.with_state(|_, m| m.len()), 2);
        drop(c);

        // Tamper with the second transfer: its signature no longer verifies.
        let mp = ql_ledger::mempool_path(&path);
        let text = std::fs::read_to_string(&mp).unwrap();
        let mut saved: Vec<ql_ledger::SavedTransfer> = serde_json::from_str(&text).unwrap();
        saved[1].transfer.transfer.amount = 11;
        std::fs::write(&mp, serde_json::to_vec(&saved).unwrap()).unwrap();
        let c = NodeCore::new(LedgerStore::open(&path).unwrap(), CoreConfig::DEFAULT);
        assert_eq!(c.restore_note(), Some("restored 1 pending transfers (1 no longer valid)"));

        std::fs::write(&mp, b"not json").unwrap();
        let c = NodeCore::new(LedgerStore::open(&path).unwrap(), CoreConfig::DEFAULT);
        assert!(c.restore_note().unwrap().starts_with("ignored the saved mempool"));
        assert_eq!(c.with_state(|_, m| m.len()), 0);
    }

    #[test]
    fn templates_put_the_highest_fee_rate_first() {
        let d = tempfile::tempdir().unwrap();
        let mut g = genesis();
        g.allocations.push(Allocation::new(addr(3), 1_000_000));
        let c = core(d.path(), g);
        let fee = relay_fee();
        c.submit(signed_fee(1, 2, 10, fee, 0), Source::Local).unwrap();
        c.submit(signed_fee(3, 2, 10, fee * 2, 0), Source::Local).unwrap();
        let t = c.block_template(addr(9)).unwrap();
        let senders: Vec<Address> = t.transfers.iter().map(|st| st.transfer.sender).collect();
        assert_eq!(senders, [addr(3), addr(1)]);
        assert_eq!(c.suggested_fee_rate(), MempoolLimits::DEFAULT.min_fee_per_byte, "everything fits in one block");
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
