//! CPU miner for RandomX. Worker threads search nonces for the current block
//! template in short rounds and submit any block that meets the difficulty.
//! They rebuild the template when the tip or mempool changes, or when it is
//! older than `TEMPLATE_MAX_AGE`, so they never mine on a stale tip.
//!
//! Two modes:
//! - `Light`: RandomX light mode (256 MiB cache shared with verification).
//!   Starts instantly; tens of hashes per second per thread.
//! - `Fast`: a background thread builds the 2 GiB dataset for the current key
//!   (tens of seconds). Workers mine in light mode until it is ready, then
//!   switch to fast mode (about 10x faster). When the key changes, the old
//!   dataset is released and the next one is built the same way.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ql_core::Address;
use ql_ledger::pow::{hash_difficulty, pow_hash, seed_key};
use ql_ledger::randomx::{Dataset, FastVm};
use ql_ledger::{AddOutcome, MineRound, Seed, mine_with};

use crate::core::{BlockTemplate, NodeCore, Source, now_ms, now_secs};

/// Nonces per round in light mode (about 0.3 s per thread).
const LIGHT_ROUND: u64 = 16;
/// Nonces per round in fast mode (about 0.25 s per thread).
const FAST_ROUND: u64 = 128;
/// Rebuild the template at least this often (fresh timestamp, new transfers).
const TEMPLATE_MAX_AGE: Duration = Duration::from_secs(2);
/// Seconds of per-second mining history kept for the UI.
pub const HISTORY_SECS: usize = 120;
/// Window for the reported hash rate.
const RATE_WINDOW_SECS: u64 = 10;
/// How often the dataset builder checks for a new RandomX key.
const DATASET_POLL: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MinerMode {
    Light,
    Fast,
}

impl MinerMode {
    pub fn name(self) -> &'static str {
        match self {
            MinerMode::Light => "light",
            MinerMode::Fast => "fast",
        }
    }
}

/// One second of mining across all threads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashSecond {
    pub unix_secs: u64,
    pub hashes: u64,
    /// Best hash this second, as the difficulty it would meet.
    pub best_difficulty: u64,
    /// Difficulty the block being mined needed.
    pub target: u64,
    /// A block was found this second.
    pub found: bool,
}

/// Rolling per-second history, oldest first, at most `HISTORY_SECS` entries.
#[derive(Debug, Default)]
pub struct HashHistory {
    seconds: VecDeque<HashSecond>,
}

impl HashHistory {
    /// Add one mining round's result to the second it finished in.
    pub fn record(&mut self, unix_secs: u64, round: &MineRound, target: u64) {
        let best = hash_difficulty(&round.best_hash);
        let found = round.found.is_some();
        match self.seconds.back_mut() {
            Some(s) if s.unix_secs == unix_secs => {
                s.hashes += round.hashes;
                s.best_difficulty = s.best_difficulty.max(best);
                s.target = target;
                s.found |= found;
            }
            _ => {
                self.seconds.push_back(HashSecond { unix_secs, hashes: round.hashes, best_difficulty: best, target, found });
                if self.seconds.len() > HISTORY_SECS {
                    self.seconds.pop_front();
                }
            }
        }
    }

    pub fn seconds(&self) -> Vec<HashSecond> {
        self.seconds.iter().copied().collect()
    }

    /// Hashes per second over the last `window` complete seconds before
    /// `now_secs` (fewer if mining started more recently).
    pub fn rate(&self, now_secs: u64, window: u64) -> f64 {
        let Some(first) = self.seconds.front().map(|s| s.unix_secs) else { return 0.0 };
        let span = window.min(now_secs.saturating_sub(first));
        if span == 0 {
            return 0.0;
        }
        let from = now_secs - span;
        let hashes: u64 = self.seconds.iter().filter(|s| s.unix_secs >= from && s.unix_secs < now_secs).map(|s| s.hashes).sum();
        hashes as f64 / span as f64
    }
}

/// Where the fast-mode dataset stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatasetState {
    /// Light mode: no dataset.
    Off,
    Building { seed_height: u64, started_ms: u64 },
    Ready { seed_height: u64, build_ms: u64 },
    /// Could not allocate or build; mining continues in light mode.
    Failed(String),
}

#[derive(Debug, Default)]
struct MinerStats {
    hashes: AtomicU64,
    blocks: AtomicU64,
    history: Mutex<HashHistory>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// State shared by the worker threads and the dataset builder.
struct Shared {
    core: Arc<NodeCore>,
    address: Address,
    stop: AtomicBool,
    stats: MinerStats,
    dataset: Mutex<Option<Arc<Dataset>>>,
    dataset_state: Mutex<DatasetState>,
}

impl Shared {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    fn record(&self, round: &MineRound, target: u64) {
        self.stats.hashes.fetch_add(round.hashes, Ordering::Relaxed);
        lock(&self.stats.history).record(now_secs(), round, target);
    }

    fn set_dataset_state(&self, s: DatasetState) {
        *lock(&self.dataset_state) = s;
    }

    /// The fast-mode dataset, if one is ready for `seed`.
    fn dataset_for(&self, seed: &Seed) -> Option<Arc<Dataset>> {
        lock(&self.dataset).as_ref().filter(|d| d.key() == seed).cloned()
    }
}

pub struct Miner {
    shared: Arc<Shared>,
    mode: MinerMode,
    started: Instant,
    threads: Vec<JoinHandle<()>>,
}

/// Hashes per second over `elapsed`.
pub fn hash_rate(hashes: u64, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64();
    if secs == 0.0 { 0.0 } else { hashes as f64 / secs }
}

/// First nonce for worker `index` of `threads`, so workers search disjoint ranges.
pub fn nonce_start(index: usize, threads: usize) -> u64 {
    (u64::MAX / threads.max(1) as u64).wrapping_mul(index as u64)
}

impl Miner {
    /// Start `threads` mining threads paying rewards to `address`.
    pub fn start(core: Arc<NodeCore>, address: Address, threads: usize, mode: MinerMode) -> Miner {
        let threads = threads.max(1);
        let shared = Arc::new(Shared {
            core,
            address,
            stop: AtomicBool::new(false),
            stats: MinerStats::default(),
            dataset: Mutex::new(None),
            dataset_state: Mutex::new(DatasetState::Off),
        });
        if mode == MinerMode::Fast {
            // Not joined on stop: a dataset build cannot be interrupted, and the
            // thread exits on its own once the build finishes.
            let sh = shared.clone();
            std::thread::Builder::new()
                .name("ql-randomx-dataset".into())
                .spawn(move || build_datasets(&sh))
                .expect("spawn dataset thread");
        }
        let handles = (0..threads)
            .map(|i| {
                let sh = shared.clone();
                std::thread::Builder::new()
                    .name(format!("ql-miner-{i}"))
                    .spawn(move || work(&sh, nonce_start(i, threads)))
                    .expect("spawn miner thread")
            })
            .collect();
        Miner { shared, mode, started: Instant::now(), threads: handles }
    }

    pub fn address(&self) -> Address {
        self.shared.address
    }

    pub fn mode(&self) -> MinerMode {
        self.mode
    }

    /// Hashes per second over the last few seconds.
    pub fn hash_rate(&self) -> f64 {
        lock(&self.shared.stats.history).rate(now_secs(), RATE_WINDOW_SECS)
    }

    /// Hashes per second since the miner started.
    pub fn average_hash_rate(&self) -> f64 {
        hash_rate(self.shared.stats.hashes.load(Ordering::Relaxed), self.started.elapsed())
    }

    pub fn total_hashes(&self) -> u64 {
        self.shared.stats.hashes.load(Ordering::Relaxed)
    }

    pub fn blocks_found(&self) -> u64 {
        self.shared.stats.blocks.load(Ordering::Relaxed)
    }

    pub fn threads(&self) -> usize {
        self.threads.len()
    }

    pub fn history(&self) -> Vec<HashSecond> {
        lock(&self.shared.stats.history).seconds()
    }

    pub fn dataset_state(&self) -> DatasetState {
        lock(&self.shared.dataset_state).clone()
    }

    /// Stop all mining threads and wait for them.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

impl Drop for Miner {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Keep a dataset built for the key the next block uses. Releases the old
/// dataset before building a new one so at most one 2 GiB dataset exists.
fn build_datasets(sh: &Shared) {
    while !sh.stopped() {
        let (seed_height, seed_id) = sh.core.with_state(|l, _| l.seed_block_after(&l.tip_id()));
        let key = seed_key(&seed_id);
        if sh.dataset_for(&key).is_none() {
            *lock(&sh.dataset) = None;
            sh.set_dataset_state(DatasetState::Building { seed_height, started_ms: now_ms() });
            let started = Instant::now();
            match Dataset::build(&key) {
                Ok(ds) => {
                    *lock(&sh.dataset) = Some(Arc::new(ds));
                    let build_ms = started.elapsed().as_millis() as u64;
                    println!("RandomX dataset for seed block #{seed_height} ready in {:.1} s", build_ms as f64 / 1000.0);
                    sh.set_dataset_state(DatasetState::Ready { seed_height, build_ms });
                }
                Err(e) => {
                    eprintln!("miner: {e}; continuing in light mode");
                    sh.set_dataset_state(DatasetState::Failed(e));
                    return;
                }
            }
        }
        std::thread::sleep(DATASET_POLL);
    }
}

/// Make `fast` a VM for `seed` when a matching dataset is ready, or `None`
/// (light mode) when it is not.
fn refresh_fast_vm(sh: &Shared, seed: &Seed, fast: &mut Option<FastVm>) {
    if fast.as_ref().is_some_and(|vm| vm.key() == seed) {
        return;
    }
    *fast = sh.dataset_for(seed).and_then(|ds| FastVm::new(ds).map_err(|e| eprintln!("miner: {e}")).ok());
}

/// One bounded nonce search, in fast mode when a VM is available.
fn mine_round(t: &BlockTemplate, fast: Option<&FastVm>, nonce: u64) -> MineRound {
    match fast {
        Some(vm) => mine_with(&t.header, nonce, FAST_ROUND, |b| vm.hash(b)),
        None => mine_with(&t.header, nonce, LIGHT_ROUND, |b| pow_hash(&t.seed, b)),
    }
}

fn work(sh: &Shared, mut nonce: u64) {
    let mut fast: Option<FastVm> = None;
    while !sh.stopped() {
        let generation = sh.core.generation();
        let t = match sh.core.block_template(sh.address) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("miner: cannot build template: {e}");
                std::thread::sleep(Duration::from_millis(500));
                continue;
            }
        };
        let built = Instant::now();
        while !sh.stopped() && sh.core.generation() == generation && built.elapsed() <= TEMPLATE_MAX_AGE {
            refresh_fast_vm(sh, &t.seed, &mut fast);
            let round = mine_round(&t, fast.as_ref(), nonce);
            sh.record(&round, t.header.difficulty);
            let Some(n) = round.found else {
                nonce = nonce.wrapping_add(round.hashes);
                continue;
            };
            nonce = n.wrapping_add(1);
            let mut solved = t.clone();
            solved.header.nonce = n;
            let block = solved.into_block();
            match sh.core.submit_block(block, Source::Local) {
                Ok(AddOutcome::SideBranch) | Err(_) => {} // lost a race; next template
                Ok(_) => {
                    sh.stats.blocks.fetch_add(1, Ordering::Relaxed);
                    println!(
                        "mined block #{} ({} transfers, difficulty {}, RandomX {})",
                        t.header.height,
                        t.transfers.len(),
                        t.header.difficulty,
                        if fast.is_some() { "fast" } else { "light" }
                    );
                }
            }
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::test_util::*;

    fn round(hashes: u64, best_top: u8, found: bool) -> MineRound {
        let mut best_hash = [0xff; 32];
        best_hash[0] = best_top;
        MineRound { found: found.then_some(1), hashes, best_hash }
    }

    #[test]
    fn helpers() {
        assert_eq!(nonce_start(0, 4), 0);
        assert!(nonce_start(1, 4) > u64::MAX / 5);
        assert_eq!(hash_rate(1_000, Duration::from_secs(2)), 500.0);
        assert_eq!(hash_rate(1_000, Duration::ZERO), 0.0);
        assert_eq!((MinerMode::Light.name(), MinerMode::Fast.name()), ("light", "fast"));
    }

    #[test]
    fn history_merges_seconds_and_keeps_a_window() {
        let mut h = HashHistory::default();
        h.record(100, &round(10, 0xff, false), 50);
        h.record(100, &round(5, 0x7f, true), 60);
        h.record(101, &round(7, 0xff, false), 60);
        let s = h.seconds();
        assert_eq!(s.len(), 2);
        assert_eq!(s[0], HashSecond { unix_secs: 100, hashes: 15, best_difficulty: 2, target: 60, found: true });
        assert_eq!((s[1].hashes, s[1].best_difficulty, s[1].found), (7, 1, false));
        for t in 0..(HISTORY_SECS as u64 + 10) {
            h.record(200 + t, &round(1, 0xff, false), 1);
        }
        assert_eq!(h.seconds().len(), HISTORY_SECS);
        assert_eq!(h.seconds()[0].unix_secs, 200 + 10);
    }

    #[test]
    fn history_rate_uses_complete_seconds() {
        let mut h = HashHistory::default();
        assert_eq!(h.rate(100, 10), 0.0);
        for t in 0..20 {
            h.record(100 + t, &round(30, 0xff, false), 1);
        }
        // Seconds 110..119 are complete at 120; 119 counts, 120 would not.
        assert_eq!(h.rate(120, 10), 30.0);
        // Only 2 complete seconds exist at 102.
        let mut young = HashHistory::default();
        young.record(100, &round(40, 0xff, false), 1);
        young.record(101, &round(20, 0xff, false), 1);
        young.record(102, &round(99, 0xff, false), 1);
        assert_eq!(young.rate(102, 10), 30.0);
    }

    #[test]
    fn miner_produces_blocks_and_includes_transfers() {
        let d = tempfile::tempdir().unwrap();
        let c = core(d.path(), genesis());
        c.submit(signed(1, 2, 10, 0), Source::Local).unwrap();
        let m = Miner::start(c.clone(), addr(9), 2, MinerMode::Light);
        let deadline = Instant::now() + Duration::from_secs(60);
        while c.tip().height < 3 {
            assert!(Instant::now() < deadline, "miner made no progress");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(m.blocks_found() >= 3);
        assert!(m.total_hashes() > 0 && m.average_hash_rate() > 0.0);
        assert!(m.history().iter().any(|s| s.found));
        assert_eq!(m.dataset_state(), DatasetState::Off);
        m.stop();
        assert_eq!(c.with_state(|l, _| l.balance(&addr(2))), 10);
        assert!(c.with_state(|_, mp| mp.is_empty()));
    }
}
