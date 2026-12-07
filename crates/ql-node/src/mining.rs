//! CPU miner: worker threads search nonces for the current block template and
//! submit any block that meets the difficulty. Each thread works in short
//! rounds and rebuilds its template when the tip or mempool changes, or the
//! template is older than `TEMPLATE_MAX_AGE`, so it never mines on a stale tip.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ql_core::Address;
use ql_ledger::{AddOutcome, Block, mine};

use crate::core::{NodeCore, Source};

/// Nonces tried between checks for a new tip.
const ROUND: u64 = 4_096;
/// Rebuild the template at least this often (fresh timestamp, new transfers).
const TEMPLATE_MAX_AGE: Duration = Duration::from_secs(2);

#[derive(Debug, Default)]
pub struct MinerStats {
    hashes: AtomicU64,
    blocks: AtomicU64,
}

pub struct Miner {
    stop: Arc<AtomicBool>,
    stats: Arc<MinerStats>,
    started: Instant,
    threads: Vec<JoinHandle<()>>,
    address: Address,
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
    pub fn start(core: Arc<NodeCore>, address: Address, threads: usize) -> Miner {
        let threads = threads.max(1);
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(MinerStats::default());
        let handles = (0..threads)
            .map(|i| {
                let (core, stop, stats) = (core.clone(), stop.clone(), stats.clone());
                std::thread::Builder::new()
                    .name(format!("ql-miner-{i}"))
                    .spawn(move || work(&core, address, nonce_start(i, threads), &stop, &stats))
                    .expect("spawn miner thread")
            })
            .collect();
        Miner { stop, stats, started: Instant::now(), threads: handles, address }
    }

    pub fn address(&self) -> Address {
        self.address
    }

    pub fn hash_rate(&self) -> f64 {
        hash_rate(self.stats.hashes.load(Ordering::Relaxed), self.started.elapsed())
    }

    pub fn blocks_found(&self) -> u64 {
        self.stats.blocks.load(Ordering::Relaxed)
    }

    pub fn threads(&self) -> usize {
        self.threads.len()
    }

    /// Stop all threads and wait for them.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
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

fn work(core: &NodeCore, address: Address, mut nonce: u64, stop: &AtomicBool, stats: &MinerStats) {
    while !stop.load(Ordering::Relaxed) {
        let generation = core.generation();
        let (mut header, transfers) = match core.block_template(address) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("miner: cannot build template: {e}");
                std::thread::sleep(Duration::from_millis(500));
                continue;
            }
        };
        let built = Instant::now();
        loop {
            if stop.load(Ordering::Relaxed) || core.generation() != generation || built.elapsed() > TEMPLATE_MAX_AGE {
                break;
            }
            let found = mine(&header, nonce, ROUND);
            stats.hashes.fetch_add(ROUND, Ordering::Relaxed);
            match found {
                Some(n) => {
                    header.nonce = n;
                    nonce = n.wrapping_add(1);
                    let block = Block { header: header.clone(), transfers: transfers.clone() };
                    match core.submit_block(block, Source::Local) {
                        Ok(AddOutcome::SideBranch) | Err(_) => {} // lost a race; next template
                        Ok(_) => {
                            stats.blocks.fetch_add(1, Ordering::Relaxed);
                            println!(
                                "mined block #{} ({} transfers, difficulty {})",
                                header.height,
                                transfers.len(),
                                header.difficulty
                            );
                        }
                    }
                    break;
                }
                None => nonce = nonce.wrapping_add(ROUND),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::test_util::*;

    #[test]
    fn helpers() {
        assert_eq!(nonce_start(0, 4), 0);
        assert!(nonce_start(1, 4) > u64::MAX / 5);
        assert_eq!(hash_rate(1_000, Duration::from_secs(2)), 500.0);
        assert_eq!(hash_rate(1_000, Duration::ZERO), 0.0);
    }

    #[test]
    fn miner_produces_blocks_and_includes_transfers() {
        let d = tempfile::tempdir().unwrap();
        let c = core(d.path(), genesis());
        c.submit(signed(1, 2, 10, 0), Source::Local).unwrap();
        let m = Miner::start(c.clone(), addr(9), 2);
        let deadline = Instant::now() + Duration::from_secs(20);
        while c.tip().height < 3 {
            assert!(Instant::now() < deadline, "miner made no progress");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(m.blocks_found() >= 3);
        assert!(m.hash_rate() > 0.0);
        m.stop();
        assert_eq!(c.with_state(|l, _| l.balance(&addr(2))), 10);
        assert!(c.with_state(|_, mp| mp.is_empty()));
    }
}
