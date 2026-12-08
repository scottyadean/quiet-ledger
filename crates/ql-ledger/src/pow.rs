//! Proof-of-work rules: the hash, the difficulty check, difficulty
//! adjustment, and timestamp rules.
//!
//! The mining hash is RandomX (Monero's), keyed by the id of an earlier block
//! that changes every `SEED_EPOCH_BLOCKS` blocks, as in Monero.

use crate::randomx::{Seed, light_hash};

/// Blocks used for difficulty adjustment (LWMA window).
pub const LWMA_WINDOW: usize = 60;
/// Blocks whose median timestamp a new block must exceed (Monero: 60).
pub const MEDIAN_TIME_WINDOW: usize = 60;
/// How far ahead of a node's clock a block timestamp may be.
pub const FUTURE_TIME_LIMIT_SECS: u64 = 30 * 60;
/// A miner's reward is credited this many blocks later (Monero: 60).
pub const COINBASE_MATURITY: u64 = 60;
/// Solve times above this multiple of the target are clamped in LWMA.
const MAX_SOLVETIME_FACTOR: u64 = 6;
/// Difficulty may rise at most this factor from one block to the next.
const MAX_RISE_FACTOR: u128 = 10;

/// The RandomX key changes once every this many blocks (Monero: 2048, about
/// 7 days of 5-minute blocks).
pub const SEED_EPOCH_BLOCKS: u64 = 2048;
/// The new key takes effect this many blocks after its seed block, so miners
/// can build the next dataset before they need it (Monero: 64).
pub const SEED_LAG: u64 = 64;

/// Height of the block whose id keys RandomX for a block at `height`
/// (Monero's `rx_seedheight`). Genesis keys the first epoch.
pub fn seed_height(height: u64) -> u64 {
    if height <= SEED_EPOCH_BLOCKS + SEED_LAG {
        0
    } else {
        (height - SEED_LAG - 1) & !(SEED_EPOCH_BLOCKS - 1)
    }
}

/// First height after `height` that uses a different RandomX key.
pub fn next_seed_change(height: u64) -> u64 {
    let epochs = if height <= SEED_EPOCH_BLOCKS + SEED_LAG { 1 } else { (height - SEED_LAG - 1) / SEED_EPOCH_BLOCKS + 1 };
    epochs * SEED_EPOCH_BLOCKS + SEED_LAG + 1
}

/// RandomX key from a seed block id: its first 32 bytes.
pub fn seed_key(seed_block_id: &[u8; 64]) -> Seed {
    seed_block_id[..32].try_into().expect("32 of 64 bytes")
}

/// RandomX (light mode) over the serialized header, keyed by `seed`.
pub fn pow_hash(seed: &Seed, header_bytes: &[u8]) -> [u8; 32] {
    light_hash(seed, header_bytes)
}

/// The highest difficulty `hash` meets, approximately (from its top 128
/// bits): how lucky a hash was. For display only; consensus uses
/// `meets_difficulty`.
pub fn hash_difficulty(hash: &[u8; 32]) -> u64 {
    let top = u128::from_be_bytes(hash[..16].try_into().expect("16 bytes"));
    u128::MAX.checked_div(top).map_or(u64::MAX, |d| d.min(u64::MAX as u128) as u64)
}

/// True when `hash` (read as a big-endian 256-bit number) times `difficulty`
/// fits in 256 bits, i.e. hash <= (2^256 - 1) / difficulty. On average a miner
/// needs `difficulty` attempts. Same rule as Monero's `check_hash`.
pub fn meets_difficulty(hash: &[u8; 32], difficulty: u64) -> bool {
    if difficulty == 0 {
        return false;
    }
    // Multiply the 256-bit hash by `difficulty`, limb by limb from the least
    // significant end, and see whether anything carries out of the top.
    let mut carry: u128 = 0;
    for limb in (0..4).rev() {
        let word = u64::from_be_bytes(hash[limb * 8..limb * 8 + 8].try_into().expect("8 bytes")) as u128;
        let product = word * difficulty as u128 + carry;
        carry = product >> 64;
    }
    carry == 0
}

/// LWMA-1 next difficulty (zawy12), from the timestamps and cumulative
/// difficulties of up to `LWMA_WINDOW + 1` most recent blocks, oldest first.
/// Recent solve times weigh more, so it reacts quickly when miners join or
/// leave, which small chains need. Returns `None` if there is no history yet.
pub fn next_difficulty(timestamps: &[u64], cumulative: &[u128], target_secs: u64) -> Option<u64> {
    assert_eq!(timestamps.len(), cumulative.len(), "one timestamp per cumulative difficulty");
    let n = timestamps.len().checked_sub(1).filter(|&n| n > 0)? as u128;
    let t = target_secs.max(1) as u128;

    // Weighted sum of solve times. Timestamps are forced to increase so a
    // backwards timestamp cannot produce a negative or zero solve time.
    let mut weighted: u128 = 0;
    let mut prev = timestamps[0];
    for (i, &ts) in timestamps.iter().enumerate().skip(1) {
        let this = ts.max(prev + 1);
        let solve = (this - prev).min(MAX_SOLVETIME_FACTOR * target_secs) as u128;
        weighted += solve * i as u128;
        prev = this;
    }
    let k = n * (n + 1) / 2;
    let floor = k * t / MAX_RISE_FACTOR;
    let weighted = weighted.max(floor).max(1);

    let work = cumulative[cumulative.len() - 1] - cumulative[0];
    // next = average difficulty * target / weighted-average solve time
    let next = work * t * k / (n * weighted);
    Some(next.clamp(1, u64::MAX as u128) as u64)
}

/// Median of the given timestamps (upper median for even counts).
pub fn median(timestamps: &[u64]) -> u64 {
    let mut v = timestamps.to_vec();
    v.sort_unstable();
    v.get(v.len() / 2).copied().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pow_hash_is_randomx_keyed_by_seed() {
        let mut seed = [0u8; 32];
        seed[..12].copy_from_slice(b"test key 000");
        let a = pow_hash(&seed, b"header");
        assert_eq!(a, light_hash(&seed, b"header"));
        seed[31] = 1;
        assert_ne!(a, pow_hash(&seed, b"header"), "a different seed gives a different hash");
    }

    #[test]
    fn seed_schedule_matches_monero() {
        assert_eq!(seed_height(0), 0);
        assert_eq!(seed_height(2112), 0, "first epoch plus lag uses genesis");
        assert_eq!(seed_height(2113), 2048);
        assert_eq!(seed_height(4160), 2048);
        assert_eq!(seed_height(4161), 4096);
        // Monero mainnet example: block 2,000,000 is keyed by block 1,998,848.
        assert_eq!(seed_height(2_000_000), 1_998_848);
    }

    #[test]
    fn next_seed_change_is_where_the_key_moves() {
        for h in [0u64, 1, 2112, 2113, 3000, 4160, 4161, 1_999_999] {
            let next = next_seed_change(h);
            assert!(next > h);
            assert_ne!(seed_height(next), seed_height(h), "key changes at {next}");
            assert_eq!(seed_height(next - 1), seed_height(h), "and not before ({h})");
        }
    }

    #[test]
    fn seed_key_is_id_prefix() {
        let mut id = [0u8; 64];
        id[0] = 9;
        id[40] = 7;
        let k = seed_key(&id);
        assert_eq!(k[0], 9);
        assert_eq!(k.len(), 32);
    }

    #[test]
    fn hash_difficulty_bounds() {
        assert_eq!(hash_difficulty(&[0xff; 32]), 1);
        assert_eq!(hash_difficulty(&[0; 32]), u64::MAX);
        let mut half = [0xffu8; 32];
        half[0] = 0x7f;
        assert_eq!(hash_difficulty(&half), 2);
        let mut h = [0u8; 32];
        h[2] = 1; // about 2^-24 of the range
        let d = hash_difficulty(&h);
        assert!(meets_difficulty(&h, d - 1) && d >= 1 << 23);
    }

    #[test]
    fn difficulty_check_boundaries() {
        let zero = [0u8; 32];
        let max = [0xffu8; 32];
        assert!(meets_difficulty(&zero, u64::MAX));
        assert!(meets_difficulty(&max, 1), "difficulty 1 accepts every hash");
        assert!(!meets_difficulty(&max, 2));
        assert!(!meets_difficulty(&zero, 0));
        // Exactly half the range passes difficulty 2.
        let mut half = [0u8; 32];
        half[0] = 0x7f;
        half[1..].fill(0xff);
        assert!(meets_difficulty(&half, 2));
        half[0] = 0x80;
        half[1..].fill(0);
        assert!(!meets_difficulty(&half, 2));
    }

    fn steady_chain(blocks: usize, solve: u64, difficulty: u128) -> (Vec<u64>, Vec<u128>) {
        let ts = (0..blocks).map(|i| 1_000 + i as u64 * solve).collect();
        let cum = (0..blocks).map(|i| (i as u128 + 1) * difficulty).collect();
        (ts, cum)
    }

    #[test]
    fn lwma_holds_steady_on_target() {
        let (ts, cum) = steady_chain(LWMA_WINDOW + 1, 300, 1_000_000);
        assert_eq!(next_difficulty(&ts, &cum, 300), Some(1_000_000));
    }

    #[test]
    fn lwma_rises_when_blocks_are_fast_and_falls_when_slow() {
        let (ts, cum) = steady_chain(LWMA_WINDOW + 1, 150, 1_000_000);
        assert_eq!(next_difficulty(&ts, &cum, 300), Some(2_000_000));
        let (ts, cum) = steady_chain(LWMA_WINDOW + 1, 600, 1_000_000);
        assert_eq!(next_difficulty(&ts, &cum, 300), Some(500_000));
    }

    #[test]
    fn lwma_resists_timestamp_games() {
        // All blocks claim the same timestamp: rise is capped, not infinite.
        let ts = vec![1_000; LWMA_WINDOW + 1];
        let cum: Vec<u128> = (1..=LWMA_WINDOW as u128 + 1).map(|i| i * 1_000).collect();
        assert_eq!(next_difficulty(&ts, &cum, 300), Some(10_000));
        // One huge gap is clamped to 6x target.
        let (mut ts, cum) = steady_chain(LWMA_WINDOW + 1, 300, 1_000);
        *ts.last_mut().unwrap() += 1_000_000;
        assert!(next_difficulty(&ts, &cum, 300).unwrap() > 800);
    }

    #[test]
    fn lwma_needs_history_and_works_with_little() {
        assert_eq!(next_difficulty(&[5], &[10], 300), None);
        assert_eq!(next_difficulty(&[0, 300], &[10, 20], 300), Some(10));
    }

    #[test]
    fn median_works() {
        assert_eq!(median(&[5, 1, 3]), 3);
        assert_eq!(median(&[4, 1, 3, 2]), 3);
        assert_eq!(median(&[]), 0);
    }
}
