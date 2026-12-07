//! Coin supply, emission schedule, and checked balance arithmetic.
//!
//! All amounts are integer base units. One coin is `UNITS_PER_COIN` units.
//!
//! Emission follows Monero: a smooth curve instead of halvings, where each
//! block pays a fixed fraction of the supply not yet mined, then a small
//! permanent tail reward once the curve drops below it.

/// Base units per coin (same subdivision as Bitcoin).
pub const UNITS_PER_COIN: u64 = 100_000_000;

/// Main emission curve target: 21,000,000 coins. The curve approaches it;
/// the tail reward then adds a small fixed amount per block forever.
/// Genesis allocations may not exceed it.
pub const MAX_SUPPLY_UNITS: u64 = coins_to_units(21_000_000);

/// Per minute of block time, the curve pays `remaining >> EMISSION_SHIFT`
/// (Monero's emission speed factor of 20 per minute).
pub const EMISSION_SHIFT: u32 = 20;

/// Tail reward per minute of block time: 0.3 coins (Monero's 0.6 per 2 minutes).
pub const TAIL_UNITS_PER_MINUTE: u64 = UNITS_PER_COIN * 3 / 10;

/// Convert whole coins to base units.
pub const fn coins_to_units(coins: u64) -> u64 {
    coins * UNITS_PER_COIN
}

/// Add `amount` to `balance`, returning `None` on overflow.
pub fn credit(balance: u64, amount: u64) -> Option<u64> {
    balance.checked_add(amount)
}

/// Subtract `amount` from `balance`, returning `None` if funds are insufficient.
pub fn debit(balance: u64, amount: u64) -> Option<u64> {
    balance.checked_sub(amount)
}

/// Reward for the next block, given the total already issued (genesis
/// allocations plus all earlier rewards) and the target block time.
/// Scales with block time so the emission curve over calendar time matches
/// Monero's regardless of block interval.
pub fn block_reward(already_generated: u64, block_secs: u64) -> u64 {
    let remaining = MAX_SUPPLY_UNITS.saturating_sub(already_generated) as u128;
    let main = remaining * block_secs as u128 / (60u128 << EMISSION_SHIFT);
    main.max(tail_reward(block_secs) as u128) as u64
}

/// The permanent minimum reward for a block of `block_secs`.
pub fn tail_reward(block_secs: u64) -> u64 {
    TAIL_UNITS_PER_MINUTE * block_secs / 60
}

/// Sum of all amounts, returning `None` on overflow.
pub fn total_supply<I: IntoIterator<Item = u64>>(amounts: I) -> Option<u64> {
    amounts.into_iter().try_fold(0u64, credit)
}

/// True when issuing `amounts` would stay within the supply cap.
pub fn within_cap<I: IntoIterator<Item = u64>>(amounts: I) -> bool {
    matches!(total_supply(amounts), Some(t) if t <= MAX_SUPPLY_UNITS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_is_21m_coins() {
        assert_eq!(MAX_SUPPLY_UNITS, 2_100_000_000_000_000);
    }

    #[test]
    fn credit_and_debit() {
        assert_eq!(credit(90, 10), Some(100));
        assert_eq!(credit(u64::MAX, 1), None);
        assert_eq!(debit(100, 10), Some(90));
        assert_eq!(debit(5, 10), None);
    }

    const FIVE_MIN: u64 = 300;

    #[test]
    fn first_reward_is_about_100_coins_at_5_minutes() {
        let r = block_reward(0, FIVE_MIN);
        assert_eq!(r, 10_013_580_322); // 100.13580322 coins
        assert_eq!(tail_reward(FIVE_MIN), 150_000_000); // 1.5 coins
    }

    #[test]
    fn reward_shrinks_then_holds_at_tail() {
        assert!(block_reward(MAX_SUPPLY_UNITS / 2, FIVE_MIN) < block_reward(0, FIVE_MIN));
        assert_eq!(block_reward(MAX_SUPPLY_UNITS, FIVE_MIN), tail_reward(FIVE_MIN));
        assert_eq!(block_reward(u64::MAX, FIVE_MIN), tail_reward(FIVE_MIN));
    }

    #[test]
    fn emission_matches_monero_timeline() {
        // Simulate 5-minute blocks until the tail takes over.
        let (mut generated, mut blocks) = (0u64, 0u64);
        let mut half_at = None;
        while block_reward(generated, FIVE_MIN) > tail_reward(FIVE_MIN) {
            generated += block_reward(generated, FIVE_MIN);
            blocks += 1;
            if half_at.is_none() && generated >= MAX_SUPPLY_UNITS / 2 {
                half_at = Some(blocks);
            }
        }
        let years = |b: u64| b as f64 * 300.0 / (365.25 * 86_400.0);
        let half = years(half_at.unwrap());
        assert!((1.3..1.5).contains(&half), "half mined after {half} years");
        let tail = years(blocks);
        assert!((8.0..9.0).contains(&tail), "tail starts after {tail} years");
        assert!(generated <= MAX_SUPPLY_UNITS, "curve never overshoots the main supply");
        assert!(generated > MAX_SUPPLY_UNITS / 100 * 98);
    }

    #[test]
    fn total_and_cap() {
        assert_eq!(total_supply([100, 0, 5]), Some(105));
        assert_eq!(total_supply([u64::MAX, 1]), None);
        assert!(within_cap([MAX_SUPPLY_UNITS]));
        assert!(!within_cap([MAX_SUPPLY_UNITS, 1]));
        assert!(!within_cap([u64::MAX, 1]));
    }
}
