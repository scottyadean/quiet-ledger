//! Coin supply constants and checked balance arithmetic.
//!
//! All amounts are integer base units. One coin is `UNITS_PER_COIN` units.

/// Base units per coin (same subdivision as Bitcoin).
pub const UNITS_PER_COIN: u64 = 100_000_000;

/// Hard cap on total issuance: 21,000,000 coins.
pub const MAX_SUPPLY_UNITS: u64 = coins_to_units(21_000_000);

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

    #[test]
    fn total_and_cap() {
        assert_eq!(total_supply([100, 0, 5]), Some(105));
        assert_eq!(total_supply([u64::MAX, 1]), None);
        assert!(within_cap([MAX_SUPPLY_UNITS]));
        assert!(!within_cap([MAX_SUPPLY_UNITS, 1]));
        assert!(!within_cap([u64::MAX, 1]));
    }
}
