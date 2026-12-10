//! Consensus rules that change at scheduled heights (hard-fork upgrades).
//!
//! A chain's `Schedule` lists rule sets and the block height each one starts
//! at. Every block is checked against the rules for its own height, so a
//! node replaying old blocks applies the old rules and the same binary can
//! follow a chain across an upgrade. A release that changes consensus adds a
//! new rule set with a later activation height to that chain's entry in
//! `KNOWN_CHAINS`; nodes that do not upgrade stop following the chain at that
//! height and report that an upgrade is required.
//!
//! Only the parameters in `Rules` can change this way. The coinbase
//! maturity, difficulty and median-time windows and the RandomX epoch stay
//! global: changing them mid-chain needs transition logic first.

use ql_core::TxKind;

use crate::block::{BlockId, HEADER_VERSION, MAX_BLOCK_EVIDENCE, MAX_BLOCK_TRANSFER_BYTES, MAX_BLOCK_VOTES};
use crate::error::LedgerError;
use crate::ledger::MAX_BLOCK_TRANSFERS;

/// The consensus parameters an upgrade can change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rules {
    /// Version every block under these rules must carry. Strictly increases
    /// with each upgrade so a block shows which rules built it.
    pub header_version: u32,
    pub max_block_transfers: usize,
    /// Most transfer bytes (sum of `SignedTransfer::wire_size`) in one block.
    pub max_block_transfer_bytes: usize,
    pub max_block_votes: usize,
    pub max_block_evidence: usize,
    /// Transaction kinds blocks may contain.
    pub tx_kinds: &'static [TxKind],
}

impl Rules {
    /// The rules every chain starts with.
    pub const V1: Rules = Rules {
        header_version: HEADER_VERSION,
        max_block_transfers: MAX_BLOCK_TRANSFERS,
        max_block_transfer_bytes: MAX_BLOCK_TRANSFER_BYTES,
        max_block_votes: MAX_BLOCK_VOTES,
        max_block_evidence: MAX_BLOCK_EVIDENCE,
        tx_kinds: &[TxKind::Transfer],
    };

    pub fn allows(&self, kind: TxKind) -> bool {
        self.tx_kinds.contains(&kind)
    }
}

/// One rule set and the first block height it applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Activation {
    pub height: u64,
    pub rules: Rules,
}

/// The rule sets of one chain in activation order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    activations: Vec<Activation>,
}

/// A chain this release knows upgrades for: its genesis id and schedule.
struct KnownChain {
    genesis_id: BlockId,
    activations: &'static [Activation],
}

/// Upgrade schedules compiled into this release. Empty until a public chain
/// exists: add `{ genesis_id, activations: &[V1 at 1, V2 at N, ..] }` for it.
const KNOWN_CHAINS: &[KnownChain] = &[];

impl Schedule {
    /// Validate a schedule: it starts at height 1, heights and header
    /// versions strictly increase.
    pub fn new(activations: Vec<Activation>) -> Result<Schedule, LedgerError> {
        let bad = |m: &str| Err(LedgerError::BadSchedule(m.to_string()));
        match activations.first() {
            None => return bad("no rule sets"),
            Some(a) if a.height != 1 => return bad("the first rule set must start at height 1"),
            _ => {}
        }
        for w in activations.windows(2) {
            if w[1].height <= w[0].height {
                return bad("activation heights must strictly increase");
            }
            if w[1].rules.header_version <= w[0].rules.header_version {
                return bad("header versions must strictly increase");
            }
        }
        Ok(Schedule { activations })
    }

    /// `Rules::V1` from height 1, with no upgrades.
    pub fn initial() -> Schedule {
        Schedule { activations: vec![Activation { height: 1, rules: Rules::V1 }] }
    }

    /// The rules for a block at `height` (heights below 1 use the first set).
    pub fn rules_at(&self, height: u64) -> &Rules {
        let i = self.activations.partition_point(|a| a.height <= height);
        &self.activations[i.saturating_sub(1)].rules
    }

    /// Highest header version this schedule knows.
    pub fn max_header_version(&self) -> u32 {
        self.activations.last().expect("schedule is never empty").rules.header_version
    }

    /// Whether some rule set uses `version`.
    pub fn knows_version(&self, version: u32) -> bool {
        self.activations.iter().any(|a| a.rules.header_version == version)
    }

    pub fn activations(&self) -> &[Activation] {
        &self.activations
    }
}

/// The schedule this release has for the chain with `genesis_id`; chains it
/// does not know (local and test chains) use `Schedule::initial`.
pub fn schedule_for(genesis_id: &BlockId) -> Schedule {
    lookup(KNOWN_CHAINS, genesis_id)
}

fn lookup(known: &[KnownChain], genesis_id: &BlockId) -> Schedule {
    known
        .iter()
        .find(|c| c.genesis_id == *genesis_id)
        .map(|c| Schedule::new(c.activations.to_vec()).expect("compiled schedules are valid"))
        .unwrap_or_else(Schedule::initial)
}

#[cfg(test)]
pub(crate) mod test_util {
    use super::*;

    /// A test upgrade: header version 5 with at most `max_transfers` transfers.
    pub fn v2(max_transfers: usize) -> Rules {
        Rules { header_version: HEADER_VERSION + 1, max_block_transfers: max_transfers, ..Rules::V1 }
    }

    /// V1, then `v2(max_transfers)` from `height`.
    pub fn upgrade_at(height: u64, max_transfers: usize) -> Schedule {
        Schedule::new(vec![Activation { height: 1, rules: Rules::V1 }, Activation { height, rules: v2(max_transfers) }])
            .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::test_util::*;
    use super::*;

    fn at(height: u64, rules: Rules) -> Activation {
        Activation { height, rules }
    }

    #[test]
    fn schedules_must_start_at_one_and_increase() {
        assert!(Schedule::new(vec![]).is_err());
        assert!(Schedule::new(vec![at(2, Rules::V1)]).is_err());
        assert!(Schedule::new(vec![at(1, Rules::V1), at(1, v2(1))]).is_err(), "same height");
        assert!(Schedule::new(vec![at(1, Rules::V1), at(5, Rules::V1)]).is_err(), "same version");
        assert!(Schedule::new(vec![at(1, v2(1)), at(5, Rules::V1)]).is_err(), "version goes down");
        assert!(Schedule::new(vec![at(1, Rules::V1), at(5, v2(1))]).is_ok());
    }

    #[test]
    fn rules_switch_exactly_at_the_activation_height() {
        let s = upgrade_at(10, 2);
        assert_eq!(*s.rules_at(0), Rules::V1);
        assert_eq!(*s.rules_at(1), Rules::V1);
        assert_eq!(*s.rules_at(9), Rules::V1);
        assert_eq!(*s.rules_at(10), v2(2));
        assert_eq!(*s.rules_at(u64::MAX), v2(2));
        assert_eq!(s.max_header_version(), HEADER_VERSION + 1);
        assert!(s.knows_version(HEADER_VERSION) && s.knows_version(HEADER_VERSION + 1));
        assert!(!s.knows_version(HEADER_VERSION + 2));
    }

    #[test]
    fn known_chains_get_their_schedule_and_others_the_initial_one() {
        const ACTS: &[Activation] =
            &[Activation { height: 1, rules: Rules::V1 }, Activation { height: 7, rules: Rules { header_version: 9, ..Rules::V1 } }];
        let known = [KnownChain { genesis_id: [3; 64], activations: ACTS }];
        assert_eq!(lookup(&known, &[3; 64]).rules_at(7).header_version, 9);
        assert_eq!(lookup(&known, &[4; 64]), Schedule::initial());
        for c in KNOWN_CHAINS {
            Schedule::new(c.activations.to_vec()).expect("every compiled schedule is valid");
        }
    }

    #[test]
    fn v1_matches_the_original_constants_and_allows_only_transfers() {
        assert_eq!(Rules::V1.header_version, 4);
        assert_eq!(Rules::V1.max_block_transfers, 256);
        assert_eq!(Rules::V1.max_block_transfer_bytes, 1_000_000);
        assert!(Rules::V1.allows(TxKind::Transfer));
        assert!(!Rules::V1.allows(TxKind::Bond) && !Rules::V1.allows(TxKind::Unbond));
    }
}
