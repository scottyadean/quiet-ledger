//! Finality votes and slashing evidence waiting for a block.
//!
//! Votes are verified once on admission. Every vote a node sees (pooled or
//! in any stored block) goes into a per-validator history, so a second vote
//! that conflicts with an earlier one (double or surround) becomes slashing
//! evidence automatically. Conflicting votes are still relayed, so other
//! nodes can detect the misconduct too, but are never selected for a block.

use std::collections::{BTreeMap, HashSet};

use ql_core::Address;

use crate::block::Block;
use crate::error::LedgerError;
use crate::finality::{FinalityError, SignedVote, SlashEvidence};
use crate::ledger::Ledger;
#[cfg(test)]
use crate::ledger::AddOutcome;

/// Most pending votes and evidence items held.
pub const MAX_POOL_VOTES: usize = 4_096;
pub const MAX_POOL_EVIDENCE: usize = 256;
/// Votes remembered per validator for conflict detection.
const HISTORY_PER_VALIDATOR: usize = 64;

/// What admitting a vote did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoteAdmit {
    /// Pending, eligible for the next block.
    Pending,
    /// Conflicts with an earlier vote by the same validator; evidence was
    /// created (or already existed). Relay it, but it is never mined.
    Conflict,
}

#[derive(Debug, Clone, Default)]
pub struct VotePool {
    votes: Vec<SignedVote>,
    vote_ids: HashSet<[u8; 64]>,
    evidence: Vec<SlashEvidence>,
    evidence_ids: HashSet<[u8; 64]>,
    history: BTreeMap<Address, Vec<SignedVote>>,
}

impl VotePool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn votes(&self) -> &[SignedVote] {
        &self.votes
    }

    pub fn evidence(&self) -> &[SlashEvidence] {
        &self.evidence
    }

    pub fn len(&self) -> usize {
        self.votes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.votes.is_empty()
    }

    pub fn has_vote(&self, id: &[u8; 64]) -> bool {
        self.vote_ids.contains(id)
    }

    pub fn has_evidence(&self, id: &[u8; 64]) -> bool {
        self.evidence_ids.contains(id)
    }

    /// Remember a vote for conflict detection. Returns evidence if it
    /// conflicts with a vote already in the history.
    fn remember(&mut self, sv: &SignedVote) -> Option<SlashEvidence> {
        let past = self.history.entry(sv.vote.validator).or_default();
        if past.contains(sv) {
            return None;
        }
        let evidence = past.iter().find(|p| p.vote.conflicts_with(&sv.vote)).and_then(|p| SlashEvidence::new(p.clone(), sv.clone()));
        past.push(sv.clone());
        if past.len() > HISTORY_PER_VALIDATOR {
            past.remove(0);
        }
        evidence
    }

    /// Record the votes of a stored block (any branch) in the history,
    /// returning any evidence found.
    pub fn observe_block(&mut self, ledger: &Ledger, block: &Block) -> Vec<SlashEvidence> {
        let found: Vec<SlashEvidence> = block.votes.iter().filter_map(|sv| self.remember(sv)).collect();
        found.into_iter().filter(|ev| self.add_evidence_checked(ledger, ev.clone()).unwrap_or(false)).collect()
    }

    /// Verify and admit a vote. Errors are returned for votes that are
    /// invalid or not useful on the current active chain.
    pub fn add_vote(&mut self, ledger: &Ledger, sv: SignedVote) -> Result<VoteAdmit, LedgerError> {
        let id = sv.id();
        if self.vote_ids.contains(&id) {
            return Err(LedgerError::Finality(FinalityError::AlreadyCounted));
        }
        sv.verify(ledger.genesis(), &ledger.genesis_id())?;
        if let Some(ev) = self.remember(&sv) {
            let _ = self.add_evidence_checked(ledger, ev);
            return Ok(VoteAdmit::Conflict);
        }
        ledger.check_vote_on(&ledger.tip_id(), ledger.finality(), &sv)?;
        if self.votes.len() >= MAX_POOL_VOTES {
            return Err(LedgerError::VotePoolFull);
        }
        self.vote_ids.insert(id);
        self.votes.push(sv);
        Ok(VoteAdmit::Pending)
    }

    /// Verify and admit evidence received from a peer or built locally.
    /// Returns true if it was new.
    pub fn add_evidence(&mut self, ledger: &Ledger, ev: SlashEvidence) -> Result<bool, LedgerError> {
        ev.verify(ledger.genesis(), &ledger.genesis_id())?;
        self.add_evidence_checked(ledger, ev)
    }

    fn add_evidence_checked(&mut self, ledger: &Ledger, ev: SlashEvidence) -> Result<bool, LedgerError> {
        let id = ev.id();
        if self.evidence_ids.contains(&id) {
            return Ok(false);
        }
        ledger.check_evidence(&ev)?;
        if self.evidence.len() >= MAX_POOL_EVIDENCE {
            return Err(LedgerError::VotePoolFull);
        }
        self.evidence_ids.insert(id);
        self.evidence.push(ev);
        Ok(true)
    }

    /// Votes and evidence for the next block on the active chain, in id
    /// order, each checked against the finality state the earlier picks
    /// produce, so the selection is valid as a block.
    pub fn select(&self, ledger: &Ledger) -> (Vec<SignedVote>, Vec<SlashEvidence>) {
        let rules = ledger.next_rules();
        let mut state = ledger.finality().clone();
        let mut evidence: Vec<&SlashEvidence> = self.evidence.iter().collect();
        evidence.sort_by_key(|e| e.id());
        let mut picked_ev = Vec::new();
        for ev in evidence {
            if picked_ev.len() == rules.max_block_evidence {
                break;
            }
            if ledger.check_evidence(ev).is_ok() && state.slash(ev.validator()).is_ok() {
                picked_ev.push(ev.clone());
            }
        }
        let mut votes: Vec<&SignedVote> = self.votes.iter().collect();
        votes.sort_by_key(|v| v.id());
        let interval = ledger.genesis().finality.checkpoint_interval;
        let mut picked = Vec::new();
        for sv in votes {
            if picked.len() == rules.max_block_votes {
                break;
            }
            if let Ok(w) = ledger.check_vote_on(&ledger.tip_id(), &state, sv) {
                state.count(&sv.vote, w, ledger.validators(), interval);
                picked.push(sv.clone());
            }
        }
        (picked, picked_ev)
    }

    /// Rebuild against the ledger after its active chain changed. Votes and
    /// evidence from blocks a reorganization removed go back in first;
    /// anything no longer useful on the active chain is dropped.
    pub fn reconcile(&mut self, ledger: &Ledger, returned: &[Block]) {
        let old_votes = std::mem::take(&mut self.votes);
        let old_ev = std::mem::take(&mut self.evidence);
        self.vote_ids.clear();
        self.evidence_ids.clear();
        let returned_votes = returned.iter().flat_map(|b| b.votes.iter().cloned());
        for sv in returned_votes.chain(old_votes) {
            let id = sv.id();
            if self.vote_ids.contains(&id) || self.votes.len() >= MAX_POOL_VOTES {
                continue;
            }
            if ledger.check_vote_on(&ledger.tip_id(), ledger.finality(), &sv).is_ok() {
                self.vote_ids.insert(id);
                self.votes.push(sv);
            }
        }
        let returned_ev = returned.iter().flat_map(|b| b.evidence.iter().cloned());
        for ev in returned_ev.chain(old_ev) {
            let _ = self.add_evidence_checked(ledger, ev);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finality::Checkpoint;
    use crate::ledger::test_util::*;

    fn setup() -> Ledger {
        let mut l = Ledger::new(genesis_with_validators(&[(1, 10, 10), (2, 10, 10), (3, 10, 10)])).unwrap();
        mine_to(&mut l, 2);
        l
    }

    #[test]
    fn admitted_votes_are_selected_in_id_order_and_mine_into_a_valid_block() {
        let mut l = setup();
        let mut pool = VotePool::new();
        let (g, c2) = (cp(&l, 0), cp(&l, 2));
        for v in [1, 2, 3] {
            assert_eq!(pool.add_vote(&l, vote(&l, v, g, c2)), Ok(VoteAdmit::Pending));
        }
        assert!(pool.add_vote(&l, vote(&l, 1, g, c2)).is_err(), "duplicate");
        let (votes, evidence) = pool.select(&l);
        assert_eq!(votes.len(), 3);
        assert!(evidence.is_empty());
        assert!(votes.windows(2).all(|w| w[0].id() < w[1].id()));
        mine_votes(&mut l, votes, evidence);
        assert_eq!(l.finality().justified, c2);
        pool.reconcile(&l, &[]);
        assert!(pool.is_empty(), "included votes are no longer useful");
    }

    #[test]
    fn conflicting_vote_becomes_evidence_and_is_never_selected() {
        let mut l = setup();
        let mut pool = VotePool::new();
        let g = cp(&l, 0);
        let side = mine_child(&l, l.block_at(1), vec![], 7, 5);
        pool.add_vote(&l, vote(&l, 1, g, cp(&l, 2))).unwrap();
        let other = vote(&l, 1, g, Checkpoint::new(2, side.id()));
        assert_eq!(pool.add_vote(&l, other), Ok(VoteAdmit::Conflict));
        assert_eq!(pool.evidence().len(), 1);
        let (votes, evidence) = pool.select(&l);
        assert_eq!((votes.len(), evidence.len()), (0, 1), "the slashed validator's vote is not selected");
        mine_votes(&mut l, votes, evidence);
        assert!(l.finality().is_slashed(&addr(1)));
        pool.reconcile(&l, &[]);
        assert!(pool.evidence().is_empty(), "evidence for a slashed validator is dropped");
    }

    #[test]
    fn votes_seen_in_blocks_are_checked_for_conflicts() {
        let mut l = setup();
        let mut pool = VotePool::new();
        let g = cp(&l, 0);
        let v = vote(&l, 2, g, cp(&l, 2));
        let b = mine_votes(&mut l, vec![v], vec![]);
        assert!(pool.observe_block(&l, &b).is_empty());
        let side = mine_child(&l, l.block_at(1), vec![], 7, 5);
        let other = vote(&l, 2, g, Checkpoint::new(2, side.id()));
        assert_eq!(pool.add_vote(&l, other), Ok(VoteAdmit::Conflict));
        assert_eq!(pool.evidence()[0].validator(), addr(2));
    }

    #[test]
    fn reorganization_returns_votes_to_the_pool() {
        let mut l = setup();
        let mut pool = VotePool::new();
        let (g, c2) = (cp(&l, 0), cp(&l, 2));
        let v = vote(&l, 3, g, c2);
        let carried = mine_votes(&mut l, vec![v], vec![]);
        // A heavier branch from block 2 without the vote.
        let mut parent = l.block_at(2).cloned();
        let mut undone = Vec::new();
        for _ in 0..2 {
            let b = mine_child(&l, parent.as_ref(), vec![], 7, 0);
            if let AddOutcome::Reorganized { undone: u, .. } = l.add_block(b.clone(), None).unwrap() {
                undone = u;
            }
            parent = Some(b);
        }
        assert_eq!(undone[0].id(), carried.id());
        pool.reconcile(&l, &undone);
        assert_eq!(pool.len(), 1, "the orphaned vote can be mined again");
    }
}
