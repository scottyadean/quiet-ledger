//! Checkpoint finality (Casper FFG) with a fixed genesis validator set.
//!
//! Every `checkpoint_interval` blocks is a checkpoint; genesis is checkpoint
//! zero. Validators sign votes for a link from a justified source checkpoint
//! to a later target checkpoint that descends from it. A link backed by at
//! least two thirds of the genesis voting weight justifies its target, and
//! if the target is the source's immediate successor it also finalizes the
//! source. Votes travel inside blocks, so each branch has its own finality
//! state. The quorum denominator is the genesis weight on every branch, which
//! is what makes conflicting finality provably slashable (at least a third
//! of the weight signed a double or surround vote).
//!
//! Reference: Buterin and Griffith, "Casper the Friendly Finality Gadget".

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use ql_core::hash::sha512;
use ql_core::{Address, Keypair, Scheme, TransferError, sign_as, verify_as};

use crate::block::{BlockHeader, BlockId, Genesis};

const VOTE_DOMAIN: &[u8] = b"QL-VOTE-v1";
const VOTE_ID_DOMAIN: &[u8] = b"QL-VOTEID-v1";
const EVIDENCE_ID_DOMAIN: &[u8] = b"QL-EVIDENCE-v1";
/// Most validators a genesis may name. Bounds vote traffic: 64 votes per
/// block over a 12-block interval leaves room for about three rounds.
pub const MAX_VALIDATORS: usize = 256;
/// Share of the slashed stake paid to the miner who includes the evidence.
pub const SLASH_REWARD_DIVISOR: u64 = 8;

/// Finality settings fixed at genesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalityParams {
    /// Blocks between checkpoints (12: about an hour of 5-minute blocks).
    pub checkpoint_interval: u64,
}

impl FinalityParams {
    pub const MAINNET: FinalityParams = FinalityParams { checkpoint_interval: 12 };

    pub fn is_checkpoint(&self, height: u64) -> bool {
        height.is_multiple_of(self.checkpoint_interval.max(1))
    }

    /// Highest checkpoint height at or below `height`.
    pub fn checkpoint_at_or_below(&self, height: u64) -> u64 {
        height - height % self.checkpoint_interval.max(1)
    }
}

/// A checkpoint block: its height and id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Checkpoint {
    pub height: u64,
    #[serde(with = "ql_core::hex_bytes::array64")]
    pub id: BlockId,
}

impl Checkpoint {
    pub fn new(height: u64, id: BlockId) -> Self {
        Checkpoint { height, id }
    }

    fn bytes(&self) -> Vec<u8> {
        [self.height.to_be_bytes().as_slice(), self.id.as_slice()].concat()
    }
}

/// Why a vote, evidence or certificate is not acceptable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FinalityError {
    WrongGenesis,
    SchemeNotAllowed(&'static str),
    Signature(TransferError),
    /// Source must be lower than target, and both must be checkpoint heights.
    BadLink,
    /// A checkpoint is not on the branch of the block carrying the vote.
    NotOnBranch,
    /// Target is at or below the branch's finalized checkpoint.
    Stale,
    SourceNotJustified,
    NotValidator,
    /// The validator was slashed on this branch; its new votes do not count.
    Slashed,
    /// This validator's vote for this link is already counted.
    AlreadyCounted,
    /// Evidence whose votes do not conflict, or are not in canonical order.
    NotConflicting,
    AlreadySlashed,
    BadCertificate(String),
}

impl fmt::Display for FinalityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongGenesis => f.write_str("vote is for another genesis"),
            Self::SchemeNotAllowed(s) => write!(f, "signature scheme {s} is not allowed on this chain"),
            Self::Signature(e) => write!(f, "bad vote signature: {e}"),
            Self::BadLink => f.write_str("vote must link a lower checkpoint to a higher checkpoint"),
            Self::NotOnBranch => f.write_str("vote checkpoints are not on this branch"),
            Self::Stale => f.write_str("vote target is already final"),
            Self::SourceNotJustified => f.write_str("vote source is not justified"),
            Self::NotValidator => f.write_str("signer is not a genesis validator"),
            Self::Slashed => f.write_str("validator has been slashed"),
            Self::AlreadyCounted => f.write_str("vote already counted"),
            Self::NotConflicting => f.write_str("evidence votes do not conflict"),
            Self::AlreadySlashed => f.write_str("validator already slashed"),
            Self::BadCertificate(m) => write!(f, "bad finality certificate: {m}"),
        }
    }
}

/// A validator's vote for the link `source` -> `target`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Vote {
    #[serde(with = "ql_core::hex_bytes::array64")]
    pub genesis_id: BlockId,
    pub validator: Address,
    pub source: Checkpoint,
    pub target: Checkpoint,
}

impl Vote {
    /// Deterministic signed encoding:
    /// domain || genesis id || validator || source (height, id) || target (height, id)
    pub fn signing_bytes(&self) -> Vec<u8> {
        [VOTE_DOMAIN, &self.genesis_id, &self.validator.0, &self.source.bytes(), &self.target.bytes()].concat()
    }

    /// Two distinct votes for the same target height (FFG condition 1).
    pub fn is_double_with(&self, other: &Vote) -> bool {
        self != other && self.target.height == other.target.height
    }

    /// This vote's heights strictly enclose `other`'s (FFG condition 2).
    pub fn surrounds(&self, other: &Vote) -> bool {
        self.source.height < other.source.height && other.target.height < self.target.height
    }

    /// Slashable together: same validator and genesis, and a double or surround vote.
    pub fn conflicts_with(&self, other: &Vote) -> bool {
        self.validator == other.validator
            && self.genesis_id == other.genesis_id
            && (self.is_double_with(other) || self.surrounds(other) || other.surrounds(self))
    }
}

/// A vote with the validator's public key and post-quantum signature.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SignedVote {
    pub vote: Vote,
    pub scheme: Scheme,
    #[serde(with = "ql_core::hex_bytes")]
    pub public_key: Vec<u8>,
    #[serde(with = "ql_core::hex_bytes")]
    pub signature: Vec<u8>,
}

impl SignedVote {
    pub fn sign(vote: Vote, kp: &Keypair) -> Result<Self, TransferError> {
        let signature = sign_as(kp, &vote.validator, &vote.signing_bytes())?;
        Ok(SignedVote { vote, scheme: kp.scheme, public_key: kp.public.clone(), signature })
    }

    /// Stateless checks: genesis, scheme, link shape and signature.
    pub fn verify(&self, genesis: &Genesis, genesis_id: &BlockId) -> Result<(), FinalityError> {
        let v = &self.vote;
        if v.genesis_id != *genesis_id {
            return Err(FinalityError::WrongGenesis);
        }
        if !genesis.allowed_schemes.contains(&self.scheme) {
            return Err(FinalityError::SchemeNotAllowed(self.scheme.name()));
        }
        let f = &genesis.finality;
        if v.source.height >= v.target.height || !f.is_checkpoint(v.source.height) || !f.is_checkpoint(v.target.height) {
            return Err(FinalityError::BadLink);
        }
        verify_as(self.scheme, &self.public_key, &v.validator, &v.signing_bytes(), &self.signature)
            .map_err(FinalityError::Signature)
    }

    pub fn id(&self) -> [u8; 64] {
        sha512(&[VOTE_ID_DOMAIN, &self.vote.signing_bytes(), &[self.scheme.tag()], &self.public_key, &self.signature])
    }

    pub fn wire_size(&self) -> usize {
        self.vote.signing_bytes().len() + 1 + self.public_key.len() + self.signature.len()
    }
}

/// Two conflicting signed votes from one validator. The pair is stored in
/// id order so the same misconduct has one encoding and one id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlashEvidence {
    pub first: SignedVote,
    pub second: SignedVote,
}

impl SlashEvidence {
    /// Evidence from two votes in either order, or `None` if they do not conflict.
    pub fn new(a: SignedVote, b: SignedVote) -> Option<Self> {
        if !a.vote.conflicts_with(&b.vote) {
            return None;
        }
        let (first, second) = if a.id() < b.id() { (a, b) } else { (b, a) };
        Some(SlashEvidence { first, second })
    }

    pub fn validator(&self) -> Address {
        self.first.vote.validator
    }

    /// Both signatures valid and the votes conflict. The votes may name
    /// checkpoints on any branch, so no chain context is needed.
    pub fn verify(&self, genesis: &Genesis, genesis_id: &BlockId) -> Result<(), FinalityError> {
        if self.first.id() >= self.second.id() || !self.first.vote.conflicts_with(&self.second.vote) {
            return Err(FinalityError::NotConflicting);
        }
        self.first.verify(genesis, genesis_id)?;
        self.second.verify(genesis, genesis_id)
    }

    pub fn id(&self) -> [u8; 64] {
        sha512(&[EVIDENCE_ID_DOMAIN, &self.first.id(), &self.second.id()])
    }

    pub fn wire_size(&self) -> usize {
        self.first.wire_size() + self.second.wire_size()
    }
}

/// True when `weight` is at least two thirds of `total` (3w >= 2t, in u128
/// so it cannot overflow). Never true for zero total weight.
pub fn is_quorum(weight: u128, total: u128) -> bool {
    total > 0 && weight.saturating_mul(3) >= total.saturating_mul(2)
}

/// Miner's share of a slashed stake (one eighth, rounded down).
pub fn slash_reward(stake: u64) -> u64 {
    stake / SLASH_REWARD_DIVISOR
}

/// Voting weights fixed at genesis.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidatorSet {
    weights: BTreeMap<Address, u64>,
    total: u128,
}

impl ValidatorSet {
    pub fn from_genesis(g: &Genesis) -> Self {
        let weights: BTreeMap<Address, u64> =
            g.allocations.iter().filter(|a| a.voting > 0).map(|a| (a.address, a.voting)).collect();
        let total = weights.values().map(|&w| w as u128).sum();
        ValidatorSet { weights, total }
    }

    pub fn weight(&self, a: &Address) -> u64 {
        self.weights.get(a).copied().unwrap_or(0)
    }

    pub fn total(&self) -> u128 {
        self.total
    }

    pub fn len(&self) -> usize {
        self.weights.len()
    }

    pub fn is_empty(&self) -> bool {
        self.weights.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Address, &u64)> {
        self.weights.iter()
    }
}

/// Serde helper: a map stored as a list of (key, value) pairs, for keys
/// that are not strings (JSON object keys must be).
mod vec_map {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<K: Serialize, V: Serialize, S: Serializer>(m: &BTreeMap<K, V>, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(m.iter())
    }

    pub fn deserialize<'de, K, V, D>(d: D) -> Result<BTreeMap<K, V>, D::Error>
    where
        K: Deserialize<'de> + Ord,
        V: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        Ok(Vec::<(K, V)>::deserialize(d)?.into_iter().collect())
    }
}

/// Votes counted for one link.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkTally {
    pub weight: u128,
    pub voters: BTreeSet<Address>,
}

/// What counting a vote changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Progress {
    pub newly_justified: Option<Checkpoint>,
    pub newly_finalized: Option<Checkpoint>,
}

/// Finality as seen by one branch, after its latest block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalityState {
    /// Highest justified checkpoint.
    pub justified: Checkpoint,
    pub finalized: Checkpoint,
    /// Justified checkpoints at or above `finalized`, each with the source
    /// of the link that justified it (genesis maps to itself).
    #[serde(with = "vec_map")]
    justified_by: BTreeMap<Checkpoint, Checkpoint>,
    /// Tallies for links whose target is above `finalized`.
    #[serde(with = "vec_map")]
    links: BTreeMap<(Checkpoint, Checkpoint), LinkTally>,
    /// Validators slashed on this branch.
    slashed: BTreeSet<Address>,
}

impl FinalityState {
    /// Genesis starts justified and finalized.
    pub fn genesis(genesis_id: BlockId) -> Self {
        let g = Checkpoint::new(0, genesis_id);
        FinalityState {
            justified: g,
            finalized: g,
            justified_by: BTreeMap::from([(g, g)]),
            links: BTreeMap::new(),
            slashed: BTreeSet::new(),
        }
    }

    /// Deterministic encoding of every field, for state commitments.
    pub fn commitment_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.justified.bytes());
        out.extend_from_slice(&self.finalized.bytes());
        out.extend_from_slice(&(self.justified_by.len() as u64).to_be_bytes());
        for (target, source) in &self.justified_by {
            out.extend_from_slice(&target.bytes());
            out.extend_from_slice(&source.bytes());
        }
        out.extend_from_slice(&(self.links.len() as u64).to_be_bytes());
        for ((source, target), tally) in &self.links {
            out.extend_from_slice(&source.bytes());
            out.extend_from_slice(&target.bytes());
            out.extend_from_slice(&tally.weight.to_be_bytes());
            out.extend_from_slice(&(tally.voters.len() as u64).to_be_bytes());
            for v in &tally.voters {
                out.extend_from_slice(&v.0);
            }
        }
        out.extend_from_slice(&(self.slashed.len() as u64).to_be_bytes());
        for a in &self.slashed {
            out.extend_from_slice(&a.0);
        }
        out
    }

    pub fn is_justified(&self, c: &Checkpoint) -> bool {
        self.justified_by.contains_key(c)
    }

    /// The source that justified `c`, if `c` is justified and not pruned.
    pub fn justified_by(&self, c: &Checkpoint) -> Option<Checkpoint> {
        self.justified_by.get(c).copied()
    }

    /// Highest justified checkpoint strictly below `height`.
    pub fn justified_below(&self, height: u64) -> Option<Checkpoint> {
        self.justified_by.keys().filter(|c| c.height < height).max_by_key(|c| c.height).copied()
    }

    pub fn tally(&self, source: &Checkpoint, target: &Checkpoint) -> Option<&LinkTally> {
        self.links.get(&(*source, *target))
    }

    /// Links still being counted (target above the finalized checkpoint).
    pub fn pending_links(&self) -> impl Iterator<Item = (&(Checkpoint, Checkpoint), &LinkTally)> {
        self.links.iter()
    }

    pub fn is_slashed(&self, a: &Address) -> bool {
        self.slashed.contains(a)
    }

    pub fn slashed(&self) -> &BTreeSet<Address> {
        &self.slashed
    }

    /// Record a slashing. The caller checked the evidence.
    pub fn slash(&mut self, validator: Address) -> Result<(), FinalityError> {
        if !self.slashed.insert(validator) {
            return Err(FinalityError::AlreadySlashed);
        }
        Ok(())
    }

    /// Branch-independent vote checks against this state: not stale, source
    /// justified, a validator, not slashed, not yet counted for the link.
    /// Returns the validator's weight.
    pub fn check_vote(&self, vote: &Vote, validators: &ValidatorSet) -> Result<u64, FinalityError> {
        if vote.target.height <= self.finalized.height {
            return Err(FinalityError::Stale);
        }
        if !self.is_justified(&vote.source) {
            return Err(FinalityError::SourceNotJustified);
        }
        let weight = validators.weight(&vote.validator);
        if weight == 0 {
            return Err(FinalityError::NotValidator);
        }
        if self.is_slashed(&vote.validator) {
            return Err(FinalityError::Slashed);
        }
        if self.tally(&vote.source, &vote.target).is_some_and(|t| t.voters.contains(&vote.validator)) {
            return Err(FinalityError::AlreadyCounted);
        }
        Ok(weight)
    }

    /// Count a checked vote. A quorum from a justified source justifies the
    /// target; if the target is the source's immediate successor, the
    /// source becomes finalized and older state is pruned.
    pub fn count(&mut self, vote: &Vote, weight: u64, validators: &ValidatorSet, interval: u64) -> Progress {
        let mut progress = Progress::default();
        let tally = self.links.entry((vote.source, vote.target)).or_default();
        if !tally.voters.insert(vote.validator) {
            return progress;
        }
        tally.weight += weight as u128;
        if !is_quorum(tally.weight, validators.total()) {
            return progress;
        }
        if let std::collections::btree_map::Entry::Vacant(e) = self.justified_by.entry(vote.target) {
            e.insert(vote.source);
            progress.newly_justified = Some(vote.target);
            if vote.target.height > self.justified.height {
                self.justified = vote.target;
            }
        }
        if vote.target.height == vote.source.height + interval && vote.source.height > self.finalized.height {
            self.finalized = vote.source;
            progress.newly_finalized = Some(vote.source);
            self.prune();
        }
        progress
    }

    fn prune(&mut self) {
        let floor = self.finalized.height;
        self.justified_by.retain(|c, _| c.height >= floor);
        self.links.retain(|(_, t), _| t.height > floor);
    }
}

/// One quorum link of a certificate: the votes that carried it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertLink {
    pub source: Checkpoint,
    pub target: Checkpoint,
    pub votes: Vec<SignedVote>,
}

/// Portable proof that a checkpoint is finalized, for nodes that never saw
/// the blocks carrying the votes (for example because a reorganization
/// orphaned them). `links` justify checkpoints from genesis upward and end
/// with the link that finalizes `links.last().source`. `headers` run from
/// height 1 to the last target along its branch, proving every link's
/// target descends from its source. Header ids are signed into the votes,
/// so hash linking alone proves ancestry; proof of work is not needed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalityCertificate {
    pub links: Vec<CertLink>,
    pub headers: Vec<BlockHeader>,
}

impl FinalityCertificate {
    /// The checkpoint this certificate finalizes (genesis if empty).
    pub fn finalized(&self, genesis_id: BlockId) -> Checkpoint {
        self.links.last().map_or(Checkpoint::new(0, genesis_id), |l| l.source)
    }

    /// Block id at each height 0..=last, checked as a hash-linked chain from genesis.
    fn chain_ids(&self, genesis_id: BlockId) -> Result<Vec<BlockId>, FinalityError> {
        let bad = |m: &str| FinalityError::BadCertificate(m.to_string());
        let mut ids = vec![genesis_id];
        for (i, h) in self.headers.iter().enumerate() {
            if h.height != i as u64 + 1 {
                return Err(bad("headers are not consecutive from height 1"));
            }
            if h.prev_id.as_slice() != ids[i].as_slice() {
                return Err(bad("headers do not link"));
            }
            ids.push(h.id());
        }
        Ok(ids)
    }

    /// Verify against the genesis and its validator set. Quorums count raw
    /// genesis weight (slashing ignored): conflicting certificates would
    /// still prove a third of the weight slashable. Returns the finalized checkpoint.
    pub fn verify(&self, genesis: &Genesis, genesis_id: BlockId, validators: &ValidatorSet) -> Result<Checkpoint, FinalityError> {
        let bad = |m: &str| FinalityError::BadCertificate(m.to_string());
        let ids = self.chain_ids(genesis_id)?;
        let on_chain = |c: &Checkpoint| ids.get(c.height as usize) == Some(&c.id);
        let mut justified: BTreeSet<Checkpoint> = BTreeSet::from([Checkpoint::new(0, genesis_id)]);
        for link in &self.links {
            if !on_chain(&link.source) || !on_chain(&link.target) {
                return Err(bad("link checkpoint not on the header chain"));
            }
            if !justified.contains(&link.source) {
                return Err(bad("link source not justified by an earlier link"));
            }
            let mut voters = BTreeSet::new();
            let mut weight: u128 = 0;
            for sv in &link.votes {
                if sv.vote.source != link.source || sv.vote.target != link.target {
                    return Err(bad("vote does not match its link"));
                }
                sv.verify(genesis, &genesis_id)?;
                let w = validators.weight(&sv.vote.validator);
                if w == 0 {
                    return Err(FinalityError::NotValidator);
                }
                if voters.insert(sv.vote.validator) {
                    weight += w as u128;
                }
            }
            if !is_quorum(weight, validators.total()) {
                return Err(bad("link lacks a two-thirds quorum"));
            }
            justified.insert(link.target);
        }
        let Some(last) = self.links.last() else { return Ok(Checkpoint::new(0, genesis_id)) };
        if last.target.height != last.source.height + genesis.finality.checkpoint_interval {
            return Err(bad("last link does not finalize its source"));
        }
        if ids.len() as u64 != last.target.height + 1 {
            return Err(bad("headers must end at the last target"));
        }
        Ok(last.source)
    }

    /// Header id at `height` (genesis for 0), if the certificate covers it.
    pub fn id_at(&self, genesis_id: BlockId, height: u64) -> Option<BlockId> {
        if height == 0 {
            return Some(genesis_id);
        }
        self.headers.get(height as usize - 1).map(BlockHeader::id)
    }
}
