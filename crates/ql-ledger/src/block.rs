//! Genesis and proof-of-work blocks.
//!
//! A block's id is SHA-512 of its header (used for linking, like every other
//! ledger hash). Its proof of work is RandomX of the same header bytes, keyed
//! by an earlier block (`pow::seed_height`), checked against the header's
//! difficulty.

use serde::{Deserialize, Serialize};

use ql_core::hash::{len_prefixed, sha512};
use ql_core::{Address, Scheme, SignedTransfer};

use crate::finality::{FinalityParams, SignedVote, SlashEvidence};
use crate::pow::{meets_difficulty, pow_hash};
use crate::randomx::Seed;

// v6: checkpoint headers commit to state (v5 added finality, v4 RandomX).
const GENESIS_DOMAIN: &[u8] = b"QL-GENESIS-v7";
const HEADER_DOMAIN: &[u8] = b"QL-HEADER-v4";
const TRANSFERS_DOMAIN: &[u8] = b"QL-TRANSFERS-v1";
const VOTES_DOMAIN: &[u8] = b"QL-VOTES-v1";
const EVIDENCE_DOMAIN: &[u8] = b"QL-EVIDENCES-v1";
/// 4: checkpoint headers commit to state (3 added votes and evidence, 2 was
/// RandomX without finality, 1 was SHA-256d).
pub const HEADER_VERSION: u32 = 4;
/// Most finality votes in one block.
pub const MAX_BLOCK_VOTES: usize = 64;
/// Most transfer bytes (sum of `SignedTransfer::wire_size`) in one block:
/// about 260 ML-DSA or 125 SLH-DSA transfers. Fees are priced per byte.
pub const MAX_BLOCK_TRANSFER_BYTES: usize = 1_000_000;
/// Most slashing evidence items in one block.
pub const MAX_BLOCK_EVIDENCE: usize = 16;

pub type BlockId = [u8; 64];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Allocation {
    pub address: Address,
    /// Total coins, including `voting`.
    pub amount: u64,
    /// Part of `amount` locked as finality voting stake: this address is a
    /// genesis validator with this weight. Locked for this protocol version
    /// and slashable; the rest is spendable.
    #[serde(default)]
    pub voting: u64,
}

impl Allocation {
    pub fn new(address: Address, amount: u64) -> Self {
        Allocation { address, amount, voting: 0 }
    }

    /// Spendable part of the allocation.
    pub fn spendable(&self) -> u64 {
        self.amount.saturating_sub(self.voting)
    }
}

/// Consensus parameters fixed at genesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowParams {
    /// Target seconds between blocks (300 on mainnet).
    pub target_block_secs: u64,
    /// Difficulty of the first block; later blocks follow LWMA.
    pub initial_difficulty: u64,
}

impl PowParams {
    /// Initial difficulty is about 5 minutes for one CPU core in RandomX fast
    /// mode (roughly 500 hashes/s); LWMA takes over from the next block.
    pub const MAINNET: PowParams = PowParams { target_block_secs: 300, initial_difficulty: 1 << 17 };
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Genesis {
    pub chain_id: String,
    /// Signature schemes transfers may use.
    pub allowed_schemes: Vec<Scheme>,
    pub pow: PowParams,
    pub finality: FinalityParams,
    /// Unix seconds; the first block must be later than this.
    pub timestamp: u64,
    /// Coins that exist before mining (empty for a fair launch).
    pub allocations: Vec<Allocation>,
}

impl Genesis {
    /// Id that block 1 links to. Commits to every field.
    pub fn id(&self) -> BlockId {
        let mut parts: Vec<Vec<u8>> = vec![
            GENESIS_DOMAIN.to_vec(),
            len_prefixed(self.chain_id.as_bytes()),
            len_prefixed(&self.allowed_schemes.iter().map(|s| s.tag()).collect::<Vec<u8>>()),
            self.pow.target_block_secs.to_be_bytes().to_vec(),
            self.pow.initial_difficulty.to_be_bytes().to_vec(),
            self.finality.checkpoint_interval.to_be_bytes().to_vec(),
            self.timestamp.to_be_bytes().to_vec(),
        ];
        for a in &self.allocations {
            parts.push(a.address.0.to_vec());
            parts.push(a.amount.to_be_bytes().to_vec());
            parts.push(a.voting.to_be_bytes().to_vec());
        }
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        sha512(&refs)
    }

    pub fn hash(&self) -> Vec<u8> {
        self.id().to_vec()
    }

    /// Coins allocated at genesis.
    pub fn allocated(&self) -> u64 {
        ql_core::supply::total_supply(self.allocations.iter().map(|a| a.amount)).unwrap_or(u64::MAX)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub version: u32,
    pub height: u64,
    #[serde(with = "ql_core::hex_bytes")]
    pub prev_id: Vec<u8>,
    /// Unix seconds.
    pub timestamp: u64,
    pub difficulty: u64,
    /// Receives `reward`, credited `COINBASE_MATURITY` blocks later.
    pub miner: Address,
    pub reward: u64,
    /// Commitment to the ordered list of transfer ids.
    #[serde(with = "ql_core::hex_bytes")]
    pub transfers_root: Vec<u8>,
    /// Commitment to the ordered list of finality vote ids.
    #[serde(with = "ql_core::hex_bytes")]
    pub votes_root: Vec<u8>,
    /// Commitment to the ordered list of slashing evidence ids.
    #[serde(with = "ql_core::hex_bytes")]
    pub evidence_root: Vec<u8>,
    /// On checkpoint heights, `state::state_root` of the state this block
    /// builds on (after its parent); empty otherwise.
    #[serde(with = "ql_core::hex_bytes")]
    pub state_root: Vec<u8>,
    pub nonce: u64,
}

impl BlockHeader {
    /// Deterministic encoding hashed for both the id and the proof of work.
    /// The nonce is last so a miner can rewrite only the final 8 bytes.
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_DOMAIN.len() + 4 + 8 + 68 + 8 + 8 + 32 + 8 + 4 * 68 + 8);
        out.extend_from_slice(HEADER_DOMAIN);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&len_prefixed(&self.prev_id));
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.difficulty.to_be_bytes());
        out.extend_from_slice(&self.miner.0);
        out.extend_from_slice(&self.reward.to_be_bytes());
        out.extend_from_slice(&len_prefixed(&self.transfers_root));
        out.extend_from_slice(&len_prefixed(&self.votes_root));
        out.extend_from_slice(&len_prefixed(&self.evidence_root));
        out.extend_from_slice(&len_prefixed(&self.state_root));
        out.extend_from_slice(&self.nonce.to_be_bytes());
        out
    }

    pub fn id(&self) -> BlockId {
        sha512(&[&self.bytes()])
    }

    /// RandomX hash of the header under `seed` (`Ledger::seed_after` its parent).
    pub fn pow_hash(&self, seed: &Seed) -> [u8; 32] {
        pow_hash(seed, &self.bytes())
    }

    pub fn meets_difficulty(&self, seed: &Seed) -> bool {
        meets_difficulty(&self.pow_hash(seed), self.difficulty)
    }
}

/// Length of the nonce, the last field of `BlockHeader::bytes()`.
pub const NONCE_LEN: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transfers: Vec<SignedTransfer>,
    #[serde(default)]
    pub votes: Vec<SignedVote>,
    #[serde(default)]
    pub evidence: Vec<SlashEvidence>,
}

/// SHA-512 over a domain and an ordered list of ids.
fn ids_root(domain: &[u8], ids: &[[u8; 64]]) -> Vec<u8> {
    let mut parts: Vec<&[u8]> = vec![domain];
    parts.extend(ids.iter().map(|i| i.as_slice()));
    sha512(&parts).to_vec()
}

/// Commitment to the ordered transfer ids.
/// Total wire bytes of `transfers`.
pub fn transfer_bytes(transfers: &[SignedTransfer]) -> usize {
    transfers.iter().map(SignedTransfer::wire_size).sum()
}

/// Total fees `transfers` pay, saturating (each fee is covered by its
/// sender's balance, so the real sum is bounded by the supply).
pub fn transfer_fees(transfers: &[SignedTransfer]) -> u64 {
    transfers.iter().fold(0u64, |sum, st| sum.saturating_add(st.transfer.fee))
}

pub fn transfers_root(transfers: &[SignedTransfer]) -> Vec<u8> {
    ids_root(TRANSFERS_DOMAIN, &transfers.iter().map(SignedTransfer::id).collect::<Vec<_>>())
}

/// Commitment to the ordered vote ids.
pub fn votes_root(votes: &[SignedVote]) -> Vec<u8> {
    ids_root(VOTES_DOMAIN, &votes.iter().map(SignedVote::id).collect::<Vec<_>>())
}

/// Commitment to the ordered evidence ids.
pub fn evidence_root(evidence: &[SlashEvidence]) -> Vec<u8> {
    ids_root(EVIDENCE_DOMAIN, &evidence.iter().map(SlashEvidence::id).collect::<Vec<_>>())
}

impl Block {
    /// A block with transfers only (no votes or evidence).
    pub fn new(header: BlockHeader, transfers: Vec<SignedTransfer>) -> Self {
        Block { header, transfers, votes: Vec::new(), evidence: Vec::new() }
    }

    pub fn id(&self) -> BlockId {
        self.header.id()
    }

    pub fn height(&self) -> u64 {
        self.header.height
    }

    /// The header commits to exactly these transfers, votes and evidence.
    pub fn body_matches_header(&self) -> bool {
        transfers_root(&self.transfers) == self.header.transfers_root
            && votes_root(&self.votes) == self.header.votes_root
            && evidence_root(&self.evidence) == self.header.evidence_root
    }

    /// On-ledger size: header, transfers, votes and evidence.
    pub fn size_bytes(&self) -> usize {
        self.header.bytes().len()
            + self.transfers.iter().map(SignedTransfer::wire_size).sum::<usize>()
            + self.votes.iter().map(SignedVote::wire_size).sum::<usize>()
            + self.evidence.iter().map(SlashEvidence::wire_size).sum::<usize>()
    }
}

/// Result of one bounded nonce search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MineRound {
    /// Winning nonce, if one met the difficulty.
    pub found: Option<u64>,
    /// Hashes computed.
    pub hashes: u64,
    /// Lowest (best) hash seen this round.
    pub best_hash: [u8; 32],
}

/// Search nonces for a header meeting its difficulty with the given hash
/// function, starting at `start` and trying at most `attempts`. The header
/// bytes are built once; only the trailing nonce bytes change per attempt.
pub fn mine_with(header: &BlockHeader, start: u64, attempts: u64, mut hash: impl FnMut(&[u8]) -> [u8; 32]) -> MineRound {
    let mut bytes = header.bytes();
    let at = bytes.len() - NONCE_LEN;
    let mut round = MineRound { found: None, hashes: 0, best_hash: [0xff; 32] };
    let mut nonce = start;
    while round.hashes < attempts {
        bytes[at..].copy_from_slice(&nonce.to_be_bytes());
        let h = hash(&bytes);
        round.hashes += 1;
        round.best_hash = round.best_hash.min(h);
        if meets_difficulty(&h, header.difficulty) {
            round.found = Some(nonce);
            break;
        }
        nonce = nonce.wrapping_add(1);
    }
    round
}

/// `mine_with` using RandomX in light mode under `seed`. Returns the winning nonce.
pub fn mine(header: &BlockHeader, seed: &Seed, start: u64, attempts: u64) -> Option<u64> {
    mine_with(header, start, attempts, |b| pow_hash(seed, b)).found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(difficulty: u64) -> BlockHeader {
        BlockHeader {
            version: HEADER_VERSION,
            height: 1,
            prev_id: vec![7; 64],
            timestamp: 1_000,
            difficulty,
            miner: Address([1; 32]),
            reward: 5,
            transfers_root: transfers_root(&[]),
            votes_root: votes_root(&[]),
            evidence_root: evidence_root(&[]),
            state_root: Vec::new(),
            nonce: 0,
        }
    }

    #[test]
    fn nonce_is_the_trailing_bytes() {
        let mut h = header(1);
        let a = h.bytes();
        h.nonce = 0x0102030405060708;
        let b = h.bytes();
        assert_eq!(a.len(), b.len());
        assert_eq!(a[..a.len() - NONCE_LEN], b[..b.len() - NONCE_LEN]);
        assert_eq!(&b[b.len() - NONCE_LEN..], &[1, 2, 3, 4, 5, 6, 7, 8]);
    }

    const SEED: Seed = [3; 32];

    #[test]
    fn mining_finds_a_valid_nonce() {
        let mut h = header(8);
        let nonce = mine(&h, &SEED, 0, 100_000).expect("difficulty 8 is easy");
        h.nonce = nonce;
        assert!(h.meets_difficulty(&SEED));
        assert_eq!(h.pow_hash(&SEED), pow_hash(&SEED, &h.bytes()));
    }

    #[test]
    fn mine_with_reports_hashes_and_best() {
        // A fake hash that counts down: the 3rd attempt is the first to meet difficulty 2.
        let h = header(2);
        let mut calls = 0u8;
        let round = mine_with(&h, 10, 100, |_| {
            calls += 1;
            let mut out = [0xff; 32];
            out[0] = 0xff - calls * 0x30;
            out
        });
        assert_eq!(round.found, Some(12));
        assert_eq!(round.hashes, 3);
        assert_eq!(round.best_hash[0], 0xff - 3 * 0x30);
        let none = mine_with(&h, 0, 5, |_| [0xff; 32]);
        assert_eq!((none.found, none.hashes, none.best_hash), (None, 5, [0xff; 32]));
    }

    #[test]
    fn header_fields_all_change_the_id() {
        let base = header(5);
        let variants = [
            BlockHeader { height: 2, ..base.clone() },
            BlockHeader { prev_id: vec![8; 64], ..base.clone() },
            BlockHeader { timestamp: 1_001, ..base.clone() },
            BlockHeader { difficulty: 6, ..base.clone() },
            BlockHeader { miner: Address([2; 32]), ..base.clone() },
            BlockHeader { reward: 6, ..base.clone() },
            BlockHeader { transfers_root: vec![0; 64], ..base.clone() },
            BlockHeader { votes_root: vec![0; 64], ..base.clone() },
            BlockHeader { evidence_root: vec![0; 64], ..base.clone() },
            BlockHeader { state_root: vec![0; 64], ..base.clone() },
            BlockHeader { nonce: 1, ..base.clone() },
        ];
        for v in variants {
            assert_ne!(v.id(), base.id());
        }
    }
}
