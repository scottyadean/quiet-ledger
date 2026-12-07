//! Genesis and proof-of-work blocks.
//!
//! A block's id is SHA-512 of its header (used for linking, like every other
//! ledger hash). Its proof of work is SHA-256d of the same header bytes,
//! checked against the header's difficulty.

use serde::{Deserialize, Serialize};

use ql_core::hash::{len_prefixed, sha512};
use ql_core::{Address, Scheme, SignedTransfer};

use crate::pow::{meets_difficulty, pow_hash};

const GENESIS_DOMAIN: &[u8] = b"QL-GENESIS-v3";
const HEADER_DOMAIN: &[u8] = b"QL-HEADER-v1";
const TRANSFERS_DOMAIN: &[u8] = b"QL-TRANSFERS-v1";
pub const HEADER_VERSION: u32 = 1;

pub type BlockId = [u8; 64];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Allocation {
    pub address: Address,
    pub amount: u64,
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
    pub const MAINNET: PowParams = PowParams { target_block_secs: 300, initial_difficulty: 1 << 24 };
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Genesis {
    pub chain_id: String,
    /// Signature schemes transfers may use.
    pub allowed_schemes: Vec<Scheme>,
    pub pow: PowParams,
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
            self.timestamp.to_be_bytes().to_vec(),
        ];
        for a in &self.allocations {
            parts.push(a.address.0.to_vec());
            parts.push(a.amount.to_be_bytes().to_vec());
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
    pub nonce: u64,
}

impl BlockHeader {
    /// Deterministic encoding hashed for both the id and the proof of work.
    /// The nonce is last so a miner can rewrite only the final 8 bytes.
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_DOMAIN.len() + 4 + 8 + 68 + 8 + 8 + 32 + 8 + 68 + 8);
        out.extend_from_slice(HEADER_DOMAIN);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&len_prefixed(&self.prev_id));
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.difficulty.to_be_bytes());
        out.extend_from_slice(&self.miner.0);
        out.extend_from_slice(&self.reward.to_be_bytes());
        out.extend_from_slice(&len_prefixed(&self.transfers_root));
        out.extend_from_slice(&self.nonce.to_be_bytes());
        out
    }

    pub fn id(&self) -> BlockId {
        sha512(&[&self.bytes()])
    }

    pub fn pow_hash(&self) -> [u8; 32] {
        pow_hash(&self.bytes())
    }

    pub fn meets_difficulty(&self) -> bool {
        meets_difficulty(&self.pow_hash(), self.difficulty)
    }
}

/// Length of the nonce, the last field of `BlockHeader::bytes()`.
pub const NONCE_LEN: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transfers: Vec<SignedTransfer>,
}

/// Commitment to the ordered transfer ids.
pub fn transfers_root(transfers: &[SignedTransfer]) -> Vec<u8> {
    let ids: Vec<[u8; 64]> = transfers.iter().map(SignedTransfer::id).collect();
    let mut parts: Vec<&[u8]> = vec![TRANSFERS_DOMAIN];
    parts.extend(ids.iter().map(|i| i.as_slice()));
    sha512(&parts).to_vec()
}

impl Block {
    pub fn id(&self) -> BlockId {
        self.header.id()
    }

    pub fn height(&self) -> u64 {
        self.header.height
    }

    pub fn transfers_root_is_valid(&self) -> bool {
        transfers_root(&self.transfers) == self.header.transfers_root
    }

    /// On-ledger size: header plus transfers.
    pub fn size_bytes(&self) -> usize {
        self.header.bytes().len() + self.transfers.iter().map(SignedTransfer::wire_size).sum::<usize>()
    }
}

/// Search nonces for a header meeting its difficulty, starting at `start` and
/// trying at most `attempts`. Returns the winning nonce. The header bytes are
/// built once; only the trailing nonce bytes change per attempt.
pub fn mine(header: &BlockHeader, start: u64, attempts: u64) -> Option<u64> {
    let mut bytes = header.bytes();
    let at = bytes.len() - NONCE_LEN;
    let mut nonce = start;
    for _ in 0..attempts {
        bytes[at..].copy_from_slice(&nonce.to_be_bytes());
        if meets_difficulty(&pow_hash(&bytes), header.difficulty) {
            return Some(nonce);
        }
        nonce = nonce.wrapping_add(1);
    }
    None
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

    #[test]
    fn mining_finds_a_valid_nonce() {
        let mut h = header(1_000);
        let nonce = mine(&h, 0, 1_000_000).expect("difficulty 1000 is easy");
        h.nonce = nonce;
        assert!(h.meets_difficulty());
        h.nonce = nonce.wrapping_add(1);
        // Almost certainly not valid at the next nonce; check the id changes at least.
        assert_ne!(h.id(), { let mut g = h.clone(); g.nonce = nonce; g.id() });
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
            BlockHeader { nonce: 1, ..base.clone() },
        ];
        for v in variants {
            assert_ne!(v.id(), base.id());
        }
    }
}
