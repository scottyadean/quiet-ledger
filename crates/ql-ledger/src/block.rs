//! Genesis and block structures, linked by SHA-512 and signed by the validator.

use serde::{Deserialize, Serialize};

use ql_core::hash::{len_prefixed, sha512};
use ql_core::{Address, Keypair, Scheme, SignedTransfer};

const GENESIS_DOMAIN: &[u8] = b"QL-GENESIS-v2";
const BLOCK_DOMAIN: &[u8] = b"QL-BLOCK-v2";
const BLOCK_SIG_DOMAIN: &[u8] = b"QL-BLOCK-SIG-v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Allocation {
    pub address: Address,
    pub amount: u64,
}

/// Public identity of the block producer. Kept separate from wallet keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorKey {
    pub scheme: Scheme,
    #[serde(with = "ql_core::hex_bytes")]
    pub public_key: Vec<u8>,
}

impl ValidatorKey {
    pub fn of(kp: &Keypair) -> Self {
        ValidatorKey { scheme: kp.scheme, public_key: kp.public.clone() }
    }

    pub fn matches(&self, kp: &Keypair) -> bool {
        self.scheme == kp.scheme && self.public_key == kp.public
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Genesis {
    pub chain_id: String,
    /// Signature schemes transfers may use. Removing one is a governed change.
    pub allowed_schemes: Vec<Scheme>,
    pub validator: ValidatorKey,
    pub allocations: Vec<Allocation>,
}

impl Genesis {
    /// Height-0 hash that the first block links to. Commits to every field.
    pub fn hash(&self) -> Vec<u8> {
        let mut parts: Vec<Vec<u8>> = vec![
            GENESIS_DOMAIN.to_vec(),
            len_prefixed(self.chain_id.as_bytes()),
            len_prefixed(&self.allowed_schemes.iter().map(|s| s.tag()).collect::<Vec<u8>>()),
            vec![self.validator.scheme.tag()],
            len_prefixed(&self.validator.public_key),
        ];
        for a in &self.allocations {
            parts.push(a.address.0.to_vec());
            parts.push(a.amount.to_be_bytes().to_vec());
        }
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        sha512(&refs).to_vec()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub height: u64,
    pub timestamp_ms: u64,
    #[serde(with = "ql_core::hex_bytes")]
    pub prev_hash: Vec<u8>,
    pub transfers: Vec<SignedTransfer>,
    #[serde(with = "ql_core::hex_bytes")]
    pub hash: Vec<u8>,
    /// Validator signature over the block hash.
    #[serde(with = "ql_core::hex_bytes")]
    pub validator_signature: Vec<u8>,
}

impl Block {
    /// Build a block, compute its hash, and sign it with the validator key.
    pub fn build(
        height: u64,
        timestamp_ms: u64,
        prev_hash: Vec<u8>,
        transfers: Vec<SignedTransfer>,
        validator: &Keypair,
    ) -> Result<Self, ql_core::SchemeError> {
        let hash = Self::compute_hash(height, timestamp_ms, &prev_hash, &transfers);
        let validator_signature = validator.scheme.sign(&validator.secret, &Self::signing_message(&hash))?;
        Ok(Block { height, timestamp_ms, prev_hash, transfers, hash, validator_signature })
    }

    /// SHA-512(domain || height || timestamp || prev_hash || transfer ids...).
    pub fn compute_hash(height: u64, timestamp_ms: u64, prev_hash: &[u8], transfers: &[SignedTransfer]) -> Vec<u8> {
        let ids: Vec<[u8; 64]> = transfers.iter().map(SignedTransfer::id).collect();
        let mut parts: Vec<&[u8]> = Vec::with_capacity(4 + ids.len());
        let h = height.to_be_bytes();
        let t = timestamp_ms.to_be_bytes();
        parts.extend([BLOCK_DOMAIN, &h, &t, prev_hash]);
        parts.extend(ids.iter().map(|id| id.as_slice()));
        sha512(&parts).to_vec()
    }

    /// Domain-separated message the validator signs, so a block signature can
    /// never be confused with a transfer signature.
    fn signing_message(hash: &[u8]) -> Vec<u8> {
        [BLOCK_SIG_DOMAIN, hash].concat()
    }

    pub fn hash_is_valid(&self) -> bool {
        Self::compute_hash(self.height, self.timestamp_ms, &self.prev_hash, &self.transfers) == self.hash
    }

    pub fn signature_is_valid(&self, validator: &ValidatorKey) -> bool {
        validator
            .scheme
            .verify(&validator.public_key, &Self::signing_message(&self.hash), &self.validator_signature)
    }
}
