//! Deterministic keys from one root secret (a seed phrase's 64-byte seed).
//!
//! There is no post-quantum equivalent of BIP-32 public derivation, so this
//! is hardened-only: each (scheme, account) key-generation seed is
//! HMAC-SHA512 keyed by the root over a domain-separated label, truncated to
//! the scheme's seed length, then expanded by the scheme's own deterministic
//! key generation. The same root always gives the same addresses, so one
//! phrase backs up every account.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;
use zeroize::Zeroize;

use crate::hash::sha512;
use crate::scheme::{Keypair, Scheme, SchemeError};

const HD_DOMAIN: &[u8] = b"QL-HD-v1";
const PHRASE_ID_DOMAIN: &[u8] = b"QL-PHRASE-ID-v1";

/// Length of a root secret (a BIP-39 seed).
pub const ROOT_LEN: usize = 64;

/// Key-generation seed for `scheme` and `account` under `root`.
pub fn derive_keygen_seed(root: &[u8; ROOT_LEN], scheme: Scheme, account: u32) -> Vec<u8> {
    let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(root).expect("HMAC takes any key length");
    mac.update(HD_DOMAIN);
    mac.update(&[scheme.tag()]);
    mac.update(&account.to_be_bytes());
    let mut out: [u8; 64] = mac.finalize().into_bytes().into();
    let seed = out[..scheme.seed_len()].to_vec();
    out.zeroize();
    seed
}

/// The keypair for `scheme` and `account` under `root`.
pub fn keypair_from_root(root: &[u8; ROOT_LEN], scheme: Scheme, account: u32) -> Result<Keypair, SchemeError> {
    scheme.keypair_from_seed(derive_keygen_seed(root, scheme, account))
}

/// Public fingerprint of a root, to group accounts made from the same
/// phrase. Reveals nothing usable about the root.
pub fn phrase_id(root: &[u8; ROOT_LEN]) -> [u8; 8] {
    sha512(&[PHRASE_ID_DOMAIN, root])[..8].try_into().expect("8 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::Address;

    const ROOT: [u8; ROOT_LEN] = [7; ROOT_LEN];

    #[test]
    fn seeds_have_each_schemes_length() {
        for s in Scheme::ALL {
            assert_eq!(derive_keygen_seed(&ROOT, s, 0).len(), s.seed_len());
        }
    }

    #[test]
    fn derivation_is_deterministic_and_separates_every_input() {
        let base = derive_keygen_seed(&ROOT, Scheme::MlDsa44, 0);
        assert_eq!(base, derive_keygen_seed(&ROOT, Scheme::MlDsa44, 0));
        assert_ne!(base, derive_keygen_seed(&ROOT, Scheme::MlDsa44, 1), "account");
        assert_ne!(base, derive_keygen_seed(&[8; ROOT_LEN], Scheme::MlDsa44, 0), "root");
        let slh = derive_keygen_seed(&ROOT, Scheme::SlhDsaSha2_128s, 0);
        assert_ne!(base[..], slh[..32], "scheme");
    }

    /// Fixed vectors: a change here changes every user's addresses.
    #[test]
    fn known_addresses() {
        let addr = |s, a| Address::of(&keypair_from_root(&ROOT, s, a).unwrap()).to_hex();
        assert_eq!(addr(Scheme::MlDsa44, 0), ML_DSA_0);
        assert_eq!(addr(Scheme::MlDsa44, 1), ML_DSA_1);
        assert_eq!(addr(Scheme::SlhDsaSha2_128s, 0), SLH_DSA_0);
        assert_eq!(hex::encode(phrase_id(&ROOT)), PHRASE_ID);
    }

    const ML_DSA_0: &str = "8f7cbf15f9c10172f67e94c6202950dae7ccaf226dab762e648261619f1c7e6d";
    const ML_DSA_1: &str = "3834e8fb52ec953c50816997eda4de6054e37d71ca1b93f58c9cafed01335543";
    const SLH_DSA_0: &str = "8b01ac1620117ebc1e2ad56873f4db4ab9c54c3e6b8a728411c4377dfc963e96";
    const PHRASE_ID: &str = "6f5c4f9fc4c68519";
}
