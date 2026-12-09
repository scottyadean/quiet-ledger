//! Post-quantum signature schemes behind one interface.
//!
//! Secret material is stored as the scheme's key-generation seed so wallets
//! stay small; the full signing key is re-derived on demand.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Supported signature schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scheme {
    /// FIPS 205 SLH-DSA-SHA2-128s (stateless hash-based). Default.
    SlhDsaSha2_128s,
    /// FIPS 204 ML-DSA-44 (lattice-based). Benchmark comparison.
    MlDsa44,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemeError {
    BadSecretKey,
    BadPublicKey,
    BadSignature,
    Rng,
}

impl fmt::Display for SchemeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::BadSecretKey => "malformed secret key",
            Self::BadPublicKey => "malformed public key",
            Self::BadSignature => "malformed signature",
            Self::Rng => "system randomness unavailable",
        };
        f.write_str(s)
    }
}

impl std::error::Error for SchemeError {}

/// A generated keypair. `secret` is the key-generation seed.
#[derive(Clone)]
pub struct Keypair {
    pub scheme: Scheme,
    pub secret: Vec<u8>,
    pub public: Vec<u8>,
}

/// Operations every signature scheme provides.
trait SignatureOps {
    const SEED_LEN: usize;
    fn public_from_seed(seed: &[u8]) -> Result<Vec<u8>, SchemeError>;
    fn sign(seed: &[u8], msg: &[u8]) -> Result<Vec<u8>, SchemeError>;
    fn verify(public: &[u8], msg: &[u8], sig: &[u8]) -> bool;
}

struct SlhDsa;
struct MlDsa;

mod slh {
    use slh_dsa::signature::{Signer, Verifier};
    use slh_dsa::{Sha2_128s, Signature, SigningKey, VerifyingKey};

    use super::{SchemeError, SignatureOps, SlhDsa};

    /// sk_seed, sk_prf and pk_seed are each n = 16 bytes for the 128-bit set.
    const N: usize = 16;

    fn signing_key(seed: &[u8]) -> Result<SigningKey<Sha2_128s>, SchemeError> {
        if seed.len() != 3 * N {
            return Err(SchemeError::BadSecretKey);
        }
        Ok(SigningKey::slh_keygen_internal(
            &seed[..N],
            &seed[N..2 * N],
            &seed[2 * N..],
        ))
    }

    impl SignatureOps for SlhDsa {
        const SEED_LEN: usize = 3 * N;

        fn public_from_seed(seed: &[u8]) -> Result<Vec<u8>, SchemeError> {
            let sk = signing_key(seed)?;
            let vk: &VerifyingKey<Sha2_128s> = sk.as_ref();
            Ok(vk.to_vec())
        }

        fn sign(seed: &[u8], msg: &[u8]) -> Result<Vec<u8>, SchemeError> {
            let sk = signing_key(seed)?;
            let sig: Signature<Sha2_128s> = sk.sign(msg);
            Ok(sig.to_vec())
        }

        fn verify(public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
            let Ok(vk) = VerifyingKey::<Sha2_128s>::try_from(public) else {
                return false;
            };
            let Ok(sig) = Signature::<Sha2_128s>::try_from(sig) else {
                return false;
            };
            vk.verify(msg, &sig).is_ok()
        }
    }
}

mod ml {
    use ml_dsa::{
        EncodedVerifyingKey, Keypair, MlDsa44, Seed, Signature, Signer, SigningKey, Verifier,
        VerifyingKey,
    };

    use super::{MlDsa, SchemeError, SignatureOps};

    fn signing_key(seed: &[u8]) -> Result<SigningKey<MlDsa44>, SchemeError> {
        let seed = Seed::try_from(seed).map_err(|_| SchemeError::BadSecretKey)?;
        Ok(SigningKey::from_seed(&seed))
    }

    impl SignatureOps for MlDsa {
        const SEED_LEN: usize = 32;

        fn public_from_seed(seed: &[u8]) -> Result<Vec<u8>, SchemeError> {
            Ok(signing_key(seed)?.verifying_key().encode().to_vec())
        }

        fn sign(seed: &[u8], msg: &[u8]) -> Result<Vec<u8>, SchemeError> {
            let sig = signing_key(seed)?
                .try_sign(msg)
                .map_err(|_| SchemeError::BadSecretKey)?;
            Ok(sig.encode().to_vec())
        }

        fn verify(public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
            let Ok(enc) = EncodedVerifyingKey::<MlDsa44>::try_from(public) else {
                return false;
            };
            let vk = VerifyingKey::<MlDsa44>::decode(&enc);
            let Ok(sig) = Signature::<MlDsa44>::try_from(sig) else {
                return false;
            };
            vk.verify(msg, &sig).is_ok()
        }
    }
}

/// Dispatch a `SignatureOps` call to the implementation for `$scheme`.
macro_rules! dispatch {
    ($scheme:expr, $op:ident ( $($arg:expr),* )) => {
        match $scheme {
            Scheme::SlhDsaSha2_128s => <SlhDsa as SignatureOps>::$op($($arg),*),
            Scheme::MlDsa44 => <MlDsa as SignatureOps>::$op($($arg),*),
        }
    };
}

impl Scheme {
    pub const ALL: [Scheme; 2] = [Scheme::SlhDsaSha2_128s, Scheme::MlDsa44];

    /// FIPS display name.
    pub fn name(self) -> &'static str {
        match self {
            Scheme::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s",
            Scheme::MlDsa44 => "ML-DSA-44",
        }
    }

    /// One-byte tag used in deterministic encodings and address derivation.
    pub fn tag(self) -> u8 {
        match self {
            Scheme::SlhDsaSha2_128s => 1,
            Scheme::MlDsa44 => 2,
        }
    }

    pub fn seed_len(self) -> usize {
        match self {
            Scheme::SlhDsaSha2_128s => SlhDsa::SEED_LEN,
            Scheme::MlDsa44 => MlDsa::SEED_LEN,
        }
    }

    /// Public key length in bytes (fixed per scheme).
    pub fn public_len(self) -> usize {
        match self {
            Scheme::SlhDsaSha2_128s => 32,
            Scheme::MlDsa44 => 1312,
        }
    }

    /// Signature length in bytes (fixed per scheme).
    pub fn signature_len(self) -> usize {
        match self {
            Scheme::SlhDsaSha2_128s => 7856,
            Scheme::MlDsa44 => 2420,
        }
    }

    /// Generate a fresh keypair from system randomness.
    pub fn generate(self) -> Result<Keypair, SchemeError> {
        let mut seed = vec![0u8; self.seed_len()];
        getrandom::fill(&mut seed).map_err(|_| SchemeError::Rng)?;
        self.keypair_from_seed(seed)
    }

    /// Derive a keypair deterministically from a seed.
    pub fn keypair_from_seed(self, seed: Vec<u8>) -> Result<Keypair, SchemeError> {
        let public = dispatch!(self, public_from_seed(&seed))?;
        Ok(Keypair {
            scheme: self,
            secret: seed,
            public,
        })
    }

    pub fn sign(self, secret: &[u8], msg: &[u8]) -> Result<Vec<u8>, SchemeError> {
        dispatch!(self, sign(secret, msg))
    }

    pub fn verify(self, public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        dispatch!(self, verify(public, msg, sig))
    }
}

impl std::str::FromStr for Scheme {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "slh" | "slh-dsa" | "slh-dsa-sha2-128s" => Ok(Scheme::SlhDsaSha2_128s),
            "ml" | "ml-dsa" | "ml-dsa-44" => Ok(Scheme::MlDsa44),
            other => Err(format!("unknown scheme '{other}' (use slh or ml)")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(scheme: Scheme) {
        let kp = scheme.generate().unwrap();
        let msg = b"quiet ledger";
        let sig = scheme.sign(&kp.secret, msg).unwrap();
        assert!(scheme.verify(&kp.public, msg, &sig));
        assert!(!scheme.verify(&kp.public, b"quiet ledgeR", &sig));

        let mut bad = sig.clone();
        bad[10] ^= 1;
        assert!(!scheme.verify(&kp.public, msg, &bad));
        assert!(!scheme.verify(&kp.public, msg, &sig[..sig.len() - 1]));

        let other = scheme.generate().unwrap();
        assert!(!scheme.verify(&other.public, msg, &sig));
    }

    #[test]
    fn slh_dsa_roundtrip() {
        roundtrip(Scheme::SlhDsaSha2_128s);
    }

    #[test]
    fn ml_dsa_roundtrip() {
        roundtrip(Scheme::MlDsa44);
    }

    #[test]
    fn key_derivation_is_deterministic() {
        for scheme in Scheme::ALL {
            let seed = vec![7u8; scheme.seed_len()];
            let a = scheme.keypair_from_seed(seed.clone()).unwrap();
            let b = scheme.keypair_from_seed(seed).unwrap();
            assert_eq!(a.public, b.public);
        }
    }

    #[test]
    fn wrong_seed_length_rejected() {
        for scheme in Scheme::ALL {
            assert!(scheme.keypair_from_seed(vec![0u8; 5]).is_err());
        }
    }

    #[test]
    fn expected_sizes() {
        let slh = Scheme::SlhDsaSha2_128s.keypair_from_seed(vec![1; 48]).unwrap();
        assert_eq!(slh.public.len(), 32);
        assert_eq!(Scheme::SlhDsaSha2_128s.sign(&slh.secret, b"x").unwrap().len(), 7856);
        let ml = Scheme::MlDsa44.keypair_from_seed(vec![1; 32]).unwrap();
        assert_eq!(ml.public.len(), 1312);
        assert_eq!(Scheme::MlDsa44.sign(&ml.secret, b"x").unwrap().len(), 2420);
        for scheme in Scheme::ALL {
            let kp = scheme.keypair_from_seed(vec![1; scheme.seed_len()]).unwrap();
            assert_eq!(kp.public.len(), scheme.public_len());
            assert_eq!(scheme.sign(&kp.secret, b"x").unwrap().len(), scheme.signature_len());
        }
    }

    #[test]
    fn parse_scheme_names() {
        assert_eq!("slh".parse::<Scheme>().unwrap(), Scheme::SlhDsaSha2_128s);
        assert_eq!("ML-DSA-44".parse::<Scheme>().unwrap(), Scheme::MlDsa44);
        assert!("rsa".parse::<Scheme>().is_err());
    }
}
