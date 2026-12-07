//! Local key files (wallets and the validator key). The secret seed is stored
//! encrypted with a password and only decrypted in memory to sign.

use std::path::Path;

use serde::{Deserialize, Serialize};

use ql_core::hash::len_prefixed;
use ql_core::{Address, Keypair, Scheme};

use crate::BoxResult;
use crate::keystore::{EncryptedSecret, KdfParams, decrypt, encrypt};

const WALLET_AAD_DOMAIN: &[u8] = b"QL-WALLET-v1";

#[derive(Clone, Serialize, Deserialize)]
pub struct Wallet {
    pub name: String,
    pub scheme: Scheme,
    pub address: Address,
    #[serde(with = "ql_core::hex_bytes")]
    pub public_key: Vec<u8>,
    encrypted_seed: EncryptedSecret,
}

/// Wallet names become file names, so restrict them to a safe character set.
pub fn validate_name(name: &str) -> BoxResult<()> {
    let ok = !name.is_empty()
        && name.len() <= 32
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        Err(format!("invalid wallet name '{name}': use 1-32 of [A-Za-z0-9_-]").into())
    }
}

/// Authenticated data binding the public fields to the ciphertext, so a seed
/// cannot be moved under another wallet's name or address.
fn wallet_aad(name: &str, scheme: Scheme, address: &Address, public_key: &[u8]) -> Vec<u8> {
    [
        WALLET_AAD_DOMAIN,
        &len_prefixed(name.as_bytes()),
        &[scheme.tag()],
        &address.0,
        &len_prefixed(public_key),
    ]
    .concat()
}

impl Wallet {
    pub fn create(name: &str, kp: Keypair, password: &str, params: KdfParams) -> BoxResult<Self> {
        validate_name(name)?;
        let address = Address::of(&kp);
        let aad = wallet_aad(name, kp.scheme, &address, &kp.public);
        let encrypted_seed = encrypt(&kp.secret, password, &aad, params)?;
        Ok(Wallet { name: name.to_string(), scheme: kp.scheme, address, public_key: kp.public, encrypted_seed })
    }

    fn aad(&self) -> Vec<u8> {
        wallet_aad(&self.name, self.scheme, &self.address, &self.public_key)
    }

    /// Decrypt the seed and re-derive the keypair. Checks it matches the stored public key.
    pub fn unlock(&self, password: &str) -> BoxResult<Keypair> {
        let seed = decrypt(&self.encrypted_seed, password, &self.aad())
            .map_err(|e| format!("cannot unlock '{}': {e}", self.name))?;
        let kp = self.scheme.keypair_from_seed(seed.to_vec())?;
        if kp.public != self.public_key || Address::of(&kp) != self.address {
            return Err(format!("wallet '{}' is corrupt: key does not match address", self.name).into());
        }
        Ok(kp)
    }

    /// Load without a password. Checks the public fields are consistent.
    pub fn load(path: &Path) -> BoxResult<Self> {
        let w: Wallet = serde_json::from_slice(&std::fs::read(path)?)
            .map_err(|e| format!("cannot read {}: {e} (old unencrypted wallet files must be recreated)", path.display()))?;
        if Address::from_public(w.scheme, &w.public_key) != w.address {
            return Err(format!("{} is corrupt: address does not match public key", path.display()).into());
        }
        Ok(w)
    }

    /// Write the file with owner-only permissions. Refuses to overwrite.
    pub fn save(&self, path: &Path) -> BoxResult<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(path).map_err(|e| format!("cannot create {}: {e}", path.display()))?;
        f.write_all(serde_json::to_string_pretty(self)?.as_bytes())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::TEST_PARAMS;

    const PW: &str = "password123";

    fn wallet(name: &str) -> Wallet {
        Wallet::create(name, Scheme::MlDsa44.generate().unwrap(), PW, TEST_PARAMS).unwrap()
    }

    #[test]
    fn name_validation() {
        for good in ["alice", "Bob_2", "a-b"] {
            assert!(validate_name(good).is_ok());
        }
        for bad in ["", "../x", "a b", "a/b", &"x".repeat(33)] {
            assert!(validate_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn save_load_unlock_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("alice.json");
        let w = wallet("alice");
        w.save(&path).unwrap();
        let back = Wallet::load(&path).unwrap();
        assert_eq!(Address::of(&back.unlock(PW).unwrap()), w.address);
        assert!(back.unlock("wrong-password").is_err());
        assert!(w.save(&path).is_err(), "must not overwrite");
    }

    #[test]
    fn seed_not_stored_in_plaintext() {
        let kp = Scheme::MlDsa44.generate().unwrap();
        let seed_hex = hex::encode(&kp.secret);
        let w = Wallet::create("a", kp, PW, TEST_PARAMS).unwrap();
        let json = serde_json::to_string(&w).unwrap();
        assert!(!json.contains(&seed_hex));
    }

    #[test]
    fn public_fields_bound_to_ciphertext() {
        // Moving alice's encrypted seed under bob's name must fail to unlock.
        let mut w = wallet("alice");
        w.name = "bob".into();
        assert!(w.unlock(PW).is_err());
    }

    #[test]
    fn swapped_public_key_detected_on_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.json");
        let mut w = wallet("a");
        w.public_key[0] ^= 1;
        w.save(&path).unwrap();
        assert!(Wallet::load(&path).is_err());
    }
}
