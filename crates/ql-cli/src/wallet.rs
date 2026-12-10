//! Local key files (wallets and the validator key). The secret is stored
//! encrypted with a password and only decrypted in memory to sign.
//!
//! Version 1 files hold a random key-generation seed. Version 2 files hold a
//! seed phrase (its entropy and root) plus the account index: the key is
//! re-derived from the root, and the same phrase restores it anywhere.

use std::path::Path;

use serde::{Deserialize, Serialize};

use ql_core::hash::len_prefixed;
use ql_core::hd::keypair_from_root;
use ql_core::{Address, Keypair, Scheme};

use crate::BoxResult;
use crate::keystore::{EncryptedSecret, KdfParams, decrypt, encrypt};
use crate::phrase::PhraseSecret;

const WALLET_AAD_DOMAIN: &[u8] = b"QL-WALLET-v1";
const WALLET_AAD_DOMAIN_V2: &[u8] = b"QL-WALLET-v2";
/// A random key-generation seed (no phrase).
pub const RANDOM_SEED_VERSION: u32 = 1;
/// A seed phrase and account index.
pub const PHRASE_VERSION: u32 = 2;

fn random_seed_version() -> u32 {
    RANDOM_SEED_VERSION
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Wallet {
    #[serde(default = "random_seed_version")]
    pub version: u32,
    pub name: String,
    pub scheme: Scheme,
    pub address: Address,
    #[serde(with = "ql_core::hex_bytes")]
    pub public_key: Vec<u8>,
    /// Account index under the phrase (version 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<u32>,
    /// Public fingerprint of the phrase (version 2): wallets sharing it
    /// come from the same backup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phrase_id: Option<String>,
    /// Version 1: the key-generation seed. Version 2: the phrase's entropy and root.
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
/// cannot be moved under another wallet's name, address or account.
fn wallet_aad(w: &Wallet) -> Vec<u8> {
    let common = [&len_prefixed(w.name.as_bytes())[..], &[w.scheme.tag()], &w.address.0, &len_prefixed(&w.public_key)];
    match (w.version, w.account, &w.phrase_id) {
        (PHRASE_VERSION, Some(account), Some(id)) => {
            [&[WALLET_AAD_DOMAIN_V2][..], &common, &[&account.to_be_bytes()[..], &len_prefixed(id.as_bytes())]]
                .concat()
                .concat()
        }
        _ => [&[WALLET_AAD_DOMAIN][..], &common].concat().concat(),
    }
}

impl Wallet {
    /// A version 1 wallet around an existing keypair (no phrase), as
    /// releases before seed phrases wrote them. Kept for compatibility tests.
    #[cfg(test)]
    pub fn create(name: &str, kp: Keypair, password: &str, params: KdfParams) -> BoxResult<Self> {
        Self::seal(name, &kp, None, &kp.secret, password, params)
    }

    /// A version 2 wallet for `account` of a seed phrase.
    pub fn from_phrase(
        name: &str,
        phrase: &PhraseSecret,
        scheme: Scheme,
        account: u32,
        password: &str,
        params: KdfParams,
    ) -> BoxResult<Self> {
        let kp = keypair_from_root(phrase.root(), scheme, account)?;
        Self::seal(name, &kp, Some((account, phrase.id())), &phrase.to_bytes(), password, params)
    }

    /// Build the public fields for `kp` and encrypt `secret` bound to them.
    fn seal(
        name: &str,
        kp: &Keypair,
        phrase: Option<(u32, String)>,
        secret: &[u8],
        password: &str,
        params: KdfParams,
    ) -> BoxResult<Self> {
        validate_name(name)?;
        let (version, account, phrase_id) = match phrase {
            Some((account, id)) => (PHRASE_VERSION, Some(account), Some(id)),
            None => (RANDOM_SEED_VERSION, None, None),
        };
        let mut w = Wallet {
            version,
            name: name.to_string(),
            scheme: kp.scheme,
            address: Address::of(kp),
            public_key: kp.public.clone(),
            account,
            phrase_id,
            // Placeholder: the AAD covers the public fields, so encrypt once they are set.
            encrypted_seed: EncryptedSecret {
                kdf: String::new(),
                params,
                salt: Vec::new(),
                cipher: String::new(),
                nonce: Vec::new(),
                ciphertext: Vec::new(),
            },
        };
        w.encrypted_seed = encrypt(secret, password, &wallet_aad(&w), params)?;
        Ok(w)
    }

    /// Whether this wallet has a seed phrase backup.
    pub fn has_phrase(&self) -> bool {
        self.version == PHRASE_VERSION
    }

    fn decrypt_secret(&self, password: &str) -> BoxResult<zeroize::Zeroizing<Vec<u8>>> {
        decrypt(&self.encrypted_seed, password, &wallet_aad(self)).map_err(|e| format!("cannot unlock '{}': {e}", self.name).into())
    }

    /// Decrypt and re-derive the keypair. Checks it matches the stored public key.
    pub fn unlock(&self, password: &str) -> BoxResult<Keypair> {
        let secret = self.decrypt_secret(password)?;
        let kp = match self.phrase_account() {
            Some(account) => keypair_from_root(PhraseSecret::from_bytes(&secret)?.root(), self.scheme, account)?,
            None => self.scheme.keypair_from_seed(secret.to_vec())?,
        };
        self.check_key(&kp)?;
        Ok(kp)
    }

    /// Decrypt the seed phrase (version 2 only), checking it still derives
    /// this wallet's key.
    pub fn unlock_phrase(&self, password: &str) -> BoxResult<PhraseSecret> {
        let Some(account) = self.phrase_account() else {
            return Err(format!("wallet '{}' was created before seed phrases and has none; move its coins to a new wallet to get one", self.name).into());
        };
        let phrase = PhraseSecret::from_bytes(&self.decrypt_secret(password)?)?;
        self.check_key(&keypair_from_root(phrase.root(), self.scheme, account)?)?;
        Ok(phrase)
    }

    fn phrase_account(&self) -> Option<u32> {
        if self.has_phrase() { self.account } else { None }
    }

    fn check_key(&self, kp: &Keypair) -> BoxResult<()> {
        if kp.public != self.public_key || Address::of(kp) != self.address {
            return Err(format!("wallet '{}' is corrupt: key does not match address", self.name).into());
        }
        Ok(())
    }

    /// Load without a password. Checks the public fields are consistent.
    pub fn load(path: &Path) -> BoxResult<Self> {
        let w: Wallet = serde_json::from_slice(&std::fs::read(path)?)
            .map_err(|e| format!("cannot read {}: {e} (old unencrypted wallet files must be recreated)", path.display()))?;
        if Address::from_public(w.scheme, &w.public_key) != w.address {
            return Err(format!("{} is corrupt: address does not match public key", path.display()).into());
        }
        let consistent = match w.version {
            RANDOM_SEED_VERSION => w.account.is_none() && w.phrase_id.is_none(),
            PHRASE_VERSION => w.account.is_some() && w.phrase_id.is_some(),
            _ => return Err(format!("{} is wallet version {}; this release reads 1 and 2", path.display(), w.version).into()),
        };
        if !consistent {
            return Err(format!("{} is corrupt: account fields do not match its version", path.display()).into());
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

    fn phrase_wallet(account: u32) -> (Wallet, PhraseSecret) {
        let phrase = PhraseSecret::generate("").unwrap();
        (Wallet::from_phrase("p", &phrase, Scheme::MlDsa44, account, PW, TEST_PARAMS).unwrap(), phrase)
    }

    #[test]
    fn phrase_wallets_unlock_to_the_derived_key_and_keep_the_words_secret() {
        let (w, phrase) = phrase_wallet(3);
        assert_eq!((w.version, w.account, w.phrase_id.as_deref()), (PHRASE_VERSION, Some(3), Some(phrase.id().as_str())));
        assert_eq!(w.unlock(PW).unwrap().public, keypair_from_root(phrase.root(), Scheme::MlDsa44, 3).unwrap().public);
        assert_eq!(*w.unlock_phrase(PW).unwrap().words(), *phrase.words());
        let json = serde_json::to_string(&w).unwrap();
        for word in phrase.words().split(' ') {
            assert!(!json.contains(&format!("\"{word}\"")) && !json.contains(&format!(" {word} ")), "{word} in file");
        }
        assert!(!json.contains(&hex::encode(phrase.root())));
    }

    #[test]
    fn the_account_and_phrase_id_are_bound_to_the_ciphertext() {
        let (w, _) = phrase_wallet(0);
        let mut moved = w.clone();
        moved.account = Some(1);
        assert!(moved.unlock(PW).is_err(), "account changed");
        let mut relabeled = w.clone();
        relabeled.phrase_id = Some("0000000000000000".into());
        assert!(relabeled.unlock(PW).is_err(), "phrase id changed");
        let mut downgraded = w;
        downgraded.version = RANDOM_SEED_VERSION;
        assert!(downgraded.unlock(PW).is_err(), "version changed");
    }

    #[test]
    fn version_fields_are_checked_on_load() {
        let dir = tempfile::tempdir().unwrap();
        let (w, _) = phrase_wallet(0);
        let mut v = serde_json::to_value(&w).unwrap();
        v.as_object_mut().unwrap().remove("account");
        std::fs::write(dir.path().join("a.json"), v.to_string()).unwrap();
        assert!(Wallet::load(&dir.path().join("a.json")).is_err(), "version 2 without an account");
        v["account"] = 0.into();
        v["version"] = 9.into();
        std::fs::write(dir.path().join("b.json"), v.to_string()).unwrap();
        assert!(Wallet::load(&dir.path().join("b.json")).unwrap_err().to_string().contains("version 9"));
        // A file written before versions existed reads as version 1.
        let old = wallet("old");
        let mut v = serde_json::to_value(&old).unwrap();
        v.as_object_mut().unwrap().remove("version");
        std::fs::write(dir.path().join("old.json"), v.to_string()).unwrap();
        let back = Wallet::load(&dir.path().join("old.json")).unwrap();
        assert_eq!(back.version, RANDOM_SEED_VERSION);
        assert_eq!(Address::of(&back.unlock(PW).unwrap()), old.address);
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
