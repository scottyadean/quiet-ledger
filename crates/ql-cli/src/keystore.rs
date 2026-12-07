//! Password-based encryption for key seeds at rest.
//!
//! Argon2id (memory-hard) turns the password into a 256-bit key, and
//! XChaCha20-Poly1305 encrypts the seed. Both are quantum-safe at this key
//! size: Grover's algorithm leaves 128-bit security. The weak point is the
//! password itself, which Argon2id makes expensive to guess.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::BoxResult;

pub const MIN_PASSWORD_LEN: usize = 8;
const KEY_LEN: usize = 32;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;

/// Argon2id cost parameters, stored with each file so they can be raised later
/// without breaking old wallets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    /// RFC 9106 second recommended option: 64 MiB, 3 passes, 4 lanes.
    pub const DEFAULT: KdfParams = KdfParams { memory_kib: 64 * 1024, iterations: 3, parallelism: 4 };
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedSecret {
    pub kdf: String,
    pub params: KdfParams,
    #[serde(with = "ql_core::hex_bytes")]
    pub salt: Vec<u8>,
    pub cipher: String,
    #[serde(with = "ql_core::hex_bytes")]
    pub nonce: Vec<u8>,
    #[serde(with = "ql_core::hex_bytes")]
    pub ciphertext: Vec<u8>,
}

const KDF_NAME: &str = "argon2id-v19";
const CIPHER_NAME: &str = "xchacha20poly1305";

pub fn validate_password(password: &str) -> BoxResult<()> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(format!("password must be at least {MIN_PASSWORD_LEN} characters").into());
    }
    Ok(())
}

fn random_bytes(len: usize) -> BoxResult<Vec<u8>> {
    let mut buf = vec![0u8; len];
    getrandom::fill(&mut buf).map_err(|e| format!("system randomness unavailable: {e}"))?;
    Ok(buf)
}

/// Derive the 256-bit encryption key from a password with Argon2id.
fn derive_key(password: &str, salt: &[u8], params: KdfParams) -> BoxResult<Zeroizing<[u8; KEY_LEN]>> {
    let p = Params::new(params.memory_kib, params.iterations, params.parallelism, Some(KEY_LEN))
        .map_err(|e| format!("bad argon2 parameters: {e}"))?;
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, p)
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|e| format!("key derivation failed: {e}"))?;
    Ok(key)
}

fn cipher_for(key: &[u8; KEY_LEN]) -> BoxResult<XChaCha20Poly1305> {
    let key = Key::try_from(&key[..]).map_err(|_| "bad key length")?;
    Ok(XChaCha20Poly1305::new(&key))
}

/// Encrypt `secret`. `aad` is authenticated but not encrypted: bind it to the
/// wallet's public fields so they cannot be swapped between files.
pub fn encrypt(secret: &[u8], password: &str, aad: &[u8], params: KdfParams) -> BoxResult<EncryptedSecret> {
    validate_password(password)?;
    let salt = random_bytes(SALT_LEN)?;
    let nonce = random_bytes(NONCE_LEN)?;
    let key = derive_key(password, &salt, params)?;
    let nonce_arr = XNonce::try_from(&nonce[..]).map_err(|_| "bad nonce length")?;
    let ciphertext = cipher_for(&key)?
        .encrypt(&nonce_arr, Payload { msg: secret, aad })
        .map_err(|_| "encryption failed")?;
    Ok(EncryptedSecret {
        kdf: KDF_NAME.into(),
        params,
        salt,
        cipher: CIPHER_NAME.into(),
        nonce,
        ciphertext,
    })
}

/// Decrypt. A wrong password and a tampered file give the same error on purpose.
pub fn decrypt(enc: &EncryptedSecret, password: &str, aad: &[u8]) -> BoxResult<Zeroizing<Vec<u8>>> {
    if enc.kdf != KDF_NAME || enc.cipher != CIPHER_NAME {
        return Err(format!("unsupported key file format ({}, {})", enc.kdf, enc.cipher).into());
    }
    let key = derive_key(password, &enc.salt, enc.params)?;
    let nonce = XNonce::try_from(&enc.nonce[..]).map_err(|_| "bad nonce length")?;
    let plain = cipher_for(&key)?
        .decrypt(&nonce, Payload { msg: &enc.ciphertext, aad })
        .map_err(|_| "wrong password or corrupted key file")?;
    Ok(Zeroizing::new(plain))
}

#[cfg(test)]
pub(crate) const TEST_PARAMS: KdfParams = KdfParams { memory_kib: 64, iterations: 1, parallelism: 1 };

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "correct horse";

    #[test]
    fn roundtrip() {
        let enc = encrypt(b"seed bytes", PW, b"aad", TEST_PARAMS).unwrap();
        assert_ne!(enc.ciphertext, b"seed bytes");
        assert_eq!(&**decrypt(&enc, PW, b"aad").unwrap(), b"seed bytes");
    }

    #[test]
    fn wrong_password_or_aad_fails() {
        let enc = encrypt(b"seed", PW, b"aad", TEST_PARAMS).unwrap();
        assert!(decrypt(&enc, "wrong password", b"aad").is_err());
        assert!(decrypt(&enc, PW, b"other").is_err());
    }

    #[test]
    fn tampering_detected() {
        let enc = encrypt(b"seed", PW, b"aad", TEST_PARAMS).unwrap();
        for field in 0..3 {
            let mut bad = enc.clone();
            match field {
                0 => bad.ciphertext[0] ^= 1,
                1 => bad.nonce[0] ^= 1,
                _ => bad.salt[0] ^= 1,
            }
            assert!(decrypt(&bad, PW, b"aad").is_err());
        }
        let mut weaker = enc.clone();
        weaker.params.iterations = 2;
        assert!(decrypt(&weaker, PW, b"aad").is_err());
    }

    #[test]
    fn fresh_salt_and_nonce_each_time() {
        let a = encrypt(b"seed", PW, b"", TEST_PARAMS).unwrap();
        let b = encrypt(b"seed", PW, b"", TEST_PARAMS).unwrap();
        assert_ne!(a.salt, b.salt);
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    #[test]
    fn short_password_rejected() {
        assert!(validate_password("short").is_err());
        assert!(encrypt(b"seed", "short", b"", TEST_PARAMS).is_err());
        assert!(validate_password("eightchr").is_ok());
    }

    #[test]
    fn unknown_format_rejected() {
        let mut enc = encrypt(b"seed", PW, b"", TEST_PARAMS).unwrap();
        enc.kdf = "scrypt".into();
        assert!(decrypt(&enc, PW, b"").is_err());
    }

    #[test]
    fn default_params_are_valid() {
        assert!(Params::new(
            KdfParams::DEFAULT.memory_kib,
            KdfParams::DEFAULT.iterations,
            KdfParams::DEFAULT.parallelism,
            Some(KEY_LEN)
        )
        .is_ok());
    }
}
