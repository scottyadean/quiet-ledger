//! Seed phrases: 24 BIP-39 English words (256 bits of entropy) that back up
//! every account of a wallet family. The words plus an optional passphrase
//! give a 64-byte root (BIP-39 PBKDF2), and `ql_core::hd` derives each
//! account's key from it. 256 bits keeps about 128 bits of security against
//! a quantum search, matching the signature schemes.

use bip39::Mnemonic;
use zeroize::Zeroizing;

use ql_core::hd::{ROOT_LEN, phrase_id};

use crate::BoxResult;

/// Entropy behind a 24-word phrase.
pub const ENTROPY_LEN: usize = 32;
pub const PHRASE_WORDS: usize = 24;
/// Environment variable `ql wallet restore` reads the phrase from (for
/// scripts); otherwise it prompts without echo. Never a command-line argument.
pub const PHRASE_ENV: &str = "QL_PHRASE";

/// A phrase's entropy and the root it gives with its passphrase. Both are
/// wiped from memory when dropped.
pub struct PhraseSecret {
    entropy: Zeroizing<[u8; ENTROPY_LEN]>,
    root: Zeroizing<[u8; ROOT_LEN]>,
}

impl std::fmt::Debug for PhraseSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PhraseSecret({}, redacted)", self.id())
    }
}

impl PhraseSecret {
    /// A new phrase from system randomness.
    pub fn generate(passphrase: &str) -> BoxResult<Self> {
        let mut entropy = Zeroizing::new([0u8; ENTROPY_LEN]);
        getrandom::fill(&mut entropy[..]).map_err(|_| "system randomness unavailable")?;
        Self::from_entropy(&entropy, passphrase)
    }

    /// Parse typed words: case and spacing do not matter, every word must be
    /// on the list and the checksum must match.
    pub fn from_words(words: &str, passphrase: &str) -> BoxResult<Self> {
        let normalized = Zeroizing::new(words.split_whitespace().map(str::to_lowercase).collect::<Vec<_>>().join(" "));
        let count = normalized.split(' ').filter(|w| !w.is_empty()).count();
        if count != PHRASE_WORDS {
            return Err(format!("a seed phrase has {PHRASE_WORDS} words, got {count}").into());
        }
        let m = Mnemonic::parse_normalized(&normalized).map_err(|e| format!("invalid seed phrase: {e}"))?;
        let entropy: Zeroizing<Vec<u8>> = Zeroizing::new(m.to_entropy());
        Self::from_entropy(entropy.as_slice().try_into().map_err(|_| "seed phrase has the wrong length")?, passphrase)
    }

    fn from_entropy(entropy: &[u8; ENTROPY_LEN], passphrase: &str) -> BoxResult<Self> {
        let m = Mnemonic::from_entropy(entropy).map_err(|e| format!("bad entropy: {e}"))?;
        Ok(PhraseSecret { entropy: Zeroizing::new(*entropy), root: Zeroizing::new(m.to_seed(passphrase)) })
    }

    /// The 24 words, space-separated.
    pub fn words(&self) -> Zeroizing<String> {
        let m = Mnemonic::from_entropy(&self.entropy[..]).expect("stored entropy is valid");
        Zeroizing::new(m.words().collect::<Vec<_>>().join(" "))
    }

    pub fn root(&self) -> &[u8; ROOT_LEN] {
        &self.root
    }

    /// Public fingerprint shared by every account of this phrase and passphrase.
    pub fn id(&self) -> String {
        hex::encode(phrase_id(&self.root))
    }

    /// Entropy then root, for encrypting into a wallet file.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new([&self.entropy[..], &self.root[..]].concat())
    }

    /// Inverse of `to_bytes`. The root is stored, not recomputed, so the
    /// passphrase is not needed to unlock.
    pub fn from_bytes(bytes: &[u8]) -> BoxResult<Self> {
        if bytes.len() != ENTROPY_LEN + ROOT_LEN {
            return Err("stored seed phrase has the wrong length".into());
        }
        let mut entropy = Zeroizing::new([0u8; ENTROPY_LEN]);
        let mut root = Zeroizing::new([0u8; ROOT_LEN]);
        entropy.copy_from_slice(&bytes[..ENTROPY_LEN]);
        root.copy_from_slice(&bytes[ENTROPY_LEN..]);
        Ok(PhraseSecret { entropy, root })
    }
}

/// The words numbered in four columns of six, for writing down.
pub fn numbered(words: &str) -> Zeroizing<String> {
    let list: Vec<&str> = words.split(' ').collect();
    let rows = list.len().div_ceil(4);
    let mut out = String::new();
    for r in 0..rows {
        let line: Vec<String> =
            (0..4).filter_map(|c| list.get(c * rows + r).map(|w| format!("{:>2}. {w:<10}", c * rows + r + 1))).collect();
        out.push_str(line.join(" ").trim_end());
        out.push('\n');
    }
    Zeroizing::new(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BIP-39 test vector: 32 bytes of 0x7f.
    const VECTOR_WORDS: &str = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title";
    const VECTOR_SEED_TREZOR: &str = "bc09fca1804f7e69da93c2f2028eb238c227f2e9dda30cd63699232578480a4021b146ad717fbb7e451ce9eb835f43620bf5c514db0f8add49f5d121449d3e87";

    #[test]
    fn matches_the_bip39_reference_vector() {
        let s = PhraseSecret::from_words(VECTOR_WORDS, "TREZOR").unwrap();
        assert_eq!(hex::encode(s.root()), VECTOR_SEED_TREZOR);
        assert_eq!(*s.words(), VECTOR_WORDS);
    }

    #[test]
    fn generated_phrases_round_trip_through_words_and_bytes() {
        let s = PhraseSecret::generate("").unwrap();
        assert_eq!(s.words().split(' ').count(), PHRASE_WORDS);
        let again = PhraseSecret::from_words(&s.words(), "").unwrap();
        assert_eq!(again.root(), s.root());
        let back = PhraseSecret::from_bytes(&s.to_bytes()).unwrap();
        assert_eq!((back.root(), back.id()), (s.root(), s.id()));
        assert_ne!(PhraseSecret::generate("").unwrap().root(), s.root());
    }

    #[test]
    fn typing_is_forgiving_but_the_words_must_be_right() {
        let messy = format!("  {}  ", VECTOR_WORDS.to_uppercase().replace(' ', "\n "));
        assert!(PhraseSecret::from_words(&messy, "").is_ok());
        let swapped = VECTOR_WORDS.replacen("legal", "winner", 1);
        assert!(PhraseSecret::from_words(&swapped, "").unwrap_err().to_string().contains("invalid seed phrase"));
        let unknown = VECTOR_WORDS.replacen("legal", "qwerty", 1);
        assert!(PhraseSecret::from_words(&unknown, "").is_err());
        let twelve: Vec<&str> = VECTOR_WORDS.split(' ').take(12).collect();
        assert!(PhraseSecret::from_words(&twelve.join(" "), "").unwrap_err().to_string().contains("24 words"));
    }

    #[test]
    fn the_passphrase_changes_the_root_and_id() {
        let a = PhraseSecret::from_words(VECTOR_WORDS, "").unwrap();
        let b = PhraseSecret::from_words(VECTOR_WORDS, "extra").unwrap();
        assert_ne!(a.root(), b.root());
        assert_ne!(a.id(), b.id());
    }

    #[test]
    fn numbering_reads_down_the_columns() {
        let words: Vec<String> = (1..=24).map(|i| format!("w{i}")).collect();
        let out = numbered(&words.join(" "));
        let first = out.lines().next().unwrap();
        assert!(first.starts_with(" 1. w1") && first.contains(" 7. w7") && first.contains("19. w19"), "{first}");
        assert_eq!(out.lines().count(), 6);
    }
}
