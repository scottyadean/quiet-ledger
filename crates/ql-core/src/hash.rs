//! SHA-512 helpers shared by addresses, transfer ids and ledger links.

use sha2::{Digest, Sha512};

/// SHA-512 over the concatenation of `parts`.
pub fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Length-prefix a variable-length field (u32 big-endian) so encodings are unambiguous.
pub fn len_prefixed(bytes: &[u8]) -> Vec<u8> {
    let len = u32::try_from(bytes.len()).expect("field longer than u32::MAX");
    let mut out = Vec::with_capacity(4 + bytes.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha512_concat_matches_single() {
        assert_eq!(sha512(&[b"ab", b"c"]), sha512(&[b"abc"]));
        assert_ne!(sha512(&[b"abc"]), sha512(&[b"abd"]));
    }

    #[test]
    fn len_prefix_disambiguates() {
        let a = [len_prefixed(b"ab"), len_prefixed(b"c")].concat();
        let b = [len_prefixed(b"a"), len_prefixed(b"bc")].concat();
        assert_ne!(a, b);
        assert_eq!(&len_prefixed(b"xyz")[..4], &[0, 0, 0, 3]);
    }
}
