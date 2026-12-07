//! Addresses, transfers, and their deterministic signing encoding.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::hash::{len_prefixed, sha512};
use crate::scheme::{Keypair, Scheme, SchemeError};

const ADDRESS_DOMAIN: &[u8] = b"QL-ADDR-v2";
const TRANSFER_DOMAIN: &[u8] = b"QL-TRANSFER-v1";
const TX_ID_DOMAIN: &[u8] = b"QL-TXID-v1";
/// 32 bytes keeps 128-bit security against quantum preimage search (Grover
/// halves the exponent: 2^256 classical becomes 2^128). 20 bytes would give 2^80.
pub const ADDRESS_LEN: usize = 32;

/// Account address: the first 32 bytes of SHA-512(domain || scheme tag || public key).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Address(pub [u8; ADDRESS_LEN]);

impl Address {
    pub fn from_public(scheme: Scheme, public: &[u8]) -> Self {
        let digest = sha512(&[ADDRESS_DOMAIN, &[scheme.tag()], public]);
        let mut a = [0u8; ADDRESS_LEN];
        a.copy_from_slice(&digest[..ADDRESS_LEN]);
        Address(a)
    }

    pub fn of(kp: &Keypair) -> Self {
        Self::from_public(kp.scheme, &kp.public)
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address({})", self.to_hex())
    }
}

impl FromStr for Address {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = hex::decode(s).map_err(|e| format!("bad address hex: {e}"))?;
        let arr: [u8; ADDRESS_LEN] = bytes
            .try_into()
            .map_err(|_| format!("address must be {ADDRESS_LEN} bytes"))?;
        Ok(Address(arr))
    }
}

impl Serialize for Address {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Address {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// The unsigned body of a transfer. `nonce` is the sender's transaction number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transfer {
    pub chain_id: String,
    pub sender: Address,
    pub recipient: Address,
    pub amount: u64,
    pub nonce: u64,
}

impl Transfer {
    /// Deterministic byte encoding that is signed:
    /// domain || len(chain_id) || chain_id || sender || recipient || amount (u64 BE) || nonce (u64 BE)
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(TRANSFER_DOMAIN.len() + 4 + self.chain_id.len() + 2 * ADDRESS_LEN + 16);
        out.extend_from_slice(TRANSFER_DOMAIN);
        out.extend_from_slice(&len_prefixed(self.chain_id.as_bytes()));
        out.extend_from_slice(&self.sender.0);
        out.extend_from_slice(&self.recipient.0);
        out.extend_from_slice(&self.amount.to_be_bytes());
        out.extend_from_slice(&self.nonce.to_be_bytes());
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferError {
    ZeroAmount,
    SelfTransfer,
    KeyMismatch,
    BadSignature,
    Scheme(SchemeError),
}

impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroAmount => f.write_str("amount must be greater than zero"),
            Self::SelfTransfer => f.write_str("sender and recipient are the same"),
            Self::KeyMismatch => f.write_str("public key does not match sender address"),
            Self::BadSignature => f.write_str("signature does not verify"),
            Self::Scheme(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for TransferError {}

impl From<SchemeError> for TransferError {
    fn from(e: SchemeError) -> Self {
        Self::Scheme(e)
    }
}

/// A transfer plus the sender's public key and signature, as recorded on the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTransfer {
    pub transfer: Transfer,
    pub scheme: Scheme,
    #[serde(with = "crate::hex_bytes")]
    pub public_key: Vec<u8>,
    #[serde(with = "crate::hex_bytes")]
    pub signature: Vec<u8>,
}

impl SignedTransfer {
    /// Sign `transfer` with `kp`. Fails if `kp` does not own the sender address.
    pub fn sign(transfer: Transfer, kp: &Keypair) -> Result<Self, TransferError> {
        if Address::of(kp) != transfer.sender {
            return Err(TransferError::KeyMismatch);
        }
        let signature = kp.scheme.sign(&kp.secret, &transfer.signing_bytes())?;
        let st = SignedTransfer {
            transfer,
            scheme: kp.scheme,
            public_key: kp.public.clone(),
            signature,
        };
        st.check_shape()?;
        Ok(st)
    }

    /// Stateless checks that do not need cryptography.
    fn check_shape(&self) -> Result<(), TransferError> {
        if self.transfer.amount == 0 {
            return Err(TransferError::ZeroAmount);
        }
        if self.transfer.sender == self.transfer.recipient {
            return Err(TransferError::SelfTransfer);
        }
        if Address::from_public(self.scheme, &self.public_key) != self.transfer.sender {
            return Err(TransferError::KeyMismatch);
        }
        Ok(())
    }

    /// Full stateless verification: shape, key ownership, and signature.
    pub fn verify(&self) -> Result<(), TransferError> {
        self.check_shape()?;
        let msg = self.transfer.signing_bytes();
        if !self.scheme.verify(&self.public_key, &msg, &self.signature) {
            return Err(TransferError::BadSignature);
        }
        Ok(())
    }

    /// Bytes this transfer occupies on the wire / ledger (encoding + key + signature).
    pub fn wire_bytes(&self) -> Vec<u8> {
        [
            self.transfer.signing_bytes(),
            vec![self.scheme.tag()],
            len_prefixed(&self.public_key),
            len_prefixed(&self.signature),
        ]
        .concat()
    }

    pub fn wire_size(&self) -> usize {
        self.wire_bytes().len()
    }

    /// Transfer id: SHA-512 over the wire encoding.
    pub fn id(&self) -> [u8; 64] {
        sha512(&[TX_ID_DOMAIN, &self.wire_bytes()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kp(scheme: Scheme, byte: u8) -> Keypair {
        scheme
            .keypair_from_seed(vec![byte; scheme.seed_len()])
            .unwrap()
    }

    fn transfer(from: &Keypair, to: &Keypair) -> Transfer {
        Transfer {
            chain_id: "ql-test".into(),
            sender: Address::of(from),
            recipient: Address::of(to),
            amount: 10,
            nonce: 0,
        }
    }

    #[test]
    fn address_hex_roundtrip() {
        let a = Address::of(&kp(Scheme::MlDsa44, 1));
        assert_eq!(a.to_hex().parse::<Address>().unwrap(), a);
        assert!("zz".parse::<Address>().is_err());
        assert!("00".parse::<Address>().is_err());
    }

    #[test]
    fn address_is_32_bytes() {
        let a = Address::of(&kp(Scheme::MlDsa44, 1));
        assert_eq!(a.0.len(), 32);
        assert_eq!(a.to_hex().len(), 64);
        // A 20-byte (old format) address no longer parses.
        assert!("00".repeat(20).parse::<Address>().is_err());
    }

    #[test]
    fn address_depends_on_scheme() {
        let pk = vec![9u8; 32];
        assert_ne!(
            Address::from_public(Scheme::MlDsa44, &pk),
            Address::from_public(Scheme::SlhDsaSha2_128s, &pk)
        );
    }

    #[test]
    fn encoding_is_deterministic_and_field_sensitive() {
        let (a, b) = (kp(Scheme::MlDsa44, 1), kp(Scheme::MlDsa44, 2));
        let t = transfer(&a, &b);
        assert_eq!(t.signing_bytes(), t.clone().signing_bytes());

        let variants = [
            Transfer { chain_id: "other".into(), ..t.clone() },
            Transfer { sender: t.recipient, ..t.clone() },
            Transfer { recipient: t.sender, ..t.clone() },
            Transfer { amount: 11, ..t.clone() },
            Transfer { nonce: 1, ..t.clone() },
        ];
        for v in variants {
            assert_ne!(v.signing_bytes(), t.signing_bytes());
        }
    }

    #[test]
    fn sign_and_verify_both_schemes() {
        for scheme in Scheme::ALL {
            let (a, b) = (kp(scheme, 1), kp(scheme, 2));
            let st = SignedTransfer::sign(transfer(&a, &b), &a).unwrap();
            assert_eq!(st.verify(), Ok(()));
        }
    }

    #[test]
    fn modified_transfer_rejected() {
        let (a, b) = (kp(Scheme::MlDsa44, 1), kp(Scheme::MlDsa44, 2));
        let mut st = SignedTransfer::sign(transfer(&a, &b), &a).unwrap();
        st.transfer.amount = 1000;
        assert_eq!(st.verify(), Err(TransferError::BadSignature));
    }

    #[test]
    fn wrong_key_rejected() {
        let (a, b) = (kp(Scheme::MlDsa44, 1), kp(Scheme::MlDsa44, 2));
        assert_eq!(
            SignedTransfer::sign(transfer(&a, &b), &b),
            Err(TransferError::KeyMismatch)
        );
        let mut st = SignedTransfer::sign(transfer(&a, &b), &a).unwrap();
        st.public_key = b.public.clone();
        assert_eq!(st.verify(), Err(TransferError::KeyMismatch));
    }

    #[test]
    fn zero_and_self_transfers_rejected() {
        let (a, b) = (kp(Scheme::MlDsa44, 1), kp(Scheme::MlDsa44, 2));
        let zero = Transfer { amount: 0, ..transfer(&a, &b) };
        assert_eq!(SignedTransfer::sign(zero, &a), Err(TransferError::ZeroAmount));
        let me = transfer(&a, &a);
        assert_eq!(SignedTransfer::sign(me, &a), Err(TransferError::SelfTransfer));
    }

    #[test]
    fn json_roundtrip_preserves_validity() {
        let (a, b) = (kp(Scheme::MlDsa44, 1), kp(Scheme::MlDsa44, 2));
        let st = SignedTransfer::sign(transfer(&a, &b), &a).unwrap();
        let json = serde_json::to_string(&st).unwrap();
        let back: SignedTransfer = serde_json::from_str(&json).unwrap();
        assert_eq!(back, st);
        assert_eq!(back.verify(), Ok(()));
        assert_eq!(back.id(), st.id());
    }
}
