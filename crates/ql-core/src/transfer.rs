//! Addresses, transfers, and their deterministic signing encoding.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::hash::{len_prefixed, sha512};
use crate::scheme::{Keypair, Scheme, SchemeError};

const ADDRESS_DOMAIN: &[u8] = b"QL-ADDR-v2";
// v2: adds the transaction kind (transfer, bond, unbond). v3: adds the fee.
const TRANSFER_DOMAIN: &[u8] = b"QL-TRANSFER-v3";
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

/// What a signed transaction does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TxKind {
    /// Move coins from sender to recipient.
    #[default]
    Transfer,
    /// Lock `amount` of the sender's coins as stake, so the sender can sign
    /// finality checkpoints. Recipient must be the sender.
    Bond,
    /// Release `amount` of the sender's stake. The coins return to the
    /// sender's balance after the chain's unbonding delay. Recipient must be the sender.
    Unbond,
}

impl TxKind {
    pub const ALL: [TxKind; 3] = [TxKind::Transfer, TxKind::Bond, TxKind::Unbond];

    pub fn tag(self) -> u8 {
        match self {
            TxKind::Transfer => 0,
            TxKind::Bond => 1,
            TxKind::Unbond => 2,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            TxKind::Transfer => "transfer",
            TxKind::Bond => "bond",
            TxKind::Unbond => "unbond",
        }
    }

    /// Bond and unbond act on the sender's own stake.
    pub fn is_staking(self) -> bool {
        self != TxKind::Transfer
    }
}

/// The unsigned body of a transaction. `nonce` is the sender's transaction
/// number. The sender pays `amount + fee`; the fee goes to the block's miner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transfer {
    pub chain_id: String,
    pub sender: Address,
    pub recipient: Address,
    pub amount: u64,
    pub fee: u64,
    pub nonce: u64,
    #[serde(default)]
    pub kind: TxKind,
}

impl Transfer {
    /// A plain transfer of `amount` from `sender` to `recipient`, paying `fee`.
    pub fn new(chain_id: impl Into<String>, sender: Address, recipient: Address, amount: u64, fee: u64, nonce: u64) -> Self {
        Transfer { chain_id: chain_id.into(), sender, recipient, amount, fee, nonce, kind: TxKind::Transfer }
    }

    /// A bond or unbond of `amount` by `staker` (who is both sender and recipient).
    pub fn staking(kind: TxKind, chain_id: impl Into<String>, staker: Address, amount: u64, fee: u64, nonce: u64) -> Self {
        Transfer { chain_id: chain_id.into(), sender: staker, recipient: staker, amount, fee, nonce, kind }
    }

    /// Deterministic byte encoding that is signed:
    /// domain || kind (u8) || len(chain_id) || chain_id || sender || recipient
    /// || amount (u64 BE) || fee (u64 BE) || nonce (u64 BE)
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(TRANSFER_DOMAIN.len() + 5 + self.chain_id.len() + 2 * ADDRESS_LEN + 24);
        out.extend_from_slice(TRANSFER_DOMAIN);
        out.push(self.kind.tag());
        out.extend_from_slice(&len_prefixed(self.chain_id.as_bytes()));
        out.extend_from_slice(&self.sender.0);
        out.extend_from_slice(&self.recipient.0);
        out.extend_from_slice(&self.amount.to_be_bytes());
        out.extend_from_slice(&self.fee.to_be_bytes());
        out.extend_from_slice(&self.nonce.to_be_bytes());
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferError {
    ZeroAmount,
    SelfTransfer,
    /// A bond or unbond whose recipient is not the sender.
    StakeRecipient,
    KeyMismatch,
    BadSignature,
    Scheme(SchemeError),
}

impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroAmount => f.write_str("amount must be greater than zero"),
            Self::SelfTransfer => f.write_str("sender and recipient are the same"),
            Self::StakeRecipient => f.write_str("bond and unbond must name the sender as recipient"),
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

/// Sign `msg` with `kp`, which must own `owner`. Shared by transfers and finality votes.
pub fn sign_as(kp: &Keypair, owner: &Address, msg: &[u8]) -> Result<Vec<u8>, TransferError> {
    if Address::of(kp) != *owner {
        return Err(TransferError::KeyMismatch);
    }
    Ok(kp.scheme.sign(&kp.secret, msg)?)
}

/// Check that `public` owns `owner` and that `sig` over `msg` verifies.
pub fn verify_as(scheme: Scheme, public: &[u8], owner: &Address, msg: &[u8], sig: &[u8]) -> Result<(), TransferError> {
    if Address::from_public(scheme, public) != *owner {
        return Err(TransferError::KeyMismatch);
    }
    if !scheme.verify(public, msg, sig) {
        return Err(TransferError::BadSignature);
    }
    Ok(())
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
        let signature = sign_as(kp, &transfer.sender, &transfer.signing_bytes())?;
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
        let to_self = self.transfer.sender == self.transfer.recipient;
        if self.transfer.kind.is_staking() && !to_self {
            return Err(TransferError::StakeRecipient);
        }
        if !self.transfer.kind.is_staking() && to_self {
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
        verify_as(self.scheme, &self.public_key, &self.transfer.sender, &self.transfer.signing_bytes(), &self.signature)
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

    /// Fee per byte, rounded down.
    pub fn fee_rate(&self) -> u64 {
        crate::supply::fee_rate(self.transfer.fee, self.wire_size())
    }

    /// Size a transfer on `chain_id` signed with `scheme` will have, known
    /// before signing (keys and signatures have fixed lengths per scheme),
    /// so a wallet can price its fee first.
    pub fn estimated_wire_size(scheme: Scheme, chain_id: &str) -> usize {
        let zero = Address([0; ADDRESS_LEN]);
        let body = Transfer::new(chain_id, zero, zero, 0, 0, 0).signing_bytes().len();
        body + 1 + wire_field_len(scheme.public_len()) + wire_field_len(scheme.signature_len())
    }

    /// Transfer id: SHA-512 over the wire encoding.
    pub fn id(&self) -> [u8; 64] {
        sha512(&[TX_ID_DOMAIN, &self.wire_bytes()])
    }
}

/// Length of a length-prefixed field holding `n` bytes.
fn wire_field_len(n: usize) -> usize {
    len_prefixed(&[]).len() + n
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
        Transfer::new("ql-test", Address::of(from), Address::of(to), 10, 3, 0)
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
            Transfer { fee: 4, ..t.clone() },
            Transfer { nonce: 1, ..t.clone() },
            Transfer { kind: TxKind::Bond, ..t.clone() },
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
        let mut st = SignedTransfer::sign(transfer(&a, &b), &a).unwrap();
        st.transfer.fee = 0;
        assert_eq!(st.verify(), Err(TransferError::BadSignature), "the fee is signed");
    }

    #[test]
    fn estimated_size_matches_signed_size() {
        for scheme in Scheme::ALL {
            let (a, b) = (kp(scheme, 1), kp(scheme, 2));
            let st = SignedTransfer::sign(transfer(&a, &b), &a).unwrap();
            assert_eq!(SignedTransfer::estimated_wire_size(scheme, "ql-test"), st.wire_size(), "{}", scheme.name());
            assert_eq!(st.fee_rate(), 3 / st.wire_size() as u64);
        }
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
    fn staking_kinds_must_target_the_sender() {
        let (a, b) = (kp(Scheme::MlDsa44, 1), kp(Scheme::MlDsa44, 2));
        for kind in [TxKind::Bond, TxKind::Unbond] {
            let st = SignedTransfer::sign(Transfer::staking(kind, "ql-test", Address::of(&a), 5, 0, 0), &a).unwrap();
            assert_eq!(st.verify(), Ok(()));
            assert!(kind.is_staking());
            let elsewhere = Transfer { kind, ..transfer(&a, &b) };
            assert_eq!(SignedTransfer::sign(elsewhere, &a), Err(TransferError::StakeRecipient));
        }
        assert_eq!(TxKind::ALL.map(TxKind::tag), [0, 1, 2]);
        assert_eq!(TxKind::ALL.map(TxKind::name), ["transfer", "bond", "unbond"]);
    }

    #[test]
    fn kind_defaults_to_transfer_in_json() {
        let json = r#"{"chain_id":"c","sender":"0000000000000000000000000000000000000000000000000000000000000001","recipient":"0000000000000000000000000000000000000000000000000000000000000002","amount":1,"fee":0,"nonce":0}"#;
        let t: Transfer = serde_json::from_str(json).unwrap();
        assert_eq!(t.kind, TxKind::Transfer);
        let bond = Transfer::staking(TxKind::Bond, "c", t.sender, 1, 0, 0);
        assert!(serde_json::to_string(&bond).unwrap().contains(r#""kind":"bond""#));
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
