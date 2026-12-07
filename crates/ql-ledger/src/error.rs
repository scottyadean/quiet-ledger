use std::fmt;

use ql_core::TransferError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    EmptyChainId,
    SupplyCapExceeded,
    DuplicateAllocation(String),
    NoAllowedSchemes,
    DuplicateScheme(&'static str),
    SchemeNotAllowed(&'static str),
    NotValidator,
    BadValidatorSignature,
    Signing(String),
    DuplicateTransfer,
    MempoolFull,
    SenderLimit,
    Transfer(TransferError),
    WrongChain { expected: String, got: String },
    BadNonce { expected: u64, got: u64 },
    InsufficientFunds { balance: u64, amount: u64 },
    BalanceOverflow,
    EmptyBlock,
    BadHeight { expected: u64, got: u64 },
    BadPrevHash,
    BadBlockHash,
    Io(String),
    Corrupt { line: usize, msg: String },
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyChainId => f.write_str("chain id must not be empty"),
            Self::SupplyCapExceeded => f.write_str("genesis allocation exceeds the 21,000,000 coin supply cap"),
            Self::DuplicateAllocation(a) => write!(f, "address {a} allocated more than once"),
            Self::NoAllowedSchemes => f.write_str("genesis must allow at least one signature scheme"),
            Self::DuplicateScheme(s) => write!(f, "scheme {s} listed more than once in genesis"),
            Self::SchemeNotAllowed(s) => write!(f, "signature scheme {s} is not allowed on this chain"),
            Self::NotValidator => f.write_str("key is not this chain's validator"),
            Self::BadValidatorSignature => f.write_str("block is not signed by the chain's validator"),
            Self::Signing(e) => write!(f, "signing failed: {e}"),
            Self::DuplicateTransfer => f.write_str("transfer is already pending"),
            Self::MempoolFull => f.write_str("mempool is full, try again after the next block"),
            Self::SenderLimit => f.write_str("too many pending transfers from this sender, wait for the next block"),
            Self::Transfer(e) => write!(f, "invalid transfer: {e}"),
            Self::WrongChain { expected, got } => write!(f, "wrong chain id: expected '{expected}', got '{got}'"),
            Self::BadNonce { expected, got } => write!(f, "bad transaction number: expected {expected}, got {got} (replay or out of order)"),
            Self::InsufficientFunds { balance, amount } => write!(f, "insufficient funds: balance {balance}, amount {amount}"),
            Self::BalanceOverflow => f.write_str("recipient balance would overflow"),
            Self::EmptyBlock => f.write_str("block has no transfers"),
            Self::BadHeight { expected, got } => write!(f, "bad block height: expected {expected}, got {got}"),
            Self::BadPrevHash => f.write_str("block does not link to the previous block hash"),
            Self::BadBlockHash => f.write_str("block hash does not match its contents"),
            Self::Io(e) => write!(f, "io error: {e}"),
            Self::Corrupt { line, msg } => write!(f, "ledger file corrupt at line {line}: {msg}"),
        }
    }
}

impl std::error::Error for LedgerError {}

impl From<TransferError> for LedgerError {
    fn from(e: TransferError) -> Self {
        Self::Transfer(e)
    }
}

impl From<std::io::Error> for LedgerError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}
