use std::fmt;

use ql_core::TransferError;

use crate::finality::FinalityError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    EmptyChainId,
    SupplyCapExceeded,
    DuplicateAllocation(String),
    NoAllowedSchemes,
    DuplicateScheme(&'static str),
    SchemeNotAllowed(&'static str),
    BadPowParams,
    BadFinalityParams,
    TooManyValidators,
    /// An allocation's voting stake exceeds its amount.
    BadVotingStake,
    DuplicateTransfer,
    /// The pool is full and the transfer's fee rate does not beat the
    /// lowest-rate transfer that could be evicted.
    PoolFull { min_rate: u64 },
    /// The finality vote or evidence pool is full.
    VotePoolFull,
    SenderLimit,
    /// Below this node's minimum relay fee (policy, not consensus).
    FeeTooLow { min: u64 },
    /// A replacement for a pending transfer must raise the fee by this much.
    ReplacementFeeTooLow { min: u64 },
    Transfer(TransferError),
    WrongChain { expected: String, got: String },
    BadNonce { expected: u64, got: u64 },
    InsufficientFunds { balance: u64, amount: u64 },
    BalanceOverflow,
    BadHeight { expected: u64, got: u64 },
    /// A known header version used at a height whose rules want another.
    BadVersion(u32),
    /// A header version newer than any rule set this node knows: the chain
    /// has upgraded past this release.
    UnknownVersion { got: u32, max_known: u32 },
    BadSchedule(String),
    DuplicateBlock,
    UnknownParent,
    InvalidParent,
    BadDifficulty { expected: u64, got: u64 },
    TimestampTooOld,
    TimestampInFuture,
    BadReward { expected: u64, got: u64 },
    TooManyTransfers,
    TooManyTransferBytes,
    TooManyVotes,
    TooManyEvidence,
    BadBodyRoot,
    /// A checkpoint header's state root does not match, or a
    /// non-checkpoint header carries one.
    BadStateRoot,
    InsufficientWork,
    /// Bond and unbond are reserved for validator rotation in a later version.
    StakingDisabled,
    Finality(FinalityError),
    /// The block's branch does not contain the node's finalized checkpoint.
    ConflictsWithFinalized,
    /// Two conflicting checkpoints are both finalized: at least a third of
    /// the validator weight is provably slashable. The node stops.
    FinalityConflict(String),
    /// The ledger stopped after a finality conflict.
    Halted(String),
    /// A write to the ledger file failed; restart the node to recover.
    NeedsRecovery(String),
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
            Self::BadPowParams => f.write_str("block time and initial difficulty must be greater than zero"),
            Self::BadFinalityParams => f.write_str("checkpoint interval must be greater than zero"),
            Self::TooManyValidators => {
                write!(f, "genesis names more than {} validators", crate::finality::MAX_VALIDATORS)
            }
            Self::BadVotingStake => f.write_str("an allocation's voting stake exceeds its amount"),
            Self::DuplicateTransfer => f.write_str("transfer is already pending"),
            Self::PoolFull { min_rate } => {
                write!(f, "mempool is full: a fee rate above {min_rate} units per byte is needed, or wait for the next block")
            }
            Self::VotePoolFull => f.write_str("vote pool is full, try again after the next block"),
            Self::SenderLimit => f.write_str("too many pending transfers from this sender, wait for the next block"),
            Self::FeeTooLow { min } => write!(f, "fee too low: this node relays transfers paying at least {min} units"),
            Self::ReplacementFeeTooLow { min } => {
                write!(f, "a transfer with this transaction number is pending; a replacement must pay at least {min} units")
            }
            Self::Transfer(e) => write!(f, "invalid transfer: {e}"),
            Self::WrongChain { expected, got } => write!(f, "wrong chain id: expected '{expected}', got '{got}'"),
            Self::BadNonce { expected, got } => write!(f, "bad transaction number: expected {expected}, got {got} (replay or out of order)"),
            Self::InsufficientFunds { balance, amount } => write!(f, "insufficient funds: balance {balance}, amount plus fee {amount}"),
            Self::BalanceOverflow => f.write_str("recipient balance would overflow"),
            Self::BadHeight { expected, got } => write!(f, "bad block height: expected {expected}, got {got}"),
            Self::BadVersion(v) => write!(f, "block version {v} is not the one the rules require at this height"),
            Self::UnknownVersion { got, max_known } => write!(
                f,
                "block version {got} is newer than this node's rules (up to version {max_known}): upgrade required"
            ),
            Self::BadSchedule(m) => write!(f, "bad upgrade schedule: {m}"),
            Self::DuplicateBlock => f.write_str("block already known"),
            Self::UnknownParent => f.write_str("block's parent is unknown"),
            Self::InvalidParent => f.write_str("block builds on an invalid block"),
            Self::BadDifficulty { expected, got } => write!(f, "wrong difficulty: expected {expected}, got {got}"),
            Self::TimestampTooOld => f.write_str("timestamp is not after the median of recent blocks"),
            Self::TimestampInFuture => f.write_str("timestamp is too far in the future"),
            Self::BadReward { expected, got } => write!(f, "wrong block reward: expected {expected}, got {got}"),
            Self::TooManyTransfers => f.write_str("too many transfers in block"),
            Self::TooManyTransferBytes => f.write_str("block transfers exceed the byte limit"),
            Self::TooManyVotes => f.write_str("too many finality votes in block"),
            Self::TooManyEvidence => f.write_str("too many slashing evidence items in block"),
            Self::BadBodyRoot => f.write_str("block body does not match the header commitments"),
            Self::BadStateRoot => f.write_str("checkpoint state root does not match the state it builds on"),
            Self::InsufficientWork => f.write_str("proof of work does not meet the difficulty"),
            Self::StakingDisabled => {
                f.write_str("this transaction kind is not enabled at this height (bond and unbond await an upgrade)")
            }
            Self::Finality(e) => write!(f, "finality: {e}"),
            Self::ConflictsWithFinalized => f.write_str("block's branch does not contain the finalized checkpoint"),
            Self::FinalityConflict(m) => write!(f, "conflicting finalized checkpoints: {m}"),
            Self::Halted(m) => write!(f, "ledger halted after a finality conflict: {m}"),
            Self::NeedsRecovery(m) => write!(f, "ledger write failed ({m}); restart the node to recover"),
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

impl From<FinalityError> for LedgerError {
    fn from(e: FinalityError) -> Self {
        Self::Finality(e)
    }
}

impl From<std::io::Error> for LedgerError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}
