//! Snapshots of state at the finalized boundary B.
//!
//! A snapshot holds the state B builds on (accounts and finality after B's
//! parent, which B's header commits to through `state_root`), the bodies of
//! B and the `COINBASE_MATURITY` blocks before it (their miner payouts are
//! still to be credited), the headers above B up to the checkpoint whose
//! link finalized B, and the quorum links that prove B finalized. Together
//! with the finalized headers 1..B-1 (`finals.idx`) that is everything a
//! node needs to continue from B without replaying older blocks:
//!
//! - after a restart, from its own files;
//! - when joining, from a peer. The joiner verifies the header hash chain
//!   from genesis, the certificate (so at least two thirds of the genesis
//!   weight finalized B), the state root against B's header, and the bodies
//!   against their headers' commitments.

use serde::{Deserialize, Serialize};

use ql_core::Address;

use crate::block::{Block, BlockHeader, BlockId};
use crate::finality::{CertLink, Checkpoint, FinalityState};
use crate::ledger::{Account, RecordLocation};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    #[serde(with = "ql_core::hex_bytes::array64")]
    pub genesis_id: BlockId,
    /// The finalized checkpoint B the snapshot is taken at.
    pub boundary: Checkpoint,
    /// Accounts after B's parent (non-empty ones), in address order.
    pub accounts: Vec<(Address, Account)>,
    /// Finality after B's parent.
    pub finality: FinalityState,
    /// Bodies of heights max(1, B - 60) ..= B, oldest first.
    pub recent: Vec<Block>,
    /// Headers above B up to the target of the link that finalized B.
    pub above: Vec<BlockHeader>,
    /// Every justifying and finalizing quorum link the node keeps, with votes.
    pub links: Vec<CertLink>,
    /// (target, source) of the first link that justified each checkpoint.
    pub justifier: Vec<(Checkpoint, Checkpoint)>,
    /// (source, target) of the link that finalized each checkpoint.
    pub finalizer: Vec<(Checkpoint, Checkpoint)>,
    /// Where B's record is in this node's ledger file (local snapshots only).
    pub boundary_location: Option<RecordLocation>,
    /// Offset of the first ledger record a restart must replay (local only).
    pub replay_from: u64,
}

impl Snapshot {
    /// Body of the boundary block (the last of `recent`).
    pub fn boundary_block(&self) -> Option<&Block> {
        self.recent.last()
    }
}
