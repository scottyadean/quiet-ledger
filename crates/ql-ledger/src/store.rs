//! Append-only JSON-lines persistence. Line 1 is the genesis, each later line
//! is one block. Opening a store replays and re-verifies everything from genesis.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use ql_core::{Keypair, SignedTransfer};

use crate::block::{Block, Genesis};
use crate::error::LedgerError;
use crate::ledger::Ledger;

#[derive(Debug)]
pub struct LedgerStore {
    path: PathBuf,
    ledger: Ledger,
}

fn corrupt(line: usize, e: impl ToString) -> LedgerError {
    LedgerError::Corrupt { line, msg: e.to_string() }
}

fn append_line<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), LedgerError> {
    let mut f = OpenOptions::new().append(true).create(true).open(path)?;
    let mut line = serde_json::to_string(value).map_err(|e| LedgerError::Io(e.to_string()))?;
    line.push('\n');
    // One write per record; readers ignore a last line without its newline.
    f.write_all(line.as_bytes())?;
    f.sync_all()?;
    Ok(())
}

impl LedgerStore {
    /// Create a new ledger file. Fails if the file already exists.
    pub fn create(path: impl AsRef<Path>, genesis: Genesis) -> Result<Self, LedgerError> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            return Err(LedgerError::Io(format!("{} already exists", path.display())));
        }
        let ledger = Ledger::new(genesis)?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        append_line(&path, ledger.genesis())?;
        Ok(LedgerStore { path, ledger })
    }

    /// Open an existing ledger file and replay every block from genesis.
    /// A final line without a trailing newline is an unfinished write (a node
    /// writing right now, or a crash mid-write) and is ignored.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let path = path.as_ref().to_path_buf();
        let text = std::fs::read_to_string(&path)?;
        let complete = &text[..text.rfind('\n').map_or(0, |i| i + 1)];
        let mut lines = complete.lines().enumerate();

        let (_, first) = lines.next().ok_or_else(|| corrupt(1, "empty file"))?;
        let genesis: Genesis = serde_json::from_str(first).map_err(|e| corrupt(1, e))?;
        let mut ledger = Ledger::new(genesis).map_err(|e| corrupt(1, e))?;

        for (i, line) in lines {
            if line.trim().is_empty() {
                continue;
            }
            let block: Block = serde_json::from_str(line).map_err(|e| corrupt(i + 1, e))?;
            ledger.append_block(block).map_err(|e| corrupt(i + 1, e))?;
        }
        Ok(LedgerStore { path, ledger })
    }

    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Validator role: build, validate, persist, and apply a block of transfers.
    pub fn commit(
        &mut self,
        transfers: Vec<SignedTransfer>,
        timestamp_ms: u64,
        validator: &Keypair,
    ) -> Result<Block, LedgerError> {
        let block = self.ledger.propose_block(transfers, timestamp_ms, validator)?;
        self.append(block.clone())?;
        Ok(block)
    }

    /// Validate a block (e.g. one received from a peer), persist it, then apply it.
    /// Nothing is written if validation fails.
    pub fn append(&mut self, block: Block) -> Result<(), LedgerError> {
        let checked = self.ledger.check_block(&block)?;
        append_line(&self.path, checked.block())?;
        self.ledger.apply_checked(checked)
    }
}
