//! Append-only JSON-lines persistence. Line 1 is the genesis, each later line
//! is one block in arrival order, side branches included, so replaying the
//! file reproduces the same block tree, active chain and finalized boundary.
//! Opening a store re-verifies everything from genesis.
//!
//! Write order for a new block: validate (`Ledger::prepare`), append the
//! record and fsync, then apply (`Ledger::commit`). If the append or fsync
//! fails, the in-memory ledger is unchanged and the store refuses further
//! blocks until the node restarts. Opening the file recovers: an incomplete
//! final record is truncated and every complete record is replayed (one
//! whose fsync failed is validated like any other).
//!
//! A finality certificate received from a peer is kept in `finality.json`
//! next to the ledger, since the blocks proving it may not be stored here.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::block::{Block, Genesis};
use crate::error::LedgerError;
use crate::finality::FinalityCertificate;
use crate::ledger::{AddOutcome, Ledger};

/// Where block records go. Real stores write to the ledger file; tests
/// inject failures.
pub trait RecordSink: fmt::Debug + Send {
    /// Append one complete record (with its newline).
    fn append(&mut self, record: &[u8]) -> std::io::Result<()>;
    /// Make every appended record durable.
    fn sync(&mut self) -> std::io::Result<()>;
}

#[derive(Debug)]
struct FileSink {
    file: File,
}

impl FileSink {
    fn open(path: &Path) -> std::io::Result<Self> {
        Ok(FileSink { file: OpenOptions::new().append(true).create(true).open(path)? })
    }
}

impl RecordSink for FileSink {
    fn append(&mut self, record: &[u8]) -> std::io::Result<()> {
        self.file.write_all(record)
    }

    fn sync(&mut self) -> std::io::Result<()> {
        self.file.sync_all()
    }
}

pub struct LedgerStore {
    path: PathBuf,
    ledger: Ledger,
    sink: Box<dyn RecordSink>,
    /// Set after a failed append or fsync; cleared only by reopening.
    failed: Option<String>,
}

impl fmt::Debug for LedgerStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LedgerStore").field("path", &self.path).field("failed", &self.failed).finish_non_exhaustive()
    }
}

fn corrupt(line: usize, e: impl ToString) -> LedgerError {
    LedgerError::Corrupt { line, msg: e.to_string() }
}

/// One JSON record with its trailing newline.
fn record<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, LedgerError> {
    let mut line = serde_json::to_vec(value).map_err(|e| LedgerError::Io(e.to_string()))?;
    line.push(b'\n');
    Ok(line)
}

/// Bytes of `text` up to and including its last newline: the complete records.
pub fn complete_prefix_len(text: &[u8]) -> usize {
    text.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1)
}

/// Write `bytes` to `path` atomically: temporary file, fsync, rename.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), LedgerError> {
    let tmp = path.with_extension("tmp");
    let mut f = File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent()
        && let Ok(d) = File::open(dir)
    {
        let _ = d.sync_all();
    }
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
        let mut sink = FileSink::open(&path)?;
        sink.append(&record(ledger.genesis())?)?;
        sink.sync()?;
        Ok(LedgerStore { path, ledger, sink: Box::new(sink), failed: None })
    }

    /// Open an existing ledger file, recover an unfinished final record,
    /// replay every block from genesis, and load a saved certificate.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let path = path.as_ref().to_path_buf();
        let bytes = std::fs::read(&path)?;
        let complete = complete_prefix_len(&bytes);
        if complete < bytes.len() {
            // A crash or failed write left part of a record: drop it.
            let f = OpenOptions::new().write(true).open(&path)?;
            f.set_len(complete as u64)?;
            f.sync_all()?;
        }
        let text = std::str::from_utf8(&bytes[..complete]).map_err(|e| corrupt(0, e))?;
        let mut lines = text.lines().enumerate();

        let (_, first) = lines.next().ok_or_else(|| corrupt(1, "empty file"))?;
        let genesis: Genesis = serde_json::from_str(first).map_err(|e| corrupt(1, e))?;
        let mut ledger = Ledger::new(genesis).map_err(|e| corrupt(1, e))?;

        for (i, line) in lines {
            if line.trim().is_empty() {
                continue;
            }
            let block: Block = serde_json::from_str(line).map_err(|e| corrupt(i + 1, e))?;
            let prepared = ledger.prepare(block, None).map_err(|e| corrupt(i + 1, e))?;
            // A branch that failed state rules (or a finality conflict) was
            // recorded that way the first time too; replay reaches the same result.
            let _ = ledger.commit(prepared);
        }

        let cert_path = certificate_path(&path);
        if cert_path.exists() {
            let text = std::fs::read_to_string(&cert_path)?;
            let cert: FinalityCertificate = serde_json::from_str(&text).map_err(|e| corrupt(0, format!("finality.json: {e}")))?;
            match ledger.apply_certificate(cert) {
                Ok(_) | Err(LedgerError::FinalityConflict(_)) => {} // a conflict leaves the ledger halted
                Err(e) => return Err(corrupt(0, format!("finality.json: {e}"))),
            }
        }
        let sink = FileSink::open(&path)?;
        Ok(LedgerStore { path, ledger, sink: Box::new(sink), failed: None })
    }

    /// Replace the record sink (tests use this to inject write failures).
    pub fn with_sink(mut self, sink: Box<dyn RecordSink>) -> Self {
        self.sink = sink;
        self
    }

    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Why the store refuses blocks, after a failed write.
    pub fn needs_recovery(&self) -> Option<&str> {
        self.failed.as_deref()
    }

    fn fail(&mut self, what: &str, e: std::io::Error) -> LedgerError {
        let msg = format!("{what}: {e}");
        self.failed = Some(msg.clone());
        LedgerError::NeedsRecovery(msg)
    }

    /// Validate a block (mined here or received from a peer), persist it,
    /// then apply it. Blocks that fail validation are not written. `now`
    /// (unix seconds) enables the future-timestamp rule.
    pub fn add_block(&mut self, block: Block, now: Option<u64>) -> Result<AddOutcome, LedgerError> {
        if let Some(m) = &self.failed {
            return Err(LedgerError::NeedsRecovery(m.clone()));
        }
        let prepared = self.ledger.prepare(block, now)?;
        let line = record(prepared.block())?;
        if let Err(e) = self.sink.append(&line) {
            return Err(self.fail("append failed", e));
        }
        if let Err(e) = self.sink.sync() {
            return Err(self.fail("fsync failed", e));
        }
        self.ledger.commit(prepared)
    }

    /// Verify a peer's finality certificate; if it raises the boundary, save
    /// it next to the ledger. Returns true if the boundary rose.
    pub fn apply_certificate(&mut self, cert: FinalityCertificate) -> Result<bool, LedgerError> {
        let raised = self.ledger.apply_certificate(cert)?;
        if raised && let Some(c) = self.ledger.external_certificate() {
            write_atomic(&certificate_path(&self.path), &record(c)?)?;
        }
        Ok(raised)
    }
}

/// `finality.json` next to the ledger file.
pub fn certificate_path(ledger_path: &Path) -> PathBuf {
    ledger_path.with_file_name("finality.json")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::mine_next;
    use crate::ledger::test_util::*;
    use std::sync::{Arc, Mutex};

    /// A sink that fails in a chosen way, writing through to the real file
    /// first so recovery can be tested on what actually reached disk.
    #[derive(Debug)]
    struct FailingSink {
        file: FileSink,
        partial: bool,
        calls: Arc<Mutex<u32>>,
    }

    impl RecordSink for FailingSink {
        fn append(&mut self, record: &[u8]) -> std::io::Result<()> {
            *self.calls.lock().unwrap() += 1;
            if self.partial {
                self.file.append(&record[..record.len() / 2])?;
                return Err(std::io::Error::other("disk full"));
            }
            self.file.append(record)
        }

        fn sync(&mut self) -> std::io::Result<()> {
            if self.partial { self.file.sync() } else { Err(std::io::Error::other("fsync failed")) }
        }
    }

    fn store_with(dir: &Path, partial: bool) -> (LedgerStore, Arc<Mutex<u32>>) {
        let path = dir.join("ledger.jsonl");
        let store = LedgerStore::create(&path, genesis(&[(1, 100)])).unwrap();
        let calls = Arc::new(Mutex::new(0));
        let sink = FailingSink { file: FileSink::open(&path).unwrap(), partial, calls: calls.clone() };
        (store.with_sink(Box::new(sink)), calls)
    }

    fn next_block(store: &LedgerStore) -> Block {
        let now = T0 + 60 * (store.ledger().height() + 1);
        mine_next(store.ledger(), vec![], addr(9), now).unwrap()
    }

    #[test]
    fn partial_write_leaves_ledger_unchanged_and_recovers_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, calls) = store_with(dir.path(), true);
        let b = next_block(&store);
        assert!(matches!(store.add_block(b.clone(), None), Err(LedgerError::NeedsRecovery(_))));
        assert_eq!(store.ledger().height(), 0, "nothing applied");
        assert!(store.needs_recovery().is_some());
        // Further blocks are refused without touching the file.
        assert!(matches!(store.add_block(b.clone(), None), Err(LedgerError::NeedsRecovery(_))));
        assert_eq!(*calls.lock().unwrap(), 1);

        let path = dir.path().join("ledger.jsonl");
        let raw = std::fs::read(&path).unwrap();
        assert_ne!(raw.last(), Some(&b'\n'), "a fragment reached the file");
        let mut reopened = LedgerStore::open(&path).unwrap();
        assert_eq!(reopened.ledger().height(), 0);
        let raw = std::fs::read(&path).unwrap();
        assert_eq!(raw.last(), Some(&b'\n'), "fragment truncated");
        // The next record starts on a clean line.
        reopened.add_block(b, None).unwrap();
        assert_eq!(LedgerStore::open(&path).unwrap().ledger().height(), 1);
    }

    #[test]
    fn failed_fsync_leaves_ledger_unchanged_and_replays_the_complete_record() {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, _) = store_with(dir.path(), false);
        let b = next_block(&store);
        assert!(matches!(store.add_block(b.clone(), None), Err(LedgerError::NeedsRecovery(m)) if m.contains("fsync")));
        assert_eq!(store.ledger().height(), 0);
        let reopened = LedgerStore::open(dir.path().join("ledger.jsonl")).unwrap();
        assert_eq!(reopened.ledger().height(), 1, "the complete record is validated and replayed");
        assert_eq!(reopened.ledger().tip_id(), b.id());
    }

    #[test]
    fn complete_prefix() {
        assert_eq!(complete_prefix_len(b"a\nb\nc"), 4);
        assert_eq!(complete_prefix_len(b"a\n"), 2);
        assert_eq!(complete_prefix_len(b"abc"), 0);
    }
}
