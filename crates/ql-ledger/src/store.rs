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
//!
//! As the finalized boundary rises, the ledger moves finalized block bodies
//! out of memory. The store then appends their headers to `finals.idx` and,
//! after that is fsynced, atomically writes `snapshot.json` (see
//! `snapshot`). A restart loads those two files, checks them against the
//! boundary block's state root, and replays only the records above the
//! boundary. If they are missing or do not check out, it replays the whole
//! ledger and writes them again.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::block::{Block, Genesis};
use crate::error::LedgerError;
use crate::rules::{Schedule, schedule_for};
use crate::finality::FinalityCertificate;
use crate::ledger::{AddOutcome, FinalHeader, Ledger, RecordLocation};
use crate::mempool::SavedTransfer;
use crate::snapshot::Snapshot;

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
    /// Bytes of complete records in the ledger file (where the next record goes).
    len: u64,
    /// Finalized headers already in `finals.idx`.
    persisted_finals: u64,
    /// Boundary height of the snapshot on disk (0 for none).
    snapshot_at: u64,
    /// Why snapshots stopped being written this session, if they did.
    snapshot_error: Option<String>,
    /// How the store was opened (from a snapshot, or a full replay and why).
    open_note: Option<String>,
    /// Opened for reading only: refuses blocks and never writes.
    read_only: bool,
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
        let schedule = schedule_for(&genesis.id());
        Self::create_with_schedule(path, genesis, schedule)
    }

    /// `create` with an explicit upgrade schedule (tests and local chains).
    pub fn create_with_schedule(
        path: impl AsRef<Path>,
        genesis: Genesis,
        schedule: Schedule,
    ) -> Result<Self, LedgerError> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            return Err(LedgerError::Io(format!("{} already exists", path.display())));
        }
        let ledger = Ledger::with_schedule(genesis, schedule)?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut sink = FileSink::open(&path)?;
        let first = record(ledger.genesis())?;
        sink.append(&first)?;
        sink.sync()?;
        Ok(LedgerStore::assemble(path, ledger, Box::new(sink), first.len() as u64))
    }

    fn assemble(path: PathBuf, ledger: Ledger, sink: Box<dyn RecordSink>, len: u64) -> Self {
        LedgerStore {
            path,
            ledger,
            sink,
            len,
            persisted_finals: 0,
            snapshot_at: 0,
            snapshot_error: None,
            open_note: None,
            read_only: false,
            failed: None,
        }
    }

    /// Open an existing ledger file: recover an unfinished final record,
    /// start from the saved snapshot when there is a usable one (otherwise
    /// replay every block from genesis), and load a saved certificate.
    /// Only the process holding the data directory's lock may do this: it
    /// may truncate an unfinished record and writes snapshot files.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        Self::open_with(path.as_ref(), true, true, None)
    }

    /// `open` with an explicit upgrade schedule instead of the compiled one
    /// for the chain (tests and local chains).
    pub fn open_with_schedule(path: impl AsRef<Path>, schedule: Schedule) -> Result<Self, LedgerError> {
        Self::open_with(path.as_ref(), true, true, Some(schedule))
    }

    /// Open without writing anything (for reading while a node runs): an
    /// unfinished final record is ignored rather than truncated, and
    /// snapshots are used but never written. Do not add blocks to it.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        Self::open_with(path.as_ref(), true, false, None)
    }

    /// Open by replaying every block from genesis, ignoring (and not
    /// touching) any snapshot: an audit of the snapshot path (`ql verify`).
    pub fn open_full_replay(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        Self::open_with(path.as_ref(), false, false, None)
    }

    /// Load `finals.idx` and `snapshot.json` and rebuild the ledger at the
    /// snapshot's boundary. `None` if there is no snapshot.
    fn try_restore(
        path: &Path,
        genesis: &Genesis,
        schedule: &Schedule,
    ) -> Option<Result<(Ledger, Snapshot), LedgerError>> {
        let snap_path = snapshot_path(path);
        if !snap_path.exists() {
            return None;
        }
        Some((|| {
            let snap: Snapshot = serde_json::from_slice(&std::fs::read(&snap_path)?).map_err(|e| corrupt(0, e))?;
            let want = snap.boundary.height.saturating_sub(1) as usize;
            let text = std::fs::read_to_string(finals_path(path))?;
            let finals = text
                .lines()
                .take(want)
                .map(|l| serde_json::from_str::<FinalHeader>(l).map_err(|e| corrupt(0, e)))
                .collect::<Result<Vec<_>, _>>()?;
            let ledger = Ledger::restore(genesis.clone(), schedule.clone(), finals, &snap, false)?;
            Ok((ledger, snap))
        })())
    }

    fn open_with(
        path: &Path,
        use_snapshot: bool,
        write: bool,
        schedule: Option<Schedule>,
    ) -> Result<Self, LedgerError> {
        let path = path.to_path_buf();
        let bytes = std::fs::read(&path)?;
        let complete = complete_prefix_len(&bytes);
        if write && complete < bytes.len() {
            // A crash or failed write left part of a record: drop it.
            let f = OpenOptions::new().write(true).open(&path)?;
            f.set_len(complete as u64)?;
            f.sync_all()?;
        }
        let text = std::str::from_utf8(&bytes[..complete]).map_err(|e| corrupt(0, e))?;
        let mut lines = text.split_inclusive('\n').enumerate();

        let (_, first) = lines.next().ok_or_else(|| corrupt(1, "empty file"))?;
        let genesis: Genesis = serde_json::from_str(first).map_err(|e| corrupt(1, e))?;
        let schedule = schedule.unwrap_or_else(|| schedule_for(&genesis.id()));
        let restored = if use_snapshot { Self::try_restore(&path, &genesis, &schedule) } else { None };
        let (mut ledger, replay_from, note, snapshot_at) = match restored {
            Some(Ok((l, snap))) if snap.replay_from <= complete as u64 => {
                let note = format!("started from the snapshot at finalized block #{}", snap.boundary.height);
                (l, snap.replay_from, note, snap.boundary.height)
            }
            other => {
                let why = match other {
                    Some(Ok(_)) => "snapshot points past the end of the ledger".to_string(),
                    Some(Err(e)) => format!("snapshot unusable ({e})"),
                    None => "no snapshot".to_string(),
                };
                let l = Ledger::with_schedule(genesis, schedule).map_err(|e| corrupt(1, e))?;
                (l, first.len() as u64, format!("{why}; replayed the whole ledger"), 0)
            }
        };
        let from_snapshot = snapshot_at > 0;
        let mut offset = first.len() as u64;

        for (i, line) in lines {
            let location = RecordLocation { offset, len: line.len() as u64 };
            offset += line.len() as u64;
            if location.offset < replay_from || line.trim().is_empty() {
                continue;
            }
            let block: Block = serde_json::from_str(line).map_err(|e| corrupt(i + 1, e))?;
            let mut prepared = match ledger.prepare(block, None) {
                Ok(p) => p,
                // Starting from a snapshot, records at or below the boundary, or
                // on branches pruned with it, are expected.
                Err(LedgerError::DuplicateBlock | LedgerError::ConflictsWithFinalized | LedgerError::UnknownParent)
                    if from_snapshot =>
                {
                    continue;
                }
                Err(e) => return Err(corrupt(i + 1, e)),
            };
            prepared.set_location(location);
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
        let mut store = LedgerStore::assemble(path, ledger, Box::new(sink), complete as u64);
        store.open_note = Some(note);
        store.read_only = !write;
        if from_snapshot {
            store.persisted_finals = snapshot_at - 1;
            store.snapshot_at = snapshot_at;
        }
        if use_snapshot && write {
            if from_snapshot {
                // Drop index lines written after the snapshot (a crash between the two).
                truncate_lines(&finals_path(&store.path), store.persisted_finals)?;
            } else {
                for p in [finals_path(&store.path), snapshot_path(&store.path)] {
                    if p.exists() {
                        std::fs::remove_file(p)?;
                    }
                }
            }
            store.persist_snapshot();
        }
        Ok(store)
    }

    /// How the store was opened, for logs.
    pub fn open_note(&self) -> Option<&str> {
        self.open_note.as_deref()
    }

    /// Why snapshots stopped being written this session, if they did.
    pub fn snapshot_error(&self) -> Option<&str> {
        self.snapshot_error.as_deref()
    }

    /// Boundary height of the snapshot on disk (0 for none).
    pub fn snapshot_height(&self) -> u64 {
        self.snapshot_at
    }

    /// After the boundary rises: append new finalized headers to
    /// `finals.idx` (fsynced), then write a snapshot at the boundary. A
    /// failure stops snapshots for this session (the ledger file alone still
    /// rebuilds everything) and is reported by `snapshot_error`.
    fn persist_snapshot(&mut self) {
        if self.snapshot_error.is_some() {
            return;
        }
        if let Err(e) = self.try_persist_snapshot() {
            self.snapshot_error = Some(e.to_string());
        }
    }

    fn try_persist_snapshot(&mut self) -> Result<(), LedgerError> {
        let finals = self.ledger.final_headers();
        if finals.len() as u64 > self.persisted_finals {
            let mut bytes = Vec::new();
            for f in &finals[self.persisted_finals as usize..] {
                bytes.extend(record(f)?);
            }
            let mut file = OpenOptions::new().append(true).create(true).open(finals_path(&self.path))?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            self.persisted_finals = finals.len() as u64;
        }
        let b = self.ledger.boundary();
        if b.height == self.snapshot_at || self.persisted_finals != b.height.saturating_sub(1) {
            return Ok(());
        }
        let replay_from = self.ledger.replay_offset().unwrap_or(self.len);
        let Some(mut snap) = self.ledger.snapshot_state(replay_from) else { return Ok(()) };
        let first = b.height.saturating_sub(crate::pow::COINBASE_MATURITY).max(1);
        snap.recent = self.blocks_range(first, b.height)?;
        if snap.recent.len() as u64 != b.height - first + 1 {
            return Ok(());
        }
        write_atomic(&snapshot_path(&self.path), &record(&snap)?)?;
        self.snapshot_at = b.height;
        Ok(())
    }

    /// The snapshot at the boundary as written to disk, for peers joining
    /// from it (with the finalized headers, see `final_headers`).
    pub fn snapshot(&self) -> Result<Option<Snapshot>, LedgerError> {
        let p = snapshot_path(&self.path);
        if self.snapshot_at == 0 || !p.exists() {
            return Ok(None);
        }
        Ok(Some(serde_json::from_slice(&std::fs::read(p)?).map_err(|e| corrupt(0, e))?))
    }

    /// Start a new store from a peer's snapshot: verify it (header chain,
    /// certificate, state root, recent bodies), then write the genesis, the
    /// finalized headers and the snapshot. Blocks above the boundary are
    /// synced afterwards as usual. Fails if the ledger file exists.
    pub fn create_from_snapshot(
        path: impl AsRef<Path>,
        genesis: Genesis,
        finals: Vec<FinalHeader>,
        mut snap: Snapshot,
    ) -> Result<Self, LedgerError> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            return Err(LedgerError::Io(format!("{} already exists", path.display())));
        }
        let finals: Vec<FinalHeader> =
            finals.into_iter().map(|f| FinalHeader { location: None, pow_hash: Vec::new(), ..f }).collect();
        snap.boundary_location = None;
        let schedule = schedule_for(&genesis.id());
        let ledger = Ledger::restore(genesis, schedule, finals, &snap, true)?;
        let mut store = LedgerStore::create(&path, ledger.genesis().clone())?;
        store.ledger = ledger;
        // Keep the snapshot's block bodies (the boundary and the blocks whose
        // payouts are still due) in this node's own ledger file, so they can
        // leave memory and later snapshots can include them.
        for body in &snap.recent {
            let line = record(body)?;
            store.sink.append(&line)?;
            let location = RecordLocation { offset: store.len, len: line.len() as u64 };
            store.len += line.len() as u64;
            store.ledger.set_location(&body.id(), location);
            if body.id() == snap.boundary.id {
                snap.boundary_location = Some(location);
            }
        }
        store.sink.sync()?;
        snap.replay_from = store.len;
        let mut bytes = Vec::new();
        for f in store.ledger.final_headers() {
            bytes.extend(record(f)?);
        }
        write_atomic(&finals_path(&path), &bytes)?;
        write_atomic(&snapshot_path(&path), &record(&snap)?)?;
        store.persisted_finals = store.ledger.final_headers().len() as u64;
        store.snapshot_at = snap.boundary.height;
        store.open_note = Some(format!("joined from a snapshot at finalized block #{}", snap.boundary.height));
        Ok(store)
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

    /// Save pending transfers atomically next to the ledger.
    pub fn save_mempool(&self, saved: &[SavedTransfer]) -> Result<(), LedgerError> {
        if self.read_only {
            return Err(LedgerError::Io("ledger opened read-only".into()));
        }
        let json = serde_json::to_vec(saved).map_err(|e| LedgerError::Io(e.to_string()))?;
        write_atomic(&mempool_path(&self.path), &json)
    }

    /// Pending transfers saved by `save_mempool` (none if never saved). They
    /// are untrusted: re-admit them through `Mempool::restore`.
    pub fn load_mempool(&self) -> Result<Vec<SavedTransfer>, LedgerError> {
        match std::fs::read(mempool_path(&self.path)) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| LedgerError::Io(format!("mempool.json: {e}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e.into()),
        }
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
        if self.read_only {
            return Err(LedgerError::Io("ledger opened read-only".into()));
        }
        let mut prepared = self.ledger.prepare(block, now)?;
        let line = record(prepared.block())?;
        if let Err(e) = self.sink.append(&line) {
            return Err(self.fail("append failed", e));
        }
        if let Err(e) = self.sink.sync() {
            return Err(self.fail("fsync failed", e));
        }
        prepared.set_location(RecordLocation { offset: self.len, len: line.len() as u64 });
        self.len += line.len() as u64;
        let outcome = self.ledger.commit(prepared);
        if self.ledger.boundary().height != self.snapshot_at {
            self.persist_snapshot();
        }
        outcome
    }

    /// The active-chain block at `height`, from memory or, once finalized
    /// and pruned, from its record on disk. `None` past the tip or for
    /// heights a snapshot-started node never downloaded.
    pub fn load_block(&self, height: u64) -> Result<Option<Block>, LedgerError> {
        if let Some(b) = self.ledger.block_at(height) {
            return Ok(Some(b.clone()));
        }
        let Some(loc) = self.ledger.location_at(height) else { return Ok(None) };
        let mut f = File::open(&self.path)?;
        let mut buf = vec![0u8; loc.len as usize];
        std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(loc.offset))?;
        std::io::Read::read_exact(&mut f, &mut buf)?;
        let block: Block = serde_json::from_slice(&buf).map_err(|e| corrupt(0, format!("record at {}: {e}", loc.offset)))?;
        if Some(block.id()) != self.ledger.id_at(height) {
            return Err(corrupt(0, format!("record at {} is not block #{height}", loc.offset)));
        }
        Ok(Some(block))
    }

    /// Active-chain blocks in `from..=to` (clamped to the tip), loading
    /// pruned bodies from disk. Stops at the first height with no body.
    pub fn blocks_range(&self, from: u64, to: u64) -> Result<Vec<Block>, LedgerError> {
        let mut out = Vec::new();
        for h in from.max(1)..=to.min(self.ledger.height()) {
            match self.load_block(h)? {
                Some(b) => out.push(b),
                None => break,
            }
        }
        Ok(out)
    }

    /// Active-chain blocks after the first locator id found on the active
    /// chain, at most `limit` (sync serving).
    pub fn blocks_after_locator(&self, locator: &[crate::block::BlockId], limit: usize) -> Result<Vec<Block>, LedgerError> {
        let start = locator.iter().find_map(|id| self.ledger.main_height_of(id)).unwrap_or(0);
        self.blocks_range(start + 1, start + limit as u64)
    }

    /// Verify a peer's finality certificate; if it raises the boundary, save
    /// it next to the ledger. Returns true if the boundary rose.
    pub fn apply_certificate(&mut self, cert: FinalityCertificate) -> Result<bool, LedgerError> {
        if self.read_only {
            return Err(LedgerError::Io("ledger opened read-only".into()));
        }
        let raised = self.ledger.apply_certificate(cert)?;
        if raised && let Some(c) = self.ledger.external_certificate() {
            write_atomic(&certificate_path(&self.path), &record(c)?)?;
        }
        if raised {
            self.persist_snapshot();
        }
        Ok(raised)
    }
}

/// `finality.json` next to the ledger file.
pub fn certificate_path(ledger_path: &Path) -> PathBuf {
    ledger_path.with_file_name("finality.json")
}

/// `finals.idx` next to the ledger file: finalized headers, one per line.
pub fn finals_path(ledger_path: &Path) -> PathBuf {
    ledger_path.with_file_name("finals.idx")
}

/// `mempool.json` next to the ledger file: pending transfers across restarts.
pub fn mempool_path(ledger_path: &Path) -> PathBuf {
    ledger_path.with_file_name("mempool.json")
}

/// `snapshot.json` next to the ledger file.
pub fn snapshot_path(ledger_path: &Path) -> PathBuf {
    ledger_path.with_file_name("snapshot.json")
}

/// Keep only the first `keep` lines of a file (if it has more), fsynced.
fn truncate_lines(path: &Path, keep: u64) -> Result<(), LedgerError> {
    if !path.exists() {
        return Ok(());
    }
    let bytes = std::fs::read(path)?;
    let mut end = 0usize;
    for _ in 0..keep {
        match bytes[end..].iter().position(|&b| b == b'\n') {
            Some(i) => end += i + 1,
            None => break,
        }
    }
    if end < bytes.len() {
        let f = OpenOptions::new().write(true).open(path)?;
        f.set_len(end as u64)?;
        f.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::BlockId;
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

    /// Mine on the store's tip with `votes` from validator 1 and add it.
    fn mine_store(store: &mut LedgerStore, votes: Vec<crate::finality::SignedVote>) -> Block {
        let l = store.ledger();
        let tip = l.block_at(l.height()).cloned();
        let b = mine_body(l, tip.as_ref(), vec![], votes, vec![], 9, 0);
        store.add_block(b.clone(), None).unwrap();
        b
    }

    /// Validator 1 votes each checkpoint's successor link: finalizes up to `upto - 2`.
    fn finalize_through(store: &mut LedgerStore, upto: u64) -> Vec<Block> {
        let mut blocks = Vec::new();
        while store.ledger().height() < upto {
            let l = store.ledger();
            let f = l.finality();
            let next = f.justified.height + 2;
            let votes = if l.height() > next {
                vec![vote(l, 1, f.justified, cp(l, next))]
            } else {
                vec![]
            };
            blocks.push(mine_store(store, votes));
        }
        blocks
    }

    #[test]
    fn finalized_bodies_leave_memory_and_are_read_from_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");
        let mut store = LedgerStore::create(&path, genesis_with_validators(&[(1, 100, 100)])).unwrap();
        let blocks = finalize_through(&mut store, 14);
        let l = store.ledger();
        let b = l.boundary().height;
        assert!(b >= 8, "boundary {b}");
        assert_eq!(l.final_headers().len() as u64, b - 1, "everything below the boundary is pruned");
        assert!(l.block_at(1).is_none() && l.block_at(b).is_some(), "the boundary block stays in memory");
        for (i, want) in blocks.iter().enumerate() {
            let got = store.load_block(i as u64 + 1).unwrap().unwrap();
            assert_eq!(&got, want);
        }
        assert_eq!(store.blocks_range(1, 100).unwrap(), blocks);
        assert_eq!(store.blocks_after_locator(&[blocks[2].id()], 3).unwrap(), blocks[3..6].to_vec());
        assert_eq!(l.header_at(1), Some(&blocks[0].header));
        assert_eq!(l.pow_hash_of(&blocks[0].id()).map(|h| h.len()), Some(32));
        // Difficulty, timestamps, seeds and maturity keep working across the boundary.
        let before = (l.height(), l.immature_rewards());
        mine_store(&mut store, vec![]);
        assert_eq!(store.ledger().height(), before.0 + 1);
        assert!(!before.1.is_empty());
        // A block building on pruned history is refused.
        let old = mine_child(store.ledger(), Some(&blocks[0]), vec![], 3, 5);
        assert_eq!(store.add_block(old, None), Err(LedgerError::ConflictsWithFinalized));
        // A full replay reaches the same state and prunes the same way.
        let tip = store.ledger().tip_id();
        let root = store.ledger().tip_state_root();
        drop(store);
        let reopened = LedgerStore::open(&path).unwrap();
        assert_eq!((reopened.ledger().tip_id(), reopened.ledger().tip_state_root()), (tip, root));
        assert_eq!(reopened.ledger().final_headers().len() as u64, reopened.ledger().boundary().height - 1);
        assert_eq!(reopened.load_block(1).unwrap().unwrap(), blocks[0]);
    }

    /// A store with checkpoints finalized up to around `upto - 4`.
    fn finalized_store(dir: &Path, upto: u64) -> (LedgerStore, Vec<Block>) {
        let path = dir.join("ledger.jsonl");
        let mut store = LedgerStore::create(&path, genesis_with_validators(&[(1, 100, 100), (2, 50, 0)])).unwrap();
        let blocks = finalize_through(&mut store, upto);
        (store, blocks)
    }

    /// Tip, state root, boundary and finalized header count.
    fn fingerprint(s: &LedgerStore) -> (BlockId, Vec<u8>, crate::finality::Checkpoint, usize) {
        let l = s.ledger();
        (l.tip_id(), l.tip_state_root(), l.boundary(), l.final_headers().len())
    }

    #[test]
    fn restart_from_snapshot_matches_a_full_replay_and_keeps_going() {
        let dir = tempfile::tempdir().unwrap();
        let (store, blocks) = finalized_store(dir.path(), 16);
        assert!(store.snapshot_height() >= 8, "snapshot at {}", store.snapshot_height());
        assert!(store.snapshot_error().is_none());
        let before = fingerprint(&store);
        drop(store);
        let path = dir.path().join("ledger.jsonl");
        let mut fast = LedgerStore::open(&path).unwrap();
        assert!(fast.open_note().unwrap().contains("started from the snapshot"), "{:?}", fast.open_note());
        assert_eq!(fingerprint(&fast), before);
        assert_eq!(fingerprint(&LedgerStore::open_full_replay(&path).unwrap()), before);
        assert_eq!(fast.load_block(1).unwrap().unwrap(), blocks[0], "pruned bodies still load from disk");
        assert_eq!(fast.ledger().certificate().verify(fast.ledger().genesis(), fast.ledger().genesis_id(), fast.ledger().validators()), Ok(before.2));
        // It keeps mining, voting and finalizing.
        let target = fast.ledger().height() + 6;
        finalize_through(&mut fast, target);
        assert!(fast.ledger().boundary().height > before.2.height);
    }

    #[test]
    fn fees_in_pruned_blocks_survive_a_snapshot_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");
        let mut store = LedgerStore::create(&path, genesis_with_validators(&[(1, 100, 100), (2, 50, 0)])).unwrap();
        let l = store.ledger();
        let b = mine_body(l, None, vec![signed_fee(2, 3, 10, 5, 0)], vec![], vec![], 9, 0);
        store.add_block(b.clone(), None).unwrap();
        finalize_through(&mut store, 16);
        assert!(store.ledger().boundary().height > 1, "the fee block is pruned to a header");
        let immature = store.ledger().immature_rewards();
        let rewards: u64 = (1..=store.ledger().height()).map(|h| store.ledger().header_at(h).unwrap().reward).sum();
        assert_eq!(immature[&addr(9)], rewards + 5, "the fee is part of the miner's payout");
        drop(store);
        let fast = LedgerStore::open(&path).unwrap();
        assert!(fast.open_note().unwrap().contains("snapshot"));
        assert_eq!(fast.ledger().immature_rewards(), immature);
        assert_eq!(LedgerStore::open_full_replay(&path).unwrap().ledger().immature_rewards(), immature);
    }

    #[test]
    fn stores_replay_and_restore_across_an_upgrade() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");
        let schedule = crate::rules::test_util::upgrade_at(5, 4);
        let g = genesis_with_validators(&[(1, 100, 100)]);
        let mut store = LedgerStore::create_with_schedule(&path, g, schedule.clone()).unwrap();
        finalize_through(&mut store, 16);
        assert!(store.ledger().boundary().height > 5, "the upgrade is below the snapshot");
        assert_eq!(store.ledger().header_at(4).unwrap().version, 4);
        assert_eq!(store.ledger().header_at(5).unwrap().version, 5);
        let before = fingerprint(&store);
        drop(store);
        let fast = LedgerStore::open_with_schedule(&path, schedule.clone()).unwrap();
        assert!(fast.open_note().unwrap().contains("snapshot"), "{:?}", fast.open_note());
        assert_eq!(fingerprint(&fast), before);
        drop(fast);
        std::fs::remove_file(snapshot_path(&path)).unwrap();
        let replayed = LedgerStore::open_with_schedule(&path, schedule).unwrap();
        assert!(replayed.open_note().unwrap().contains("replayed"));
        assert_eq!(fingerprint(&replayed).0, before.0, "old blocks replay under old rules, new under new");
        drop(replayed);
        let Err(old) = LedgerStore::open(&path) else { panic!("a release without the upgrade cannot replay it") };
        assert!(old.to_string().contains("upgrade required"), "{old}");
    }

    #[test]
    fn index_lines_written_after_the_snapshot_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let (store, _) = finalized_store(dir.path(), 16);
        let before = fingerprint(&store);
        let keep = store.snapshot_height() - 1;
        drop(store);
        let idx = finals_path(&dir.path().join("ledger.jsonl"));
        let mut text = std::fs::read_to_string(&idx).unwrap();
        text.push_str("{\"half a record\"");
        std::fs::write(&idx, text).unwrap();
        let reopened = LedgerStore::open(dir.path().join("ledger.jsonl")).unwrap();
        assert!(reopened.open_note().unwrap().contains("snapshot"));
        assert_eq!(fingerprint(&reopened), before);
        assert_eq!(std::fs::read_to_string(&idx).unwrap().lines().count() as u64, keep.max(reopened.ledger().final_headers().len() as u64));
    }

    #[test]
    fn tampered_snapshot_falls_back_to_a_full_replay() {
        let dir = tempfile::tempdir().unwrap();
        let (store, _) = finalized_store(dir.path(), 16);
        let before = fingerprint(&store);
        drop(store);
        let snap_file = snapshot_path(&dir.path().join("ledger.jsonl"));
        let mut snap: Snapshot = serde_json::from_slice(&std::fs::read(&snap_file).unwrap()).unwrap();
        snap.accounts[0].1.balance += 1;
        std::fs::write(&snap_file, serde_json::to_vec(&snap).unwrap()).unwrap();
        let reopened = LedgerStore::open(dir.path().join("ledger.jsonl")).unwrap();
        let note = reopened.open_note().unwrap();
        assert!(note.contains("snapshot unusable") && note.contains("replayed the whole ledger"), "{note}");
        assert_eq!(fingerprint(&reopened), before);
        assert!(reopened.snapshot_height() > 0, "a fresh snapshot was written");
        drop(reopened);
        assert!(LedgerStore::open(dir.path().join("ledger.jsonl")).unwrap().open_note().unwrap().contains("started from"));
    }

    #[test]
    fn a_new_node_joins_from_a_peers_snapshot_and_catches_up() {
        let dir = tempfile::tempdir().unwrap();
        let (mut peer, _) = finalized_store(dir.path(), 16);
        let snap = peer.snapshot().unwrap().unwrap();
        let finals = peer.ledger().final_headers().to_vec();
        let genesis = peer.ledger().genesis().clone();

        let joiner_dir = tempfile::tempdir().unwrap();
        let jpath = joiner_dir.path().join("ledger.jsonl");
        // Forged state or a missing quorum is refused.
        let mut forged = snap.clone();
        forged.accounts[0].1.balance += 1;
        assert_eq!(
            LedgerStore::create_from_snapshot(&jpath, genesis.clone(), finals.clone(), forged).unwrap_err(),
            LedgerError::BadStateRoot
        );
        let mut unproven = snap.clone();
        for l in &mut unproven.links {
            l.votes.clear();
        }
        assert!(LedgerStore::create_from_snapshot(&jpath, genesis.clone(), finals.clone(), unproven).is_err());

        let mut joiner = LedgerStore::create_from_snapshot(&jpath, genesis, finals, snap.clone()).unwrap();
        assert_eq!(joiner.ledger().boundary(), snap.boundary);
        let above = peer.blocks_range(snap.boundary.height + 1, peer.ledger().height()).unwrap();
        for b in above {
            joiner.add_block(b, None).unwrap();
        }
        assert_eq!(fingerprint(&joiner).0, fingerprint(&peer).0);
        assert_eq!(fingerprint(&joiner).1, fingerprint(&peer).1);
        let history_from = snap.boundary.height.saturating_sub(crate::pow::COINBASE_MATURITY).max(1);
        assert_eq!(joiner.ledger().history_from(), history_from, "bodies only from the snapshot's recent window");
        assert_eq!(joiner.load_block(snap.boundary.height).unwrap().map(|b| b.id()), Some(snap.boundary.id));
        // Both keep following new blocks and finality; the joiner writes its
        // own newer snapshots and restarts from them.
        let goal = peer.ledger().height() + 8;
        let before = peer.ledger().height();
        finalize_through(&mut peer, goal);
        for b in peer.blocks_range(before + 1, goal).unwrap() {
            joiner.add_block(b, None).unwrap();
        }
        assert!(joiner.ledger().boundary().height > snap.boundary.height);
        assert_eq!(joiner.snapshot_height(), joiner.ledger().boundary().height, "joiner snapshots advance");
        drop(joiner);
        let reopened = LedgerStore::open(&jpath).unwrap();
        assert_eq!(reopened.ledger().tip_id(), peer.ledger().tip_id());
    }

    #[test]
    fn read_only_open_never_writes() {
        let dir = tempfile::tempdir().unwrap();
        let (store, _) = finalized_store(dir.path(), 16);
        drop(store);
        let path = dir.path().join("ledger.jsonl");
        let mut text = std::fs::read(&path).unwrap();
        text.extend_from_slice(b"{\"partial");
        std::fs::write(&path, &text).unwrap();
        std::fs::remove_file(snapshot_path(&path)).unwrap();
        let mut ro = LedgerStore::open_read_only(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), text, "unfinished record left for its writer");
        assert!(!snapshot_path(&path).exists(), "no snapshot written");
        let b = mine_next(ro.ledger(), vec![], addr(9), T0 + 10_000).unwrap();
        assert!(matches!(ro.add_block(b, None), Err(LedgerError::Io(_))));
    }

    #[test]
    fn complete_prefix() {
        assert_eq!(complete_prefix_len(b"a\nb\nc"), 4);
        assert_eq!(complete_prefix_len(b"a\n"), 2);
        assert_eq!(complete_prefix_len(b"abc"), 0);
    }
}
