//! Validator service: signs finality votes for a genesis validator key and
//! keeps a crash-safe journal so it can never sign a slashable pair.
//!
//! Signing rule. A new vote must have a target above every target this
//! validator has signed and a source no lower than every source it has
//! signed (journal and votes already on chain). Under that rule no two of
//! its votes can be a double vote (same target height) or a surround vote
//! (one strictly enclosing the other). After a reorganization the latest
//! checkpoint may be at a height already voted for; the validator then
//! abstains until a later checkpoint is eligible.
//!
//! Journal. One file per genesis and validator, exclusively locked while a
//! node uses it, created only by an explicit `VoteJournal::init`. Every
//! signed vote is written and fsynced (temporary file, fsync, rename)
//! before it is broadcast; the last vote is rebroadcast on restart. If the
//! journal cannot be read, locked or synced, the validator stops signing.
//! Operators must keep the journal with the key and never run the key on
//! two nodes.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use ql_core::{Address, Keypair};
use ql_ledger::finality::Vote;
use ql_ledger::{BlockId, Checkpoint, Ledger, SignedVote};

use crate::core::{NodeCore, Source};

/// A checkpoint is voted on once this many blocks sit on top of it.
pub const VOTE_DEPTH: u64 = 1;
/// How often the service checks for a vote to cast.
const POLL: Duration = Duration::from_millis(250);
/// How often the last vote is rebroadcast while still useful.
const REBROADCAST: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalError {
    NotInitialized(PathBuf),
    AlreadyInitialized(PathBuf),
    /// Another process (or another handle) holds the journal.
    Locked(PathBuf),
    /// The journal belongs to another genesis or validator.
    Mismatch,
    Corrupt(String),
    Io(String),
    /// The vote would be unsafe to sign; carries the reason.
    Unsafe(String),
    /// An earlier write failed; the journal refuses to sign until reopened.
    Failed(String),
}

impl std::fmt::Display for JournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotInitialized(p) => write!(f, "vote journal {} does not exist; run `ql validator init-journal`", p.display()),
            Self::AlreadyInitialized(p) => write!(f, "vote journal {} already exists", p.display()),
            Self::Locked(p) => write!(f, "vote journal {} is in use by another process", p.display()),
            Self::Mismatch => f.write_str("vote journal belongs to another chain or validator"),
            Self::Corrupt(m) => write!(f, "vote journal unreadable: {m}"),
            Self::Io(m) => write!(f, "vote journal i/o: {m}"),
            Self::Unsafe(m) => write!(f, "refusing to sign: {m}"),
            Self::Failed(m) => write!(f, "vote journal write failed earlier ({m}); restart to recover"),
        }
    }
}

impl std::error::Error for JournalError {}

fn io_err(e: std::io::Error) -> JournalError {
    JournalError::Io(e.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalFile {
    #[serde(with = "ql_core::hex_bytes::array64")]
    genesis_id: BlockId,
    validator: Address,
    votes: Vec<SignedVote>,
}

/// Writes the whole journal durably. Replaceable so tests can inject failures.
pub type JournalWriter = Box<dyn Fn(&Path, &[u8]) -> std::io::Result<()> + Send>;

/// Temporary file, fsync, rename, fsync the directory.
pub fn write_durably(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Journal file for a validator on a chain, inside `dir`.
pub fn journal_path(dir: &Path, genesis_id: &BlockId, validator: &Address) -> PathBuf {
    dir.join(format!("vote-journal-{}-{}.json", &hex::encode(genesis_id)[..16], &validator.to_hex()[..16]))
}

pub struct VoteJournal {
    path: PathBuf,
    _lock: File,
    data: JournalFile,
    writer: JournalWriter,
    failed: Option<String>,
}

impl std::fmt::Debug for VoteJournal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoteJournal").field("path", &self.path).field("votes", &self.data.votes.len()).finish()
    }
}

/// Highest target and source heights among `votes`.
fn high_water(votes: impl Iterator<Item = Vote>) -> Option<(u64, u64)> {
    votes.fold(None, |acc, v| {
        let (t, s) = acc.unwrap_or((0, 0));
        Some((t.max(v.target.height), s.max(v.source.height)))
    })
}

/// The signing rule: target above every earlier target, source no lower
/// than every earlier source. Returns why a vote is unsafe.
pub fn check_monotonic(vote: &Vote, earlier: impl Iterator<Item = Vote>) -> Result<(), String> {
    let Some((max_target, max_source)) = high_water(earlier) else { return Ok(()) };
    if vote.target.height <= max_target {
        return Err(format!("already voted for checkpoint #{max_target}; waiting for a later one"));
    }
    if vote.source.height < max_source {
        return Err(format!("source #{} is below an earlier vote's source #{max_source}", vote.source.height));
    }
    Ok(())
}

impl VoteJournal {
    /// Create an empty journal. Fails if one exists.
    pub fn init(path: &Path, genesis_id: BlockId, validator: Address) -> Result<(), JournalError> {
        if path.exists() {
            return Err(JournalError::AlreadyInitialized(path.to_path_buf()));
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(io_err)?;
        }
        let data = JournalFile { genesis_id, validator, votes: Vec::new() };
        let bytes = serde_json::to_vec_pretty(&data).map_err(|e| JournalError::Io(e.to_string()))?;
        write_durably(path, &bytes).map_err(io_err)
    }

    /// Lock and read an initialized journal for this genesis and validator.
    pub fn open(path: &Path, genesis_id: BlockId, validator: Address) -> Result<Self, JournalError> {
        if !path.exists() {
            return Err(JournalError::NotInitialized(path.to_path_buf()));
        }
        let lock_path = path.with_extension("lock");
        let lock = OpenOptions::new().create(true).truncate(false).write(true).open(&lock_path).map_err(io_err)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(JournalError::Locked(path.to_path_buf())),
            Err(TryLockError::Error(e)) => return Err(io_err(e)),
        }
        let text = std::fs::read(path).map_err(io_err)?;
        let data: JournalFile = serde_json::from_slice(&text).map_err(|e| JournalError::Corrupt(e.to_string()))?;
        if data.genesis_id != genesis_id || data.validator != validator {
            return Err(JournalError::Mismatch);
        }
        Ok(VoteJournal { path: path.to_path_buf(), _lock: lock, data, writer: Box::new(write_durably), failed: None })
    }

    /// Replace the writer (tests inject failures).
    pub fn with_writer(mut self, writer: JournalWriter) -> Self {
        self.writer = writer;
        self
    }

    pub fn votes(&self) -> &[SignedVote] {
        &self.data.votes
    }

    pub fn last(&self) -> Option<&SignedVote> {
        self.data.votes.last()
    }

    pub fn validator(&self) -> Address {
        self.data.validator
    }

    /// Is `vote` safe given every journaled vote and `on_chain` votes by
    /// this validator?
    pub fn check(&self, vote: &Vote, on_chain: &[SignedVote]) -> Result<(), JournalError> {
        if let Some(m) = &self.failed {
            return Err(JournalError::Failed(m.clone()));
        }
        let earlier = self.data.votes.iter().chain(on_chain).map(|sv| sv.vote.clone());
        check_monotonic(vote, earlier).map_err(JournalError::Unsafe)
    }

    /// Persist a signed vote before it is broadcast. On failure nothing is
    /// recorded and the journal refuses further votes.
    pub fn record(&mut self, sv: SignedVote) -> Result<(), JournalError> {
        if let Some(m) = &self.failed {
            return Err(JournalError::Failed(m.clone()));
        }
        let mut next = self.data.clone();
        next.votes.push(sv);
        let bytes = serde_json::to_vec_pretty(&next).map_err(|e| JournalError::Io(e.to_string()))?;
        if let Err(e) = (self.writer)(&self.path, &bytes) {
            self.failed = Some(e.to_string());
            return Err(JournalError::Failed(e.to_string()));
        }
        self.data = next;
        Ok(())
    }
}

/// What the validator should do on the current active chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VotePlan {
    /// Nothing to vote on yet.
    Idle,
    /// A vote would be unsafe or useless; the reason is shown to the operator.
    Abstain(String),
    Vote(Box<Vote>),
}

/// Blocks to wait for an earlier vote to be counted before giving up on it
/// and voting past it (two checkpoint intervals).
pub fn vote_wait_blocks(interval: u64) -> u64 {
    2 * interval
}

/// Decide the next vote. The source is the highest justified checkpoint on
/// the active chain; the target is the checkpoint right after it, so a
/// quorum on the link both justifies the target and finalizes the source.
/// (Always targeting the newest checkpoint would make every link skip
/// intervals whenever votes take longer than an interval to be mined, and
/// nothing would ever finalize.) If an earlier vote already covers that
/// height, wait for it to be counted; once the chain has moved
/// `vote_wait_blocks` past it, vote for the next checkpoint above it
/// instead. The target must be buried `VOTE_DEPTH` deep, and the signing
/// rule must allow the vote.
pub fn plan_vote(ledger: &Ledger, validator: &Address, journal: &[SignedVote]) -> VotePlan {
    if ledger.validators().weight(validator) == 0 {
        return VotePlan::Abstain("not a genesis validator on this chain".into());
    }
    let finality = ledger.finality();
    if finality.is_slashed(validator) {
        return VotePlan::Abstain("this validator has been slashed".into());
    }
    let interval = ledger.genesis().finality.checkpoint_interval;
    let tip = ledger.height();
    let source = finality.justified;
    let on_chain = ledger.votes_by(validator);
    let earlier: Vec<Vote> = journal.iter().chain(&on_chain).map(|sv| sv.vote.clone()).collect();
    let max_target = high_water(earlier.iter().cloned()).map_or(0, |(t, _)| t);

    let mut target_height = source.height + interval;
    if target_height <= max_target {
        if tip < max_target + vote_wait_blocks(interval) {
            return VotePlan::Abstain(format!("waiting for the vote for checkpoint #{max_target} to be counted"));
        }
        target_height = max_target + interval;
    }
    if target_height + VOTE_DEPTH > tip || target_height <= finality.finalized.height {
        return VotePlan::Idle;
    }
    let Some(target_block) = ledger.block_at(target_height) else { return VotePlan::Idle };
    let target = Checkpoint::new(target_height, target_block.id());
    if finality.tally(&source, &target).is_some_and(|t| t.voters.contains(validator)) {
        return VotePlan::Idle;
    }
    let vote = Vote { genesis_id: ledger.genesis_id(), validator: *validator, source, target };
    match check_monotonic(&vote, earlier.into_iter()) {
        Ok(()) => VotePlan::Vote(Box::new(vote)),
        Err(reason) => VotePlan::Abstain(reason),
    }
}

/// What the validator service is doing, for the UI.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StakerStatus {
    pub last_vote: Option<Vote>,
    pub votes_signed: u64,
    /// Why it is not voting right now, if it is abstaining.
    pub abstaining: Option<String>,
    /// A journal or signing error that stopped it.
    pub error: Option<String>,
}

pub struct Staker {
    validator: Address,
    stop: Arc<AtomicBool>,
    status: Arc<Mutex<StakerStatus>>,
    thread: Option<JoinHandle<()>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Staker {
    /// Start voting with `key`, journaling to `journal` (already opened and locked).
    pub fn start(core: Arc<NodeCore>, key: Keypair, journal: VoteJournal) -> Staker {
        let validator = journal.validator();
        let stop = Arc::new(AtomicBool::new(false));
        let status = Arc::new(Mutex::new(StakerStatus::default()));
        let (s, st) = (stop.clone(), status.clone());
        let thread = std::thread::Builder::new()
            .name("ql-staker".into())
            .spawn(move || run(&core, &key, journal, &s, &st))
            .expect("spawn staker thread");
        Staker { validator, stop, status, thread: Some(thread) }
    }

    pub fn validator(&self) -> Address {
        self.validator
    }

    pub fn status(&self) -> StakerStatus {
        lock(&self.status).clone()
    }

    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Staker {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn run(core: &NodeCore, key: &Keypair, mut journal: VoteJournal, stop: &AtomicBool, status: &Mutex<StakerStatus>) {
    let validator = journal.validator();
    let mut last_broadcast: Option<Instant> = None;
    while !stop.load(Ordering::Relaxed) {
        // Rebroadcast the saved vote on start and periodically (lost gossip, restarts).
        if last_broadcast.is_none_or(|t| t.elapsed() >= REBROADCAST) {
            if let Some(sv) = journal.last() {
                let _ = core.submit_vote(sv.clone(), Source::Local);
            }
            last_broadcast = Some(Instant::now());
        }
        let plan = core.with_votes(|l, _| plan_vote(l, &validator, journal.votes()));
        match plan {
            VotePlan::Idle => lock(status).abstaining = None,
            VotePlan::Abstain(reason) => lock(status).abstaining = Some(reason),
            VotePlan::Vote(vote) => {
                let vote = *vote;
                let on_chain = core.with_votes(|l, _| l.votes_by(&validator));
                let signed = journal
                    .check(&vote, &on_chain)
                    .and_then(|()| SignedVote::sign(vote.clone(), key).map_err(|e| JournalError::Unsafe(e.to_string())))
                    .and_then(|sv| journal.record(sv.clone()).map(|()| sv));
                match signed {
                    Ok(sv) => {
                        println!("voted {} -> {} (checkpoint #{})", vote.source.height, vote.target.height, vote.target.height);
                        if let Err(e) = core.submit_vote(sv, Source::Local) {
                            eprintln!("staker: own vote not admitted: {e}");
                        }
                        let mut s = lock(status);
                        s.last_vote = Some(vote);
                        s.votes_signed += 1;
                        s.abstaining = None;
                    }
                    Err(e @ JournalError::Unsafe(_)) => lock(status).abstaining = Some(e.to_string()),
                    Err(e) => {
                        eprintln!("staker stopped: {e}");
                        lock(status).error = Some(e.to_string());
                        return;
                    }
                }
            }
        }
        std::thread::sleep(POLL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::test_util::*;
    use crate::mining::{Miner, MinerMode};

    fn cp(h: u64, b: u8) -> Checkpoint {
        Checkpoint::new(h, [b; 64])
    }

    fn v(s: u64, t: u64) -> Vote {
        Vote { genesis_id: [1; 64], validator: addr(5), source: cp(s, 0), target: cp(t, 0) }
    }

    fn signed(vote: Vote) -> SignedVote {
        SignedVote::sign(vote, &kp(5)).unwrap()
    }

    #[test]
    fn signing_rule_blocks_double_and_surround_votes() {
        let earlier = [v(0, 4)];
        assert!(check_monotonic(&v(0, 4), earlier.iter().cloned()).is_err(), "same target height");
        assert!(check_monotonic(&v(0, 2), earlier.iter().cloned()).is_err(), "lower target");
        assert!(check_monotonic(&v(2, 6), earlier.iter().cloned()).is_ok());
        assert!(check_monotonic(&v(0, 6), [v(2, 4)].into_iter()).is_err(), "would surround (2, 4)");
        assert!(check_monotonic(&v(0, 2), std::iter::empty()).is_ok());
    }

    #[test]
    fn journal_needs_init_is_exclusive_and_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = journal_path(dir.path(), &[1; 64], &addr(5));
        assert!(matches!(VoteJournal::open(&path, [1; 64], addr(5)), Err(JournalError::NotInitialized(_))));
        VoteJournal::init(&path, [1; 64], addr(5)).unwrap();
        assert!(matches!(VoteJournal::init(&path, [1; 64], addr(5)), Err(JournalError::AlreadyInitialized(_))));
        let mut j = VoteJournal::open(&path, [1; 64], addr(5)).unwrap();
        assert!(matches!(VoteJournal::open(&path, [1; 64], addr(5)), Err(JournalError::Locked(_))), "second user refused");
        assert!(matches!(VoteJournal::open(&path, [2; 64], addr(5)), Err(JournalError::Locked(_))));
        j.record(signed(v(0, 2))).unwrap();
        assert!(matches!(j.check(&v(0, 2), &[]), Err(JournalError::Unsafe(_))));
        assert!(matches!(j.check(&v(0, 4), &[signed(v(2, 4))]), Err(JournalError::Unsafe(_))), "votes on chain count too");
        drop(j);
        let j = VoteJournal::open(&path, [1; 64], addr(5)).unwrap();
        assert_eq!(j.votes().len(), 1);
        assert_eq!(j.last().unwrap().vote, v(0, 2));
        drop(j);
        assert!(matches!(VoteJournal::open(&path, [2; 64], addr(5)), Err(JournalError::Mismatch)));
    }

    #[test]
    fn failed_journal_write_records_nothing_and_stops_signing() {
        let dir = tempfile::tempdir().unwrap();
        let path = journal_path(dir.path(), &[1; 64], &addr(5));
        VoteJournal::init(&path, [1; 64], addr(5)).unwrap();
        let mut j = VoteJournal::open(&path, [1; 64], addr(5))
            .unwrap()
            .with_writer(Box::new(|_, _| Err(std::io::Error::other("disk full"))));
        assert!(matches!(j.record(signed(v(0, 2))), Err(JournalError::Failed(_))));
        assert!(j.votes().is_empty());
        assert!(matches!(j.check(&v(0, 4), &[]), Err(JournalError::Failed(_))));
        assert!(matches!(j.record(signed(v(0, 4))), Err(JournalError::Failed(_))));
        drop(j);
        assert!(VoteJournal::open(&path, [1; 64], addr(5)).unwrap().votes().is_empty(), "file untouched");
    }

    #[test]
    fn validator_and_miner_finalize_a_checkpoint() {
        let d = tempfile::tempdir().unwrap();
        let c = core(d.path(), genesis());
        let gid = c.genesis().id();
        let path = journal_path(d.path(), &gid, &addr(5));
        VoteJournal::init(&path, gid, addr(5)).unwrap();
        let staker = Staker::start(c.clone(), kp(5), VoteJournal::open(&path, gid, addr(5)).unwrap());
        let miner = Miner::start(c.clone(), addr(9), 2, MinerMode::Light);
        let deadline = Instant::now() + Duration::from_secs(90);
        while c.tip().finalized.height < 4 {
            assert!(Instant::now() < deadline, "no finality: {:?}", staker.status());
            std::thread::sleep(Duration::from_millis(50));
        }
        miner.stop();
        let status = staker.status();
        staker.stop();
        assert!(status.votes_signed >= 3 && status.error.is_none());
        // Every journaled vote is consistent with the signing rule.
        let j = VoteJournal::open(&path, gid, addr(5)).unwrap();
        for (i, sv) in j.votes().iter().enumerate() {
            assert!(check_monotonic(&sv.vote, j.votes()[..i].iter().map(|s| s.vote.clone())).is_ok());
        }
    }

    #[test]
    fn validator_targets_the_successor_of_the_justified_checkpoint() {
        let d = tempfile::tempdir().unwrap();
        let c = core(d.path(), genesis());
        for _ in 0..2 {
            mine_one(&c, 9);
        }
        assert_eq!(c.with_votes(|l, _| plan_vote(l, &addr(5), &[])), VotePlan::Idle, "checkpoint 2 not buried yet");
        mine_one(&c, 9);
        let VotePlan::Vote(first) = c.with_votes(|l, _| plan_vote(l, &addr(5), &[])) else { panic!() };
        let first = *first;
        assert_eq!((first.source.height, first.target.height), (0, 2));
        // Even far ahead, it targets the checkpoint after the justified one.
        for _ in 0..4 {
            mine_one(&c, 9);
        }
        let plan = c.with_votes(|l, _| plan_vote(l, &addr(5), &[]));
        assert!(matches!(plan, VotePlan::Vote(ref v) if v.target.height == 2), "{plan:?}");
    }

    #[test]
    fn reorganization_makes_the_validator_abstain_then_vote_again() {
        let d = tempfile::tempdir().unwrap();
        let c = core(d.path(), genesis());
        for _ in 0..5 {
            mine_one(&c, 9);
        }
        // The validator signed genesis -> 4 on chain A; the vote was never mined.
        let a4 = c.with_state(|l, _| Checkpoint::new(4, l.block_at(4).unwrap().id()));
        let genesis_cp = c.with_state(|l, _| Checkpoint::new(0, l.genesis_id()));
        let journal = [SignedVote::sign(
            Vote { genesis_id: c.genesis().id(), validator: addr(5), source: genesis_cp, target: a4 },
            &kp(5),
        )
        .unwrap()];
        // A heavier branch B from block 3 replaces checkpoint 4.
        let mut parent = c.with_state(|l, _| l.block_at(3).unwrap().clone());
        let mut grow = |n: u64| {
            for i in 0..n {
                let b = c.with_state(|l, _| {
                    let ts = parent.header.timestamp + 2 + i;
                    let mut h = l.header_for(&parent.id(), addr(7), ts, &[], &[], &[]);
                    h.nonce = ql_ledger::mine(&h, &l.seed_after(&parent.id()), 0, u64::MAX).unwrap();
                    ql_ledger::Block::new(h, vec![])
                });
                let _ = c.submit_block(b.clone(), Source::Local);
                parent = b;
            }
        };
        grow(4);
        assert_eq!(c.tip().height, 7);
        assert_ne!(c.with_state(|l, _| l.block_at(4).unwrap().id()), a4.id, "checkpoint 4 replaced");
        // Checkpoint 2 is covered by the earlier vote's target (4): abstain while it might count.
        let plan = c.with_votes(|l, _| plan_vote(l, &addr(5), &journal));
        assert!(matches!(plan, VotePlan::Abstain(_)), "{plan:?}");
        // Once the chain moves on, vote past it: genesis -> 6 (no double, no surround).
        grow(1);
        let plan = c.with_votes(|l, _| plan_vote(l, &addr(5), &journal));
        assert!(matches!(plan, VotePlan::Vote(ref v) if (v.source.height, v.target.height) == (0, 6)), "{plan:?}");
        let VotePlan::Vote(v) = plan else { unreachable!() };
        assert!(check_monotonic(&v, journal.iter().map(|s| s.vote.clone())).is_ok());
    }
}
