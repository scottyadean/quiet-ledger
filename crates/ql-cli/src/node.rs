//! Node operations shared by the CLI commands and the web UI.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};

use serde::Serialize;
use zeroize::Zeroizing;

use ql_core::{Address, Scheme, SignedTransfer, Transfer};
use ql_ledger::{Allocation, FinalityParams, Genesis, LedgerStore, MempoolLimits, PowParams, mine_next};
use ql_node::staking::{VoteJournal, journal_path};

use crate::BoxResult;
use crate::keystore::KdfParams;
use crate::metrics::{now_ms, timed};

/// Current unix time in seconds.
pub fn now_secs() -> u64 {
    now_ms() / 1000
}
use crate::views::{Snapshot, build_snapshot, empty_snapshot};
use crate::phrase::PhraseSecret;
use crate::wallet::{Wallet, validate_name};

pub struct Node {
    data_dir: PathBuf,
    kdf: KdfParams,
}

/// Result of a transfer mined directly (no running node), for display.
#[derive(Debug, Serialize)]
pub struct Receipt {
    pub height: u64,
    pub block_id: String,
    pub tx_id: String,
    pub sign_ms: f64,
    pub mine_ms: f64,
    pub difficulty: u64,
    pub reward: u64,
    pub fee: u64,
    pub signature_bytes: usize,
    pub wire_bytes: usize,
}

/// Exclusive lock on a data directory, held by whichever process writes the
/// ledger (a running node, or a one-off CLI command). Released on drop.
pub struct DataLock(#[allow(dead_code)] File);

impl Node {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Node { data_dir: data_dir.into(), kdf: KdfParams::DEFAULT }
    }

    /// Use cheaper key-derivation parameters (tests only).
    #[cfg(test)]
    pub fn with_kdf(mut self, kdf: KdfParams) -> Self {
        self.kdf = kdf;
        self
    }

    /// Take the write lock on the data directory, or explain who holds it.
    pub fn lock(&self) -> BoxResult<DataLock> {
        std::fs::create_dir_all(&self.data_dir)?;
        let path = self.data_dir.join("node.lock");
        let f = OpenOptions::new().create(true).truncate(false).write(true).open(&path)?;
        match f.try_lock() {
            Ok(()) => Ok(DataLock(f)),
            Err(TryLockError::WouldBlock) => Err(format!(
                "another ql process (probably `ql serve`) is writing {}; submit with --node http://127.0.0.1:<port> instead",
                self.data_dir.display()
            )
            .into()),
            Err(TryLockError::Error(e)) => Err(e.into()),
        }
    }

    /// This node's TLS identity for peer connections, created on first use.
    pub fn node_identity(&self) -> BoxResult<ql_node::tls::NodeIdentity> {
        Ok(ql_node::tls::NodeIdentity::load_or_create(&self.data_dir.join("node_identity.json"))?)
    }

    pub fn ledger_path(&self) -> PathBuf {
        self.data_dir.join("ledger.jsonl")
    }

    fn wallets_dir(&self) -> PathBuf {
        self.data_dir.join("wallets")
    }

    fn wallet_path(&self, name: &str) -> BoxResult<PathBuf> {
        validate_name(name)?;
        Ok(self.wallets_dir().join(format!("{name}.json")))
    }

    /// Path for a new wallet; fails if the name is taken.
    fn new_wallet_path(&self, name: &str) -> BoxResult<PathBuf> {
        let path = self.wallet_path(name)?;
        if path.exists() {
            return Err(format!("wallet '{name}' already exists").into());
        }
        std::fs::create_dir_all(self.wallets_dir())?;
        Ok(path)
    }

    /// Save account `account` of `phrase` as wallet `name`.
    fn save_phrase_wallet(
        &self,
        name: &str,
        phrase: &PhraseSecret,
        scheme: Scheme,
        account: u32,
        password: &str,
    ) -> BoxResult<Wallet> {
        let path = self.new_wallet_path(name)?;
        let wallet = Wallet::from_phrase(name, phrase, scheme, account, password, self.kdf)?;
        wallet.save(&path)?;
        Ok(wallet)
    }

    /// A new wallet with a fresh 24-word seed phrase (account 0). Returns
    /// the words so the caller can show them once for writing down.
    pub fn create_wallet(
        &self,
        name: &str,
        scheme: Scheme,
        password: &str,
        passphrase: &str,
    ) -> BoxResult<(Wallet, Zeroizing<String>)> {
        let phrase = PhraseSecret::generate(passphrase)?;
        let wallet = self.save_phrase_wallet(name, &phrase, scheme, 0, password)?;
        Ok((wallet, phrase.words()))
    }

    /// Rebuild a wallet from its seed phrase (and passphrase, if one was used).
    pub fn restore_wallet(
        &self,
        name: &str,
        words: &str,
        passphrase: &str,
        scheme: Scheme,
        account: u32,
        password: &str,
    ) -> BoxResult<Wallet> {
        let phrase = PhraseSecret::from_words(words, passphrase)?;
        self.save_phrase_wallet(name, &phrase, scheme, account, password)
    }

    /// A new wallet for another account of `from`'s phrase, encrypted with
    /// the same password. `account` defaults to the next index no local
    /// wallet of that phrase uses; `scheme` defaults to `from`'s.
    pub fn derive_wallet(
        &self,
        name: &str,
        from: &str,
        password: &str,
        scheme: Option<Scheme>,
        account: Option<u32>,
    ) -> BoxResult<Wallet> {
        let source = self.wallet(from)?;
        let phrase = source.unlock_phrase(password)?;
        let account = match account {
            Some(a) => a,
            None => next_account(&self.wallets()?, &phrase.id())?,
        };
        self.save_phrase_wallet(name, &phrase, scheme.unwrap_or(source.scheme), account, password)
    }

    /// The seed phrase of wallet `name`.
    pub fn wallet_phrase(&self, name: &str, password: &str) -> BoxResult<Zeroizing<String>> {
        Ok(self.wallet(name)?.unlock_phrase(password)?.words())
    }

    pub fn wallet(&self, name: &str) -> BoxResult<Wallet> {
        let path = self.wallet_path(name)?;
        if !path.exists() {
            return Err(format!("no wallet named '{name}'").into());
        }
        Wallet::load(&path)
    }

    pub fn wallets(&self) -> BoxResult<Vec<Wallet>> {
        let dir = self.wallets_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "json") {
                out.push(Wallet::load(&path)?);
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Accept a wallet name or a hex address.
    pub fn resolve(&self, who: &str) -> BoxResult<Address> {
        if let Ok(addr) = who.parse::<Address>() {
            return Ok(addr);
        }
        Ok(self.wallet(who)?.address)
    }

    /// Create a new chain. `allocations` are coins that exist before mining
    /// (leave empty for a fair launch); `validators` lock part of an
    /// allocation (or a new allocation of that size) as finality voting stake.
    pub fn init(&self, spec: &ChainSpec) -> BoxResult<LedgerStore> {
        let allocations = merge_allocations(spec.allocations, spec.validators)
            .into_iter()
            .map(|(who, amount, voting)| Ok(Allocation { address: self.resolve(&who)?, amount, voting }))
            .collect::<BoxResult<Vec<_>>>()?;
        let genesis = Genesis {
            chain_id: spec.chain_id.to_string(),
            allowed_schemes: spec.allowed_schemes.to_vec(),
            pow: spec.pow,
            finality: spec.finality,
            timestamp: now_secs(),
            allocations,
        };
        self.init_from_genesis(genesis)
    }

    /// Where `validator`'s vote journal for the chain with `genesis_id` lives.
    fn journal_path(&self, genesis_id: &ql_ledger::BlockId, validator: &Address) -> PathBuf {
        journal_path(&self.data_dir.join("validator"), genesis_id, validator)
    }

    /// Create the vote journal a validator needs before it can vote. Refuses
    /// wallets that are not genesis validators.
    pub fn init_journal(&self, wallet: &str) -> BoxResult<PathBuf> {
        let address = self.wallet(wallet)?.address;
        let ledger = self.open()?;
        if ledger.ledger().validators().weight(&address) == 0 {
            return Err(format!("'{wallet}' has no voting stake in this chain's genesis").into());
        }
        let gid = ledger.ledger().genesis_id();
        let path = self.journal_path(&gid, &address);
        VoteJournal::init(&path, gid, address)?;
        Ok(path)
    }

    /// Unlock a validator's key and open (lock) its journal.
    pub fn open_validator(&self, wallet: &str, password: &str) -> BoxResult<(ql_core::Keypair, VoteJournal)> {
        let w = self.wallet(wallet)?;
        let key = w.unlock(password)?;
        let gid = self.open()?.ledger().genesis_id();
        Ok((key, VoteJournal::open(&self.journal_path(&gid, &w.address), gid, w.address)?))
    }

    /// Create this node's ledger from a genesis (new, or obtained from a peer).
    pub fn init_from_genesis(&self, genesis: Genesis) -> BoxResult<LedgerStore> {
        let _lock = self.lock()?;
        if self.is_initialized() {
            return Err(format!("{} already exists", self.ledger_path().display()).into());
        }
        Ok(LedgerStore::create(self.ledger_path(), genesis)?)
    }

    /// Create this node's ledger from a peer's snapshot at a finalized
    /// checkpoint (verified against `genesis` before anything is written).
    pub fn init_from_snapshot(
        &self,
        genesis: Genesis,
        finals: Vec<ql_ledger::FinalHeader>,
        snap: ql_ledger::Snapshot,
    ) -> BoxResult<LedgerStore> {
        let _lock = self.lock()?;
        if self.is_initialized() {
            return Err(format!("{} already exists", self.ledger_path().display()).into());
        }
        Ok(LedgerStore::create_from_snapshot(self.ledger_path(), genesis, finals, snap)?)
    }

    /// Replay the whole ledger from genesis, ignoring the snapshot, and
    /// compare with opening from the snapshot. Returns a short report.
    pub fn verify(&self) -> BoxResult<String> {
        let _lock = self.lock()?;
        let full = LedgerStore::open_full_replay(self.ledger_path())?;
        let fast = LedgerStore::open(self.ledger_path())?;
        let fingerprint = |s: &LedgerStore| {
            let l = s.ledger();
            (l.tip_id(), l.tip_state_root(), l.boundary())
        };
        if fingerprint(&full) != fingerprint(&fast) {
            return Err(format!(
                "snapshot path disagrees with a full replay (full: height {}, finalized #{}; snapshot: height {}, finalized #{})",
                full.ledger().height(),
                full.ledger().boundary().height,
                fast.ledger().height(),
                fast.ledger().boundary().height
            )
            .into());
        }
        Ok(format!(
            "ok: a full replay from genesis matches ({}): height {}, finalized #{}, state root {}...",
            fast.open_note().unwrap_or("opened"),
            full.ledger().height(),
            full.ledger().boundary().height,
            &hex::encode(full.ledger().tip_state_root())[..16]
        ))
    }

    pub fn is_initialized(&self) -> bool {
        self.ledger_path().exists()
    }

    /// Open the ledger for reading (safe while a node runs: writes nothing).
    pub fn open(&self) -> BoxResult<LedgerStore> {
        self.check_initialized()?;
        Ok(LedgerStore::open_read_only(self.ledger_path())?)
    }

    /// Open the ledger to add blocks. The caller must hold `lock()`.
    pub fn open_writable(&self, _lock: &DataLock) -> BoxResult<LedgerStore> {
        self.check_initialized()?;
        Ok(LedgerStore::open(self.ledger_path())?)
    }

    fn check_initialized(&self) -> BoxResult<()> {
        if !self.is_initialized() {
            return Err(format!("no ledger at {} (run `ql init` or `ql demo`)", self.ledger_path().display()).into());
        }
        Ok(())
    }

    /// `fee` if given, otherwise the fee for a transfer from wallet `from`
    /// at `rate_per_byte` (its size is known before signing).
    pub fn fee_or_default(&self, from: &str, chain_id: &str, fee: Option<u64>, rate_per_byte: u64) -> BoxResult<u64> {
        match fee {
            Some(f) => Ok(f),
            None => Ok(default_fee(self.wallet(from)?.scheme, chain_id, rate_per_byte)),
        }
    }

    /// Unlock the named wallet and sign a transfer. The key never leaves this process.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_transfer(
        &self,
        from: &str,
        password: &str,
        recipient: Address,
        amount: u64,
        fee: u64,
        chain_id: &str,
        nonce: u64,
    ) -> BoxResult<(SignedTransfer, f64)> {
        let wallet = self.wallet(from)?;
        let kp = wallet.unlock(password)?;
        let t = Transfer::new(chain_id, wallet.address, recipient, amount, fee, nonce);
        let (signed, sign_ms) = timed(|| SignedTransfer::sign(t, &kp));
        Ok((signed?, sign_ms))
    }

    /// Without a running node: sign a transfer and mine it into the next block
    /// here, paying the block reward and fee to `miner` (default: the sender).
    /// The fee defaults to the standard minimum relay fee.
    pub fn transfer(
        &self,
        from: &str,
        password: &str,
        to: &str,
        amount: u64,
        fee: Option<u64>,
        miner: Option<&str>,
    ) -> BoxResult<Receipt> {
        let lock = self.lock()?;
        let sender = self.wallet(from)?.address;
        let recipient = self.resolve(to)?;
        let miner = miner.map(|m| self.resolve(m)).transpose()?.unwrap_or(sender);
        let mut store = self.open_writable(&lock)?;
        let ledger = store.ledger();
        let (chain_id, nonce) = (ledger.chain_id().to_string(), ledger.next_nonce(&sender));
        let fee = self.fee_or_default(from, &chain_id, fee, MempoolLimits::DEFAULT.min_fee_per_byte)?;
        let (signed, sign_ms) = self.sign_transfer(from, password, recipient, amount, fee, &chain_id, nonce)?;
        let (signature_bytes, wire_bytes, tx_id) = (signed.signature.len(), signed.wire_size(), hex::encode(signed.id()));
        let (block, mine_ms) = timed(|| mine_next(store.ledger(), vec![signed], miner, now_secs()));
        let block = block?;
        let receipt = Receipt {
            height: block.height(),
            block_id: hex::encode(block.id()),
            tx_id,
            sign_ms,
            mine_ms,
            difficulty: block.header.difficulty,
            reward: block.header.reward,
            fee,
            signature_bytes,
            wire_bytes,
        };
        store.add_block(block, Some(now_secs()))?;
        Ok(receipt)
    }

    /// View of the ledger on disk (no mempool).
    pub fn snapshot(&self) -> BoxResult<Snapshot> {
        let wallets = self.wallets()?;
        if !self.is_initialized() {
            return Ok(empty_snapshot(&wallets));
        }
        Ok(build_snapshot(self.open()?.ledger(), None, &wallets))
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }
}

/// Fee for a transfer signed with `scheme` on `chain_id` at `rate_per_byte`.
/// Lowest account index above every local wallet of the phrase `phrase_id`.
pub fn next_account(wallets: &[Wallet], phrase_id: &str) -> BoxResult<u32> {
    let used = wallets.iter().filter(|w| w.phrase_id.as_deref() == Some(phrase_id)).filter_map(|w| w.account).max();
    match used {
        None => Ok(0),
        Some(a) => a.checked_add(1).ok_or_else(|| "no account indexes left for this phrase".into()),
    }
}

pub fn default_fee(scheme: Scheme, chain_id: &str, rate_per_byte: u64) -> u64 {
    ql_core::supply::fee_for(rate_per_byte, SignedTransfer::estimated_wire_size(scheme, chain_id)).unwrap_or(u64::MAX)
}

/// Parse `name=amount` or `address=amount`.
pub fn parse_allocation(s: &str) -> Result<(String, u64), String> {
    let (who, amount) = s.split_once('=').ok_or_else(|| format!("expected NAME=AMOUNT, got '{s}'"))?;
    let amount = amount.parse::<u64>().map_err(|e| format!("bad amount in '{s}': {e}"))?;
    Ok((who.to_string(), amount))
}

/// Everything `ql init` needs to create a genesis.
pub struct ChainSpec<'a> {
    pub chain_id: &'a str,
    pub allocations: &'a [(String, u64)],
    pub validators: &'a [(String, u64)],
    pub allowed_schemes: &'a [Scheme],
    pub pow: PowParams,
    pub finality: FinalityParams,
}

/// Combine `--alloc` and `--validator` entries into (who, amount, voting).
/// A validator's stake comes out of its allocation if it has one;
/// otherwise the validator gets an allocation of exactly its stake.
pub fn merge_allocations(allocations: &[(String, u64)], validators: &[(String, u64)]) -> Vec<(String, u64, u64)> {
    let mut out: Vec<(String, u64, u64)> = allocations.iter().map(|(w, a)| (w.clone(), *a, 0)).collect();
    for (who, stake) in validators {
        match out.iter_mut().find(|(w, _, _)| w == who) {
            Some(entry) => entry.2 = *stake,
            None => out.push((who.clone(), *stake, *stake)),
        }
    }
    out
}

/// Demo chains: a checkpoint every 4 blocks, so finality shows up quickly.
pub const DEMO_FINALITY: FinalityParams = FinalityParams { checkpoint_interval: 4 };
/// Alice's genesis voting stake in the demo (on top of her 100 spendable).
pub const DEMO_VOTING_STAKE: u64 = 50;

/// Create the milestone setup: alice (100 spendable, plus voting stake as
/// the only genesis validator) and bob (0), then alice sends bob 10, mined
/// into block 1. One password protects both demo wallets.
pub fn run_demo(node: &Node, scheme: Scheme, password: &str, pow: PowParams) -> BoxResult<Receipt> {
    if node.is_initialized() {
        return Err(format!("{} already exists; use a fresh --data dir", node.ledger_path().display()).into());
    }
    for name in ["alice", "bob"] {
        if node.wallet(name).is_err() {
            node.create_wallet(name, scheme, password, "")?;
        }
    }
    let allocations = [("alice".to_string(), 100 + DEMO_VOTING_STAKE), ("bob".to_string(), 0)];
    let validators = [("alice".to_string(), DEMO_VOTING_STAKE)];
    node.init(&ChainSpec {
        chain_id: "ql-local",
        allocations: &allocations,
        validators: &validators,
        allowed_schemes: &Scheme::ALL,
        pow,
        finality: DEMO_FINALITY,
    })?;
    // Mined right here, so no relay minimum applies: the demo keeps its
    // 90 / 10 split and pays no fee.
    node.transfer("alice", password, "bob", 10, Some(0), None)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::keystore::TEST_PARAMS;

    pub const PW: &str = "password123";
    /// Quick mining for tests (RandomX light mode: tens of hashes per second).
    pub const TEST_POW: PowParams = PowParams { target_block_secs: 300, initial_difficulty: 2 };

    pub fn node(dir: &Path) -> Node {
        Node::new(dir).with_kdf(TEST_PARAMS)
    }

    pub fn demo(dir: &Path) -> Node {
        let n = node(dir);
        run_demo(&n, Scheme::MlDsa44, PW, TEST_POW).unwrap();
        n
    }

    #[test]
    fn allocation_parsing() {
        assert_eq!(parse_allocation("alice=100").unwrap(), ("alice".into(), 100));
        assert!(parse_allocation("alice").is_err());
        assert!(parse_allocation("alice=-1").is_err());
    }

    #[test]
    fn demo_reaches_90_10_and_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        demo(dir.path());

        let reopened = node(dir.path());
        let snap = reopened.snapshot().unwrap();
        let acct = |n: &str| snap.accounts.iter().find(|a| a.name.as_deref() == Some(n)).unwrap();
        assert_eq!((acct("alice").balance, acct("bob").balance), (90, 10));
        assert!(acct("alice").immature > 0, "alice mined block 1; its reward is not spendable yet");
        assert_eq!(snap.height, 1);
        assert_eq!(snap.blocks[0].prev_id, snap.genesis_hash);
        assert_eq!(snap.allowed_schemes.len(), 2);
        assert_eq!(snap.accounts[0].address.len(), 64, "32-byte addresses");
        assert!(run_demo(&reopened, Scheme::MlDsa44, PW, TEST_POW).is_err());
    }

    #[test]
    fn transfer_errors_surface() {
        let dir = tempfile::tempdir().unwrap();
        let n = demo(dir.path());
        assert!(n.transfer("bob", PW, "alice", 11, Some(0), None).unwrap_err().to_string().contains("insufficient"));
        assert!(n.transfer("carol", PW, "alice", 1, Some(0), None).is_err());
        assert!(n.transfer("../alice", PW, "bob", 1, Some(0), None).is_err());
        let r = n.transfer("bob", PW, "alice", 10, Some(0), Some("alice")).unwrap();
        assert_eq!(r.height, 2);
        assert_eq!(n.open().unwrap().ledger().height(), 2);
    }

    #[test]
    fn wrong_password_cannot_spend() {
        let dir = tempfile::tempdir().unwrap();
        let n = demo(dir.path());
        let err = n.transfer("alice", "not-the-password", "bob", 1, Some(0), None).unwrap_err().to_string();
        assert!(err.contains("wrong password"), "{err}");
        assert_eq!(n.open().unwrap().ledger().height(), 1);
    }

    #[test]
    fn validators_take_stake_from_their_allocation() {
        let merged = merge_allocations(&[("a".into(), 100), ("b".into(), 5)], &[("a".into(), 30), ("c".into(), 7)]);
        assert_eq!(merged, vec![("a".into(), 100, 30), ("b".into(), 5, 0), ("c".into(), 7, 7)]);
    }

    #[test]
    fn demo_alice_is_the_validator_and_journal_needs_init() {
        let dir = tempfile::tempdir().unwrap();
        let n = demo(dir.path());
        let store = n.open().unwrap();
        let alice = n.wallet("alice").unwrap().address;
        assert_eq!(store.ledger().validators().weight(&alice), DEMO_VOTING_STAKE);
        assert_eq!(store.ledger().account(&alice).locked, DEMO_VOTING_STAKE);
        drop(store);
        assert!(n.open_validator("alice", PW).is_err(), "journal not initialized");
        assert!(n.init_journal("bob").is_err(), "bob has no voting stake");
        let path = n.init_journal("alice").unwrap();
        assert!(path.exists());
        assert!(n.init_journal("alice").is_err(), "only once");
        let (_key, journal) = n.open_validator("alice", PW).unwrap();
        assert!(n.open_validator("alice", PW).is_err(), "journal locked by the first user");
        drop(journal);
        assert!(n.open_validator("alice", "wrong").is_err());
    }

    #[test]
    fn lock_is_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let n = demo(dir.path());
        let held = n.lock().unwrap();
        let err = n.transfer("alice", PW, "bob", 1, Some(0), None).unwrap_err().to_string();
        assert!(err.contains("--node"), "{err}");
        drop(held);
        n.transfer("alice", PW, "bob", 1, Some(0), None).unwrap();
    }

    #[test]
    fn a_lost_wallet_comes_back_from_its_phrase_for_both_schemes() {
        let dir = tempfile::tempdir().unwrap();
        let n = node(dir.path());
        for (i, scheme) in Scheme::ALL.into_iter().enumerate() {
            let (w, words) = n.create_wallet(&format!("orig{i}"), scheme, PW, "").unwrap();
            assert_eq!((w.account, w.has_phrase()), (Some(0), true));
            assert_eq!(*n.wallet_phrase(&w.name, PW).unwrap(), *words, "the phrase can be shown again");
            let back = n.restore_wallet(&format!("back{i}"), &words, "", scheme, 0, "another-password").unwrap();
            assert_eq!(back.address, w.address);
            assert_eq!(back.phrase_id, w.phrase_id);
            let other = n.restore_wallet(&format!("pp{i}"), &words, "extra words", scheme, 0, PW).unwrap();
            assert_ne!(other.address, w.address, "a passphrase gives different accounts");
        }
        assert!(n.restore_wallet("bad", "abandon abandon", "", Scheme::MlDsa44, 0, PW).is_err());
    }

    #[test]
    fn derive_takes_the_next_unused_account_of_the_same_phrase() {
        let dir = tempfile::tempdir().unwrap();
        let n = node(dir.path());
        let (a, words) = n.create_wallet("a", Scheme::MlDsa44, PW, "").unwrap();
        n.create_wallet("unrelated", Scheme::MlDsa44, PW, "").unwrap();
        let b = n.derive_wallet("b", "a", PW, None, None).unwrap();
        let c = n.derive_wallet("c", "b", PW, Some(Scheme::SlhDsaSha2_128s), None).unwrap();
        assert_eq!((b.account, c.account), (Some(1), Some(2)));
        assert_eq!((b.phrase_id.clone(), c.scheme), (a.phrase_id.clone(), Scheme::SlhDsaSha2_128s));
        let pinned = n.derive_wallet("d", "a", PW, None, Some(7)).unwrap();
        assert_eq!(pinned.account, Some(7));
        assert_eq!(n.derive_wallet("e", "a", PW, None, None).unwrap().account, Some(8));
        // Restoring account 1 elsewhere gives b's address.
        let other = tempfile::tempdir().unwrap();
        let elsewhere = node(other.path()).restore_wallet("b", &words, "", Scheme::MlDsa44, 1, PW).unwrap();
        assert_eq!(elsewhere.address, b.address);
        assert!(n.derive_wallet("f", "a", "wrong-password", None, None).is_err());
    }

    #[test]
    fn wallets_without_a_phrase_still_work_and_say_so() {
        let dir = tempfile::tempdir().unwrap();
        let n = node(dir.path());
        std::fs::create_dir_all(dir.path().join("wallets")).unwrap();
        let old = Wallet::create("old", Scheme::MlDsa44.generate().unwrap(), PW, TEST_PARAMS).unwrap();
        old.save(&dir.path().join("wallets/old.json")).unwrap();
        let loaded = n.wallet("old").unwrap();
        assert_eq!(loaded.version, 1);
        assert_eq!(Address::of(&loaded.unlock(PW).unwrap()), old.address);
        assert!(n.wallet_phrase("old", PW).unwrap_err().to_string().contains("before seed phrases"));
        assert!(n.derive_wallet("new", "old", PW, None, None).is_err());
    }

    #[test]
    fn next_account_ignores_other_phrases() {
        let dir = tempfile::tempdir().unwrap();
        let n = node(dir.path());
        let (a, _) = n.create_wallet("a", Scheme::MlDsa44, PW, "").unwrap();
        let id = a.phrase_id.clone().unwrap();
        assert_eq!(next_account(&n.wallets().unwrap(), &id).unwrap(), 1);
        assert_eq!(next_account(&n.wallets().unwrap(), "0000000000000000").unwrap(), 0);
    }

    #[test]
    fn disallowed_wallet_scheme_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let n = node(dir.path());
        n.create_wallet("a", Scheme::SlhDsaSha2_128s, PW, "").unwrap();
        n.create_wallet("b", Scheme::MlDsa44, PW, "").unwrap();
        assert!(n.create_wallet("b", Scheme::MlDsa44, PW, "").is_err(), "no overwrite");
        n.init(&ChainSpec {
            chain_id: "c",
            allocations: &[("a".into(), 10)],
            validators: &[],
            allowed_schemes: &[Scheme::MlDsa44],
            pow: TEST_POW,
            finality: DEMO_FINALITY,
        })
        .unwrap();
        let err = n.transfer("a", PW, "b", 1, Some(0), None).unwrap_err().to_string();
        assert!(err.contains("not allowed"), "{err}");
    }
}
