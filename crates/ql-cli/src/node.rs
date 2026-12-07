//! Node operations shared by the CLI commands and the web UI.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};

use serde::Serialize;

use ql_core::{Address, Keypair, Scheme, SignedTransfer, Transfer};
use ql_ledger::{Allocation, Genesis, LedgerStore, ValidatorKey};

use crate::BoxResult;
use crate::keystore::KdfParams;
use crate::metrics::{now_ms, timed};
use crate::views::{Snapshot, build_snapshot, empty_snapshot};
use crate::wallet::{Wallet, validate_name};

pub struct Node {
    data_dir: PathBuf,
    kdf: KdfParams,
}

/// Result of a committed transfer, for display.
#[derive(Debug, Serialize)]
pub struct Receipt {
    pub height: u64,
    pub block_hash: String,
    pub tx_id: String,
    pub sign_ms: f64,
    pub commit_ms: f64,
    pub signature_bytes: usize,
    pub wire_bytes: usize,
    pub block_signature_bytes: usize,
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

    fn validator_path(&self) -> PathBuf {
        self.data_dir.join("validator.json")
    }

    pub fn has_validator(&self) -> bool {
        self.validator_path().exists()
    }

    /// Unlock the validator key, creating it with `scheme` if none exists.
    /// It is stored apart from wallets so it is never used to spend.
    pub fn validator_or_create(&self, scheme: Scheme, password: &str) -> BoxResult<Keypair> {
        if self.has_validator() {
            return self.unlock_validator(password);
        }
        std::fs::create_dir_all(&self.data_dir)?;
        let kp = scheme.generate()?;
        Wallet::create("validator", kp.clone(), password, self.kdf)?.save(&self.validator_path())?;
        Ok(kp)
    }

    pub fn unlock_validator(&self, password: &str) -> BoxResult<Keypair> {
        let path = self.validator_path();
        if !path.exists() {
            return Err(format!("no validator key at {}", path.display()).into());
        }
        Wallet::load(&path)?.unlock(password)
    }

    fn wallets_dir(&self) -> PathBuf {
        self.data_dir.join("wallets")
    }

    fn wallet_path(&self, name: &str) -> BoxResult<PathBuf> {
        validate_name(name)?;
        Ok(self.wallets_dir().join(format!("{name}.json")))
    }

    pub fn create_wallet(&self, name: &str, scheme: Scheme, password: &str) -> BoxResult<Wallet> {
        let path = self.wallet_path(name)?;
        if path.exists() {
            return Err(format!("wallet '{name}' already exists").into());
        }
        std::fs::create_dir_all(self.wallets_dir())?;
        let wallet = Wallet::create(name, scheme.generate()?, password, self.kdf)?;
        wallet.save(&path)?;
        Ok(wallet)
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

    pub fn init(
        &self,
        chain_id: &str,
        allocations: &[(String, u64)],
        allowed_schemes: &[Scheme],
        validator_scheme: Scheme,
        validator_password: &str,
    ) -> BoxResult<LedgerStore> {
        let _lock = self.lock()?;
        if self.is_initialized() {
            return Err(format!("{} already exists", self.ledger_path().display()).into());
        }
        let allocations = allocations
            .iter()
            .map(|(who, amount)| Ok(Allocation { address: self.resolve(who)?, amount: *amount }))
            .collect::<BoxResult<Vec<_>>>()?;
        let validator = self.validator_or_create(validator_scheme, validator_password)?;
        let genesis = Genesis {
            chain_id: chain_id.to_string(),
            allowed_schemes: allowed_schemes.to_vec(),
            validator: ValidatorKey::of(&validator),
            allocations,
        };
        Ok(LedgerStore::create(self.ledger_path(), genesis)?)
    }

    /// Create this node's ledger from a genesis obtained from a peer.
    pub fn init_from_genesis(&self, genesis: Genesis) -> BoxResult<LedgerStore> {
        let _lock = self.lock()?;
        if self.is_initialized() {
            return Err(format!("{} already exists", self.ledger_path().display()).into());
        }
        Ok(LedgerStore::create(self.ledger_path(), genesis)?)
    }

    pub fn is_initialized(&self) -> bool {
        self.ledger_path().exists()
    }

    /// Open the ledger, replaying and verifying it from genesis.
    pub fn open(&self) -> BoxResult<LedgerStore> {
        if !self.is_initialized() {
            return Err(format!("no ledger at {} (run `ql init` or `ql demo`)", self.ledger_path().display()).into());
        }
        Ok(LedgerStore::open(self.ledger_path())?)
    }

    /// Unlock the named wallet and sign a transfer. The key never leaves this process.
    pub fn sign_transfer(
        &self,
        from: &str,
        password: &str,
        recipient: Address,
        amount: u64,
        chain_id: &str,
        nonce: u64,
    ) -> BoxResult<(SignedTransfer, f64)> {
        let wallet = self.wallet(from)?;
        let kp = wallet.unlock(password)?;
        let t = Transfer { chain_id: chain_id.to_string(), sender: wallet.address, recipient, amount, nonce };
        let (signed, sign_ms) = timed(|| SignedTransfer::sign(t, &kp));
        Ok((signed?, sign_ms))
    }

    /// Without a running node: sign a transfer and commit it straight away as a
    /// one-transfer block signed by `validator`.
    pub fn transfer(
        &self,
        from: &str,
        password: &str,
        to: &str,
        amount: u64,
        validator: &Keypair,
    ) -> BoxResult<Receipt> {
        let _lock = self.lock()?;
        let sender = self.wallet(from)?.address;
        let recipient = self.resolve(to)?;
        let mut store = self.open()?;
        let ledger = store.ledger();
        let (chain_id, nonce) = (ledger.chain_id().to_string(), ledger.next_nonce(&sender));
        let (signed, sign_ms) = self.sign_transfer(from, password, recipient, amount, &chain_id, nonce)?;
        let (signature_bytes, wire_bytes, tx_id) = (signed.signature.len(), signed.wire_size(), hex::encode(signed.id()));
        let (block, commit_ms) = timed(|| store.commit(vec![signed], now_ms(), validator));
        let block = block?;
        Ok(Receipt {
            height: block.height,
            block_hash: hex::encode(&block.hash),
            tx_id,
            sign_ms,
            commit_ms,
            signature_bytes,
            wire_bytes,
            block_signature_bytes: block.validator_signature.len(),
        })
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

/// Parse `name=amount` or `address=amount`.
pub fn parse_allocation(s: &str) -> Result<(String, u64), String> {
    let (who, amount) = s.split_once('=').ok_or_else(|| format!("expected NAME=AMOUNT, got '{s}'"))?;
    let amount = amount.parse::<u64>().map_err(|e| format!("bad amount in '{s}': {e}"))?;
    Ok((who.to_string(), amount))
}

/// Create the milestone setup: alice (100) and bob (0), then alice sends bob 10.
/// Wallets use `scheme`; the validator uses `validator_scheme`; all schemes are allowed.
/// One password protects all three demo keys.
pub fn run_demo(node: &Node, scheme: Scheme, validator_scheme: Scheme, password: &str) -> BoxResult<Receipt> {
    if node.is_initialized() {
        return Err(format!("{} already exists; use a fresh --data dir", node.ledger_path().display()).into());
    }
    for name in ["alice", "bob"] {
        if node.wallet(name).is_err() {
            node.create_wallet(name, scheme, password)?;
        }
    }
    node.init("ql-local", &[("alice".into(), 100), ("bob".into(), 0)], &Scheme::ALL, validator_scheme, password)?;
    let validator = node.unlock_validator(password)?;
    node.transfer("alice", password, "bob", 10, &validator)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::TEST_PARAMS;

    const PW: &str = "password123";

    fn node(dir: &Path) -> Node {
        Node::new(dir).with_kdf(TEST_PARAMS)
    }

    fn demo(dir: &Path) -> (Node, Keypair) {
        let n = node(dir);
        run_demo(&n, Scheme::MlDsa44, Scheme::MlDsa44, PW).unwrap();
        let v = n.unlock_validator(PW).unwrap();
        (n, v)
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
        let bal = |n: &str| snap.accounts.iter().find(|a| a.name.as_deref() == Some(n)).unwrap().balance;
        assert_eq!((bal("alice"), bal("bob")), (90, 10));
        assert_eq!(snap.height, 1);
        assert_eq!(snap.blocks[0].prev_hash, snap.genesis_hash);
        assert_eq!(snap.blocks[0].validator_signature_bytes, 2420);
        assert_eq!(snap.allowed_schemes.len(), 2);
        assert_eq!(snap.accounts[0].address.len(), 64, "32-byte addresses");
        assert!(run_demo(&reopened, Scheme::MlDsa44, Scheme::MlDsa44, PW).is_err());
    }

    #[test]
    fn transfer_errors_surface() {
        let dir = tempfile::tempdir().unwrap();
        let (n, v) = demo(dir.path());
        assert!(n.transfer("bob", PW, "alice", 11, &v).unwrap_err().to_string().contains("insufficient"));
        assert!(n.transfer("carol", PW, "alice", 1, &v).is_err());
        assert!(n.transfer("../alice", PW, "bob", 1, &v).is_err());
        n.transfer("bob", PW, "alice", 10, &v).unwrap();
        assert_eq!(n.open().unwrap().ledger().blocks().len(), 2);
    }

    #[test]
    fn wrong_password_cannot_spend() {
        let dir = tempfile::tempdir().unwrap();
        let (n, v) = demo(dir.path());
        let err = n.transfer("alice", "not-the-password", "bob", 1, &v).unwrap_err().to_string();
        assert!(err.contains("wrong password"), "{err}");
        assert!(n.unlock_validator("not-the-password").is_err());
        assert_eq!(n.open().unwrap().ledger().blocks().len(), 1);
    }

    #[test]
    fn validator_key_is_separate_and_required() {
        let dir = tempfile::tempdir().unwrap();
        let (n, _) = demo(dir.path());
        assert!(n.wallets().unwrap().iter().all(|w| w.name != "validator"));
        assert!(n.wallet("validator").is_err());

        // A different validator key cannot extend the chain.
        let impostor = Scheme::MlDsa44.generate().unwrap();
        let err = n.transfer("alice", PW, "bob", 1, &impostor).unwrap_err().to_string();
        assert!(err.contains("not this chain's validator"), "{err}");
    }

    #[test]
    fn lock_is_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let (n, v) = demo(dir.path());
        let held = n.lock().unwrap();
        let err = n.transfer("alice", PW, "bob", 1, &v).unwrap_err().to_string();
        assert!(err.contains("--node"), "{err}");
        drop(held);
        n.transfer("alice", PW, "bob", 1, &v).unwrap();
    }

    #[test]
    fn disallowed_wallet_scheme_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let n = node(dir.path());
        n.create_wallet("a", Scheme::SlhDsaSha2_128s, PW).unwrap();
        n.create_wallet("b", Scheme::MlDsa44, PW).unwrap();
        assert!(n.create_wallet("b", Scheme::MlDsa44, PW).is_err(), "no overwrite");
        n.init("c", &[("a".into(), 10)], &[Scheme::MlDsa44], Scheme::MlDsa44, PW).unwrap();
        let v = n.unlock_validator(PW).unwrap();
        let err = n.transfer("a", PW, "b", 1, &v).unwrap_err().to_string();
        assert!(err.contains("not allowed"), "{err}");
    }
}
