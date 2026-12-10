mod bench;
mod client;
mod keystore;
mod metrics;
mod node;
mod password;
mod phrase;
mod service;
mod views;
mod wallet;
mod web;

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};

use ql_core::Scheme;
use ql_core::supply::UNITS_PER_COIN;
use ql_ledger::{FinalityParams, MempoolLimits, PowParams};
use ql_node::core::CoreConfig;
use ql_node::mining::MinerMode;
use ql_node::net::{NetConfig, fetch_genesis, fetch_snapshot};

use crate::node::{ChainSpec, Node, Receipt, parse_allocation, run_demo};
use zeroize::Zeroizing;

use crate::password::{PASSPHRASE_ENV, WALLET_ENV, read_password, read_secret};
use crate::phrase::{PHRASE_ENV, PHRASE_WORDS, numbered};
use crate::service::{Service, SubmitReceipt};

pub type BoxResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Demo chains start easy so `ql demo` mines its first block in about a
/// second with RandomX in light mode (tens of hashes per second).
const DEMO_INITIAL_DIFFICULTY: u64 = 32;

/// RandomX mode for `ql serve --mine`.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum MineMode {
    /// 256 MiB cache: starts at once, tens of hashes per second per thread
    Light,
    /// 2 GiB dataset built in the background (about 30 s): about 10x faster per thread
    Fast,
}

impl From<MineMode> for MinerMode {
    fn from(m: MineMode) -> Self {
        match m {
            MineMode::Light => MinerMode::Light,
            MineMode::Fast => MinerMode::Fast,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "ql",
    about = "Quiet Ledger: post-quantum proof-of-work coin with checkpoint finality (wallet, node, miner, validator)",
    after_help = "Wallet passwords are prompted for, or read from QL_PASSWORD."
)]
struct Cli {
    /// Directory holding ledger.jsonl and wallets/
    #[arg(long, global = true, default_value = ".ql")]
    data: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Manage local wallets
    Wallet {
        #[command(subcommand)]
        cmd: WalletCmd,
    },
    /// Create a new chain's genesis
    Init {
        #[arg(long, default_value = "ql-local")]
        chain_id: String,
        /// Coins that exist before mining: NAME=AMOUNT or ADDRESS=AMOUNT, repeatable.
        /// Leave out for a fair launch where every coin is mined.
        #[arg(long = "alloc", value_parser = parse_allocation)]
        allocs: Vec<(String, u64)>,
        /// Genesis validator: NAME=AMOUNT of voting stake, repeatable. Taken out of
        /// that wallet's --alloc if it has one, otherwise allocated in addition.
        /// Locked and slashable for this protocol version.
        #[arg(long = "validator", value_parser = parse_allocation)]
        validators: Vec<(String, u64)>,
        /// Blocks between finality checkpoints
        #[arg(long, default_value_t = FinalityParams::MAINNET.checkpoint_interval)]
        checkpoint_interval: u64,
        /// Signature schemes transfers may use (repeatable). Default: all.
        #[arg(long = "allow")]
        allow: Vec<Scheme>,
        /// Target seconds between blocks
        #[arg(long, default_value_t = PowParams::MAINNET.target_block_secs)]
        block_secs: u64,
        /// Difficulty of the first block (later blocks adjust automatically)
        #[arg(long, default_value_t = PowParams::MAINNET.initial_difficulty)]
        initial_difficulty: u64,
    },
    /// Sign a transfer. With --node, submit it to a running node's mempool;
    /// otherwise mine it into the next block right here.
    Transfer {
        #[arg(long)]
        from: String,
        /// Wallet name or hex address
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u64,
        /// Fee in base units, paid to the miner [default: with --node, the
        /// node's suggested fee; otherwise the standard minimum relay fee]
        #[arg(long)]
        fee: Option<u64>,
        /// URL of a running node's web API, e.g. http://127.0.0.1:8787
        #[arg(long)]
        node: Option<String>,
        /// Without --node: who receives the block reward [default: the sender]
        #[arg(long)]
        miner: Option<String>,
    },
    /// Create this node's ledger from a peer's genesis, accepted only if it
    /// matches the genesis hash you got from a trusted source
    Join {
        #[arg(long)]
        peer: String,
        #[arg(long)]
        genesis_hash: String,
        /// Start from the peer's snapshot at its latest finalized checkpoint
        /// instead of replaying every block (verified: header chain, validator
        /// certificate, and the checkpoint's state root). The node keeps no
        /// history below that checkpoint.
        #[arg(long)]
        fast: bool,
    },
    /// Replay the whole ledger from genesis and check it matches the snapshot
    Verify,
    /// Print the chain id and genesis hash to share with people joining
    Genesis,
    /// Show balances (replays the ledger from genesis)
    Balances,
    /// Print every main-chain block
    Chain,
    /// Compare SLH-DSA-SHA2-128s and ML-DSA-44
    Bench {
        #[arg(long, default_value_t = 10)]
        iterations: u32,
    },
    /// Run the first milestone: alice=100, bob=0, alice sends bob 10, mined into
    /// block 1. Uses 5-minute blocks with an easy starting difficulty.
    Demo {
        #[arg(long, default_value = "slh")]
        scheme: Scheme,
        /// Target seconds between blocks (use a small value to watch finality quickly)
        #[arg(long, default_value_t = PowParams::MAINNET.target_block_secs)]
        block_secs: u64,
    },
    /// Genesis validator tools
    Validator {
        #[command(subcommand)]
        cmd: ValidatorCmd,
    },
    /// Run a node: mempool, gRPC peer sync and gossip over post-quantum TLS,
    /// the local web UI, and optionally a miner
    Serve {
        /// Web UI and wallet API port (always bound to 127.0.0.1)
        #[arg(long, default_value_t = 8787)]
        port: u16,
        /// gRPC port for other nodes
        #[arg(long, default_value_t = 9787)]
        p2p_port: u16,
        /// Interface for the gRPC server; use 0.0.0.0 to accept peers from other machines
        #[arg(long, default_value = "127.0.0.1")]
        p2p_bind: String,
        /// URL peers use to reach this node [default: https://127.0.0.1:<p2p-port>]
        #[arg(long)]
        public_addr: Option<String>,
        /// Peer to connect to and keep connected (repeatable), e.g. https://10.0.0.5:9787,
        /// optionally pinned to a node id: https://10.0.0.5:9787#<node-id>
        #[arg(long = "peer")]
        peers: Vec<String>,
        /// Mine, paying rewards to this wallet name or address
        #[arg(long)]
        mine: Option<String>,
        /// CPU threads for mining
        #[arg(long, default_value_t = 1)]
        mine_threads: usize,
        /// RandomX mode for mining
        #[arg(long, value_enum, default_value = "light")]
        mine_mode: MineMode,
        /// Vote on finality checkpoints with this genesis validator wallet
        /// (run `ql validator init-journal` first)
        #[arg(long)]
        stake: Option<String>,
        /// Lowest fee per byte this node admits to its mempool and relays
        #[arg(long, default_value_t = MempoolLimits::DEFAULT.min_fee_per_byte)]
        min_fee_per_byte: u64,
    },
}

#[derive(Subcommand)]
enum ValidatorCmd {
    /// Create the vote journal a validator needs before its first vote. Keep
    /// it with the key, and never run the same key on two nodes.
    InitJournal {
        #[arg(long)]
        wallet: String,
    },
}

#[derive(Subcommand)]
enum WalletCmd {
    /// Create a wallet with a new 24-word seed phrase (shown once).
    New {
        name: String,
        #[arg(long, default_value = "slh")]
        scheme: Scheme,
        /// Also protect the phrase with a passphrase (QL_PASSPHRASE or a prompt).
        /// Restoring then needs both; a forgotten passphrase loses the coins.
        #[arg(long)]
        passphrase: bool,
    },
    /// Rebuild a wallet from its seed phrase (read from QL_PHRASE or a hidden prompt).
    Restore {
        name: String,
        #[arg(long, default_value = "slh")]
        scheme: Scheme,
        /// Account index under the phrase (0 for the wallet `new` created).
        #[arg(long, default_value_t = 0)]
        account: u32,
        #[arg(long)]
        passphrase: bool,
    },
    /// Another account from an existing wallet's phrase, same password.
    Derive {
        name: String,
        #[arg(long)]
        from: String,
        /// Defaults to the source wallet's scheme.
        #[arg(long)]
        scheme: Option<Scheme>,
        /// Defaults to the next index no local wallet of this phrase uses.
        #[arg(long)]
        account: Option<u32>,
    },
    /// Show a wallet's seed phrase.
    Phrase { name: String },
    List,
}

/// Read the optional passphrase for `new`/`restore`.
fn read_passphrase(wanted: bool, confirm: bool) -> BoxResult<Zeroizing<String>> {
    if !wanted {
        return Ok(Zeroizing::new(String::new()));
    }
    let p = read_secret(PASSPHRASE_ENV, "Seed phrase passphrase", confirm)?;
    if p.is_empty() {
        return Err("empty passphrase; leave out --passphrase instead".into());
    }
    Ok(p)
}

fn print_phrase(name: &str, words: &str, passphrase: bool) {
    println!("\nSeed phrase - write these {PHRASE_WORDS} words down in order and keep them offline.");
    println!("Anyone with them controls the coins; without them a lost wallet file cannot be recovered.");
    if passphrase {
        println!("Restoring also needs the passphrase you chose.");
    }
    println!("\n{}", *numbered(words));
    println!("Show them again with `ql wallet phrase {name}`.");
}

/// Base units as a decimal coin amount, e.g. 10013580322 -> "100.13580322".
fn coins(units: u64) -> String {
    format!("{}.{:08}", units / UNITS_PER_COIN, units % UNITS_PER_COIN)
}

fn print_receipt(r: &Receipt) {
    println!(
        "mined block #{} ({}...) at difficulty {} in {:.0} ms, reward {} coins\n  tx {}... fee {} units\n  signature {} B, signed transfer {} B, signed in {:.1} ms",
        r.height,
        &r.block_id[..16],
        r.difficulty,
        r.mine_ms,
        coins(r.reward),
        &r.tx_id[..16],
        r.fee,
        r.signature_bytes,
        r.wire_bytes,
        r.sign_ms
    );
}

fn print_submit(r: &SubmitReceipt) {
    println!(
        "submitted to mempool: tx {}... (tx #{}), fee {} units, signature {} B, signed transfer {} B; {} pending",
        &r.tx_id[..16],
        r.nonce,
        r.fee,
        r.signature_bytes,
        r.wire_bytes,
        r.pending
    );
}

fn print_balances(node: &Node) -> BoxResult<()> {
    let snap = node.snapshot()?;
    println!(
        "chain {}  height {}  difficulty {}  issued {} coins",
        snap.chain_id,
        snap.height,
        snap.difficulty,
        coins(snap.generated)
    );
    println!("  allowed schemes: {}", snap.allowed_schemes.join(", "));
    for a in snap.accounts {
        let immature = if a.immature > 0 { format!("  (+{} maturing)", coins(a.immature)) } else { String::new() };
        println!(
            "  {:<10} {}  balance {:>6}  next tx #{}{immature}",
            a.name.as_deref().unwrap_or("-"),
            a.address,
            a.balance,
            a.next_nonce
        );
    }
    Ok(())
}

fn run(cli: Cli) -> BoxResult<()> {
    let node = Node::new(&cli.data);
    match cli.cmd {
        Cmd::Wallet { cmd: WalletCmd::New { name, scheme, passphrase } } => {
            let pw = read_password(WALLET_ENV, &format!("New password for '{name}'"), true)?;
            let pp = read_passphrase(passphrase, true)?;
            let (w, words) = node.create_wallet(&name, scheme, &pw, &pp)?;
            println!("created wallet '{}' ({}) address {}", w.name, w.scheme.name(), w.address);
            print_phrase(&w.name, &words, passphrase);
        }
        Cmd::Wallet { cmd: WalletCmd::Restore { name, scheme, account, passphrase } } => {
            let words = read_secret(PHRASE_ENV, &format!("Seed phrase ({PHRASE_WORDS} words)"), false)?;
            let pp = read_passphrase(passphrase, false)?;
            let pw = read_password(WALLET_ENV, &format!("New password for '{name}'"), true)?;
            let w = node.restore_wallet(&name, &words, &pp, scheme, account, &pw)?;
            println!("restored wallet '{}' ({}, account {account}) address {}", w.name, w.scheme.name(), w.address);
        }
        Cmd::Wallet { cmd: WalletCmd::Derive { name, from, scheme, account } } => {
            let pw = read_password(WALLET_ENV, &format!("Password for '{from}'"), false)?;
            let w = node.derive_wallet(&name, &from, &pw, scheme, account)?;
            let acct = w.account.unwrap_or_default();
            println!("created wallet '{}' ({}, account {acct} of the phrase behind '{from}') address {}", w.name, w.scheme.name(), w.address);
        }
        Cmd::Wallet { cmd: WalletCmd::Phrase { name } } => {
            let pw = read_password(WALLET_ENV, &format!("Password for '{name}'"), false)?;
            let words = node.wallet_phrase(&name, &pw)?;
            print!("{}", *numbered(&words));
        }
        Cmd::Wallet { cmd: WalletCmd::List } => {
            for w in node.wallets()? {
                let backup = match (&w.phrase_id, w.account) {
                    (Some(id), Some(a)) => format!("phrase {id} account {a}"),
                    _ => "no phrase".to_string(),
                };
                println!("{:<10} {:<18} {} {backup}", w.name, w.scheme.name(), w.address);
            }
        }
        Cmd::Init { chain_id, allocs, validators, checkpoint_interval, allow, block_secs, initial_difficulty } => {
            let allow = if allow.is_empty() { Scheme::ALL.to_vec() } else { allow };
            let store = node.init(&ChainSpec {
                chain_id: &chain_id,
                allocations: &allocs,
                validators: &validators,
                allowed_schemes: &allow,
                pow: PowParams { target_block_secs: block_secs, initial_difficulty },
                finality: FinalityParams { checkpoint_interval },
            })?;
            println!("created {} with genesis hash {}", store.path().display(), hex::encode(store.ledger().genesis().hash()));
        }
        Cmd::Transfer { from, to, amount, fee, node: Some(url), .. } => {
            let pw = read_password(WALLET_ENV, &format!("Password for '{from}'"), false)?;
            print_submit(&client::submit_transfer(&node, &url, &from, &pw, &to, amount, fee)?);
        }
        Cmd::Transfer { from, to, amount, fee, node: None, miner } => {
            // Fail fast if a node is running, before asking for a password.
            drop(node.lock()?);
            let pw = read_password(WALLET_ENV, &format!("Password for '{from}'"), false)?;
            print_receipt(&node.transfer(&from, &pw, &to, amount, fee, miner.as_deref())?);
        }
        Cmd::Balances => print_balances(&node)?,
        Cmd::Chain => println!("{}", serde_json::to_string_pretty(&node.snapshot()?.blocks)?),
        Cmd::Bench { iterations } => bench::print_table(&bench::bench_all(iterations)?),
        Cmd::Demo { scheme, block_secs } => {
            let pw = read_password(WALLET_ENV, "New password for demo wallets", true)?;
            let pow = PowParams { target_block_secs: block_secs, initial_difficulty: DEMO_INITIAL_DIFFICULTY };
            print_receipt(&run_demo(&node, scheme, &pw, pow)?);
            print_balances(&node)?;
            println!("alice is the genesis validator; next: ql validator init-journal --wallet alice");
        }
        Cmd::Validator { cmd: ValidatorCmd::InitJournal { wallet } } => {
            let path = node.init_journal(&wallet)?;
            println!("vote journal created at {}
keep it with the key; start voting with: ql serve --stake {wallet}", path.display());
        }
        Cmd::Serve { port, p2p_port, p2p_bind, public_addr, peers, mine, mine_threads, mine_mode, stake, min_fee_per_byte } => {
            let miner = mine.map(|who| node.resolve(&who)).transpose()?;
            let validator = match &stake {
                Some(w) => {
                    let pw = read_password(WALLET_ENV, &format!("Password for validator '{w}'"), false)?;
                    Some(node.open_validator(w, &pw)?)
                }
                None => None,
            };
            let public = public_addr.unwrap_or_else(|| format!("https://127.0.0.1:{p2p_port}"));
            let identity = Arc::new(node.node_identity()?);
            let limits = MempoolLimits { min_fee_per_byte, ..MempoolLimits::DEFAULT };
            let core_config = CoreConfig { limits, ..CoreConfig::DEFAULT };
            let svc = Service::start(node, core_config, NetConfig::new(public, identity))?;
            if let Some(to) = miner {
                svc.start_mining(to, mine_threads, mine_mode.into());
            }
            if let Some((key, journal)) = validator {
                svc.start_staking(key, journal);
            }
            tokio::runtime::Runtime::new()?.block_on(run_node(svc, port, &p2p_bind, p2p_port, &peers))?;
        }
        Cmd::Verify => println!("{}", node.verify()?),
        Cmd::Join { peer, genesis_hash, fast } => {
            let expected = hex::decode(genesis_hash.trim()).map_err(|e| format!("bad genesis hash: {e}"))?;
            let identity = node.node_identity()?;
            let rt = tokio::runtime::Runtime::new()?;
            let genesis = rt.block_on(fetch_genesis(&peer, &expected, &identity))?;
            let store = if fast {
                let (snap, finals) = rt.block_on(fetch_snapshot(&peer, &identity))?;
                let store = node.init_from_snapshot(genesis, finals, snap)?;
                println!("verified the peer's snapshot at finalized block #{}", store.ledger().boundary().height);
                store
            } else {
                node.init_from_genesis(genesis)?
            };
            println!(
                "joined chain '{}' (genesis {}...)\nnow run: ql --data {} serve --peer {peer}",
                store.ledger().chain_id(),
                &genesis_hash.trim()[..16.min(genesis_hash.trim().len())],
                node.data_dir().display()
            );
        }
        Cmd::Genesis => {
            let store = node.open()?;
            println!("chain id:     {}", store.ledger().chain_id());
            println!("genesis hash: {}", hex::encode(store.ledger().genesis().hash()));
        }
    }
    Ok(())
}

async fn run_node(svc: Arc<Service>, port: u16, bind: &str, p2p_port: u16, peers: &[String]) -> BoxResult<()> {
    let listener = tokio::net::TcpListener::bind((bind, p2p_port))
        .await
        .map_err(|e| format!("cannot bind gRPC on {bind}:{p2p_port}: {e}"))?;
    let core = svc.core();
    println!(
        "node on chain '{}' at height {}; gRPC over post-quantum TLS on {bind}:{p2p_port}\n  advertised as {}#{}",
        core.genesis().chain_id,
        core.tip().height,
        svc.net().listen_addr(),
        svc.net().node_id()
    );
    svc.net().add_bootstrap(peers);
    let net = svc.net().clone();
    tokio::spawn(async move {
        if let Err(e) = net.run(listener).await {
            eprintln!("{e}");
        }
    });
    tokio::spawn(core.clone().run_mempool_saver(MEMPOOL_SAVE_EVERY));
    let core = core.clone();
    tokio::select! {
        r = web::serve(svc, port) => r,
        _ = tokio::signal::ctrl_c() => {
            match core.save_mempool() {
                Ok(_) => println!("saved {} pending transfers; stopping", core.with_state(|_, m| m.len())),
                Err(e) => eprintln!("cannot save the mempool: {e}"),
            }
            Ok(())
        }
    }
}

/// How often a running node saves its mempool while it changes.
const MEMPOOL_SAVE_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

fn main() {
    if let Err(e) = run(Cli::parse()) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coin_formatting() {
        assert_eq!(coins(10_013_580_322), "100.13580322");
        assert_eq!(coins(150_000_000), "1.50000000");
        assert_eq!(coins(0), "0.00000000");
    }
}
