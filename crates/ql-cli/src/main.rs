mod bench;
mod client;
mod keystore;
mod metrics;
mod node;
mod password;
mod service;
mod views;
mod wallet;
mod web;

use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};

use ql_core::Scheme;

use crate::node::{Node, Receipt, parse_allocation, run_demo};
use crate::password::{VALIDATOR_ENV, WALLET_ENV, read_password};
use ql_node::core::{CoreConfig, Role};
use ql_node::net::{NetConfig, fetch_genesis};

use crate::service::{Service, SubmitReceipt};

pub type BoxResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Parser)]
#[command(
    name = "ql",
    about = "Quiet Ledger: post-quantum wallet and single-validator ledger",
    after_help = "Passwords are prompted for, or read from QL_PASSWORD (wallets) and QL_VALIDATOR_PASSWORD (validator key)."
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
    /// Create the genesis: ql init --alloc alice=100 --alloc bob=0
    Init {
        #[arg(long, default_value = "ql-local")]
        chain_id: String,
        /// NAME=AMOUNT or ADDRESS=AMOUNT, repeatable
        #[arg(long = "alloc", value_parser = parse_allocation)]
        allocs: Vec<(String, u64)>,
        /// Signature schemes transfers may use (repeatable). Default: all.
        #[arg(long = "allow")]
        allow: Vec<Scheme>,
        /// Scheme for the validator key, created on first init
        #[arg(long, default_value = "ml")]
        validator_scheme: Scheme,
    },
    /// Sign a transfer. With --node, submit it to a running node's mempool;
    /// otherwise commit it directly as a one-transfer block.
    Transfer {
        #[arg(long)]
        from: String,
        /// Wallet name or hex address
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u64,
        /// URL of a running node, e.g. http://127.0.0.1:8787
        #[arg(long)]
        node: Option<String>,
    },
    /// Create this node's ledger from a peer's genesis, accepted only if it
    /// matches the genesis hash you got from a trusted source
    Join {
        #[arg(long)]
        peer: String,
        #[arg(long)]
        genesis_hash: String,
    },
    /// Print the chain id and genesis hash to share with people joining
    Genesis,
    /// Show balances (replays the ledger from genesis)
    Balances,
    /// Print every block
    Chain,
    /// Compare SLH-DSA-SHA2-128s and ML-DSA-44
    Bench {
        #[arg(long, default_value_t = 10)]
        iterations: u32,
    },
    /// Run the first milestone: alice=100, bob=0, alice sends bob 10.
    /// One password protects alice, bob and the validator key.
    Demo {
        #[arg(long, default_value = "slh")]
        scheme: Scheme,
        #[arg(long, default_value = "ml")]
        validator_scheme: Scheme,
    },
    /// Run the node: mempool, block producer (validator only), gRPC peer
    /// sync and gossip, and the local web UI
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
        /// Run as a full node even if a validator key is present
        #[arg(long)]
        full: bool,
        /// Seconds between blocks (a block is only made when transfers are pending)
        #[arg(long, default_value_t = 5)]
        block_interval: u64,
        /// Most transfers per block
        #[arg(long, default_value_t = 256)]
        max_block_transfers: usize,
    },
}

#[derive(Subcommand)]
enum WalletCmd {
    New {
        name: String,
        #[arg(long, default_value = "slh")]
        scheme: Scheme,
    },
    List,
}

fn print_receipt(r: &Receipt) {
    println!(
        "committed block #{} ({}...)\n  tx {}...\n  signature {} B, signed transfer {} B, signed in {:.1} ms\n  validator signed + committed in {:.1} ms (block signature {} B)",
        r.height, &r.block_hash[..16], &r.tx_id[..16], r.signature_bytes, r.wire_bytes, r.sign_ms, r.commit_ms,
        r.block_signature_bytes
    );
}

fn print_submit(r: &SubmitReceipt) {
    println!(
        "submitted to mempool: tx {}... (tx #{}), signature {} B, signed transfer {} B; {} pending",
        &r.tx_id[..16], r.nonce, r.signature_bytes, r.wire_bytes, r.pending
    );
}

fn print_balances(node: &Node) -> BoxResult<()> {
    let snap = node.snapshot()?;
    println!("chain {}  height {}  supply {}", snap.chain_id, snap.height, snap.total_supply);
    println!("  validator {} {}...", snap.validator_scheme, &snap.validator_public_key[..snap.validator_public_key.len().min(16)]);
    println!("  allowed schemes: {}", snap.allowed_schemes.join(", "));
    for a in snap.accounts {
        println!(
            "  {:<10} {}  balance {:>6}  next tx #{}",
            a.name.as_deref().unwrap_or("-"), a.address, a.balance, a.next_nonce
        );
    }
    Ok(())
}

fn run(cli: Cli) -> BoxResult<()> {
    let node = Node::new(&cli.data);
    match cli.cmd {
        Cmd::Wallet { cmd: WalletCmd::New { name, scheme } } => {
            let pw = read_password(WALLET_ENV, &format!("New password for '{name}'"), true)?;
            let w = node.create_wallet(&name, scheme, &pw)?;
            println!("created wallet '{}' ({}) address {}", w.name, w.scheme.name(), w.address);
        }
        Cmd::Wallet { cmd: WalletCmd::List } => {
            for w in node.wallets()? {
                println!("{:<10} {:<18} {}", w.name, w.scheme.name(), w.address);
            }
        }
        Cmd::Init { chain_id, allocs, allow, validator_scheme } => {
            let allow = if allow.is_empty() { Scheme::ALL.to_vec() } else { allow };
            let prompt = if node.has_validator() { "Validator password" } else { "New validator password" };
            let vpw = read_password(VALIDATOR_ENV, prompt, !node.has_validator())?;
            let store = node.init(&chain_id, &allocs, &allow, validator_scheme, &vpw)?;
            println!("created {} with genesis hash {}", store.path().display(), hex::encode(store.ledger().genesis().hash()));
        }
        Cmd::Transfer { from, to, amount, node: Some(url) } => {
            let pw = read_password(WALLET_ENV, &format!("Password for '{from}'"), false)?;
            print_submit(&client::submit_transfer(&node, &url, &from, &pw, &to, amount)?);
        }
        Cmd::Transfer { from, to, amount, node: None } => {
            // Fail fast if a node is running, before asking for passwords.
            drop(node.lock()?);
            let pw = read_password(WALLET_ENV, &format!("Password for '{from}'"), false)?;
            let validator = node.unlock_validator(&read_password(VALIDATOR_ENV, "Validator password", false)?)?;
            print_receipt(&node.transfer(&from, &pw, &to, amount, &validator)?);
        }
        Cmd::Balances => print_balances(&node)?,
        Cmd::Chain => println!("{}", serde_json::to_string_pretty(&node.snapshot()?.blocks)?),
        Cmd::Bench { iterations } => bench::print_table(&bench::bench_all(iterations)?),
        Cmd::Demo { scheme, validator_scheme } => {
            let pw = read_password(WALLET_ENV, "New password for demo wallets and validator", true)?;
            print_receipt(&run_demo(&node, scheme, validator_scheme, &pw)?);
            print_balances(&node)?;
        }
        Cmd::Serve { port, p2p_port, p2p_bind, public_addr, peers, full, block_interval, max_block_transfers } => {
            let role = if !full && node.has_validator() {
                // The validator key stays unlocked in memory while the node runs.
                Role::Validator(node.unlock_validator(&read_password(VALIDATOR_ENV, "Validator password", false)?)?)
            } else {
                Role::Full
            };
            let core_config = CoreConfig {
                block_interval: Duration::from_secs(block_interval.max(1)),
                max_block_transfers: max_block_transfers.max(1),
                ..CoreConfig::DEFAULT
            };
            let public = public_addr.unwrap_or_else(|| format!("https://127.0.0.1:{p2p_port}"));
            let identity = std::sync::Arc::new(node.node_identity()?);
            let svc = Service::start(node, role, core_config, NetConfig::new(public, identity))?;
            tokio::runtime::Runtime::new()?.block_on(run_node(svc, port, &p2p_bind, p2p_port, &peers))?;
        }
        Cmd::Join { peer, genesis_hash } => {
            let expected = hex::decode(genesis_hash.trim()).map_err(|e| format!("bad genesis hash: {e}"))?;
            let identity = node.node_identity()?;
            let genesis = tokio::runtime::Runtime::new()?.block_on(fetch_genesis(&peer, &expected, &identity))?;
            let store = node.init_from_genesis(genesis)?;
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

async fn run_node(svc: std::sync::Arc<Service>, port: u16, bind: &str, p2p_port: u16, peers: &[String]) -> BoxResult<()> {
    let listener = tokio::net::TcpListener::bind((bind, p2p_port))
        .await
        .map_err(|e| format!("cannot bind gRPC on {bind}:{p2p_port}: {e}"))?;
    let core = svc.core();
    println!(
        "{} node, chain '{}' height {}; gRPC over post-quantum TLS on {bind}:{p2p_port}\n  advertised as {}#{}",
        if core.is_validator() { "validator" } else { "full" },
        core.genesis().chain_id,
        core.tip().0,
        svc.net().listen_addr(),
        svc.net().node_id()
    );
    svc.net().add_bootstrap(peers);
    tokio::spawn(core.clone().run_producer());
    let net = svc.net().clone();
    tokio::spawn(async move {
        if let Err(e) = net.run(listener).await {
            eprintln!("{e}");
        }
    });
    web::serve(svc, port).await
}

fn main() {
    if let Err(e) = run(Cli::parse()) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
