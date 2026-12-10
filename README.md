# Quiet Ledger (QL)

> Quantim Gold a safe place to store wealth

Quiet Ledger is a Rust research project exploring whether a native cryptocurrency can combine post-quantum spend authorization, independently operated nodes, and private payments. The coin ticker is open.

## Coin supply

Issuance follows Monero's design: a smooth emission curve toward **21,000,000 coins**, then a small permanent **tail reward** so miners are always paid and the chain stays secure when the curve runs out. [Monero emission](https://www.getmonero.org/resources/moneropedia/tail-emission.html)

- Each block pays `remaining × block_minutes >> 20`, where `remaining` is 21,000,000 coins minus everything issued so far. With 5-minute blocks the first reward is about 100 coins, half the curve is mined after about 1.4 years, and about 98.5% after about 8.4 years. That is Monero's curve over calendar time.
- When that falls below the tail reward (0.3 coins per minute, so 1.5 coins per 5-minute block), every block pays the tail reward forever: about 158,000 coins a year, roughly 0.76% inflation at first and shrinking every year after.
- Genesis allocations may not exceed 21,000,000 coins. A fair launch has none.
- Supply rules limit coin creation; the coin's price and purchasing power can still fluctuate.

## First milestone

Build a local command-line wallet and ledger. Start with two wallets and genesis balances of 100 and 0 test units. After a signed transfer of 10 units, the balances should be 90 and 10, including after a restart and replay from genesis.

- Use an existing implementation of `SLH-DSA-SHA2-128s` for signatures and SHA-512 to link ledger entries.
- Sign a deterministic encoding of the chain ID, sender, recipient, integer amount, and sender transaction number. Reject modified transfers, wrong-chain transfers, replays, and spending beyond the available balance.
- Keep the private signing key in the wallet. Record public keys and signed transfers on the ledger so nodes can verify them.
- Start with a transparent ledger to measure signed transfer size, signing time, and verification throughput. Compare `ML-DSA-44` as a lattice-based post-quantum benchmark.

[NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) · [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

## Public testnet

Publish node software, a shared genesis file, and bootstrap peer addresses. Anyone should be able to run a full node that downloads, verifies, and relays blocks, and anyone can mine. Later, add a proof-of-stake finality layer: stakers sign hourly checkpoints with post-quantum signatures, and mining can never reverse a finalized checkpoint.

Give testers free test coins through a faucet. Measure time to appear as pending, 95th-percentile time to finality, bandwidth, and storage growth under a starting load of 5 transfers per second. Check whether a full node on modest hardware can sync from genesis while payments continue. If signature size dominates, test batching payouts from one sender into a single signed transaction.

## Payment privacy research

Use Monero as a reference for the privacy goal of hiding sender, recipient, and amount by default while allowing nodes to verify transfers. Start by exploring fixed-denomination payments with recipient discovery and a proof that lets nodes reject double spends without exposing which coin was spent. Fixed denominations expose the amount. Evaluate confidential amounts and the post-quantum assumptions of the privacy protocol separately. Benchmark proof size, wallet scanning time, and verification throughput. [Monero privacy documentation](https://www.getmonero.org/get-started/faq/)

## Optional exchange integration

A future swap API could quote a trade, detect a confirmed deposit on a supported chain, pay out coins from a funded wallet, and report status. The payout must be safe to retry without sending twice. A wallet or command-line client can use the API. The first exchange experiment would use testnet funds on both chains.

## Running the first milestone

```sh
cargo build --release
./target/release/ql demo --block-secs 10 # alice=100 (+50 locked validator stake), bob=0, alice sends bob 10
./target/release/ql validator init-journal --wallet alice   # once, before alice's first vote
./target/release/ql balances             # replays .ql/ledger.jsonl from genesis: 90 / 10
./target/release/ql bench --iterations 10
./target/release/ql serve --mine alice --stake alice   # node + RandomX miner + validator + web UI at http://127.0.0.1:8787
./target/release/ql transfer --from alice --to bob --amount 5 --node http://127.0.0.1:8787   # once alice's first reward matures (60 blocks)
cargo test                               # all unit and integration tests
```

`ql serve` runs a node: the ledger, the mempool, peer sync, and the web UI. With `--mine <wallet>` (and `--mine-threads N`) it also mines, paying block rewards and fees to that wallet. See "Fees and the mempool" below.

`ql transfer --node URL` signs with the local wallet and submits the signed transfer to `/api/submit`, so the node never sees the wallet password or key. It pays the node's suggested fee unless `--fee <units>` is given. Without `--node`, `ql transfer` mines its one-transfer block right there (reward and fee to the sender, or `--miner`). That is refused while a node holds the data directory's lock (`node.lock`).

The demo's balances are test units (100 and 0), far below a relay fee (about 3,800 units for an ML-DSA transfer and 7,900 for SLH-DSA at the default 1 unit per byte). The demo's own transfer is mined locally with no fee, so the milestone's 90 / 10 still holds. To send through a running node, use a wallet holding mined coins, or run a local node with `--min-fee-per-byte 0`.

Other commands: `ql wallet new|restore|derive|phrase|list` (see "Wallet backup" below), `ql init --chain-id <id> [--alloc alice=100] [--validator alice=30] [--checkpoint-interval 12] [--allow slh --allow ml] [--block-secs 300] [--initial-difficulty N]`, `ql chain`, `ql verify` (replays the whole ledger from genesis and checks it matches the snapshot). Use `--data <dir>` to pick a data directory (default `.ql`).

## Consensus: proof of work

Defaults follow Monero where they fit; the differences are noted.

| Rule | QL | Notes |
|---|---|---|
| Mining hash | RandomX over the block header | Monero's algorithm, through the reference C++ library (`randomx-rs`). CPU-oriented: each hash runs a random program that reads a 2 GiB dataset, so ASICs and GPUs gain little. |
| RandomX key | Id of the block at `seed_height(h)`: changes every 2048 blocks, 64 blocks after the seed block | Same schedule as Monero (`rx_seedheight`); genesis keys the first 2,112 blocks. The key is the first 32 bytes of the seed block's SHA-512 id. |
| Block time | 5 minutes | Monero uses 2. |
| Difficulty | LWMA over the last 60 blocks, retargeted every block | Monero uses a 720-block trimmed window; LWMA was written for Monero-derived coins because that window swings badly on small chains. A single step can raise difficulty at most 10x, and solve times are clamped to 6x the target. |
| Fork choice | Must contain the finalized checkpoint; then the highest justified checkpoint; then most cumulative difficulty | Ties keep the first-seen branch. See "Checkpoint finality" below. |
| Reorganization | Undo back to the common ancestor, apply the new branch | If the new branch fails validation it is marked invalid and the old chain is restored. Transfers from undone blocks go back to the mempool. |
| Timestamps | After the median of the last 60 blocks; at most 30 minutes ahead of the node's clock | Monero: 60 blocks, 2 hours. |
| Miner reward | Credited 60 blocks after the block | Monero: 60. |
| Final | On or below the finalized checkpoint | Validators finalize a checkpoint every 12 blocks when they and the miners keep up; usually two intervals plus inclusion (2 hours or more). |
| Block size | Up to 256 transfers | A dynamic size and fee market like Monero's comes later. |

Block ids are SHA-512 of the header, like every other ledger hash; the proof of work is RandomX of the same header bytes, keyed by the seed block on the block's own branch. Nodes verify in RandomX light mode (256 MiB cache, one cache per key, shared by all threads), at tens of hashes per second per core, so replaying a long chain from genesis is now CPU-bound. Each block's RandomX hash is computed once on arrival and kept, so the UI does not recompute it.

Mining (`ql serve --mine <wallet> --mine-threads N --mine-mode light|fast`):

- `light` (default): 256 MiB, starts at once, about 50 hashes/s per thread on an Apple M-series core.
- `fast`: a background thread builds the 2 GiB dataset (about 30 s, one thread); workers mine in light mode until it is ready, then switch (about 500 hashes/s per thread). When the key changes, the old dataset is released before the next is built.

Building needs `cmake` and a C++ compiler (`brew install cmake` on macOS). The web UI's "Proof of work: RandomX" panel shows the pipeline (seed block, cache, dataset, VM, target), the key epoch, a per-second "hash lottery" chart (best hash vs target), and hashes per second. The ledger keeps every valid block (side branches included) in the append-only file, so replay reproduces the same tree and main chain.

Layout:

- `crates/ql-core`: signature schemes (SLH-DSA-SHA2-128s, ML-DSA-44), addresses, the deterministic transfer encoding, SHA-512 helpers, and the emission schedule.
- `crates/ql-ledger`: genesis, proof-of-work blocks and rules (`pow.rs`), the block tree with most-work fork choice and undo for reorganizations, the mempool, and an append-only JSON-lines store that replays and re-verifies everything on open.
- `crates/ql-node`: running-node core (ledger, mempool, block submission), the CPU miner, and the gRPC peer protocol for sync and gossip over post-quantum TLS.
- `crates/ql-cli`: the `ql` binary: wallets, node commands, benchmark, and the local web UI.

Wallet files in `.ql/wallets/` store the private key seed encrypted: Argon2id (64 MiB, 3 passes) derives a 256-bit key from the password, and XChaCha20-Poly1305 encrypts the seed, with the wallet's name, scheme, address and public key authenticated alongside it. Files are created with mode 0600. Passwords are prompted for, or read from `QL_PASSWORD` for scripts. The web UI asks for the sender's wallet password on each transfer. Mining needs no key: rewards go to an address. The server binds to 127.0.0.1 only and refuses cross-origin POSTs.

Addresses are the first 32 bytes of SHA-512 over the scheme tag and public key, which keeps 128-bit security against quantum preimage search.

## Checkpoint finality

RandomX keeps mining blocks. Validators fixed at genesis sign votes on checkpoints with their post-quantum wallet keys (ML-DSA-44 recommended: 2.4 KB signatures against 7.8 KB for SLH-DSA). Once a checkpoint is finalized, the node rejects any branch that would replace it, however much work that branch has. The design is Casper FFG ([Buterin and Griffith](https://arxiv.org/abs/1710.09437)) over proof of work.

- **Checkpoints:** genesis, then every block whose height is a multiple of the genesis `checkpoint_interval` (12, about an hour).
- **Validators:** genesis allocations with a `voting` part (`ql init --validator NAME=AMOUNT`). The voting part is locked for this protocol version and slashable; the rest is spendable. At most 256 validators. Bond and unbond transactions are reserved for validator rotation in a later version and are refused for now.
- **Votes:** a validator signs `(genesis id, validator, source checkpoint, target checkpoint)`. Votes travel by gossip and are mined into blocks (at most 64 votes and 16 slashing evidence items per block, committed in the header), so replay, sync and reorganizations handle them like transfers.
- **Justified and finalized:** a link from a justified source backed by at least two thirds of the genesis voting weight (`3 x weight >= 2 x total`) justifies its target. If the target is the source's immediate successor, the source is also finalized. Example: a quorum on genesis -> 12 justifies 12; a quorum on 12 -> 24 then finalizes 12 and justifies 24.
- **Slashing:** two signed votes by one validator with the same target height (double vote), or where one's heights strictly enclose the other's (surround vote), are evidence. Nodes turn conflicting votes they see into evidence automatically. A block including evidence takes the validator's locked stake: one eighth goes to the miner at normal reward maturity, the rest is burned. New votes from that validator stop counting on that branch; anything it already helped justify or finalize stays. The quorum denominator stays the genesis total, so enough slashed or offline weight stalls finality while mining continues.
- **Fork choice:** a branch must contain the node's finalized checkpoint. Among those, the branch whose own votes justify the highest checkpoint wins, then the one with the most work. A miner with most of the hashpower therefore cannot switch nodes to a heavier branch that lacks the latest justified checkpoint.
- **Finalized boundary:** each node keeps its highest finalized checkpoint and never lowers it, even after a reorganization onto a branch whose own votes finalize less. Replaying `ledger.jsonl` (side branches included) rebuilds it after a restart.
- **Late joiners:** a node whose peer reports a higher finalized checkpoint first fetches a finality certificate (`GetFinality`): the quorum links from genesis to that checkpoint plus the block headers proving each link's ancestry. It verifies the signatures against the genesis validators and raises its boundary before syncing blocks, so it reaches the same boundary even if the blocks that carried the votes were orphaned. A verified certificate is kept in `finality.json`.
- **Conflicting finality:** if a node ever sees two conflicting finalized checkpoints (at least a third of the weight provably slashable), it stops following new blocks and shows the conflict in the UI. Recovery is a manual decision.
- **Durability:** a block is validated, then appended and fsynced, then applied. If the write or fsync fails, the node keeps its previous state and refuses further blocks until it restarts; on start an unfinished final record is truncated and complete records are replayed.

## Storage, snapshots and joining from a finalized checkpoint

Blocks at or below the finalized checkpoint can never be replaced, so the node stops keeping them in memory:

- **State commitments:** every checkpoint block's header carries `state_root`, a SHA-512 commitment to the state it builds on: every non-empty account (balance, transaction number, locked stake) and the full finality state (justified and finalized checkpoints, vote tallies, slashed validators). Blocks are rejected if it does not match. Validators only vote for blocks they have applied, so a finalized checkpoint's state is backed by two thirds of the validator weight.
- **Pruning:** when the boundary rises, blocks below it leave memory. The node keeps their headers (for difficulty, timestamps, RandomX keys and maturity payouts) and reads bodies back from `ledger.jsonl` by offset when a peer or the UI asks. Side branches that can no longer become active are dropped.
- **Snapshots:** the finalized headers are appended to `finals.idx` (fsynced), then `snapshot.json` is written atomically. It holds the state the boundary block builds on, the bodies of that block and the 60 before it (their miner payouts are still to be credited), and the quorum links that prove it finalized. A restart loads both, checks them against the boundary block's state root, and replays only the records above the boundary. If they are missing or do not check out, the node replays the whole ledger and rewrites them. `ql verify` checks the two paths agree.
- **Joining fast:** `ql join --peer <url> --genesis-hash <hash> --fast` downloads the peer's snapshot and finalized headers (`GetSnapshot`) and verifies: the header hash chain from genesis, the validator certificate (two thirds of the genesis weight finalized the checkpoint), the state root against the checkpoint's header, and the recent bodies against their headers. Nothing older is replayed. The new node keeps no block bodies below that checkpoint, so it can serve snapshots and recent blocks, while full history comes from archival nodes (any node that started from genesis). The web UI's finality panel shows the storage mode and the snapshot height.
- **Trust:** joining fast relies on the genesis hash and on at least two thirds of the validator weight being honest when the checkpoint was finalized (the same assumption finality already makes). A full join from genesis checks every block's proof of work and transactions instead.

Running a validator:

```sh
ql init --chain-id my-chain --alloc alice=1000 --validator alice=300   # or: ql demo
ql validator init-journal --wallet alice
ql serve --stake alice [--mine alice]
```

The validator votes from the highest justified checkpoint to the next checkpoint once that checkpoint is a block deep. Before signing it checks its journal and its own votes on chain: a new vote must target a checkpoint above every earlier target, from a source no lower than every earlier source, so it can never sign a double or surround vote. After a reorganization it abstains until a later checkpoint is eligible. The signed vote is written and fsynced to the journal (`<data>/validator/`) before it is broadcast, and rebroadcast on restart. The journal is exclusively locked; keep it with the key and never run the same key on two nodes.

Finality makes progress only while at least two thirds of the genesis weight is online and voting and miners include the votes. If voting stalls, mining continues and fork choice falls back to justification and work above the last finalized checkpoint. A miner with most of the hashpower can stall finality by refusing to include votes, but cannot reverse a finalized checkpoint. The web UI's finality panel shows the finalized and justified checkpoints, the weight voted on the current link against the two-thirds mark, each validator, and what this node's validator is doing.

## Wallet backup

Every new wallet comes with a 24-word seed phrase (BIP-39 English list, 256 bits of entropy, about 128 bits of security even against a quantum search). The phrase backs up every account made from it, for both signature schemes.

```sh
ql wallet new alice [--scheme slh|ml] [--passphrase]   # prints the 24 words once
ql wallet phrase alice                                  # shows them again (needs the password)
ql wallet restore alice2 [--scheme slh|ml] [--account N] [--passphrase]   # phrase from QL_PHRASE or a hidden prompt
ql wallet derive savings --from alice [--account N] [--scheme slh|ml]    # next account of the same phrase
ql wallet list                                          # shows each wallet's phrase id and account
```

- **Derivation:** the words and an optional passphrase give a 64-byte root (BIP-39 PBKDF2). Each account's key-generation seed is HMAC-SHA512 of the root over `"QL-HD-v1" || scheme || account`, cut to the scheme's seed length. There is no post-quantum version of BIP-32 public derivation, so every account needs the root. The keys are unrelated to Bitcoin or Ethereum keys from the same words.
- **The phrase is never a command-line argument**, because that would leave it in shell history and process lists. Scripts pass it in `QL_PHRASE`; `--passphrase` reads `QL_PASSPHRASE` or prompts.
- **Passphrase:** optional, and it changes every address. Forgetting it loses the coins just as losing the words does.
- **Wallet files** (version 2) store the phrase's entropy and root, encrypted with the wallet password (Argon2id, XChaCha20-Poly1305), plus the account index and a public phrase id. The name, address, account and phrase id are bound to the ciphertext. Wallets from earlier releases (version 1, a random seed and no phrase) still work; to get a phrase for their coins, send the coins to a new wallet.
- **Not done yet:** after a restore, the wallet does not scan the chain for other used accounts, so restore each account you used with `--account N`.

## Upgrades

Consensus rules can change at a block height without a new genesis.

- **Rule sets:** the header version, the block limits (transfer count and bytes, votes, evidence) and the transaction kinds blocks may carry make up a rule set. Each block is checked against the rule set for its own height, so replaying old blocks applies old rules.
- **Schedule:** a chain starts with rule set V1 (header version 4) at height 1. A release that changes consensus adds a rule set with a higher header version and a later activation height to that chain's entry in `KNOWN_CHAINS` (`crates/ql-ledger/src/rules.rs`), keyed by genesis hash. The schedule is not part of the genesis, so it can grow after launch. Chains without an entry (local and test chains) keep V1. Before a public network launches, its genesis hash gets an entry.
- **Nodes that do not upgrade** follow the chain up to the activation height and refuse the first block with a header version they do not know. If that block has valid proof of work on a block they have, they print, and show in `/api/state` and the web UI, that peers have moved to version N at height H and an upgrade is needed. The peer that served it gets no strike.
- **Peer protocol:** handshakes carry each node's protocol version and the oldest version it still talks to. Two nodes connect if each is at least the other's minimum, so releases can overlap during an upgrade.
- **Not covered yet:** coinbase maturity, the difficulty and median-time windows and the RandomX epoch stay fixed. Changing them mid-chain needs transition rules first. Rules for bond and unbond, the likely first upgrade, still have to be written.

## Fees and the mempool

- **Fees:** every transfer carries a signed `fee`. The sender pays `amount + fee`. A block's fees are added to its miner's payout and credited with the block reward 60 blocks later, so fees move existing coins and never create new ones. Consensus accepts any fee, including zero.
- **Block space:** a block holds at most 256 transfers and 1,000,000 transfer bytes, which is about 260 ML-DSA or 125 SLH-DSA transfers. Fees are priced per byte, so the larger SLH-DSA signatures pay for the space they use.
- **Relay policy:** a node admits and relays a transfer only if it pays at least `--min-fee-per-byte` (default 1). This is local policy: a peer relaying a lower fee gets no strike, and blocks containing low-fee transfers are still valid.
- **Admission:** a transfer is admitted only if it is valid after every pending transfer ahead of it. Signatures are checked once on admission and again when a block arrives. The pool holds at most 5,000 transfers and 64 per sender, and drops transfers after 72 hours.
- **Block building:** miners take the highest fee per byte first, among each sender's next transfer, so a sender's transfers stay in order. A transfer that spends coins from another pending transfer waits until that one is picked.
- **Replace-by-fee:** a pending transfer can be replaced by one with the same sender and transaction number that pays at least 10% more, and at least one minimum relay fee more. Transfers that relied on the old one and are now underfunded are dropped.
- **Full pool:** a transfer paying a higher fee per byte evicts the lowest-paying transfer that is last in its sender's queue. Otherwise it is refused with the fee rate it would need.
- **Restarts:** the node saves pending transfers to `mempool.json` every 5 seconds while they change, and on Ctrl-C. On start it re-admits them with full signature checks and skips any that are no longer valid.
- **Fee suggestion:** `/api/fee` reports the minimum fee and a suggested fee for each signature scheme. The suggestion is the minimum while everything pending fits in one block, and otherwise one more than the fee per byte at the cut-off. The web UI fills it in when the fee box is left empty.

## Running several nodes

Nodes talk to each other over gRPC (`crates/ql-node/proto/ql.proto`) on TLS 1.3 with a hybrid post-quantum key exchange. Any node can mine; every node verifies, stores and relays blocks and transfers.

```sh
# A mining node (chain created with `ql demo` or `ql init`)
ql --data .qlA serve --port 8787 --p2p-port 9787 --mine alice   # prints https://127.0.0.1:9787#<node-id>
ql --data .qlA genesis                      # share the printed genesis hash

# A new full node: fetch the genesis from a peer, accepted only if it matches the hash
ql --data .qlB join --peer https://127.0.0.1:9787#<node-id> --genesis-hash <hash> [--fast]
ql --data .qlB serve --port 8788 --p2p-port 9788 --peer https://127.0.0.1:9787#<node-id>

# Submit to any node; it is relayed to the miners and the mined block comes back to everyone
ql --data .qlA transfer --from alice --to bob --amount 3 --node http://127.0.0.1:8788
```

For peers on other machines, add `--p2p-bind 0.0.0.0 --public-addr https://<this-host>:9787`. The `#<node-id>` suffix is optional; without it the connection is still encrypted, but the first contact is not authenticated.

How it works:

- **Transport security:** TLS 1.3 only, and the only key exchange offered or accepted is X25519MLKEM768 (X25519 combined with FIPS 203 ML-KEM-768), so recorded traffic stays private even against a future quantum computer. A peer without post-quantum support fails the handshake; there is no fallback. Plaintext connections get a TLS alert.
- **Node identity:** mutual TLS with a self-signed Ed25519 certificate per node, created on first start in `node_identity.json` (mode 0600). The node id is a hash of the certificate. Peers can be pinned by id. Certificate signatures are Ed25519, which is not quantum-safe; that only matters to an attacker with a quantum computer during a live handshake, because the key exchange protects recorded traffic. Rust TLS libraries do not support ML-DSA certificates yet.
- **Handshake:** peers exchange protocol version (and the oldest version they still talk to), chain id, genesis hash, tip and cumulative work. An incompatible version or a different chain or genesis is refused. The callee connects back, pinned to the caller's TLS identity, so gossip flows both ways and the address a node gives must be served by that same node.
- **Sync:** when a peer reports a better chain (higher justified checkpoint, then more cumulative work) or a higher finalized checkpoint, the node first fetches its finality certificate if needed, then sends a block locator (recent block ids, then exponentially sparser back to genesis, as Bitcoin does). The peer finds where the chains diverge and streams its main chain from there. Each block is fully validated (proof of work, difficulty, reward, timestamps, every transfer) before it is stored, and fork choice decides whether the node switches to the peer's branch.
- **Gossip:** announce-then-fetch. New transfer, vote and evidence ids and the chain status (tip, work, justified and finalized checkpoints) are announced to every peer except the sender (batched over 100 ms). Peers fetch only transfers they have not seen and sync if behind. Pending transfers are also offered to each newly connected peer and re-offered every maintenance pass (10 s).
- **Encoding:** ledger objects travel as JSON inside protobuf `bytes`. Receivers recompute every hash and signature from the parsed fields, so the wire encoding cannot change what is valid.
- **Limits:** 8 MB per message, 1,024 ids per announce, 512 transfers per fetch, 100 blocks per sync request, 32 peers, 32 concurrent requests per connection, 30 s request timeout.
- **Misbehaviour:** a peer that sends an invalid signature, a block with fake proof of work or wrong rules, or unrequested data gets a strike; at 10 strikes it is disconnected and its node id is banned for the session. Announces are accepted only from the TLS identity registered at the claimed address. Nonce and balance failures, stale votes and blocks that conflict with a finalized checkpoint do not count, since they happen honestly when nodes see things in a different order or follow different branches. Fee policy failures (below the minimum fee, a full pool) do not count either, and neither does a block from a newer rule set that carries valid proof of work (see "Upgrades"). The protocol version is 6.

Not done yet:

- **RandomX hardening:** multi-threaded dataset build, and building the next epoch's dataset during the 64-block lag. `join --fast` already avoids re-checking proof of work below the finalized checkpoint; a full join from genesis still checks every block.
- **Fee market refinements:** fees go entirely to the miner, so a miner can fill its own blocks with its own transfers at no net cost (block limits bound this). A burned base fee that adjusts with demand (EIP-1559 style) would close that and smooth fees, at the cost of a further consensus rule.
- **Validator rotation:** bond and unbond transactions with an unbonding delay, so the validator set can change. The quorum denominator and the safety argument then need per-epoch validator sets, and the delay must exceed the window for detecting misbehaviour.
- **Header growth:** finality certificates and fast joins still carry every header from genesis (about 100,000 a year, a few hundred bytes each). A later version could add a header accumulator so a joiner only needs recent headers.
- **Protection against cheap deep forks:** finality already rejects any branch that forks below the finalized checkpoint. Before the first finalization, and above the last one, a minimum-chain-work threshold and headers-first sync would stop a peer from making a node store long low-difficulty side branches.
- **Account storage:** accounts and recent blocks are still held in memory; very large account sets would need an on-disk state store.
- **Peer discovery** beyond configured and connect-back peers.

## Project conventions

Use Rust for the wallet and ledger. Keep emojis out of code comments and console logs.
