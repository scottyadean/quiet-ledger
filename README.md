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
./target/release/ql demo                 # alice=100, bob=0, alice sends bob 10, mined into block 1
./target/release/ql balances             # replays .ql/ledger.jsonl from genesis: 90 / 10
./target/release/ql bench --iterations 10
./target/release/ql serve --mine alice   # node + miner + web UI at http://127.0.0.1:8787
./target/release/ql transfer --from bob --to alice --amount 5 --node http://127.0.0.1:8787
cargo test                               # all unit and integration tests
```

`ql serve` runs a node: the ledger and a mempool in memory, peer sync, and the web UI. With `--mine <wallet>` (and `--mine-threads N`) it also mines, paying block rewards to that wallet. A transfer is admitted to the mempool only if it is valid after every pending transfer ahead of it, so any prefix of the pool is a valid block. Signatures are checked once on admission and again when a block arrives. The mempool caps pending transfers at 5,000 in total and 64 per sender, and it is not persisted.

`ql transfer --node URL` signs with the local wallet and submits the signed transfer to `/api/submit`, so the node never sees the wallet password or key. Without `--node`, `ql transfer` mines its one-transfer block right there (reward to the sender, or `--miner`). That is refused while a node holds the data directory's lock (`node.lock`).

Other commands: `ql wallet new <name> [--scheme slh|ml]`, `ql wallet list`, `ql init --chain-id <id> [--alloc alice=100] [--allow slh --allow ml] [--block-secs 300] [--initial-difficulty N]`, `ql chain`. Use `--data <dir>` to pick a data directory (default `.ql`).

## Consensus: proof of work

Defaults follow Monero where they fit; the differences are noted.

| Rule | QL | Notes |
|---|---|---|
| Mining hash | SHA-256d over the block header | Behind `pow::pow_hash`, so it can be swapped. Merged mining with Bitcoin or RandomX (Monero's) are the candidates for a public network. |
| Block time | 5 minutes | Monero uses 2. |
| Difficulty | LWMA over the last 60 blocks, retargeted every block | Monero uses a 720-block trimmed window; LWMA was written for Monero-derived coins because that window swings badly on small chains. A single step can raise difficulty at most 10x, and solve times are clamped to 6x the target. |
| Fork choice | Most cumulative difficulty (not most blocks) | Ties keep the first-seen branch. |
| Reorganization | Undo back to the common ancestor, apply the new branch | If the new branch fails validation it is marked invalid and the old chain is restored. Transfers from undone blocks go back to the mempool. |
| Timestamps | After the median of the last 60 blocks; at most 30 minutes ahead of the node's clock | Monero: 60 blocks, 2 hours. |
| Miner reward | Credited 60 blocks after the block | Monero: 60. |
| Final | 72 confirmations (6 hours), shown in the UI | Speed is not a goal. |
| Block size | Up to 256 transfers | A dynamic size and fee market like Monero's comes later. |

Block ids are SHA-512 of the header, like every other ledger hash; the proof of work is SHA-256d of the same header bytes. The ledger keeps every valid block (side branches included) in the append-only file, so replay reproduces the same tree and main chain.

Layout:

- `crates/ql-core`: signature schemes (SLH-DSA-SHA2-128s, ML-DSA-44), addresses, the deterministic transfer encoding, SHA-512 helpers, and the emission schedule.
- `crates/ql-ledger`: genesis, proof-of-work blocks and rules (`pow.rs`), the block tree with most-work fork choice and undo for reorganizations, the mempool, and an append-only JSON-lines store that replays and re-verifies everything on open.
- `crates/ql-node`: running-node core (ledger, mempool, block submission), the CPU miner, and the gRPC peer protocol for sync and gossip over post-quantum TLS.
- `crates/ql-cli`: the `ql` binary: wallets, node commands, benchmark, and the local web UI.

Wallet files in `.ql/wallets/` store the private key seed encrypted: Argon2id (64 MiB, 3 passes) derives a 256-bit key from the password, and XChaCha20-Poly1305 encrypts the seed, with the wallet's name, scheme, address and public key authenticated alongside it. Files are created with mode 0600. Passwords are prompted for, or read from `QL_PASSWORD` for scripts. The web UI asks for the sender's wallet password on each transfer. Mining needs no key: rewards go to an address. The server binds to 127.0.0.1 only and refuses cross-origin POSTs.

Addresses are the first 32 bytes of SHA-512 over the scheme tag and public key, which keeps 128-bit security against quantum preimage search.

## Running several nodes

Nodes talk to each other over gRPC (`crates/ql-node/proto/ql.proto`) on TLS 1.3 with a hybrid post-quantum key exchange. Any node can mine; every node verifies, stores and relays blocks and transfers.

```sh
# A mining node (chain created with `ql demo` or `ql init`)
ql --data .qlA serve --port 8787 --p2p-port 9787 --mine alice   # prints https://127.0.0.1:9787#<node-id>
ql --data .qlA genesis                      # share the printed genesis hash

# A new full node: fetch the genesis from a peer, accepted only if it matches the hash
ql --data .qlB join --peer https://127.0.0.1:9787#<node-id> --genesis-hash <hash>
ql --data .qlB serve --port 8788 --p2p-port 9788 --peer https://127.0.0.1:9787#<node-id>

# Submit to any node; it is relayed to the miners and the mined block comes back to everyone
ql --data .qlA transfer --from alice --to bob --amount 3 --node http://127.0.0.1:8788
```

For peers on other machines, add `--p2p-bind 0.0.0.0 --public-addr https://<this-host>:9787`. The `#<node-id>` suffix is optional; without it the connection is still encrypted, but the first contact is not authenticated.

How it works:

- **Transport security:** TLS 1.3 only, and the only key exchange offered or accepted is X25519MLKEM768 (X25519 combined with FIPS 203 ML-KEM-768), so recorded traffic stays private even against a future quantum computer. A peer without post-quantum support fails the handshake; there is no fallback. Plaintext connections get a TLS alert.
- **Node identity:** mutual TLS with a self-signed Ed25519 certificate per node, created on first start in `node_identity.json` (mode 0600). The node id is a hash of the certificate. Peers can be pinned by id. Certificate signatures are Ed25519, which is not quantum-safe; that only matters to an attacker with a quantum computer during a live handshake, because the key exchange protects recorded traffic. Rust TLS libraries do not support ML-DSA certificates yet.
- **Handshake:** peers exchange protocol version, chain id, genesis hash, tip and cumulative work. A mismatch is refused. The callee connects back, pinned to the caller's TLS identity, so gossip flows both ways and the address a node gives must be served by that same node.
- **Sync:** when a peer reports more cumulative work, the node sends a block locator (recent block ids, then exponentially sparser back to genesis, as Bitcoin does). The peer finds where the chains diverge and streams its main chain from there. Each block is fully validated (proof of work, difficulty, reward, timestamps, every transfer) before it is stored, and the node reorganizes if the peer's branch has more work.
- **Gossip:** announce-then-fetch. New transfer ids and the tip (with its cumulative work) are announced to every peer except the sender (batched over 100 ms). Peers fetch only transfers they have not seen and sync if behind. Pending transfers are also offered to each newly connected peer and re-offered every maintenance pass (10 s).
- **Encoding:** ledger objects travel as JSON inside protobuf `bytes`. Receivers recompute every hash and signature from the parsed fields, so the wire encoding cannot change what is valid.
- **Limits:** 8 MB per message, 1,024 ids per announce, 512 transfers per fetch, 100 blocks per sync request, 32 peers, 32 concurrent requests per connection, 30 s request timeout.
- **Misbehaviour:** a peer that sends an invalid signature, a block with fake proof of work or wrong rules, or unrequested data gets a strike; at 10 strikes it is disconnected and its node id is banned for the session. Announces are accepted only from the TLS identity registered at the claimed address. Nonce and balance failures do not count, since they happen honestly when nodes see transfers in a different order.

Not done yet:

- **Final mining algorithm:** SHA-256d alone lets any Bitcoin miner overpower a small chain. Choose merged mining with Bitcoin or RandomX before a public network.
- **Fees and a fee market** (transfers are free and first-come, first-served).
- **Proof-of-stake finality layer** (hourly checkpoints).
- **Protection against cheap deep forks:** a minimum-chain-work threshold and headers-first sync, so a peer cannot make a node store long low-difficulty side branches forked near genesis.
- **Storage:** every block is kept in memory and replayed on start; it should move to an on-disk index.
- **Peer discovery** beyond configured and connect-back peers, and persistence of pending transfers.

## Project conventions

Use Rust for the wallet and ledger. Keep emojis out of code comments and console logs.
