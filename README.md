# Quiet Ledger (QL)

> Quantim Gold a safe place to store wealth

Quiet Ledger is a Rust research project exploring whether a native cryptocurrency can combine post-quantum spend authorization, independently operated nodes, and private payments. The coin ticker is open.

## Coin supply

The mainnet protocol will cap total issuance at **21,000,000 coins**, matching Bitcoin’s supply cap. Nodes will reject any genesis allocation or later issuance that would put the total above the cap. The issuance schedule is open. The cap limits coin creation, and the coin’s price and purchasing power can still fluctuate. [Bitcoin supply cap](https://bitcoin.org/en/halving)

## First milestone

Build a local command-line wallet and a single-validator ledger. Start with two wallets and genesis balances of 100 and 0 test units. After a signed transfer of 10 units, the balances should be 90 and 10, including after a restart and replay from genesis.

- Use an existing implementation of `SLH-DSA-SHA2-128s` for signatures and SHA-512 to link ledger entries.
- Sign a deterministic encoding of the chain ID, sender, recipient, integer amount, and sender transaction number. Reject modified transfers, wrong-chain transfers, replays, and spending beyond the available balance.
- Keep the private signing key in the wallet. Record public keys and signed transfers on the ledger so nodes can verify them.
- Start with a transparent ledger to measure signed transfer size, signing time, and verification throughput. Compare `ML-DSA-44` as a lattice-based post-quantum benchmark.

[NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) · [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

## Public testnet

Publish node software, a shared genesis file, and bootstrap peer addresses. Anyone should be able to run a full node that downloads, verifies, and relays blocks. Validators produce and finalize blocks. Begin with a single validator, then test independent validators in different locations. Keep validator keys separate from wallet keys and evaluate post-quantum protection for consensus votes separately.

Give testers free test coins through a faucet. Measure time to appear as pending, 95th-percentile time to finality, bandwidth, and storage growth under a starting load of 5 transfers per second. Check whether a full node on modest hardware can sync from genesis while payments continue. If signature size dominates, test batching payouts from one sender into a single signed transaction.

## Payment privacy research

Use Monero as a reference for the privacy goal of hiding sender, recipient, and amount by default while allowing nodes to verify transfers. Start by exploring fixed-denomination payments with recipient discovery and a proof that lets nodes reject double spends without exposing which coin was spent. Fixed denominations expose the amount. Evaluate confidential amounts and the post-quantum assumptions of the privacy protocol separately. Benchmark proof size, wallet scanning time, and verification throughput. [Monero privacy documentation](https://www.getmonero.org/get-started/faq/)

## Optional exchange integration

A future swap API could quote a trade, detect a confirmed deposit on a supported chain, pay out coins from a funded wallet, and report status. The payout must be safe to retry without sending twice. A wallet or command-line client can use the API. The first exchange experiment would use testnet funds on both chains.

## Running the first milestone

```sh
cargo build --release
./target/release/ql demo                 # alice=100, bob=0, alice sends bob 10 (SLH-DSA-SHA2-128s)
./target/release/ql balances             # replays .ql/ledger.jsonl from genesis: 90 / 10
./target/release/ql bench --iterations 10
./target/release/ql serve                # node + web UI at http://127.0.0.1:8787
./target/release/ql transfer --from bob --to alice --amount 5 --node http://127.0.0.1:8787
cargo test                               # all unit and integration tests
```

`ql serve` runs the node. It keeps the ledger and a mempool in memory and makes a block every `--block-interval` seconds (default 5) when transfers are pending, up to `--max-block-transfers` (default 256). A transfer is admitted to the mempool only if it is valid after every pending transfer ahead of it, so each block is a valid prefix of the pool. Signatures are checked once on admission and again when the block is validated. The mempool caps pending transfers at 5,000 in total and 64 per sender, and it is not persisted: pending transfers are lost if the node stops.

`ql transfer --node URL` signs with the local wallet and submits the signed transfer to `/api/submit`, so the node never sees the wallet password or key. Without `--node`, `ql transfer` commits a one-transfer block directly. That is refused while a node holds the data directory's lock (`node.lock`).

Other commands: `ql wallet new <name> [--scheme slh|ml]`, `ql wallet list`, `ql init --chain-id <id> --alloc alice=100 --alloc bob=0 [--allow slh --allow ml] [--validator-scheme ml|slh]`, `ql chain`. Use `--data <dir>` to pick a data directory (default `.ql`).

The genesis records the validator's public key and the signature schemes transfers may use. Every block carries the validator's signature over its hash, and replay rejects any block not signed by the genesis validator. The validator key is stored in `.ql/validator.json`, apart from wallet keys, and defaults to ML-DSA-44 because it signs every block.

Layout:

- `crates/ql-core`: signature schemes (SLH-DSA-SHA2-128s, ML-DSA-44), addresses, the deterministic transfer encoding, SHA-512 helpers, and supply arithmetic with the 21M cap.
- `crates/ql-ledger`: genesis validation, hash-linked blocks, account state (balance and next transaction number), and an append-only JSON-lines store that replays and re-verifies everything on open.
- `crates/ql-node`: running-node core (ledger, mempool, block production) and the gRPC peer protocol for sync and gossip.
- `crates/ql-cli`: the `ql` binary: wallets, node commands, benchmark, and the local web UI.

Wallet files in `.ql/wallets/` and the validator key in `.ql/validator.json` store the private key seed encrypted: Argon2id (64 MiB, 3 passes) derives a 256-bit key from the password, and XChaCha20-Poly1305 encrypts the seed, with the wallet's name, scheme, address and public key authenticated alongside it. Files are created with mode 0600. Passwords are prompted for, or read from `QL_PASSWORD` (wallets) and `QL_VALIDATOR_PASSWORD` (validator key) for scripts. `ql serve` unlocks the validator key once at startup; the web UI asks for the sender's wallet password on each transfer. The server binds to 127.0.0.1 only and refuses cross-origin POSTs.

Addresses are the first 32 bytes of SHA-512 over the scheme tag and public key, which keeps 128-bit security against quantum preimage search.

## Running several nodes

Nodes talk to each other over gRPC (`crates/ql-node/proto/ql.proto`) on TLS 1.3 with a hybrid post-quantum key exchange. Only the validator makes blocks; full nodes verify, store and relay blocks and transfers.

```sh
# Validator (has validator.json from `ql demo` or `ql init`)
ql --data .qlA serve --port 8787 --p2p-port 9787   # prints https://127.0.0.1:9787#<node-id>
ql --data .qlA genesis                      # share the printed genesis hash

# A new full node: fetch the genesis from a peer, accepted only if it matches the hash
ql --data .qlB join --peer https://127.0.0.1:9787#<node-id> --genesis-hash <hash>
ql --data .qlB serve --port 8788 --p2p-port 9788 --peer https://127.0.0.1:9787#<node-id>

# Submit to any node; it is relayed to the validator and the block comes back to everyone
ql --data .qlA transfer --from alice --to bob --amount 3 --node http://127.0.0.1:8788
```

For peers on other machines, add `--p2p-bind 0.0.0.0 --public-addr https://<this-host>:9787`. The `#<node-id>` suffix is optional; without it the connection is still encrypted, but the first contact is not authenticated.

How it works:

- **Transport security:** TLS 1.3 only, and the only key exchange offered or accepted is X25519MLKEM768 (X25519 combined with FIPS 203 ML-KEM-768), so recorded traffic stays private even against a future quantum computer. A peer without post-quantum support fails the handshake; there is no fallback. Plaintext connections get a TLS alert.
- **Node identity:** mutual TLS with a self-signed Ed25519 certificate per node, created on first start in `node_identity.json` (mode 0600). The node id is a hash of the certificate. Peers can be pinned by id. Certificate signatures are Ed25519, which is not quantum-safe; that only matters to an attacker with a quantum computer during a live handshake, because the key exchange protects recorded traffic. Rust TLS libraries do not support ML-DSA certificates yet.
- **Handshake:** peers exchange protocol version, chain id, genesis hash and tip. A mismatch is refused. The callee connects back, pinned to the caller's TLS identity, so gossip flows both ways and the address a node gives must be served by that same node.
- **Sync:** a node behind a peer streams blocks from `GetBlocks(from_height)` and validates each one (hash link, validator signature, every transfer) before writing it.
- **Gossip:** announce-then-fetch. New transfer ids and the tip are announced to every peer except the sender (batched over 100 ms). Peers fetch only transfers they have not seen and sync if behind. Pending transfers are also offered to each newly connected peer and re-offered every maintenance pass (10 s).
- **Encoding:** ledger objects travel as JSON inside protobuf `bytes`. Receivers recompute every hash and signature from the parsed fields, so the wire encoding cannot change what is valid.
- **Limits:** 8 MB per message, 1,024 ids per announce, 512 transfers per fetch, 100 blocks per sync request, 32 peers, 32 concurrent requests per connection, 30 s request timeout.
- **Misbehaviour:** a peer that sends an invalid signature, a forged block or unrequested data gets a strike; at 10 strikes it is disconnected and its node id is banned for the session. Announces are accepted only from the TLS identity registered at the claimed address. Nonce and balance failures do not count, since they happen honestly when nodes see transfers in a different order.

Not done yet: peer discovery beyond configured and connect-back peers, persistence of pending transfers, and fork handling (with one validator a valid chain cannot fork, so a conflicting block is simply rejected).

## Project conventions

Use Rust for the wallet and ledger. Keep emojis out of code comments and console logs.
