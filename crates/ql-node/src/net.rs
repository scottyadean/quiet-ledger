//! Peer-to-peer networking over gRPC: handshake, block sync, and gossip.
//!
//! Gossip is announce-then-fetch: a node sends peers only the 64-byte ids of
//! new transfers plus its tip; a peer fetches the transfers it has not seen
//! and syncs blocks if it is behind. Each item is forwarded once, to every
//! peer except the one it came from.

use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::broadcast::error::RecvError;
use rustls::{ClientConfig, ServerConfig};
use tokio_stream::Stream;
use tonic::transport::{Channel, Server};
use tonic::{Request, Response, Status};

use ql_ledger::{Block, LedgerError};
use ql_core::SignedTransfer;

use crate::core::{Event, NodeCore, Source, work_from_bytes, work_to_bytes};
use crate::proto::node_client::NodeClient;
use crate::proto::node_server::{Node as NodeRpc, NodeServer};
use crate::proto::{
    AnnounceRequest, AnnounceResponse, BlockMessage, GenesisResponse, GetBlocksRequest, GetGenesisRequest,
    GetTransfersRequest, GetTransfersResponse, HandshakeRequest, HandshakeResponse,
};
use crate::seen::Id;
use crate::tls::{NodeIdentity, PeerIdentity, connect_channel, incoming, normalize_addr, parse_peer};

pub const PROTOCOL_VERSION: u32 = 2;
/// Largest gRPC message accepted or sent. A 256-transfer SLH-DSA block is ~2 MB.
pub const MAX_MESSAGE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_ANNOUNCE_IDS: usize = 1024;
pub const MAX_GET_TRANSFERS: usize = 512;
pub const MAX_GET_BLOCKS: u32 = 100;
/// Most block ids accepted in a sync locator.
pub const MAX_LOCATOR_IDS: usize = 64;

#[derive(Clone)]
pub struct NetConfig {
    /// URL other nodes use to reach this node's gRPC port, e.g. https://10.0.0.5:9787
    pub listen_addr: String,
    /// This node's TLS identity (certificate and key).
    pub identity: Arc<NodeIdentity>,
    pub max_peers: usize,
    /// Invalid items a peer may send before it is disconnected and banned.
    pub max_strikes: u32,
    pub sync_batch: u32,
    pub maintenance_interval: Duration,
    /// Collect events for this long before announcing, so ids travel in batches.
    pub announce_delay: Duration,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
}

impl NetConfig {
    pub fn new(listen_addr: impl Into<String>, identity: Arc<NodeIdentity>) -> Self {
        NetConfig {
            listen_addr: normalize_addr(&listen_addr.into()),
            identity,
            max_peers: 32,
            max_strikes: 10,
            sync_batch: MAX_GET_BLOCKS,
            maintenance_interval: Duration::from_secs(10),
            announce_delay: Duration::from_millis(100),
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    pub addr: String,
    pub node_id: String,
    pub height: u64,
    pub cumulative_work: u128,
    pub strikes: u32,
}

struct Peer {
    client: NodeClient<Channel>,
    node_id: String,
    height: u64,
    work: u128,
    strikes: u32,
}

pub struct Network {
    core: Arc<NodeCore>,
    config: NetConfig,
    peers: Mutex<HashMap<String, Peer>>,
    /// Node ids banned for misbehaviour (for this session).
    banned: Mutex<HashSet<String>>,
    client_tls: Arc<ClientConfig>,
    server_tls: Arc<ServerConfig>,
    bootstrap: Mutex<Vec<String>>,
    sync_lock: tokio::sync::Mutex<()>,
    /// Addresses with a connect in progress, so concurrent attempts (our own
    /// dial and a connect-back from the peer's handshake) do not duplicate.
    connecting: Mutex<HashSet<String>>,
}

/// Removes an address from `Network::connecting` when the attempt ends.
struct ConnectingGuard<'a> {
    set: &'a Mutex<HashSet<String>>,
    addr: String,
}

impl Drop for ConnectingGuard<'_> {
    fn drop(&mut self) {
        lock(self.set).remove(&self.addr);
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Should this transfer error count against the peer that sent it? Invalid
/// signatures or keys are provable misbehaviour; nonce or balance failures can
/// happen honestly when two nodes see transfers in a different order.
pub fn is_misbehaviour(e: &LedgerError) -> bool {
    matches!(e, LedgerError::Transfer(_) | LedgerError::WrongChain { .. } | LedgerError::SchemeNotAllowed(_))
}

/// Should this block error count against the peer? A block we already have,
/// one whose parent we lack, or one slightly ahead of our clock can happen
/// honestly; anything else means the peer served an invalid block.
pub fn is_block_misbehaviour(e: &LedgerError) -> bool {
    !matches!(
        e,
        LedgerError::DuplicateBlock | LedgerError::UnknownParent | LedgerError::TimestampInFuture | LedgerError::Io(_)
    )
}

fn to_id(bytes: &[u8]) -> Option<Id> {
    bytes.try_into().ok()
}

impl Network {
    pub fn new(core: Arc<NodeCore>, config: NetConfig) -> Result<Arc<Self>, String> {
        let client_tls = config.identity.client_config()?;
        let server_tls = config.identity.server_config()?;
        Ok(Arc::new(Network {
            core,
            config,
            peers: Mutex::new(HashMap::new()),
            banned: Mutex::new(HashSet::new()),
            client_tls,
            server_tls,
            bootstrap: Mutex::new(Vec::new()),
            sync_lock: tokio::sync::Mutex::new(()),
            connecting: Mutex::new(HashSet::new()),
        }))
    }

    pub fn node_id(&self) -> &str {
        self.config.identity.node_id()
    }

    pub fn core(&self) -> &Arc<NodeCore> {
        &self.core
    }

    pub fn listen_addr(&self) -> &str {
        &self.config.listen_addr
    }

    pub fn peers(&self) -> Vec<PeerInfo> {
        let mut v: Vec<PeerInfo> = lock(&self.peers)
            .iter()
            .map(|(a, p)| PeerInfo {
                addr: a.clone(),
                node_id: p.node_id.clone(),
                height: p.height,
                cumulative_work: p.work,
                strikes: p.strikes,
            })
            .collect();
        v.sort_by(|a, b| a.addr.cmp(&b.addr));
        v
    }

    fn client(&self, addr: &str) -> Option<NodeClient<Channel>> {
        lock(&self.peers).get(addr).map(|p| p.client.clone())
    }

    fn handshake_request(&self) -> HandshakeRequest {
        let g = self.core.genesis();
        let tip = self.core.tip();
        HandshakeRequest {
            protocol_version: PROTOCOL_VERSION,
            chain_id: g.chain_id.clone(),
            genesis_hash: g.hash(),
            height: tip.height,
            tip_hash: tip.id.to_vec(),
            listen_addr: self.config.listen_addr.clone(),
            cumulative_work: work_to_bytes(tip.cumulative_work),
        }
    }

    /// Announce of `ids` plus our current tip.
    fn announce_request(&self, transfer_ids: Vec<Vec<u8>>) -> AnnounceRequest {
        let tip = self.core.tip();
        AnnounceRequest {
            from_addr: self.config.listen_addr.clone(),
            transfer_ids,
            tip_height: tip.height,
            tip_hash: tip.id.to_vec(),
            cumulative_work: work_to_bytes(tip.cumulative_work),
        }
    }

    /// Record a peer's reported tip; true if it has more work than our chain.
    fn note_peer_tip(&self, addr: &str, height: u64, work: u128) -> bool {
        if let Some(p) = lock(&self.peers).get_mut(addr)
            && work >= p.work {
                p.height = height;
                p.work = work;
            }
        work > self.core.tip().cumulative_work
    }

    /// Refuse peers on another protocol version, chain or genesis.
    pub fn check_identity(&self, version: u32, chain_id: &str, genesis_hash: &[u8]) -> Result<(), String> {
        let g = self.core.genesis();
        if version != PROTOCOL_VERSION {
            return Err(format!("protocol version {version}, expected {PROTOCOL_VERSION}"));
        }
        if chain_id != g.chain_id {
            return Err(format!("chain '{chain_id}', expected '{}'", g.chain_id));
        }
        if genesis_hash != g.hash().as_slice() {
            return Err("genesis hash differs".into());
        }
        Ok(())
    }

    /// Peers to keep connected to; reconnected by the maintenance loop.
    pub fn add_bootstrap(&self, addrs: &[String]) {
        lock(&self.bootstrap).extend(addrs.iter().map(|a| a.trim().to_string()));
    }

    /// Connect over post-quantum TLS, handshake, register the peer, and sync if
    /// it is ahead. `spec` is `https://host:port`, optionally `#<node-id>` to pin.
    pub async fn connect(self: &Arc<Self>, spec: &str) -> Result<(), String> {
        let (addr, pin) = parse_peer(spec);
        if addr.is_empty() || addr == self.config.listen_addr || lock(&self.peers).contains_key(&addr) {
            return Ok(());
        }
        if lock(&self.peers).len() >= self.config.max_peers {
            return Err("peer limit reached".into());
        }
        if !lock(&self.connecting).insert(addr.clone()) {
            return Ok(()); // another task is already connecting to this peer
        }
        let _guard = ConnectingGuard { set: &self.connecting, addr: addr.clone() };
        let (channel, node_id) = connect_channel(
            &addr,
            pin,
            self.client_tls.clone(),
            self.config.connect_timeout,
            self.config.request_timeout,
        )
        .await?;
        if node_id == self.node_id() {
            return Err(format!("{addr} is this node"));
        }
        if lock(&self.banned).contains(&node_id) {
            return Err(format!("{addr} (node {}) is banned", &node_id[..16]));
        }
        if lock(&self.peers).values().any(|p| p.node_id == node_id) {
            return Ok(()); // same node already connected under another address
        }
        let mut client = NodeClient::new(channel)
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES);
        let resp = client
            .handshake(self.handshake_request())
            .await
            .map_err(|e| format!("handshake with {addr} failed: {}", e.message()))?
            .into_inner();
        self.check_identity(resp.protocol_version, &resp.chain_id, &resp.genesis_hash)
            .map_err(|e| format!("refusing {addr}: {e}"))?;

        let work = work_from_bytes(&resp.cumulative_work);
        let ahead = work > self.core.tip().cumulative_work;
        if lock(&self.peers).contains_key(&addr) {
            return Ok(());
        }
        lock(&self.peers).insert(
            addr.clone(),
            Peer { client: client.clone(), node_id: node_id.clone(), height: resp.height, work, strikes: 0 },
        );
        println!("peer connected: {addr} node {}... (height {})", &node_id[..16], resp.height);
        // Gossip only announces transfers as they arrive, so offer a new peer
        // everything already pending; it fetches only what it has not seen.
        self.announce_pending_to(&addr, client);
        if ahead {
            let net = self.clone();
            tokio::spawn(async move { net.sync_logged(&addr).await });
        }
        Ok(())
    }

    fn disconnect(&self, addr: &str, why: &str) {
        if lock(&self.peers).remove(addr).is_some() {
            println!("peer disconnected: {addr} ({why})");
        }
    }

    /// Record misbehaviour; ban the peer's node id once it reaches the strike limit.
    pub fn strike(&self, addr: &str, reason: &str) {
        let banned_id = {
            let mut peers = lock(&self.peers);
            let Some(p) = peers.get_mut(addr) else { return };
            p.strikes += 1;
            eprintln!("peer {addr}: strike {} ({reason})", p.strikes);
            (p.strikes >= self.config.max_strikes).then(|| p.node_id.clone())
        };
        if let Some(id) = banned_id {
            lock(&self.banned).insert(id);
            self.disconnect(addr, "too many invalid messages, banned");
        }
    }

    pub fn is_banned(&self, node_id: &str) -> bool {
        lock(&self.banned).contains(node_id)
    }

    async fn sync_logged(self: &Arc<Self>, addr: &str) {
        match self.sync_from(addr).await {
            Ok(0) => {}
            Ok(n) => println!("synced {n} blocks from {addr}"),
            Err(e) => eprintln!("sync from {addr} failed: {e}"),
        }
    }

    /// Download the peer's main chain after the point where it diverges from
    /// ours (found with a block locator) and add each block. If the peer's
    /// branch has more work, our main chain reorganizes onto it.
    pub async fn sync_from(self: &Arc<Self>, addr: &str) -> Result<usize, String> {
        let _guard = self.sync_lock.lock().await;
        let mut client = self.client(addr).ok_or_else(|| format!("{addr} is not a peer"))?;
        let mut applied = 0;
        loop {
            let locator = self.core.locator().iter().map(|id| id.to_vec()).collect();
            let mut stream = client
                .get_blocks(GetBlocksRequest { locator, limit: self.config.sync_batch })
                .await
                .map_err(|e| e.message().to_string())?
                .into_inner();
            let mut got = 0;
            let mut added_this_round = 0;
            while let Some(msg) = stream.message().await.map_err(|e| e.message().to_string())? {
                got += 1;
                let block: Block = match serde_json::from_slice(&msg.block_json) {
                    Ok(b) => b,
                    Err(e) => {
                        self.strike(addr, &format!("undecodable block: {e}"));
                        return Err("peer sent an undecodable block".into());
                    }
                };
                let core = self.core.clone();
                let source = Source::Peer(addr.to_string());
                // Proof-of-work and signature checks are CPU-bound.
                let result = tokio::task::spawn_blocking(move || core.submit_block(block, source))
                    .await
                    .map_err(|e| e.to_string())?;
                match result {
                    Ok(_) => {
                        applied += 1;
                        added_this_round += 1;
                    }
                    Err(LedgerError::DuplicateBlock) => {}
                    Err(e) => {
                        if is_block_misbehaviour(&e) {
                            self.strike(addr, &format!("invalid block: {e}"));
                        }
                        return Err(format!("block rejected: {e}"));
                    }
                }
            }
            // Done when the peer has nothing more, or a full batch taught us nothing new.
            if got < self.config.sync_batch || added_this_round == 0 {
                return Ok(applied);
            }
        }
    }

    /// Handle a peer's announce: fetch unseen transfers, sync if it is ahead.
    /// Ignored unless the caller's TLS identity is the peer registered at the
    /// address it claims, so a node cannot speak for another.
    pub async fn handle_announce(self: &Arc<Self>, caller_id: &str, req: AnnounceRequest) {
        let from = normalize_addr(&req.from_addr);
        let registered = lock(&self.peers).get(&from).map(|p| (p.client.clone(), p.node_id.clone()));
        let Some((mut client, node_id)) = registered else {
            return; // only registered peers are listened to
        };
        if node_id != caller_id {
            return;
        }
        let ahead = self.note_peer_tip(&from, req.tip_height, work_from_bytes(&req.cumulative_work));

        let wanted: Vec<Id> = req
            .transfer_ids
            .iter()
            .filter_map(|b| to_id(b))
            .filter(|id| !self.core.has_seen(id))
            .take(MAX_GET_TRANSFERS)
            .collect();
        if !wanted.is_empty() {
            let ids = wanted.iter().map(|i| i.to_vec()).collect();
            match client.get_transfers(GetTransfersRequest { ids }).await {
                Ok(resp) => self.admit_fetched(&from, &wanted, resp.into_inner().transfer_json).await,
                Err(e) => eprintln!("fetching transfers from {from} failed: {}", e.message()),
            }
        }

        if ahead {
            self.sync_logged(&from).await;
        }
    }

    async fn admit_fetched(self: &Arc<Self>, from: &str, wanted: &[Id], jsons: Vec<Vec<u8>>) {
        let core = self.core.clone();
        let wanted = wanted.to_vec();
        let source = Source::Peer(from.to_string());
        // Signature checks are CPU-bound; keep them off the async workers.
        let faults = tokio::task::spawn_blocking(move || {
            let mut faults = Vec::new();
            for json in jsons {
                let st: SignedTransfer = match serde_json::from_slice(&json) {
                    Ok(st) => st,
                    Err(e) => {
                        faults.push(format!("undecodable transfer: {e}"));
                        continue;
                    }
                };
                if !wanted.contains(&st.id()) {
                    faults.push("sent a transfer that was not requested".into());
                    continue;
                }
                if let Err(e) = core.submit(st, source.clone())
                    && is_misbehaviour(&e) {
                        faults.push(format!("invalid transfer: {e}"));
                    }
            }
            faults
        })
        .await
        .unwrap_or_default();
        for f in faults {
            self.strike(from, &f);
        }
    }

    /// Forward new transfers and blocks to peers, batched over `announce_delay`.
    async fn gossip_loop(self: Arc<Self>) {
        let mut rx = self.core.subscribe();
        loop {
            let first = match rx.recv().await {
                Ok(e) => e,
                Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => return,
            };
            let mut batch = vec![first];
            let deadline = tokio::time::Instant::now() + self.config.announce_delay;
            while let Ok(Ok(e)) = tokio::time::timeout_at(deadline, rx.recv()).await {
                batch.push(e);
            }
            self.announce(&batch);
        }
    }

    fn announce(self: &Arc<Self>, batch: &[Event]) {
        let new_tip_sources: Vec<&Source> = batch
            .iter()
            .filter_map(|e| if let Event::NewTip { source, .. } = e { Some(source) } else { None })
            .collect();
        let targets: Vec<(String, NodeClient<Channel>)> =
            lock(&self.peers).iter().map(|(a, p)| (a.clone(), p.client.clone())).collect();

        for (addr, mut client) in targets {
            let from_peer = Source::Peer(addr.clone());
            let ids: Vec<Vec<u8>> = batch
                .iter()
                .filter_map(|e| match e {
                    Event::NewTransfer { id, source } if *source != from_peer => Some(id.to_vec()),
                    _ => None,
                })
                .take(MAX_ANNOUNCE_IDS)
                .collect();
            let tell_tip = new_tip_sources.iter().any(|s| **s != from_peer);
            if ids.is_empty() && !tell_tip {
                continue;
            }
            let req = self.announce_request(ids);
            let net = self.clone();
            tokio::spawn(async move {
                if let Err(e) = client.announce(req).await {
                    net.disconnect(&addr, &format!("announce failed: {}", e.message()));
                }
            });
        }
    }

    /// Announce every pending transfer id (and our tip) to one peer, in chunks.
    fn announce_pending_to(self: &Arc<Self>, addr: &str, client: NodeClient<Channel>) {
        let ids: Vec<Vec<u8>> = self.core.with_state(|_, m| m.pending().iter().map(|p| p.id.to_vec()).collect());
        if ids.is_empty() {
            return;
        }
        for chunk in ids.chunks(MAX_ANNOUNCE_IDS) {
            let req = self.announce_request(chunk.to_vec());
            let (net, addr, mut client) = (self.clone(), addr.to_string(), client.clone());
            tokio::spawn(async move {
                if let Err(e) = client.announce(req).await {
                    net.disconnect(&addr, &format!("announce failed: {}", e.message()));
                }
            });
        }
    }

    /// Keep bootstrap peers connected and catch up with any peer that is ahead.
    async fn maintenance_loop(self: Arc<Self>) {
        let mut tick = tokio::time::interval(self.config.maintenance_interval);
        loop {
            tick.tick().await;
            self.maintain().await;
        }
    }

    /// One maintenance pass (also used by tests).
    pub async fn maintain(self: &Arc<Self>) {
        let bootstrap = lock(&self.bootstrap).clone();
        for addr in bootstrap {
            if let Err(e) = self.connect(&addr).await {
                eprintln!("{e}");
            }
        }
        let targets: Vec<(String, NodeClient<Channel>)> =
            lock(&self.peers).iter().map(|(a, p)| (a.clone(), p.client.clone())).collect();
        for (addr, mut client) in targets {
            match client.handshake(self.handshake_request()).await {
                Ok(resp) => {
                    let resp = resp.into_inner();
                    if self.note_peer_tip(&addr, resp.height, work_from_bytes(&resp.cumulative_work)) {
                        self.sync_logged(&addr).await;
                    }
                    // Re-offer pending transfers in case an earlier announce was lost.
                    self.announce_pending_to(&addr, client);
                }
                Err(e) => self.disconnect(&addr, &format!("unreachable: {}", e.message())),
            }
        }
    }

    /// Start the gossip and maintenance loops, then serve gRPC on `listener`.
    pub async fn run(self: Arc<Self>, listener: TcpListener) -> Result<(), String> {
        tokio::spawn(self.clone().gossip_loop());
        // The first maintenance tick fires immediately and connects to bootstrap peers.
        tokio::spawn(self.clone().maintenance_loop());
        Server::builder()
            .concurrency_limit_per_connection(32)
            .timeout(self.config.request_timeout)
            .add_service(
                NodeServer::new(GrpcNode { net: self.clone() })
                    .max_decoding_message_size(MAX_MESSAGE_BYTES)
                    .max_encoding_message_size(MAX_MESSAGE_BYTES),
            )
            .serve_with_incoming(incoming(listener, self.server_tls.clone()))
            .await
            .map_err(|e| format!("gRPC server failed: {e}"))
    }
}

/// gRPC service: the inbound side of the protocol.
struct GrpcNode {
    net: Arc<Network>,
}

/// The caller's TLS identity. Every inbound connection has one (mutual TLS).
fn caller<T>(req: &Request<T>) -> Result<PeerIdentity, Status> {
    req.extensions().get::<PeerIdentity>().cloned().ok_or_else(|| Status::unauthenticated("no TLS client identity"))
}

fn json<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, Status> {
    serde_json::to_vec(v).map_err(|e| Status::internal(e.to_string()))
}

type BlockStream = Pin<Box<dyn Stream<Item = Result<BlockMessage, Status>> + Send>>;

#[tonic::async_trait]
impl NodeRpc for GrpcNode {
    async fn handshake(&self, req: Request<HandshakeRequest>) -> Result<Response<HandshakeResponse>, Status> {
        let who = caller(&req)?;
        if self.net.is_banned(&who.node_id) {
            return Err(Status::permission_denied("banned"));
        }
        let req = req.into_inner();
        self.net
            .check_identity(req.protocol_version, &req.chain_id, &req.genesis_hash)
            .map_err(Status::failed_precondition)?;
        // Connect back so gossip flows both ways, pinned to the caller's identity:
        // the address it gave must be served by the same node. The peer limit
        // bounds this.
        let back = normalize_addr(&req.listen_addr);
        if !back.is_empty() && self.net.client(&back).is_none() {
            let net = self.net.clone();
            let pinned = format!("{back}#{}", who.node_id);
            tokio::spawn(async move {
                if let Err(e) = net.connect(&pinned).await {
                    eprintln!("{e}");
                }
            });
        }
        let ours = self.net.handshake_request();
        Ok(Response::new(HandshakeResponse {
            protocol_version: ours.protocol_version,
            chain_id: ours.chain_id,
            genesis_hash: ours.genesis_hash,
            height: ours.height,
            tip_hash: ours.tip_hash,
            cumulative_work: ours.cumulative_work,
            listen_addr: ours.listen_addr,
        }))
    }

    async fn get_genesis(&self, _: Request<GetGenesisRequest>) -> Result<Response<GenesisResponse>, Status> {
        Ok(Response::new(GenesisResponse { genesis_json: json(&self.net.core.genesis())? }))
    }

    type GetBlocksStream = BlockStream;

    async fn get_blocks(&self, req: Request<GetBlocksRequest>) -> Result<Response<BlockStream>, Status> {
        let req = req.into_inner();
        if req.locator.len() > MAX_LOCATOR_IDS {
            return Err(Status::invalid_argument(format!("at most {MAX_LOCATOR_IDS} locator ids")));
        }
        let locator: Vec<Id> = req.locator.iter().filter_map(|b| to_id(b)).collect();
        let limit = req.limit.clamp(1, MAX_GET_BLOCKS) as usize;
        let msgs: Vec<Result<BlockMessage, Status>> = self
            .net
            .core
            .blocks_after(&locator, limit)
            .iter()
            .map(|b| json(b).map(|block_json| BlockMessage { block_json }))
            .collect();
        Ok(Response::new(Box::pin(tokio_stream::iter(msgs))))
    }

    async fn announce(&self, req: Request<AnnounceRequest>) -> Result<Response<AnnounceResponse>, Status> {
        let who = caller(&req)?;
        let req = req.into_inner();
        if req.transfer_ids.len() > MAX_ANNOUNCE_IDS {
            return Err(Status::invalid_argument(format!("at most {MAX_ANNOUNCE_IDS} ids per announce")));
        }
        // Reply at once; fetching happens in the background.
        let net = self.net.clone();
        tokio::spawn(async move { net.handle_announce(&who.node_id, req).await });
        Ok(Response::new(AnnounceResponse {}))
    }

    async fn get_transfers(&self, req: Request<GetTransfersRequest>) -> Result<Response<GetTransfersResponse>, Status> {
        let req = req.into_inner();
        if req.ids.len() > MAX_GET_TRANSFERS {
            return Err(Status::invalid_argument(format!("at most {MAX_GET_TRANSFERS} ids per request")));
        }
        let ids: Vec<Id> = req.ids.iter().filter_map(|b| to_id(b)).collect();
        let transfer_json =
            self.net.core.pending_by_id(&ids).iter().map(json).collect::<Result<Vec<_>, Status>>()?;
        Ok(Response::new(GetTransfersResponse { transfer_json }))
    }
}

/// Fetch a genesis from `addr` for bootstrapping, accepting it only if its
/// hash equals `expected_hash` (obtained out of band from a trusted source).
pub async fn fetch_genesis(
    spec: &str,
    expected_hash: &[u8],
    identity: &NodeIdentity,
) -> Result<ql_ledger::Genesis, String> {
    let (addr, pin) = parse_peer(spec);
    let timeout = Duration::from_secs(30);
    let (channel, _) = connect_channel(&addr, pin, identity.client_config()?, timeout, timeout).await?;
    let mut client = NodeClient::new(channel).max_decoding_message_size(MAX_MESSAGE_BYTES);
    let resp = client.get_genesis(GetGenesisRequest {}).await.map_err(|e| e.message().to_string())?.into_inner();
    let genesis: ql_ledger::Genesis =
        serde_json::from_slice(&resp.genesis_json).map_err(|e| format!("bad genesis from peer: {e}"))?;
    if genesis.hash() != expected_hash {
        return Err(format!(
            "peer's genesis hash {} does not match the expected {}",
            hex::encode(genesis.hash()),
            hex::encode(expected_hash)
        ));
    }
    Ok(genesis)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ql_core::TransferError;

    #[test]
    fn misbehaviour_classification() {
        assert!(is_misbehaviour(&LedgerError::Transfer(TransferError::BadSignature)));
        assert!(!is_misbehaviour(&LedgerError::BadNonce { expected: 1, got: 0 }));
        assert!(!is_misbehaviour(&LedgerError::InsufficientFunds { balance: 0, amount: 1 }));
        assert!(is_block_misbehaviour(&LedgerError::InsufficientWork));
        assert!(is_block_misbehaviour(&LedgerError::BadReward { expected: 1, got: 2 }));
        assert!(is_block_misbehaviour(&LedgerError::BadNonce { expected: 1, got: 0 }));
        assert!(!is_block_misbehaviour(&LedgerError::DuplicateBlock));
        assert!(!is_block_misbehaviour(&LedgerError::UnknownParent));
        assert!(!is_block_misbehaviour(&LedgerError::TimestampInFuture));
    }

    #[test]
    fn connecting_guard_clears_on_drop() {
        let set = Mutex::new(HashSet::new());
        set.lock().unwrap().insert("a".to_string());
        drop(ConnectingGuard { set: &set, addr: "a".into() });
        assert!(set.lock().unwrap().is_empty());
    }

    #[test]
    fn listen_address_is_normalized_to_https() {
        let id = Arc::new(NodeIdentity::generate().unwrap());
        assert_eq!(NetConfig::new("http://x:9/", id).listen_addr, "https://x:9");
    }
}
