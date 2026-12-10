//! Peer-to-peer networking over gRPC: handshake, block sync, and gossip.
//!
//! Gossip is announce-then-fetch: a node sends peers only the 64-byte ids of
//! new transfers, finality votes and slashing evidence plus its chain status;
//! a peer fetches what it has not seen and syncs blocks if the sender's chain
//! ranks higher. Each item is forwarded once, to every peer except the one it
//! came from.
//!
//! Ranking follows the ledger's fork choice: highest justified checkpoint,
//! then most work. A peer whose finalized checkpoint is above ours first
//! sends a finality certificate, so a node can adopt the boundary even when
//! the blocks that carried the votes were orphaned.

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

use ql_ledger::{Block, FinalityCertificate, FinalityError, LedgerError, SignedVote, SlashEvidence};
use ql_ledger::finality::CertLink;
use ql_core::SignedTransfer;

use crate::core::{Event, NodeCore, Source, work_from_bytes, work_to_bytes};
use crate::proto::node_client::NodeClient;
use crate::proto::node_server::{Node as NodeRpc, NodeServer};
use crate::proto::{
    AnnounceRequest, AnnounceResponse, BlockMessage, FinalityMessage, GenesisResponse, GetBlocksRequest,
    GetEvidenceRequest, GetEvidenceResponse, GetFinalityRequest, GetGenesisRequest, GetSnapshotRequest,
    GetTransfersRequest, GetTransfersResponse, GetVotesRequest, GetVotesResponse, HandshakeRequest, HandshakeResponse,
    SnapshotMessage,
};
use crate::seen::Id;
use crate::tls::{NodeIdentity, PeerIdentity, connect_channel, incoming, normalize_addr, parse_peer};

/// 6: handshakes carry the oldest version a node still talks to, so releases
/// can overlap during an upgrade (5 added transfer fees, 4 snapshots and
/// checkpoint state roots, 3 finality votes, evidence and certificates).
pub const PROTOCOL_VERSION: u32 = 6;
/// Oldest peer protocol version this release talks to. Raise it only when a
/// message format changes incompatibly; consensus upgrades by height do not
/// need it raised.
pub const MIN_PEER_PROTOCOL_VERSION: u32 = 6;

/// Whether two nodes can talk: each speaks at least the other's minimum.
/// A minimum of 0 (a peer that does not send one) means only its own version.
pub fn versions_compatible(ours: u32, our_min: u32, theirs: u32, their_min: u32) -> bool {
    let their_min = if their_min == 0 { theirs } else { their_min };
    theirs >= our_min && ours >= their_min
}
/// Largest gRPC message accepted or sent. A 256-transfer SLH-DSA block is ~2 MB.
pub const MAX_MESSAGE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_ANNOUNCE_IDS: usize = 1024;
pub const MAX_GET_TRANSFERS: usize = 512;
pub const MAX_GET_VOTES: usize = 512;
/// Block headers per certificate message.
pub const CERT_HEADERS_PER_MESSAGE: usize = 2_000;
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
    pub justified_height: u64,
    pub finalized_height: u64,
    pub strikes: u32,
}

struct Peer {
    client: NodeClient<Channel>,
    node_id: String,
    status: PeerStatus,
    strikes: u32,
}

/// A peer's chain as it last reported it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerStatus {
    pub height: u64,
    pub work: u128,
    pub justified_height: u64,
    pub finalized_height: u64,
}

impl PeerStatus {
    /// Fork-choice rank: justified height, then work.
    pub fn rank(&self) -> (u64, u128) {
        (self.justified_height, self.work)
    }
}

/// True if a peer reporting `peer` has something we should fetch: a
/// better-ranked chain or a higher finalized checkpoint.
pub fn peer_is_ahead(peer: &PeerStatus, our_rank: (u64, u128), our_finalized: u64) -> bool {
    peer.rank() > our_rank || peer.finalized_height > our_finalized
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

/// Should this transfer, vote or evidence error count against the peer that
/// sent it? Invalid signatures or keys are provable misbehaviour; nonce,
/// balance, stale or not-yet-justified failures can happen honestly when two
/// nodes see things in a different order or follow different branches.
pub fn is_misbehaviour(e: &LedgerError) -> bool {
    match e {
        LedgerError::Transfer(_) | LedgerError::WrongChain { .. } | LedgerError::SchemeNotAllowed(_) => true,
        LedgerError::StakingDisabled => true,
        LedgerError::Finality(f) => matches!(
            f,
            FinalityError::Signature(_)
                | FinalityError::WrongGenesis
                | FinalityError::SchemeNotAllowed(_)
                | FinalityError::BadLink
                | FinalityError::NotValidator
                | FinalityError::NotConflicting
                | FinalityError::BadCertificate(_)
        ),
        _ => false,
    }
}

/// Should this block error count against the peer? A block we already have,
/// one whose parent we lack, or one slightly ahead of our clock can happen
/// honestly; anything else means the peer served an invalid block.
pub fn is_block_misbehaviour(e: &LedgerError) -> bool {
    !matches!(
        e,
        LedgerError::DuplicateBlock
            | LedgerError::UnknownParent
            | LedgerError::TimestampInFuture
            | LedgerError::Io(_)
            | LedgerError::ConflictsWithFinalized
            | LedgerError::FinalityConflict(_)
            | LedgerError::Halted(_)
            | LedgerError::NeedsRecovery(_)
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
                height: p.status.height,
                cumulative_work: p.status.work,
                justified_height: p.status.justified_height,
                finalized_height: p.status.finalized_height,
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
            min_protocol_version: MIN_PEER_PROTOCOL_VERSION,
            chain_id: g.chain_id.clone(),
            genesis_hash: g.hash(),
            height: tip.height,
            tip_hash: tip.id.to_vec(),
            listen_addr: self.config.listen_addr.clone(),
            cumulative_work: work_to_bytes(tip.cumulative_work),
            justified_height: tip.justified.height,
            justified_id: tip.justified.id.to_vec(),
            finalized_height: tip.finalized.height,
            finalized_id: tip.finalized.id.to_vec(),
        }
    }

    /// Announce of ids plus our current chain status.
    fn announce_request(&self, ids: GossipIds) -> AnnounceRequest {
        let tip = self.core.tip();
        AnnounceRequest {
            from_addr: self.config.listen_addr.clone(),
            transfer_ids: ids.transfers,
            vote_ids: ids.votes,
            evidence_ids: ids.evidence,
            tip_height: tip.height,
            tip_hash: tip.id.to_vec(),
            cumulative_work: work_to_bytes(tip.cumulative_work),
            justified_height: tip.justified.height,
            justified_id: tip.justified.id.to_vec(),
            finalized_height: tip.finalized.height,
            finalized_id: tip.finalized.id.to_vec(),
        }
    }

    /// Record a peer's reported status; true if it has something to fetch
    /// (a better-ranked chain or a higher finalized checkpoint).
    fn note_peer_tip(&self, addr: &str, status: PeerStatus) -> bool {
        if let Some(p) = lock(&self.peers).get_mut(addr) {
            p.status = status;
        }
        let tip = self.core.tip();
        peer_is_ahead(&status, tip.rank(), tip.finalized.height)
    }

    /// Refuse peers on an incompatible protocol version, another chain or genesis.
    pub fn check_identity(&self, version: u32, min_version: u32, chain_id: &str, genesis_hash: &[u8]) -> Result<(), String> {
        let g = self.core.genesis();
        if !versions_compatible(PROTOCOL_VERSION, MIN_PEER_PROTOCOL_VERSION, version, min_version) {
            return Err(format!(
                "protocol version {version} (talks to {min_version} and up), this node is {PROTOCOL_VERSION} (talks to {MIN_PEER_PROTOCOL_VERSION} and up)"
            ));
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
        self.check_identity(resp.protocol_version, resp.min_protocol_version, &resp.chain_id, &resp.genesis_hash)
            .map_err(|e| format!("refusing {addr}: {e}"))?;

        let status = PeerStatus {
            height: resp.height,
            work: work_from_bytes(&resp.cumulative_work),
            justified_height: resp.justified_height,
            finalized_height: resp.finalized_height,
        };
        let tip = self.core.tip();
        let ahead = peer_is_ahead(&status, tip.rank(), tip.finalized.height);
        if lock(&self.peers).contains_key(&addr) {
            return Ok(());
        }
        lock(&self.peers).insert(addr.clone(), Peer { client: client.clone(), node_id: node_id.clone(), status, strikes: 0 });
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

    /// Fetch and verify the peer's finality certificate, raising our
    /// boundary if it is higher. Returns true if the boundary rose.
    pub async fn fetch_certificate(self: &Arc<Self>, addr: &str) -> Result<bool, String> {
        let mut client = self.client(addr).ok_or_else(|| format!("{addr} is not a peer"))?;
        let mut stream =
            client.get_finality(GetFinalityRequest {}).await.map_err(|e| e.message().to_string())?.into_inner();
        let mut cert = FinalityCertificate { links: Vec::new(), headers: Vec::new() };
        while let Some(msg) = stream.message().await.map_err(|e| e.message().to_string())? {
            let parsed = if !msg.link_json.is_empty() {
                serde_json::from_slice::<CertLink>(&msg.link_json).map(|l| cert.links.push(l))
            } else {
                serde_json::from_slice::<Vec<ql_ledger::BlockHeader>>(&msg.headers_json).map(|h| cert.headers.extend(h))
            };
            if let Err(e) = parsed {
                self.strike(addr, &format!("undecodable certificate: {e}"));
                return Err("peer sent an undecodable certificate".into());
            }
        }
        let core = self.core.clone();
        let result = tokio::task::spawn_blocking(move || core.apply_certificate(cert)).await.map_err(|e| e.to_string())?;
        match result {
            Ok(raised) => Ok(raised),
            Err(e @ LedgerError::FinalityConflict(_)) => {
                eprintln!("FINALITY CONFLICT with {addr}: {e}. This node has stopped following new blocks.");
                Err(e.to_string())
            }
            Err(e) => {
                if is_misbehaviour(&e) {
                    self.strike(addr, &format!("invalid certificate: {e}"));
                }
                Err(format!("certificate rejected: {e}"))
            }
        }
    }

    /// Catch up with a peer: first its finality certificate if its finalized
    /// checkpoint is above ours, then its active chain after the point where
    /// it diverges from ours (found with a block locator). The ledger's fork
    /// choice decides whether we switch to it.
    pub async fn sync_from(self: &Arc<Self>, addr: &str) -> Result<usize, String> {
        let _guard = self.sync_lock.lock().await;
        let peer_finalized = lock(&self.peers).get(addr).map_or(0, |p| p.status.finalized_height);
        if peer_finalized > self.core.tip().finalized.height
            && let Ok(true) = self.fetch_certificate(addr).await
        {
            println!("finalized checkpoint raised to #{} from {addr}'s certificate", self.core.tip().finalized.height);
        }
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
                        // A newer-rules block with real work means the peer
                        // upgraded, not that it misbehaved (the core has logged
                        // the upgrade notice). Stop syncing from it this round.
                        let upgraded =
                            matches!(e, LedgerError::UnknownVersion { .. }) && self.core.upgrade_notice().is_some();
                        if is_block_misbehaviour(&e) && !upgraded {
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
        let status = PeerStatus {
            height: req.tip_height,
            work: work_from_bytes(&req.cumulative_work),
            justified_height: req.justified_height,
            finalized_height: req.finalized_height,
        };
        let ahead = self.note_peer_tip(&from, status);

        let wanted = self.unseen(&req.transfer_ids, MAX_GET_TRANSFERS);
        if !wanted.is_empty() {
            let ids = wanted.iter().map(|i| i.to_vec()).collect();
            match client.get_transfers(GetTransfersRequest { ids }).await {
                Ok(resp) => self.admit_fetched(&from, &wanted, resp.into_inner().transfer_json, Kind::Transfer).await,
                Err(e) => eprintln!("fetching transfers from {from} failed: {}", e.message()),
            }
        }
        let wanted = self.unseen(&req.vote_ids, MAX_GET_VOTES);
        if !wanted.is_empty() {
            let ids = wanted.iter().map(|i| i.to_vec()).collect();
            match client.get_votes(GetVotesRequest { ids }).await {
                Ok(resp) => self.admit_fetched(&from, &wanted, resp.into_inner().vote_json, Kind::Vote).await,
                Err(e) => eprintln!("fetching votes from {from} failed: {}", e.message()),
            }
        }
        let wanted = self.unseen(&req.evidence_ids, MAX_GET_VOTES);
        if !wanted.is_empty() {
            let ids = wanted.iter().map(|i| i.to_vec()).collect();
            match client.get_evidence(GetEvidenceRequest { ids }).await {
                Ok(resp) => self.admit_fetched(&from, &wanted, resp.into_inner().evidence_json, Kind::Evidence).await,
                Err(e) => eprintln!("fetching evidence from {from} failed: {}", e.message()),
            }
        }

        if ahead {
            self.sync_logged(&from).await;
        }
    }

    /// Announced ids we have not seen, at most `max`.
    fn unseen(&self, ids: &[Vec<u8>], max: usize) -> Vec<Id> {
        ids.iter().filter_map(|b| to_id(b)).filter(|id| !self.core.has_seen(id)).take(max).collect()
    }

    async fn admit_fetched(self: &Arc<Self>, from: &str, wanted: &[Id], jsons: Vec<Vec<u8>>, kind: Kind) {
        let core = self.core.clone();
        let wanted = wanted.to_vec();
        let source = Source::Peer(from.to_string());
        // Signature checks are CPU-bound; keep them off the async workers.
        let faults = tokio::task::spawn_blocking(move || {
            let mut faults = Vec::new();
            for json in jsons {
                let admitted = match kind {
                    Kind::Transfer => admit_one::<SignedTransfer>(&json, &wanted, |st| st.id(), |st| {
                        core.submit(st, source.clone()).map(|_| ())
                    }),
                    Kind::Vote => admit_one::<SignedVote>(&json, &wanted, |v| v.id(), |v| {
                        core.submit_vote(v, source.clone()).map(|_| ())
                    }),
                    Kind::Evidence => admit_one::<SlashEvidence>(&json, &wanted, |e| e.id(), |e| {
                        core.submit_evidence(e, source.clone()).map(|_| ())
                    }),
                };
                if let Err(f) = admitted {
                    faults.push(format!("{}: {f}", kind.name()));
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
            let ids = GossipIds::from_events(batch, &from_peer);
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

    /// Announce every pending transfer, vote and evidence id (and our chain
    /// status) to one peer, in chunks.
    fn announce_pending_to(self: &Arc<Self>, addr: &str, client: NodeClient<Channel>) {
        let transfers: Vec<Vec<u8>> = self.core.with_state(|_, m| m.pending().iter().map(|p| p.id.to_vec()).collect());
        let (votes, evidence) = self.core.pending_vote_ids();
        let pending = GossipIds {
            transfers,
            votes: votes.iter().map(|i| i.to_vec()).collect(),
            evidence: evidence.iter().map(|i| i.to_vec()).collect(),
        };
        if pending.is_empty() {
            return;
        }
        for chunk in pending.chunks(MAX_ANNOUNCE_IDS) {
            let req = self.announce_request(chunk);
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
                    let status = PeerStatus {
                        height: resp.height,
                        work: work_from_bytes(&resp.cumulative_work),
                        justified_height: resp.justified_height,
                        finalized_height: resp.finalized_height,
                    };
                    if self.note_peer_tip(&addr, status) {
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
            .check_identity(req.protocol_version, req.min_protocol_version, &req.chain_id, &req.genesis_hash)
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
            min_protocol_version: ours.min_protocol_version,
            chain_id: ours.chain_id,
            genesis_hash: ours.genesis_hash,
            height: ours.height,
            tip_hash: ours.tip_hash,
            cumulative_work: ours.cumulative_work,
            listen_addr: ours.listen_addr,
            justified_height: ours.justified_height,
            justified_id: ours.justified_id,
            finalized_height: ours.finalized_height,
            finalized_id: ours.finalized_id,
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
        if req.transfer_ids.len() + req.vote_ids.len() + req.evidence_ids.len() > MAX_ANNOUNCE_IDS {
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

    async fn get_votes(&self, req: Request<GetVotesRequest>) -> Result<Response<GetVotesResponse>, Status> {
        let ids = request_ids(&req.into_inner().ids, MAX_GET_VOTES)?;
        let vote_json = self.net.core.votes_by_id(&ids).iter().map(json).collect::<Result<Vec<_>, Status>>()?;
        Ok(Response::new(GetVotesResponse { vote_json }))
    }

    async fn get_evidence(&self, req: Request<GetEvidenceRequest>) -> Result<Response<GetEvidenceResponse>, Status> {
        let ids = request_ids(&req.into_inner().ids, MAX_GET_VOTES)?;
        let evidence_json = self.net.core.evidence_by_id(&ids).iter().map(json).collect::<Result<Vec<_>, Status>>()?;
        Ok(Response::new(GetEvidenceResponse { evidence_json }))
    }

    type GetSnapshotStream = SnapshotStream;

    async fn get_snapshot(&self, _: Request<GetSnapshotRequest>) -> Result<Response<SnapshotStream>, Status> {
        let core = self.net.core.clone();
        let bundle = tokio::task::spawn_blocking(move || core.snapshot_bundle())
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .map_err(|e| Status::internal(e.to_string()))?;
        let Some((mut snap, finals)) = bundle else {
            return Err(Status::not_found("no snapshot yet: no checkpoint has been finalized"));
        };
        let recent = std::mem::take(&mut snap.recent);
        let empty = SnapshotMessage { snapshot_json: Vec::new(), block_json: Vec::new(), finals_json: Vec::new() };
        let mut msgs = vec![json(&snap).map(|snapshot_json| SnapshotMessage { snapshot_json, ..empty.clone() })];
        msgs.extend(recent.iter().map(|b| json(b).map(|block_json| SnapshotMessage { block_json, ..empty.clone() })));
        for chunk in finals.chunks(CERT_HEADERS_PER_MESSAGE) {
            msgs.push(json(&chunk).map(|finals_json| SnapshotMessage { finals_json, ..empty.clone() }));
        }
        Ok(Response::new(Box::pin(tokio_stream::iter(msgs))))
    }

    type GetFinalityStream = FinalityStream;

    async fn get_finality(&self, _: Request<GetFinalityRequest>) -> Result<Response<FinalityStream>, Status> {
        let core = self.net.core.clone();
        let cert = tokio::task::spawn_blocking(move || core.certificate()).await.map_err(|e| Status::internal(e.to_string()))?;
        let mut msgs: Vec<Result<FinalityMessage, Status>> = cert
            .links
            .iter()
            .map(|l| json(l).map(|link_json| FinalityMessage { link_json, headers_json: Vec::new() }))
            .collect();
        for chunk in cert.headers.chunks(CERT_HEADERS_PER_MESSAGE) {
            msgs.push(json(&chunk).map(|headers_json| FinalityMessage { link_json: Vec::new(), headers_json }));
        }
        Ok(Response::new(Box::pin(tokio_stream::iter(msgs))))
    }
}

type FinalityStream = Pin<Box<dyn Stream<Item = Result<FinalityMessage, Status>> + Send>>;
type SnapshotStream = Pin<Box<dyn Stream<Item = Result<SnapshotMessage, Status>> + Send>>;

/// Requested ids, at most `max`.
fn request_ids(ids: &[Vec<u8>], max: usize) -> Result<Vec<Id>, Status> {
    if ids.len() > max {
        return Err(Status::invalid_argument(format!("at most {max} ids per request")));
    }
    Ok(ids.iter().filter_map(|b| to_id(b)).collect())
}

/// Ids carried by one announce.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GossipIds {
    pub transfers: Vec<Vec<u8>>,
    pub votes: Vec<Vec<u8>>,
    pub evidence: Vec<Vec<u8>>,
}

impl GossipIds {
    /// Ids from a batch of events, leaving out items that came from `peer`,
    /// at most `MAX_ANNOUNCE_IDS` in total.
    pub fn from_events(batch: &[Event], peer: &Source) -> Self {
        let mut ids = GossipIds::default();
        for e in batch {
            if ids.len() >= MAX_ANNOUNCE_IDS {
                break;
            }
            match e {
                Event::NewTransfer { id, source } if source != peer => ids.transfers.push(id.to_vec()),
                Event::NewVote { id, source } if source != peer => ids.votes.push(id.to_vec()),
                Event::NewEvidence { id, source } if source != peer => ids.evidence.push(id.to_vec()),
                _ => {}
            }
        }
        ids
    }

    pub fn len(&self) -> usize {
        self.transfers.len() + self.votes.len() + self.evidence.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Split into announces of at most `max` ids each.
    pub fn chunks(&self, max: usize) -> Vec<GossipIds> {
        let all: Vec<(u8, &Vec<u8>)> = self
            .transfers
            .iter()
            .map(|i| (0, i))
            .chain(self.votes.iter().map(|i| (1, i)))
            .chain(self.evidence.iter().map(|i| (2, i)))
            .collect();
        all.chunks(max.max(1))
            .map(|c| {
                let mut g = GossipIds::default();
                for (k, id) in c {
                    match k {
                        0 => g.transfers.push((*id).clone()),
                        1 => g.votes.push((*id).clone()),
                        _ => g.evidence.push((*id).clone()),
                    }
                }
                g
            })
            .collect()
    }
}

/// What a fetched gossip item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Transfer,
    Vote,
    Evidence,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Transfer => "transfer",
            Kind::Vote => "vote",
            Kind::Evidence => "evidence",
        }
    }
}

/// Decode one fetched item, check it was requested, and submit it.
/// Returns a fault description if the peer misbehaved.
fn admit_one<T: serde::de::DeserializeOwned>(
    json: &[u8],
    wanted: &[Id],
    id: impl Fn(&T) -> Id,
    submit: impl FnOnce(T) -> Result<(), LedgerError>,
) -> Result<(), String> {
    let item: T = serde_json::from_slice(json).map_err(|e| format!("undecodable: {e}"))?;
    if !wanted.contains(&id(&item)) {
        return Err("not requested".into());
    }
    match submit(item) {
        Err(e) if is_misbehaviour(&e) => Err(format!("invalid: {e}")),
        _ => Ok(()),
    }
}

/// A one-off client for bootstrapping (not a gossip peer).
async fn bootstrap_client(spec: &str, identity: &NodeIdentity) -> Result<NodeClient<Channel>, String> {
    let (addr, pin) = parse_peer(spec);
    let timeout = Duration::from_secs(30);
    let (channel, _) = connect_channel(&addr, pin, identity.client_config()?, timeout, timeout).await?;
    Ok(NodeClient::new(channel).max_decoding_message_size(MAX_MESSAGE_BYTES))
}

/// Fetch a peer's snapshot at its finalized boundary, with the finalized
/// headers below it, for `LedgerStore::create_from_snapshot` (which verifies
/// everything against the genesis before anything is used).
pub async fn fetch_snapshot(
    spec: &str,
    identity: &NodeIdentity,
) -> Result<(ql_ledger::Snapshot, Vec<ql_ledger::FinalHeader>), String> {
    let mut client = bootstrap_client(spec, identity).await?;
    let mut stream =
        client.get_snapshot(GetSnapshotRequest {}).await.map_err(|e| e.message().to_string())?.into_inner();
    let (mut snap, mut finals): (Option<ql_ledger::Snapshot>, Vec<ql_ledger::FinalHeader>) = (None, Vec::new());
    let mut recent = Vec::new();
    while let Some(msg) = stream.message().await.map_err(|e| e.message().to_string())? {
        let bad = |e: serde_json::Error| format!("undecodable snapshot from peer: {e}");
        if !msg.snapshot_json.is_empty() {
            snap = Some(serde_json::from_slice(&msg.snapshot_json).map_err(bad)?);
        } else if !msg.block_json.is_empty() {
            recent.push(serde_json::from_slice::<Block>(&msg.block_json).map_err(bad)?);
        } else {
            finals.extend(serde_json::from_slice::<Vec<ql_ledger::FinalHeader>>(&msg.finals_json).map_err(bad)?);
        }
    }
    let mut snap = snap.ok_or("peer sent no snapshot")?;
    snap.recent = recent;
    Ok((snap, finals))
}

/// Fetch a genesis from `addr` for bootstrapping, accepting it only if its
/// hash equals `expected_hash` (obtained out of band from a trusted source).
pub async fn fetch_genesis(
    spec: &str,
    expected_hash: &[u8],
    identity: &NodeIdentity,
) -> Result<ql_ledger::Genesis, String> {
    let mut client = bootstrap_client(spec, identity).await?;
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
    fn protocol_versions_overlap_by_minimum() {
        assert!(versions_compatible(6, 6, 6, 6));
        assert!(versions_compatible(7, 6, 6, 6), "a newer node still talks to the old minimum");
        assert!(versions_compatible(6, 6, 7, 6), "and the old node to it");
        assert!(!versions_compatible(7, 7, 6, 6), "below our minimum");
        assert!(!versions_compatible(6, 6, 8, 7), "we are below theirs");
        assert!(!versions_compatible(6, 6, 5, 0), "an old peer without a minimum");
        assert!(!versions_compatible(6, 5, 7, 0), "a peer without a minimum talks only its own version");
        assert!(versions_compatible(6, 5, 6, 0));
    }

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
        assert!(!is_block_misbehaviour(&LedgerError::ConflictsWithFinalized), "honest minority fork");
        assert!(!is_block_misbehaviour(&LedgerError::NeedsRecovery("disk".into())));
        assert!(is_misbehaviour(&LedgerError::Finality(FinalityError::Signature(TransferError::BadSignature))));
        assert!(is_misbehaviour(&LedgerError::Finality(FinalityError::NotValidator)));
        assert!(!is_misbehaviour(&LedgerError::Finality(FinalityError::Stale)), "views differ honestly");
        assert!(!is_misbehaviour(&LedgerError::Finality(FinalityError::SourceNotJustified)));
        for policy in [
            LedgerError::FeeTooLow { min: 1 },
            LedgerError::ReplacementFeeTooLow { min: 1 },
            LedgerError::PoolFull { min_rate: 1 },
            LedgerError::SenderLimit,
        ] {
            assert!(!is_misbehaviour(&policy), "{policy} is local policy");
        }
        assert!(is_block_misbehaviour(&LedgerError::TooManyTransferBytes));
    }

    #[test]
    fn peers_rank_by_justification_then_work() {
        let peer = |j, w, f| PeerStatus { height: 9, work: w, justified_height: j, finalized_height: f };
        assert!(peer_is_ahead(&peer(4, 10, 0), (2, 1_000), 0), "better justified, less work");
        assert!(!peer_is_ahead(&peer(2, 999, 0), (2, 1_000), 0));
        assert!(peer_is_ahead(&peer(2, 1_001, 0), (2, 1_000), 0));
        assert!(peer_is_ahead(&peer(0, 0, 4), (2, 1_000), 2), "higher finalized checkpoint");
    }

    #[test]
    fn gossip_ids_split_into_bounded_announces() {
        let ids = GossipIds { transfers: vec![vec![1]; 3], votes: vec![vec![2]; 2], evidence: vec![vec![3]] };
        let chunks = ids.chunks(4);
        assert_eq!(chunks.len(), 2);
        assert_eq!((chunks[0].transfers.len(), chunks[0].votes.len()), (3, 1));
        assert_eq!((chunks[1].votes.len(), chunks[1].evidence.len()), (1, 1));
        let me = Source::Peer("x".into());
        let batch = vec![
            Event::NewVote { id: [1; 64], source: me.clone() },
            Event::NewVote { id: [2; 64], source: Source::Local },
            Event::NewEvidence { id: [3; 64], source: Source::Local },
        ];
        let from = GossipIds::from_events(&batch, &me);
        assert_eq!((from.votes.len(), from.evidence.len()), (1, 1), "not echoed back to its source");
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
