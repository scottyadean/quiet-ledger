//! Transport security for node-to-node gRPC.
//!
//! - TLS 1.3 only, and the only key exchange offered or accepted is the hybrid
//!   X25519MLKEM768 (classical X25519 + FIPS 203 ML-KEM-768). A peer that cannot
//!   do the post-quantum exchange fails the handshake; there is no fallback.
//! - Mutual TLS with self-generated node identities instead of a certificate
//!   authority. A node's id is a hash of its certificate. Peers may be pinned
//!   by id (`https://host:port#<node-id>`); unpinned peers are still encrypted
//!   and their id is recorded, but the first contact is not authenticated.
//! - Certificates are Ed25519, which is not quantum-safe. That only matters
//!   for an attacker with a quantum computer during the live handshake;
//!   recorded traffic stays protected by the ML-KEM key exchange.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_stream::Stream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::Connected;
use tonic::transport::{Channel, Endpoint, Uri};

use ql_core::hash::sha512;

const NODE_ID_DOMAIN: &[u8] = b"QL-NODE-ID-v1";
/// Node id length in bytes (hex is twice this).
pub const NODE_ID_LEN: usize = 32;
/// Server name sent in TLS. Peers are authenticated by node id, not by name.
const TLS_SERVER_NAME: &str = "ql-node";
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Node id: first 32 bytes of SHA-512(domain || certificate DER), hex encoded.
pub fn node_id_of(cert: &CertificateDer<'_>) -> String {
    hex::encode(&sha512(&[NODE_ID_DOMAIN, cert.as_ref()])[..NODE_ID_LEN])
}

/// The only key exchange group: hybrid X25519 + ML-KEM-768.
fn pq_provider() -> Arc<CryptoProvider> {
    provider_with(vec![aws_lc_rs::kx_group::X25519MLKEM768])
}

fn provider_with(kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider { kx_groups, ..aws_lc_rs::default_provider() })
}

#[derive(Serialize, Deserialize)]
struct IdentityFile {
    #[serde(with = "ql_core::hex_bytes")]
    cert_der: Vec<u8>,
    #[serde(with = "ql_core::hex_bytes")]
    key_pkcs8: Vec<u8>,
}

/// This node's transport identity: a self-signed certificate and its key.
/// `Debug` shows only the node id, never the key.
pub struct NodeIdentity {
    cert: CertificateDer<'static>,
    key_pkcs8: Vec<u8>,
    node_id: String,
}

impl std::fmt::Debug for NodeIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NodeIdentity({})", self.node_id)
    }
}

impl NodeIdentity {
    pub fn generate() -> Result<Self, String> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(|e| e.to_string())?;
        let params = rcgen::CertificateParams::new(vec![TLS_SERVER_NAME.to_string()]).map_err(|e| e.to_string())?;
        let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
        Ok(Self::from_parts(cert.der().to_vec(), key.serialize_der()))
    }

    fn from_parts(cert_der: Vec<u8>, key_pkcs8: Vec<u8>) -> Self {
        let cert = CertificateDer::from(cert_der);
        let node_id = node_id_of(&cert);
        NodeIdentity { cert, key_pkcs8, node_id }
    }

    /// Load the identity from `path`, creating it (mode 0600) if missing.
    /// It is not password-protected: a node must restart unattended, and the
    /// key only identifies the node on the network; it cannot move funds.
    pub fn load_or_create(path: &Path) -> Result<Self, String> {
        if path.exists() {
            let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            let f: IdentityFile = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
            return Ok(Self::from_parts(f.cert_der, f.key_pkcs8));
        }
        let id = Self::generate()?;
        let f = IdentityFile { cert_der: id.cert.to_vec(), key_pkcs8: id.key_pkcs8.clone() };
        let json = serde_json::to_string_pretty(&f).map_err(|e| e.to_string())?;
        write_private(path, json.as_bytes()).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(id)
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_pkcs8.clone()))
    }

    pub fn server_config(&self) -> Result<Arc<ServerConfig>, String> {
        let provider = pq_provider();
        let verifier = Arc::new(AnyPeerCert { algs: provider.signature_verification_algorithms });
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![self.cert.clone()], self.key())
            .map_err(|e| e.to_string())?;
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        Ok(Arc::new(cfg))
    }

    pub fn client_config(&self) -> Result<Arc<ClientConfig>, String> {
        self.client_config_with(pq_provider())
    }

    fn client_config_with(&self, provider: Arc<CryptoProvider>) -> Result<Arc<ClientConfig>, String> {
        let verifier = Arc::new(AnyPeerCert { algs: provider.signature_verification_algorithms });
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(vec![self.cert.clone()], self.key())
            .map_err(|e| e.to_string())?;
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        Ok(Arc::new(cfg))
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(bytes)
}

/// Accepts any self-signed peer certificate, but still requires the peer to
/// prove it holds the certificate's key (the TLS 1.3 handshake signature).
/// Who the peer is gets decided by node id after the handshake.
#[derive(Debug)]
struct AnyPeerCert {
    algs: WebPkiSupportedAlgorithms,
}

fn tls12_refused() -> rustls::Error {
    rustls::Error::General("TLS 1.2 is not supported".into())
}

impl ServerCertVerifier for AnyPeerCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(tls12_refused())
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(msg, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

impl ClientCertVerifier for AnyPeerCert {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(tls12_refused())
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(msg, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Authenticated identity of the remote end of an inbound connection,
/// available to gRPC handlers as a request extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    pub node_id: String,
    pub remote: Option<SocketAddr>,
}

/// An accepted TLS connection, tagged with the peer's node id.
pub struct TlsConn {
    stream: tokio_rustls::server::TlsStream<TcpStream>,
    peer: PeerIdentity,
}

impl Connected for TlsConn {
    type ConnectInfo = PeerIdentity;

    fn connect_info(&self) -> PeerIdentity {
        self.peer.clone()
    }
}

impl AsyncRead for TlsConn {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsConn {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

fn first_cert_id(certs: Option<&[CertificateDer<'_>]>) -> Option<String> {
    certs.and_then(|c| c.first()).map(node_id_of)
}

/// Accept TCP connections and complete the TLS handshake for each in its own
/// task, so a slow or failing client cannot stall others. Yields only
/// connections that completed the post-quantum handshake with a client cert.
pub fn incoming(listener: TcpListener, config: Arc<ServerConfig>) -> impl Stream<Item = io::Result<TlsConn>> {
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let acceptor = TlsAcceptor::from(config);
    tokio::spawn(async move {
        loop {
            let (tcp, remote) = match listener.accept().await {
                Ok(x) => x,
                Err(e) => {
                    eprintln!("accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let (acceptor, tx) = (acceptor.clone(), tx.clone());
            tokio::spawn(async move {
                let Ok(Ok(stream)) = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await else {
                    return; // handshake failed or timed out (e.g. no post-quantum support)
                };
                let Some(node_id) = first_cert_id(stream.get_ref().1.peer_certificates()) else {
                    return;
                };
                let conn = TlsConn { stream, peer: PeerIdentity { node_id, remote: Some(remote) } };
                let _ = tx.send(Ok(conn)).await;
            });
        }
    });
    ReceiverStream::new(rx)
}

/// Split `https://host:port#<node-id>` into the address and an optional pinned id.
pub fn parse_peer(spec: &str) -> (String, Option<String>) {
    let spec = spec.trim();
    let (addr, pin) = match spec.split_once('#') {
        Some((a, p)) if !p.is_empty() => (a, Some(p.to_ascii_lowercase())),
        Some((a, _)) => (a, None),
        None => (spec, None),
    };
    (normalize_addr(addr), pin)
}

/// Canonical peer address: https scheme, no trailing slash.
pub fn normalize_addr(addr: &str) -> String {
    let a = addr.trim().trim_end_matches('/');
    if a.is_empty() {
        return String::new();
    }
    let rest = a.strip_prefix("https://").or_else(|| a.strip_prefix("http://")).unwrap_or(a);
    format!("https://{rest}")
}

/// Open a gRPC channel to `addr` over post-quantum TLS. Returns the channel and
/// the peer's node id. If `expected_id` is set, any other id is refused, on
/// this connection and on every later reconnect of the channel.
pub async fn connect_channel(
    addr: &str,
    expected_id: Option<String>,
    config: Arc<ClientConfig>,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<(Channel, String), String> {
    let seen_id: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let slot = seen_id.clone();
    let connector = TlsConnector::from(config);
    let service = tower::service_fn(move |uri: Uri| {
        let (connector, expected, slot) = (connector.clone(), expected_id.clone(), slot.clone());
        async move {
            let host = uri.host().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "address has no host"))?;
            let port = uri.port_u16().unwrap_or(443);
            let tcp = TcpStream::connect((host.trim_start_matches('[').trim_end_matches(']'), port)).await?;
            let name = ServerName::try_from(TLS_SERVER_NAME).expect("static name is valid");
            let stream = connector.connect(name, tcp).await?;
            let id = first_cert_id(stream.get_ref().1.peer_certificates())
                .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "peer sent no certificate"))?;
            if let Some(want) = &expected
                && *want != id {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("peer node id {id} does not match pinned {want}"),
                    ));
                }
            *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(id);
            Ok::<_, io::Error>(TokioIo::new(stream))
        }
    });
    let channel = Endpoint::from_shared(addr.to_string())
        .map_err(|e| format!("bad peer address {addr}: {e}"))?
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .connect_with_connector(service)
        .await
        .map_err(|e| {
            let detail = std::error::Error::source(&e).map(|s| s.to_string()).unwrap_or_default();
            format!("cannot connect to {addr}: {e} {detail}").trim_end().to_string()
        })?;
    let id = seen_id.lock().unwrap_or_else(|e| e.into_inner()).clone().ok_or("TLS handshake produced no node id")?;
    Ok((channel, id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_stable_across_reload() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node_identity.json");
        let a = NodeIdentity::load_or_create(&path).unwrap();
        let b = NodeIdentity::load_or_create(&path).unwrap();
        assert_eq!(a.node_id(), b.node_id());
        assert_eq!(a.node_id().len(), NODE_ID_LEN * 2);
        assert_ne!(a.node_id(), NodeIdentity::generate().unwrap().node_id());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn configs_build_and_offer_only_pq_and_tls13() {
        let id = NodeIdentity::generate().unwrap();
        let c = id.client_config().unwrap();
        assert_eq!(c.crypto_provider().kx_groups.len(), 1);
        assert_eq!(c.crypto_provider().kx_groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
        id.server_config().unwrap();
    }

    /// Connect a raw TLS client with `client_cfg` to a server running `incoming`.
    async fn handshake_with(client_cfg: Arc<ClientConfig>) -> io::Result<(Option<rustls::NamedGroup>, String)> {
        let server = NodeIdentity::generate().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut accepted = Box::pin(incoming(listener, server.server_config().unwrap()));
        let accept = tokio::spawn(async move {
            use tokio_stream::StreamExt;
            accepted.next().await.map(|c| c.map(|c| c.peer.node_id))
        });
        let tcp = TcpStream::connect(addr).await?;
        let stream = TlsConnector::from(client_cfg).connect(ServerName::try_from(TLS_SERVER_NAME).unwrap(), tcp).await?;
        let group = stream.get_ref().1.negotiated_key_exchange_group().map(|g| g.name());
        let server_saw = tokio::time::timeout(Duration::from_secs(5), accept).await.unwrap().unwrap().unwrap()?;
        Ok((group, server_saw))
    }

    #[tokio::test]
    async fn handshake_uses_hybrid_post_quantum_key_exchange_and_mutual_auth() {
        let client = NodeIdentity::generate().unwrap();
        let (group, server_saw) = handshake_with(client.client_config().unwrap()).await.unwrap();
        assert_eq!(group, Some(rustls::NamedGroup::X25519MLKEM768));
        assert_eq!(server_saw, client.node_id(), "server learned the client's node id");
    }

    #[tokio::test]
    async fn classical_only_client_is_refused() {
        let client = NodeIdentity::generate().unwrap();
        let classical = client.client_config_with(provider_with(vec![aws_lc_rs::kx_group::X25519])).unwrap();
        assert!(handshake_with(classical).await.is_err(), "X25519-only handshake must fail");
    }

    #[test]
    fn peer_spec_parsing() {
        assert_eq!(parse_peer("http://a:1/"), ("https://a:1".into(), None));
        assert_eq!(parse_peer("a:1#ABCD"), ("https://a:1".into(), Some("abcd".into())));
        assert_eq!(parse_peer("https://a:1#"), ("https://a:1".into(), None));
        assert_eq!(normalize_addr(""), "");
    }
}
