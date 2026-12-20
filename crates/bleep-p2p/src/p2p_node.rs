//! Top-level P2P node for the BLEEP network.
//!
//! Orchestrates all subsystems:
//! - PeerManager (admission, scoring, banning)
//! - KademliaDHT (peer discovery)
//! - MessageProtocol (encryption, signing, TCP transport)
//! - GossipProtocol (epidemic broadcast)
//! - OnionRouter (anonymous routing)
//!
//! Usage:
//! ```no_run
//! use bleep_p2p::p2p_node::{P2PNode, P2PNodeConfig};
//! use std::net::SocketAddr;
//!
//! #[tokio::main]
//! async fn main() {
//!     let config = P2PNodeConfig::default();
//!     let (node, handle) = P2PNode::start(config).await.unwrap();
//!     // ... use node ...
//! }
//! ```

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use crate::ai_security::PeerScoring;
use crate::error::{P2PError, P2PResult};
use crate::gossip_protocol::GossipProtocol;
use crate::message_protocol::MessageProtocol;
use crate::onion_routing::OnionRouter;
use crate::peer_manager::{IdentityChallenge, PeerEvent, PeerManager, PeerManagerConfig};
use crate::quantum_crypto::NodeIdentity;
use crate::types::{MessageType, NodeId, PeerInfo, SecureMessage};

// ─────────────────────────────────────────────────────────────────────────────
// NODE CONFIG
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct P2PNodeConfig {
    /// Address to bind the TCP listener on.
    pub listen_addr: SocketAddr,
    /// Bootstrap peers (NodeId + addr + public keys).
    pub bootstrap_peers: Vec<BootstrapPeer>,
    /// Peer manager configuration.
    pub peer_manager_config: PeerManagerConfig,
    /// Persistent identity file. `None` generates an ephemeral identity.
    pub identity_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct BootstrapPeer {
    pub addr: SocketAddr,
    pub identity_public_key: Vec<u8>,
    pub sphincs_pubkey: Vec<u8>,
}

impl Default for P2PNodeConfig {
    fn default() -> Self {
        P2PNodeConfig {
            listen_addr: SocketAddr::from(([0, 0, 0, 0], 7700)),
            bootstrap_peers: vec![],
            peer_manager_config: PeerManagerConfig::default(),
            identity_path: None,
        }
    }
}

impl P2PNodeConfig {
    pub fn from_env() -> Result<Self, String> {
        let mut config = Self::default();
        if let Ok(addr) = std::env::var("BLEEP_P2P_LISTEN_ADDR") {
            config.listen_addr = addr
                .parse()
                .map_err(|e| format!("invalid BLEEP_P2P_LISTEN_ADDR: {e}"))?;
        }
        if let Ok(seeds) = std::env::var("BLEEP_P2P_SEEDS") {
            for seed in seeds
                .split(',')
                .map(str::trim)
                .filter(|seed| !seed.is_empty())
            {
                config.bootstrap_peers.push(BootstrapPeer {
                    addr: seed
                        .parse()
                        .map_err(|e| format!("invalid BLEEP_P2P_SEEDS entry '{seed}': {e}"))?,
                    identity_public_key: vec![],
                    sphincs_pubkey: vec![],
                });
            }
        }
        config.identity_path = Some(match std::env::var_os("BLEEP_P2P_IDENTITY_PATH") {
            Some(path) => PathBuf::from(path),
            None => {
                let data_dir = match std::env::var_os("BLEEP_DATA_DIR") {
                    Some(path) => PathBuf::from(path),
                    None => std::env::var_os("HOME")
                        .map(PathBuf::from)
                        .ok_or_else(|| {
                            "HOME or BLEEP_DATA_DIR must be set for persistent P2P identity"
                                .to_string()
                        })?
                        .join(".bleep"),
                };
                data_dir
                    .join("p2p")
                    .join(format!("identity-{}.bin", config.listen_addr.port()))
            }
        });
        Ok(config)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// P2P NODE
// ─────────────────────────────────────────────────────────────────────────────

pub struct P2PNode {
    pub node_id: NodeId,
    pub identity: Arc<NodeIdentity>,
    pub peer_manager: Arc<PeerManager>,
    pub message_protocol: Arc<MessageProtocol>,
    pub gossip: Arc<GossipProtocol>,
    pub onion_router: Arc<OnionRouter>,
    /// High-level anonymous messaging: send circuits + inbound layer dispatch.
    pub dark_routing: Arc<crate::dark_routing::DarkRouting>,
    /// Relay-side hop-by-hop forwarding for onion envelopes.
    pub multi_hop: Arc<crate::multi_hop_routing::MultiHopRouting>,
    /// Inbound messages decoded and verified by MessageProtocol.
    inbound_rx: tokio::sync::Mutex<mpsc::Receiver<(NodeId, SecureMessage, Vec<u8>)>>,
}

impl P2PNode {
    /// Construct and start the node.  Returns the node and a handle to all
    /// background tasks that the caller should await / abort on shutdown.
    pub async fn start(config: P2PNodeConfig) -> P2PResult<(Arc<Self>, NodeHandle)> {
        let identity = Arc::new(match config.identity_path.as_ref() {
            Some(path) => NodeIdentity::load_or_generate(path)?,
            None => NodeIdentity::generate(),
        });
        let node_id = identity.node_id();

        info!(node_id = %node_id, listen = %config.listen_addr, "Starting BLEEP P2P node");

        // Peer manager
        let (peer_manager, mut event_rx) =
            PeerManager::new(node_id.clone(), config.peer_manager_config.clone());

        let (message_protocol, inbound_rx) = MessageProtocol::new(
            identity.identity_keypair.clone(),
            identity.kyber_keypair.clone(),
            peer_manager.clone(),
        );
        message_protocol.set_advertised_addr(config.listen_addr);

        // Gossip
        let gossip = GossipProtocol::new(peer_manager.clone(), message_protocol.clone());

        // Onion router + dark/multi-hop routing
        let scoring = Arc::new(PeerScoring::new());
        let onion_router = Arc::new(OnionRouter::new(
            peer_manager.clone(),
            message_protocol.clone(),
            Arc::clone(&scoring),
        ));
        let dark_routing = Arc::new(crate::dark_routing::DarkRouting::new(
            peer_manager.clone(),
            message_protocol.clone(),
            Arc::clone(&scoring),
        ));
        let multi_hop = Arc::new(crate::multi_hop_routing::MultiHopRouting::new(
            peer_manager.clone(),
            message_protocol.clone(),
            scoring,
        ));

        let node = Arc::new(P2PNode {
            node_id: node_id.clone(),
            identity: identity.clone(),
            peer_manager: peer_manager.clone(),
            message_protocol: message_protocol.clone(),
            gossip: gossip.clone(),
            onion_router,
            dark_routing,
            multi_hop,
            inbound_rx: tokio::sync::Mutex::new(inbound_rx),
        });

        // ── Spawn background tasks ────────────────────────────────────────────

        // 1. TCP listener
        let mp_clone = message_protocol.clone();
        let listen_addr = config.listen_addr;
        let listen_handle = tokio::spawn(async move {
            if let Err(e) = mp_clone.listen(listen_addr).await {
                error!(error = %e, "MessageProtocol listener stopped");
            }
        });

        // 2. Gossip background loop
        let gossip_clone = gossip.clone();
        let gossip_handle = tokio::spawn(async move {
            gossip_clone.run().await;
        });

        // 3. Peer manager maintenance
        peer_manager.clone().spawn_maintenance();

        // 4. Kademlia DHT maintenance
        let dht_clone = peer_manager.dht();
        let dht_handle = tokio::spawn(async move {
            dht_clone.run_maintenance().await;
        });

        // 5. Peer event logger
        let event_handle = tokio::spawn(async move {
            while let Ok(event) = event_rx.recv().await {
                match &event {
                    PeerEvent::Added(id) => info!(peer = %id, "Peer added"),
                    PeerEvent::Removed(id) => info!(peer = %id, "Peer removed"),
                    PeerEvent::Banned(id) => warn!(peer = %id, "Peer banned"),
                    PeerEvent::StatusChanged(id, status) => {
                        info!(peer = %id, status = %status, "Peer status changed")
                    }
                }
            }
        });

        // Bootstrap
        let bootstrap_handle = if config.bootstrap_peers.is_empty() {
            None
        } else {
            let seeds = config.bootstrap_peers.clone();
            let protocol = message_protocol.clone();
            let peer_manager = peer_manager.clone();
            let dht = peer_manager.dht();
            Some(tokio::spawn(async move {
                let mut connected_seeds = HashMap::with_capacity(seeds.len());
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                loop {
                    for seed in &seeds {
                        let connected = connected_seeds
                            .get(&seed.addr)
                            .is_some_and(|peer_id| protocol.has_session(peer_id));
                        if connected {
                            continue;
                        }
                        match protocol.establish_outbound(seed.addr).await {
                            Ok(peer) => {
                                connected_seeds.insert(seed.addr, peer.clone());
                                if let Some(peer_info) = peer_manager.get_peer(&peer) {
                                    dht.bootstrap(std::slice::from_ref(&peer_info)).await;
                                }
                                info!(addr = %seed.addr, peer = %peer, "Connected to bootstrap peer");
                            }
                            Err(error) => {
                                connected_seeds.remove(&seed.addr);
                                warn!(addr = %seed.addr, %error, "Bootstrap peer connection failed; will retry")
                            }
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }))
        };

        let handle = NodeHandle {
            tasks: vec![listen_handle, gossip_handle, dht_handle, event_handle]
                .into_iter()
                .chain(bootstrap_handle)
                .collect(),
        };

        Ok((node, handle))
    }

    // ── PUBLIC API ────────────────────────────────────────────────────────────

    /// Broadcast a message to all connected healthy peers via the gossip protocol.
    pub fn broadcast(&self, message_type: MessageType, payload: Vec<u8>) {
        self.broadcast_with_priority(message_type, payload, false);
    }

    /// Broadcast consensus/control traffic ahead of regular gossip messages.
    pub fn broadcast_priority(&self, message_type: MessageType, payload: Vec<u8>) {
        self.broadcast_with_priority(message_type, payload, true);
    }

    fn broadcast_with_priority(&self, message_type: MessageType, payload: Vec<u8>, priority: bool) {
        let mut nonce = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);
        let msg = SecureMessage {
            version: 1,
            sender_id: self.node_id.clone(),
            message_type,
            payload,
            signature: Vec::new(), // signed per-peer by seal_message
            hop_count: 0,
            nonce,
            timestamp: crate::types::unix_now(),
        };
        if priority {
            self.gossip.enqueue_priority(msg, None);
        } else {
            self.gossip.enqueue(msg, None);
        }
    }

    /// Send an authenticated message directly to one connected peer.
    pub async fn send_to_peer(
        &self,
        peer_id: &NodeId,
        message_type: MessageType,
        payload: Vec<u8>,
    ) -> P2PResult<()> {
        let addr =
            self.peer_manager
                .get_peer_addr(peer_id)
                .ok_or_else(|| P2PError::PeerNotFound {
                    peer_id: peer_id.to_string(),
                })?;
        let message = self
            .message_protocol
            .seal_message(peer_id, message_type, &payload)?;
        self.message_protocol.send_message(addr, &message).await
    }

    /// Receive the next verified inbound message (blocks until one arrives).
    pub async fn recv(&self) -> Option<(NodeId, SecureMessage)> {
        self.inbound_rx
            .lock()
            .await
            .recv()
            .await
            .map(|(sender_id, message, _)| (sender_id, message))
    }

    /// Receive the next authenticated inbound message with its decrypted payload.
    pub async fn recv_with_payload(&self) -> Option<(NodeId, SecureMessage, Vec<u8>)> {
        self.inbound_rx.lock().await.recv().await
    }

    /// Begin verifier-owned authentication of a peer connection.
    pub fn begin_peer_authentication(&self, expected_peer: NodeId) -> P2PResult<IdentityChallenge> {
        self.peer_manager.issue_identity_challenge(expected_peer)
    }

    /// Admit a peer after consuming this node's single-use connection challenge.
    pub async fn connect_peer(
        &self,
        addr: SocketAddr,
        identity_public_key: Vec<u8>,
        sphincs_pubkey: Vec<u8>,
        connection_id: [u8; 16],
        sphincs_signature: &[u8],
    ) -> P2PResult<NodeId> {
        let peer_id = NodeId::from_bytes(&identity_public_key);
        let verified_identity = self.peer_manager.verify_identity_proof(
            connection_id,
            identity_public_key,
            sphincs_pubkey,
            sphincs_signature,
        )?;
        self.peer_manager
            .add_peer(peer_id.clone(), addr, verified_identity)
            .await?;
        Ok(peer_id)
    }

    /// Sign a verifier-generated challenge for peer authentication.
    pub fn make_identity_proof(&self, challenge: &[u8]) -> P2PResult<Vec<u8>> {
        self.identity.sign_sphincs(challenge)
    }

    pub fn peer_count(&self) -> usize {
        self.peer_manager.peer_count()
    }

    pub fn healthy_peer_count(&self) -> usize {
        self.peer_manager.healthy_peers().len()
    }

    pub fn live_healthy_peer_ids(&self, max_age: std::time::Duration) -> Vec<NodeId> {
        self.peer_manager.live_healthy_peer_ids(max_age)
    }

    pub fn live_healthy_peer_count(&self, max_age: std::time::Duration) -> usize {
        self.peer_manager.live_healthy_peer_count(max_age)
    }

    pub async fn find_closest(&self, target: &NodeId, k: usize) -> Vec<PeerInfo> {
        self.peer_manager.find_closest(target, k).await
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// NODE HANDLE
// ─────────────────────────────────────────────────────────────────────────────

/// Holds the JoinHandles for all background tasks spawned by the node.
/// Drop this to cancel all tasks, or call `shutdown()`.
pub struct NodeHandle {
    tasks: Vec<JoinHandle<()>>,
}

impl NodeHandle {
    pub async fn shutdown(self) {
        for task in self.tasks {
            task.abort();
        }
        info!("BLEEP P2P node shut down");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::timeout;

    async fn start_test_node(port: u16) -> (Arc<P2PNode>, NodeHandle) {
        let config = P2PNodeConfig {
            listen_addr: format!("127.0.0.1:{port}").parse().unwrap(),
            bootstrap_peers: vec![],
            peer_manager_config: PeerManagerConfig::default(),
            identity_path: None,
        };
        P2PNode::start(config).await.unwrap()
    }

    async fn start_bootstrap_test_node(
        port: u16,
        seed_ports: &[u16],
    ) -> (Arc<P2PNode>, NodeHandle) {
        let config = P2PNodeConfig {
            listen_addr: format!("127.0.0.1:{port}").parse().unwrap(),
            bootstrap_peers: seed_ports
                .iter()
                .map(|seed_port| BootstrapPeer {
                    addr: format!("127.0.0.1:{seed_port}").parse().unwrap(),
                    identity_public_key: vec![],
                    sphincs_pubkey: vec![],
                })
                .collect(),
            peer_manager_config: PeerManagerConfig::default(),
            identity_path: None,
        };
        P2PNode::start(config).await.unwrap()
    }

    #[tokio::test]
    async fn test_node_starts_and_has_node_id() {
        let (node, handle) = start_test_node(17700).await;
        assert_eq!(node.node_id.as_bytes().len(), 32);
        assert_eq!(node.peer_count(), 0);
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn configured_identity_survives_node_restart() {
        let directory = tempfile::tempdir().unwrap();
        let config = P2PNodeConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            identity_path: Some(directory.path().join("identity.bin")),
            ..P2PNodeConfig::default()
        };
        let (first, first_handle) = P2PNode::start(config.clone()).await.unwrap();
        let first_id = first.node_id.clone();
        let first_key = first.identity.kyber_keypair.public_key.0.clone();
        first_handle.shutdown().await;

        let (restarted, restarted_handle) = P2PNode::start(config).await.unwrap();
        assert_eq!(restarted.node_id, first_id);
        assert_eq!(restarted.identity.kyber_keypair.public_key.0, first_key);
        restarted_handle.shutdown().await;
    }

    #[tokio::test]
    async fn test_make_and_verify_identity_proof() {
        let (node, handle) = start_test_node(17701).await;
        let challenge = b"test-handshake-nonce-12345";
        let proof = node.make_identity_proof(challenge).unwrap();
        assert!(!proof.is_empty());

        // Verify it
        let sphincs_pk = &node.identity.identity_keypair.public_key.0;
        crate::quantum_crypto::sphincs_verify(challenge, &proof, sphincs_pk).unwrap();
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn test_connect_peer_adds_to_manager() {
        let (node_a, handle_a) = start_test_node(17702).await;
        let (node_b, handle_b) = start_test_node(17703).await;

        let b_identity_pk = node_b.identity.identity_keypair.public_key_bytes();
        let b_sphincs_pk = node_b.identity.identity_keypair.public_key.0.clone();
        let expected_peer_id = NodeId::from_bytes(&b_identity_pk);
        let challenge = node_a
            .begin_peer_authentication(expected_peer_id.clone())
            .unwrap();
        let sig = node_b.make_identity_proof(&challenge.nonce).unwrap();

        let peer_id = node_a
            .connect_peer(
                "127.0.0.1:17703".parse().unwrap(),
                b_identity_pk,
                b_sphincs_pk,
                challenge.connection_id,
                &sig,
            )
            .await
            .unwrap();

        assert_eq!(peer_id, expected_peer_id);
        assert_eq!(node_a.peer_count(), 1);
        handle_a.shutdown().await;
        handle_b.shutdown().await;
    }

    #[tokio::test]
    async fn test_bootstrap_peer_is_dialed_and_admitted() {
        let (node_b, handle_b) = start_test_node(17706).await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let config = P2PNodeConfig {
            listen_addr: "127.0.0.1:17707".parse().unwrap(),
            bootstrap_peers: vec![BootstrapPeer {
                addr: "127.0.0.1:17706".parse().unwrap(),
                identity_public_key: vec![],
                sphincs_pubkey: vec![],
            }],
            peer_manager_config: PeerManagerConfig::default(),
            identity_path: None,
        };
        let (node_a, handle_a) = P2PNode::start(config).await.unwrap();

        timeout(Duration::from_secs(30), async {
            loop {
                if node_a.peer_count() == 1 && node_b.peer_count() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("bootstrap peer should be admitted through the outbound handshake");

        timeout(Duration::from_secs(5), async {
            loop {
                if node_b.peer_count() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("bootstrap peer should be admitted on the accepting node");

        assert_eq!(node_b.peer_count(), 1);
        let closest = node_a.peer_manager.find_closest(&node_b.node_id, 1).await;
        assert_eq!(closest.first().map(|peer| &peer.id), Some(&node_b.node_id));

        handle_a.shutdown().await;
        handle_b.shutdown().await;
    }

    #[tokio::test]
    async fn test_three_nodes_exchange_authenticated_gossip() {
        let node1_port = 17710;
        let (node1, handle1) = start_test_node(node1_port).await;
        let node2_port = 17711;
        let (node2, handle2) = start_bootstrap_test_node(node2_port, &[node1_port]).await;
        let (node3, handle3) = start_bootstrap_test_node(17712, &[node1_port, node2_port]).await;

        timeout(Duration::from_secs(30), async {
            loop {
                let connected = node1.peer_count() == 2
                    && node2.peer_count() == 2
                    && node3.peer_count() == 2
                    && node1.message_protocol.has_session(&node2.node_id)
                    && node1.message_protocol.has_session(&node3.node_id)
                    && node2.message_protocol.has_session(&node1.node_id)
                    && node2.message_protocol.has_session(&node3.node_id)
                    && node3.message_protocol.has_session(&node1.node_id)
                    && node3.message_protocol.has_session(&node2.node_id);
                if connected {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("all three nodes should establish authenticated sessions");

        let messages = [
            (MessageType::Transaction, b"transaction payload".as_slice()),
            (MessageType::Block, b"block payload".as_slice()),
            (
                MessageType::SigAvailability,
                b"signature availability payload".as_slice(),
            ),
        ];
        let nodes = [&node1, &node2, &node3];
        for (source_index, source) in nodes.iter().enumerate() {
            for (message_type, payload) in &messages {
                source.broadcast(message_type.clone(), payload.to_vec());

                for (receiver_index, receiver) in nodes.iter().enumerate() {
                    if source_index == receiver_index {
                        continue;
                    }

                    let (sender_id, message, plaintext) =
                        timeout(Duration::from_secs(10), receiver.recv_with_payload())
                            .await
                            .expect("peer should receive authenticated gossip")
                            .expect("inbound channel should remain open");

                    assert_eq!(sender_id, source.node_id);
                    assert_eq!(message.sender_id, source.node_id);
                    assert_eq!(message.message_type, *message_type);
                    assert_eq!(plaintext, *payload);
                }
            }
        }

        node1
            .send_to_peer(
                &node2.node_id,
                MessageType::Custom("direct-test".into()),
                b"unicast payload".to_vec(),
            )
            .await
            .expect("direct message should send to connected peer");
        let (sender_id, message, plaintext) =
            timeout(Duration::from_secs(10), node2.recv_with_payload())
                .await
                .expect("target should receive direct message")
                .expect("target inbound channel should remain open");
        assert_eq!(sender_id, node1.node_id);
        assert_eq!(
            message.message_type,
            MessageType::Custom("direct-test".into())
        );
        assert_eq!(plaintext, b"unicast payload".to_vec());
        assert!(
            timeout(Duration::from_millis(250), node3.recv_with_payload())
                .await
                .is_err(),
            "direct message must not be broadcast to other peers"
        );

        handle1.shutdown().await;
        handle2.shutdown().await;
        handle3.shutdown().await;
    }

    #[tokio::test]
    async fn test_broadcast_enqueues_in_gossip() {
        let (node, handle) = start_test_node(17704).await;
        node.broadcast(MessageType::Transaction, b"tx_data".to_vec());
        // pending queue should have 1 item
        assert_eq!(node.gossip.pending.lock().len(), 1);
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn test_node_accepts_tcp_connections() {
        let (_node, handle) = start_test_node(17705).await;
        // Just verify the port is bound
        let result = timeout(
            Duration::from_millis(200),
            tokio::net::TcpStream::connect("127.0.0.1:17705"),
        )
        .await;
        assert!(result.is_ok(), "TCP connect should succeed");
        handle.shutdown().await;
    }
}
