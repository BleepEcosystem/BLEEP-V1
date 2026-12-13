//! Production peer manager for bleep-p2p.
//!
//! Responsibilities:
//! - Lifecycle management (add, remove, ban, prune)
//! - Quantum-secure identity verification on admission
//! - Continuous AI-driven trust scoring
//! - Sybil detection via subnet clustering
//! - Kademlia DHT integration for distributed peer discovery
//! - Mesh broadcast of peer events

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use tokio::sync::broadcast;
use tokio::time::interval;
use tracing::{info, warn};

use crate::ai_security::{
    AnomalyDetector, PeerScoring, SybilDetector, TRUST_HEALTHY_THRESHOLD,
    TRUST_SUSPICIOUS_THRESHOLD,
};
use crate::error::{P2PError, P2PResult};
use crate::kademlia_dht::KademliaDht;
use crate::quantum_crypto::sphincs_verify;
use crate::types::{unix_now, NodeId, PeerInfo, PeerStatus};

const IDENTITY_CHALLENGE_TTL: Duration = Duration::from_secs(10);
const MAX_PENDING_IDENTITY_CHALLENGES: usize = 4096;

#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct IdentityChallenge {
    pub connection_id: [u8; 16],
    pub nonce: [u8; 32],
}

struct PendingIdentityChallenge {
    expected_peer: NodeId,
    nonce: [u8; 32],
    expires_at: Instant,
}

pub struct VerifiedPeerIdentity {
    id: NodeId,
    identity_public_key: Vec<u8>,
    sphincs_public_key: Vec<u8>,
}

// ─────────────────────────────────────────────────────────────────────────────
// PEER EVENTS
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub enum PeerEvent {
    Added(NodeId),
    Removed(NodeId),
    StatusChanged(NodeId, PeerStatus),
    Banned(NodeId),
}

// ─────────────────────────────────────────────────────────────────────────────
// PEER MANAGER CONFIG
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct PeerManagerConfig {
    /// Maximum total peers maintained.
    pub max_peers: usize,
    /// How often to run the maintenance sweep (prune, re-score).
    pub maintenance_interval: Duration,
    /// Minimum trust score to remain in the peer table.
    pub min_trust_score: f64,
    /// Age in seconds after which a peer not seen is evicted.
    pub peer_eviction_age_secs: u64,
}

impl Default for PeerManagerConfig {
    fn default() -> Self {
        PeerManagerConfig {
            max_peers: 250,
            maintenance_interval: Duration::from_secs(30),
            min_trust_score: 20.0,
            peer_eviction_age_secs: 3600,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// PEER MANAGER
// ─────────────────────────────────────────────────────────────────────────────

pub struct PeerManager {
    config: PeerManagerConfig,
    /// The live peer table — NodeId → PeerInfo.
    peers: DashMap<NodeId, PeerInfo>,
    /// Explicitly banned peers (persist across restarts conceptually).
    banned: DashMap<NodeId, u64>,
    /// Connection ID → verifier-generated challenge, consumed on proof check.
    pending_challenges: DashMap<[u8; 16], PendingIdentityChallenge>,
    dht: Arc<KademliaDht>,
    scoring: Arc<PeerScoring>,
    sybil: Arc<SybilDetector>,
    anomaly: Arc<AnomalyDetector>,
    event_tx: broadcast::Sender<PeerEvent>,
}

impl PeerManager {
    /// Construct a new PeerManager.
    pub fn new(
        local_id: NodeId,
        config: PeerManagerConfig,
    ) -> (Arc<Self>, broadcast::Receiver<PeerEvent>) {
        let (tx, rx) = broadcast::channel(1024);
        let dht = Arc::new(KademliaDht::new(local_id));
        let pm = Arc::new(PeerManager {
            config,
            peers: DashMap::new(),
            banned: DashMap::new(),
            pending_challenges: DashMap::new(),
            dht,
            scoring: Arc::new(PeerScoring::new()),
            sybil: Arc::new(SybilDetector::new()),
            anomaly: Arc::new(AnomalyDetector::new()),
            event_tx: tx,
        });
        (pm, rx)
    }

    // ── ADMISSION ─────────────────────────────────────────────────────────────

    /// Create a verifier-owned, single-use identity challenge for one connection.
    pub fn issue_identity_challenge(&self, expected_peer: NodeId) -> P2PResult<IdentityChallenge> {
        let now = Instant::now();
        self.pending_challenges
            .retain(|_, pending| pending.expires_at > now);
        if self.pending_challenges.len() >= MAX_PENDING_IDENTITY_CHALLENGES {
            return Err(P2PError::AuthenticationFailed);
        }
        let mut connection_id = [0; 16];
        let mut nonce = [0; 32];
        let mut rng = rand::thread_rng();
        loop {
            rand::RngCore::fill_bytes(&mut rng, &mut connection_id);
            if !self.pending_challenges.contains_key(&connection_id) {
                break;
            }
        }
        rand::RngCore::fill_bytes(&mut rng, &mut nonce);
        self.pending_challenges.insert(
            connection_id,
            PendingIdentityChallenge {
                expected_peer,
                nonce,
                expires_at: now + IDENTITY_CHALLENGE_TTL,
            },
        );
        Ok(IdentityChallenge {
            connection_id,
            nonce,
        })
    }

    /// Consume the challenge for `connection_id` and verify the peer's proof.
    pub fn verify_identity_proof(
        &self,
        connection_id: [u8; 16],
        identity_public_key: Vec<u8>,
        sphincs_public_key: Vec<u8>,
        signature: &[u8],
    ) -> P2PResult<VerifiedPeerIdentity> {
        let (_, pending) = self
            .pending_challenges
            .remove(&connection_id)
            .ok_or(P2PError::AuthenticationFailed)?;
        if pending.expires_at <= Instant::now()
            || NodeId::from_bytes(&identity_public_key) != pending.expected_peer
            || identity_public_key != sphincs_public_key
        {
            return Err(P2PError::AuthenticationFailed);
        }
        sphincs_verify(&pending.nonce, signature, &sphincs_public_key)
            .map_err(|_| P2PError::AuthenticationFailed)?;
        Ok(VerifiedPeerIdentity {
            id: pending.expected_peer,
            identity_public_key,
            sphincs_public_key,
        })
    }

    /// Admit a new peer after full verification.
    ///
    /// Steps:
    /// 1. Check the peer is not banned.
    /// 2. Sybil detection on the remote address.
    /// 3. Bind the peer ID and both public-key fields to the verified signer.
    /// 4. Compute initial trust score.
    /// 5. Insert into peer table and DHT without replacing an existing peer.
    pub async fn add_peer(
        &self,
        id: NodeId,
        addr: SocketAddr,
        verified_identity: VerifiedPeerIdentity,
    ) -> P2PResult<()> {
        // Check bans before any admission work.
        if self.banned.contains_key(&id) {
            return Err(P2PError::PeerBanned {
                peer_id: id.to_string(),
            });
        }

        let identity_public_key = verified_identity.identity_public_key;
        let sphincs_pubkey = verified_identity.sphincs_public_key;
        if verified_identity.id != id
            || NodeId::from_bytes(&identity_public_key) != id
            || identity_public_key != sphincs_pubkey
        {
            return Err(P2PError::AuthenticationFailed);
        }
        if self.peers.contains_key(&id) {
            return Err(P2PError::PeerAlreadyPresent(id));
        }

        // Max peers guard
        if self.peers.len() >= self.config.max_peers {
            // Evict the lowest-scoring non-banned peer to make room
            self.evict_lowest_scored_peer().await;
        }

        // Sybil check
        if self.sybil.register(&id, &addr) {
            return Err(P2PError::SybilDetected {
                peer_id: id.to_string(),
            });
        }

        // Build PeerInfo and score
        let mut peer = PeerInfo::new(id.clone(), addr, identity_public_key, sphincs_pubkey);
        let score = self.scoring.calculate_score(&id);
        peer.trust_score = score;
        peer.status = if score >= TRUST_HEALTHY_THRESHOLD {
            PeerStatus::Healthy
        } else if score >= TRUST_SUSPICIOUS_THRESHOLD {
            PeerStatus::Suspicious
        } else {
            PeerStatus::Malicious
        };

        // Atomically refuse duplicate admission; the early check avoids wasted
        // work while the entry check prevents a concurrent overwrite.
        match self.peers.entry(id.clone()) {
            dashmap::mapref::entry::Entry::Occupied(_) => {
                self.sybil.deregister(&id, &addr);
                return Err(P2PError::PeerAlreadyPresent(id));
            }
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                entry.insert(peer.clone());
            }
        }
        self.dht.add_peer(peer.clone()).await;
        self.dht.store_peer_addr(&id, &addr);

        let _ = self.event_tx.send(PeerEvent::Added(id.clone()));
        info!(peer_id = %id, addr = %addr, score = %score, "Peer admitted");
        Ok(())
    }

    // ── REMOVAL / BANNING ─────────────────────────────────────────────────────

    pub async fn remove_peer(&self, id: &NodeId) {
        if let Some((_, peer)) = self.peers.remove(id) {
            self.sybil.deregister(id, &peer.addr);
            self.dht.remove_peer(id).await;
            let _ = self.event_tx.send(PeerEvent::Removed(id.clone()));
            info!(peer_id = %id, "Peer removed");
        }
    }

    pub async fn ban_peer(&self, id: &NodeId) {
        self.remove_peer(id).await;
        self.banned.insert(id.clone(), unix_now());
        self.scoring.remove(id);
        let _ = self.event_tx.send(PeerEvent::Banned(id.clone()));
        warn!(peer_id = %id, "Peer banned");
    }

    pub fn is_banned(&self, id: &NodeId) -> bool {
        self.banned.contains_key(id)
    }

    // ── INTERACTION RECORDING ─────────────────────────────────────────────────

    pub fn record_success(&self, id: &NodeId) {
        self.scoring.record_success(id);
        if let Some(mut peer) = self.peers.get_mut(id) {
            peer.record_success();
            peer.trust_score = self.scoring.calculate_score(id);
        }
    }

    pub fn record_failure(&self, id: &NodeId) {
        self.scoring.record_failure(id);
        if let Some(mut peer) = self.peers.get_mut(id) {
            peer.record_failure();
            peer.trust_score = self.scoring.calculate_score(id);
        }
    }

    pub fn record_message(&self, id: &NodeId) {
        self.scoring.record_message(id);
    }

    pub fn record_latency(&self, id: &NodeId, latency_ms: u32) {
        self.scoring.record_latency(id, latency_ms);
    }

    pub fn check_message_anomaly(
        &self,
        _id: &NodeId,
        payload: &[u8],
        hop_count: u8,
    ) -> Option<String> {
        self.anomaly.check_message(payload, hop_count)
    }

    pub fn touch(&self, id: &NodeId) {
        if let Some(mut peer) = self.peers.get_mut(id) {
            peer.touch();
        }
    }

    // ── QUERIES ───────────────────────────────────────────────────────────────

    pub fn get_peer(&self, id: &NodeId) -> Option<PeerInfo> {
        self.peers.get(id).map(|p| p.clone())
    }

    pub fn get_peer_addr(&self, id: &NodeId) -> Option<SocketAddr> {
        self.peers.get(id).map(|p| p.addr)
    }

    /// Refresh a reconnected peer's routing information without admitting a
    /// different identity or overwriting its trust state.
    pub fn refresh_peer_addr(&self, id: &NodeId, addr: SocketAddr) -> bool {
        let Some(mut peer) = self.peers.get_mut(id) else {
            return false;
        };
        peer.addr = addr;
        peer.touch();
        drop(peer);
        self.dht.store_peer_addr(id, &addr);
        true
    }

    pub fn all_peers(&self) -> Vec<PeerInfo> {
        self.peers.iter().map(|e| e.value().clone()).collect()
    }

    pub fn healthy_peers(&self) -> Vec<PeerInfo> {
        self.peers
            .iter()
            .filter(|e| e.value().status == PeerStatus::Healthy)
            .map(|e| e.value().clone())
            .collect()
    }

    pub fn live_healthy_peer_ids(&self, max_age: Duration) -> Vec<NodeId> {
        let now = unix_now();
        self.peers
            .iter()
            .filter_map(|entry| {
                let peer = entry.value();
                (peer.status == PeerStatus::Healthy
                    && now.saturating_sub(peer.last_seen) <= max_age.as_secs())
                .then(|| peer.id.clone())
            })
            .collect()
    }

    pub fn live_healthy_peer_count(&self, max_age: Duration) -> usize {
        let now = unix_now();
        self.peers
            .iter()
            .filter(|entry| {
                let peer = entry.value();
                peer.status == PeerStatus::Healthy
                    && now.saturating_sub(peer.last_seen) <= max_age.as_secs()
            })
            .count()
    }

    /// Peers that are authenticated and can participate in network traffic,
    /// even before they have reached the Healthy threshold.
    pub fn eligible_peers(&self) -> Vec<PeerInfo> {
        self.peers
            .iter()
            .filter(|e| !matches!(e.value().status, PeerStatus::Malicious | PeerStatus::Banned))
            .map(|e| e.value().clone())
            .collect()
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    pub fn peer_ids(&self) -> Vec<NodeId> {
        self.peers.iter().map(|e| e.key().clone()).collect()
    }

    /// Find k-closest peers to `target` via the Kademlia routing table.
    pub async fn find_closest(&self, target: &NodeId, k: usize) -> Vec<PeerInfo> {
        self.dht.find_closest_peers(target, k).await
    }

    pub fn dht(&self) -> Arc<KademliaDht> {
        self.dht.clone()
    }

    // ── MAINTENANCE ───────────────────────────────────────────────────────────

    /// Prune banned/malicious/stale peers and re-score suspicious peers.
    pub async fn maintenance_sweep(&self) {
        let now = unix_now();
        let mut to_ban: Vec<NodeId> = Vec::new();
        let mut to_remove: Vec<NodeId> = Vec::new();
        let mut to_update: Vec<(NodeId, f64, PeerStatus)> = Vec::new();

        // DashMap iterators hold shard read locks for the entire loop body. Do not
        // call `get_mut()` while a `self.peers.iter()` entry is still alive; that
        // would attempt to upgrade a read lock to a write lock on the same shard and
        // deadlock. Snapshot the data first, then drop the iterator and mutate later.
        for entry in self.peers.iter() {
            let id = entry.key().clone();
            let peer = entry.value();

            if now.saturating_sub(peer.last_seen) > self.config.peer_eviction_age_secs {
                to_remove.push(id.clone());
                continue;
            }

            let score = self.scoring.calculate_score(&id);
            to_update.push((id.clone(), score, peer.status.clone()));
        }

        for (id, score, old_status) in to_update {
            if let Some(mut p) = self.peers.get_mut(&id) {
                p.trust_score = score;
                p.status = if score >= TRUST_HEALTHY_THRESHOLD {
                    PeerStatus::Healthy
                } else if score >= TRUST_SUSPICIOUS_THRESHOLD {
                    PeerStatus::Suspicious
                } else {
                    PeerStatus::Malicious
                };
                if p.status != old_status {
                    let _ = self
                        .event_tx
                        .send(PeerEvent::StatusChanged(id.clone(), p.status.clone()));
                }
                if score < self.config.min_trust_score {
                    to_ban.push(id.clone());
                }
            }
        }

        for id in to_remove {
            self.remove_peer(&id).await;
        }
        for id in to_ban {
            self.ban_peer(&id).await;
        }
    }

    async fn evict_lowest_scored_peer(&self) {
        let mut lowest_score = f64::MAX;
        let mut lowest_id: Option<NodeId> = None;

        for entry in self.peers.iter() {
            let score = self.scoring.calculate_score(entry.key());
            if score < lowest_score {
                lowest_score = score;
                lowest_id = Some(entry.key().clone());
            }
        }
        if let Some(id) = lowest_id {
            self.remove_peer(&id).await;
        }
    }

    /// Spawn the periodic maintenance background task.
    pub fn spawn_maintenance(self: Arc<Self>) {
        let interval_dur = self.config.maintenance_interval;
        tokio::spawn(async move {
            let mut ticker = interval(interval_dur);
            loop {
                ticker.tick().await;
                self.maintenance_sweep().await;
            }
        });
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<PeerEvent> {
        self.event_tx.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quantum_crypto::SphincsKeypair;

    fn make_test_pm() -> (Arc<PeerManager>, broadcast::Receiver<PeerEvent>) {
        let local_id = NodeId::random();
        PeerManager::new(local_id, PeerManagerConfig::default())
    }

    async fn add_test_peer(pm: &PeerManager, seed: u8) -> NodeId {
        let identity_kp = SphincsKeypair::generate();
        let id = NodeId::from_bytes(&identity_kp.public_key_bytes());
        let addr: SocketAddr = format!("10.0.0.{}:9000", seed).parse().unwrap();
        let challenge = pm.issue_identity_challenge(id.clone()).unwrap();
        let sig = identity_kp.sign(&challenge.nonce);
        let verified_identity = pm
            .verify_identity_proof(
                challenge.connection_id,
                identity_kp.public_key_bytes(),
                identity_kp.public_key_bytes(),
                &sig,
            )
            .unwrap();
        pm.add_peer(id.clone(), addr, verified_identity)
            .await
            .unwrap();
        id
    }

    #[tokio::test]
    async fn test_add_and_get_peer() {
        let (pm, _rx) = make_test_pm();
        let id = add_test_peer(&pm, 1).await;
        let peer = pm.get_peer(&id).unwrap();
        assert_eq!(peer.id, id);
    }

    #[tokio::test]
    async fn live_healthy_peer_count_excludes_stale_sessions() {
        let (pm, _rx) = make_test_pm();
        let id = add_test_peer(&pm, 42).await;
        {
            let mut peer = pm.peers.get_mut(&id).expect("admitted peer");
            peer.status = PeerStatus::Healthy;
            peer.last_seen = unix_now().saturating_sub(31);
        }
        assert_eq!(pm.live_healthy_peer_count(Duration::from_secs(30)), 0);
        pm.touch(&id);
        assert_eq!(pm.live_healthy_peer_count(Duration::from_secs(30)), 1);
    }

    #[tokio::test]
    async fn test_remove_peer() {
        let (pm, _rx) = make_test_pm();
        let id = add_test_peer(&pm, 2).await;
        assert_eq!(pm.peer_count(), 1);
        pm.remove_peer(&id).await;
        assert_eq!(pm.peer_count(), 0);
    }

    #[tokio::test]
    async fn test_ban_prevents_readmission() {
        let (pm, _rx) = make_test_pm();
        let identity_kp = SphincsKeypair::generate();
        let identity_public_key = identity_kp.public_key_bytes();
        let id = NodeId::from_bytes(&identity_public_key);
        let challenge = pm.issue_identity_challenge(id.clone()).unwrap();
        let signature = identity_kp.sign(&challenge.nonce);
        let verified_identity = pm
            .verify_identity_proof(
                challenge.connection_id,
                identity_public_key.clone(),
                identity_public_key.clone(),
                &signature,
            )
            .unwrap();
        pm.add_peer(
            id.clone(),
            "10.0.0.3:9000".parse().unwrap(),
            verified_identity,
        )
        .await
        .unwrap();
        pm.ban_peer(&id).await;
        assert!(pm.is_banned(&id));

        let addr: SocketAddr = "10.0.0.3:9001".parse().unwrap();
        let challenge = pm.issue_identity_challenge(id.clone()).unwrap();
        let sig = identity_kp.sign(&challenge.nonce);
        let verified_identity = pm
            .verify_identity_proof(
                challenge.connection_id,
                identity_kp.public_key_bytes(),
                identity_kp.public_key_bytes(),
                &sig,
            )
            .unwrap();
        let result = pm.add_peer(id.clone(), addr, verified_identity).await;
        assert!(matches!(result, Err(P2PError::PeerBanned { .. })));
    }

    #[tokio::test]
    async fn test_invalid_identity_proof_rejected() {
        let (pm, _rx) = make_test_pm();
        let identity_kp = SphincsKeypair::generate();
        let id = NodeId::from_bytes(&identity_kp.public_key_bytes());
        let challenge = pm.issue_identity_challenge(id.clone()).unwrap();
        let bad_sig = vec![0u8; 64];
        let result = pm.verify_identity_proof(
            challenge.connection_id,
            identity_kp.public_key_bytes(),
            identity_kp.public_key_bytes(),
            &bad_sig,
        );
        assert!(matches!(result, Err(P2PError::AuthenticationFailed)));
    }

    #[tokio::test]
    async fn peer_cannot_be_admitted_twice_under_one_node_id() {
        let (pm, _rx) = make_test_pm();
        let identity_kp = SphincsKeypair::generate();
        let identity_public_key = identity_kp.public_key_bytes();
        let id = NodeId::from_bytes(&identity_public_key);
        let addr: SocketAddr = "10.0.0.42:9000".parse().unwrap();

        let challenge = pm.issue_identity_challenge(id.clone()).unwrap();
        let signature = identity_kp.sign(&challenge.nonce);
        let verified_identity = pm
            .verify_identity_proof(
                challenge.connection_id,
                identity_public_key.clone(),
                identity_public_key.clone(),
                &signature,
            )
            .unwrap();
        pm.add_peer(id.clone(), addr, verified_identity)
            .await
            .unwrap();

        let challenge = pm.issue_identity_challenge(id.clone()).unwrap();
        let signature = identity_kp.sign(&challenge.nonce);
        let verified_identity = pm
            .verify_identity_proof(
                challenge.connection_id,
                identity_public_key.clone(),
                identity_public_key,
                &signature,
            )
            .unwrap();
        assert!(matches!(
            pm.add_peer(id.clone(), addr, verified_identity).await,
            Err(P2PError::PeerAlreadyPresent(duplicate_id)) if duplicate_id == id
        ));
        assert_eq!(pm.peer_count(), 1);
    }

    #[test]
    fn identity_challenge_is_single_use_and_expires() {
        let (pm, _rx) = make_test_pm();
        let signer = SphincsKeypair::generate();
        let public_key = signer.public_key_bytes();
        let id = NodeId::from_bytes(&public_key);
        let challenge = pm.issue_identity_challenge(id).unwrap();
        let signature = signer.sign(&challenge.nonce);

        pm.verify_identity_proof(
            challenge.connection_id,
            public_key.clone(),
            public_key.clone(),
            &signature,
        )
        .unwrap();
        assert!(matches!(
            pm.verify_identity_proof(
                challenge.connection_id,
                public_key.clone(),
                public_key.clone(),
                &signature,
            ),
            Err(P2PError::AuthenticationFailed)
        ));

        let expired = pm
            .issue_identity_challenge(NodeId::from_bytes(&public_key))
            .unwrap();
        pm.pending_challenges
            .get_mut(&expired.connection_id)
            .unwrap()
            .expires_at = Instant::now() - Duration::from_secs(1);
        assert!(matches!(
            pm.verify_identity_proof(
                expired.connection_id,
                public_key.clone(),
                public_key,
                &signer.sign(&expired.nonce),
            ),
            Err(P2PError::AuthenticationFailed)
        ));
    }

    #[tokio::test]
    async fn test_record_success_and_failure() {
        let (pm, _rx) = make_test_pm();
        let id = add_test_peer(&pm, 5).await;
        pm.record_success(&id);
        pm.record_success(&id);
        pm.record_failure(&id);
        let peer = pm.get_peer(&id).unwrap();
        assert!(peer.trust_score >= 0.0);
    }

    #[tokio::test]
    async fn test_all_peers_and_healthy_peers() {
        let (pm, _rx) = make_test_pm();
        for i in 10..15u8 {
            add_test_peer(&pm, i).await;
        }
        assert_eq!(pm.all_peers().len(), 5);
        // All new peers start at Candidate/Suspicious; healthy_peers may be empty
        let healthy = pm.healthy_peers();
        assert!(healthy.len() <= 5);
    }

    #[tokio::test]
    async fn test_maintenance_sweep_evicts_stale() {
        let (pm, _rx) = PeerManager::new(
            NodeId::random(),
            PeerManagerConfig {
                peer_eviction_age_secs: 0, // instant eviction
                ..Default::default()
            },
        );
        let id = add_test_peer(&pm, 20).await;
        assert_eq!(pm.peer_count(), 1);
        // Mark as very old
        if let Some(mut p) = pm.peers.get_mut(&id) {
            p.last_seen = 0;
        }
        pm.maintenance_sweep().await;
        assert_eq!(pm.peer_count(), 0);
    }

    #[tokio::test]
    async fn test_maintenance_sweep_does_not_deadlock_with_live_peer() {
        let (pm, _rx) = make_test_pm();
        let id = add_test_peer(&pm, 21).await;

        if let Some(mut peer) = pm.peers.get_mut(&id) {
            peer.last_seen = unix_now();
            peer.status = PeerStatus::Candidate;
        }

        tokio::time::timeout(std::time::Duration::from_secs(2), pm.maintenance_sweep())
            .await
            .expect("maintenance_sweep should not deadlock while a live peer is present");

        assert!(pm.get_peer(&id).is_some());
    }

    #[tokio::test]
    async fn test_event_broadcast_on_add() {
        let (pm, mut rx) = make_test_pm();
        let id = add_test_peer(&pm, 30).await;
        let event = rx.try_recv().unwrap();
        assert!(matches!(event, PeerEvent::Added(event_id) if event_id == id));
    }
}
