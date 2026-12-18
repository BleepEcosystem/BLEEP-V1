//! Production gossip protocol for bleep-p2p.
//!
//! Implements the Plumtree / epidemic broadcast tree variant:
//! - Eager-push to a small fanout of highly-trusted peers.
//! - Lazy-push (IHave) to the rest for bandwidth efficiency.
//! - Deduplication via a bounded LRU seen-message cache.
//! - Anti-flood: per-peer message-rate tracking via PeerScoring.
//! - All outbound messages are sealed via MessageProtocol (AES-GCM + SPHINCS+).

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use lru::LruCache;
use parking_lot::Mutex;
use tokio::time::interval;
use tracing::{debug, info, warn};

use crate::message_protocol::MessageProtocol;
use crate::peer_manager::PeerManager;
use crate::types::{NodeId, SecureMessage};

// ─────────────────────────────────────────────────────────────────────────────
// CONSTANTS
// ─────────────────────────────────────────────────────────────────────────────

/// Number of eager peers to push immediately.
const EAGER_FANOUT: usize = 8;
/// LRU capacity for seen-message IDs.
const SEEN_CACHE_CAPACITY: usize = 16_384;
/// How often the gossip background loop ticks.
const GOSSIP_TICK: Duration = Duration::from_millis(200);
const MAX_PRIORITY_BURST: usize = 16;

fn configured_eager_fanout(peer_count: usize) -> usize {
    eager_fanout(
        peer_count,
        std::env::var("BLEEP_GOSSIP_EAGER_FANOUT").ok().as_deref(),
    )
}

fn eager_fanout(peer_count: usize, configured: Option<&str>) -> usize {
    let configured = configured
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(EAGER_FANOUT);
    configured.min(peer_count)
}

// ─────────────────────────────────────────────────────────────────────────────
// MESSAGE ID
// ─────────────────────────────────────────────────────────────────────────────

/// Compute a 32-byte message fingerprint over (sender_id ‖ nonce ‖ timestamp).
fn message_id(msg: &SecureMessage) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(msg.sender_id.as_bytes());
    h.update(msg.nonce);
    h.update(msg.timestamp.to_le_bytes());
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

// ─────────────────────────────────────────────────────────────────────────────
// GOSSIP ENGINE
// ─────────────────────────────────────────────────────────────────────────────

type PendingMessage = (SecureMessage, Option<NodeId>, Option<Vec<u8>>);

pub struct GossipProtocol {
    peer_manager: Arc<PeerManager>,
    message_protocol: Arc<MessageProtocol>,
    /// LRU cache of already-seen message IDs (prevents re-broadcast).
    seen: Arc<Mutex<LruCache<[u8; 32], ()>>>,
    /// Regular messages wait behind consensus/control traffic.
    pub(crate) pending: Arc<Mutex<VecDeque<PendingMessage>>>,
    priority_pending: Arc<Mutex<VecDeque<PendingMessage>>>,
}

impl GossipProtocol {
    pub fn new(
        peer_manager: Arc<PeerManager>,
        message_protocol: Arc<MessageProtocol>,
    ) -> Arc<Self> {
        Arc::new(GossipProtocol {
            peer_manager,
            message_protocol,
            seen: Arc::new(Mutex::new(LruCache::new(
                std::num::NonZeroUsize::new(SEEN_CACHE_CAPACITY)
                    .expect("SEEN_CACHE_CAPACITY must be non-zero"),
            ))),
            pending: Arc::new(Mutex::new(VecDeque::new())),
            priority_pending: Arc::new(Mutex::new(VecDeque::new())),
        })
    }

    /// Enqueue a message for gossip.  `exclude` is the peer we received it from
    /// (to avoid echoing back).
    pub fn enqueue(&self, msg: SecureMessage, exclude: Option<NodeId>) {
        let id = message_id(&msg);
        self.enqueue_deduplicated(id, (msg, exclude, None), false);
    }

    /// Enqueue consensus/control traffic ahead of bulk transaction gossip.
    pub fn enqueue_priority(&self, msg: SecureMessage, exclude: Option<NodeId>) {
        let id = message_id(&msg);
        self.enqueue_deduplicated(id, (msg, exclude, None), true);
    }

    fn enqueue_deduplicated(&self, id: [u8; 32], pending_message: PendingMessage, priority: bool) {
        let mut seen = self.seen.lock();
        if seen.contains(&id) {
            debug!("GossipProtocol: dropping duplicate message");
            return;
        }
        seen.put(id, ());
        drop(seen);

        if priority {
            self.priority_pending.lock().push_back(pending_message);
        } else {
            self.pending.lock().push_back(pending_message);
        }
    }

    /// Enqueue a decrypted plaintext message with canonical deduplication.
    /// This prevents the same application payload encrypted once per peer from
    /// creating multiple gossip IDs and being rebroadcast repeatedly.
    pub fn enqueue_plaintext(&self, msg: SecureMessage, plaintext: &[u8], exclude: Option<NodeId>) {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(format!("{:?}", msg.message_type).as_bytes());
        h.update(plaintext);
        let id: [u8; 32] = h.finalize().into();
        self.enqueue_deduplicated(id, (msg, exclude, Some(plaintext.to_vec())), false);
    }

    fn pop_next_pending(&self, priority_streak: &mut usize) -> Option<PendingMessage> {
        let mut priority = self.priority_pending.lock();
        let mut regular = self.pending.lock();
        if !priority.is_empty() && (*priority_streak < MAX_PRIORITY_BURST || regular.is_empty()) {
            *priority_streak += 1;
            return priority.pop_front();
        }
        if let Some(message) = regular.pop_front() {
            *priority_streak = 0;
            return Some(message);
        }
        *priority_streak = 0;
        None
    }

    /// Propagate a message immediately (synchronous eager-push path).
    ///
    /// The `message_protocol` must have sessions with the selected peers already
    /// established.  If a session is missing, the peer is skipped and a warning
    /// is logged.  Messages are **never** sent unencrypted.
    pub async fn spread(&self, msg: SecureMessage, exclude: Option<&NodeId>) {
        self.spread_inner(msg, None, exclude, false).await;
    }

    async fn spread_queued(
        &self,
        msg: SecureMessage,
        plaintext: Option<Vec<u8>>,
        exclude: Option<&NodeId>,
    ) {
        self.spread_inner(msg, plaintext, exclude, true).await;
    }

    async fn spread_inner(
        &self,
        msg: SecureMessage,
        plaintext: Option<Vec<u8>>,
        exclude: Option<&NodeId>,
        already_seen: bool,
    ) {
        let id = message_id(&msg);
        if !already_seen {
            let mut seen = self.seen.lock();
            if seen.contains(&id) {
                return;
            }
            seen.put(id, ());
        }

        let eligible = self.peer_manager.eligible_peers();

        // Select EAGER_FANOUT highest-scoring peers (excluding sender).
        // Newly authenticated peers begin in Candidate status and are still
        // allowed to receive gossip until they are promoted or demoted.
        let candidates: Vec<NodeId> = eligible
            .iter()
            .filter(|p| exclude != Some(&p.id))
            .map(|p| p.id.clone())
            .collect();

        let _ranked = self
            .peer_manager
            .dht() // access to scoring via peer_manager
            .all_peers()
            .await;

        // Score-sort candidates
        let mut scored: Vec<(NodeId, f64)> = candidates
            .into_iter()
            .filter_map(|id| {
                let info = self.peer_manager.get_peer(&id)?;
                Some((id, info.trust_score))
            })
            .collect();
        scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        let eager_fanout = configured_eager_fanout(scored.len());
        let eager: Vec<NodeId> = scored
            .into_iter()
            .take(eager_fanout)
            .map(|(id, _)| id)
            .collect();
        let attempted = eager.len();
        let payload = plaintext.as_deref().unwrap_or(&msg.payload);
        let delivered = futures::future::join_all(eager.into_iter().map(|peer_id| {
            let message_type = msg.message_type.clone();
            let payload = payload.to_vec();
            let message_protocol = Arc::clone(&self.message_protocol);
            let peer_manager = Arc::clone(&self.peer_manager);
            async move {
                if !message_protocol.has_session(&peer_id) {
                    warn!(peer = %peer_id, "Gossip: no session, skipping");
                    return false;
                }
                let Some(addr) = peer_manager.get_peer_addr(&peer_id) else {
                    return false;
                };
                let seal_peer_id = peer_id.clone();
                let seal_protocol = Arc::clone(&message_protocol);
                let gossip_msg = match tokio::task::spawn_blocking(move || {
                    seal_protocol.seal_message(&seal_peer_id, message_type, &payload)
                })
                .await
                {
                    Ok(Ok(message)) => message,
                    Ok(Err(error)) => {
                        warn!(peer = %peer_id, error = %error, "Gossip: seal failed, skipping");
                        return false;
                    }
                    Err(error) => {
                        warn!(peer = %peer_id, error = %error, "Gossip: seal task failed");
                        return false;
                    }
                };
                if let Err(error) = message_protocol.send_message(addr, &gossip_msg).await {
                    warn!(peer = %peer_id, error = %error, "Gossip: send failed");
                    message_protocol.invalidate_session(&peer_id);
                    peer_manager.record_failure(&peer_id);
                    false
                } else {
                    peer_manager.record_success(&peer_id);
                    debug!(peer = %peer_id, "Gossip: eagerly pushed message");
                    true
                }
            }
        }))
        .await
        .into_iter()
        .filter(|delivered| *delivered)
        .count();
        info!(attempted, delivered, "Gossip: message delivery complete");
    }

    /// Background loop: drain the pending queue and spread each message.
    pub async fn run(self: Arc<Self>) {
        let mut ticker = interval(GOSSIP_TICK);
        let mut priority_streak = 0;
        loop {
            if let Some((msg, exclude, plaintext)) = self.pop_next_pending(&mut priority_streak) {
                self.spread_queued(msg, plaintext, exclude.as_ref()).await;
            } else {
                ticker.tick().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer_manager::{PeerManager, PeerManagerConfig};
    use crate::quantum_crypto::{KyberKeypair, SphincsKeypair};
    use crate::types::{unix_now, MessageType};

    fn make_gossip() -> Arc<GossipProtocol> {
        let local_id = NodeId::random();
        let (pm, _) = PeerManager::new(local_id.clone(), PeerManagerConfig::default());
        let identity = SphincsKeypair::generate();
        let kyber = KyberKeypair::generate();
        let (mp, _) = MessageProtocol::new(identity, kyber, pm.clone());
        GossipProtocol::new(pm, mp)
    }

    fn make_msg() -> SecureMessage {
        let mut nonce = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);
        SecureMessage {
            version: 1,
            sender_id: NodeId::random(),
            message_type: MessageType::Transaction,
            payload: b"test transaction payload".to_vec(),
            signature: vec![0u8; 64],
            hop_count: 0,
            nonce,
            timestamp: unix_now(),
        }
    }

    #[test]
    fn test_enqueue_deduplication() {
        let g = make_gossip();
        let msg = make_msg();
        g.enqueue(msg.clone(), None);
        g.enqueue(msg.clone(), None); // duplicate
        let pending_count = g.pending.lock().len();
        assert_eq!(pending_count, 1, "Duplicate should be deduplicated");
    }

    #[test]
    fn test_different_messages_both_queued() {
        let g = make_gossip();
        g.enqueue(make_msg(), None);
        g.enqueue(make_msg(), None);
        let pending_count = g.pending.lock().len();
        assert_eq!(pending_count, 2);
    }

    #[test]
    fn priority_messages_bypass_transaction_backlog_and_yield_fairly() {
        let g = make_gossip();
        g.enqueue(make_msg(), None);
        for _ in 0..=MAX_PRIORITY_BURST {
            let mut message = make_msg();
            message.message_type = MessageType::Custom("PBFT".into());
            g.enqueue_priority(message, None);
        }

        let mut priority_streak = 0;
        for _ in 0..MAX_PRIORITY_BURST {
            let message = g.pop_next_pending(&mut priority_streak).unwrap();
            assert!(matches!(message.0.message_type, MessageType::Custom(_)));
        }
        let regular = g.pop_next_pending(&mut priority_streak).unwrap();
        assert!(matches!(regular.0.message_type, MessageType::Transaction));
    }

    #[tokio::test]
    async fn test_spread_no_peers_does_not_panic() {
        let g = make_gossip();
        let msg = make_msg();
        // No peers → spread should complete without panic
        g.spread(msg, None).await;
    }

    #[test]
    fn test_message_id_deterministic() {
        let msg = make_msg();
        let id1 = message_id(&msg);
        let id2 = message_id(&msg);
        assert_eq!(id1, id2);
    }

    #[test]
    fn test_message_id_differs_for_different_nonces() {
        let mut msg1 = make_msg();
        let mut msg2 = make_msg();
        msg1.nonce = [1u8; 16];
        msg2.nonce = [2u8; 16];
        assert_ne!(message_id(&msg1), message_id(&msg2));
    }

    #[test]
    fn test_seen_cache_capacity_respected() {
        let g = make_gossip();
        for _ in 0..SEEN_CACHE_CAPACITY + 100 {
            g.enqueue(make_msg(), None);
        }
        let seen_size = g.seen.lock().len();
        assert!(seen_size <= SEEN_CACHE_CAPACITY);
    }

    #[test]
    fn eager_fanout_is_bounded_by_available_peers_and_rejects_invalid_values() {
        assert_eq!(eager_fanout(0, Some("8")), 0);
        assert_eq!(eager_fanout(3, Some("8")), 3);
        assert_eq!(eager_fanout(12, Some("4")), 4);
        assert_eq!(eager_fanout(12, Some("0")), EAGER_FANOUT);
        assert_eq!(eager_fanout(12, Some("invalid")), EAGER_FANOUT);
        assert_eq!(eager_fanout(12, None), EAGER_FANOUT);
    }
}
