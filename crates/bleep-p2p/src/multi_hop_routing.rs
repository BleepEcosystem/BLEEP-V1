//! bleep-p2p/src/multi_hop_routing.rs
//!
//! Multi-hop **relay-side** forwarding for anonymous traffic.
//!
//! This module is the middle layer of the anonymous-routing stack:
//!
//! - [`crate::onion_routing`] — client side: route selection, onion wrap/peel.
//! - [`crate::dark_routing`]  — high-level `send_anonymous_message` API.
//! - `multi_hop_routing`      — relay side: forward an [`OnionRelay`] envelope
//!   hop-by-hop across AI-ranked healthy peers until [`MAX_HOPS`], where the
//!   onion layer's `peel` takes over at the destination.
//!
//! Design notes (kept honest on purpose):
//!
//! - **No per-hop re-signing.** Payload confidentiality and integrity on each
//!   wire hop are provided by the transport (`MessageProtocol`: AES-256-GCM
//!   session + ML-KEM-1024 handshake). A relay that re-signed the payload
//!   would embed its own identity in the envelope and defeat unlinkability,
//!   so relays only bump `hop_count` and forward.
//! - **AI-ranked selection.** Candidate relays are ranked by
//!   [`PeerScoring::calculate_score`], restricted to healthy peers, then
//!   shuffled so the ordering itself leaks no information.
//! - `hop_count` travels inside [`SecureMessage`] (wire format unchanged).

use std::fmt;
use std::sync::Arc;

use rand::seq::SliceRandom;
use tracing::{debug, warn};

use crate::ai_security::PeerScoring;
use crate::message_protocol::MessageProtocol;
use crate::peer_manager::PeerManager;
use crate::types::{MessageType, NodeId, SecureMessage};

/// Maximum relay hops before the envelope must be delivered (and peeled).
pub const MAX_HOPS: u8 = 5;

/// Outcome of handling a received relay envelope.
#[derive(Debug, Clone)]
pub enum RelayOutcome {
    /// Forwarded to `n` candidate next hops (the envelope is still in flight).
    Relayed(usize),
    /// Hop budget exhausted — the caller must now dispatch to the onion peel.
    FinalDelivery(SecureMessage),
    /// No eligible next hop; the envelope died here (counted for metrics).
    DroppedNoRoute,
}

/// Relay-side multi-hop forwarder.
///
/// Constructed once at node startup and shared via `Arc<MultiHopRouting>`.
#[derive(Clone)]
pub struct MultiHopRouting {
    peer_manager: Arc<PeerManager>,
    message_protocol: Arc<MessageProtocol>,
    scoring: Arc<PeerScoring>,
}

impl fmt::Debug for MultiHopRouting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MultiHopRouting {{ peers: {}, max_hops: {} }}",
            self.peer_manager.peer_count(),
            MAX_HOPS
        )
    }
}

impl MultiHopRouting {
    /// Build from the already-initialised node components.
    pub fn new(
        peer_manager: Arc<PeerManager>,
        message_protocol: Arc<MessageProtocol>,
        scoring: Arc<PeerScoring>,
    ) -> Self {
        Self {
            peer_manager,
            message_protocol,
            scoring,
        }
    }

    /// Select AI-ranked relay candidates for the next hop.
    ///
    /// Healthy peers only, ranked by trust score (descending), truncated to
    /// [`MAX_HOPS`] candidates, then shuffled for unlinkability. The sending
    /// peer itself is never a candidate.
    pub fn select_relay_nodes(&self, sender_id: &NodeId) -> Vec<NodeId> {
        let mut candidates: Vec<NodeId> = self
            .peer_manager
            .healthy_peers()
            .into_iter()
            .map(|p| p.id)
            .filter(|id| id != sender_id)
            .collect();

        candidates.sort_by(|a, b| {
            self.scoring
                .calculate_score(b)
                .total_cmp(&self.scoring.calculate_score(a))
        });
        candidates.truncate(MAX_HOPS as usize);
        candidates.shuffle(&mut rand::thread_rng());
        candidates
    }

    /// Forward `message` to the selected next hops.
    ///
    /// Increments `hop_count` once (the hop this relay is performing) and
    /// dispatches the envelope to every candidate concurrently. Returns how
    /// many relays accepted the envelope.
    pub async fn relay_message(&self, message: &mut SecureMessage, frame_sender: &NodeId) -> usize {
        if message.hop_count >= MAX_HOPS {
            warn!(
                "relay_message called at hop_count={} (max {})",
                message.hop_count, MAX_HOPS
            );
            return 0;
        }
        message.hop_count += 1;
        message.message_type = MessageType::OnionRelay;

        let relays = self.select_relay_nodes(frame_sender);
        if relays.is_empty() {
            return 0;
        }

        let mut delivered = 0usize;
        for relay in relays {
            let Some(addr) = self.peer_manager.get_peer_addr(&relay) else {
                continue;
            };
            match self.message_protocol.send_message(addr, &message).await {
                Ok(()) => {
                    delivered += 1;
                    debug!(relay = %relay, hop = message.hop_count, "onion relay forwarded");
                }
                Err(error) => {
                    warn!(relay = %relay, %error, "onion relay forward failed");
                    self.scoring.record_failure(&relay);
                }
            }
        }
        delivered
    }

    /// Handle an incoming relay envelope received from `sender`.
    ///
    /// While the hop budget lasts the envelope is forwarded; once exhausted
    /// it is handed back as [`RelayOutcome::FinalDelivery`] so the node can
    /// run the onion `peel` step.
    pub async fn handle_relayed_message(
        &self,
        mut message: SecureMessage,
        sender: NodeId,
    ) -> RelayOutcome {
        if message.hop_count >= MAX_HOPS {
            return RelayOutcome::FinalDelivery(message);
        }
        let delivered = self.relay_message(&mut message, &sender).await;
        if delivered > 0 {
            RelayOutcome::Relayed(delivered)
        } else {
            RelayOutcome::DroppedNoRoute
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer_manager::PeerManagerConfig;
    use crate::quantum_crypto::{KyberKeypair, SphincsKeypair};
    use crate::types::MessageType;

    fn sample_message(sender: &NodeId) -> SecureMessage {
        SecureMessage {
            version: 1,
            sender_id: sender.clone(),
            message_type: MessageType::OnionRelay,
            payload: b"onion envelope".to_vec(),
            signature: vec![0u8; 64],
            hop_count: 0,
            nonce: [7u8; 16],
            timestamp: 1_700_000_000,
        }
    }

    fn make_routing() -> (Arc<PeerManager>, MultiHopRouting) {
        let local_id = NodeId::from_bytes(&[9u8; 32]);
        let (peer_manager, _rx) = PeerManager::new(local_id, PeerManagerConfig::default());
        let (message_protocol, _inbound) = MessageProtocol::new(
            SphincsKeypair::generate(),
            KyberKeypair::generate(),
            Arc::clone(&peer_manager),
        );
        let routing = MultiHopRouting::new(
            Arc::clone(&peer_manager),
            message_protocol,
            Arc::new(PeerScoring::new()),
        );
        (peer_manager, routing)
    }

    async fn admit_peer(pm: &PeerManager, seed: u8) -> NodeId {
        let kp = SphincsKeypair::generate();
        let id = NodeId::from_bytes(&kp.public_key_bytes());
        let addr = format!("10.{}.0.1:9000", seed + 1).parse().unwrap();
        let challenge = pm.issue_identity_challenge(id.clone()).unwrap();
        let sig = kp.sign(&challenge.nonce);
        let verified = pm
            .verify_identity_proof(
                challenge.connection_id,
                kp.public_key_bytes(),
                kp.public_key_bytes(),
                &sig,
            )
            .unwrap();
        pm.add_peer(id.clone(), addr, verified).await.unwrap();
        id
    }

    #[tokio::test]
    async fn hop_budget_marks_final_delivery() {
        let (_pm, routing) = make_routing();
        let sender = NodeId::from_bytes(b"origin-node");

        // No peers → no route, but hop budget not yet exhausted.
        let mut msg = sample_message(&sender);
        msg.hop_count = MAX_HOPS - 1;
        let outcome = routing.handle_relayed_message(msg, sender.clone()).await;
        assert!(matches!(
            outcome,
            RelayOutcome::DroppedNoRoute | RelayOutcome::Relayed(_)
        ));

        // At the hop limit the envelope must be handed to the peel step.
        let mut final_msg = sample_message(&sender);
        final_msg.hop_count = MAX_HOPS;
        let outcome = routing.handle_relayed_message(final_msg, sender).await;
        match outcome {
            RelayOutcome::FinalDelivery(m) => assert_eq!(m.hop_count, MAX_HOPS),
            other => panic!("expected FinalDelivery, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn relay_candidates_exclude_sender_and_cap_at_max_hops() {
        let (pm, routing) = make_routing();

        let sender = NodeId::from_bytes(&[1u8; 32]);
        let mut admitted = Vec::new();
        for seed in 0..8u8 {
            admitted.push(admit_peer(&pm, seed).await);
        }

        let relays = routing.select_relay_nodes(&sender);
        assert!(relays.len() <= MAX_HOPS as usize);
        assert!(!relays.contains(&sender));
        // Every candidate must be an admitted peer.
        assert!(relays.iter().all(|r| admitted.contains(r)));
    }
}
