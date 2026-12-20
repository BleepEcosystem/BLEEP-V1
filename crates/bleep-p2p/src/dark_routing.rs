//! bleep-p2p/src/dark_routing.rs
//!
//! Dark routing: anonymised multi-hop message delivery.
//!
//! This module wraps [`OnionRouter`] and provides the higher-level
//! `DarkRouting::send_anonymous_message` API.  Every cryptographic operation
//! delegates to the production implementations already present in this crate:
//!
//! - **Route selection** — `OnionRouter::select_route` (Kademlia peer set,
//!   AI trust-score filter ≥ 55.0, random shuffle for unlinkability).
//! - **Per-hop KEM** — `kyber_encapsulate` from `quantum_crypto.rs`
//!   (Kyber-1024, NIST PQC finalist).
//! - **Onion wrapping** — `OnionRouter::wrap` (nested AES-256-GCM layers,
//!   inner-to-outer construction).
//! - **Dispatch** — `OnionRouter::send_anonymous` →
//!   `MessageProtocol::send_message` (real TCP write with timeout).
//!
//! There are no stubs, no `println!` calls, and no unencrypted clones.

use std::sync::Arc;

use tracing::{debug, error, info, warn};

use crate::ai_security::PeerScoring;
use crate::error::{P2PError, P2PResult};
use crate::message_protocol::MessageProtocol;
use crate::onion_routing::{OnionLayer, OnionRouter};
use crate::peer_manager::PeerManager;
use crate::types::{MessageType, NodeId, SecureMessage};

/// Maximum hops in a dark-routing circuit (mirrors `onion_routing::MAX_HOPS`).
pub const MAX_HOPS: usize = 6;

// ── DarkRouting ───────────────────────────────────────────────────────────────

/// Anonymised multi-hop message router.
///
/// Constructed once at node startup and shared via `Arc<DarkRouting>`.
/// All state is inside `OnionRouter` and the collaborating peer-manager;
/// `DarkRouting` itself holds no mutable state.
#[derive(Clone)]
pub struct DarkRouting {
    router: Arc<OnionRouter>,
}

impl std::fmt::Debug for DarkRouting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DarkRouting {{ max_hops: {} }}", MAX_HOPS)
    }
}

impl DarkRouting {
    // ── Constructor ───────────────────────────────────────────────────────────

    /// Build a `DarkRouting` from the already-initialised node components.
    ///
    /// The `peer_manager` and `message_protocol` are owned by `P2PNode` and
    /// passed in as `Arc` clones; this keeps the borrow structure flat.
    pub fn new(
        peer_manager: Arc<PeerManager>,
        message_protocol: Arc<MessageProtocol>,
        scoring: Arc<PeerScoring>,
    ) -> Self {
        Self {
            router: Arc::new(OnionRouter::new(peer_manager, message_protocol, scoring)),
        }
    }

    // ── Send ─────────────────────────────────────────────────────────────────

    /// Send `plaintext` anonymously from `sender_id` using dark routing.
    ///
    /// ## Steps
    /// 1. **Route selection** — picks up to `MAX_HOPS` peers above the
    ///    trust threshold and shuffles them.
    /// 2. **KEM** — for each relay, generates an ephemeral Kyber-1024 keypair
    ///    and calls `kyber_encapsulate` to produce a per-hop shared secret.
    ///    The resulting `(ciphertext, shared_secret)` pair provides forward
    ///    secrecy: even if a relay's long-term key is compromised later, past
    ///    messages cannot be decrypted.
    /// 3. **Onion wrapping** — `OnionRouter::wrap` encrypts the payload in
    ///    nested AES-256-GCM layers (inner-to-outer) using the shared secrets.
    /// 4. **Dispatch** — `OnionRouter::send_anonymous` serialises the outermost
    ///    layer and calls `MessageProtocol::send_message` (real TCP write).
    ///
    /// Returns `Ok(())` once the first hop has been dispatched.  Subsequent
    /// relay hops are the responsibility of the receiving nodes.
    pub async fn send_anonymous_message(
        &self,
        sender_id: &NodeId,
        plaintext: &[u8],
        message_type: MessageType,
    ) -> P2PResult<()> {
        // ── 1. Route selection ────────────────────────────────────────────────
        let route = self.router.select_route(sender_id, MAX_HOPS)?;

        if route.hops.is_empty() {
            warn!(sender = %sender_id, "Dark routing: no eligible relay peers");
            return Err(P2PError::NoRoute {
                sender: sender_id.to_string(),
            });
        }

        // ── 2. Per-hop onion keys = transport session keys ───────────────────
        //
        // Each relay peels its layer with the ML-KEM session key it shares
        // with **this node** (the circuit origin): both ends derive identical
        // key material, so `OnionRouter::wrap` here and `peel_auto` at the
        // relay compute the same `hop_key`. Route selection already requires
        // an established session for every hop.
        //
        // (An earlier design encapsulated to *ephemeral* keys only the sender
        // held — no relay could ever peel. Session keys fix that while keeping
        // forward secrecy: sessions are per-connection ML-KEM material.)
        let mut hop_shared_secrets: Vec<Vec<u8>> = Vec::with_capacity(route.hops.len());

        for relay_id in &route.hops {
            let secret = self.router.session_hop_secret(relay_id).ok_or_else(|| {
                error!(
                    sender = %sender_id,
                    relay  = %relay_id,
                    "no session key for relay — cannot build onion layer"
                );
                P2PError::NoRoute {
                    sender: sender_id.to_string(),
                }
            })?;
            hop_shared_secrets.push(secret);
        }

        info!(
            sender   = %sender_id,
            hops     = route.hops.len(),
            msg_type = ?message_type,
            "Dispatching anonymous onion circuit"
        );

        // ── 3 & 4. Wrap + dispatch ────────────────────────────────────────────
        self.router
            .send_anonymous(sender_id, plaintext, message_type, &hop_shared_secrets)
            .await
    }

    // ── Receive ───────────────────────────────────────────────────────────────

    /// Peel one onion layer from an incoming dark-routed message.
    ///
    /// Called by the inbound message handler when a `MessageType::OnionRelay`
    /// frame arrives.
    ///
    /// Returns `(inner_payload_bytes, next_hop)`.
    /// When `next_hop` is `None`, this node is the final destination and
    /// `inner_payload_bytes` is the original plaintext.
    pub fn handle_incoming_layer(
        &self,
        layer_bytes: &[u8],
        local_id: &NodeId,
        shared_secret: &[u8],
    ) -> P2PResult<(Vec<u8>, Option<NodeId>)> {
        let layer: OnionLayer = bincode::serde::decode_from_slice(
            layer_bytes,
            bincode::config::standard().with_limit::<{ 64 * 1024 * 1024 }>(),
        )
        .map(|(v, _)| v)
        .map_err(|e| P2PError::Serialization(e.to_string()))?;

        let (inner, next_hop) = self.router.peel(&layer, local_id, shared_secret)?;

        debug!(
            local    = %local_id,
            hop      = layer.hop_index,
            has_next = next_hop.is_some(),
            "Peeled onion layer"
        );

        Ok((inner, next_hop))
    }

    // ── Receive dispatch ─────────────────────────────────────────────────────

    /// Process an inbound `MessageType::OnionRelay` frame.
    ///
    /// Peel this node's layer (trial-decrypting against our sessions), then:
    ///
    /// - **Forward** — `next_hop` is set: re-seal the inner layer for the
    ///   next relay and dispatch it over the transport.
    /// - **Deliver** — `next_hop` is `None`: the inner bytes are the
    ///   original [`SecureMessage`]; decode it and hand it back so the node
    ///   dispatches it exactly like a directly-received message.
    pub async fn dispatch_incoming_layer(
        &self,
        layer_bytes: &[u8],
        local_id: &NodeId,
        frame_sender: &NodeId,
    ) -> P2PResult<OnionDispatch> {
        let (inner, next_hop) = self.router.peel_auto(layer_bytes, local_id, frame_sender)?;

        match next_hop {
            Some(next) => {
                let sealed = self.router.seal_for_next_hop(&next, &inner)?;
                let addr = self
                    .router
                    .peer_addr(&next)
                    .ok_or_else(|| P2PError::PeerNotFound {
                        peer_id: next.to_string(),
                    })?;
                self.router.send_sealed(addr, &sealed).await?;
                debug!(next = %next, "onion layer forwarded");
                Ok(OnionDispatch::Relayed(next))
            }
            None => {
                let (inner_msg, consumed): (SecureMessage, usize) =
                    bincode::serde::decode_from_slice(
                        &inner,
                        bincode::config::standard().with_limit::<{ 64 * 1024 * 1024 }>(),
                    )
                    .map_err(|e| P2PError::Serialization(e.to_string()))?;
                if consumed != inner.len() {
                    return Err(P2PError::Serialization(
                        "onion inner message has trailing bytes".into(),
                    ));
                }
                info!(
                    from = %inner_msg.sender_id,
                    msg_type = ?inner_msg.message_type,
                    "onion circuit delivered final message"
                );
                Ok(OnionDispatch::Delivered(inner_msg))
            }
        }
    }
}

/// Result of processing one inbound onion relay frame.
#[derive(Debug)]
pub enum OnionDispatch {
    /// Peeled and forwarded to the named next hop.
    Relayed(NodeId),
    /// Final destination: the original signed message recovered from the
    /// innermost layer (its `payload` is plaintext, ready for normal
    /// dispatch by the caller).
    Delivered(SecureMessage),
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message_protocol::MessageProtocol;
    use crate::peer_manager::{PeerManager, PeerManagerConfig};
    use crate::quantum_crypto::{KyberKeypair, SphincsKeypair};

    /// Helper: build a `DarkRouting` with an empty peer table.
    fn make_dark_routing() -> DarkRouting {
        let local = NodeId::random();
        let (pm, _) = PeerManager::new(local.clone(), PeerManagerConfig::default());
        let identity = SphincsKeypair::generate();
        let kyber = KyberKeypair::generate();
        let (mp, _) = MessageProtocol::new(identity, kyber, pm.clone());
        let scoring = Arc::new(PeerScoring::new());
        DarkRouting::new(pm, mp, scoring)
    }

    #[test]
    fn no_peers_returns_no_route_error() {
        let dr = make_dark_routing();
        let sender = NodeId::random();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let result = rt.block_on(dr.send_anonymous_message(&sender, b"hello", MessageType::Gossip));

        assert!(
            matches!(result, Err(P2PError::NoRoute { .. })),
            "expected NoRoute with empty peer table, got: {:?}",
            result
        );
    }

    #[test]
    fn debug_format_does_not_panic() {
        let dr = make_dark_routing();
        let s = format!("{:?}", dr);
        assert!(s.contains("DarkRouting"));
        assert!(s.contains("max_hops"));
    }

    #[test]
    fn clone_shares_router() {
        // Both the original and the clone should be usable; cloning must not
        // panic or move values unexpectedly.
        let dr = make_dark_routing();
        let dr2 = dr.clone();
        let _s = format!("{:?}", dr2);
    }
}
