//! bleep-p2p integration tests for the anonymous-routing stack.
//!
//! These tests exercise the **production path**: ML-KEM session establishment
//! → `OnionRouter::wrap` keyed with session material → `peel_auto`
//! trial-decryption at the relay/destination. They replaced an earlier file
//! that referenced module paths and APIs that never existed in this crate.

#[cfg(test)]
mod unit_tests {
    use crate::message_protocol::MessageProtocol;
    use crate::multi_hop_routing::{MultiHopRouting, RelayOutcome, MAX_HOPS};
    use crate::onion_routing::OnionRouter;
    use crate::peer_manager::{PeerManager, PeerManagerConfig};
    use crate::quantum_crypto::{KyberKeypair, SphincsKeypair};
    use crate::types::{MessageType, NodeId, RoutePath, SecureMessage};
    use std::sync::Arc;

    /// A peer pair with an established ML-KEM session: `(a_side, b_side,
    /// router_a, router_b)` where router_x is bound to x's protocol stack.
    async fn session_pair() -> (
        Arc<MessageProtocol>,
        Arc<MessageProtocol>,
        NodeId,
        NodeId,
        OnionRouter,
        OnionRouter,
    ) {
        // NodeId must be derived from the SAME identity keypair the protocol
        // uses — otherwise the two sides HKDF-salt with different contexts.
        let sign_a = SphincsKeypair::generate();
        let sign_b = SphincsKeypair::generate();
        let id_a = NodeId::from_bytes(&sign_a.public_key_bytes());
        let id_b = NodeId::from_bytes(&sign_b.public_key_bytes());

        let (pm_a, _rx_a) = PeerManager::new(id_a.clone(), PeerManagerConfig::default());
        let (pm_b, _rx_b) = PeerManager::new(id_b.clone(), PeerManagerConfig::default());

        let (mp_a, _in_a) = MessageProtocol::new(sign_a, KyberKeypair::generate(), pm_a.clone());
        let (mp_b, _in_b) = MessageProtocol::new(sign_b, KyberKeypair::generate(), pm_b.clone());

        // Establish the session exactly as the handshake does.
        let kyber_b = mp_b.local_kyber_public_bytes();
        let kem_ct = mp_a.initiate_session(&id_b, &kyber_b).expect("initiate");
        mp_b.accept_session(&id_a, &kem_ct).expect("accept");

        let scoring_a = Arc::new(crate::ai_security::PeerScoring::new());
        let scoring_b = Arc::new(crate::ai_security::PeerScoring::new());
        let router_a = OnionRouter::new(pm_a, mp_a.clone(), scoring_a);
        let router_b = OnionRouter::new(pm_b, mp_b.clone(), scoring_b);

        (mp_a, mp_b, id_a, id_b, router_a, router_b)
    }

    fn layer_bytes(circuit: &crate::onion_routing::OnionCircuit) -> Vec<u8> {
        bincode::serde::encode_to_vec(&circuit.layers[0], bincode::config::standard())
            .expect("serialize layer")
    }

    /// Both ends of an ML-KEM session must derive identical onion key
    /// material — this is the property `hop_key` relies on.
    #[tokio::test]
    async fn session_keys_match_on_both_ends() {
        let (mp_a, mp_b, id_a, id_b, _, _) = session_pair().await;
        let secret_a = mp_a.onion_hop_secret(&id_b).expect("a has session");
        let secret_b = mp_b.onion_hop_secret(&id_a).expect("b has session");
        assert_eq!(secret_a, secret_b, "session key material must be symmetric");
    }

    /// Single-hop circuit: origin wraps, destination `peel_auto`s with its
    /// sessions and recovers the plaintext.
    #[tokio::test]
    async fn single_hop_onion_roundtrip() {
        let (mp_a, _mp_b, id_a, id_b, router_a, router_b) = session_pair().await;

        let route = RoutePath {
            hops: vec![id_b.clone()],
        };
        let secret = mp_a.onion_hop_secret(&id_b).expect("session secret");
        let circuit = router_a
            .wrap(b"super secret payload", &route, &[secret])
            .expect("wrap");
        assert_eq!(circuit.layers.len(), 1);

        let (inner, next_hop) = router_b
            .peel_auto(&layer_bytes(&circuit), &id_b, &id_a)
            .expect("destination peels its layer");
        assert_eq!(inner, b"super secret payload");
        assert!(next_hop.is_none(), "single-hop circuit ends here");
    }

    /// Two-hop circuit: the middle relay trial-decrypts against its sessions
    /// (it cannot know which session the origin used), recovers the inner
    /// layer, and the destination peels the final layer to the plaintext.
    #[tokio::test]
    async fn two_hop_trial_peel_at_relay_and_destination() {
        let (mp_a, _mp_d, id_a, id_d, router_a, router_d) = session_pair().await;

        // A third protocol acts as the relay R, with its own session to A.
        let sign_r = SphincsKeypair::generate();
        let id_r = NodeId::from_bytes(&sign_r.public_key_bytes());
        let (pm_r, _rx_r) = PeerManager::new(id_r.clone(), PeerManagerConfig::default());
        let (mp_r, _in_r) = MessageProtocol::new(sign_r, KyberKeypair::generate(), pm_r.clone());
        let kyber_r = mp_r.local_kyber_public_bytes();
        let kem_ct = mp_a.initiate_session(&id_r, &kyber_r).expect("initiate r");
        mp_r.accept_session(&id_a, &kem_ct).expect("accept r");
        let router_r = OnionRouter::new(
            pm_r,
            mp_r.clone(),
            Arc::new(crate::ai_security::PeerScoring::new()),
        );

        // Origin needs sessions with BOTH hops (route selection requires it).
        let route = RoutePath {
            hops: vec![id_r.clone(), id_d.clone()],
        };
        let secrets = vec![
            mp_a.onion_hop_secret(&id_r).expect("secret r"),
            mp_a.onion_hop_secret(&id_d).expect("secret d"),
        ];
        let circuit = router_a
            .wrap(b"end to end anonymous", &route, &secrets)
            .expect("wrap two hops");
        assert_eq!(circuit.layers.len(), 2);

        // Relay R peels layer 0: preferred candidate is the frame sender (A).
        let (inner_0, next_0) = router_r
            .peel_auto(&layer_bytes(&circuit), &id_r, &id_a)
            .expect("relay peels its layer");
        assert_eq!(next_0.as_ref(), Some(&id_d), "layer routes to destination");

        // The inner bytes are the destination's layer, handed over verbatim.
        let (inner_final, next_final) = router_d
            .peel_auto(&inner_0, &id_d, &id_r)
            .expect("destination peels with trial over sessions (A's session)");
        assert_eq!(inner_final, b"end to end anonymous");
        assert!(next_final.is_none());
    }

    /// A layer nobody holds a key for must fail cleanly (AEAD auth), never
    /// return garbage.
    #[tokio::test]
    async fn peel_without_matching_session_fails() {
        let (_mp_a, _mp_b, id_a, _id_b, router_a, router_b) = session_pair().await;

        // Wrap under a secret that is NOT any session key.
        let route = RoutePath {
            hops: vec![id_a.clone()],
        };
        let circuit = router_a
            .wrap(b"payload", &route, &[vec![0xEEu8; 32]])
            .expect("wrap");

        let stranger = NodeId::from_bytes(&[0x77u8; 32]);
        let result = router_b.peel_auto(&layer_bytes(&circuit), &stranger, &id_a);
        assert!(result.is_err(), "wrong key must not peel");
    }

    /// The recovered inner SecureMessage at the final destination keeps its
    /// sender, type, and payload intact (what main.rs re-dispatches).
    #[tokio::test]
    async fn dispatch_delivers_signed_inner_message() {
        use crate::dark_routing::OnionDispatch;

        let (mp_a, _mp_b, id_a, id_b, router_a, router_b) = session_pair().await;

        let inner = SecureMessage {
            version: 1,
            sender_id: id_a.clone(),
            message_type: MessageType::Transaction,
            payload: b"bincode(zktx)".to_vec(),
            signature: vec![0xAB; 64],
            hop_count: 0,
            nonce: [1u8; 16],
            timestamp: 1_700_000_001,
        };
        let wire = bincode::serde::encode_to_vec(&inner, bincode::config::standard())
            .expect("encode inner");

        let route = RoutePath {
            hops: vec![id_b.clone()],
        };
        let secret = mp_a.onion_hop_secret(&id_b).expect("session");
        let circuit = router_a.wrap(&wire, &route, &[secret]).expect("wrap");

        let (recovered, next) = router_b
            .peel_auto(&layer_bytes(&circuit), &id_b, &id_a)
            .expect("peel final layer");
        assert!(next.is_none());

        let (decoded, consumed): (SecureMessage, usize) = bincode::serde::decode_from_slice(
            &recovered,
            bincode::config::standard().with_limit::<{ 64 * 1024 * 1024 }>(),
        )
        .expect("decode inner");
        assert_eq!(consumed, recovered.len());
        assert_eq!(decoded.sender_id, id_a);
        assert_eq!(decoded.payload, b"bincode(zktx)");
        assert!(matches!(
            OnionDispatch::Delivered(decoded),
            OnionDispatch::Delivered(m) if m.message_type == MessageType::Transaction
        ));
    }

    /// Multi-hop relay layer: hop budget honored, sender never selected.
    #[tokio::test]
    async fn multi_hop_relay_layer_basics() {
        let local = NodeId::from_bytes(&[9u8; 32]);
        let (pm, _rx) = PeerManager::new(local, PeerManagerConfig::default());
        let (mp, _in) = MessageProtocol::new(
            SphincsKeypair::generate(),
            KyberKeypair::generate(),
            pm.clone(),
        );
        let routing =
            MultiHopRouting::new(pm, mp, Arc::new(crate::ai_security::PeerScoring::new()));

        let sender = NodeId::from_bytes(&[1u8; 32]);
        assert!(routing.select_relay_nodes(&sender).is_empty());

        let mut msg = SecureMessage {
            version: 1,
            sender_id: sender.clone(),
            message_type: MessageType::OnionRelay,
            payload: b"envelope".to_vec(),
            signature: vec![0; 64],
            hop_count: MAX_HOPS,
            nonce: [3u8; 16],
            timestamp: 1_700_000_002,
        };
        msg.hop_count = MAX_HOPS;
        match routing.handle_relayed_message(msg, sender).await {
            RelayOutcome::FinalDelivery(m) => assert_eq!(m.hop_count, MAX_HOPS),
            other => panic!("expected FinalDelivery, got {other:?}"),
        }
    }
}
