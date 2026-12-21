use crate::transaction::{
    DarkRouting, GossipProtocol, MultiHopRouting, P2PMessage, PeerManager, ZKTransaction,
};
use std::sync::Arc;

// Cleanup PR-4: fields' only readers were removed dead pub fns; retained for wiring/state shape.
#[allow(dead_code)]
pub struct TransactionManager {
    peer_manager: Arc<PeerManager>,
    gossip_protocol: Arc<GossipProtocol>,
    multi_hop_routing: Arc<MultiHopRouting>,
    dark_routing: Arc<DarkRouting>,
}

impl TransactionManager {
    pub fn new(
        peer_manager: Arc<PeerManager>,
        gossip_protocol: Arc<GossipProtocol>,
        multi_hop_routing: Arc<MultiHopRouting>,
        dark_routing: Arc<DarkRouting>,
    ) -> Self {
        Self {
            peer_manager,
            gossip_protocol,
            multi_hop_routing,
            dark_routing,
        }
    }

    pub async fn route_transaction(
        &self,
        sender: &str,
        receiver: &str,
        transaction: ZKTransaction,
    ) {
        let route = match self.multi_hop_routing.select_route(sender, receiver).await {
            Ok(r) => r,
            Err(_) => return,
        };
        let _ = self
            .multi_hop_routing
            .forward_message(route, P2PMessage::Transaction(transaction))
            .await;
    }
}
