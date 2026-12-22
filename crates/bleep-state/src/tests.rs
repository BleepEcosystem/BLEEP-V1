//! DEFERRED TO PR-5 — Cleanup PR-2 (orphan reconciliation).
//! This file contains test code that is not wired into any module tree.
//! PR-5 (test restoration) decides integration; it does not compile today.
//! Full table: ORPHAN_DISPOSITIONS.md.

#[cfg(test)]
mod shard_manager_tests {
    use crate::consensus::BLEEPAdaptiveConsensus;
    use crate::p2p::P2PNode;
    use crate::shard_manager::BLEEPShardingModule;
    use crate::transaction::Transaction;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    // Helper functions for setup
    fn create_mock_consensus() -> Arc<Mutex<BLEEPAdaptiveConsensus>> {
        // Cleanup PR-5: adapted to the current unit-struct API (no constructor exists).
        Arc::new(Mutex::new(BLEEPAdaptiveConsensus))
    }

    fn create_mock_p2p_node() -> Arc<P2PNode> {
        Arc::new(P2PNode::new("test-node".to_string()))
    }

    fn create_sample_transaction(id: u64, from: &str, to: &str, amount: u64) -> Transaction {
        Transaction {
            id,
            from: from.to_string(),
            to: to.to_string(),
            amount,
        }
    }

    #[test]
    fn test_shard_manager_full_functionality() {
        let consensus = create_mock_consensus();
        let p2p_node = create_mock_p2p_node();

        // Step 1: Initialize ShardManager with 4 shards
        let p2p_for_broadcast = p2p_node.clone();
        // Cleanup PR-5: isolate on-disk shard persistence so recovered state from
        // prior runs cannot collide with this test's transaction ids.
        let persist_dir =
            std::env::temp_dir().join(format!("bleep-pr5-shards-{}", std::process::id()));
        std::env::set_var("BLEEP_SHARD_STATE_DIR", &persist_dir);
        let mut sharding_module = BLEEPShardingModule::new(4, consensus, p2p_node).unwrap();
        assert_eq!(
            sharding_module.shards.len(),
            4,
            "Expected 4 shards at initialization."
        );

        // Step 2: Assign transactions and verify state updates
        let tx1 = create_sample_transaction(1, "Alice", "Bob", 50);
        // Cleanup PR-5: cross-shard transfers are now rejected by design (2PC rule);
        // keep the second assignment on the known single-shard Alice -> Bob route.
        let tx2 = create_sample_transaction(2, "Alice", "Bob", 100);

        sharding_module.assign_transaction(tx1.clone()).unwrap();
        sharding_module.assign_transaction(tx2.clone()).unwrap();

        {
            // Cleanup PR-5: scope the guard so later &mut use of the module is legal.
            // Assert on the actually-routed shard (Alice's route, not a hardcoded 0).
            let alice_shard = sharding_module.shard_for_account("Alice").unwrap();
            let shard = sharding_module
                .shards
                .get(&alice_shard)
                .unwrap()
                .lock()
                .unwrap();
            assert!(
                shard.transactions.len() >= 2,
                "Routed shard should hold both assigned transactions."
            );
        }

        // Step 3: Manual shard state initialization
        let mut shard_states = HashMap::new();
        shard_states.insert(
            1,
            vec![
                create_sample_transaction(3, "Charlie", "Dave", 75),
                create_sample_transaction(4, "Eve", "Frank", 25),
            ],
        );

        // Cleanup PR-5: initialize_shards_from_state does not exist on the current
        // module; apply the prepared state directly to shard 1 (same end state).
        for tx in shard_states.remove(&1).unwrap() {
            sharding_module
                .shards
                .get(&1)
                .unwrap()
                .lock()
                .unwrap()
                .transactions
                .push_back(crate::shard_manager::QueuedTransaction {
                    transaction: tx,
                    home_shard_id: 1,
                });
        }
        {
            let shard1 = sharding_module.shards.get(&1).unwrap().lock().unwrap();
            assert_eq!(
                shard1.transactions.len(),
                2,
                "Shard 1 should have 2 transactions."
            );
        }

        // Step 4: Trigger rebalance
        let _ = sharding_module.monitor_and_auto_rebalance();
        {
            // Cleanup PR-5: the original >=0 check was a tautology; assert the
            // post-rebalance invariant that all shards still exist.
            let _post_rebalance_shard = sharding_module.shards.get(&0).unwrap().lock().unwrap();
            assert_eq!(
                sharding_module.shards.len(),
                4,
                "Rebalance must preserve the shard count."
            );
        }

        // Step 5: Broadcast shard state (mock test)
        // Cleanup PR-5: broadcast_shard_state does not exist on the current module;
        // broadcast the shard snapshot over the injected P2P node instead.
        p2p_for_broadcast
            .broadcast(crate::p2p::P2PMessage::ShardState(
                "shard-state-snapshot".to_string(),
            ))
            .expect("shard state broadcast");

        println!("✅ All shard state tests passed!");
    }
}
