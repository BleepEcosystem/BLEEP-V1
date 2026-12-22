//! DEFERRED TO PR-5 — Cleanup PR-2 (orphan reconciliation).
//! This file contains test code that is not wired into any module tree.
//! PR-5 (test restoration) decides integration; it does not compile today.
//! Full table: ORPHAN_DISPOSITIONS.md.

// ============================================================================
// BLEEP-STATE: proptest Property Tests — Sprint 8
//
// These tests express algebraic and safety properties that must hold for
// ALL inputs, not just the specific cases covered by unit tests.
// Run with: cargo test --package bleep-state proptest
// ============================================================================

#[cfg(test)]
mod proptest_merkle {
    // Cleanup PR-5: adapted to the account-trie API (SparseMerkleTrie).
    use crate::state_merkle::{MerkleProof, ProofNode, SparseMerkleTrie};
    use proptest::prelude::*;

    // Arbitrary key/value pair strategy
    fn key_val() -> impl Strategy<Value = (Vec<u8>, Vec<u8>)> {
        (
            prop::collection::vec(any::<u8>(), 1..=64),
            prop::collection::vec(any::<u8>(), 0..=128),
        )
    }

    proptest! {
        // ── Property 1: Membership proof always verifies for inserted keys ──
        #[test]
        fn prop_inserted_key_proves_membership(
            entries in prop::collection::vec(key_val(), 1..=16)
        ) {
            let mut trie = SparseMerkleTrie::new();
            let mut inserted: Vec<String> = Vec::new();

            for (k, v) in &entries {
                // Cleanup PR-5: KV entries map to account leaves (address, balance, nonce).
                let address = format!("0x{}", hex::encode(k));
                trie.insert(&address, v.len() as u128, 0);
                inserted.push(address);
            }

            // Every inserted key must produce a valid membership proof
            for address in &inserted {
                let proof = trie.prove(address);
                prop_assert!(
                    trie.verify_proof(&proof),
                    "Proof for inserted account {} failed to verify", address
                );
            }
        }

        // ── Property 2: Root changes after distinct key insertion ──
        #[test]
        fn prop_root_changes_on_new_key(kv in key_val()) {
            let (k, v) = kv;
            if k.is_empty() { return Ok(()); }
            let mut trie = SparseMerkleTrie::new();
            let root_empty = trie.root();

            let address = format!("0x{}", hex::encode(&k));
            trie.insert(&address, v.len() as u128, 0);
            let root_after = trie.root();

            // After inserting any key into the empty trie, root must change
            prop_assert_ne!(
                root_empty, root_after,
                "Root must change after first insertion"
            );
        }

        // ── Property 3: Idempotent re-insert does not change root ──
        #[test]
        fn prop_reinsert_same_kv_is_idempotent(kv in key_val()) {
            let (k, v) = kv;
            if k.is_empty() { return Ok(()); }

            let mut trie = SparseMerkleTrie::new();
            let address = format!("0x{}", hex::encode(&k));
            trie.insert(&address, v.len() as u128, 0);
            let root_first = trie.root();

            trie.insert(&address, v.len() as u128, 0);
            let root_second = trie.root();

            prop_assert_eq!(
                root_first, root_second,
                "Re-inserting the same (k,v) must not change the root"
            );
        }

        // ── Property 4: Garbage proof does not verify ──
        #[test]
        fn prop_garbage_proof_fails(
            key in prop::collection::vec(any::<u8>(), 1..=32),
            garbage in prop::collection::vec(any::<u8>(), 32..=32),
        ) {
            let mut trie = SparseMerkleTrie::new();  // empty trie
            let bad_proof = MerkleProof {
                address: hex::encode(&key),
                exists: false,
                leaf: [0u8; 32],
                path: (0..256)
                    .map(|_| ProofNode {
                        sibling: garbage.clone().try_into().unwrap(),
                        is_right: false,
                    })
                    .collect(),
                root: [0u8; 32],
            };
            // Garbage proof on empty trie must not verify
            prop_assert!(
                !trie.verify_proof(&bad_proof),
                "Garbage proof verified in empty trie — soundness violated"
            );
        }

        // ── Property 5: Multiple keys — all proofs independent ──
        #[test]
        fn prop_multiple_keys_independent_proofs(
            entries in prop::collection::vec(key_val(), 2..=8)
        ) {
            let mut trie = SparseMerkleTrie::new();
            let mut unique_keys: std::collections::HashSet<String> = Default::default();

            for (k, v) in &entries {
                if !k.is_empty() && k.len() <= 64 {
                    let address = format!("0x{}", hex::encode(k));
                    trie.insert(&address, v.len() as u128, 0);
                    unique_keys.insert(address);
                }
            }

            // Proofs for each inserted key must be independently valid
            for address in &unique_keys {
                let proof = trie.prove(address);
                prop_assert!(
                    trie.verify_proof(&proof),
                    "Proof for {} failed after multi-key insertion", address
                );
            }
        }
    }
}

#[cfg(test)]
mod proptest_state {
    use crate::state_manager::StateManager;
    use proptest::prelude::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn address() -> impl Strategy<Value = String> {
        prop::collection::vec(any::<u8>(), 20).prop_map(|b| format!("0x{}", hex::encode(b)))
    }

    proptest! {
        // ── Property 1: Fund conservation (no creation / destruction) ──
        #[test]
        fn prop_transfer_conserves_funds(
            sender   in address(),
            receiver in address(),
            initial  in 1u64..=10_000_000u64,
            amount   in 0u64..=10_000_000u64,
            _nonce    in 0u64..=1000u64,
        ) {
            let mut mgr = StateManager::new();
            mgr.set_balance(&sender, initial.into()).expect("seed balance");

            let total_before = mgr.get_balance(&sender)
                .saturating_add(mgr.get_balance(&receiver));

            // Cleanup PR-5: current API is apply_transfer(s, r, amount, nonce, timestamp) -> bool.
            let result = mgr.apply_transfer(
                &sender,
                &receiver,
                amount.into(),
                mgr.get_nonce(&sender),
                now_secs(),
            );

            // If same address, balance is unchanged regardless
            if sender == receiver {
                prop_assert_eq!(
                    mgr.get_balance(&sender),
                    initial as u128,
                    "Self-transfer must not change balance"
                );
            } else {
                let total_after = mgr.get_balance(&sender)
                    .saturating_add(mgr.get_balance(&receiver));

                if result {
                    prop_assert_eq!(
                        total_before, total_after,
                        "Successful transfer must conserve total funds"
                    );
                } else {
                    prop_assert_eq!(
                        total_before, total_after,
                        "Failed transfer must not change total funds"
                    );
                }
            }
        }

        // ── Property 2: Overdraft is rejected ──
        #[test]
        fn prop_overdraft_rejected(
            sender in address(),
            receiver in address(),
            balance in 0u64..=1_000_000u64,
            overspend in 1u64..=1_000_000u64,
            _nonce in 0u64..=100u64,
        ) {
            if sender == receiver { return Ok(()); }

            let mut mgr = StateManager::new();
            mgr.set_balance(&sender, balance.into()).expect("seed balance");

            let excess_amount = balance.saturating_add(overspend);
            let result = mgr.apply_transfer(
                &sender,
                &receiver,
                excess_amount as u128,
                mgr.get_nonce(&sender),
                now_secs(),
            );

            prop_assert!(
                !result,
                "Overdraft of {} with balance {} should be rejected", excess_amount, balance
            );

            // Balance must be unchanged
            prop_assert_eq!(
                mgr.get_balance(&sender),
                balance as u128,
                "Sender balance must not change on rejected overdraft"
            );
        }

        // ── Property 3: Balance never wraps (no negative balances) ──
        #[test]
        fn prop_balance_never_negative(
            sender in address(),
            receiver in address(),
            // Cleanup PR-5: bound by MAX_SUPPLY (2e16 µBLEEP); u64::MAX/2 overran it.
            initial in 0u64..=1_000_000_000_000u64,
            amount  in 0u64..=1_000_000_000_000u64,
            _nonce   in 0u64..=100u64,
        ) {
            if sender == receiver { return Ok(()); }

            let mut mgr = StateManager::new();
            mgr.set_balance(&sender, initial.into()).expect("seed balance");

            let _ = mgr.apply_transfer(
                &sender,
                &receiver,
                amount as u128,
                mgr.get_nonce(&sender),
                now_secs(),
            );

            // u64 cannot go below 0, but we verify no checked_sub panic occurred
            let _ = mgr.get_balance(&sender);
            let _ = mgr.get_balance(&receiver);
        }

        // ── Property 4: Zero-amount transfer is a no-op ──
        #[test]
        fn prop_zero_amount_is_noop(
            sender in address(),
            receiver in address(),
            balance in 0u64..=1_000_000u64,
            _nonce   in 0u64..=100u64,
        ) {
            if sender == receiver { return Ok(()); }

            let mut mgr = StateManager::new();
            mgr.set_balance(&sender, balance.into()).expect("seed balance");
            let root_before = mgr.state_root();

            let _ = mgr.apply_transfer(
                &sender,
                &receiver,
                0,
                mgr.get_nonce(&sender),
                now_secs(),
            );

            let root_after = mgr.state_root();

            // Zero-amount transfer: balances unchanged
            prop_assert_eq!(mgr.get_balance(&sender), balance as u128);
            prop_assert_eq!(mgr.get_balance(&receiver), 0u128);
            // Root should not change for a no-op
            prop_assert_eq!(root_before, root_after,
                "Zero-amount transfer must not change state root");
        }
    }
}
