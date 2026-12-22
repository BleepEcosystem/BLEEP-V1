// === Core Blockchain Logic ===
pub mod block;
pub mod block_validation;
pub mod blockchain;
pub mod networking;
pub mod state;

// === Transactions and Mempool ===
pub mod mempool;
pub mod mempool_bridge;
pub mod merkle_tree;
pub mod transaction;
pub mod transaction_manager;
pub mod transaction_pool;

// === Identity and Security ===
pub mod anti_asset_loss;
pub mod proof_of_identity;

// === Protocol Enforcement ===
pub mod invariant_enforcement;
pub mod protocol_invariants;

// === Decision & Attestation ===
pub mod decision_attestation;
pub mod decision_verification;

// === Cleanup PR-2: previously-orphaned modules (integrated) ===
// These files existed in-tree but were not declared by any module tree.
// PR-2 wires them in; each compiles cleanly with existing dependencies and
// has no runtime side effects (pure types/logic — nothing runs on import).
pub mod adversarial_testnet;
pub mod migration_rules;
pub mod observability;
pub mod protocol_version;
pub mod rollback_mechanism;
pub mod scenario_injector;
pub mod upgrade_engine;

// === Re-exports for broader ecosystem access ===
pub use anti_asset_loss::*;
pub use block::{Block, BlockHeader, CompactBlock};
pub use block_validation::*;
pub use blockchain::*;
pub use decision_attestation::*;
pub use decision_verification::*;
pub use invariant_enforcement::*;
pub use mempool::*;
pub use proof_of_identity::*;
pub use protocol_invariants::*;
pub use transaction::ZKTransaction;
pub use transaction_manager::*;
pub use transaction_pool::*;

// === Internal Unit Tests ===
#[cfg(test)]
mod phase5_quick_verification;
#[cfg(test)]
mod phase5_upgrade_tests;
#[cfg(test)]
mod phase6_adversarial_tests;
#[cfg(test)]
mod tests;

pub use mempool_bridge::run_mempool_bridge;
