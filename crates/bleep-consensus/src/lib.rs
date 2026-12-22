pub mod block_producer;
pub mod blockchain_state;
pub mod consensus;
pub mod engine;
pub mod epoch;
pub mod finality;
pub mod incident_detector;
pub mod legacy_adaptive_logic;
pub mod networking;
pub mod orchestrator;
pub mod pbft_engine;
pub mod pos_engine;
pub mod pow_engine;
pub mod recovery_controller;
pub mod self_healing_orchestrator;
pub mod slashing_engine;
pub mod validator_identity;

// === Cleanup PR-2: previously-orphaned modules (integrated) ===
pub mod ai_advisory;
pub mod safety_invariants;

pub use blockchain_state::BlockchainState;
pub use consensus::{BLEEPAdaptiveConsensus, ConsensusMode, Validator};
pub use engine::{ConsensusEngine, ConsensusError};
pub use epoch::{ConsensusMode as EpochConsensusMode, EpochConfig, EpochState};
pub use finality::{
    FinalityHeader, FinalityManager, FinalityProof, FinalizityManager, FinalizyCertificate,
    ValidatorSignature,
};
pub use networking::NetworkingModule;
pub use orchestrator::ConsensusOrchestrator;
pub use slashing_engine::{SlashingEngine, SlashingEvent, SlashingEvidence, SlashingPenalty};
pub use validator_identity::{ValidatorIdentity, ValidatorRegistry, ValidatorState};

pub use block_producer::{
    ensure_live_finality_mode_supported, start_block_producer, BlockProducer, FinalizedBlock,
    ProducerConfig, BLOCK_INTERVAL_MS, MAX_TXS_PER_BLOCK,
};
pub use pbft_engine::{
    LivePbftFinality, PbftCommitSignature, PbftFinalityCertificate, PbftMessage, PbftPhase,
    PBFT_MESSAGE_TYPE,
};

pub mod gossip_bridge;
pub use gossip_bridge::{decode_finalized_block, encode_finalized_block, GossipBridge};

// ── Hardening-phase modules ────────────────────────────────────────────────────
pub mod chaos_engine;
pub mod performance_bench;
pub mod shard_coordinator;

pub use chaos_engine::{
    ChaosConfig, ChaosEngine, ChaosOutcome, ChaosScenario, ChaosSummary, ContinuousChaosHarness,
};
pub use performance_bench::{
    BenchmarkResult, PerformanceBenchmark, TpsWindow, BENCHMARK_DURATION_SECS, TARGET_TPS,
};
pub use shard_coordinator::{
    CrossShardState, CrossShardTx, EpochStats, ShardCoordinator, ShardId, StressTestResult,
    NUM_SHARDS as SHARD_COUNT,
};

pub mod security_audit;
pub use security_audit::{AuditFinding, AuditReport, AuditSummary, FindingStatus, Severity};

// Cleanup PR-5: let deferred integration tests address the crate by name.
extern crate self as bleep_consensus;

// Place the tests module after public exports so test code can access re-exports
#[cfg(test)]
mod integration_tests;
#[cfg(test)]
mod phase1_integration_tests;
pub mod tests;
