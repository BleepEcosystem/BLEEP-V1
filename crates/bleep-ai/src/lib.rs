// ==================== PHASE 4: AI ADVISORY MODULE ====================
//
// This module implements BLEEP's AI Advisory System that enhances protocol
// safety without becoming a trusted party.
//
// KEY INVARIANTS:
// 1. AI advises only - cannot execute changes
// 2. All AI outputs are signed and verifiable
// 3. Governance votes on AI recommendations
// 4. AI cannot bypass governance authority
// 5. Deterministic feature extraction (reproducible)
// 6. Fallback mechanisms if AI fails

pub mod ai_decision_module;
pub mod feature_extractor;
pub mod governance_integration;

// Legacy modules (Phase 3)
pub mod ai_attestation;
pub mod ai_consensus_integration;
pub mod ai_constraint_validator;
pub mod ai_feedback_loop;
pub mod ai_proposal_types;
pub mod deterministic_inference;

#[cfg(test)]
mod phase3_tests;

#[cfg(test)]
mod phase3_unit_tests;

// Re-export commonly used types
pub use deterministic_inference::{
    DeterministicInferenceEngine, DeterministicInferenceError, DeterministicInferenceResult,
    InferenceRecord, ModelMetadata,
};

pub use ai_proposal_types::{
    AIProposal, AIProposalError, ConsensusModeProposal, EvidenceType, GovernancePriorityProposal,
    ShardRebalanceProposal, ShardRollbackProposal, TokenomicsProposal, ValidatorSecurityProposal,
};

pub use ai_attestation::{
    AIAttestationManager, AIAttestationRecord, AIOutputCommitment, ConstraintOutcome,
    ProofOfInference,
};

pub use ai_constraint_validator::{
    ConstraintContext, ConstraintError, ConstraintResult, ConstraintValidator, ProtocolInvariants,
};

pub use ai_consensus_integration::{
    AIConsensusOrchestrator, ConsensusProposal, HealingAction, HealingExecution, ProposalOutcome,
    ProposalState,
};

pub use ai_feedback_loop::{
    AccuracyMetrics, ConfidenceCalibration, FeedbackManager, ModelPerformance, SystemHealthMetrics,
};

// PHASE 4: AI ADVISORY SYSTEM
pub use feature_extractor::{
    ConsensusMetrics, ExtractedFeatures, FeatureExtractor, FinalityMetrics, NetworkMetrics,
    OnChainTelemetry, ValidatorMetrics,
};

pub use ai_decision_module::{
    AIDecisionModule, AIError, AISignature, AnomalyAssessment, AnomalyClass, RecoveryRecommendation,
};

pub use governance_integration::{
    AIAssessmentProposal, AIFeedback, GovernanceError, GovernanceIntegration, VoteStatus,
};

pub mod ai_assistant;
pub mod ai_decision;
pub mod analytics;
pub mod bleep_connect;
pub mod compliance;
pub mod consensus;
pub mod energy_monitor;
pub mod governance;
pub mod interoperability;
pub mod security;
pub mod sharding;
pub mod smart_contracts;
pub mod tx_advisory;
pub mod wallet;
pub mod zkp_verification;
