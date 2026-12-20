// ================= TRANSACTION-ADMISSION AI ADVISORY =================
//
// Wires the Phase-4 advisory pipeline (FeatureExtractor → AIDecisionModule)
// into transaction admission:
//
//   OnChainTelemetry → deterministic features → anomaly assessment
//   → Allow / Review / Reject advice (signed by the AI keypair)
//
// KEY INVARIANT (whitepaper): AI ADVICE ONLY — it cannot execute changes.
// By default the advisory observes and records; nothing is blocked. Setting
// `BLEEP_AI_ENFORCE=1` upgrades Reject verdicts (with sufficient confidence)
// to admission failures — governance/operator choice, never AI's.
//
// Failure policy: if extraction or analysis fails, admission proceeds
// (fail-open). The AI layer must never become a liveness dependency.

use crate::ai_decision_module::{AIDecisionModule, AnomalyClass};
use crate::feature_extractor::{
    ConsensusMetrics, FeatureExtractor, FinalityMetrics, NetworkMetrics, OnChainTelemetry,
    ValidatorMetrics,
};
use serde::{Deserialize, Serialize};

/// Admission verdict derived from the anomaly classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisoryDecision {
    Allow,
    Review,
    Reject,
}

/// Advice returned to callers (RPC admission, /rpc/ai/assess).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxAdvice {
    pub decision: AdvisoryDecision,
    pub anomaly_score: f64,
    pub classification: String,
    pub confidence: f64,
    /// True when BLEEP_AI_ENFORCE=1 was active at layer construction.
    pub enforce_active: bool,
    pub reasons: Vec<String>,
}

/// Deterministic AI advisory layer for transaction admission.
pub struct TxAdvisoryLayer {
    extractor: FeatureExtractor,
    decision: AIDecisionModule,
    /// Enforcement switch (BLEEP_AI_ENFORCE=1). False = advisory only.
    pub enforce: bool,
    /// Most recent assessment (observable via /rpc/ai/status).
    pub last_advice: Option<TxAdvice>,
}

impl TxAdvisoryLayer {
    /// Build the layer, reading the enforcement switch once from the
    /// environment (`BLEEP_AI_ENFORCE=1` enables blocking Reject verdicts).
    pub fn new() -> Self {
        let enforce = std::env::var("BLEEP_AI_ENFORCE")
            .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        Self {
            extractor: FeatureExtractor::new(),
            decision: AIDecisionModule::new(),
            enforce,
            last_advice: None,
        }
    }

    /// Run the advisory pipeline over live telemetry. Returns the advice
    /// (also stored as `last_advice`). Errors mean "no opinion" — callers
    /// must fail open.
    pub fn assess(&mut self, telemetry: &OnChainTelemetry) -> Result<TxAdvice, String> {
        let features = self
            .extractor
            .extract(telemetry)
            .map_err(|error| format!("feature extraction failed: {error:?}"))?;
        let (assessment, _signature) = self
            .decision
            .analyze(&features)
            .map_err(|error| format!("anomaly analysis failed: {error:?}"))?;

        let mut decision = match assessment.classification {
            AnomalyClass::Critical => AdvisoryDecision::Reject,
            AnomalyClass::Anomalous => AdvisoryDecision::Review,
            AnomalyClass::Degraded | AnomalyClass::Healthy => AdvisoryDecision::Allow,
        };
        // Never hard-reject below the confidence floor: low-confidence
        // critical verdicts degrade to Review, not Reject.
        if decision == AdvisoryDecision::Reject && assessment.confidence < self.min_confidence() {
            decision = AdvisoryDecision::Review;
        }

        let mut reasons = vec![format!(
            "classification={:?} anomaly_score={:.1} confidence={:.1}",
            assessment.classification, assessment.anomaly_score, assessment.confidence
        )];
        if decision == AdvisoryDecision::Review {
            reasons.push("elevated anomaly metrics — manual review recommended".to_string());
        }

        let advice = TxAdvice {
            decision,
            anomaly_score: assessment.anomaly_score,
            classification: format!("{:?}", assessment.classification),
            confidence: assessment.confidence,
            enforce_active: self.enforce,
            reasons,
        };
        self.last_advice = Some(advice.clone());
        Ok(advice)
    }

    /// Enforcement predicate: only Reject verdicts block, only when the
    /// operator opted in via BLEEP_AI_ENFORCE=1.
    pub fn should_block(&self, advice: &TxAdvice) -> bool {
        self.enforce && advice.decision == AdvisoryDecision::Reject
    }

    fn min_confidence(&self) -> f64 {
        // Mirrors AIDecisionModule's confidence floor.
        60.0
    }
}

impl Default for TxAdvisoryLayer {
    fn default() -> Self {
        Self::new()
    }
}

/// Build telemetry from raw metric inputs (used by RPC adapters that hold
/// live state but not a full StateManager snapshot).
pub fn telemetry_from_parts(
    epoch: u64,
    validator_count: u64,
    healthy_validators: u64,
    blocks_per_epoch: u64,
    validators: Vec<ValidatorMetrics>,
    avg_block_time_ms: u64,
    finality_lag: u64,
) -> OnChainTelemetry {
    OnChainTelemetry {
        epoch,
        network: NetworkMetrics {
            validator_count,
            healthy_count: healthy_validators,
            stalled_count: validator_count.saturating_sub(healthy_validators),
            latency_ms: avg_block_time_ms,
        },
        consensus: ConsensusMetrics {
            blocks_per_epoch,
            avg_block_time_ms,
            consensus_rounds: 1,
            failed_proposals: 0,
        },
        validators,
        finality: FinalityMetrics {
            last_finalized_epoch: epoch,
            current_epoch: epoch,
            finality_lag,
            blocks_per_finality: blocks_per_epoch.max(1),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_telemetry() -> OnChainTelemetry {
        telemetry_from_parts(
            7,
            4,
            4,
            100,
            vec![
                ValidatorMetrics {
                    id: "v0".to_string(),
                    proposals: 10,
                    missed: 0,
                    stake: 1_000,
                    is_active: true,
                },
                ValidatorMetrics {
                    id: "v1".to_string(),
                    proposals: 10,
                    missed: 0,
                    stake: 1_000,
                    is_active: true,
                },
            ],
            1_000,
            0,
        )
    }

    #[test]
    fn advisory_defaults_to_non_enforcing() {
        let layer = TxAdvisoryLayer::new();
        assert!(!layer.enforce, "advisory-only unless BLEEP_AI_ENFORCE=1");
    }

    #[test]
    fn assess_returns_advice_and_records_it() {
        let mut layer = TxAdvisoryLayer::new();
        let advice = layer
            .assess(&sample_telemetry())
            .expect("healthy telemetry must produce advice");
        assert!(matches!(
            advice.decision,
            AdvisoryDecision::Allow | AdvisoryDecision::Review | AdvisoryDecision::Reject
        ));
        assert!(layer.last_advice.is_some());
        assert!(
            !layer.should_block(&advice),
            "non-enforcing layer never blocks"
        );
    }

    #[test]
    fn enforce_blocks_only_reject_verdicts() {
        let mut layer = TxAdvisoryLayer::new();
        layer.enforce = true;
        let allow = TxAdvice {
            decision: AdvisoryDecision::Allow,
            anomaly_score: 5.0,
            classification: "Healthy".to_string(),
            confidence: 90.0,
            enforce_active: true,
            reasons: vec![],
        };
        let reject = TxAdvice {
            decision: AdvisoryDecision::Reject,
            anomaly_score: 90.0,
            classification: "Critical".to_string(),
            confidence: 95.0,
            enforce_active: true,
            reasons: vec![],
        };
        assert!(!layer.should_block(&allow));
        assert!(layer.should_block(&reject));
    }
}
