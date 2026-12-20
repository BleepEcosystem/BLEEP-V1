//! Legacy adaptive consensus-mode recommender.
//!
//! Deterministic, caller-driven mode prediction: given a history of
//! `(load, latency, reliability)` observations supplied by the caller,
//! [`AdaptiveModeRecommender`] recommends PoS / PBFT / PoW from a
//! weighted-average reliability score.
//!
//! # Scope — read before using
//!
//! - This module does **not** collect telemetry. There is no network fetch,
//!   no background loop, and no embedded execution of consensus rounds.
//!   Earlier revisions shipped placeholder metric fetchers and no-op
//!   `pos_process` / `pbft_process` / `pow_process` functions; those were
//!   removed because they presented stubs as live behaviour.
//! - The module is **not wired** into the live block-production path. Live
//!   mode selection is performed by `ConsensusOrchestrator`
//!   (`crate::orchestrator`) from validator-liveness data.
//! - All calculations are deterministic and reproducible: honest nodes given
//!   the same metrics history derive the same recommendation.

use crate::consensus::ConsensusMode;
use log::{info, warn};
use std::collections::HashMap;

/// In-memory validator observation used by the recommender's adjustment
/// heuristic. This is **not** the on-chain validator registry
/// (`crate::validator_identity::ValidatorRegistry`) and its mutations are
/// never written to chain state.
#[derive(Debug, Clone)]
pub struct Validator {
    /// Local performance score (0.0–1.0 bookkeeping value).
    pub reputation: f64,
    /// Observed network latency in milliseconds.
    pub latency: u64,
    /// Observed stake amount for PoS weighting.
    pub stake: f64,
}

/// Deterministic consensus-mode recommender (legacy, advisory only).
///
/// Analyzes caller-supplied network metrics deterministically to recommend
/// the most suitable consensus mode. All calculations are deterministic and
/// reproducible across nodes; the recommendation is advisory and carries no
/// authority over BFT safety decisions.
pub struct AdaptiveModeRecommender {
    /// Most recently recommended consensus mode.
    pub consensus_mode: ConsensusMode,
    /// Local validator observations (see [`Validator`]).
    pub validators: HashMap<String, Validator>,
    /// History of `(load, latency, reliability)` observations.
    pub metrics_history: Vec<(u64, u64, f64)>,

    /// Weighting factor for recent observations (multiplicative per epoch back)
    pub recency_weight_factor: f64,

    /// Convenience vectors used by tests and telemetry
    pub network_load: Vec<u64>,
    pub average_latency: Vec<u64>,
    pub reliability: Vec<f64>,
}

impl AdaptiveModeRecommender {
    /// Create a recommender over the supplied local validator observations.
    ///
    /// # Arguments
    /// * `validators` - Map of validator IDs to local observations
    pub fn new(validators: HashMap<String, Validator>) -> Self {
        AdaptiveModeRecommender {
            consensus_mode: ConsensusMode::PoS, // Default
            validators,
            metrics_history: vec![],
            recency_weight_factor: 4.0,
            network_load: vec![],
            average_latency: vec![],
            reliability: vec![],
        }
    }

    /// Record one caller-supplied metrics observation.
    ///
    /// The caller is responsible for sourcing these values (telemetry,
    /// simulation, or tests); this module never fetches them itself.
    ///
    /// # Arguments
    /// * `load` - Network load percentage (0-100)
    /// * `latency` - Average network latency in milliseconds
    /// * `reliability` - Network health score (0.0-1.0)
    pub fn collect_metrics(&mut self, load: u64, latency: u64, reliability: f64) {
        self.metrics_history.push((load, latency, reliability));
        self.network_load.push(load);
        self.average_latency.push(latency);
        self.reliability.push(reliability);
        info!(
            "Metrics recorded: Load={}%, Latency={}ms, Reliability={:.2}",
            load, latency, reliability
        );
    }

    /// Deterministic consensus mode prediction.
    ///
    /// Uses weighted averaging with recency bias to compute a predicted
    /// reliability score. Given identical `metrics_history`, all honest nodes
    /// compute the same recommendation.
    ///
    /// # Algorithm
    /// 1. If history is empty, default to PoS
    /// 2. Weight recent observations more heavily
    /// 3. Compute weighted average reliability
    /// 4. Select mode based on reliability threshold
    pub fn predict_best_consensus(&self) -> ConsensusMode {
        if self.metrics_history.is_empty() {
            return ConsensusMode::PoS;
        }

        // Extract reliability scores from metrics history
        let reliabilities: Vec<f64> = self
            .metrics_history
            .iter()
            .map(|(_, _, reliability)| *reliability)
            .collect();

        // Compute deterministic weighted average with recency bias
        let predicted_reliability = self.compute_weighted_reliability(&reliabilities);

        info!(
            "Mode prediction: Reliability={:.2} based on {} metrics",
            predicted_reliability,
            reliabilities.len()
        );

        // Determine consensus mode based on predicted reliability.
        // The decision is deterministic and based solely on the reliability score.
        match predicted_reliability {
            r if r < 0.6 => {
                warn!(
                    "Low reliability prediction ({:.2}); recommending PoW for security",
                    r
                );
                ConsensusMode::PoW
            }
            r if r < 0.8 => {
                info!(
                    "Medium reliability prediction ({:.2}); recommending PBFT for balance",
                    r
                );
                ConsensusMode::PBFT
            }
            r => {
                info!(
                    "High reliability prediction ({:.2}); recommending PoS for efficiency",
                    r
                );
                ConsensusMode::PoS
            }
        }
    }

    /// Compute a weighted reliability score.
    ///
    /// Uses linearly increasing weights so more recent observations have
    /// higher weight. Deterministic: same input always produces same output.
    fn compute_weighted_reliability(&self, reliabilities: &[f64]) -> f64 {
        if reliabilities.is_empty() {
            return 0.95; // Default optimistic estimate
        }

        let len = reliabilities.len() as f64;
        let mut total_weight: f64 = 0.0;
        let mut weighted_sum: f64 = 0.0;

        // Weight older observations less, newer observations more.
        // Using linear weighting: weight = 1 + relative_age * recency_factor
        for (index, &reliability) in reliabilities.iter().enumerate() {
            let relative_age = (index as f64) / len;
            let weight = 1.0 + relative_age * self.recency_weight_factor;
            total_weight += weight;
            weighted_sum += reliability * weight;
        }

        (weighted_sum / total_weight).clamp(0.0, 1.0)
    }

    /// Adjust the **local** validator observation map (reward/penalty
    /// heuristic). Operates only on this in-memory struct; it does not invoke
    /// `SlashingEngine`, mutate stake, or write chain state.
    pub fn adjust_validators(&mut self) {
        for (id, validator) in self.validators.iter_mut() {
            let score = (validator.reputation * 0.8) - (validator.latency as f64 * 0.2)
                + (validator.stake * 0.05);

            if score < 0.5 {
                validator.reputation *= 0.85; // Penalize bad validators
                validator.stake *= 0.95; // Reduce stake as penalty
                warn!(
                    "Validator {} penalized (local observation). New Reputation: {:.2}, New Stake: {:.2}",
                    id, validator.reputation, validator.stake
                );
            } else {
                validator.reputation *= 1.1; // Reward good validators
                validator.stake *= 1.05; // Increase stake as reward
                info!(
                    "Validator {} rewarded (local observation). New Reputation: {:.2}, New Stake: {:.2}",
                    id, validator.reputation, validator.stake
                );
            }
        }
    }

    /// Record one observation, update the recommended mode, and run the local
    /// validator adjustment heuristic. Advisory only — does not switch the
    /// live consensus engine or execute consensus rounds.
    pub fn run_adaptive_logic(&mut self, load: u64, latency: u64, reliability: f64) {
        self.collect_metrics(load, latency, reliability);
        let recommended_mode = self.predict_best_consensus();

        if self.consensus_mode != recommended_mode {
            info!(
                "Recommended mode changed: {:?} → {:?}",
                self.consensus_mode, recommended_mode
            );
            self.consensus_mode = recommended_mode;
        }

        self.adjust_validators();
    }
}
