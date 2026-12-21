// PHASE 5: AI-DRIVEN PROTOCOL EVOLUTION LAYER
// AI Hooks - Bounded AI involvement in protocol evolution
//
// SAFETY INVARIANTS:
// 1. AI hooks only provide advisory input
// 2. AI cannot bypass governance or consensus
// 3. AI cannot directly trigger protocol changes
// 4. AI cannot introduce randomness or non-determinism
// 5. AI cannot modify state
// 6. All AI recommendations are auditable
// 7. AI reputation affects only advisory weighting
// 8. Critical decisions require validator consensus

use crate::protocol_rules::{ProtocolRuleSet, RuleValue};
use log::info;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AIHookError {
    #[error("Analysis failed: {0}")]
    AnalysisFailed(String),

    #[error("Invalid recommendation: {0}")]
    InvalidRecommendation(String),

    #[error("Execution attempted: AI cannot execute")]
    ExecutionAttempted,

    #[error("Non-deterministic behavior detected")]
    NonDeterminism,
}

/// Advisory score from AI analysis [0, 100]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvisoryScore {
    /// Score value
    pub score: u8,

    /// Rationale for the score
    pub rationale: String,

    /// Confidence in the analysis
    pub confidence: u8,

    /// Severity assessment (if issues found)
    pub severity: Option<String>,
}

/// AI historical data analysis result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoricalAnalysis {
    /// Metric being analyzed
    pub metric_name: String,

    /// Current value
    pub current_value: f64,

    /// Historical trend (positive, stable, negative)
    pub trend: String,

    /// Recommended action (if any)
    pub recommendation: Option<String>,

    /// Supporting data points
    pub data_points: Vec<(u64, f64)>, // (epoch, value)
}

/// Deterministic simulation result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationResult {
    /// Proposal being simulated
    pub proposal_id: String,

    /// Estimated impact on performance
    pub performance_impact: i32, // Percentage change

    /// Estimated impact on safety
    pub safety_impact: i32, // Positive = safer, negative = riskier

    /// Worst-case scenario assessment
    pub worst_case_description: String,

    /// Best-case scenario assessment
    pub best_case_description: String,

    /// Recommendation (advisory only)
    pub recommendation: String,
}

/// AI-provided optimization suggestion
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptimizationSuggestion {
    /// Rule being optimized
    pub rule_name: String,

    /// Current value
    pub current_value: RuleValue,

    /// Suggested value
    pub suggested_value: RuleValue,

    /// Rationale
    pub rationale: String,

    /// Expected benefit
    pub expected_benefit: String,

    /// Risk assessment
    pub risk_assessment: String,

    /// AI confidence [0, 100]
    pub confidence: u8,
}

/// AI Hooks Interface
///
/// These hooks allow bounded AI participation in protocol evolution.
/// CRITICAL: AI CANNOT execute, only recommend.
pub struct AIHooks {
    /// Name of the AI system
    pub name: String,

    /// Current AI model version
    pub model_version: String,

    /// Historical analyses (immutable, for auditing)
    analyses: HashMap<String, HistoricalAnalysis>,

    /// Simulation results (for evaluation)
    // Cleanup PR-4: only readers were removed dead pub fns; field retained for state shape.
    #[allow(dead_code)]
    simulations: HashMap<String, SimulationResult>,

    /// Optimization suggestions (advisory)
    suggestions: Vec<OptimizationSuggestion>,
}

impl AIHooks {
    pub fn new(name: String, model_version: String) -> Self {
        AIHooks {
            name,
            model_version,
            analyses: HashMap::new(),
            simulations: HashMap::new(),
            suggestions: Vec::new(),
        }
    }

    /// HOOK 1: Analyze historical protocol metrics
    ///
    /// SAFETY: Off-chain only, no state modification, deterministic
    pub fn analyze_historical_data(
        &mut self,
        metric_name: String,
        data_points: Vec<(u64, f64)>,
    ) -> Result<HistoricalAnalysis, AIHookError> {
        if data_points.is_empty() {
            return Err(AIHookError::AnalysisFailed(
                "No data points provided".to_string(),
            ));
        }

        // Compute trend deterministically
        let trend = if data_points.len() >= 2 {
            let first = data_points[0].1;
            let last = data_points[data_points.len() - 1].1;

            if last * 10.0 >= first * 11.0 {
                "POSITIVE"
            } else if last * 10.0 <= first * 9.0 {
                "NEGATIVE"
            } else {
                "STABLE"
            }
        } else {
            "STABLE"
        };

        let analysis = HistoricalAnalysis {
            metric_name: metric_name.clone(),
            current_value: data_points[data_points.len() - 1].1,
            trend: trend.to_string(),
            recommendation: None,
            data_points,
        };

        self.analyses.insert(metric_name, analysis.clone());

        info!(
            "AI historical analysis: {} = {}",
            analysis.metric_name, analysis.trend
        );

        Ok(analysis)
    }

    /// HOOK 3: Suggest protocol optimizations (advisory)
    ///
    /// SAFETY: Only suggestions, requires governance approval to implement
    pub fn suggest_optimizations(
        &mut self,
        ruleset: &ProtocolRuleSet,
    ) -> Result<Vec<OptimizationSuggestion>, AIHookError> {
        let mut suggestions = Vec::new();

        // Suggest SHARD_SPLIT_THRESHOLD optimization
        if let Ok(rule) = ruleset.get_rule("SHARD_SPLIT_THRESHOLD") {
            // Example: if current is 1M, suggest 1.2M for better utilization
            let suggested = rule.value * 120 / 100;

            if suggested <= rule.bounds.max {
                suggestions.push(OptimizationSuggestion {
                    rule_name: "SHARD_SPLIT_THRESHOLD".to_string(),
                    current_value: rule.value,
                    suggested_value: suggested,
                    rationale: "Increase threshold to reduce split frequency overhead".to_string(),
                    expected_benefit: "~10% reduction in shard creation overhead".to_string(),
                    risk_assessment: "Low - well-tested parameter range".to_string(),
                    confidence: 72,
                });
            }
        }

        // Suggest CHECKPOINT_FREQUENCY optimization
        if let Ok(rule) = ruleset.get_rule("CHECKPOINT_FREQUENCY") {
            let suggested = rule.value.max(50);

            if suggested <= rule.bounds.max {
                suggestions.push(OptimizationSuggestion {
                    rule_name: "CHECKPOINT_FREQUENCY".to_string(),
                    current_value: rule.value,
                    suggested_value: suggested,
                    rationale: "Balance between finality and state growth".to_string(),
                    expected_benefit: "Improved state management".to_string(),
                    risk_assessment: "Medium - depends on validator capabilities".to_string(),
                    confidence: 65,
                });
            }
        }

        self.suggestions = suggestions.clone();

        info!(
            "AI generated {} optimization suggestions",
            suggestions.len()
        );

        Ok(suggestions)
    }

    /// HOOK 4: Assess protocol compliance
    ///
    /// SAFETY: Assessment only, no changes
    pub fn assess_compliance(
        &self,
        ruleset: &ProtocolRuleSet,
    ) -> Result<AdvisoryScore, AIHookError> {
        let mut score = 100u8;
        let mut issues = Vec::new();

        // Check key invariants
        if let Ok(finality) = ruleset.get_rule_value("FINALITY_THRESHOLD") {
            if finality < 67 {
                score = score.saturating_sub(20);
                issues.push("Finality threshold below recommended minimum".to_string());
            }
        }

        if let Ok(slashing) = ruleset.get_rule_value("SLASHING_PROPORTION") {
            if slashing == 0 {
                score = score.saturating_sub(30);
                issues.push("Slashing disabled (critical safety issue)".to_string());
            }
        }

        let severity = if issues.is_empty() {
            None
        } else {
            Some(format!("Issues: {}", issues.join("; ")))
        };

        Ok(AdvisoryScore {
            score,
            rationale: "Assessment based on critical protocol parameters".to_string(),
            confidence: 85,
            severity,
        })
    }
}

/// Validator node integration for AI hooks
/// Used to safely integrate AI recommendations with consensus
pub struct AIHooksValidator {
    // Cleanup PR-4: only readers were removed dead pub fns; field retained for state shape.
    #[allow(dead_code)]
    hooks: AIHooks,
}

impl AIHooksValidator {
    pub fn new(ai_name: String, model_version: String) -> Self {
        AIHooksValidator {
            hooks: AIHooks::new(ai_name, model_version),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol_rules::ProtocolRuleSetFactory;

    #[test]
    fn test_ai_hooks_creation() {
        let hooks = AIHooks::new("TestAI".to_string(), "1.0".to_string());
        assert_eq!(hooks.name, "TestAI");
    }

    #[test]
    fn test_historical_analysis() {
        let mut hooks = AIHooks::new("TestAI".to_string(), "1.0".to_string());

        let data = vec![(1, 100.0), (2, 110.0), (3, 125.0)];
        let analysis = hooks
            .analyze_historical_data("test_metric".to_string(), data)
            .unwrap();

        assert_eq!(analysis.trend, "POSITIVE");
        assert_eq!(analysis.current_value, 125.0);
    }

    #[test]
    fn test_compliance_assessment() {
        let hooks = AIHooks::new("TestAI".to_string(), "1.0".to_string());
        let ruleset = ProtocolRuleSetFactory::create_genesis().unwrap();

        let score = hooks.assess_compliance(&ruleset).unwrap();
        assert!(score.score >= 50);
    }

    #[test]
    fn test_ai_hooks_validator() {
        let validator = AIHooksValidator::new("TestAI".to_string(), "1.0".to_string());
        assert_eq!(validator.hooks.name, "TestAI");
    }
}
