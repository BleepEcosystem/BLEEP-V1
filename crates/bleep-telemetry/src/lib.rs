//! # bleep-telemetry
//!
//! Metrics collection and performance monitoring for BLEEP nodes.
//!
//! ## Exposed modules
//! - `metrics` — counters, gauges, histograms
//! - `load_balancer` — shard/validator load tracking

pub mod load_balancer;
pub mod metrics;

/// Initialise telemetry subsystem.
/// Returns immediately; actual metric collection is driven by the scheduler.
pub fn init_telemetry() -> Result<(), Box<dyn std::error::Error>> {
    log::info!("Telemetry subsystem initialised (Prometheus-compatible metrics active).");
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Critical storage failure latch (PR-1, Scope D)
//
// Policy: when the node records a critical storage failure (state write lost,
// registry/persistent-state persistence failed, governance epoch not saved),
// the failure is latched here so health endpoints can stop reporting healthy
// operation. The latch is process-wide and additive: it never blocks a
// shutdown path, and it never rewrites existing state. Recovery (a future
// explicit state-recovery flow) clears the latch via
// `clear_critical_storage_failure` — recovery itself is not implemented here.
// ─────────────────────────────────────────────────────────────────────────────

use std::sync::{Mutex, OnceLock};

fn critical_storage_failure_slot() -> &'static Mutex<Option<String>> {
    static SLOT: OnceLock<Mutex<Option<String>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

/// Record a critical storage failure. Keeps the first failure's context and
/// also appends subsequent ones to the log; the health-facing value reports
/// the most recent failure.
pub fn record_critical_storage_failure(context: &str, error: &str) {
    let detail = format!("{context}: {error}");
    log::error!(
        "CRITICAL STORAGE FAILURE recorded (node reports degraded until state recovery): {detail}"
    );
    if let Ok(mut slot) = critical_storage_failure_slot().lock() {
        *slot = Some(detail);
    }
}

/// Returns the most recent critical storage failure, if any.
pub fn critical_storage_failure() -> Option<String> {
    critical_storage_failure_slot()
        .lock()
        .ok()
        .and_then(|slot| slot.clone())
}

/// Whether a critical storage failure has been recorded.
pub fn is_storage_degraded() -> bool {
    critical_storage_failure().is_some()
}

/// Clear the latched failure (used by explicit state-recovery flows and tests).
pub fn clear_critical_storage_failure() {
    if let Ok(mut slot) = critical_storage_failure_slot().lock() {
        *slot = None;
    }
}

#[cfg(test)]
mod storage_failure_latch_tests {
    use super::*;

    #[test]
    fn storage_failure_latch_roundtrip() {
        clear_critical_storage_failure();
        assert!(!is_storage_degraded());
        assert!(critical_storage_failure().is_none());

        record_critical_storage_failure("test_context", "disk full while persisting epoch state");
        assert!(is_storage_degraded());
        let recorded = critical_storage_failure().expect("latched failure");
        assert!(recorded.contains("test_context"));
        assert!(recorded.contains("disk full"));

        // A second failure replaces the latched detail (most recent wins).
        record_critical_storage_failure("second_context", "registry write failed");
        let recorded = critical_storage_failure().expect("latched failure");
        assert!(recorded.contains("second_context"));

        clear_critical_storage_failure();
        assert!(!is_storage_degraded());
        assert!(critical_storage_failure().is_none());
    }
}
