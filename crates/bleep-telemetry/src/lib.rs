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
