//! # LoadBalancer
//!
//! Tracks per-shard validator load and emits rebalance signals.
//! An earlier version imported non-existent `crate::modules::energy` — removed.

use crate::metrics::MetricGauge;
use std::collections::HashMap;

/// Tracks CPU / message-queue load per shard and recommends rebalancing.
// Cleanup PR-4: fields' only readers were removed dead pub fns; retained for state shape.
#[allow(dead_code)]
pub struct LoadBalancer {
    /// Minimum acceptable load score (0.0–100.0) before rebalancing triggers.
    load_threshold: f64,
    /// Per-shard load gauges.
    shard_load: HashMap<u64, MetricGauge>,
}

impl LoadBalancer {
    /// Create a balancer with the given threshold.
    pub fn new(load_threshold: f64) -> Self {
        Self {
            load_threshold,
            shard_load: HashMap::new(),
        }
    }
}
