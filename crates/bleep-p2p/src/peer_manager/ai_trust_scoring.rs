//! ARCHIVED — Cleanup PR-2 (orphan reconciliation).
//! Reason: Empty placeholder struct superseded by live ai_security.rs trust scoring.
//! Disposition: ARCHIVE. Not part of any module tree; retained in-tree
//! per standing policy (no orphan/AI file deletions). Full table:
//! ORPHAN_DISPOSITIONS.md.

pub struct AIDetector;

impl AIDetector {
    pub fn new() -> Self { AIDetector }
    pub fn calculate_score(&self, _id: &str) -> f64 { 1.0 }
}
