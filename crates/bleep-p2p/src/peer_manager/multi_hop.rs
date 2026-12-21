//! ARCHIVED — Cleanup PR-2 (orphan reconciliation).
//! Reason: Empty placeholder superseded by live multi_hop_routing.rs.
//! Disposition: ARCHIVE. Not part of any module tree; retained in-tree
//! per standing policy (no orphan/AI file deletions). Full table:
//! ORPHAN_DISPOSITIONS.md.

pub struct MultiHopRouter;

impl MultiHopRouter {
    pub fn new() -> Self { MultiHopRouter }
    pub fn route(&self, _data: &[u8], _destination: &str) -> bool { true }
}
