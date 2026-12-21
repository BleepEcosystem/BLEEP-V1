//! ARCHIVED — Cleanup PR-2 (orphan reconciliation).
//! Reason: Superseded module index — lib.rs is the authoritative module tree; declaring this file would duplicate module paths (E0761).
//! Disposition: ARCHIVE. Not part of any module tree; retained in-tree
//! per standing policy (no orphan/AI file deletions). Full table:
//! ORPHAN_DISPOSITIONS.md.

pub mod governance_engine;
pub mod self_amending;
pub mod off_chain_voting;

#[cfg(test)]
mod tests;