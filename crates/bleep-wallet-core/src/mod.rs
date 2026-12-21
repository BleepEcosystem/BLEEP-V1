//! ARCHIVED — Cleanup PR-2 (orphan reconciliation).
//! Reason: Superseded module index — lib.rs is the authoritative module tree; declaring this file would duplicate module paths (E0761).
//! Disposition: ARCHIVE. Not part of any module tree; retained in-tree
//! per standing policy (no orphan/AI file deletions). Full table:
//! ORPHAN_DISPOSITIONS.md.

// wallet/mod.rs

// Re-export the wallet_core module to make it available
pub mod wallet_core;
pub mod tests;
