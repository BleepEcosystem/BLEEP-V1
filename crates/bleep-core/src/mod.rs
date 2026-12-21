//! ARCHIVED — Cleanup PR-2 (orphan reconciliation).
//! Reason: Superseded module index — lib.rs is the authoritative module tree; declaring this file would duplicate module paths (E0761).
//! Disposition: ARCHIVE. Not part of any module tree; retained in-tree
//! per standing policy (no orphan/AI file deletions). Full table:
//! ORPHAN_DISPOSITIONS.md.

pub mod block;
pub mod block_validation;
pub mod blockchain;
#[cfg(test)]
mod tests;

/// Re-exports for easier access across the BLEEP ecosystem.
pub use block::*;
pub use block_validation::*;
pub use blockchain::*;