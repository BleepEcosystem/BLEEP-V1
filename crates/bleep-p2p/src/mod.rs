//! ARCHIVED — Cleanup PR-2 (orphan reconciliation).
//! Reason: Superseded module index — lib.rs is the authoritative module tree; declaring this file would duplicate module paths (E0761).
//! Disposition: ARCHIVE. Not part of any module tree; retained in-tree
//! per standing policy (no orphan/AI file deletions). Full table:
//! ORPHAN_DISPOSITIONS.md.

pub mod peer_manager;
pub mod message_protocol;
pub mod gossip_protocol;
pub mod multi_hop_routing;
pub mod dark_routing;
pub mod tests;