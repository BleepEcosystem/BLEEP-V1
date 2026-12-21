# Orphan File Dispositions — Cleanup PR-2

This document records the disposition of all **54 orphan source files** (files
present in the tree but not reachable from any crate's module tree) identified
by the pre-cleanup audit and re-verified by PR-2's module-tree resolver
(exact match: 54/54). Standing policy: **no orphan or AI file is ever deleted**
— every file stays in the tree with an explicit, documented disposition.

Disposition counts: **12 integrate · 30 archive · 12 defer to PR-5 = 54**.

Each file carries a header comment (`ARCHIVED — Cleanup PR-2` /
`DEFERRED TO PR-5`) matching this table.

## INTEGRATE (12) — wired into the module tree

These files compile cleanly with existing dependencies and were declared in
their crate's `lib.rs` (or parent module). Pure types/logic: importing them
has no runtime side effects. Small compile fixes for never-compiled code are
part of this PR (listed below).

| File | Notes |
|---|---|
| `crates/bleep-core/src/adversarial_testnet.rs` | Fix: `u64 += usize` cast; borrow-order fix in incident commit. |
| `crates/bleep-core/src/migration_rules.rs` | Intra-cluster dependency of upgrade_engine. |
| `crates/bleep-core/src/observability.rs` | Fix: `u64 → usize` push cast. |
| `crates/bleep-core/src/protocol_version.rs` | Intra-cluster dependency of upgrade_engine. |
| `crates/bleep-core/src/rollback_mechanism.rs` | Fix: `_current_epoch` param that the body uses (renamed). |
| `crates/bleep-core/src/scenario_injector.rs` | Fixes: `finalize_reset().as_ref()` ambiguity ×3; move-before-use of `attack_type`. |
| `crates/bleep-core/src/upgrade_engine.rs` | Fix: test-only `MigrationRule` import moved under `#[cfg(test)]`. |
| `crates/bleep-consensus/src/ai_advisory.rs` | AI-adjacent; declares `BoundedScore`/`AiAdvisoryReport`. Fix: non-exhaustive `as_health` match (conservative `_ => "Poor"` for out-of-invariant deserialized values) + unused import. Has 12 inline tests. |
| `crates/bleep-consensus/src/safety_invariants.rs` | Consensus-protected subsystem; pure invariant types. |
| `crates/bleep-consensus/src/consensus/networking.rs` | Declared as `consensus::networking` inside `src/consensus.rs`. |
| `crates/bleep-pat/src/pat_engine.rs` | RocksDB-persistent PAT registry; shares bleep-pat's `rocksdb` dep; types live under `pat_engine::` (no collision with v2 re-exports). **Repair:** file contained a torn duplicate of ~670 lines (bad paste); the corrupt region was removed, restoring a balanced single copy. Fixes: bincode2 `decode_from_slice::<T, _>` generics ×2. Has 18 inline persistence tests. |
| `crates/bleep-pat/src/asset_token.rs` | Standalone `PATConfig` supply-cap type. |

## ARCHIVE (30) — annotated in place, not wired, never deleted

Each file begins with an `ARCHIVED — Cleanup PR-2` header stating its reason.
Summary by reason:

- **Superseded module indexes (`src/mod.rs`)** — 8 files (`bleep-ai`,
  `bleep-consensus`, `bleep-core`, `bleep-governance`, `bleep-p2p`,
  `bleep-pat`, `bleep-state`, `bleep-wallet-core`): the crate root `lib.rs`
  is authoritative; declaring these would duplicate module paths (E0761).
- **Cannot compile — missing dependencies** — `bleep-ai` ×4
  (`bleep_automation` needs nonexistent `crate::state_merkle`/`crate::p2p`;
  `contract_optimization` needs ethers/web3; `decision_engine` +
  `machine_learning` need the onnxruntime crate), `bleep-governance` ×2
  (`off_chain_voting`, `self_amending` — deps deliberately removed per the
  crate's Cargo.toml NOTE), `bleep-pat` ×2 (`pat_core` needs Substrate
  ink!/frame; `ai_automation` needs tch/aes-gcm/rand), `bleep-telemetry`
  ×1 (`energy_module` needs tch, removed per Cargo.toml NOTE).
- **Superseded by a live implementation** — `bleep-consensus`
  `ai_adaptive_logic.rs` (live: `legacy_adaptive_logic.rs`), `bleep-p2p`
  `P2PNode.rs` (live: `p2p_node.rs`), `bleep-p2p` `p2p_network.rs` (live:
  p2p_node + onion/dark/multi-hop), 7 empty `peer_manager/*.rs`
  placeholders (live: `peer_manager.rs` + `ai_security`/`onion_routing`/
  `quantum_crypto`/…), `bleep-crypto` `pq_crypto_old.rs` (live: pqcrypto
  modules).
- **Invalid legacy code** — `bleep-rpc` `rpc.rs` (hyphenated crate imports;
  superseded by lib.rs route composition).
- **Must never be wired** — `src/bin/zksnarks/mod.rs` (dummy-proof stub
  returning fixed bytes; wiring it would violate cryptographic honesty).
- **Empty p2p stubs** — covered above (7 files).

## DEFER TO PR-5 (12) — test code, restoration is PR-5's scope

Each file begins with a `DEFERRED TO PR-5` header. PR-5 evaluates and wires
them (target count from the audit: 125 dead tests):

| File | Lines |
|---|---|
| `crates/bleep-ai/src/tests.rs` | 97 |
| `crates/bleep-consensus/src/integration_tests.rs` | 469 |
| `crates/bleep-consensus/src/phase1_integration_tests.rs` | 394 |
| `crates/bleep-core/src/phase5_quick_verification.rs` | 51 |
| `crates/bleep-core/src/phase5_upgrade_tests.rs` | 718 |
| `crates/bleep-core/src/phase6_adversarial_tests.rs` | 923 |
| `crates/bleep-governance/src/tests.rs` | 163 |
| `crates/bleep-pat/src/tests.rs` | 134 |
| `crates/bleep-state/src/proptest_sprint8.rs` | 272 (uses `proptest`, a dev-dependency) |
| `crates/bleep-state/src/tests.rs` | 72 |
| `crates/bleep-telemetry/src/tests.rs` | 188 |
| `crates/bleep-wallet-core/src/tests.rs` | 176 |

## Investigate notes (findings recorded, no further action in PR-2)

1. **`pat_engine.rs` structural corruption** — the file was a doubled paste
   (a complete copy followed by a torn duplicate of ~670 lines). Repaired by
   truncating the corrupt region; braces verified balanced. Root cause
   unknown (historic bad merge/edit); watch for recurrence.
2. **`src/bin/zksnarks/`** — an autobin directory that cargo ignores
   (autobins only pick up `src/bin/*.rs`). The dummy-proof stub inside must
   never be promoted to a real module.
3. **Fuzz targets** (`crates/*/fuzz/…` with their own `Cargo.toml`, plus
   `bleep-state/src/fuzz/…` without one) are not counted as orphans: the
   former are standalone cargo-fuzz crates, the latter are excluded by the
   audit's fuzz convention. `bleep-state/src/fuzz/` lacking its own
   manifest is noted for PR-4 (binary/tooling cleanup).
4. **`.github-deny.toml`** — zero references; deletion still requires
   explicit user approval (tracked from the audit; not touched here).

## Validation (PR-2)

- Targeted tests: `bleep-core`, `bleep-consensus`, `bleep-pat` lib suites
  (includes the newly wired inline tests: ai_advisory ×12, pat_engine
  persistence ×18).
- `cargo build --workspace` (full, post-fmt).
- `cargo fmt` applied to compiled targets.
