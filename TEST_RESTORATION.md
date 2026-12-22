# Test Restoration — Cleanup PR-5 (final cleanup stage)

Companion to `ORPHAN_DISPOSITIONS.md` (PR-2, which deferred these files),
`DEPENDENCY_DISPOSITIONS.md` (PR-3), and `DEAD_CODE_DISPOSITIONS.md` (PR-4).

**Scope.** Evaluate and wire the 12 `DEFERRED TO PR-5` test files identified by the
orphan audit (audit target: 125 dead tests). This is the last cleanup stage; no
production features are added or removed.

## Outcome: 8 of 12 files wired · 114 tests restored · 4 files evaluated as non-restorable

| File | Tests | Outcome |
|---|---:|---|
| `bleep-consensus/src/integration_tests.rs` | 17 | **wired** (`mod integration_tests`) |
| `bleep-consensus/src/phase1_integration_tests.rs` | 14 | **wired** (`mod phase1_integration_tests`) |
| `bleep-core/src/phase5_quick_verification.rs` | 5 | **wired** |
| `bleep-core/src/phase5_upgrade_tests.rs` | 25 | **wired** |
| `bleep-core/src/phase6_adversarial_tests.rs` | 33 | **wired** |
| `bleep-state/src/proptest_sprint8.rs` | 9 | **wired** (`mod proptest_sprint8`) |
| `bleep-state/src/tests.rs` | 1 | **wired** |
| `bleep-wallet-core/src/tests.rs` | 10 | **wired** |
| `bleep-ai/src/tests.rs` | 5 | not wired — see §Non-restorable |
| `bleep-governance/src/tests.rs` | 6 | not wired — see §Non-restorable |
| `bleep-pat/src/tests.rs` | 7 | not wired — see §Non-restorable |
| `bleep-telemetry/src/tests.rs` | 7 | not wired — see §Non-restorable |

**Counts.** 139 `#[test]`-family attributes exist across the 12 files (the audit's
125 predates later edits and counts differently); **114 restored and passing**,
25 non-restorable. Every file header now records its PR-5 evaluation.

## Non-restorable (25 tests) — reasons recorded in each file's header

- **ai (5)** — every test needs `bleep_automation` types; that module cannot compile
  (references nonexistent `crate::state_merkle`/`crate::p2p`; archived by PR-2).
  Restoring would require production rewrites of an archived module.
- **governance (6)** — targets `SelfAmendingGovernance` from `self_amending.rs`:
  archived, structurally corrupted (doubled paste, duplicate impls), and depends on
  the removed `tch` (LibTorch) crate. The live replacement (`governance_engine`)
  lacks the tested `register_user` API.
- **pat (7)** and **telemetry (7)** — cross-crate integration stacks with zero
  `bleep-*` dependencies declared, and both depend on the same corrupted
  `self_amending` target as governance.

Wiring any of these would require broad production rewrites or re-adding removed
native dependencies — out of scope under the cleanup rules.

## PR-4 interaction: 20 pub fns + 2 private helpers restored

PR-4's reachable-corpus rule could not see callers in these unwired files, so it
(correctly, for the then-current tree) removed functions only they use. PR-5
restores them verbatim from PR-4's backups:

- `bleep-core` (9): `get_last_snapshot`, `set_parameter`, `get_parameter`,
  `trigger_autonomous_recovery`, `get_incident_log`, `get_public_metrics`,
  `get_public_dashboard`, `get_event_log`, `get_metrics_history`
- `bleep-consensus` (5): `verify_block_consensus`, `set_merkle_path`,
  `add_dependent_block`, `record_proof`, `is_proven_finalized`
- `bleep-wallet-core` (6 pub + 2 private): `import_wallet`, `authenticate`,
  `optimize_gas_fee`, `store_transaction`, `broadcast_transaction`,
  `approve_multisig_transaction`, plus helpers `pbkdf2_expand`, `keypair_from_seed`

**Net PR-4 effect after PR-5: 353 of 375 pub fns remain removed** (the two wallet
helpers were private and outside PR-4's pub-fn count).

## Test-side adaptations (evaluation work; production behavior unchanged)

Files "did not compile today" (PR-2's note), so wiring required adapting tests to
the *current* APIs — assertions and properties preserved, only call shapes fixed:

- Imports: `use super::*` → `use crate::*` (files carry their own inner `mod`);
  explicit paths for wallet-core/bip39 types; `SparseMerkleTrie` (was `MerkleTrie`).
- `EpochState::new(id, mode, start, end)` (no config/`Result`), epoch-scoped
  `ConsensusMode`, dropped a nonexistent `locked_mode` field assertion.
- `apply_transfer(s, r, amount, nonce, timestamp) -> bool` (was 3-arg `Result`),
  `state_root()` (was `root_hash()`), supply-cap-bounded proptest strategies.
- Shard test: isolated `BLEEP_SHARD_STATE_DIR` (on-disk state from prior runs caused
  duplicate-id collisions), same-shard transfer (cross-shard is rejected by the live
  2PC rule), routed-shard assertion instead of a hardcoded shard 0, guard scoping.
- Phase-6: `advance_epoch()` to the target epoch before `inject_scenario(N)`
  (the live rule requires `current_epoch >= target`).
- bip39: `features = ["rand"]` for `Mnemonic::generate_in`; dropped a nonexistent
  `Mnemonic::new` re-wrap (`phrase()` → `to_string()`).
- `extern crate self as bleep_consensus;` so the deferred tests can address their
  own crate by name.

Minimal production-surface changes (visibility only, no behavior):
`pub(crate)` on `RollbackMechanism::{state,current_version,current_epoch}` and
`Wallet::private_key`; `tokio` dev-dependency for wallet tests.

## Verification (PR-5)

- `cargo fmt --all --check` → clean.
- `cargo build --offline --workspace` → **0 errors, 0 warnings**.
- Full suite, all 32 members (`--lib --tests`, purged batches): **1,647 passed /
  0 failed** — PR-4 baseline 1,533 + 114 restored, zero regressions.
- Smoke vs devnode built from this tree: **10/10**.
- Held-for-PR-5 dev-deps (19): untouched except wallet's `tokio` (was removed as a
  regular dep in PR-3; re-added as a dev-dependency as the doc anticipated).

## Rollback

Revert this PR's commit: module wiring, adaptations, and fn restorations all undo
in one changeset; the 4 non-restorable files return to their untouched deferred
state (their headers document the evaluation either way).
