# Dead Code Dispositions — Cleanup PR-4 (bins + dead pub fns)

Audit + removal pass over the workspace, per cleanup spec PR-4. Companion to
`ORPHAN_DISPOSITIONS.md` (PR-2) and `DEPENDENCY_DISPOSITIONS.md` (PR-3).

**Scope.** (a) the spec's 14 dead binaries, (b) the spec's dead `pub fn`s — audit measured
**375** candidates against the spec's pre-PR-1 figure of 323 (the audit predates PR-1/2/3,
which archived files and removed dependencies; archived/orphan files were not re-counted here,
same exclusion rule as PR-3). The 375 is disclosed as-is, not trimmed to match the stale figure.

**Method.**
- Bins: all `[[bin]]` targets enumerated from `cargo metadata`; each classified by exact
  invocation patterns (`debug/<bin>`, `--bin <bin>`) in scripts/CI/docs plus body inspection.
  CI and the devnet/smoke scripts touch only the 10 kept binaries.
- Dead `pub fn`s: word-occurrence scan over every workspace member's comment/string-stripped
  reachable files, excluding each function's own definition lines — a name occurring anywhere
  in code (including fn-pointer/value references such as `Foo::bar,`) counts as a caller, so
  only zero-occurrence `pub fn`s were removed. Line-based greps alone were rejected after they
  missed multi-line `pub use` groups and fn-pointer field initializers.
- Post-removal: every `unused import` fallout item was either deleted or, when referenced only
  from `#[cfg(test)]` modules (build cfg-strips tests), moved into that test module;
  struct fields/statics/methods left unready were annotated `#[allow(dead_code)]` with a
  "Cleanup PR-4" comment (spec scope is `pub fn`s, not fields).

## 1. Removed binaries (14)

| Binary | Source file | Non-use evidence | Action |
|---|---|---|---|
| bleep-ai | `src/bin/bleep-ai.rs` | zero `debug/bleep-ai` / `--bin bleep-ai` references | deleted |
| bleep-block | `src/bin/bleep-block.rs` | same pattern | deleted |
| bleep-consensus | `src/bin/bleep-consensus.rs` | same pattern | deleted |
| bleep-crypto | `src/bin/bleep-crypto.rs` | same pattern | deleted |
| bleep-governance | `src/bin/bleep-governance.rs` | same pattern | deleted |
| bleep-interop | `src/bin/bleep-interop.rs` | same pattern | deleted |
| bleep-p2p | `src/bin/bleep-p2p.rs` | same pattern | deleted |
| bleep-state | `src/bin/bleep-state.rs` | same pattern | deleted |
| bleep-telemetry | `src/bin/bleep-telemetry.rs` | same pattern | deleted |
| bleep-vm | `src/bin/bleep-vm.rs` | same pattern | deleted |
| bleep-wallet-core | `src/bin/bleep-wallet-core.rs` | same pattern | deleted |
| transaction | `src/bin/transaction.rs` | same pattern | deleted |
| bleep-tps-prepare | `src/bin/bleep-tps-prepare.rs` | same pattern + root `[[bin]]` entry | deleted, entry removed |
| phase3_verify | `crates/bleep-ai/src/bin/phase3_verify.rs` | zero references, CI untouched | deleted |

Kept (10): `bleep`, `bleep-cli`, `bleep-rpc`, `bleep-admin-sign`, `bleep-validator-keygen`,
`bleep-executor`, `bleep_admin`, `bleep-loadgen`, `bleep-pat`, `governance-demo` — each has an
exact invocation in scripts, CI, smoke test, or docs.

## 2. Removed dead `pub fn`s (375, by member)

| Member | Count | Member | Count |
|---|---:|---|---:|
| bleep-state | 97 | bleep-economics | 10 |
| bleep-core | 45 | bleep-wallet-core | 9 |
| bleep-governance | 41 | bleep-connect-core | 7 |
| bleep-ai | 29 | bleep-p2p | 7 |
| bleep-consensus | 26 | bleep-rpc | 7 |
| bleep-vm | 26 | bleep-interop | 6 |
| bleep-auth | 16 | bleep-sig-availability | 6 |
| bleep-indexer | 12 | bleep-connect-types | 3 |
| bleep-crypto | 10 | bleep-telemetry | 3 |
| connect-executor / layer2 / scheduler / zkp | 2 each | connect-adapters / commitment / crypto / layer1 / layer3 / layer4 / bleep-pat | 1 each |

Plus two private helpers in `wallet_core.rs` (`pbkdf2_expand`, `keypair_from_seed`) whose only
callers were removed functions.

## 3. Retained with `#[allow(dead_code)]` (not in spec scope)

Fields/statics/methods whose only readers were removed functions — kept for state shape and
future wiring, each annotated with a `Cleanup PR-4` comment (19 sites): state
(`advanced_fault_detector`, `cross_shard_recovery` ×2, `rollback_engine`, `snapshot_engine`,
`phase4_recovery_orchestrator`), core (`blockchain` static `CHAIN`, `transaction`,
`transaction_manager`, `decision_verification`), consensus (`finality`), ai
(`ai_consensus_integration`), governance (`ai_hooks` ×2, `deterministic_activation`,
`governance_engine`, `governance_binding` method), wallet (`Wallet` struct), telemetry
(`LoadBalancer`).

## 4. Verification

- `cargo fmt --all` clean; `cargo build --offline --workspace` → **0 errors, 0 warnings**
  (warning-driven fallout pass removed every orphaned import/static).
- Tests: batched per-package run of all 32 workspace members (`--lib --tests`, purge between
  batches; the single-shot workspace run exceeds this machine's disk budget, a pre-existing
  constraint) → **1,533 passed / 0 failed**, ≥ the 1,524-test PR-3 baseline.
- Rollback: revert this PR's commit — the 14 binaries and all 375 functions restore from git;
  per-file pre-removal backups were also kept during the change (`fn_backup3`).

## 5. Limitations

- Archived/orphan `pub fn`s (spec's PR-5 candidates) are untouched; restoring them (PR-5) may
  re-introduce dependency lines removed in PR-3 for their crates.
- Spec's 323 figure predates PR-1/2/3; this pass measured 375 against the current tree with
  the stricter value-reference-aware rule (a looser name-grep produced 418 and was rejected
  after breaking `bleep-root`).
- `#[allow(dead_code)]` sites are intentional: fields/structs kept per "no feature regression".
