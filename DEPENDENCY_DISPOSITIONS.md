# Dependency Dispositions — Cleanup PR-3

Authoritative record of the PR-3 dependency cleanup: **199 `[dependencies]`
entries removed across 32 manifests**, matching the cleanup spec's
candidate count exactly. Zero source files touched; `Cargo.lock` updated
in the same commit (CI runs `--locked`).

## Method

1. **Inventory** — every `[dependencies]` / `[dev-dependencies]` entry of
   all 32 workspace members via `cargo metadata` (authoritative target
   list) + `tomllib`.
2. **Usage analysis** — for each member, the *reachable file set* is
   computed from its targets (lib/bins/tests/examples/benches) by walking
   `mod x;`, `#[path]`, inline-module child paths (`parent/child.rs`
   resolution), and `include!`. A dependency is *used* only if a reachable
   file references it through `use …`, `path::`, `extern crate`, or a
   macro path. References that exist **only** in PR-2-archived or
   orphaned files do not count (those files are not compiled).
3. **Keep rules** (applied before removal):
   - **Spec keeps**: `linfa`, `linfa-clustering`, `linfa-nn`, `ndarray`,
     `tract-onnx`, `winterfell`, `winter-air` — 15 entries retained even
     though unreferenced (ML stack + zkSTARK stack are kept by spec).
   - **Feature-protected**: any dependency referenced from a `[features]`
     list is retained — `bleep-root`'s `pqcrypto` / `pqcrypto-mlkem`
     (behind the `quantum` feature) stay.
   - **Dev-dependencies**: 19 unused entries identified but **held for
     PR-5** (test restoration) to avoid re-add churn — see below.
4. **Ground truth**: `cargo build --workspace` (exit 0), full test suite
   (1,524 passed / 0 failed across all 32 packages, unit + integration),
   smoke test 10/10 against a node built from this tree.

## Reconciliation with the spec

| | count |
|---|---|
| zero-reference `[dependencies]` entries found | 216 |
| − spec keeps (linfa*/ndarray/tract-onnx/winterfell/winter-air) | −15 |
| − feature-protected (`bleep-root` quantum `pqcrypto`, `pqcrypto-mlkem`) | −2 |
| **= removed** | **199** ✓ |
| unused `[dev-dependencies]` held for PR-5 | 19 |

## Feature edit (1 line)

`crates/bleep-wallet-core/Cargo.toml` — the `std` feature listed
`tokio/full`, but no compiled code in that crate uses `tokio` (its only
references live in `src/tests.rs`, a PR-5-deferred orphan). The entry
became `std = ["serde/std"]`; PR-5 re-adds `tokio` when the orphan test
file is restored.

## Removed by manifest (199)

| member | n | dependencies removed |
|---|---:|---|
| `bleep-ai` | 10 | `actix-rt`, `blake3`, `bleep-core`, `dashmap`, `futures`, `pqcrypto-mlkem`, `rand`, `rand_core`, `rayon`, `serde_derive` |
| `bleep-auth` | 7 | `anyhow`, `async-trait`, `base64`, `hmac`, `parking_lot`, `sha2`, `tracing` |
| `bleep-cli` | 7 | `base64`, `bleep-auth`, `bleep-consensus`, `bleep-telemetry`, `chrono`, `sha3`, `tracing` |
| `bleep-connect-adapters` | 1 | `thiserror` |
| `bleep-connect-commitment-chain` | 3 | `dashmap`, `sha2`, `thiserror` |
| `bleep-connect-core` | 4 | `bleep-connect-executor`, `dashmap`, `serde_json`, `thiserror` |
| `bleep-connect-crypto` | 1 | `hex` |
| `bleep-connect-executor` | 2 | `serde`, `thiserror` |
| `bleep-connect-layer1-social` | 2 | `serde`, `thiserror` |
| `bleep-connect-layer2-fullnode` | 2 | `serde`, `thiserror` |
| `bleep-connect-layer3-zkproof` | 3 | `serde`, `sha2`, `thiserror` |
| `bleep-connect-layer4-instant` | 2 | `serde`, `thiserror` |
| `bleep-connect-types` | 2 | `hex`, `serde_json` |
| `bleep-consensus` | 4 | `anyhow`, `async-trait`, `env_logger`, `rand` |
| `bleep-core` | 8 | `ark-std`, `async-trait`, `blake2`, `bleep-p2p`, `pqcrypto`, `pqcrypto-mlkem`, `tiny-keccak`, `zeroize` |
| `bleep-crypto` | 11 | `anyhow`, `blake2`, `hmac`, `merkle_light`, `parking_lot`, `pbkdf2`, `pqcrypto`, `rayon`, `ring`, `serde_json`, `tiny-keccak` |
| `bleep-economics` | 14 | `aes`, `aes-gcm`, `anyhow`, `bincode`, `dashmap`, `env_logger`, `hex`, `itertools`, `lazy_static`, `log`, `num-rational`, `parking_lot`, `rand`, `tokio` |
| `bleep-governance` | 10 | `aes-gcm`, `anyhow`, `bleep-ai`, `bleep-state`, `env_logger`, `hex`, `parking_lot`, `pqcrypto`, `rand`, `tokio` |
| `bleep-indexer` | 8 | `anyhow`, `async-trait`, `bincode`, `futures`, `parking_lot`, `serde_json`, `tokio-stream`, `tracing` |
| `bleep-interop` | 8 | `anyhow`, `async-trait`, `rand`, `serde`, `serde_json`, `thiserror`, `tokio`, `tracing` |
| `bleep-p2p` | 11 | `anyhow`, `async-trait`, `base64`, `blake2`, `chrono`, `rand_core`, `serde_json`, `sha3`, `subtle`, `tokio-stream`, `tracing-subscriber` |
| `bleep-pat` | 8 | `anyhow`, `async-trait`, `bleep-crypto`, `dashmap`, `log`, `serde_json`, `sha3`, `tokio` |
| `bleep-root` | 17 | `aes-gcm`, `ark-r1cs-std`, `async-trait`, `blake2`, `bleep-vm`, `dashmap`, `halo2_proofs`, `hkdf`, `libp2p`, `lru`, `rocksdb`, `socket2`, `thiserror`, `tiny-keccak`, `tokio-stream`, `tokio-util`, `zeroize` |
| `bleep-rpc` | 3 | `anyhow`, `bleep-governance`, `bleep-wallet-core` |
| `bleep-scheduler` | 6 | `anyhow`, `async-trait`, `futures`, `serde_json`, `tracing`, `uuid` |
| `bleep-sig-availability` | 1 | `crossbeam-channel` |
| `bleep-state` | 7 | `dashmap`, `parking_lot`, `pqcrypto`, `pqcrypto-mlkem`, `rand`, `rayon`, `tokio` |
| `bleep-telemetry` | 5 | `base64`, `chrono`, `serde`, `serde_json`, `time` |
| `bleep-vm` | 18 | `aes-gcm`, `anyhow`, `bincode`, `blake3`, `bytes`, `chrono`, `dashmap`, `futures`, `hkdf`, `metrics`, `once_cell`, `primitive-types`, `rand`, `rand_core`, `rayon`, `smallvec`, `tracing-subscriber`, `zeroize` |
| `bleep-wallet-core` | 9 | `async-trait`, `bincode`, `blake2`, `blake3`, `pqcrypto-sphincsplus`, `rayon`, `rocksdb`, `tokio`, `uuid` |
| `bleep-zkp` | 4 | `ark-serialize`, `ark-std`, `rand`, `rayon` |
| `governance-demo` | 1 | `clap` |
## Held for PR-5 (19 unused dev-dependencies)

These are referenced only by PR-5-deferred test files or by nothing at
all; they stay untouched so PR-5 can restore tests without re-adding:

- `bleep-auth`: `proptest`
- `bleep-auth`: `tokio-test`
- `bleep-core`: `test-log`
- `bleep-core`: `tokio-test`
- `bleep-crypto`: `proptest`
- `bleep-crypto`: `tracing-subscriber`
- `bleep-economics`: `approx`
- `bleep-indexer`: `tokio-test`
- `bleep-p2p`: `tracing-test`
- `bleep-pat`: `tokio-test`
- `bleep-root`: `criterion`
- `bleep-root`: `mockall`
- `bleep-root`: `proptest`
- `bleep-root`: `tokio-test`
- `bleep-scheduler`: `tokio-test`
- `bleep-sig-availability`: `proptest`
- `bleep-vm`: `criterion`
- `bleep-vm`: `tempfile`
- `bleep-vm`: `tracing-test`

## Archived-only dependencies (subset of the 199)

42 of the removed entries have textual references that exist **only** in
PR-2-archived or orphaned files (e.g. `bleep-ai` → `decision_engine.rs`,
`bleep-governance` → `off_chain_voting.rs`, `bleep-p2p` fuzz target).
Removing the dependency does not affect the build (those files are not
compiled). **Restore path**: when an archived file is ever re-wired into
the module graph, re-add its dependency line from this table's git
history (the removal commit is a single revertible changeset).

## Validation & limitations

- `cargo build --offline --workspace` → exit 0 (default features).
- `cargo build --offline -p bleep-wallet-core --all-features` → exit 0
  (the feature-edited manifest).
- Full test suite: **1,524 passed, 0 failed** (all 32 members;
  `--lib --tests`; consensus retains its 1 pre-existing ignored test).
- Smoke: **10/10** against a devnode built from this tree
  (`/home/user/smoke-test.sh`).
- `Cargo.lock`: −996 lines (removed transitive closure).
- **Limitations**: (a) a workspace-wide `--all-targets --all-features`
  link pass was attempted but the sandbox disk ceiling stopped it at the
  link stage — manifest loading, feature resolution and compilation of
  the workspace completed with no unresolved-import errors; (b) doc-tests
  are not compiled in this environment (no rustdoc — pre-existing,
  documented in PR-9); (c) dependencies referenced only from comments,
  doc-comments or string literals were treated as unused (verified case
  by case); (d) no `[target.'cfg(...)']`-specific dependency sections
  exist in this workspace.

## Rollback

Single commit reverting 32 `Cargo.toml` files + `Cargo.lock` restores
the exact pre-PR-3 dependency set; no source file is involved.
