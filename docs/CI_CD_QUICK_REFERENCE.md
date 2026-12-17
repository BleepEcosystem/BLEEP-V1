# CI/CD Pipeline Quick Reference

## Status Badges

[![CI](https://github.com/darulfikr62-droid/BLEEP-v1/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/darulfikr62-droid/BLEEP-v1/actions/workflows/ci.yml)
[![Security](https://github.com/darulfikr62-droid/BLEEP-v1/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/darulfikr62-droid/BLEEP-v1/actions/workflows/security.yml)
[![Benchmarks](https://github.com/darulfikr62-droid/BLEEP-v1/actions/workflows/bench.yml/badge.svg?branch=main)](https://github.com/darulfikr62-droid/BLEEP-v1/actions/workflows/bench.yml)

## Workflows

All workflows live in `.github/workflows/`:

| Workflow | File | Triggers | What it does |
|----------|------|----------|--------------|
| CI | `ci.yml` | push to `main`/`dev`/`release/*`, PRs to `main`/`dev`, manual | Stub-verifier gate, chaos/fault-injection baseline, `cargo fmt --check`, clippy (`-D warnings`), debug + release builds, full workspace test suite, PQ smoke tests, integration + invariant gates, then a `ci-pass` summary job |
| Security | `security.yml` | push to `main`, PRs to `main`/`dev`, weekly (Mon 08:00 UTC), manual | `cargo audit --deny warnings`, `cargo deny check all` (licenses/bans/sources/advisories), cargo-fuzz smoke runs, CodeQL analysis, `Cargo.lock` supply-chain check |
| Benchmarks | `bench.yml` | push to `main`, PRs, manual | Criterion workspace benchmarks + SPHINCS+ throughput; posts a PR comment |
| Devnet Build | `bleep-devnet-build.yml` | PRs to `main`, manual | Release build of `bleep`/`bleep-cli`/`bleep-validator-keygen`/`bleep-admin-sign`; publishing to the `bin-artifacts` branch happens only on manual dispatch |
| Release | `release.yml` | tags `v*.*.*` | Multi-runner release builds and GitHub Release assets |

> `docs/` files that mention other workflow names (`build-and-test.yml`,
> `code-quality.yml`, `docker.yml`, `performance.yml`, `nightly`) are stale —
> the table above is authoritative.

## Common Commands

### Build & Test (Makefile)

| Command | Purpose |
|---------|---------|
| `make` / `make all` | `check` + `test` |
| `make build` | Debug build |
| `make test` | Workspace tests |
| `make check` | `cargo check` |
| `make fmt` | Auto-format code |
| `make clippy` | Run clippy |
| `make ci` | fmt + clippy + check + test (local approximation of CI) |
| `make benchmark` | Host benchmark suite |
| `make chaos-baseline` / `make chaos-complete` | Fault-injection suites |
| `make clean` | Clean build artifacts |
| `make help` | List targets |

### Security checks

```bash
cargo audit --deny warnings                 # requires cargo-audit
cargo deny --config .github-deny.toml check all   # requires cargo-deny
```

Advisory triage lives in `.cargo/audit.toml` (cargo-audit) and
`.github-deny.toml` (cargo-deny: licenses/bans/sources/advisories). Both are
enforced by the Security workflow and must list the same advisory IDs.

## Running Workflows

```bash
# List workflows and recent runs
gh workflow list
gh run list --repo darulfikr62-droid/BLEEP-v1

# Trigger a manually-dispatchable workflow (ci, security, bench, devnet-build)
gh workflow run ci.yml --ref <branch>
gh workflow run security.yml --ref <branch>

# Inspect a run
gh run view <RUN_ID>
gh run view <RUN_ID> --job <JOB_ID> --log
gh run rerun <RUN_ID> --failed
```

Note: `workflow_dispatch` only works for workflow files that exist on the
default branch; on feature branches open a pull request instead.

## Monitoring

- **Actions runs**: https://github.com/darulfikr62-droid/BLEEP-v1/actions
- **Dependabot alerts**: repository *Security* → Dependabot
- **Code scanning**: repository *Security* → Code scanning (CodeQL)

## Troubleshooting

### Workflow Failures

```bash
# Re-run only the failed jobs
gh run rerun <RUN_ID> --failed

# Fetch a failed job's log
gh run view <RUN_ID> --job <JOB_ID> --log-failed
```

### Local Reproduction

```bash
# What CI runs, in order
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo build --locked --workspace --all-features
cargo test  --locked --workspace --all-features

# Full local CI approximation
make ci
```

### Common Issues

**Rustfmt fails**
- Run `cargo fmt --all` and commit the result.

**Clippy fails with `-D warnings`**
- Run the exact clippy command above locally and fix each warning; do not
  add `#[allow]` without a comment explaining why.

**cargo-audit fails**
- Check the advisory in https://rustsec.org/advisories/. If it does not
  affect this workspace (or has no fix yet), add the ID to
  `.cargo/audit.toml` **and** `.github-deny.toml` (with a reason); otherwise
  upgrade the affected dependency.

**cargo-deny fails**
- Bans/licenses/sources policy is in `.github-deny.toml`. Prefer fixing the
  dependency over adding an exception.

**Build timeout**
- CI builds serially (`--jobs 1`) to stay within runner memory limits;
  raise the job `timeout-minutes` only after profiling locally.
