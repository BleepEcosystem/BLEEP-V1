#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
MODE=${1:-fast}

cd "$ROOT"

case "$MODE" in
  fast)
    export PATH="$HOME/.cargo/bin:$PATH"
    cargo test --locked -p bleep-consensus validator_crash_within_bft_bound_passes --lib -- --nocapture
    cargo test --locked -p bleep-consensus tx_replay_rejected --lib -- --nocapture
    cargo test --locked -p bleep-consensus long_range_reorg_beyond_finality_rejected --lib -- --nocapture
    cargo test --locked -p bleep-consensus view_change_never_creates_finality_certificate --lib -- --nocapture
    cargo test --locked -p bleep-consensus four_validator_single_loss_recovers --lib -- --nocapture
    cargo test --locked -p bleep-consensus four_validator_quorum_loss_halts --lib -- --nocapture
    cargo test --locked -p bleep-consensus full_chaos_suite_7_validators --lib -- --nocapture
    ;;
  unit)
    export PATH="$HOME/.cargo/bin:$PATH"
    cargo test --locked -p bleep-consensus chaos -- --nocapture
    cargo test --locked --test sprint9_integration chaos_integration -- --nocapture
    ;;
  complete)
    export PATH="$HOME/.cargo/bin:$PATH"
    bash "$0" fast
    cargo test --locked --test sprint9_integration chaos_integration::chaos_full_suite_7_validators_majority_pass -- --exact --nocapture
    cargo test --locked --test sprint9_integration chaos_integration::chaos_72h_harness_iterates -- --exact --nocapture
    cargo test --locked -p bleep-root --bin bleep committed_block_tests -- --nocapture
    ;;
  external)
    HARNESS=${BLEEP_CHAOS_HARNESS:-}
    if [[ -z "$HARNESS" || ! -x "$HARNESS" ]]; then
      echo "Set BLEEP_CHAOS_HARNESS to an executable external scenario_v4.sh or run_matrix.sh." >&2
      exit 2
    fi
    "$HARNESS"
    ;;
  *)
    echo "Usage: $0 {fast|unit|external}" >&2
    exit 2
    ;;
esac
