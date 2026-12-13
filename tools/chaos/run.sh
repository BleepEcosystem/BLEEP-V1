#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
MODE=${1:-fast}

cd "$ROOT"

case "$MODE" in
  fast)
    export PATH="$HOME/.cargo/bin:$PATH"
    cargo test -p bleep-consensus validator_crash_within_bft_bound_passes double_sign_always_detected load_stress_10k_tps_passes_with_4096_cap -- --nocapture
    ;;
  unit)
    export PATH="$HOME/.cargo/bin:$PATH"
    cargo test -p bleep-consensus chaos -- --nocapture
    cargo test --test sprint9_integration chaos_integration -- --nocapture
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
