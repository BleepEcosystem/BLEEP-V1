#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
OUTPUT_DIR=${BLEEP_BENCH_RESULTS:-"$ROOT/benchmark-results/$(date -u +%Y%m%dT%H%M%SZ)"}
mkdir -p "$OUTPUT_DIR"

"$ROOT/tools/bench/collect-host-info.sh" "$OUTPUT_DIR/host-info.txt"

echo "benchmark_output_dir=$OUTPUT_DIR"
echo "git_commit=$(git -C "$ROOT" rev-parse HEAD)"

if [[ -n "${BLEEP_TPS_PROFILE_PID:-}" ]]; then
  export BLEEP_TPS_PROFILE_OUTPUT="$OUTPUT_DIR/tps-profile.data"
  export BLEEP_TPS_PROFILE_REPORT="$OUTPUT_DIR/tps-profile.txt"
fi

export BLEEP_TPS_RESULTS=${BLEEP_TPS_RESULTS:-"$OUTPUT_DIR/tps-results.jsonl"}
export BLEEP_TPS_SUMMARY=${BLEEP_TPS_SUMMARY:-"$OUTPUT_DIR/tps-summary.csv"}

bash "$ROOT/test_tps.sh" 2>&1 | tee "$OUTPUT_DIR/benchmark.log"
