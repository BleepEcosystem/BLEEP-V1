#!/usr/bin/env bash
set -euo pipefail

OUTPUT=${1:-host-info.txt}
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
STATE_DIR=${BLEEP_BENCH_STATE_DIR:-"$ROOT/target/bench-state"}
mkdir -p "$STATE_DIR"

{
  echo "timestamp_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "hostname=$(hostname 2>/dev/null || printf unknown)"
  echo "kernel=$(uname -srmo 2>/dev/null || uname -srm)"
  echo "nproc=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo unknown)"
  echo "cpu_model=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | xargs 2>/dev/null || echo unknown)"

  if [[ -r /sys/fs/cgroup/cpu.max ]]; then
    read -r cpu_quota cpu_period < /sys/fs/cgroup/cpu.max
    echo "cgroup_cpu_quota=$cpu_quota"
    echo "cgroup_cpu_period=$cpu_period"
    if [[ "$cpu_quota" != "max" && "$cpu_period" =~ ^[1-9][0-9]*$ ]]; then
      echo "cgroup_cpu_limit=$(awk -v q="$cpu_quota" -v p="$cpu_period" 'BEGIN { printf "%.3f", q/p }')"
    else
      echo "cgroup_cpu_limit=unlimited"
    fi
  fi

  if [[ -r /sys/fs/cgroup/cpu/cpu.cfs_quota_us && -r /sys/fs/cgroup/cpu/cpu.cfs_period_us ]]; then
    cpu_quota=$(cat /sys/fs/cgroup/cpu/cpu.cfs_quota_us)
    cpu_period=$(cat /sys/fs/cgroup/cpu/cpu.cfs_period_us)
    echo "cgroup_cpu_quota_v1=$cpu_quota"
    echo "cgroup_cpu_period_v1=$cpu_period"
    if [[ "$cpu_quota" =~ ^[1-9][0-9]*$ ]]; then
      echo "cgroup_cpu_limit_v1=$(awk -v q="$cpu_quota" -v p="$cpu_period" 'BEGIN { printf "%.3f", q/p }')"
    fi
  fi

  if [[ -r /proc/meminfo ]]; then
    grep -E '^(MemTotal|MemAvailable|SwapTotal|SwapFree):' /proc/meminfo
  fi

  echo "filesystem_type=$(findmnt -n -o FSTYPE -T "$STATE_DIR" 2>/dev/null || stat -f -c %T "$STATE_DIR" 2>/dev/null || echo unknown)"
  echo "mount=$(findmnt -n -o SOURCE,TARGET -T "$STATE_DIR" 2>/dev/null || echo unknown)"
  df -h "$STATE_DIR" 2>/dev/null | tail -n 1 | awk '{print "state_filesystem=" $1, "size=" $2, "used=" $3, "available=" $4, "use=" $5, "mount=" $6}' || true

  if command -v fio >/dev/null 2>&1; then
    fio --name=bleep-bench-readwrite --directory="$STATE_DIR" --size=256M --time_based=0 \
      --rw=randrw --rwmixread=70 --bs=4k --iodepth=16 --numjobs=1 --direct=1 \
      --output-format=terse --group_reporting 2>/dev/null | tail -n 1 \
      | sed 's/^/fio_terse=/'
  else
    smoke_file="$STATE_DIR/.bleep-storage-smoke"
    dd if=/dev/zero of="$smoke_file" bs=4M count=64 oflag=direct conv=fsync status=none 2>/dev/null || true
    sync
    dd if="$smoke_file" of=/dev/null bs=4M iflag=direct status=none 2>/dev/null || true
    rm -f "$smoke_file"
    echo "storage_smoke=dd-256MiB-completed-direct-io-fallback"
  fi
} > "$OUTPUT"

cat "$OUTPUT"
