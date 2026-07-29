#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNS="${1:-20}"
DEFAULT_INSTALL_DIR="/mnt/workspace/fhe_assignment5/openfhe-install"
OPENFHE_INSTALL_DIR="${OPENFHE_INSTALL_DIR:-$DEFAULT_INSTALL_DIR}"

export LD_LIBRARY_PATH="$OPENFHE_INSTALL_DIR/lib:${LD_LIBRARY_PATH:-}"

BASELINE="$PROJECT_DIR/build/encrypted_conv_assignment5"
OPTIMIZED="$PROJECT_DIR/build/encrypted_conv_assignment6"

if [[ ! -x "$BASELINE" || ! -x "$OPTIMIZED" ]]; then
    echo "尚未找到可执行文件，请先执行 scripts/build_and_run.sh。"
    exit 1
fi

mkdir -p "$PROJECT_DIR/output"

for i in $(seq 1 "$RUNS"); do
    "$BASELINE"
done > "$PROJECT_DIR/output/benchmark_assignment5_${RUNS}.txt"

for i in $(seq 1 "$RUNS"); do
    "$OPTIMIZED"
done > "$PROJECT_DIR/output/benchmark_assignment6_${RUNS}.txt"

baseline_avg="$(
awk '
/Evaluation time/ {
    sum += $4;
    count++
}
END {
    if (count == 0) {
        exit 1
    }
    printf "%.3f", sum / count
}' "$PROJECT_DIR/output/benchmark_assignment5_${RUNS}.txt"
)"

optimized_avg="$(
awk '
/Evaluation time/ {
    sum += $4;
    count++
}
END {
    if (count == 0) {
        exit 1
    }
    printf "%.3f", sum / count
}' "$PROJECT_DIR/output/benchmark_assignment6_${RUNS}.txt"
)"

speedup_percent="$(
awk -v base="$baseline_avg" -v opt="$optimized_avg" '
BEGIN {
    printf "%.2f", (base - opt) / base * 100
}'
)"

{
    echo "===== Assignment 5 ====="
    echo "Average evaluation time: ${baseline_avg} ms"
    echo
    echo "===== Assignment 6 ====="
    echo "Average evaluation time: ${optimized_avg} ms"
    echo
    echo "Rotation count: 8 -> 4"
    echo "Rotation reduction: 50.00%"
    echo "Evaluation-time reduction: ${speedup_percent}%"
} | tee "$PROJECT_DIR/output/benchmark_comparison.txt"
