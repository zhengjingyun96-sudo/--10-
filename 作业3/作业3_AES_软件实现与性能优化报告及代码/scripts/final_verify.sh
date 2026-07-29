#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "$0")/.."

echo "============================================================"
echo "AES optimization assignment final verification"
echo "============================================================"

run_target() {
    local target="$1"

    echo
    echo "------------------------------------------------------------"
    echo "Running: make ${target}"
    echo "------------------------------------------------------------"

    make "${target}"
}

run_target test-ref
run_target inspect-ref

run_target test-ttable
run_target inspect-ttable

run_target test-shuffle
run_target inspect-shuffle

run_target test-aesni
run_target inspect-aesni

run_target test-ctr
run_target inspect-ctr

run_target test-gcm-ref
run_target inspect-gcm-ref

run_target test-ghash-pclmul
run_target inspect-ghash-pclmul

run_target test-gcm-pclmul
run_target inspect-gcm-pclmul

run_target test-xts
run_target inspect-xts

echo
echo "------------------------------------------------------------"
echo "Building benchmark executables"
echo "------------------------------------------------------------"

make benchmark-all-build
make benchmark-ctr-build
make benchmark-gcm-build
make benchmark-xts-build

echo
echo "------------------------------------------------------------"
echo "Checking benchmark executables"
echo "------------------------------------------------------------"

make inspect-benchmark-all
make inspect-benchmark-ctr
make inspect-benchmark-xts

echo
echo "============================================================"
echo "[PASS] All final correctness and instruction checks passed."
echo "============================================================"
