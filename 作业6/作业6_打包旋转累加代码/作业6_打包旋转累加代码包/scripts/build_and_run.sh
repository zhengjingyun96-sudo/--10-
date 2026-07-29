#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEFAULT_INSTALL_DIR="/mnt/workspace/fhe_assignment5/openfhe-install"
OPENFHE_INSTALL_DIR="${OPENFHE_INSTALL_DIR:-$DEFAULT_INSTALL_DIR}"

CONFIG_FILE="$(
    find "$OPENFHE_INSTALL_DIR" \
        -name OpenFHEConfig.cmake \
        -print \
        -quit
)"

if [[ -z "${CONFIG_FILE}" ]]; then
    echo "未找到 OpenFHEConfig.cmake。"
    echo "请设置 OPENFHE_INSTALL_DIR，例如："
    echo "export OPENFHE_INSTALL_DIR=/mnt/workspace/fhe_assignment5/openfhe-install"
    exit 1
fi

export OpenFHE_DIR="$(dirname "$CONFIG_FILE")"
export LD_LIBRARY_PATH="$OPENFHE_INSTALL_DIR/lib:${LD_LIBRARY_PATH:-}"

cmake \
    -S "$PROJECT_DIR" \
    -B "$PROJECT_DIR/build" \
    -DCMAKE_BUILD_TYPE=Release \
    -DOpenFHE_DIR="$OpenFHE_DIR"

cmake --build "$PROJECT_DIR/build" -j"$(nproc)"

mkdir -p "$PROJECT_DIR/output"

"$PROJECT_DIR/build/encrypted_conv_assignment5" \
    2>&1 | tee "$PROJECT_DIR/output/result_assignment5.txt"

"$PROJECT_DIR/build/encrypted_conv_assignment6" \
    2>&1 | tee "$PROJECT_DIR/output/result_assignment6.txt"
