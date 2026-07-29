#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
OPENFHE_INSTALL="${OPENFHE_INSTALL:-/mnt/workspace/fhe_assignment5/openfhe-install}"

CONFIG_FILE="$(find "$OPENFHE_INSTALL" -name OpenFHEConfig.cmake | head -n 1)"
if [[ -z "${CONFIG_FILE}" ]]; then
  echo "OpenFHEConfig.cmake was not found under: $OPENFHE_INSTALL" >&2
  echo "Set OPENFHE_INSTALL to the OpenFHE installation directory." >&2
  exit 1
fi

OPENFHE_DIR="$(dirname "$CONFIG_FILE")"
export LD_LIBRARY_PATH="$OPENFHE_INSTALL/lib:${LD_LIBRARY_PATH:-}"

cmake -S "$ROOT_DIR" -B "$ROOT_DIR/build" \
  -DCMAKE_BUILD_TYPE=Release \
  -DOpenFHE_DIR="$OPENFHE_DIR"
cmake --build "$ROOT_DIR/build" -j"$(nproc)"
mkdir -p "$ROOT_DIR/output"
"$ROOT_DIR/build/encrypted_conv" 2>&1 | tee "$ROOT_DIR/output/result.txt"
