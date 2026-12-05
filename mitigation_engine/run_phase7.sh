#!/bin/bash

set -e

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$PROJECT_ROOT"

echo "============================================================"
echo "PHASE 7 — MITIGATION ENGINE"
echo "============================================================"

echo
echo "[1/4] Checking Phase 6 validation index..."

if [ ! -f evidence/validation_index.json ]; then
    echo "[ERROR] Phase 6 validation index not found."
    echo "Run Phase 6 before Phase 7."
    exit 1
fi

echo "[PASS] Phase 6 validation index found."

echo
echo "[2/4] Checking mitigation policy..."

if [ ! -f configs/mitigation/mitigation_policy.json ]; then
    echo "[ERROR] Mitigation policy missing."
    exit 1
fi

echo "[PASS] Mitigation policy found."

echo
echo "[3/4] Applying mitigation policy..."

python3 mitigation_engine/mitigation_engine.py

echo
echo "[4/4] Checking generated artifacts..."

find evidence/mitigation \
    -maxdepth 1 \
    -type f \
    -print | sort

echo
echo "============================================================"
echo "PHASE 7 COMPLETE"
echo "============================================================"

echo
echo "Mitigation strategy:"
echo "  REJECT_NON_HYBRID"

echo
echo "Required key exchange:"
echo "  X25519MLKEM768"

echo
echo "Classical fallback:"
echo "  DISABLED"

echo
echo "Connection on policy mismatch:"
echo "  REJECT_CONNECTION"

echo
echo "IMPORTANT:"
echo "Mitigation effectiveness will be verified in Phase 8."
