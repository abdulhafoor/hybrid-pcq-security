#!/bin/bash

set -e

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

cd "$PROJECT_ROOT"

echo "============================================================"
echo "PHASE 10 — FINAL INTEGRATION"
echo "END-TO-END REGRESSION TESTING"
echo "============================================================"
echo

if [ ! -f "configs/integration/integration_policy.json" ]; then
    echo "[FAIL] Integration policy not found."
    exit 1
fi

echo "[PASS] Integration policy found."
echo

python3 integration_engine/integration_engine.py

echo
echo "============================================================"
echo "PHASE 10 ARTIFACTS"
echo "============================================================"

find reports \
    -maxdepth 1 \
    -type f \
    \( \
        -name "phase10_*" \
        -o \
        -name "final_assurance_report.json" \
    \) \
    -print | sort

echo
echo "============================================================"
echo "PHASE 10 COMPLETE"
echo "============================================================"
