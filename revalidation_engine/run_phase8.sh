#!/bin/bash

set -e

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

echo "============================================================"
echo "PHASE 8 — MITIGATION REVALIDATION"
echo "============================================================"
echo

echo "[0/3] Refreshing sudo credentials..."

sudo -v

echo "[PASS] sudo credentials available."
echo

echo "[1/3] Checking Phase 7 mitigation..."

if [ ! -f "$PROJECT_ROOT/evidence/mitigation/mitigation_index.json" ] && \
   [ ! -f "$PROJECT_ROOT/evidence/mitigation/mitigation_summary.txt" ]; then
    echo "[WARN] Expected Phase 7 mitigation evidence path not found."
fi

echo "[PASS] Phase 7 mitigation check completed."
echo

echo "[2/3] Checking revalidation policy..."

if [ ! -f "$PROJECT_ROOT/configs/revalidation/revalidation_policy.json" ]; then
    echo "[FAIL] Revalidation policy not found."
    exit 1
fi

echo "[PASS] Revalidation policy found."
echo

echo "[3/3] Executing independent revalidation..."

cd "$PROJECT_ROOT"

exec python3 revalidation_engine/revalidation_engine.py
