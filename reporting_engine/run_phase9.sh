#!/bin/bash

set -e

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

echo "============================================================"
echo "PHASE 9 — METRICS & REPORTING"
echo "============================================================"
echo

cd "$PROJECT_ROOT"

echo "[1/2] Checking reporting policy..."

if [ ! -f "configs/reporting/reporting_policy.json" ]; then
    echo "[FAIL] Reporting policy not found."
    exit 1
fi

echo "[PASS] Reporting policy found."
echo

echo "[2/2] Running Metrics & Reporting Engine..."

python3 reporting_engine/reporting_engine.py

echo
echo "============================================================"
echo "PHASE 9 ARTIFACTS"
echo "============================================================"

find reports \
    -maxdepth 1 \
    -type f \
    -print | sort

echo
echo "============================================================"
echo "PHASE 9 COMPLETE"
echo "============================================================"
