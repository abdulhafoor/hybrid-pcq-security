#!/bin/bash

set -u

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$PROJECT_ROOT"

echo "============================================================"
echo "PHASE 6 — SECURITY VALIDATION"
echo "============================================================"

python3 validation_engine/validator.py

echo
echo "============================================================"
echo "VALIDATION ARTIFACTS"
echo "============================================================"

find \
    evidence/RUN-0007 \
    evidence/RUN-0008 \
    evidence/RUN-0009 \
    evidence/RUN-0013 \
    evidence/RUN-0014 \
    evidence/RUN-0015 \
    -maxdepth 1 \
    \( -name "validation_result.json" -o -name "validation_summary.txt" \) \
    -print | sort

echo
echo "Master index:"
echo "evidence/validation_index.json"
