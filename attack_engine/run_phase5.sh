#!/bin/bash

set -u

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$PROJECT_ROOT"

run_attack() {
    RUN_ID="$1"
    ATTACK="$2"

    echo
    echo "============================================================"
    echo "PHASE 5 ATTACK"
    echo "RUN: $RUN_ID"
    echo "TYPE: $ATTACK"
    echo "============================================================"

    python3 attack_engine/attack_engine.py "$RUN_ID" "$ATTACK"
    RC=$?

    echo
    if [ "$RC" -eq 0 ]; then
        echo "Experiment completed."
    else
        echo "Experiment produced a controlled security finding."
        echo "This is expected for the Phase-5 attack scenarios."
    fi

    return 0
}

run_attack RUN-0013 downgrade
run_attack RUN-0014 fallback
run_attack RUN-0015 negotiation

echo
echo "============================================================"
echo "PHASE 5 EXECUTION COMPLETE"
echo "============================================================"

echo
echo "Generated evidence:"
find evidence/RUN-0013 evidence/RUN-0014 evidence/RUN-0015 \
    -maxdepth 1 -type f | sort
