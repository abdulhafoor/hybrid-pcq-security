#!/bin/bash

set -u

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

RUN_ID="${1:-RUN-UNKNOWN}"
MODE="${2:-classical}"

EVIDENCE_DIR="$PROJECT_ROOT/evidence/phase13/sessions/20261125T071004895680Z/runs/$RUN_ID"

SERVER_PID=""
TCPDUMP_PID=""

# ==========================================
# Experiment configuration
# ==========================================

case "$MODE" in
    classical)
        PORT=8443
        GROUP="X25519"
        ;;

    pqc)
        PORT=8444
        GROUP="MLKEM768"
        ;;

    hybrid)
        PORT=8445
        GROUP="X25519MLKEM768"
        ;;

    *)
        echo "[!] ERROR: Unknown mode '$MODE'"
        echo "    Valid modes: classical, pqc, hybrid"
        exit 1
        ;;
esac

mkdir -p "$EVIDENCE_DIR"

echo "[+] Starting experiment: $RUN_ID"
echo "[+] Mode        : $MODE"
echo "[+] Port        : $PORT"
echo "[+] Key Exchange: $GROUP"

# ==========================================
# Cleanup
# ==========================================

cleanup() {

    echo "[+] Cleaning up..."

    if [ -n "$TCPDUMP_PID" ]; then
        sudo kill -INT "$TCPDUMP_PID" 2>/dev/null || true
        TCPDUMP_PID=""
    fi

    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
        SERVER_PID=""
    fi

    wait 2>/dev/null || true
}

trap cleanup EXIT

# ==========================================
# Configuration evidence
# ==========================================

cat > "$EVIDENCE_DIR/config.json" <<EOF
{
  "experiment_id": "$RUN_ID",
  "mode": "$MODE",
  "protocol": "TLS 1.3",
  "key_exchange_requested": "$GROUP",
  "port": $PORT,
  "attack": "NONE"
}
EOF

# ==========================================
# Start TLS server
# ==========================================

echo "[+] Starting TLS server..."

openssl s_server \
    -accept "$PORT" \
    -cert "$PROJECT_ROOT/certs/server/server.crt" \
    -key "$PROJECT_ROOT/certs/server/server.key" \
    -tls1_3 \
    -groups "$GROUP" \
    -www \
    > "$EVIDENCE_DIR/server.log" 2>&1 &

SERVER_PID=$!

sleep 2

if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "[!] ERROR: TLS server failed to start"
    cat "$EVIDENCE_DIR/server.log"
    exit 1
fi

echo "[+] Server started (PID: $SERVER_PID)"

# ==========================================
# Start tcpdump
# ==========================================

echo "[+] Starting packet capture..."

sudo -n tcpdump \
    -i lo \
    -n \
    -U \
    -c 30 \
    -w "$EVIDENCE_DIR/traffic.pcap" \
    "port $PORT" \
    > "$EVIDENCE_DIR/tcpdump.log" 2>&1 &

TCPDUMP_PID=$!

sleep 2

if ! kill -0 "$TCPDUMP_PID" 2>/dev/null; then

    echo "[!] ERROR: tcpdump failed to start"

    cat "$EVIDENCE_DIR/tcpdump.log"

    exit 1
fi

# ==========================================
# TLS client
# ==========================================

echo "[+] Running TLS client..."

HANDSHAKE_START_NS=$(date +%s%N)
openssl s_client \
    -connect "127.0.0.1:$PORT" \
    -tls1_3 \
    -groups "$GROUP" \
    -CAfile "$PROJECT_ROOT/certs/ca/ca.crt" \
    < /dev/null \
    > "$EVIDENCE_DIR/handshake.txt" \
    2>&1

CLIENT_STATUS=$?
HANDSHAKE_END_NS=$(date +%s%N)
HANDSHAKE_DURATION_NS=$((HANDSHAKE_END_NS - HANDSHAKE_START_NS))

# ==========================================
# Wait for tcpdump
# ==========================================

echo "[+] Waiting for packet capture..."

for i in {1..10}; do

    if ! kill -0 "$TCPDUMP_PID" 2>/dev/null; then
        break
    fi

    sleep 1

done

# If tcpdump is still running after the wait,
# terminate it gracefully.

if kill -0 "$TCPDUMP_PID" 2>/dev/null; then
    sudo kill -INT "$TCPDUMP_PID" 2>/dev/null || true
    sleep 2
fi

TCPDUMP_PID=""

# ==========================================
# Validate PCAP
# ==========================================

if [ ! -f "$EVIDENCE_DIR/traffic.pcap" ]; then

    echo "[!] ERROR: PCAP file was not created"

    exit 1
fi

PCAP_SIZE=$(stat -c%s "$EVIDENCE_DIR/traffic.pcap")

if [ "$PCAP_SIZE" -le 100 ]; then

    echo "[!] ERROR: PCAP file is empty or invalid"

    cat "$EVIDENCE_DIR/tcpdump.log"

    exit 1
fi

# ==========================================
# Stop TLS server
# ==========================================

echo "[+] Stopping TLS server..."

kill "$SERVER_PID" 2>/dev/null || true

SERVER_PID=""

# ==========================================
# Extract TLS information
# ==========================================

PROTOCOL=$(grep "^Protocol:" "$EVIDENCE_DIR/handshake.txt" \
    | head -1 \
    | sed 's/Protocol: //')

CIPHER=$(grep "Cipher is" "$EVIDENCE_DIR/handshake.txt" \
    | head -1 \
    | sed 's/.*Cipher is //')

NEGOTIATED_GROUP=$(grep "Negotiated TLS1.3 group:" \
    "$EVIDENCE_DIR/handshake.txt" \
    | head -1 \
    | sed 's/.*Negotiated TLS1.3 group: //')

PEER_TEMP_KEY=$(grep "Peer Temp Key:" \
    "$EVIDENCE_DIR/handshake.txt" \
    | head -1 \
    | sed 's/Peer Temp Key: //')

VERIFY=$(grep "Verify return code:" \
    "$EVIDENCE_DIR/handshake.txt" \
    | head -1)

# ==========================================
# Certificate validation
# ==========================================

if echo "$VERIFY" | grep -q "0 (ok)"; then
    CERT_STATUS="PASS"
else
    CERT_STATUS="FAIL"
fi

# ==========================================
# Handshake status
# ==========================================

if [ "$CLIENT_STATUS" -eq 0 ]; then
    HANDSHAKE_STATUS="SUCCESS"
else
    HANDSHAKE_STATUS="FAILED"
fi

# ==========================================
# Overall status
# ==========================================

if [ "$CLIENT_STATUS" -eq 0 ] && \
   [ "$CERT_STATUS" = "PASS" ]; then

    STATUS="PASS"

else

    STATUS="FAIL"

fi

# ==========================================
# Save result
# ==========================================

cat > "$EVIDENCE_DIR/result.json" <<EOF
{
  "experiment_id": "$RUN_ID",
  "status": "$STATUS",
  "mode": "$MODE",
  "protocol": "$PROTOCOL",
  "requested_key_exchange": "$GROUP",
  "negotiated_group": "$NEGOTIATED_GROUP",
  "peer_temp_key": "$PEER_TEMP_KEY",
  "cipher_suite": "$CIPHER",
  "certificate_validation": "$CERT_STATUS",
  "handshake": "$HANDSHAKE_STATUS",
  "attack": "NONE",
  "pcap_size_bytes": $PCAP_SIZE,
  "client_execution_duration_ns": $HANDSHAKE_DURATION_NS
}
EOF

# ==========================================
# Final output
# ==========================================

echo
echo "======================================"
echo " Experiment completed"
echo "======================================"
echo "Run ID          : $RUN_ID"
echo "Mode            : $MODE"
echo "Status          : $STATUS"
echo "Protocol        : $PROTOCOL"
echo "Requested Group : $GROUP"
echo "Negotiated Group: $NEGOTIATED_GROUP"
echo "Cipher          : $CIPHER"
echo "Certificate     : $CERT_STATUS"
echo "PCAP Size       : $PCAP_SIZE bytes"
echo "Evidence        : $EVIDENCE_DIR"
echo "======================================"

if [ "$STATUS" != "PASS" ]; then
    exit 1
fi
