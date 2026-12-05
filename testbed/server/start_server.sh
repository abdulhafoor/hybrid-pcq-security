#!/bin/bash

PROJECT_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

exec openssl s_server \
    -accept 8443 \
    -cert "$PROJECT_ROOT/certs/server/server.crt" \
    -key "$PROJECT_ROOT/certs/server/server.key" \
    -tls1_3 \
    -groups X25519 \
    -www
