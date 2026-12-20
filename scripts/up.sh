#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

mkdir -p "${RUNTIME_DIR}/audit" "${RUNTIME_DIR}/waf" "${RUNTIME_DIR}/reports"

echo "Starting OWASP Top 10:2025 lab..."
"${COMPOSE[@]}" up -d --wait

echo
echo "Lab started."
echo "Runtime logs: ${RUNTIME_DIR}"
