#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

mkdir -p "${RUNTIME_DIR}/audit" "${RUNTIME_DIR}/waf" "${RUNTIME_DIR}/reports"
# The WAF container runs as uid 101 (nginx) and writes access/audit logs here.
chmod 777 "${RUNTIME_DIR}/waf"

echo "Starting OWASP Top 10:2025 lab (APP_MODE=${APP_MODE:-vulnerable})..."
# --build makes switching APP_MODE rebuild the app image with the right requirements.
"${COMPOSE[@]}" up -d --build --wait

echo
echo "Lab started."
echo "Runtime logs: ${RUNTIME_DIR}"
