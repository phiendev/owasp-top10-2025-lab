#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

if [[ "${1:-}" == "--volumes" ]]; then
  echo "Stopping lab and deleting volumes and runtime logs (reports kept)..."
  "${COMPOSE[@]}" down --volumes --remove-orphans
  rm -rf "${RUNTIME_DIR}/audit" "${RUNTIME_DIR}/waf" "${RUNTIME_DIR}/scan-secure"
else
  echo "Stopping lab (volumes and runtime logs kept)..."
  "${COMPOSE[@]}" down --remove-orphans
fi
