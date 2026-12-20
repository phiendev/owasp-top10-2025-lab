#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

if [[ "${1:-}" == "--volumes" ]]; then
  echo "Stopping lab and deleting volumes and runtime logs..."
  "${COMPOSE[@]}" down --volumes --remove-orphans
  rm -rf "$RUNTIME_DIR"
else
  echo "Stopping lab (volumes and runtime logs kept)..."
  "${COMPOSE[@]}" down --remove-orphans
fi
