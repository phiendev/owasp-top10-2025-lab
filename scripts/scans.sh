#!/usr/bin/env bash
# Run the DevSecOps scans (Semgrep, Trivy, Gitleaks, ZAP baseline).
# Usage: scripts/scans.sh <sast|sca|secrets|dast|all> [extra args...]
set -euo pipefail

source "$(dirname "$0")/lib.sh"

command="${1:?usage: scans.sh <sast|sca|secrets|dast|all>}"
shift || true

exec python3 "$ROOT_DIR/scripts/scan.py" "$command" "$@"
