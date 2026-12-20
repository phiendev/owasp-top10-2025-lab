#!/usr/bin/env bash
# Run an attack-lab script inside the attacker container.
# Usage: scripts/attacks.sh <exploit|benign> [extra args...]
set -euo pipefail

source "$(dirname "$0")/lib.sh"

command="${1:?usage: attacks.sh <exploit|benign> [args...]}"
shift || true

case "$command" in
  exploit) script="/lab/attacks/exploit.py" ;;
  benign) script="/lab/attacks/benign.py" ;;
  *)
    echo "unknown command: $command (expected exploit or benign)" >&2
    exit 2
    ;;
esac

# LAB_URL overrides the target inside the attacker container (e.g. http://waf:8080).
extra=()
if [[ -n "${LAB_URL:-}" ]]; then
  extra=(-e "LAB_APP_URL=${LAB_URL}")
fi

"${COMPOSE[@]}" exec -T "${extra[@]}" attacker python "$script" "$@"
