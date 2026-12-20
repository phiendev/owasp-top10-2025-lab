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

"${COMPOSE[@]}" exec -T attacker python "$script" "$@"
