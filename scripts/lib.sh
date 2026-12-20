#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Create the git-ignored local env file on first run.
if [[ ! -f "$ROOT_DIR/.env" ]]; then
  cp "$ROOT_DIR/.env.example" "$ROOT_DIR/.env"
  chmod 600 "$ROOT_DIR/.env"
  echo "created $ROOT_DIR/.env from .env.example (local demo values)" >&2
fi

# Load local overrides (app mode, demo credentials). Never commit .env.
set -a
# shellcheck disable=SC1091
source "$ROOT_DIR/.env"
set +a

COMPOSE=(docker compose --project-directory "$ROOT_DIR" -f "$ROOT_DIR/docker-compose.yml")
RUNTIME_DIR="${ROOT_DIR}/runtime"
