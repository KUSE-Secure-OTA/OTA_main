# shellcheck shell=bash
# Sourced by the other scripts: repo root, venv, config/muca.env.
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export MUCA_ENV_FILE="${MUCA_ENV_FILE:-$REPO/config/muca.env}"
if [ -f "$MUCA_ENV_FILE" ]; then set -a; . "$MUCA_ENV_FILE"; set +a; fi
VENV="${MUCA_VENV:-$REPO/.venv}"
if [ -x "$VENV/bin/python" ]; then PY="$VENV/bin/python"; export PATH="$VENV/bin:$PATH"; else PY="$(command -v python3)"; fi
export PYTHONUNBUFFERED=1
