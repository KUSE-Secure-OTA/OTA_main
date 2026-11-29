#!/usr/bin/env bash
# Create .venv and install Python dependencies.
#   scripts/setup_venv.sh server|vehicle|dev
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROLE="${1:-dev}"
VENV="${MUCA_VENV:-$REPO/.venv}"
python3 -m venv "$VENV"
"$VENV/bin/pip" install --upgrade pip >/dev/null
"$VENV/bin/pip" install -r "$REPO/requirements/$ROLE.txt"
[ -f "$REPO/config/muca.env" ] || cp "$REPO/config/muca.env.example" "$REPO/config/muca.env"
echo "[venv] $VENV ready ($ROLE). Edit config/muca.env if needed."
