#!/usr/bin/env bash
# Server-side release tool: ingest/activate/list/capture/replay (see OTA_Director_Server/src/release.py)
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
ARGS=()
for a in "$@"; do if [ -e "$a" ]; then ARGS+=("$(realpath "$a")"); else ARGS+=("$a"); fi; done
cd "$REPO/OTA_Director_Server/src" && exec "$PY" release.py "${ARGS[@]}"
