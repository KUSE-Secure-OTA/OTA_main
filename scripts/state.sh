#!/usr/bin/env bash
# Vehicle state tool (provision / snapshot / restore / protected ...), see Primary_ECU/tools/state_tool.py
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
exec "$PY" "$REPO/Primary_ECU/tools/state_tool.py" "$@"
