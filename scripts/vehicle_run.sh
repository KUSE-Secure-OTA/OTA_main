#!/usr/bin/env bash
# One update cycle on the vehicle (Raspberry Pi). All options of Prime_ECU.py are accepted:
#   scripts/vehicle_run.sh --baseline-mode stateful --no-muca
#   scripts/vehicle_run.sh --baseline-mode stateless --muca --result-file /tmp/r.json
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
ARGS=()
for a in "$@"; do case "$a" in --result-file=*) ARGS+=("--result-file=$(realpath -m "${a#*=}")");; *) ARGS+=("$a");; esac; done
cd "$REPO/Primary_ECU" && exec "$PY" Prime_ECU.py "${ARGS[@]}"
