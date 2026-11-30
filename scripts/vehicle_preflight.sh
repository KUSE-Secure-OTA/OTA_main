#!/usr/bin/env bash
# Check that the vehicle (Raspberry Pi) is ready for the experiments; prints OK/WARN/FAIL per item.
#   scripts/vehicle_preflight.sh
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
exec "$PY" "$REPO/experiments/r5/preflight.py" "$@"
