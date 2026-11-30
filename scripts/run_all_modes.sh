#!/usr/bin/env bash
# The same artifacts under stateless, stateful and MUCA (and stateful+MUCA) in one run, with a
# side-by-side decision table (spec A1 2-4).
#   scripts/run_all_modes.sh --set quick            # fast first check on the Pi
#   scripts/run_all_modes.sh --runs 10              # 12 artifacts x 4 modes x 10 runs (long, see docs/r5/REEXPERIMENT.md)
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
exec "$PY" "$REPO/experiments/r5/run_mode.py" stateless stateful muca stateful+muca "$@"
