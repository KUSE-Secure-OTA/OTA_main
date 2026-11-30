#!/usr/bin/env bash
# Uptane baseline without persistent trusted metadata (manuscript baseline).
# Runs on the vehicle (Raspberry Pi) after experiments/r5/prepare.py; the server must be running.
#   scripts/run_stateless.sh                         # all 12 artifacts, 1 run each (decision check)
#   scripts/run_stateless.sh --set quick             # benign, sc_complete_reuse, dns_replay
#   scripts/run_stateless.sh --artifacts benign --runs 10
#   scripts/run_stateless.sh --help                  # all options (stages, transfer, profile, --env KEY=VALUE)
# Results: experiments/r5/results/raw/<name>_<time>.jsonl, summary in experiments/r5/results/summary/.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
exec "$PY" "$REPO/experiments/r5/run_mode.py" stateless "$@"
