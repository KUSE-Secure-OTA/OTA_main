#!/usr/bin/env bash
# Prepare the Raspberry Pi: venv, tool checks, optional Trivy DB download, state dir.
#   scripts/vehicle_setup.sh [--trivy-db]
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
"$REPO/scripts/setup_venv.sh" vehicle
source "$REPO/scripts/common.sh"
for t in podman trivy; do
  command -v "$t" >/dev/null && echo "[setup] $t: $($t --version 2>/dev/null | head -1)" || echo "[setup] WARNING: $t not installed"
done
[ "${1:-}" = "--trivy-db" ] && trivy image --download-db-only && echo "[setup] trivy DB downloaded"
mkdir -p "$REPO/Primary_ECU/state"
for f in root.json meta/root.json vvm.json ed25519_private_key.pem utils/certs/mqtt_ca.crt utils/certs/mqtt_client.crt utils/certs/mqtt_client.key; do
  [ -f "$REPO/Primary_ECU/$f" ] || echo "[setup] WARNING: Primary_ECU/$f missing (copy the vehicle bundle from the server, see docs/r5/RUNBOOK.md)"
done
"$REPO/scripts/env_snapshot.sh"
