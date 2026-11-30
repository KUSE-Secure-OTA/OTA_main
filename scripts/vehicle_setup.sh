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
if [ "${1:-}" = "--trivy-db" ]; then
  # Verification itself runs Trivy offline (static/run_all.sh); the DBs are provisioned here only.
  trivy image --download-db-only
  trivy image --download-java-db-only
  mkdir -p "$REPO/logs"
  trivy version --format json > "$REPO/logs/trivy_db_$(date +%Y%m%d_%H%M%S).json" 2>/dev/null || trivy --version
  echo "[setup] trivy DBs downloaded (vuln + java); metadata in logs/trivy_db_*.json"
fi
if command -v podman >/dev/null; then
  # Image loading / container start-up dominate the dynamic stage (manuscript Fig. 7). The vfs storage
  # driver copies every layer and the whole rootfs per container; overlay (native or fuse-overlayfs) does not.
  drv="$(podman info --format '{{.Store.GraphDriverName}}' 2>/dev/null || true)"
  echo "[setup] podman storage driver: ${drv:-unknown}"
  [ "$drv" = "overlay" ] || echo "[setup] WARNING: podman storage driver is '${drv}', not overlay -> image loading/container start-up will be much slower (see docs/r5/PERFORMANCE.md)"
fi
mkdir -p "$REPO/Primary_ECU/state"
for f in root.json meta/root.json vvm.json ed25519_private_key.pem utils/certs/mqtt_ca.crt utils/certs/mqtt_client.crt utils/certs/mqtt_client.key; do
  [ -f "$REPO/Primary_ECU/$f" ] || echo "[setup] WARNING: Primary_ECU/$f missing (copy the vehicle bundle from the server, see docs/r5/RUNBOOK.md)"
done
"$REPO/scripts/env_snapshot.sh"
