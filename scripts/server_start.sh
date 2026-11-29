#!/usr/bin/env bash
# Script version of the server (no Docker): broker (system mosquitto or Docker), Image
# repository, watchdog and Director as background processes. Logs/PIDs in logs/.
#   scripts/server_start.sh [--broker system|docker|none]
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
BROKER_MODE="system"
[ "${1:-}" = "--broker" ] && BROKER_MODE="${2:-system}"
mkdir -p "$REPO/logs"
start() {  # name cwd cmd...
  local name="$1" cwd="$2"; shift 2
  ( cd "$cwd" || exit 1; exec nohup "$@" >"$REPO/logs/$name.log" 2>&1 ) &
  echo $! >"$REPO/logs/$name.pid"
  echo "[server] $name started (pid $(cat "$REPO/logs/$name.pid"), log logs/$name.log)"
}
case "$BROKER_MODE" in
  system)
    command -v mosquitto >/dev/null || { echo "mosquitto not installed; use --broker docker" >&2; exit 1; }
    sed "s#@REPO@#$REPO#g" "$REPO/deploy/mosquitto/mosquitto.local.conf.template" >"$REPO/logs/mosquitto.conf"
    start mosquitto "$REPO" mosquitto -c "$REPO/logs/mosquitto.conf" ;;
  docker)
    docker rm -f muca-broker >/dev/null 2>&1 || true
    docker run -d --name muca-broker --network host \
      -v "$REPO/deploy/mosquitto/mosquitto.conf:/mosquitto/config/mosquitto.conf:ro" \
      -v "$REPO/deploy/mosquitto/certs:/mosquitto/certs:ro" eclipse-mosquitto:2 >/dev/null
    echo "[server] broker container muca-broker started" ;;
  none) ;;
esac
sleep 1
start image_repo "$REPO/OTA_Director_Server/src" "$PY" Image_Repository_ver2.py
start watchdog   "$REPO/OTA_Director_Server/src" "$PY" chunking_watchdog.py
sleep 2
start director   "$REPO/Director" "$PY" main.py
