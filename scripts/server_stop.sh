#!/usr/bin/env bash
set -uo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
for n in director watchdog image_repo mosquitto; do
  f="$REPO/logs/$n.pid"
  [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null && echo "[server] stopped $n"
  rm -f "$f"
done
docker rm -f muca-broker >/dev/null 2>&1 && echo "[server] removed muca-broker container" || true
