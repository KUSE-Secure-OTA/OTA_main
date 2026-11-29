#!/usr/bin/env bash
# Starts the three server processes in their expected working directories and exits
# (so Docker restarts the container) if any of them dies.
set -euo pipefail
set -a; [ -f /muca/config/muca.env ] && . /muca/config/muca.env; set +a
mkdir -p /muca/logs
( cd /muca/OTA_Director_Server/src && exec python Image_Repository_ver2.py ) &
( cd /muca/OTA_Director_Server/src && exec python chunking_watchdog.py ) &
sleep 2
( cd /muca/Director && exec python main.py ) &
wait -n
echo "[entrypoint] a server process exited" >&2
exit 1
