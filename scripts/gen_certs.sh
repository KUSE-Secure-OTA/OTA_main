#!/usr/bin/env bash
# Generate the MQTT CA, broker/HTTPS server certificate (SAN = server IP) and the shared
# client certificate, then copy them to every component.
#   usage: scripts/gen_certs.sh <server_ip>
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IP="${1:?usage: $0 <server_ip>}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cp "$REPO/OTA_Director_Server/src/utils/certs/openssl_certs.sh" "$WORK/"
( cd "$WORK" && bash openssl_certs.sh "$IP" >/dev/null )

copy() { mkdir -p "$2"; cp "$WORK/$1" "$2/${3:-$1}"; }
# broker
copy mqtt_ca.crt     "$REPO/deploy/mosquitto/certs"
copy mqtt_server.crt "$REPO/deploy/mosquitto/certs"
copy mqtt_server.key "$REPO/deploy/mosquitto/certs"
chmod 644 "$REPO/deploy/mosquitto/certs/mqtt_server.key"   # read by the mosquitto user in the container
# Image repository (MQTT client + HTTPS server)
for d in "$REPO/OTA_Director_Server/src/utils/certs" "$REPO/Director/src/utils/certs" "$REPO/Primary_ECU/utils/certs"; do
  copy mqtt_ca.crt "$d"; copy mqtt_client.crt "$d"; copy mqtt_client.key "$d"
done
copy mqtt_server.crt "$REPO/OTA_Director_Server/src/utils/certs" https_server.crt
copy mqtt_server.key "$REPO/OTA_Director_Server/src/utils/certs" https_server.key
echo "[certs] generated for server IP $IP and copied to broker, Image repo, Director, Primary ECU"
