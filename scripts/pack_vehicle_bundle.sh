#!/usr/bin/env bash
# On the server: pack the vehicle-side trust material (root metadata, VVM key/VVM, MQTT client cert)
# into dist/vehicle_bundle.tar.gz. Copy it to the Raspberry Pi and extract it in the repo root.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$REPO/dist"
cd "$REPO"
tar -czf dist/vehicle_bundle.tar.gz \
  Primary_ECU/root.json Primary_ECU/meta/root.json Primary_ECU/vvm.json Primary_ECU/vvm.factory.json Primary_ECU/root_vvm.json \
  Primary_ECU/ed25519_private_key.pem \
  Primary_ECU/utils/certs/mqtt_ca.crt Primary_ECU/utils/certs/mqtt_client.crt Primary_ECU/utils/certs/mqtt_client.key \
  config/muca.env
echo "[bundle] dist/vehicle_bundle.tar.gz  ->  scp to the Pi, then: tar -xzf vehicle_bundle.tar.gz -C <repo>"
