#!/usr/bin/env bash
# Functional test of the vehicle pipeline on a PC (no Raspberry Pi): podman + trivy run inside a
# privileged container that uses this repository. The server must already run on this PC
# (scripts/server_start.sh, MUCA_BROKER_HOST=127.0.0.1). Timings are NOT comparable to the Pi.
#   scripts/vehicle_container_test.sh up                  # build image, start container 'muca-vtest'
#   scripts/vehicle_container_test.sh bases [APT_MIRROR]  # build test base images localhost/fakehu:1/2
#   scripts/vehicle_container_test.sh exec <command...>   # run a command in the repo inside the container
#   scripts/vehicle_container_test.sh down
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
case "${1:-}" in
  up)
    docker build -t muca-vehicle-test -f "$REPO/deploy/vehicle-test/Dockerfile" "$REPO/requirements"
    docker run -d --name muca-vtest --privileged --network host -v "$REPO:$REPO" -w "$REPO" \
      -v muca-vtest-storage:/var/lib/containers -v muca-vtest-cache:/root/.cache muca-vehicle-test sleep infinity
    docker exec muca-vtest bash -c 'trivy image --download-db-only -q && trivy image --download-java-db-only -q'
    echo "[vtest] up; next: $0 bases" ;;
  bases)
    mir="${2:-}"; ctx="$REPO/artifacts/testbase"
    [ -n "$mir" ] && cp /etc/ssl/certs/ca-certificates.crt "$ctx/ca-certificates.crt"
    docker exec muca-vtest bash -c "cd '$ctx' && podman build -t localhost/fakehu:1 --build-arg APT_MIRROR='$mir' -f Containerfile.v1 . && podman build -t localhost/fakehu:2 -f Containerfile.v2 ."
    rm -f "$ctx/ca-certificates.crt"
    printf 'BASE_V1_IMAGE=localhost/fakehu:1\nBASE_V2_IMAGE=localhost/fakehu:2\nPLATFORM=linux/amd64\nOUT_DIR=out\n' > "$REPO/artifacts/artifacts.env"
    echo "[vtest] bases built; artifacts/artifacts.env points to them. next: $0 exec artifacts/build_artifacts.sh" ;;
  exec) shift; docker exec -e MUCA_PY=python3 -w "$REPO" muca-vtest bash -c "$*" ;;
  down)
    # files written by the container (root) go back to the invoking user before removal
    docker exec muca-vtest chown -R "$(id -u):$(id -g)" "$REPO" 2>/dev/null || true
    docker rm -f muca-vtest ;;
  *) sed -n '2,9p' "$0"; exit 1 ;;
esac
