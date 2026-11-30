#!/usr/bin/env bash
# Build the 12 evaluation artifacts (manuscript VI-A, Table 5) as oci-archive tars.
# Run on a machine with podman for the target architecture (normally the Raspberry Pi):
#   cp artifacts/artifacts.env.example artifacts/artifacts.env   # set the base images
#   artifacts/build_artifacts.sh
# Then copy artifacts/out/*.tar to the server and ingest them:
#   scripts/release.sh ingest artifacts/out/ivi_1.0.0.tar   (one call per file)
#
# Release / version map (see artifacts/manifest.json):
#   ivi_1.0.0  base v1 + verify-probe v1 (layer Lv1, later security-revoked)   initial install
#   ivi_2.0.0  base v2 + verify-probe v2 (layer Lv2, approved)                 benign update
#   ivi_2.3.1..2.3.5  static policy cases (forbidden, secret, malicious ENTRYPOINT, AGPL, outdated)
#   ivi_2.4.1  runtime_bypass (verify-probe always succeeds)
#   ivi_2.4.2  exec_flow_abuse (unexpected process + restricted write at start-up)
#   ivi_2.5.1  regression candidate = ivi_2.0.0 base layers + exact Lv1 blob + novel layer LN
#   ivi_2.5.2  non-regression control = ivi_2.0.0 base layers + Lv2 + the same LN
#   ivi_2.6.0  supply-chain complete reuse = ivi_1.0.0 composition released as a new version
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
[ -f "$HERE/artifacts.env" ] && { set -a; . "$HERE/artifacts.env"; set +a; }
: "${BASE_V1_IMAGE:?set BASE_V1_IMAGE in artifacts/artifacts.env}"
: "${BASE_V2_IMAGE:?set BASE_V2_IMAGE in artifacts/artifacts.env}"
PLATFORM="${PLATFORM:-linux/arm64}"
OUT="$HERE/${OUT_DIR:-out}"
PY="${MUCA_PY:-$REPO/.venv/bin/python}"; [ -x "$PY" ] || PY=python3
mkdir -p "$OUT"
cd "$HERE"

build() {  # tag containerfile [build-args...]
  local tag="$1" cf="$2"; shift 2
  echo "[build] $tag <- $cf"
  podman build --platform "$PLATFORM" -t "$tag" -f "$cf" "$@" .
}
save() {   # tag out-name
  rm -f "$OUT/$2.tar"
  podman save --format oci-archive -o "$OUT/$2.tar" "$1"
  echo "[save] $OUT/$2.tar ($(du -h "$OUT/$2.tar" | cut -f1))"
}

for b in "$BASE_V1_IMAGE" "$BASE_V2_IMAGE"; do
  podman image exists "$b" || podman pull --platform "$PLATFORM" "$b"   # local base images are used as-is
done

# --- benign releases (protected verification module as its own top layer)
build localhost/ivi:1.0.0 containerfiles/Containerfile.release --build-arg BASE="$BASE_V1_IMAGE" --build-arg PROBE=verify-probe-v1
build localhost/ivi:2.0.0 containerfiles/Containerfile.release --build-arg BASE="$BASE_V2_IMAGE" --build-arg PROBE=verify-probe-v2
save localhost/ivi:1.0.0 ivi_1.0.0
save localhost/ivi:2.0.0 ivi_2.0.0

# --- static policy cases (Dynamic_testing_container@2-static-verification-attack-scenarios)
i=1
for c in forbidden secret malicious agpl outdated; do
  build "localhost/ivi:2.3.$i" "containerfiles/Containerfile.$c" --build-arg BASE=localhost/ivi:2.0.0
  save "localhost/ivi:2.3.$i" "ivi_2.3.$i"
  i=$((i+1))
done

# --- runtime cases
build localhost/ivi:2.4.1 containerfiles/Containerfile.runtime_bypass --build-arg BASE=localhost/ivi:2.0.0
build localhost/ivi:2.4.2 containerfiles/Containerfile.exec_flow_abuse --build-arg BASE=localhost/ivi:2.0.0
save localhost/ivi:2.4.1 ivi_2.4.1
save localhost/ivi:2.4.2 ivi_2.4.2

# --- paired partial-content candidates (exact layer-blob reuse)
NOVEL="$(mktemp -d)"
mkdir -p "$NOVEL/opt/muca"
echo "MUCA novel content LN (release 2.5.x): unrelated asset that does not touch the protected path" > "$NOVEL/opt/muca/novel-asset.txt"
"$PY" tools/oci_compose.py --out "$OUT/ivi_2.5.1.tar" --ref localhost/ivi:2.5.1 --config-from "$OUT/ivi_2.0.0.tar" \
  --layers "$OUT/ivi_2.0.0.tar:0:-1" --layers "$OUT/ivi_1.0.0.tar:-1" --new-layer "$NOVEL"
"$PY" tools/oci_compose.py --out "$OUT/ivi_2.5.2.tar" --ref localhost/ivi:2.5.2 --config-from "$OUT/ivi_2.0.0.tar" \
  --layers "$OUT/ivi_2.0.0.tar:0:-1" --layers "$OUT/ivi_2.0.0.tar:-1" --new-layer "$NOVEL"
rm -rf "$NOVEL"

# --- supply-chain complete reuse: the legacy composition authorised as a new release
cp "$OUT/ivi_1.0.0.tar" "$OUT/ivi_2.6.0.tar"

ls -la "$OUT"
echo "[done] dns_replay needs no artifact: it replays the captured ivi_1.0.0 bundle (experiments/r5/prepare.py)."
