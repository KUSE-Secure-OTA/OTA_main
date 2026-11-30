#!/bin/bash
set -euo pipefail

ARCHIVE_ARG="${1:-${ARCHIVE:-}}"
OUT="${2:-./static_out}"

if [[ -z "${ARCHIVE_ARG}" ]]; then
  echo "[!] Usage: $0 <image-archive.tar> [out_dir]  (or set ARCHIVE env var)" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Resolve archive path
ARCHIVE_PATH="$ARCHIVE_ARG"
if [[ ! -f "$ARCHIVE_PATH" ]]; then
  if [[ -f "$SCRIPT_DIR/$ARCHIVE_ARG" ]]; then
    ARCHIVE_PATH="$SCRIPT_DIR/$ARCHIVE_ARG"
  elif [[ -f "$SCRIPT_DIR/images/$ARCHIVE_ARG" ]]; then
    ARCHIVE_PATH="$SCRIPT_DIR/images/$ARCHIVE_ARG"
  fi
fi

if [[ ! -f "$ARCHIVE_PATH" ]]; then
  echo "[!] Archive not found: $ARCHIVE_ARG" >&2
  echo "    Looked in: $(pwd), $SCRIPT_DIR, $SCRIPT_DIR/images" >&2
  exit 1
fi

mkdir -p "$OUT"

# Offline Trivy by default (manuscript V-B5 "without introducing additional online dependencies
# into the update transaction"; R5 decision Q4): the vulnerability/Java DBs are provisioned beforehand
# (scripts/vehicle_setup.sh --trivy-db) and never refreshed during verification.
# Set TRIVY_EXTRA_ARGS explicitly (even to "") in config/muca.env to override.
: "${TRIVY_EXTRA_ARGS=--skip-db-update --skip-java-db-update --offline-scan}"
export TRIVY_EXTRA_ARGS
echo "[STATIC] trivy args: ${TRIVY_EXTRA_ARGS:-<none>} cache=${TRIVY_CACHE_DIR:-default}" >&2

# Sub-step timing (R5 A2): wall-clock ns around each existing call; the calls themselves are unchanged.
TIMINGS="$OUT/timings.tsv"
printf 'step\tstart_ns\tend_ns\n' > "$TIMINGS"
# monotonic clock (CLOCK_BOOTTIME via /proc/uptime, 10 ms resolution): unaffected by NTP / wall-clock steps
_t() { awk '{printf "%.0f", $1 * 1000000000}' /proc/uptime; }

echo "[SBOM] Generating SBOM..." >&2
_s=$(_t)
"$SCRIPT_DIR/sbom.sh" "$ARCHIVE_PATH" > "$OUT/sbom.json"
printf "sbom\t%s\t%s\n" "$_s" "$(_t)" >> "$TIMINGS"

echo "[CVE] Running vulnerability scan (json)..." >&2
_s=$(_t)
"$SCRIPT_DIR/cve_scan.sh" "$ARCHIVE_PATH" > "$OUT/cve.json"
printf "vuln\t%s\t%s\n" "$_s" "$(_t)" >> "$TIMINGS"

echo "[LICENSE] Checking licenses (json)..." >&2
_s=$(_t)
"$SCRIPT_DIR/license_scan.sh" "$ARCHIVE_PATH" > "$OUT/license.json"
printf "license\t%s\t%s\n" "$_s" "$(_t)" >> "$TIMINGS"

echo "[SECRET] Running image-level secret scan (json)..." >&2
_s=$(_t)
"$SCRIPT_DIR/fs_scan.sh" "$ARCHIVE_PATH" > "$OUT/fs.json"
printf "secret\t%s\t%s\n" "$_s" "$(_t)" >> "$TIMINGS"

echo "[POLICY] Evaluating policy..." >&2
# PASS/WARN => exit 0, FAIL => exit 2
_s=$(_t)
set +e
python3 "$SCRIPT_DIR/evaluate_policy.py" "$OUT" --archive "$ARCHIVE_PATH" --json-out "$OUT/policy.json" | tee "$OUT/policy.log" >/dev/null
POLICY_RC=${PIPESTATUS[0]}
set -e
printf "policy\t%s\t%s\n" "$_s" "$(_t)" >> "$TIMINGS"

echo "[DONE] Static verification finished -> $OUT" >&2
exit "${POLICY_RC:-0}"
