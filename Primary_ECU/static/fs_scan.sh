#!/bin/bash
set -euo pipefail

ARCHIVE_PATH="$1"
if [[ ! -f "$ARCHIVE_PATH" ]]; then
  echo "[!] Archive not found: $ARCHIVE_PATH" >&2
  exit 1
fi

# IMPORTANT: Do NOT extract rootfs on vehicle.
# Use image-level secret scanning to avoid huge overhead.
# TRIVY_EXTRA_ARGS (e.g. "--skip-db-update --skip-java-db-update --cache-dir /path") is empty by default
# so the pre-R5 invocation is unchanged unless the experiment config sets it.
# shellcheck disable=SC2086
trivy image ${TRIVY_EXTRA_ARGS:-} --input "$ARCHIVE_PATH" \
  --scanners secret \
  --format json
