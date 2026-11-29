#!/usr/bin/env bash
# Record the environment items of docs/r5/environment.md (spec 0-2) into logs/env_<host>_<date>.txt
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
mkdir -p "$REPO/logs"
OUT="$REPO/logs/env_$(hostname)_$(date +%Y%m%d_%H%M%S).txt"
run() { echo "### $*"; eval "$@" 2>&1; echo; }
{
  run cat /proc/device-tree/model
  run uname -a
  run cat /etc/os-release
  run free -h
  run lsblk -o NAME,SIZE,MODEL,TRAN,MOUNTPOINTS
  run 'for f in name manfid oemid; do printf "%s=" $f; cat /sys/block/mmcblk0/device/$f 2>/dev/null; done'
  run timedatectl
  run podman version
  run "podman info --format 'rootless={{.Host.Security.Rootless}} cgroup={{.Host.CgroupsVersion}} runtime={{.Host.OCIRuntime.Name}} {{.Host.OCIRuntime.Version}} seccomp={{.Host.Security.SECCOMPEnabled}} {{.Host.Security.SECCOMPProfilePath}} apparmor={{.Host.Security.AppArmorEnabled}} selinux={{.Host.Security.SELinuxEnabled}} driver={{.Store.GraphDriverName}} root={{.Store.GraphRoot}}'"
  run trivy --version
  run 'ls -la ~/.cache/trivy/db/ && cat ~/.cache/trivy/db/metadata.json'
  run "$PY" --version
  run "$PY -m pip freeze | grep -i -E 'paho|flask|watchdog|fastcdc|cryptography|requests|psutil'"
  run git -C "$REPO" rev-parse HEAD
  run git -C "$REPO" status --short
} >"$OUT"
echo "[env] written $OUT"
