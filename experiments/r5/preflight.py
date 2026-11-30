#!/usr/bin/env python3
"""Vehicle (Raspberry Pi) readiness check for the R5 experiments: scripts/vehicle_preflight.sh.

Prints OK / WARN / FAIL per item and exits 1 if any FAIL. Nothing is modified.
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import socket
import ssl
import subprocess
import sys
from email.utils import parsedate_to_datetime
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from harness import MANIFEST, REPO, settings  # noqa: E402

ECU = REPO / "Primary_ECU"
res = {"OK": 0, "WARN": 0, "FAIL": 0}


def say(level, item, msg=""):
    res[level] += 1
    print(f"[{level:4s}] {item}" + (f": {msg}" if msg else ""))


def sh(cmd, timeout=60):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as e:  # noqa: BLE001
        return 127, str(e)


def main():
    print(f"== vehicle preflight ({platform.machine()}, {platform.python_version()}, repo {REPO})")
    # ------------------------------------------------------------ configuration and trust material
    envf = Path(os.environ.get("MUCA_ENV_FILE") or REPO / "config" / "muca.env")
    say("OK" if envf.exists() else "FAIL", "config/muca.env", str(envf) if envf.exists() else "missing (extract vehicle_bundle.tar.gz)")
    tok = settings.env_str("MUCA_ADMIN_TOKEN", "")
    say("FAIL" if tok in ("", "change-me") else "OK", "MUCA_ADMIN_TOKEN", "set" if tok not in ("", "change-me") else "not set (same value as the server)")
    files = ["root.json", "meta/root.json", "vvm.json", "vvm.factory.json", "ed25519_private_key.pem",
              "utils/certs/mqtt_ca.crt", "utils/certs/mqtt_client.crt", "utils/certs/mqtt_client.key"]
    miss = [f for f in files if not (ECU / f).exists()]
    say("FAIL" if miss else "OK", "trust material (Primary_ECU/)",
        f"missing {miss} (extract dist/vehicle_bundle.tar.gz from the server)" if miss else "root metadata, VVM key, MQTT client certificate")

    # ------------------------------------------------------------ server: HTTPS admin API, catalog, clock
    url = settings.public_repo_url()
    try:
        import requests
        import urllib3
        urllib3.disable_warnings()
        r = requests.get(f"{url}/admin/status", headers={"X-MUCA-Token": tok}, verify=False, timeout=10)
        if r.status_code == 403 or r.status_code == 401:
            say("FAIL", "Image repository", f"{url} rejected the admin token")
            st = None
        else:
            r.raise_for_status()
            st = r.json()
            say("OK", "Image repository", f"{url} reachable")
        if "Date" in r.headers:
            skew = (datetime.now(timezone.utc) - parsedate_to_datetime(r.headers["Date"])).total_seconds()
            say("OK" if abs(skew) < 30 else "FAIL", "clock vs server", f"{skew:+.1f} s (expiry checks use the vehicle clock; enable NTP)")
    except Exception as e:  # noqa: BLE001
        st = None
        say("FAIL", "Image repository", f"{url}: {e} (server running? MUCA_BROKER_HOST / MUCA_PUBLIC_URL?)")
    if st is not None:
        need = sorted({v["activate"] for v in MANIFEST["artifacts"].values() if "activate" in v} | {"ivi_1.0.0", "ivi_2.0.0"})
        miss = [x for x in need if x not in st.get("catalog", [])]
        say("FAIL" if miss else "OK", "releases ingested on the server", f"missing {miss}" if miss else f"{len(need)} releases")
        if st.get("replay"):
            say("WARN", "replay mode", f"server is replaying '{st['replay']}' (the harness switches it per run)")
        if "replay_bundles" in st:
            say("OK" if "b_v1" in st["replay_bundles"] else "WARN", "replay bundle b_v1",
                "present" if "b_v1" in st["replay_bundles"] else "not captured yet -> experiments/r5/prepare.py")

    # ------------------------------------------------------------ MQTT broker (mTLS handshake)
    host, port = settings.broker_host(), settings.broker_port()
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = not settings.mqtt_tls_insecure()
        ctx.load_verify_locations(str(ECU / "utils/certs/mqtt_ca.crt"))
        ctx.load_cert_chain(str(ECU / "utils/certs/mqtt_client.crt"), str(ECU / "utils/certs/mqtt_client.key"))
        with socket.create_connection((host, port), timeout=5) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            say("OK", "MQTT broker", f"{host}:{port} TLS {t.version()}")
    except Exception as e:  # noqa: BLE001
        say("FAIL", "MQTT broker", f"{host}:{port}: {e} (certificates from the same gen_certs.sh run as the server?)")

    # ------------------------------------------------------------ podman
    if not shutil.which("podman"):
        say("FAIL", "podman", "not installed")
    else:
        rc, out = sh(["podman", "info", "--format", "json"])
        try:
            info = json.loads(out)
            host_i, store = info.get("host", {}), info.get("store", {})
            drv = store.get("graphDriverName")
            say("OK" if drv == "overlay" else "WARN", "podman storage driver", f"{drv} (vfs makes image loading / container start-up much slower)")
            say("OK", "podman", f"{info.get('version', {}).get('Version')} rootless={host_i.get('security', {}).get('rootless')} "
                f"cgroup={host_i.get('cgroupVersion')} runtime={(host_i.get('ociRuntime') or {}).get('name')}")
            free = shutil.disk_usage(store.get("graphRoot", "/")).free / 2**30
            say("OK" if free > 10 else "WARN", "free space (podman storage)", f"{free:.1f} GiB")
        except Exception:  # noqa: BLE001
            say("FAIL", "podman info", out.strip()[:200])

    # ------------------------------------------------------------ trivy (offline DB)
    if not shutil.which("trivy"):
        say("FAIL", "trivy", "not installed")
    else:
        rc, out = sh(["trivy", "version", "--format", "json"])
        try:
            v = json.loads(out)
            db = v.get("VulnerabilityDB") or {}
            jdb = v.get("JavaDB") or {}
            say("OK" if db else "FAIL", "trivy vulnerability DB", f"UpdatedAt {db.get('UpdatedAt')}" if db else "missing -> scripts/vehicle_setup.sh --trivy-db")
            say("OK" if jdb else "WARN", "trivy Java DB", f"UpdatedAt {jdb.get('UpdatedAt')}" if jdb else "missing -> scripts/vehicle_setup.sh --trivy-db")
            say("OK", "trivy", v.get("Version", ""))
        except Exception:  # noqa: BLE001
            say("WARN", "trivy version", out.strip()[:200])
    extra = os.environ.get("TRIVY_EXTRA_ARGS")
    say("OK" if extra is None or "--skip-db-update" in extra else "WARN", "trivy offline",
        "default offline flags" if extra is None else f"TRIVY_EXTRA_ARGS='{extra}'")

    # ------------------------------------------------------------ prepared states, dynamic policy, downloads
    states = settings.env_path("MUCA_STATES_DIR", REPO / "experiments" / "r5" / "states")
    miss = [s for s in ("S_v0", "S_v1", "S_v2") if not (states / s).exists()]
    say("WARN" if miss else "OK", "initial states", f"missing {miss} -> experiments/r5/prepare.py --fresh" if miss else "S_v0, S_v1, S_v2")
    pol = json.loads((ECU / "dynamic" / "policy.json").read_text())
    ready = pol.get("ready") or {}
    say("OK" if (ready.get("process") or ready.get("log_pattern")) else "WARN", "dynamic policy calibration",
        "ready condition set" if (ready.get("process") or ready.get("log_pattern")) else
        "'ready' not set: run Primary_ECU/tools/dynamic_only.py --calibrate with the benign image (docs/r5/RPI_PROCEDURE.md)")
    dl = settings.env_path("MUCA_DOWNLOAD_DIR", ECU / "downloads")
    dl.mkdir(parents=True, exist_ok=True)
    free = shutil.disk_usage(dl).free / 2**30
    say("OK" if free > 10 else "WARN", "free space (downloads)", f"{free:.1f} GiB")
    print(f"== {res['OK']} OK, {res['WARN']} WARN, {res['FAIL']} FAIL")
    sys.exit(1 if res["FAIL"] else 0)


if __name__ == "__main__":
    main()
