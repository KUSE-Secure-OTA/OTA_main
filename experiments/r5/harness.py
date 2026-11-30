"""Shared helpers for the R5 experiment harness (runs on the vehicle / Raspberry Pi)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests
import urllib3

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from muca_common import bootstrap, settings  # noqa: E402

bootstrap.init()
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

PY = sys.executable
ECU_DIR = REPO / "Primary_ECU"
MANIFEST = json.loads((REPO / "artifacts" / "manifest.json").read_text())

MODES = {
    "stateless": {"baseline_mode": "stateless", "muca": False},
    "stateful": {"baseline_mode": "stateful", "muca": False},
    "stateless+muca": {"baseline_mode": "stateless", "muca": True},
    "stateful+muca": {"baseline_mode": "stateful", "muca": True},
}


class Server:
    """Client for the Image repository admin API."""

    def __init__(self, url: Optional[str] = None, token: Optional[str] = None):
        self.url = (url or settings.public_repo_url()).rstrip("/")
        self.h = {"X-MUCA-Token": token or settings.env_str("MUCA_ADMIN_TOKEN", "")}

    def _post(self, path, body):
        r = requests.post(f"{self.url}{path}", json=body, headers=self.h, verify=False, timeout=600)
        r.raise_for_status()
        return r.json()

    def status(self):
        r = requests.get(f"{self.url}/admin/status", headers=self.h, verify=False, timeout=30)
        r.raise_for_status()
        return r.json()

    def activate(self, stem, rollback_authorized=False):
        return self._post("/admin/activate", {"stem": stem, "rollback_authorized": rollback_authorized})

    def capture(self, name):
        return self._post("/admin/capture", {"name": name})

    def replay(self, name):
        return self._post("/admin/replay", {"name": name})


def state(*args) -> str:
    r = subprocess.run([PY, str(ECU_DIR / "tools" / "state_tool.py"), *args], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"state_tool {' '.join(args)} failed:\n{r.stdout}\n{r.stderr}")
    return r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ""


def ecu_run(mode: str, stages: List[str], env_extra: Dict[str, str], result_file: Path, log_file: Path,
            timeout: float, extra_args: Optional[List[str]] = None) -> int:
    m = MODES[mode]
    args = [PY, "Prime_ECU.py", "--baseline-mode", m["baseline_mode"], "--muca" if m["muca"] else "--no-muca",
            "--stages", ",".join(stages), "--result-file", str(result_file)] + (extra_args or [])
    env = os.environ.copy()
    env.update(env_extra)
    log_file.parent.mkdir(parents=True, exist_ok=True)
    with open(log_file, "w") as lf:
        try:
            return subprocess.run(args, cwd=ECU_DIR, env=env, stdout=lf, stderr=subprocess.STDOUT, timeout=timeout).returncode
        except subprocess.TimeoutExpired:
            return 124


def podman_reset(policy: str) -> None:
    """Container-storage reset before a run: 'candidates' removes MUCA/ivi images, 'none' keeps all."""
    if policy == "none":
        return
    subprocess.run("podman ps -a --format '{{.Names}}' | grep '^muca-dyn-' | xargs -r podman rm -f",
                   shell=True, capture_output=True)
    subprocess.run("podman images --format '{{.Repository}}:{{.Tag}}' | "
                   "grep -E '^localhost/(ivi|muca-candidate)|:under-test$' | xargs -r podman rmi -f",
                   shell=True, capture_output=True)
    subprocess.run(["podman", "image", "prune", "-f"], capture_output=True)


def scan_cache_reset() -> None:
    """Clear Trivy's scan (layer-analysis) cache so every run analyses the image from scratch;
    the vulnerability DB is kept. Within one run the four Trivy calls still share the cache."""
    r = subprocess.run(["trivy", "clean", "--scan-cache"], capture_output=True)
    if r.returncode != 0:  # older Trivy
        subprocess.run(["trivy", "image", "--clear-cache"], capture_output=True)


def read_metrics(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines:
        return []
    hdr = lines[0].split("\t")
    return [dict(zip(hdr, l.split("\t"))) for l in lines[1:] if l.strip()]


def env_fingerprint() -> str:
    f = Path(os.environ.get("MUCA_ENV_FILE") or REPO / "config" / "muca.env")
    h = hashlib.sha256(f.read_bytes() if f.exists() else b"")
    for name in ("trivy", "podman"):
        try:
            h.update(subprocess.run([name, "--version"], capture_output=True, text=True, timeout=20).stdout.encode())
        except Exception:
            pass
    return h.hexdigest()[:16]


def wait(sec: float) -> None:
    time.sleep(sec)
