"""Bounded runtime verification (manuscript V-C).

Backends
  podman  (default, R5): runs the candidate locally in an ephemeral Podman container
          with a read-only root filesystem, then
            1) verification-consistency probes (expected input -> outcome relation)
            2) process snapshots via ``podman top`` and ``/proc`` inside the container
            3) restricted-path write detection (read-only errors in logs, ``podman diff``)
          Sub-step timings follow Fig. 7: image loading, container startup, runtime
          verification (+ teardown, reported separately).
  spawner (pre-R5): hands the archive to the external k8s spawner/agent
          (github.com/vinggyu/dynamic_testing) and parses its report.txt.

Reason codes: RUNTIME_OUTCOME_MISMATCH, RUNTIME_PROBE_MISSING, RUNTIME_UNEXPECTED_PROC,
RUNTIME_RESTRICTED_WRITE, RUNTIME_TIMEOUT, RUNTIME_ERROR.
"""
from __future__ import annotations

import json
import re
import shutil
import socket
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

POLICY_DEFAULT = Path(__file__).resolve().parents[1] / "dynamic" / "policy.json"
INPUTS_DEFAULT = Path(__file__).resolve().parents[1] / "dynamic" / "inputs"


class DynamicTimeout(Exception):
    pass


def _run(cmd: List[str], timeout: float, check: bool = False) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=max(1.0, timeout), check=check)
    except subprocess.TimeoutExpired as e:
        raise DynamicTimeout(" ".join(cmd[:3])) from e


def podman_load(archive: str, timeout: float = 1800) -> str:
    r = _run(["podman", "load", "--input", archive], timeout, check=True)
    out = (r.stdout or "") + "\n" + (r.stderr or "")
    m = re.search(r"Loaded image(?:\(s\))?:\s*(\S+)", out)
    if not m:
        raise RuntimeError(f"cannot parse podman load output: {out}")
    return m.group(1).split(",")[0].strip()


class PodmanDynamicVerifier:
    def __init__(self, profile: str = "current", policy_path: Path = POLICY_DEFAULT,
                 inputs_dir: Path = INPUTS_DEFAULT, timeout_sec: float = 2400.0):
        self.policy = json.loads(Path(policy_path).read_text(encoding="utf-8"))
        if profile not in self.policy["profiles"]:
            raise ValueError(f"unknown isolation profile {profile}")
        self.profile = profile
        self.inputs = Path(inputs_dir).resolve()
        self.timeout = timeout_sec

    def _left(self, deadline: float) -> float:
        left = deadline - time.monotonic()
        if left <= 0:
            raise DynamicTimeout("dynamic verification budget exhausted")
        return left

    def _base_args(self) -> List[str]:
        args = list(self.policy["profiles"][self.profile]["args"])
        for k, v in (self.policy.get("env") or {}).items():
            args += ["-e", f"{k}={v}"]
        args += ["-v", f"{self.inputs}:/muca-in:ro"]
        return args

    def run(self, archive: str, image_name: str, report_path: Path) -> Dict[str, Any]:
        deadline = time.monotonic() + self.timeout
        timings: Dict[str, float] = {}
        findings: List[Dict[str, Any]] = []
        name = f"muca-dyn-{uuid.uuid4().hex[:8]}"
        test_ref = f"localhost/{image_name.lower()}:under-test"
        loaded_ref = None
        started = False
        lines: List[str] = []
        result: Dict[str, Any] = {"decision": "ERROR", "reason": "RUNTIME_ERROR"}
        try:
            # (i) image loading
            t0 = time.perf_counter()
            loaded_ref = podman_load(archive, self._left(deadline))
            _run(["podman", "tag", loaded_ref, test_ref], 60, check=True)
            timings["image_loading_ms"] = (time.perf_counter() - t0) * 1000

            # (ii) container startup
            t0 = time.perf_counter()
            r = _run(["podman", "run", "-d", "--name", name] + self._base_args() + [test_ref], self._left(deadline))
            if r.returncode != 0:
                raise RuntimeError(f"podman run failed: {r.stderr.strip()}")
            started = True
            limit = min(self.policy.get("startup_timeout_sec", 600), self._left(deadline))
            t_lim = time.monotonic() + limit
            state = ""
            while time.monotonic() < t_lim:
                state = _run(["podman", "inspect", "-f", "{{.State.Status}}", name], 30).stdout.strip()
                if state in ("running", "exited", "stopped"):
                    break
                time.sleep(0.2)
            timings["container_startup_ms"] = (time.perf_counter() - t0) * 1000
            lines.append(f"[INFO] container state after startup: {state}")

            # (iii) runtime verification
            t0 = time.perf_counter()
            procs = set()
            observe_until = time.monotonic() + float(self.policy.get("observe_sec", 20))
            while time.monotonic() < min(observe_until, deadline):
                if self._running(name):
                    procs |= self._snapshot_processes(name)
                time.sleep(float(self.policy.get("snapshot_interval_sec", 2)))
            if self._running(name):
                procs |= self._snapshot_processes(name)

            allowed = set(self.policy.get("allowed_processes") or [])
            unexpected = sorted(p for p in procs if p and p not in allowed)
            if unexpected:
                findings.append({"reason": "RUNTIME_UNEXPECTED_PROC", "detail": unexpected})
                lines.append(f"[FAIL] unexpected process(es): {', '.join(unexpected)}")
            else:
                lines.append(f"[PASS] process snapshot: {sorted(procs)}")

            for probe in self.policy.get("probes") or []:
                code, out = self._probe(name, test_ref, probe["command"], deadline)
                ok = code == probe.get("expect_exit", 0)
                if code == 127 or code == 126 or "executable file not found" in out or "no such file" in out.lower():
                    findings.append({"reason": "RUNTIME_PROBE_MISSING", "detail": probe["name"]})
                    lines.append(f"[FAIL] verification probe {probe['name']}: probe not invocable ({out.strip()[:200]})")
                elif not ok:
                    findings.append({"reason": "RUNTIME_OUTCOME_MISMATCH",
                                     "detail": {"probe": probe["name"], "exit": code, "expected": probe.get("expect_exit", 0)}})
                    lines.append(f"[FAIL] verification probe {probe['name']}: exit {code}, expected {probe.get('expect_exit', 0)}")
                else:
                    lines.append(f"[PASS] verification probe {probe['name']}: exit {code}")

            logs = _run(["podman", "logs", name], 60)
            log_txt = (logs.stdout or "") + (logs.stderr or "")
            hits = [p for p in self.policy.get("write_error_patterns", []) if p in log_txt]
            restricted = tuple(self.policy.get("restricted_paths") or [])
            diff = _run(["podman", "diff", name], 60).stdout.splitlines()
            changed = [l.split(None, 1)[1] for l in diff if len(l.split(None, 1)) == 2]
            bad = [p for p in changed if p.startswith(restricted)]
            if hits or bad:
                findings.append({"reason": "RUNTIME_RESTRICTED_WRITE", "detail": {"log_patterns": hits, "changed": bad[:20]}})
                lines.append(f"[FAIL] sensitive write attempt: patterns={hits} changed={bad[:5]}")
            else:
                lines.append("[PASS] sensitive write: none observed")
            timings["runtime_verification_ms"] = (time.perf_counter() - t0) * 1000

            if findings:
                result = {"decision": "FAIL", "reason": findings[0]["reason"]}
            else:
                result = {"decision": "PASS", "reason": ""}
        except DynamicTimeout as e:
            findings.append({"reason": "RUNTIME_TIMEOUT", "detail": str(e)})
            lines.append(f"[FAIL] timeout: {e}")
            result = {"decision": "FAIL", "reason": "RUNTIME_TIMEOUT"}
        except Exception as e:  # noqa: BLE001
            lines.append(f"[ERROR] {type(e).__name__}: {e}")
            result = {"decision": "ERROR", "reason": "RUNTIME_ERROR", "error": f"{type(e).__name__}: {e}"}
        finally:
            t0 = time.perf_counter()
            if started:
                _run(["podman", "rm", "-f", "-t", "0", name], 120)
            for ref in {test_ref, loaded_ref} - {None}:
                _run(["podman", "rmi", "-f", ref], 120)
            residue = _run(["podman", "ps", "-a", "--filter", f"name={name}", "--format", "{{.Names}}"], 60).stdout.strip()
            timings["teardown_ms"] = (time.perf_counter() - t0) * 1000
            lines.append(f"[INFO] residue containers: {residue or 'none'}")
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        result.update({"findings": findings, "timings": timings, "profile": self.profile,
                       "run_args": self._base_args(), "report": str(report_path)})
        return result

    @staticmethod
    def _running(name: str) -> bool:
        return _run(["podman", "inspect", "-f", "{{.State.Running}}", name], 30).stdout.strip() == "true"

    @staticmethod
    def _snapshot_processes(name: str) -> set:
        procs = set()
        top = _run(["podman", "top", name, "comm"], 30)
        if top.returncode == 0:
            procs |= {l.strip() for l in top.stdout.splitlines()[1:] if l.strip()}
        ex = _run(["podman", "exec", name, "sh", "-c", "cat /proc/[0-9]*/comm 2>/dev/null"], 30)
        if ex.returncode == 0:
            procs |= {l.strip() for l in ex.stdout.splitlines() if l.strip()}
        return procs

    def _probe(self, name: str, ref: str, cmd: List[str], deadline: float):
        if self._running(name):
            r = _run(["podman", "exec", name] + cmd, self._left(deadline))
        else:
            r = _run(["podman", "run", "--rm"] + self._base_args() + ["--entrypoint", cmd[0], ref] + cmd[1:],
                     self._left(deadline))
        return r.returncode, (r.stdout or "") + (r.stderr or "")


def run_spawner(archive: str, image_name: str, host_io_dir: str, spawner_host: str, spawner_port: int,
                timeout_sec: float = 2400.0) -> Dict[str, Any]:
    """Pre-R5 backend (external k8s spawner + agent.sh)."""
    t0 = time.perf_counter()
    host_dir = Path(host_io_dir)
    host_dir.mkdir(parents=True, exist_ok=True)
    for old in host_dir.glob("*.tar"):
        old.unlink(missing_ok=True)
    report = host_dir / "report.txt"
    report.unlink(missing_ok=True)
    shutil.rmtree(host_dir / "artifacts", ignore_errors=True)
    for p in ("podman_load.log", "run_id.txt"):
        (host_dir / p).unlink(missing_ok=True)
    dest = host_dir / f"{image_name}.tar"
    shutil.copyfile(archive, dest)
    test_img = f"localhost/{image_name}:under-test"
    with socket.create_connection((spawner_host, spawner_port), timeout=5) as s:
        s.sendall(f"wake {test_img}\n".encode())
    deadline = time.time() + timeout_sec
    txt = ""
    while time.time() < deadline:
        if report.exists():
            txt = report.read_text(errors="ignore")
            if "verification probe" in txt and "sensitive write" in txt:
                break
        time.sleep(1.0)
    else:
        return {"decision": "FAIL", "reason": "RUNTIME_TIMEOUT", "findings": [], "timings": {"total_ms": (time.perf_counter() - t0) * 1000}}
    fails = [l for l in txt.splitlines() if l.startswith("[FAIL]")]
    reason = ""
    if fails:
        f = fails[0].lower()
        reason = ("RUNTIME_OUTCOME_MISMATCH" if "probe" in f else
                  "RUNTIME_RESTRICTED_WRITE" if "write" in f else
                  "RUNTIME_UNEXPECTED_PROC" if "process" in f else "RUNTIME_POLICY")
    return {"decision": "FAIL" if fails else "PASS", "reason": reason, "findings": fails,
            "timings": {"total_ms": (time.perf_counter() - t0) * 1000}, "report": str(report)}
