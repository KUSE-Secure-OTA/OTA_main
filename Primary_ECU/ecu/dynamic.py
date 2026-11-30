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
RUNTIME_RESTRICTED_WRITE, RUNTIME_NOT_OBSERVABLE, RUNTIME_TIMEOUT, RUNTIME_ERROR.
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


def _restricted_changes(changed: List[str], restricted: tuple, ignore: List[str]) -> List[str]:
    """Changed paths under restricted prefixes, minus runtime-managed files (bind-mounted by the
    runtime even with --read-only, e.g. /etc/hosts) and directory entries that are only reported
    because something below them changed."""
    ign = set(ignore)
    real = [p for p in changed if p not in ign]
    out = []
    for p in real:
        if not p.startswith(restricted):
            continue
        pre = p.rstrip("/") + "/"
        below = [q for q in changed if q != p and q.startswith(pre)]
        if below:
            continue  # directory entry: its changed children are reported (and judged) themselves
        if any(i.startswith(pre) for i in ign):
            continue  # directory reported as changed only because the runtime bind-mounts files into it
        out.append(p)
    return out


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
        args = list(self.policy.get("common_args") or []) + list(self.policy["profiles"][self.profile]["args"])
        for k, v in (self.policy.get("env") or {}).items():
            args += ["-e", f"{k}={v}"]
        args += ["-v", f"{self.inputs}:/muca-in:ro"]
        return args

    def run(self, archive: str, image_name: str, report_path: Path, keep_image: bool = False) -> Dict[str, Any]:
        """One bounded runtime verification in a single ephemeral container execution.

        Timings (Fig. 7): image_loading_ms, container_startup_ms (until the policy ``ready``
        condition holds), runtime_verification_ms (probes + process snapshots + write check);
        inside runtime verification: scenario_ms (probes, A3-3 timeout basis) and
        observation_ms. teardown_ms is reported separately (residual overhead).
        keep_image: on PASS keep the loaded candidate (tag ``localhost/<name>:under-test``, returned as
        ``kept_ref``) so that installation only re-tags it instead of loading the archive again.
        """
        pol = self.policy
        deadline = time.monotonic() + self.timeout
        timings: Dict[str, float] = {}
        findings: List[Dict[str, Any]] = []
        name = f"muca-dyn-{uuid.uuid4().hex[:8]}"
        test_ref = f"localhost/{image_name.lower()}:under-test"
        loaded_ref = None
        started = False
        lines: List[str] = []
        extra: Dict[str, Any] = {}
        result: Dict[str, Any] = {"decision": "ERROR", "reason": "RUNTIME_ERROR"}
        try:
            # (i) image loading
            t0 = time.perf_counter()
            loaded_ref = podman_load(archive, self._left(deadline))
            _run(["podman", "tag", loaded_ref, test_ref], 60, check=True)
            timings["image_loading_ms"] = (time.perf_counter() - t0) * 1000

            # (ii) container startup: created -> running -> optional readiness condition
            t0 = time.perf_counter()
            r = _run(["podman", "run", "-d", "--name", name] + self._base_args() + [test_ref], self._left(deadline))
            if r.returncode != 0:
                raise RuntimeError(f"podman run failed: {r.stderr.strip()}")
            started = True
            limit = min(float(pol.get("startup_timeout_sec", 600)), self._left(deadline))
            ready = self._wait_ready(name, pol.get("ready") or {}, time.monotonic() + limit)
            timings["container_startup_ms"] = (time.perf_counter() - t0) * 1000
            lines.append(f"[INFO] container startup: {ready}")
            if ready["state"] == "timeout":
                raise DynamicTimeout(f"readiness condition not met within {limit:.0f} s")

            # (iii) runtime verification (single container execution, manuscript V-C3)
            t0 = time.perf_counter()
            procs: set = set()
            observable = self._running(name)
            if observable:
                procs |= self._snapshot_processes(name)

            ts = time.perf_counter()
            probe_runs = []
            for probe in pol.get("probes") or []:
                code, out, how = self._probe(name, test_ref, probe["command"], deadline,
                                             float(pol.get("probe_timeout_sec", 120)))
                probe_runs.append({"name": probe["name"], "exit": code, "via": how})
                exp = probe.get("expect_exit", 0)
                if code == 124 and how == "timeout":
                    raise DynamicTimeout(f"probe {probe['name']} exceeded probe_timeout_sec")
                if code in (126, 127) or "executable file not found" in out or "no such file" in out.lower():
                    findings.append({"reason": "RUNTIME_PROBE_MISSING", "detail": probe["name"]})
                    lines.append(f"[FAIL] verification probe {probe['name']}: probe not invocable ({out.strip()[:200]})")
                elif code != exp:
                    findings.append({"reason": "RUNTIME_OUTCOME_MISMATCH",
                                     "detail": {"probe": probe["name"], "exit": code, "expected": exp}})
                    lines.append(f"[FAIL] verification probe {probe['name']}: exit {code}, expected {exp}")
                else:
                    lines.append(f"[PASS] verification probe {probe['name']}: exit {code}")
            timings["scenario_ms"] = (time.perf_counter() - ts) * 1000
            extra["probes"] = probe_runs

            to = time.perf_counter()
            observe_until = time.monotonic() + float(pol.get("observe_sec", 0))
            while True:
                if self._running(name):
                    observable = True
                    procs |= self._snapshot_processes(name)
                if time.monotonic() >= min(observe_until, deadline):
                    break
                time.sleep(float(pol.get("snapshot_interval_sec", 1)))
            timings["observation_ms"] = (time.perf_counter() - to) * 1000

            if not observable:
                st = _run(["podman", "inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", name], 30).stdout.strip()
                extra["container_state"] = st
                lines.append(f"[{'FAIL' if pol.get('require_running', True) else 'WARN'}] container not running "
                             f"during verification ({st}); process snapshot not observable")
                if pol.get("require_running", True):
                    findings.append({"reason": "RUNTIME_NOT_OBSERVABLE", "detail": st})

            allowed = set(pol.get("allowed_processes") or [])
            unexpected = sorted(p for p in procs if p and p not in allowed)
            extra["processes"] = sorted(procs)
            if unexpected:
                findings.append({"reason": "RUNTIME_UNEXPECTED_PROC", "detail": unexpected})
                lines.append(f"[FAIL] unexpected process(es): {', '.join(unexpected)}")
            else:
                lines.append(f"[PASS] process snapshot: {sorted(procs)}")

            logs = _run(["podman", "logs", name], 60)
            log_txt = (logs.stdout or "") + (logs.stderr or "")
            hits = [p for p in pol.get("write_error_patterns", []) if p in log_txt]
            restricted = tuple(pol.get("restricted_paths") or [])
            diff = _run(["podman", "diff", name], 60).stdout.splitlines()
            changed = [l.split(None, 1)[1] for l in diff if len(l.split(None, 1)) == 2]
            bad = _restricted_changes(changed, restricted, pol.get("diff_ignore") or [])
            extra["diff"] = changed[:50]
            if hits or bad:
                findings.append({"reason": "RUNTIME_RESTRICTED_WRITE", "detail": {"log_patterns": hits, "changed": bad[:20]}})
                lines.append(f"[FAIL] sensitive write attempt: patterns={hits} changed={bad[:5]}")
            else:
                lines.append("[PASS] sensitive write: none observed")
            timings["runtime_verification_ms"] = (time.perf_counter() - t0) * 1000

            # effective isolation settings of this very container (A3-1), outside the timed sections
            extra["isolation_effective"] = self.inspect_isolation(name)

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
                _run(["podman", "rm", "-f", "-v", "-t", "0", name], 120)
            keep = keep_image and result.get("decision") == "PASS"
            if keep:
                if loaded_ref and loaded_ref != test_ref:
                    _run(["podman", "untag", loaded_ref, loaded_ref], 60)
                extra["kept_ref"] = test_ref
            else:
                for ref in {test_ref, loaded_ref} - {None}:
                    _run(["podman", "rmi", "-f", ref], 120)
            timings["teardown_ms"] = (time.perf_counter() - t0) * 1000
            extra["residue"] = {
                "containers": _run(["podman", "ps", "-a", "--filter", f"name={name}", "--format", "{{.Names}}"], 60).stdout.split(),
                "images": [] if keep else _run(["podman", "images", "-q", "--filter", f"reference={test_ref}"], 60).stdout.split(),
            }
            lines.append(f"[INFO] residue: {extra['residue']}")
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        result.update({"findings": findings, "timings": timings, "profile": self.profile,
                       "run_args": self._base_args(), "report": str(report_path)}, **extra)
        return result

    def _wait_ready(self, name: str, ready: Dict[str, Any], until: float) -> Dict[str, Any]:
        """running state, then (optional) a process name and/or a log pattern from the policy."""
        want_proc, want_log = ready.get("process"), ready.get("log_pattern")
        state = ""
        while time.monotonic() < until:
            state = _run(["podman", "inspect", "-f", "{{.State.Status}}", name], 30).stdout.strip()
            if state in ("exited", "stopped"):
                return {"state": state, "ready": False}
            if state == "running":
                ok = True
                if want_proc:
                    ok &= want_proc in self._snapshot_processes(name)
                if want_log and ok:
                    lg = _run(["podman", "logs", name], 30)
                    ok &= want_log in (lg.stdout or "") + (lg.stderr or "")
                if ok:
                    return {"state": "running", "ready": True, "process": want_proc, "log_pattern": want_log}
            time.sleep(0.2)
        return {"state": "timeout", "ready": False, "last": state}

    @staticmethod
    def inspect_isolation(name: str) -> Dict[str, Any]:
        r = _run(["podman", "inspect", "--format", "json", name], 60)
        try:
            d = json.loads(r.stdout)[0]
        except Exception:  # noqa: BLE001
            return {"error": (r.stderr or "").strip()[:300]}
        hc, cfg = d.get("HostConfig") or {}, d.get("Config") or {}
        keys = ["NetworkMode", "ReadonlyRootfs", "CapAdd", "CapDrop", "SecurityOpt", "Memory", "MemorySwap",
                "PidsLimit", "NanoCpus", "CpuQuota", "AutoRemove", "UsernsMode", "IpcMode", "PidMode",
                "Privileged", "Tmpfs", "CgroupnsMode", "CgroupParent"]
        out = {k: hc.get(k) for k in keys}
        out.update(User=cfg.get("User"), EffectiveCaps=d.get("EffectiveCaps"), OCIRuntime=d.get("OCIRuntime"),
                   AppArmorProfile=d.get("AppArmorProfile"), MountLabel=d.get("MountLabel"),
                   Mounts=[{"dst": m.get("Destination"), "type": m.get("Type"), "rw": m.get("RW")} for m in d.get("Mounts") or []])
        return out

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

    def _probe(self, name: str, ref: str, cmd: List[str], deadline: float, probe_timeout: float):
        """Run a verification probe inside the running container (``podman exec``).
        If the container already exited, a second ephemeral run with the same profile is used and
        recorded as via=separate_run (no longer a single container execution)."""
        t = min(probe_timeout, self._left(deadline))
        try:
            if self._running(name):
                r = _run(["podman", "exec", name] + cmd, t)
                via = "exec"
            else:
                r = _run(["podman", "run", "--rm"] + self._base_args() + ["--entrypoint", cmd[0], ref] + cmd[1:], t)
                via = "separate_run"
        except DynamicTimeout:
            return 124, "", "timeout"
        return r.returncode, (r.stdout or "") + (r.stderr or ""), via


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
