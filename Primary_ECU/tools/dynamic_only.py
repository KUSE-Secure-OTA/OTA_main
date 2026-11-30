#!/usr/bin/env python3
"""Run only the bounded runtime verification on an existing image archive (A3, spec 4-1/4-3/4-4).

  # A3-4: decision/time per isolation profile, residue check after each run
  .venv/bin/python Primary_ECU/tools/dynamic_only.py artifacts/out/ivi_2.0.0.tar --profile hardened --runs 10 \
      --jsonl experiments/r5/results/raw/a3_benign_hardened.jsonl
  # A3-3: timeout basis from the benign image (writes the recommendation, does not edit policy.json)
  .venv/bin/python Primary_ECU/tools/dynamic_only.py artifacts/out/ivi_2.0.0.tar --runs 10 --calibrate calib.json
  # A3-1: effective isolation settings (podman inspect of the verification container + podman info)
  .venv/bin/python Primary_ECU/tools/dynamic_only.py artifacts/out/ivi_2.0.0.tar --runs 1 --report-md docs/r5/a3_isolation_current.md

The archive may be an oci-archive / docker-archive (artifacts/out/*.tar) or the canonical
target tar served by the Image repository (Image_Repo/image_storage/<stem>.tar).
"""
from __future__ import annotations

import argparse
import json
import math
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ecu import vconfig  # noqa: E402,F401
from ecu.dynamic import POLICY_DEFAULT, PodmanDynamicVerifier  # noqa: E402


def _residue():
    def q(cmd):
        return subprocess.run(cmd, capture_output=True, text=True).stdout.split()
    return {"containers": q(["podman", "ps", "-a", "--format", "{{.Names}}"]),
            "volumes": q(["podman", "volume", "ls", "-q"])}


def _podman_info():
    r = subprocess.run(["podman", "info", "--format", "json"], capture_output=True, text=True)
    try:
        d = json.loads(r.stdout)
    except Exception:  # noqa: BLE001
        return {"error": r.stderr.strip()[:300]}
    host = d.get("host") or {}
    sec = host.get("security") or {}
    return {"rootless": sec.get("rootless"), "cgroupVersion": host.get("cgroupVersion"),
            "cgroupManager": host.get("cgroupManager"), "ociRuntime": (host.get("ociRuntime") or {}).get("name"),
            "ociRuntimeVersion": (host.get("ociRuntime") or {}).get("version"),
            "seccompEnabled": sec.get("seccompEnabled"), "seccompProfilePath": sec.get("seccompProfilePath"),
            "apparmorEnabled": sec.get("apparmorEnabled"), "selinuxEnabled": sec.get("selinuxEnabled"),
            "kernel": host.get("kernel"), "graphDriver": (d.get("store") or {}).get("graphDriverName"),
            "podman": (d.get("version") or {}).get("Version")}


def _isolation_table(eff, info, pol, args, total_timeout):
    """Rows (item, applied value, purpose) from the *observed* settings; 'not applied' when absent."""
    so = " ".join(eff.get("SecurityOpt") or [])
    caps = eff.get("EffectiveCaps")
    def na(v, unit=""):
        return f"{v}{unit}" if v not in (None, 0, "", [], {}) else "not applied"
    seccomp = ("custom: " + so) if "seccomp" in so else (
        f"runtime default ({info.get('seccompProfilePath') or 'built-in'})" if info.get("seccompEnabled") else "not applied")
    return [
        ("Rootless runtime", str(info.get("rootless")), "container root is not host root"),
        ("Network", eff.get("NetworkMode") or "default", "no external communication during verification (none) / runtime default"),
        ("Read-only root filesystem", str(eff.get("ReadonlyRootfs")), "write attempts to restricted paths fail and are observable"),
        ("Capabilities", f"{len(eff.get('CapDrop') or [])} dropped, effective: "
                         + (", ".join(c.replace('CAP_', '') for c in caps) if caps else "none"),
         "remove privileged kernel operations"),
        ("no-new-privileges", "applied" if "no-new-privileges" in so else "not applied", "block privilege escalation via setuid binaries"),
        ("Seccomp", seccomp, "restrict system calls"),
        ("PIDs limit", na(eff.get("PidsLimit")), "bound process creation (fork bombs)"),
        ("Memory limit", na(eff.get("Memory"), " B"), "bound memory use of the candidate"),
        ("CPU limit", na((eff.get("NanoCpus") or 0) / 1e9 if eff.get("NanoCpus") else 0, " CPUs"), "bound CPU use of the candidate"),
        ("Ephemeral instance", "removed after verification (podman rm -f -v)", "no state carried into the host or the next run"),
        ("Headless execution", ", ".join(f"{k}={v}" for k, v in (pol.get("env") or {}).items()), "GUI application runs without a display"),
        ("Startup / probe timeout", f"{pol.get('startup_timeout_sec')} s / {pol.get('probe_timeout_sec')} s",
         "bounded verification; exceeding -> RUNTIME_TIMEOUT (FAIL)"),
        ("Observation window", f"{pol.get('observe_sec')} s (snapshots every {pol.get('snapshot_interval_sec')} s)",
         "process snapshots before/after the verification scenario"),
        ("Overall dynamic-stage budget", f"{total_timeout:.0f} s", "upper bound of the whole stage"),
    ]


def _ceil_s(ms: float, factor: float, floor: float) -> int:
    return int(max(floor, math.ceil(ms * factor / 1000.0)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("archive")
    ap.add_argument("--name", help="image name for tagging (default: archive stem)")
    ap.add_argument("--profile", default="current")
    ap.add_argument("--policy", default=str(POLICY_DEFAULT))
    ap.add_argument("--runs", type=int, default=1)
    ap.add_argument("--timeout", type=float, default=2400)
    ap.add_argument("--jsonl")
    ap.add_argument("--calibrate", metavar="OUT_JSON", help="write timeout recommendation (factor x max) from these runs")
    ap.add_argument("--factor", type=float, default=2.0, help="timeout = factor x observed max (spec 4-3)")
    ap.add_argument("--report-md", metavar="OUT_MD", help="write the effective isolation settings table (A3-1)")
    a = ap.parse_args()
    name = a.name or Path(a.archive).name.split(".tar")[0]
    v = PodmanDynamicVerifier(a.profile, Path(a.policy), timeout_sec=a.timeout)
    results = []
    for i in range(a.runs):
        t0 = time.perf_counter()
        r = v.run(str(Path(a.archive).resolve()), name, Path(f"/tmp/muca_dynamic_{name}_{i}.txt"))
        r["total_ms"] = (time.perf_counter() - t0) * 1000
        r["host_residue"] = _residue()
        r.update(run_index=i, archive=a.archive, profile=a.profile,
                 timestamp=datetime.now(timezone.utc).isoformat())
        results.append(r)
        print(json.dumps({k: r.get(k) for k in ("run_index", "decision", "reason", "timings", "total_ms", "host_residue")}))
        if a.jsonl:
            Path(a.jsonl).parent.mkdir(parents=True, exist_ok=True)
            with open(a.jsonl, "a") as f:
                f.write(json.dumps(r) + "\n")

    if a.calibrate:
        ok = [r for r in results if r["decision"] == "PASS"]
        if not ok:
            raise SystemExit("[calibrate] no PASS run: fix allowed_processes / ready first (see the reports in /tmp)")
        mx = {k: max(r["timings"].get(k, 0.0) for r in ok)
              for k in ("container_startup_ms", "scenario_ms", "runtime_verification_ms")}
        total_max = max(r["total_ms"] for r in ok)
        rec = {
            "archive": a.archive, "profile": a.profile, "runs": len(results), "pass_runs": len(ok),
            "observed_max_ms": mx, "observed_total_max_ms": total_max, "factor": a.factor,
            "recommendation": {
                "startup_timeout_sec": _ceil_s(mx["container_startup_ms"], a.factor, 30),
                "probe_timeout_sec": _ceil_s(mx["scenario_ms"], a.factor, 10),
                "MUCA_DYNAMIC_TIMEOUT_SEC": _ceil_s(total_max, a.factor, 60),
            },
            "formula": f"timeout = ceil({a.factor} x observed maximum over the PASS runs), with floors 30/10/60 s",
            "processes_seen": sorted({p for r in ok for p in r.get("processes") or []}),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        Path(a.calibrate).write_text(json.dumps(rec, indent=2) + "\n")
        print(f"[calibrate] -> {a.calibrate}: {rec['recommendation']}")

    if a.report_md:
        eff = next((r.get("isolation_effective") for r in results if r.get("isolation_effective")), {})
        info = _podman_info()
        prof = v.policy["profiles"][a.profile]
        md = [f"# A3-1 effective isolation settings ({a.profile})", "",
              f"- generated: {datetime.now(timezone.utc).isoformat()} by Primary_ECU/tools/dynamic_only.py",
              f"- archive: `{a.archive}`", f"- profile args (policy.json): `{' '.join(prof['args'])}`",
              f"- full run args: `podman run -d --name muca-dyn-<id> {' '.join(v._base_args())} <image>:under-test`", "",
              "## Runtime isolation configuration (observed values; draft of the manuscript table)", "",
              "| Item | Value | Purpose |", "|---|---|---|"]
        md += [f"| {a} | {b} | {c} |" for a, b, c in _isolation_table(eff, info, v.policy, a, a.timeout)]
        md += ["", "## podman inspect of the verification container (HostConfig)", "", "| key | value |", "|---|---|"]
        md += [f"| {k} | `{json.dumps(val, ensure_ascii=False)}` |" for k, val in eff.items()]
        md += ["", "## podman info", "", "| key | value |", "|---|---|"]
        md += [f"| {k} | `{json.dumps(val, ensure_ascii=False)}` |" for k, val in info.items()]
        md += ["", "## residue after each run", ""]
        md += [f"- run {r['run_index']}: verifier={r.get('residue')} host={r['host_residue']}" for r in results]
        Path(a.report_md).parent.mkdir(parents=True, exist_ok=True)
        Path(a.report_md).write_text("\n".join(md) + "\n")
        print(f"[report] -> {a.report_md}")


if __name__ == "__main__":
    main()
