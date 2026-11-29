#!/usr/bin/env python3
"""Run only the bounded runtime verification on an existing image archive (A3, spec 4-3/4-4).

  .venv/bin/python Primary_ECU/tools/dynamic_only.py artifacts/out/ivi_2.0.0.tar --profile current --runs 10
  # calibration of the observation window / allow-list with the benign image:
  .venv/bin/python Primary_ECU/tools/dynamic_only.py artifacts/out/ivi_2.0.0.tar --runs 10 --jsonl calib.jsonl

Each run prints the decision, findings and the Fig. 7 sub-step timings and checks residue
(``podman ps -a``, ``podman volume ls``) afterwards.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ecu import vconfig  # noqa: E402,F401
from ecu.dynamic import POLICY_DEFAULT, PodmanDynamicVerifier  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("archive")
    ap.add_argument("--name", help="image name for tagging (default: archive stem)")
    ap.add_argument("--profile", default="current")
    ap.add_argument("--policy", default=str(POLICY_DEFAULT))
    ap.add_argument("--runs", type=int, default=1)
    ap.add_argument("--timeout", type=float, default=2400)
    ap.add_argument("--jsonl")
    a = ap.parse_args()
    name = a.name or Path(a.archive).name.split(".tar")[0]
    v = PodmanDynamicVerifier(a.profile, Path(a.policy), timeout_sec=a.timeout)
    for i in range(a.runs):
        t0 = time.perf_counter()
        r = v.run(str(Path(a.archive).resolve()), name, Path(f"/tmp/muca_dynamic_{name}_{i}.txt"))
        r["total_ms"] = (time.perf_counter() - t0) * 1000
        r["residue"] = {
            "containers": subprocess.run(["podman", "ps", "-a", "--format", "{{.Names}}"], capture_output=True, text=True).stdout.split(),
            "volumes": subprocess.run(["podman", "volume", "ls", "-q"], capture_output=True, text=True).stdout.split(),
        }
        r.update(run_index=i, archive=a.archive, profile=a.profile)
        print(json.dumps({k: r[k] for k in ("run_index", "decision", "reason", "timings", "total_ms", "residue")}))
        if a.jsonl:
            with open(a.jsonl, "a") as f:
                f.write(json.dumps(r) + "\n")


if __name__ == "__main__":
    main()
