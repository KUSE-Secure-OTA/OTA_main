#!/usr/bin/env python3
"""R5 experiment runner: config YAML -> N runs per (artifact, mode) -> one JSONL line per run.

  .venv/bin/python experiments/r5/run_experiment.py experiments/r5/configs/regression_check.yaml

Per run: restore the initial vehicle state (checksum recorded), reset container storage,
select the release (or replay bundle) on the server, run one Primary ECU update cycle with the
requested mode/stages, then store decision, reason code, per-stage timings and the metrics rows
(time / CPU / RSS, logged at stage completion as before) in results/raw/<name>_<ts>.jsonl.
Raw stdout of every run is kept in results/raw/<name>_<ts>/.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import socket
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import yaml

from harness import (MANIFEST, MODES, REPO, Server, ecu_run, env_fingerprint, podman_reset, read_metrics, scan_cache_reset,
                     settings, state)

RESULTS = Path(__file__).resolve().parent / "results"


def expected_for(artifact: str, mode: str) -> str:
    exp = MANIFEST["artifacts"][artifact]["expected"]
    if mode in exp:
        return exp[mode]
    if "muca" in mode:
        return exp["muca"]
    return exp["stateful" if mode.startswith("stateful") else "stateless"]


def matches(expected: str, res: dict) -> bool:
    dec = res.get("final_decision")
    if ":" in expected:
        e_dec, e_reason = expected.split(":", 1)
        codes = {res.get("reason_code")}
        st = (res.get("info") or {}).get("static") or {}
        codes |= set(st.get("reason_codes") or [])
        for f in ((res.get("info") or {}).get("dynamic") or {}).get("findings") or []:
            if isinstance(f, dict):
                codes.add(f.get("reason"))
        return dec == e_dec and e_reason in codes
    return dec == expected


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("config")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    cfg_text = Path(a.config).read_text()
    run_config(yaml.safe_load(cfg_text), cfg_text, a.dry_run)


def run_config(cfg: dict, cfg_text: str, dry_run: bool = False) -> Path:
    """Run every (artifact, mode, run) of a config; returns the JSONL path. cfg_text is hashed and stored."""
    cfg_hash = hashlib.sha256(cfg_text.encode()).hexdigest()[:12]
    # extra artifacts defined in the config (e.g. A4 size variants: state prepared with prepare.py --extra-state)
    for k, v in (cfg.get("artifacts_extra") or {}).items():
        MANIFEST["artifacts"][k] = v
    modes = cfg["modes"] if isinstance(cfg.get("modes"), list) else [cfg["mode"]]
    runs = int(cfg.get("runs", 10))
    stages = cfg.get("stages", ["metadata", "transfer", "static", "dynamic", "install"])
    timeout = float(cfg.get("run_timeout_sec", 3600))
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    raw_dir = RESULTS / "raw" / f"{cfg['name']}_{ts}"
    out = RESULTS / "raw" / f"{cfg['name']}_{ts}.jsonl"
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / "config.yaml").write_text(cfg_text)
    srv = Server()
    env_fp = env_fingerprint()
    extra_env = {k: str(v) for k, v in (cfg.get("env") or {}).items()}
    extra_env.setdefault("MUCA_TRANSFER", cfg.get("transfer", "dedup"))
    extra_env.setdefault("MUCA_ISOLATION_PROFILE", cfg.get("isolation_profile", "current"))

    plan = [(art, mode, i) for art in cfg["artifacts"] for mode in modes for i in range(runs)]
    if cfg.get("order", "grouped") == "interleaved":
        plan.sort(key=lambda x: (x[2], x[0], x[1]))
    print(f"[run] {cfg['name']}: {len(plan)} runs -> {out}")
    if dry_run:
        for p in plan:
            print("  ", p)
        return out

    for n, (art, mode, i) in enumerate(plan, 1):
        spec = MANIFEST["artifacts"][art]
        run_id = uuid.uuid4().hex[:12]
        restore = json.loads(state("restore", spec["state"]))
        podman_reset(cfg.get("container_reset", "candidates"))
        if cfg.get("scan_cache_reset", True) and "static" in stages:
            scan_cache_reset()
        srv.replay(None)
        if "replay" in spec:
            srv.activate("ivi_2.0.0")
            srv.replay(spec["replay"])
        else:
            srv.activate(spec["activate"], bool(spec.get("rollback_authorized")))
        metrics_file = raw_dir / f"{run_id}.tsv"
        env = dict(extra_env)
        env.update({"MUCA_RUN_ID": run_id, "MUCA_ARTIFACT": art, "MUCA_RUN_INDEX": str(i),
                    "MUCA_CONFIG_HASH": cfg_hash, "OTA_METRICS_FILE": str(metrics_file),
                    "SYSTEM_NAME": mode, "TEST_CASE": art})
        t0 = time.perf_counter()
        rc = ecu_run(mode, stages, env, raw_dir / f"{run_id}.json", raw_dir / f"{run_id}.log", timeout,
                     cfg.get("extra_args"))
        res = json.loads((raw_dir / f"{run_id}.json").read_text()) if (raw_dir / f"{run_id}.json").exists() else {}
        if "replay" in spec:
            srv.replay(None)
        exp = expected_for(art, mode)
        rec = {
            "run_id": run_id, "timestamp": datetime.now(timezone.utc).isoformat(), "config": cfg["name"],
            "config_hash": cfg_hash, "env_fingerprint": env_fp, "host": socket.gethostname(),
            "device_id": settings.env_str("MUCA_DEVICE_ID", socket.gethostname()), "artifact": art, "mode": mode, "run_index": i,
            "isolation_profile": extra_env["MUCA_ISOLATION_PROFILE"], "transfer": extra_env["MUCA_TRANSFER"],
            "chunk_workers": res.get("chunk_workers"), "image_flow": res.get("image_flow"),
            "stages": stages, "exit_code": rc, "wall_sec": round(time.perf_counter() - t0, 3),
            "initial_state": spec["state"], "state_checksum": restore.get("checksum"),
            "state_checksum_ok": restore.get("matches_snapshot"),
            "expected": exp, "match": matches(exp, res), "result": res, "metrics": read_metrics(metrics_file),
        }
        with open(out, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        print(f"[run {n}/{len(plan)}] {art:22s} {mode:15s} #{i}: {res.get('final_decision')} "
              f"{res.get('decided_stage')}:{res.get('reason_code')} expected={exp} match={rec['match']} ({rec['wall_sec']} s)")
    print(f"[run] done -> {out}")
    return out


if __name__ == "__main__":
    main()
