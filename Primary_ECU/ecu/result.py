"""Structured per-run result (one JSON object; the harness appends it to JSONL).

Decisions: PASS, PASS(WARN), FAIL, SKIPPED, ERROR, NO_UPDATE.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

EXIT_CODES = {"PASS": 0, "PASS(WARN)": 0, "NO_UPDATE": 4, "FAIL": 3, "ERROR": 5}


class StageFailure(Exception):
    """Raised to stop the pipeline with a policy decision."""

    def __init__(self, stage: str, reason: str, detail: str = "", decision: str = "FAIL"):
        super().__init__(f"{stage}: {reason} {detail}")
        self.stage, self.reason, self.detail, self.decision = stage, reason, detail, decision


def _git_commit(repo: Path) -> str:
    try:
        return subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True,
                              timeout=5).stdout.strip()
    except Exception:
        return ""


class RunResult:
    def __init__(self, cfg, repo_root: Path):
        self.data: Dict[str, Any] = {
            "run_id": os.environ.get("MUCA_RUN_ID") or uuid.uuid4().hex[:12],
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "git_commit": _git_commit(repo_root),
            "artifact": os.environ.get("MUCA_ARTIFACT", os.environ.get("TEST_CASE", "")),
            "run_index": os.environ.get("MUCA_RUN_INDEX", ""),
            "config_hash": os.environ.get("MUCA_CONFIG_HASH", ""),
            "device_id": os.environ.get("MUCA_DEVICE_ID", ""),
            "mode": cfg.mode_label,
            "baseline_mode": cfg.baseline_mode,
            "muca": cfg.muca,
            "isolation_profile": cfg.isolation_profile,
            "transfer": cfg.transfer,
            "chunk_workers": cfg.chunk_workers,
            "image_flow": cfg.image_flow,
            "stages_requested": cfg.stages,
            "stages": [],
            "timings_ms": {},
            "info": {},
            "final_decision": None,
            "decided_stage": None,
            "reason_code": None,
        }
        self._t0 = time.perf_counter()

    def stage(self, stage: str, decision: str, reason: str = "", detail: Any = "", elapsed_ms: Optional[float] = None):
        self.data["stages"].append({"stage": stage, "decision": decision, "reason": reason,
                                    "detail": detail, "elapsed_ms": elapsed_ms})

    @contextmanager
    def timed(self, name: str):
        t0 = time.perf_counter()
        try:
            yield
        finally:
            self.data["timings_ms"][name] = round((time.perf_counter() - t0) * 1000.0, 3)

    def info(self, **kw):
        self.data["info"].update(kw)

    def finish(self, decision: str, stage: Optional[str] = None, reason: Optional[str] = None):
        self.data["final_decision"] = decision
        self.data["decided_stage"] = stage
        self.data["reason_code"] = reason
        self.data["total_ms"] = round((time.perf_counter() - self._t0) * 1000.0, 3)

    def exit_code(self) -> int:
        return EXIT_CODES.get(self.data["final_decision"] or "ERROR", 5)

    def write(self, path: str) -> None:
        if not path:
            return
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.data, indent=2, ensure_ascii=False), encoding="utf-8")

    def summary(self) -> str:
        d = self.data
        return f"[RESULT] {d['mode']} artifact={d['artifact']} decision={d['final_decision']} stage={d['decided_stage']} reason={d['reason_code']}"
