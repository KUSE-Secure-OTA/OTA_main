#!/usr/bin/env python3
"""Chunk-transfer benchmark: choose MUCA_CHUNK_WORKERS on the real vehicle network (run on the Pi).

Downloads every chunk of one release's CCM from the Image repository into a temporary directory
(same client code as the Primary ECU: HTTPS keep-alive session, per-chunk SHA-256 check) for each
worker count, and also times the baseline full-image download of the same release.

  .venv/bin/python experiments/r5/bench_transfer.py --stem ivi_2.0.0 --workers 1,4,8,16 --repeat 3
  .venv/bin/python experiments/r5/bench_transfer.py --stem ivi_2.0.0 --url https://192.168.0.6:8443 --jsonl bench.jsonl

The vehicle state is not touched.
"""
from __future__ import annotations

import argparse
import json
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "Primary_ECU"))
from ecu import vconfig  # noqa: E402  (loads config/muca.env)
from ecu.installer import Installer  # noqa: E402
from muca_common import settings  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stem", required=True, help="release, e.g. ivi_2.0.0")
    ap.add_argument("--url", default=None, help="Image repository URL (default: MUCA_PUBLIC_URL / broker host)")
    ap.add_argument("--workers", default="1,4,8,16")
    ap.add_argument("--repeat", type=int, default=3)
    ap.add_argument("--no-image", action="store_true", help="skip the baseline full-image download")
    ap.add_argument("--jsonl")
    a = ap.parse_args()
    cfg = vconfig.load()
    url = (a.url or settings.public_repo_url()).rstrip("/")
    ecu = a.stem.split("_")[0]
    probe = Installer(download_dir=tempfile.mkdtemp(prefix="muca_bench_"), https_verify=cfg.https_verify)
    ccm = json.loads(probe.fetch(url, f"meta/targets/{ecu}/{ecu}_image/{a.stem}.json"))
    chunks = list(dict.fromkeys(c for lst in ccm["signed"]["chunks"].values() for c in lst))
    print(f"[bench] {a.stem}: {len(chunks)} unique chunks from {url}")
    rows = []
    for w in [int(x) for x in a.workers.split(",")]:
        times = []
        for r in range(a.repeat):
            d = tempfile.mkdtemp(prefix="muca_bench_")
            inst = Installer(download_dir=d, https_verify=cfg.https_verify, workers=w, retries=cfg.chunk_retries)
            t0 = time.perf_counter()
            out = inst.transfer(url, chunks)
            el = time.perf_counter() - t0
            shutil.rmtree(d, ignore_errors=True)
            times.append(el)
            rows.append({"kind": "chunks", "stem": a.stem, "workers": w, "run": r, "sec": el,
                         "chunks": out["downloaded_chunks"], "bytes": out["downloaded_bytes"]})
        print(f"[bench] workers={w:2d}: mean {statistics.mean(times):7.2f} s  "
              f"min {min(times):7.2f}  max {max(times):7.2f}  ({len(chunks) / statistics.mean(times):.1f} chunks/s)")
    if not a.no_image:
        times = []
        for r in range(a.repeat):
            d = tempfile.mkdtemp(prefix="muca_bench_")
            inst = Installer(download_dir=d, https_verify=cfg.https_verify)
            t0 = time.perf_counter()
            p = inst.download_image(url, a.stem)
            el = time.perf_counter() - t0
            rows.append({"kind": "image", "stem": a.stem, "workers": 1, "run": r, "sec": el, "bytes": p.stat().st_size})
            shutil.rmtree(d, ignore_errors=True)
            times.append(el)
        print(f"[bench] full image : mean {statistics.mean(times):7.2f} s")
    if a.jsonl:
        with open(a.jsonl, "a") as f:
            for row in rows:
                f.write(json.dumps(row) + "\n")


if __name__ == "__main__":
    main()
