#!/usr/bin/env python3
"""Offline image metrics (no vehicle / server needed). Same canonicalisation and FastCDC code as the
Image repository (release.ingest), so the numbers match what the server publishes.

  # A2-1: layer composition per image (Table 2 / VI-A)
  .venv/bin/python experiments/r5/image_analysis.py layers artifacts/out/ivi_1.0.0.tar artifacts/out/ivi_2.0.0.tar \
      --out experiments/r5/results/summary/image_layers.csv

  # Fig. 5 / A4: chunk counts, novel chunks, dedup ratio, CCM size for v1 -> v2 pairs
  .venv/bin/python experiments/r5/image_analysis.py pair --name hu860 artifacts/out/ivi_1.0.0.tar artifacts/out/ivi_2.0.0.tar \
      --avg-kb 256 --out experiments/r5/results/summary/chunk_pairs.csv
  (repeat --name/tars for each size variant; rows are appended; --avg-kb 128,256,512 for a chunk-size sweep)
"""
from __future__ import annotations

import argparse
import csv
import gzip
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "OTA_Director_Server" / "src"))
from muca_common import bootstrap, canon, oci  # noqa: E402

bootstrap.init()


def _layout(tar: Path, work: Path) -> Path:
    d = work / tar.name.split(".tar")[0]
    canon.safe_extract(tar, d)
    canon.normalize_oci_layout(d)
    return d


def _uncompressed(p: Path, media: str) -> int:
    n = 0
    opener = gzip.open if ("gzip" in media or _is_gzip(p)) else open
    if "zstd" in media:
        return -1
    with opener(p, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                return n
            n += len(b)


def _is_gzip(p: Path) -> bool:
    with open(p, "rb") as f:
        return f.read(2) == b"\x1f\x8b"


def _append(out: Path, rows):
    out.parent.mkdir(parents=True, exist_ok=True)
    new = not out.exists()
    with open(out, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        if new:
            w.writeheader()
        w.writerows(rows)


def cmd_layers(a):
    rows = []
    with tempfile.TemporaryDirectory(prefix="muca_layers_") as w:
        for t in a.tars:
            t = Path(t)
            lay = _layout(t, Path(w))
            img = oci.read_image(lay)
            tot_c = tot_u = 0
            for i, l in enumerate(img["layers"]):
                bp = oci.blob_path(lay, l["digest"])
                c = bp.stat().st_size
                u = _uncompressed(bp, l["mediaType"])
                tot_c += c
                tot_u += max(u, 0)
                rows.append({"image": t.name, "layer_index": i, "digest": l["digest"], "media_type": l["mediaType"],
                             "compressed_bytes": c, "uncompressed_bytes": u})
            rows.append({"image": t.name, "layer_index": "TOTAL", "digest": f"{len(img['layers'])} layers",
                         "media_type": "", "compressed_bytes": tot_c, "uncompressed_bytes": tot_u})
            print(f"[layers] {t.name}: {len(img['layers'])} layers, {tot_c / 1e6:.1f} MB compressed, {tot_u / 1e6:.1f} MB uncompressed")
            shutil.rmtree(lay, ignore_errors=True)
    _append(Path(a.out), rows)
    print(f"[layers] -> {a.out}")


def cmd_pair(a):
    from utils import fastcdc_chunking as fc
    rows = []
    for avg_kb in [int(x) for x in a.avg_kb.split(",")]:
        os.environ["MUCA_CDC_AVG_KB"] = str(avg_kb)
        with tempfile.TemporaryDirectory(prefix="muca_pair_") as w:
            w = Path(w)
            res = {}
            for tag, t in (("v1", Path(a.v1)), ("v2", Path(a.v2))):
                lay = _layout(t, w)
                t0 = time.perf_counter()
                cmap, m = fc.chunk_layout(lay, w / f"chunks_{tag}")
                el = time.perf_counter() - t0
                uniq = {}
                for lst in cmap.values():
                    for h in lst:
                        uniq[h] = (w / f"chunks_{tag}" / h).stat().st_size
                body = canon.canonical_json_bytes({"_type": "targets", "chunks": cmap,
                                                   "layers": [l["digest"] for l in oci.read_image(lay)["layers"]]})
                tgt = canon.write_canonical_tar(lay, w / f"{tag}.tar")
                res[tag] = {"uniq": uniq, "refs": sum(len(x) for x in cmap.values()), "sec": el,
                            "ccm": len(body), "target": tgt["length"]}
                shutil.rmtree(lay, ignore_errors=True)
            v1, v2 = res["v1"], res["v2"]
            novel = {h: s for h, s in v2["uniq"].items() if h not in v1["uniq"]}
            n2 = len(v2["uniq"])
            b2 = sum(v2["uniq"].values())
            rows.append({
                "name": a.name, "avg_kb": avg_kb, "v1": Path(a.v1).name, "v2": Path(a.v2).name,
                "v1_target_bytes": v1["target"], "v2_target_bytes": v2["target"],
                "v2_unique_chunks": n2, "v2_chunk_refs": v2["refs"], "v2_unique_chunk_bytes": b2,
                "novel_chunks": len(novel), "novel_bytes": sum(novel.values()),
                "chunk_reduction_pct": round(100 * (1 - len(novel) / n2), 2) if n2 else 0,
                "byte_reduction_pct": round(100 * (1 - sum(novel.values()) / b2), 2) if b2 else 0,
                "v2_ccm_body_bytes": v2["ccm"], "v2_chunking_sec": round(v2["sec"], 3),
            })
            print(f"[pair] {a.name} avg={avg_kb}KB: v2 {n2} chunks, novel {len(novel)} "
                  f"({rows[-1]['chunk_reduction_pct']}% fewer), CCM {v2['ccm']} B")
    _append(Path(a.out), rows)
    print(f"[pair] -> {a.out}")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("layers"); p.add_argument("tars", nargs="+")
    p.add_argument("--out", default=str(REPO / "experiments/r5/results/summary/image_layers.csv"))
    p = sub.add_parser("pair"); p.add_argument("--name", required=True); p.add_argument("v1"); p.add_argument("v2")
    p.add_argument("--avg-kb", default="256")
    p.add_argument("--out", default=str(REPO / "experiments/r5/results/summary/chunk_pairs.csv"))
    a = ap.parse_args()
    {"layers": cmd_layers, "pair": cmd_pair}[a.cmd](a)


if __name__ == "__main__":
    main()
