#!/usr/bin/env python3
"""Compose an OCI image archive from exact layer blobs of other archives (+ new layers).

Used to build the paired partial-content candidates (manuscript VI-A/VI-B1):
  regression candidate = base layers + *exact* revoked protected layer blob (Lv1) + novel layer LN
  non-regression control = base layers + approved protected layer blob (Lv2) + novel layer LN
Reusing the blob byte-for-byte models a compromised release-promotion workflow; a rebuild
would usually change the layer digest.

  oci_compose.py --out ivi_3.3.1.tar --ref localhost/ivi:3.3.1 \
      --config-from ivi_2.0.0.tar \
      --layers ivi_2.0.0.tar:0:-1      # all layers of ivi_2.0.0 except the last (python slice)
      --layers ivi_1.0.0.tar:-1:       # the last layer of ivi_1.0.0 (protected Lv1)
      --new-layer novel_dir/           # directory -> new uncompressed layer (LN)
      [--whiteout usr/local/bin/verify-probe]   # new layer that deletes a path (tests)

Layer descriptors and diff_ids are copied from the source manifests/configs, so blobs are
not recompressed. Output is an oci-archive tar that ``podman load`` and the MUCA server accept.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from muca_common import canon, oci  # noqa: E402

LAYER_TAR = "application/vnd.oci.image.layer.v1.tar"


def _open(archive: str, cache: dict) -> Path:
    if archive not in cache:
        d = Path(tempfile.mkdtemp(prefix="compose_"))
        canon.safe_extract(archive, d)
        cache[archive] = d
    return cache[archive]


def _slice(n: int, spec: str):
    """'0:-1' -> python slice over layer indexes; '-1' -> that single layer."""
    idx = list(range(n))
    if ":" in spec:
        a, b = spec.split(":", 1)
        return idx[slice(int(a) if a else None, int(b) if b else None)]
    return [idx[int(spec)]]


def _tar_bytes(entries) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        for name, data, is_dir in sorted(entries):
            ti = tarfile.TarInfo(name)
            ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = 0, 0, 0, "", ""
            if is_dir:
                ti.type, ti.mode = tarfile.DIRTYPE, 0o755
                tf.addfile(ti)
            else:
                ti.size, ti.mode = len(data), 0o755 if name.endswith((".sh", "verify-probe")) else 0o644
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _dir_entries(d: Path):
    out = []
    for p in sorted(d.rglob("*")):
        rel = p.relative_to(d).as_posix()
        out.append((rel, b"" if p.is_dir() else p.read_bytes(), p.is_dir()))
    return out


def _whiteout_entries(path: str):
    path = path.strip("/")
    parent, base = (path.rsplit("/", 1) if "/" in path else ("", path))
    ents = []
    acc = ""
    for part in [x for x in parent.split("/") if x]:
        acc = f"{acc}/{part}" if acc else part
        ents.append((acc, b"", True))
    ents.append(((parent + "/" if parent else "") + ".wh." + base, b"", False))
    return ents


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--ref", default=canon.CANDIDATE_REF)
    ap.add_argument("--config-from", required=True)
    ap.add_argument("--layers", action="append", default=[], help="ARCHIVE:SLICE (python slice over layers)")
    ap.add_argument("--new-layer", action="append", default=[], help="directory to add as a new layer")
    ap.add_argument("--whiteout", action="append", default=[], help="path removed by a new whiteout layer")
    ap.add_argument("--label", action="append", default=[], help="KEY=VALUE config label")
    a = ap.parse_args()

    cache: dict = {}
    out_dir = Path(tempfile.mkdtemp(prefix="compose_out_"))
    try:
        (out_dir / "blobs" / "sha256").mkdir(parents=True)
        layers, diff_ids, history = [], [], []
        for spec in a.layers:
            k = spec.index(".tar:") + 4
            arch, sl = spec[:k], spec[k + 1:]
            src = _open(arch, cache)
            img = oci.read_image(src)
            cfg = json.loads(oci.blob_path(src, img["config_digest"]).read_text())
            src_layers = img["manifest"]["layers"]
            for i in _slice(len(src_layers), sl):
                desc = dict(src_layers[i])
                shutil.copy2(oci.blob_path(src, desc["digest"]), out_dir / "blobs" / "sha256" / desc["digest"].split(":")[1])
                layers.append(desc)
                diff_ids.append(cfg["rootfs"]["diff_ids"][i])
                history.append({"created_by": f"muca-compose: layer {i} of {Path(arch).name}"})

        new_layers = [_dir_entries(Path(d)) for d in a.new_layer] + [_whiteout_entries(p) for p in a.whiteout]
        for ents in new_layers:
            data = _tar_bytes(ents)
            dig = hashlib.sha256(data).hexdigest()
            (out_dir / "blobs" / "sha256" / dig).write_bytes(data)
            layers.append({"mediaType": LAYER_TAR, "digest": f"sha256:{dig}", "size": len(data)})
            diff_ids.append(f"sha256:{dig}")
            history.append({"created_by": "muca-compose: new layer"})

        base = _open(a.config_from, cache)
        bimg = oci.read_image(base)
        cfg = json.loads(oci.blob_path(base, bimg["config_digest"]).read_text())
        cfg["rootfs"] = {"type": "layers", "diff_ids": diff_ids}
        cfg["history"] = history
        cfg.setdefault("config", {}).setdefault("Labels", {})
        cfg["config"]["Labels"] = dict(cfg["config"]["Labels"] or {})
        for kv in a.label:
            k, v = kv.split("=", 1)
            cfg["config"]["Labels"][k] = v
        cfg_b = canon.canonical_json_bytes(cfg)
        cfg_d = hashlib.sha256(cfg_b).hexdigest()
        (out_dir / "blobs" / "sha256" / cfg_d).write_bytes(cfg_b)
        man = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
               "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": f"sha256:{cfg_d}", "size": len(cfg_b)},
               "layers": layers}
        man_b = canon.canonical_json_bytes(man)
        man_d = hashlib.sha256(man_b).hexdigest()
        (out_dir / "blobs" / "sha256" / man_d).write_bytes(man_b)
        (out_dir / "index.json").write_bytes(canon.canonical_json_bytes({"schemaVersion": 2, "manifests": [
            {"mediaType": man["mediaType"], "digest": f"sha256:{man_d}", "size": len(man_b),
             "annotations": {canon.REF_ANNOTATION: a.ref}}]}))
        (out_dir / "oci-layout").write_bytes(canon.canonical_json_bytes({"imageLayoutVersion": "1.0.0"}))
        canon.write_canonical_tar(out_dir, a.out)
        print(json.dumps({"out": a.out, "layers": [l["digest"] for l in layers]}, indent=1))
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)
        for d in cache.values():
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main()
