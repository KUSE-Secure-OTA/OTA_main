"""Canonical forms shared by the server and the vehicle.

Why a canonical OCI tar?
    Uptane target metadata carries the hash and length of the *target file*.
    In MUCA the vehicle does not download that file; it rebuilds an OCI layout
    directory from chunks. To verify the final artifact against the
    authenticated target hash and length (manuscript IV-A, V-A2), both sides
    must be able to produce byte-identical archives from the same layout.

    The server therefore normalises every uploaded image into a canonical OCI
    layout and publishes the *canonical tar* as the target file (hash/length in
    targets metadata, full download for the baseline). The vehicle rebuilds the
    same tar from the reassembled layout and compares hash and length.

Normalisation removes non-OCI files written by ``docker save`` and pins the
image reference annotation in ``index.json`` so that re-tagging the same
composition does not create novel chunks (needed for the complete-reuse
scenario).
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import tarfile
from pathlib import Path
from typing import Any, Dict

CANDIDATE_REF = "localhost/muca-candidate:latest"
REF_ANNOTATION = "org.opencontainers.image.ref.name"
_OCI_TOP_LEVEL = {"oci-layout", "index.json", "blobs"}


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def file_hashes(path: Path | str, bufsize: int = 1024 * 1024) -> Dict[str, Any]:
    h256, h512, n = hashlib.sha256(), hashlib.sha512(), 0
    with open(path, "rb") as f:
        for buf in iter(lambda: f.read(bufsize), b""):
            h256.update(buf)
            h512.update(buf)
            n += len(buf)
    return {"sha256": h256.hexdigest(), "sha512": h512.hexdigest(), "length": n}


class _HashingWriter(io.RawIOBase):
    """File wrapper that hashes everything written (single pass tar + hash)."""

    def __init__(self, f):
        self._f = f
        self.h256 = hashlib.sha256()
        self.h512 = hashlib.sha512()
        self.length = 0

    def writable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return False

    def tell(self) -> int:
        return self.length

    def write(self, b) -> int:
        b = bytes(b)
        self._f.write(b)
        self.h256.update(b)
        self.h512.update(b)
        self.length += len(b)
        return len(b)

    def flush(self) -> None:
        self._f.flush()


def safe_extract(tar_path: Path | str, dest: Path | str) -> None:
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tar_path, "r:*") as tf:
        if hasattr(tarfile, "data_filter"):
            tf.extractall(dest, filter="data")
        else:  # Python < 3.11.4
            root = dest.resolve()
            for m in tf.getmembers():
                target = (dest / m.name).resolve()
                if not str(target).startswith(str(root)):
                    raise ValueError(f"unsafe path in archive: {m.name}")
            tf.extractall(dest)


def normalize_oci_layout(layout_dir: Path | str, ref_name: str = CANDIDATE_REF) -> None:
    """Make an extracted image archive a canonical OCI layout (in place)."""
    d = Path(layout_dir)
    if not (d / "index.json").exists() or not (d / "oci-layout").exists():
        raise ValueError(f"{d} is not an OCI image layout (index.json/oci-layout missing)")

    for p in list(d.iterdir()):
        if p.name not in _OCI_TOP_LEVEL:
            shutil.rmtree(p) if p.is_dir() else p.unlink()

    index = json.loads((d / "index.json").read_text(encoding="utf-8"))
    manifests = index.get("manifests") or []
    if not manifests:
        raise ValueError("index.json has no manifests")
    m0 = manifests[0]
    entry: Dict[str, Any] = {k: m0[k] for k in ("mediaType", "digest", "size", "platform") if k in m0}
    entry["annotations"] = {REF_ANNOTATION: ref_name}
    new_index: Dict[str, Any] = {"schemaVersion": index.get("schemaVersion", 2), "manifests": [entry]}
    if "mediaType" in index:
        new_index["mediaType"] = index["mediaType"]
    (d / "index.json").write_bytes(canonical_json_bytes(new_index))
    (d / "oci-layout").write_bytes(canonical_json_bytes({"imageLayoutVersion": "1.0.0"}))


def _tarinfo(name: str, is_dir: bool, size: int = 0) -> tarfile.TarInfo:
    ti = tarfile.TarInfo(name)
    ti.type = tarfile.DIRTYPE if is_dir else tarfile.REGTYPE
    ti.mode = 0o755 if is_dir else 0o644
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = ""
    ti.mtime = 0
    ti.size = 0 if is_dir else size
    return ti


def write_canonical_tar(layout_dir: Path | str, out_tar: Path | str) -> Dict[str, Any]:
    """Write a deterministic tar of ``layout_dir``; return sha256/sha512/length of the tar."""
    d = Path(layout_dir)
    entries = []
    for root, dirs, files in os.walk(d):
        dirs.sort()
        rel_root = Path(root).relative_to(d)
        for name in dirs:
            entries.append(((rel_root / name).as_posix(), True))
        for name in sorted(files):
            entries.append(((rel_root / name).as_posix(), False))
    entries.sort(key=lambda e: e[0])

    out_tar = Path(out_tar)
    out_tar.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_tar.with_name(out_tar.name + ".tmp")
    with open(tmp, "wb") as raw:
        hw = _HashingWriter(raw)
        with tarfile.open(fileobj=hw, mode="w", format=tarfile.GNU_FORMAT) as tf:
            for rel, is_dir in entries:
                if is_dir:
                    tf.addfile(_tarinfo(rel, True))
                else:
                    p = d / rel
                    with open(p, "rb") as f:
                        tf.addfile(_tarinfo(rel, False, p.stat().st_size), f)
        hw.flush()
    os.replace(tmp, out_tar)
    return {"sha256": hw.h256.hexdigest(), "sha512": hw.h512.hexdigest(), "length": hw.length}
