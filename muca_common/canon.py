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
        mv = memoryview(b).cast("B")  # no copy of the (up to 1 MiB) tar blocks
        self._f.write(mv)
        self.h256.update(mv)
        self.h512.update(mv)
        self.length += len(mv)
        return len(mv)

    def flush(self) -> None:
        if not self._f.closed:  # also called by the io finaliser after the target file is closed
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

    # Docker-compatible manifest.json next to the OCI index (as written by `docker save` >= 25), so the
    # same verified target can be read by Trivy (`trivy image --input`) and `podman load` without any
    # conversion on the vehicle.
    from . import oci
    img = oci.read_image(d)
    rel = lambda dig: "blobs/" + dig.replace(":", "/", 1)  # noqa: E731
    docker_manifest = [{"Config": rel(img["config_digest"]), "RepoTags": [ref_name],
                        "Layers": [rel(l["digest"]) for l in img["layers"]]}]
    (d / "manifest.json").write_bytes(canonical_json_bytes(docker_manifest))


def _tarinfo(name: str, is_dir: bool, size: int = 0) -> tarfile.TarInfo:
    ti = tarfile.TarInfo(name)
    ti.type = tarfile.DIRTYPE if is_dir else tarfile.REGTYPE
    ti.mode = 0o755 if is_dir else 0o644
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = ""
    ti.mtime = 0
    ti.size = 0 if is_dir else size
    return ti


def _write_entries(entries, out_tar: Path | str, open_src) -> Dict[str, Any]:
    """entries: sorted [(rel, is_dir, size)], open_src(rel) -> readable file object."""
    out_tar = Path(out_tar)
    out_tar.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_tar.with_name(out_tar.name + ".tmp")
    with open(tmp, "wb") as raw:
        hw = _HashingWriter(raw)
        with tarfile.open(fileobj=hw, mode="w", format=tarfile.GNU_FORMAT) as tf:
            for rel, is_dir, size in entries:
                if is_dir:
                    tf.addfile(_tarinfo(rel, True))
                else:
                    f = open_src(rel)
                    try:
                        tf.addfile(_tarinfo(rel, False, size), f)
                    finally:
                        f.close()
        hw.flush()
    os.replace(tmp, out_tar)
    return {"sha256": hw.h256.hexdigest(), "sha512": hw.h512.hexdigest(), "length": hw.length}


def write_canonical_tar(layout_dir: Path | str, out_tar: Path | str) -> Dict[str, Any]:
    """Write a deterministic tar of ``layout_dir``; return sha256/sha512/length of the tar."""
    d = Path(layout_dir)
    entries = []
    for root, dirs, files in os.walk(d):
        dirs.sort()
        rel_root = Path(root).relative_to(d)
        for name in dirs:
            entries.append(((rel_root / name).as_posix(), True, 0))
        for name in sorted(files):
            rel = (rel_root / name).as_posix()
            entries.append((rel, False, (d / rel).stat().st_size))
    entries.sort(key=lambda e: e[0])
    return _write_entries(entries, out_tar, lambda rel: open(d / rel, "rb"))


class _ConcatReader:
    """Read a list of files as one stream (reassembly of a CCM file entry from its chunks)."""

    def __init__(self, paths):
        self._paths = list(paths)
        self._f = None

    def read(self, n: int = -1) -> bytes:
        out = bytearray()
        while n < 0 or len(out) < n:
            if self._f is None:
                if not self._paths:
                    break
                self._f = open(self._paths.pop(0), "rb")
            b = self._f.read(-1 if n < 0 else n - len(out))
            if not b:
                self._f.close()
                self._f = None
                continue
            out += b
        return bytes(out)

    def close(self) -> None:
        if self._f is not None:
            self._f.close()
        self._f = None


def write_canonical_tar_from_parts(parts: Dict[str, list], out_tar: Path | str) -> Dict[str, Any]:
    """Same canonical tar as ``write_canonical_tar`` of the reassembled layout, written directly from
    the parts (rel path -> ordered list of part files, e.g. CCM chunks) without materialising the
    layout directory. Directories are the ancestors of the files (a reassembled layout has no others)."""
    files = {}
    dirs = set()
    for rel, srcs in parts.items():
        rel = _safe_rel(rel)
        files[rel] = [Path(x) for x in srcs]
        p = rel.rsplit("/", 1)[0] if "/" in rel else ""
        while p:
            dirs.add(p)
            p = p.rsplit("/", 1)[0] if "/" in p else ""
    entries = [(d, True, 0) for d in dirs]
    entries += [(rel, False, sum(x.stat().st_size for x in srcs)) for rel, srcs in files.items()]
    entries.sort(key=lambda e: e[0])
    return _write_entries(entries, out_tar, lambda rel: _ConcatReader(files[rel]))


def _safe_rel(rel: str) -> str:
    r = rel.replace("\\", "/")
    if r.startswith("/") or any(seg in ("", ".", "..") for seg in r.split("/")):
        raise ValueError(f"unsafe layout path {rel!r}")
    return r


class TarLayout:
    """Read-only view of an OCI layout stored in an uncompressed tar (e.g. the canonical target)."""

    def __init__(self, tar_path: Path | str):
        self.path = Path(tar_path)
        self._tf = tarfile.open(self.path, "r:")
        self._m = {}
        for m in self._tf.getmembers():
            n = m.name
            while n.startswith("./"):
                n = n[2:]
            self._m[n.rstrip("/")] = m

    def exists(self, rel: str) -> bool:
        return rel in self._m and self._m[rel].isfile()

    def open(self, rel: str):
        f = self._tf.extractfile(self._m[rel])
        if f is None:
            raise FileNotFoundError(rel)
        return f

    def read_bytes(self, rel: str) -> bytes:
        with self.open(rel) as f:
            return f.read()

    def close(self) -> None:
        self._tf.close()

    def __str__(self) -> str:
        return str(self.path)
