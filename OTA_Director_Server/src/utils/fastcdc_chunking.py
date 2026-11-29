"""Server-side FastCDC chunking of a canonical OCI layout (manuscript V-A1).

Each file of the OCI layout (oci-layout, index.json, every blob/layer) is split
with FastCDC. The chunk list per file is the body of the Chunk Composition
Manifest (CCM). Average chunk size comes from ``MUCA_CDC_AVG_KB`` (default 256,
min = avg/2, max = avg*2 as in the manuscript experiments).
"""
from __future__ import annotations

import hashlib
import mmap
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import fastcdc

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from muca_common import settings  # noqa: E402


def cdc_params() -> Tuple[int, int, int]:
    avg = settings.cdc_avg_bytes()
    return avg // 2, avg, avg * 2


def _sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _iter_chunks(mm, size: int, mn: int, avg: int, mx: int):
    if size < mn:
        yield 0, size
        return
    for c in fastcdc.fastcdc(mm, min_size=mn, avg_size=avg, max_size=mx):
        off = getattr(c, "offset", None)
        ln = getattr(c, "length", None)
        if off is None or ln is None:
            if isinstance(c, dict):
                off = c.get("offset") or c.get("start") or 0
                ln = c.get("length") or c.get("size") or 0
            else:
                off, ln = c[0], c[1]
        if ln > 0:
            yield off, ln


def chunk_layout(layout_dir: Path | str, chunks_dir: Path | str) -> Tuple[Dict[str, List[str]], Dict[str, Any]]:
    """Chunk every file under ``layout_dir``; store new chunks in ``chunks_dir``.

    Returns (chunks_map, metrics). ``chunks_map`` maps the POSIX relative path of each
    file to its ordered chunk hashes.
    """
    layout_dir = Path(layout_dir)
    chunks_dir = Path(chunks_dir)
    chunks_dir.mkdir(parents=True, exist_ok=True)
    mn, avg, mx = cdc_params()
    m: Dict[str, Any] = {
        "algo": {"type": "fastcdc", "min": mn, "avg": avg, "max": mx, "hash": "sha256"},
        "total_chunks": 0, "created_chunks": 0, "created_bytes": 0, "input_bytes": 0,
        "new_chunk_ids": [], "chunk_sizes": [],
    }
    chunks_map: Dict[str, List[str]] = {}
    t0 = time.perf_counter()
    files = sorted(p for p in layout_dir.rglob("*") if p.is_file())
    for p in files:
        rel = p.relative_to(layout_dir).as_posix()
        size = p.stat().st_size
        m["input_bytes"] += size
        hashes: List[str] = []
        if size == 0:
            chunks_map[rel] = hashes
            continue
        with open(p, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            for off, ln in _iter_chunks(mm, size, mn, avg, mx):
                data = mm[off:off + ln]
                h = _sha256(data)
                hashes.append(h)
                m["total_chunks"] += 1
                m["chunk_sizes"].append(ln)
                cp = chunks_dir / h
                if not cp.exists():
                    tmp = cp.with_name(h + ".part")
                    tmp.write_bytes(data)
                    os.replace(tmp, cp)
                    m["created_chunks"] += 1
                    m["created_bytes"] += ln
                    m["new_chunk_ids"].append(h)
        chunks_map[rel] = hashes
    m["chunking_sec"] = time.perf_counter() - t0
    return chunks_map, m
