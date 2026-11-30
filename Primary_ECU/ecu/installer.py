"""Download / reassembly / static-stage / installation helpers for the Primary ECU (R5).

MUCA path   : CCM -> chunk transfer with per-chunk SHA-256 verification -> reassembly of
              the OCI layout -> canonical tar -> final target hash+length verification
              (manuscript IV-A, V-A2) -> docker-archive for the static stage (V-B5).
Baseline    : full canonical target tar from /images/ -> hash+length verification.
Install     : podman load of the verified target, tagged localhost/<ecu>:<version>.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

import requests
from requests.adapters import HTTPAdapter

from muca_common import canon

from .dynamic import podman_load
from .storage import Storage


@dataclass
class InstallResult:  # kept for compatibility with ecu/updater.py
    ok: bool
    reason: Optional[str] = None


class TransferError(Exception):
    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}")
        self.reason, self.detail = reason, detail


class Installer:
    def __init__(self, storage: Optional[Storage] = None, download_dir: Path | str = "./downloads",
                 https_verify: Any = False, workers: int = 1, retries: int = 0):
        self.storage = storage
        self.dl = Path(download_dir).resolve()
        self.chunk_dir = self.dl / "chunk_storage"
        self.chunk_dir.mkdir(parents=True, exist_ok=True)
        self.verify = https_verify
        self.workers = max(1, int(workers))
        self.retries = max(0, int(retries))
        self.last_ccm_bytes: Optional[int] = None
        self.session = self._make_session()

    def _make_session(self) -> requests.Session:
        s = requests.Session()
        n = max(1, self.workers)
        adapter = HTTPAdapter(pool_connections=n, pool_maxsize=n, max_retries=0)
        s.mount("https://", adapter)
        s.mount("http://", adapter)
        s.verify = self.verify
        return s

    # ------------------------------------------------------------------ metadata
    def fetch(self, base_url: str, rel: str, timeout=(5, 120)) -> bytes:
        r = self.session.get(f"{base_url.rstrip('/')}/{rel.lstrip('/')}", timeout=timeout)
        r.raise_for_status()
        return r.content

    def download_ccm(self, base_url: str, ccm_rel: str, image_name: str) -> Dict[str, Any]:
        raw = self.fetch(base_url, f"meta/{ccm_rel}")
        self.last_ccm_bytes = len(raw)
        (self.dl / f"{image_name}.json").write_bytes(raw)
        return json.loads(raw)

    # ------------------------------------------------------------------ chunk transfer
    def plan_transfer(self, ccm: Dict[str, Any], required: Iterable[str], mode: str) -> Dict[str, Any]:
        all_chunks: List[str] = []
        seen: Set[str] = set()
        for lst in ccm["signed"]["chunks"].values():
            for c in lst:
                if c not in seen:
                    seen.add(c)
                    all_chunks.append(c)
        required = list(dict.fromkeys(required))
        if mode == "all":
            todo = all_chunks
        else:
            missing = [c for c in all_chunks if not (self.chunk_dir / c).is_file()]
            todo = list(dict.fromkeys([c for c in required if c in seen and not (self.chunk_dir / c).is_file()] + missing))
        return {"unique_chunks": len(all_chunks), "required_by_director": len(required),
                "to_download": todo, "n_download": len(todo), "mode": mode}

    def _download_one(self, base_url: str, h: str) -> int:
        """Download one chunk; transient transport errors are retried (``retries``), a hash mismatch never."""
        for attempt in range(self.retries + 1):
            try:
                return self._download_once(base_url, h)
            except TransferError as e:
                if e.reason != "CHUNK_DOWNLOAD_FAILED" or attempt == self.retries:
                    raise
                time.sleep(min(2.0, 0.2 * (2 ** attempt)))
        raise AssertionError("unreachable")

    def _download_once(self, base_url: str, h: str) -> int:
        url = f"{base_url.rstrip('/')}/chunks/{h}"
        out = self.chunk_dir / h
        tmp = self.chunk_dir / (h + ".part")
        dig = hashlib.sha256()
        n = 0
        try:
            with self.session.get(url, stream=True, timeout=(5, 60)) as r:
                r.raise_for_status()
                with open(tmp, "wb") as f:
                    for data in r.iter_content(chunk_size=256 * 1024):
                        if data:
                            f.write(data)
                            dig.update(data)
                            n += len(data)
        except Exception as e:
            tmp.unlink(missing_ok=True)
            raise TransferError("CHUNK_DOWNLOAD_FAILED", f"{h}: {e}")
        if dig.hexdigest() != h:  # chunk hash is the chunk identifier in the authenticated CCM
            tmp.unlink(missing_ok=True)
            raise TransferError("CHUNK_HASH_MISMATCH", h)
        os.replace(tmp, out)
        return n

    def transfer(self, base_url: str, todo: List[str]) -> Dict[str, Any]:
        total = 0
        if self.workers == 1:
            for i, h in enumerate(todo, 1):
                total += self._download_one(base_url, h)
                if i % 200 == 0 or i == len(todo):
                    print(f"[Primary ECU] chunks {i}/{len(todo)}")
        else:
            with ThreadPoolExecutor(max_workers=self.workers) as ex:
                futs = [ex.submit(self._download_one, base_url, h) for h in todo]
                for i, f in enumerate(as_completed(futs), 1):
                    total += f.result()
                    if i % 200 == 0 or i == len(todo):
                        print(f"[Primary ECU] chunks {i}/{len(todo)} (workers={self.workers})")
        return {"downloaded_chunks": len(todo), "downloaded_bytes": total}

    # ------------------------------------------------------------------ reassembly + final check
    def reassemble(self, ccm: Dict[str, Any], image_name: str) -> Path:
        layout = self.dl / image_name
        shutil.rmtree(layout, ignore_errors=True)
        for rel, ids in ccm["signed"]["chunks"].items():
            out = (layout / rel).resolve()
            if not str(out).startswith(str(layout.resolve()) + os.sep):
                raise TransferError("CCM_FORMAT", f"unsafe path {rel}")
            out.parent.mkdir(parents=True, exist_ok=True)
            with open(out, "wb") as w:
                for h in ids:
                    p = self.chunk_dir / h
                    if not p.is_file():
                        raise TransferError("CHUNK_MISSING", h)
                    with open(p, "rb") as r:
                        shutil.copyfileobj(r, w, 1024 * 1024)
        return layout

    def reassemble_to_target(self, ccm: Dict[str, Any], image_name: str) -> (Path, Dict[str, Any]):
        """Optimised reassembly: write the canonical target tar straight from the chunks (no layout
        directory on disk) while hashing it; the result is identical to reassemble()+canonical_target()."""
        parts = {}
        for rel, ids in ccm["signed"]["chunks"].items():
            srcs = []
            for h in ids:
                p = self.chunk_dir / h
                if not p.is_file():
                    raise TransferError("CHUNK_MISSING", h)
                srcs.append(p)
            parts[rel] = srcs
        out = self.dl / f"{image_name}.oci.tar"
        try:
            return out, canon.write_canonical_tar_from_parts(parts, out)
        except ValueError as e:
            raise TransferError("CCM_FORMAT", str(e))

    def canonical_target(self, layout: Path, image_name: str) -> (Path, Dict[str, Any]):
        out = self.dl / f"{image_name}.oci.tar"
        return out, canon.write_canonical_tar(layout, out)

    @staticmethod
    def check_target(got: Dict[str, Any], image_info: Dict[str, Any]) -> None:
        exp = image_info["hashes"]
        if got["length"] != image_info.get("length"):
            raise TransferError("TARGET_LENGTH_MISMATCH", f"{got['length']} != {image_info.get('length')}")
        for alg in ("sha256", "sha512"):
            if alg in exp and got[alg] != exp[alg]:
                raise TransferError("TARGET_HASH_MISMATCH", alg)

    # ------------------------------------------------------------------ baseline full download
    def download_image(self, base_url: str, image_name: str) -> Path:
        out_dir = self.dl / "image_storage"
        out_dir.mkdir(parents=True, exist_ok=True)
        out = out_dir / f"{image_name}.tar"
        tmp = out.with_name(out.name + ".part")
        try:
            with self.session.get(f"{base_url.rstrip('/')}/images/{image_name}.tar", stream=True, timeout=(5, 600)) as r:
                r.raise_for_status()
                with open(tmp, "wb") as f:
                    for b in r.iter_content(chunk_size=1024 * 1024):
                        if b:
                            f.write(b)
        except Exception as e:
            tmp.unlink(missing_ok=True)
            raise TransferError("IMAGE_DOWNLOAD_FAILED", str(e))
        os.replace(tmp, out)
        return out

    # ------------------------------------------------------------------ static stage
    def prepare_static_archive(self, target_tar: Path, image_name: str) -> Path:
        """podman load -> podman save docker-archive -> podman rmi (pre-R5 static input)."""
        out = self.dl / f"{image_name}.tar"
        out.unlink(missing_ok=True)
        ref = podman_load(str(target_tar))
        try:
            subprocess.run(["podman", "save", "--format", "docker-archive", "-o", str(out), ref], check=True)
        finally:
            subprocess.run(["podman", "rmi", "-f", ref], check=False, capture_output=True)
        return out

    def run_static(self, archive: Path, extra_env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        static_dir = Path(__file__).resolve().parents[1] / "static"
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_dir = self.dl / "static_out" / f"{archive.stem}_{ts}"
        out_dir.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env["ARCHIVE"] = str(archive)
        env.update(extra_env or {})
        print(f"[Primary ECU] Static Verification Start -> {archive} (out: {out_dir})")
        r = subprocess.run(["bash", str(static_dir / "run_all.sh"), str(archive), str(out_dir)],
                           env=env, capture_output=True, text=True)
        if r.stdout.strip():
            print(r.stdout)
        if r.stderr.strip():
            print(r.stderr)
        pol = out_dir / "policy.json"
        res: Dict[str, Any] = {"out_dir": str(out_dir), "returncode": r.returncode}
        pol_sub: Dict[str, float] = {}
        if pol.exists():
            pj = json.loads(pol.read_text(encoding="utf-8"))
            pol_sub = pj.pop("substep_ms", {}) or {}
            res.update(pj)
        elif r.returncode not in (0, 2):
            res.update(decision="ERROR", reason_codes=["STATIC_TOOL_ERROR"])
        else:
            res.update(decision="FAIL" if r.returncode == 2 else "PASS", reason_codes=[])
        tim = out_dir / "timings.tsv"
        if tim.exists():
            sub = {}
            for line in tim.read_text().splitlines()[1:]:
                step, s, e = line.split("\t")
                sub[step] = (int(e) - int(s)) / 1e6
            # A2 split: "config" (ENTRYPOINT/CMD/history inspection) out of the policy-evaluation interval;
            # "policy" is the remaining evaluation (SBOM/license/secret/CVE rules, process start-up).
            if "config" in pol_sub and "policy" in sub:
                sub["config"] = pol_sub["config"]
                sub["policy"] = max(0.0, sub["policy"] - pol_sub["config"])
            res["substep_ms"] = sub
        return res

    # ------------------------------------------------------------------ install / cleanup
    def install(self, target_tar: Path, ecu: str, version: str, run: bool = False,
                preloaded_ref: Optional[str] = None) -> str:
        """Install = make the verified image the ECU's current image. If the dynamic stage kept the
        loaded candidate (optimised flow), only re-tag it; otherwise podman load the target."""
        ref = preloaded_ref or podman_load(str(target_tar))
        final = f"localhost/{ecu}:{version}"
        subprocess.run(["podman", "tag", ref, final], check=True)
        if ref != final:
            subprocess.run(["podman", "untag", ref, ref], check=False, capture_output=True)  # drop only this name
        if run:
            from utils.fastcdc_chunking import run_container
            run_container(final)
        return final

    def cleanup_candidate(self, image_name: str) -> None:
        """Remove reassembled artifacts of a rejected candidate (chunk cache is kept)."""
        shutil.rmtree(self.dl / image_name, ignore_errors=True)
        for p in (self.dl / f"{image_name}.oci.tar", self.dl / f"{image_name}.tar",
                  self.dl / "image_storage" / f"{image_name}.tar"):
            p.unlink(missing_ok=True)
