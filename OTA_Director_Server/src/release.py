"""Release management for the Image and Director repositories.

ingest(tar)   : canonicalise an uploaded image archive, store the canonical tar
                (target file for the baseline), FastCDC-chunk it, build and sign the
                Chunk Composition Manifest (CCM, delegated Targets) — manuscript V-A1/V-A2.
activate(stem): make one ingested image the current release in the top-level
                Targets metadata of both repositories (version +1, re-signed) and,
                optionally, record a Director-signed rollback authorisation.
capture/replay: snapshot the metadata bundle that is currently served so that it can
                later be replayed by an attacker endpoint (DNS-redirection scenario).

Command line (run from OTA_Director_Server/src):
    python release.py ingest <image.tar>
    python release.py activate <stem> [--rollback-authorized]
    python release.py list
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SRC_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SRC_DIR.parents[1]))
sys.path.insert(0, str(SRC_DIR))

from muca_common import bootstrap, canon, crypto, settings  # noqa: E402

bootstrap.init()

from utils.fastcdc_chunking import chunk_layout  # noqa: E402

REPO = settings.REPO_ROOT
SERVER_DIR = REPO / "OTA_Director_Server"
IMAGE_REPO = settings.env_path("MUCA_IMAGE_REPO_DIR", SERVER_DIR / "Image_Repo")
IMAGE_META = IMAGE_REPO / "meta"
CHUNKS_DIR = IMAGE_REPO / "chunks_storage"
IMAGE_STORAGE = IMAGE_REPO / "image_storage"
CATALOG = IMAGE_REPO / "catalog.json"
DIRECTOR_META = settings.env_path("MUCA_DIRECTOR_META_DIR", REPO / "Director" / "meta")
KEYS = settings.env_path("MUCA_SERVER_KEYS_DIR", SERVER_DIR / "keys")
ROLLBACK_AUTH = DIRECTOR_META / "rollback_authorizations.json"

LOCK = threading.RLock()

_NAME_RE = re.compile(r"^(?P<ecu>.+?)_(?P<ver>\d+(?:\.\d+)*)$")


def parse_stem(name: str):
    stem = Path(name).name
    for ext in (".tar.gz", ".tar.xz", ".tar"):
        if stem.endswith(ext):
            stem = stem[: -len(ext)]
            break
    m = _NAME_RE.match(stem)
    if not m:
        raise ValueError(f"image file name must be <ecu>_<X.Y.Z>.tar: {name}")
    return m.group("ecu"), m.group("ver"), stem


def ver_tuple(v: str):
    return tuple(int(x) for x in v.split("."))


def expires_days(days: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load_json(p: Path, default=None):
    if not p.exists():
        return default
    return json.loads(p.read_text(encoding="utf-8"))


def _write_json(p: Path, obj: Any) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, p)


def load_catalog() -> Dict[str, Any]:
    return _load_json(CATALOG, {}) or {}


def ecu_key_paths(ecu: str):
    return KEYS / f"{ecu}.pem", KEYS / f"{ecu}_pub.pem"


def ecu_keyobj(ecu: str):
    _, pub = ecu_key_paths(ecu)
    if not pub.exists():
        raise FileNotFoundError(f"delegation public key missing: {pub} (run scripts/gen_keys.sh)")
    obj = crypto.ed25519_keyobj(crypto.ed25519_pub_hex_from_pem(pub), ("sha256",))
    return crypto.keyid(obj), obj


def targets_keyid_from_root(meta_dir: Path) -> str:
    root = _load_json(meta_dir / "root.json")
    if root is None:
        raise FileNotFoundError(f"root.json missing in {meta_dir} (run scripts/gen_keys.sh)")
    return root["signed"]["roles"]["targets"]["keyids"][0]


# ---------------------------------------------------------------------------
# ingest
# ---------------------------------------------------------------------------
def ingest(tar_path: Path | str, force: bool = False) -> Dict[str, Any]:
    tar_path = Path(tar_path)
    ecu, ver, stem = parse_stem(tar_path.name)
    with LOCK:
        cat = load_catalog()
        if stem in cat and not force:
            print(f"[release] {stem} already ingested (use --force to rebuild)")
            return cat[stem]

    t_all = time.perf_counter()
    work = Path(tempfile.mkdtemp(prefix=f".ingest_{stem}_", dir=str(IMAGE_REPO)))
    try:
        layout = work / "layout"
        t0 = time.perf_counter()
        canon.safe_extract(tar_path, layout)
        canon.normalize_oci_layout(layout)
        t_extract = time.perf_counter() - t0

        t0 = time.perf_counter()
        IMAGE_STORAGE.mkdir(parents=True, exist_ok=True)
        target_file = IMAGE_STORAGE / f"{stem}.tar"
        th = canon.write_canonical_tar(layout, target_file)
        t_tar = time.perf_counter() - t0

        chunks_map, cm = chunk_layout(layout, CHUNKS_DIR)

        from muca_common import oci
        img = oci.read_image(layout)

        t0 = time.perf_counter()
        signed = {
            "_type": "targets",
            "version": 1,
            "expires": expires_days(settings.env_int("MUCA_CCM_EXPIRES_DAYS", 365)),
            "image": stem,
            "ecu": ecu,
            "image_version": ver,
            "algo": cm["algo"],
            "layers": [l["digest"] for l in img["layers"]],
            "chunks": chunks_map,
        }
        body = canon.canonical_json_bytes(signed)
        t_serialize = time.perf_counter() - t0

        t0 = time.perf_counter()
        priv_path, _ = ecu_key_paths(ecu)
        kid, _ = ecu_keyobj(ecu)
        priv = crypto.load_private_key(priv_path)
        ccm = {"signatures": [{"keyid": kid, "sig": crypto.sign_ed25519_hex(priv, signed)}], "signed": signed}
        t_sign = time.perf_counter() - t0

        rel = Path("targets") / ecu / f"{ecu}_image" / f"{stem}.json"
        for meta_dir in (IMAGE_META, DIRECTOR_META):
            _write_json(meta_dir / rel, ccm)

        entry = {
            "stem": stem, "ecu": ecu, "version": ver,
            "target": {"hashes": {"sha256": th["sha256"], "sha512": th["sha512"]}, "length": th["length"]},
            "ccm_path": rel.as_posix(),
            "layers": signed["layers"],
            "metrics": {
                "total_chunks": cm["total_chunks"], "new_chunks": cm["created_chunks"],
                "new_chunk_bytes": cm["created_bytes"], "input_bytes": cm["input_bytes"],
                "ccm_bytes": len(body), "avg_chunk": cm["algo"]["avg"],
                "extract_normalize_sec": t_extract, "canonical_tar_sec": t_tar,
                "chunk_and_hash_sec": cm["chunking_sec"], "ccm_serialize_sec": t_serialize,
                "ccm_sign_sec": t_sign, "total_sec": time.perf_counter() - t_all,
            },
            "ingested_at": datetime.now(timezone.utc).isoformat(),
        }
        with LOCK:
            cat = load_catalog()
            cat[stem] = entry
            _write_json(CATALOG, cat)
        print(f"[release] ingested {stem}: chunks={cm['total_chunks']} new={cm['created_chunks']} "
              f"ccm={len(body)}B target={th['length']}B")
        return entry
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# activate
# ---------------------------------------------------------------------------
def _update_top_targets(meta_dir: Path, entry: Dict[str, Any]) -> int:
    path = meta_dir / "targets.json"
    doc = _load_json(path) or {"signatures": [], "signed": {}}
    s = doc.setdefault("signed", {})
    s["_type"] = "targets"
    s.setdefault("spec_version", "1.0.0")
    targets = s.setdefault("targets", {})
    for name in list(targets):
        try:
            if parse_stem(name)[0] == entry["ecu"]:
                del targets[name]
        except ValueError:
            pass
    targets[entry["stem"]] = entry["target"]

    deleg = s.setdefault("delegations", {"keys": {}, "roles": []})
    kid, kobj = ecu_keyobj(entry["ecu"])
    deleg.setdefault("keys", {})[kid] = kobj
    roles = deleg.setdefault("roles", [])
    role = next((r for r in roles if r.get("name") == entry["ecu"]), None)
    if role is None:
        role = {"name": entry["ecu"]}
        roles.append(role)
    role.update({"keyids": [kid], "paths": [f"{entry['ecu']}/*"], "terminating": False, "threshold": 1})

    s["version"] = int(s.get("version", 0)) + 1
    s["expires"] = expires_days(settings.env_int("MUCA_IMAGE_TARGETS_EXPIRES_DAYS", 365))
    priv = crypto.load_private_key(KEYS / "targets.pem")
    doc["signatures"] = [{"keyid": targets_keyid_from_root(meta_dir), "sig": crypto.sign_ed25519_hex(priv, s)}]
    _write_json(path, doc)
    return s["version"]


def set_rollback_authorization(ecu: str, stem: Optional[str]) -> None:
    auth = _load_json(ROLLBACK_AUTH, {}) or {}
    if stem:
        auth[ecu] = stem
    else:
        auth.pop(ecu, None)
    _write_json(ROLLBACK_AUTH, auth)


def activate(stem: str, rollback_authorized: bool = False) -> Dict[str, Any]:
    with LOCK:
        cat = load_catalog()
        if stem not in cat:
            raise KeyError(f"{stem} not ingested")
        entry = cat[stem]
        v_img = _update_top_targets(IMAGE_META, entry)
        v_dir = _update_top_targets(DIRECTOR_META, entry)
        set_rollback_authorization(entry["ecu"], stem if rollback_authorized else None)
        active = _load_json(IMAGE_REPO / "active.json", {}) or {}
        active[entry["ecu"]] = {"stem": stem, "rollback_authorized": rollback_authorized,
                                "image_targets_version": v_img, "director_targets_version": v_dir,
                                "at": datetime.now(timezone.utc).isoformat()}
        _write_json(IMAGE_REPO / "active.json", active)
    print(f"[release] activated {stem} (image targets v{v_img}, director targets v{v_dir}, rollback_authorized={rollback_authorized})")
    return active[entry["ecu"]]


def current_active(ecu: str) -> Optional[str]:
    a = _load_json(IMAGE_REPO / "active.json", {}) or {}
    return (a.get(ecu) or {}).get("stem")


# ---------------------------------------------------------------------------
# capture / replay (attacker endpoint for the DNS-redirection scenario)
# ---------------------------------------------------------------------------
def capture(name: str) -> Path:
    """Save the currently served Image metadata and the last Director bundle."""
    with LOCK:
        dest = settings.replay_dir() / name
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(IMAGE_META, dest / "image_meta")
        (dest / "director_meta").mkdir(parents=True)
        for f in ("timestamp.json", "snapshot.json", "targets_per_vehicle.json"):
            src = DIRECTOR_META / f
            if not src.exists():
                raise FileNotFoundError(f"{src} missing: a vehicle must have requested an update before capture")
            shutil.copy2(src, dest / "director_meta" / f)
    print(f"[release] captured bundle '{name}' -> {dest}")
    return dest


def set_replay(name: Optional[str]) -> None:
    rd = settings.replay_dir()
    rd.mkdir(parents=True, exist_ok=True)
    marker = rd / "ACTIVE"
    if name:
        if not (rd / name).is_dir():
            raise KeyError(f"replay bundle '{name}' not found")
        marker.write_text(name, encoding="utf-8")
    elif marker.exists():
        marker.unlink()
    print(f"[release] replay {'ON: ' + name if name else 'OFF'}")


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("ingest"); p.add_argument("tar"); p.add_argument("--force", action="store_true")
    p.add_argument("--activate", action="store_true")
    p = sub.add_parser("activate"); p.add_argument("stem"); p.add_argument("--rollback-authorized", action="store_true")
    sub.add_parser("list")
    p = sub.add_parser("metrics", help="server-side CCM generation metrics of every ingested release (A2-2) as CSV")
    p.add_argument("--out", default="-")
    p = sub.add_parser("capture"); p.add_argument("name")
    p = sub.add_parser("replay"); p.add_argument("name", nargs="?")
    a = ap.parse_args()
    if a.cmd == "ingest":
        e = ingest(a.tar, a.force)
        if a.activate:
            activate(e["stem"])
            _regen_image_meta()
    elif a.cmd == "activate":
        activate(a.stem, a.rollback_authorized)
        _regen_image_meta()
    elif a.cmd == "list":
        cat = load_catalog()
        for k, v in sorted(cat.items()):
            print(f"{k}\t{v['target']['length']}\tchunks={v['metrics']['total_chunks']}\tccm={v['metrics']['ccm_bytes']}B")
    elif a.cmd == "metrics":
        import csv
        cat = load_catalog()
        cols = ["stem", "target_bytes", "total_chunks", "new_chunks", "new_chunk_bytes", "ccm_bytes", "avg_chunk",
                "extract_normalize_sec", "canonical_tar_sec", "chunk_and_hash_sec", "ccm_serialize_sec",
                "ccm_sign_sec", "total_sec", "ingested_at"]
        f = sys.stdout if a.out == "-" else open(a.out, "w", newline="")
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for k, v in sorted(cat.items()):
            w.writerow(dict(v["metrics"], stem=k, target_bytes=v["target"]["length"], ingested_at=v.get("ingested_at")))
        if f is not sys.stdout:
            f.close()
    elif a.cmd == "capture":
        capture(a.name)
    elif a.cmd == "replay":
        set_replay(a.name)


def _regen_image_meta() -> None:
    from utils.snapshot import generate_snapshot
    from utils.timestamp import generate_timestamp
    with LOCK:
        generate_snapshot()
        generate_timestamp()


if __name__ == "__main__":
    main()
