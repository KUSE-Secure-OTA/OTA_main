#!/usr/bin/env python3
"""Vehicle-state tool for experiments (manuscript VI-A: reset before every run).

  provision --image ivi_1.0.0 [--load]   make <image> the installed version: verify its Image
                                          metadata + CCM, download/verify all its chunks into the
                                          chunk storage, add them to the chunk history, commit the
                                          VVM (re-signed); --load also loads it into podman
  history-add --image ivi_2.0.0           add the CCM chunks of an image to the history only
  protected --unit NAME --path P [--path P2] [--approved D] [--revoke D ...]
                                          define/replace a protected content unit
  protected-from-image --unit NAME --path P --image STEM --as approved|revoked
                                          use the layer that supplies P in STEM (needs chunks)
  init-trust                              empty trusted-metadata store (stateful baseline)
  snapshot NAME / restore NAME            save/restore vvm.json, state/ and chunk storage
                                          (experiments/r5/states/NAME); prints checksums
  checksum                                sha256 over vvm.json + state/*.json + chunk list

Run from anywhere; uses config/muca.env like Prime_ECU.py.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

ECU_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ECU_DIR))
os.chdir(ECU_DIR)

from ecu import vconfig  # noqa: E402
from ecu import vvm as vvm_mod  # noqa: E402
from ecu.history import ChunkHistory, ProtectedContent, ccm_chunks  # noqa: E402
from ecu.installer import Installer  # noqa: E402
from ecu.trusted_store import TrustedStore  # noqa: E402
from ecu.verifier import Verifier  # noqa: E402
from muca_common import oci, settings  # noqa: E402

import urllib3  # noqa: E402
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

CFG = vconfig.load()
STATES = settings.env_path("MUCA_STATES_DIR", settings.REPO_ROOT / "experiments" / "r5" / "states")


def _image_meta(inst: Installer, base: str, stem: str):
    """Fetch and verify Image repository metadata, return (targets_meta, ccm)."""
    v = Verifier(CFG.director_root, CFG.image_root)
    ts = json.loads(inst.fetch(base, "meta/timestamp.json"))
    _, _, targets = v.verify_image(ts, lambda rel: inst.fetch(base, rel))
    ecu = stem.rsplit("_", 1)[0]
    rel = f"targets/{ecu}/{ecu}_image/{stem}.json"
    ccm = json.loads(inst.fetch(base, f"meta/{rel}"))
    v.verify_ccm(ccm, targets, ecu, stem)
    return targets, ccm


def _target_info(inst, base, stem, targets):
    info = (targets["signed"].get("targets") or {}).get(stem)
    if info is None:
        # not the active release: use the server catalog entry served next to the metadata
        raise SystemExit(f"{stem} is not in the current Image targets; activate it on the server first")
    return info


def cmd_provision(a):
    base = a.base_url or settings.public_repo_url()
    inst = Installer(download_dir=CFG.download_dir, https_verify=CFG.https_verify)
    targets, ccm = _image_meta(inst, base, a.image)
    info = _target_info(inst, base, a.image, targets)
    plan = inst.plan_transfer(ccm, [], "dedup")
    inst.transfer(base, plan["to_download"])
    layout = inst.reassemble(ccm, a.image)
    tar, got = inst.canonical_target(layout, a.image)
    inst.check_target(got, info)
    n = ChunkHistory(CFG.state_dir / "chunk_history.json").commit(ccm_chunks(ccm))
    ecu = a.image.rsplit("_", 1)[0]
    vvm_mod.update_and_sign(CFG.vvm_path, CFG.vvm_key, ecu, a.image, info)
    if a.load:
        inst.install(tar, ecu, a.image.rsplit("_", 1)[1])
    ProtectedContent(CFG.state_dir / "protected_content.json").commit(layout)
    inst.cleanup_candidate(a.image)
    print(f"[state] installed={a.image} history={n} chunks, downloaded={plan['n_download']}")


def cmd_history_add(a):
    base = a.base_url or settings.public_repo_url()
    inst = Installer(download_dir=CFG.download_dir, https_verify=CFG.https_verify)
    ecu = a.image.rsplit("_", 1)[0]
    ccm = json.loads(inst.fetch(base, f"meta/targets/{ecu}/{ecu}_image/{a.image}.json"))
    n = ChunkHistory(CFG.state_dir / "chunk_history.json").commit(ccm_chunks(ccm))
    if a.with_chunks:
        inst.transfer(base, inst.plan_transfer(ccm, [], "dedup")["to_download"])
    print(f"[state] history now {n} chunks")


def _set_unit(name, paths, approved=None, revoke=None, add_revoke=None):
    pc = ProtectedContent(CFG.state_dir / "protected_content.json")
    pol = pc.load()
    units = [u for u in pol.get("units", []) if u.get("name") != name]
    old = next((u for u in pol.get("units", []) if u.get("name") == name), {})
    unit = {"name": name, "paths": paths or old.get("paths", []),
            "approved_layer": approved if approved is not None else old.get("approved_layer"),
            "revoked_layers": revoke if revoke is not None else list(old.get("revoked_layers", []))}
    for d in add_revoke or []:
        if d not in unit["revoked_layers"]:
            unit["revoked_layers"].append(d)
    units.append(unit)
    CFG.state_dir.mkdir(parents=True, exist_ok=True)
    (CFG.state_dir / "protected_content.json").write_text(json.dumps({"units": units}, indent=1))
    print(f"[state] protected unit {json.dumps(unit)}")


def cmd_protected(a):
    _set_unit(a.unit, a.path, a.approved, a.revoke)


def cmd_protected_from_image(a):
    base = a.base_url or settings.public_repo_url()
    inst = Installer(download_dir=CFG.download_dir, https_verify=CFG.https_verify)
    ecu = a.image.rsplit("_", 1)[0]
    ccm = json.loads(inst.fetch(base, f"meta/targets/{ecu}/{ecu}_image/{a.image}.json"))
    inst.transfer(base, inst.plan_transfer(ccm, [], "dedup")["to_download"])
    layout = inst.reassemble(ccm, a.image)
    img = oci.read_image(layout)
    dig = oci.effective_layer_for(layout, img["layers"], a.path[0])
    inst.cleanup_candidate(a.image)
    if not dig:
        raise SystemExit(f"{a.path[0]} not present in {a.image}")
    if a.as_ == "approved":
        _set_unit(a.unit, a.path, approved=dig)
    else:
        _set_unit(a.unit, a.path, add_revoke=[dig])


def _state_files():
    files = [CFG.vvm_path] + sorted(CFG.state_dir.glob("*.json"))
    return [f for f in files if f.exists()]


def checksum() -> str:
    h = hashlib.sha256()
    for f in _state_files():
        h.update(f.name.encode() + b"\0" + f.read_bytes())
    cd = CFG.download_dir / "chunk_storage"
    names = sorted(p.name for p in cd.iterdir()) if cd.exists() else []
    h.update("\n".join(names).encode())
    return h.hexdigest()


def cmd_snapshot(a):
    d = STATES / a.name
    shutil.rmtree(d, ignore_errors=True)
    (d / "state").mkdir(parents=True)
    shutil.copy2(CFG.vvm_path, d / "vvm.json")
    for f in CFG.state_dir.glob("*.json"):
        shutil.copy2(f, d / "state" / f.name)
    cd = CFG.download_dir / "chunk_storage"
    if cd.exists():
        shutil.copytree(cd, d / "chunk_storage", copy_function=os.link if a.hardlink else shutil.copy2)
    cs = checksum()
    (d / "CHECKSUM").write_text(cs)
    print(f"[state] snapshot {a.name} checksum={cs}")


def cmd_restore(a):
    d = STATES / a.name
    if not d.exists():
        raise SystemExit(f"no snapshot {d}")
    shutil.copy2(d / "vvm.json", CFG.vvm_path)
    shutil.rmtree(CFG.state_dir, ignore_errors=True)
    shutil.copytree(d / "state", CFG.state_dir)
    cd = CFG.download_dir / "chunk_storage"
    shutil.rmtree(cd, ignore_errors=True)
    if (d / "chunk_storage").exists():
        shutil.copytree(d / "chunk_storage", cd, copy_function=os.link)
    else:
        cd.mkdir(parents=True)
    for p in CFG.download_dir.iterdir():  # leftovers of previous candidates
        if p.name not in ("chunk_storage",) and p.name != "static_out":
            shutil.rmtree(p, ignore_errors=True) if p.is_dir() else p.unlink(missing_ok=True)
    cs = checksum()
    exp = (d / "CHECKSUM").read_text().strip() if (d / "CHECKSUM").exists() else ""
    print(json.dumps({"restored": a.name, "checksum": cs, "matches_snapshot": cs == exp}))
    if exp and cs != exp:
        raise SystemExit(2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("provision"); p.add_argument("--image", required=True); p.add_argument("--load", action="store_true")
    p = sub.add_parser("history-add"); p.add_argument("--image", required=True); p.add_argument("--with-chunks", action="store_true")
    p = sub.add_parser("protected"); p.add_argument("--unit", required=True); p.add_argument("--path", action="append", required=True)
    p.add_argument("--approved"); p.add_argument("--revoke", action="append")
    p = sub.add_parser("protected-from-image"); p.add_argument("--unit", required=True); p.add_argument("--path", action="append", required=True)
    p.add_argument("--image", required=True); p.add_argument("--as", dest="as_", choices=["approved", "revoked"], required=True)
    sub.add_parser("init-trust")
    p = sub.add_parser("snapshot"); p.add_argument("name"); p.add_argument("--hardlink", action="store_true")
    p = sub.add_parser("restore"); p.add_argument("name")
    sub.add_parser("checksum")
    a = ap.parse_args()
    if a.cmd == "provision":
        cmd_provision(a)
    elif a.cmd == "history-add":
        cmd_history_add(a)
    elif a.cmd == "protected":
        cmd_protected(a)
    elif a.cmd == "protected-from-image":
        cmd_protected_from_image(a)
    elif a.cmd == "init-trust":
        TrustedStore.init_empty(CFG.state_dir / "trusted_metadata.json")
        print("[state] trusted store initialised")
    elif a.cmd == "snapshot":
        cmd_snapshot(a)
    elif a.cmd == "restore":
        cmd_restore(a)
    elif a.cmd == "checksum":
        print(checksum())


if __name__ == "__main__":
    main()
