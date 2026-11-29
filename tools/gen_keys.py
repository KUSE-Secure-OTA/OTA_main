#!/usr/bin/env python3
"""Generate all Uptane signing keys and root metadata for a fresh deployment.

Creates (skips existing files unless --force):
  root_keys/{root1,root2,root3}.pem (+_pub)       RSA root keys (threshold 2, see root.py)
  root_keys/{snapshot,targets,timestamp}.pem (+_pub)  Ed25519 role keys
  Director/keys/, OTA_Director_Server/keys/       copies of the role keys
  OTA_Director_Server/keys/<ecu>.pem (+_pub)      delegated-Targets (CCM) keys per ECU
  Director/meta/root.json, Image_Repo/meta/root.json   via root.py
  Primary_ECU/root.json, Primary_ECU/meta/root.json    vehicle copies
  Primary_ECU/ed25519_private_key.pem, vvm.json, root_vvm.json  via make_vvm.py
  Director/meta/root_vvm.json

Private keys are git-ignored. Distribute the same files to the server and the vehicle
(``scripts/pack_vehicle_bundle.sh``).
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

REPO = Path(__file__).resolve().parents[1]
PY = sys.executable


def _write_pair(priv, priv_path: Path, force: bool) -> None:
    if priv_path.exists() and not force:
        print(f"[keys] keep {priv_path.relative_to(REPO)}")
        return
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    priv_path.write_bytes(priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
    priv_path.chmod(0o600)
    pub = priv.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    priv_path.with_name(priv_path.stem + "_pub.pem").write_bytes(pub)
    print(f"[keys] wrote {priv_path.relative_to(REPO)}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true", help="regenerate keys that already exist")
    ap.add_argument("--ecus", default="ivi,cluster")
    a = ap.parse_args()

    rk = REPO / "root_keys"
    for i in (1, 2, 3):
        _write_pair(rsa.generate_private_key(65537, 2048), rk / f"root{i}.pem", a.force)
    for role in ("snapshot", "targets", "timestamp"):
        _write_pair(ed25519.Ed25519PrivateKey.generate(), rk / f"{role}.pem", a.force)
    for dst in (REPO / "Director" / "keys", REPO / "OTA_Director_Server" / "keys"):
        dst.mkdir(parents=True, exist_ok=True)
        for role in ("snapshot", "targets", "timestamp"):
            for suf in ("", "_pub"):
                shutil.copy2(rk / f"{role}{suf}.pem", dst / f"{role}{suf}.pem")
    for ecu in a.ecus.split(","):
        _write_pair(ed25519.Ed25519PrivateKey.generate(), REPO / "OTA_Director_Server" / "keys" / f"{ecu}.pem", a.force)

    (REPO / "OTA_Director_Server" / "Image_Repo" / "meta").mkdir(parents=True, exist_ok=True)
    (REPO / "Director" / "meta").mkdir(parents=True, exist_ok=True)
    subprocess.run([PY, "root.py"], cwd=REPO, check=True)
    shutil.copy2(REPO / "Director/meta/root.json", REPO / "Primary_ECU/root.json")
    (REPO / "Primary_ECU/meta").mkdir(exist_ok=True)
    shutil.copy2(REPO / "OTA_Director_Server/Image_Repo/meta/root.json", REPO / "Primary_ECU/meta/root.json")
    print("[keys] root metadata written (Director, Image, vehicle copies)")

    ecu_dir = REPO / "Primary_ECU"
    if a.force:
        for f in ("ed25519_private_key.pem", "root_rsa_private_key.pem"):
            (ecu_dir / f).unlink(missing_ok=True)
    subprocess.run([PY, "make_vvm.py"], cwd=ecu_dir, check=True, stdout=subprocess.DEVNULL)
    shutil.copy2(ecu_dir / "root_vvm.json", REPO / "Director/meta/root_vvm.json")
    shutil.copy2(ecu_dir / "vvm.json", ecu_dir / "vvm.factory.json")  # factory state for experiments/r5/prepare.py --fresh
    print("[keys] VVM key, vvm.json (installed ivi_0.0.0) and root_vvm.json written")


if __name__ == "__main__":
    main()
