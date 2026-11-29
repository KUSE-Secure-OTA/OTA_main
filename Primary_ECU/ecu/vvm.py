"""Vehicle Version Manifest (VVM) helpers."""
from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from cryptography.hazmat.primitives import serialization

from muca_common.canon import canonical_json_bytes


def load(path: Path) -> Dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def ecu_serials(vvm: Dict[str, Any]) -> List[str]:
    return [e["ecu_serial"] for e in vvm["signed"]["ecu_version"]]


def installed_image(vvm: Dict[str, Any], ecu: str) -> Optional[str]:
    for e in vvm["signed"]["ecu_version"]:
        if e.get("ecu_serial") == ecu:
            return (e.get("target_image") or {}).get("filename")
    return None


def update_and_sign(path: Path, key_path: Path, ecu: str, image_name: str, image_info: Dict[str, Any]) -> None:
    """Commit the installed image into the VVM and re-sign it (fail closed if the key is missing)."""
    if not Path(key_path).exists():
        raise FileNotFoundError(f"VVM signing key missing: {key_path} (run scripts/gen_keys.sh)")
    vvm = load(path)
    for e in vvm["signed"]["ecu_version"]:
        if e.get("ecu_serial") == ecu:
            e["target_image"] = {"filename": f"{image_name}.tar",
                                 "fileinfo": {"hashes": dict(image_info["hashes"]), "length": image_info["length"]}}
            break
    else:
        raise KeyError(f"ECU {ecu} not in VVM")
    priv = serialization.load_pem_private_key(Path(key_path).read_bytes(), password=None)
    sig = base64.b64encode(priv.sign(canonical_json_bytes(vvm["signed"]))).decode("ascii")
    kid = vvm["signed"].get("keyid") or (vvm.get("signatures") or [{}])[0].get("keyid")
    vvm["signatures"] = [{"keyid": kid, "sig": sig}]
    tmp = Path(path).with_name(Path(path).name + ".tmp")
    tmp.write_text(json.dumps(vvm, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)
