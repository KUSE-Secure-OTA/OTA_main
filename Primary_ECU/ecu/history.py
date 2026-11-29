"""Vehicle-local MUCA histories and policies (manuscript IV-A, V-A2).

chunk_history.json      cumulative set of chunk hashes of successfully installed images
protected_content.json  policy-designated protected content units:
    {"units": [{"name": "...", "paths": ["/usr/local/bin/verify-probe"],
                "approved_layer": "sha256:...", "revoked_layers": ["sha256:..."]}]}

Policies
  Version upgrade (dV > 0): at least one candidate chunk hash must be absent from the
      history (dC > 0), otherwise NO_NOVEL_CHUNK.
  Rollback / re-installation (dV <= 0): allowed only with the Director-signed
      ``rollback_authorized`` flag, otherwise UNAUTHORIZED_ROLLBACK. Authorisation neither
      creates nor clears security-revoked designations.
  Protected-content regression: after reassembly, if a security-revoked layer of a unit
      is present, the layer that effectively supplies each protected path (after
      overwrites/whiteouts of later layers) must not be revoked, otherwise
      REVOKED_LAYER_EFFECTIVE.
Rejected candidates never modify these files; commit() runs only after installation.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from muca_common import oci

_VER_RE = re.compile(r"_(\d+(?:\.\d+)*)(?:\.[A-Za-z]+)?$")


def version_of(image_name: str) -> Tuple[int, ...]:
    m = _VER_RE.search(Path(image_name).name if "/" in image_name else image_name)
    if not m:
        raise ValueError(f"cannot parse version from {image_name}")
    return tuple(int(x) for x in m.group(1).split("."))


def ccm_chunks(ccm: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for lst in ccm["signed"]["chunks"].values():
        out.extend(lst)
    return out


def _atomic_json(path: Path, obj: Any) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


class ChunkHistory:
    def __init__(self, path: Path):
        self.path = Path(path)

    def load(self) -> Set[str]:
        if not self.path.exists():
            return set()
        return set(json.loads(self.path.read_text(encoding="utf-8")).get("chunks", []))

    def commit(self, chunks: Iterable[str]) -> int:
        h = self.load()
        h.update(chunks)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        _atomic_json(self.path, {"chunks": sorted(h)})
        return len(h)


def evaluate_history(installed_image: Optional[str], target_image: str, candidate_chunks: Iterable[str],
                     history: Set[str], rollback_authorized: bool) -> Dict[str, Any]:
    """Return {'decision', 'reason', 'dV', 'dC', ...} for the composition-history policy."""
    cand = set(candidate_chunks)
    novel = cand - history
    tv = version_of(target_image)
    iv = version_of(installed_image) if installed_image else None
    dv = None if iv is None else (1 if tv > iv else (0 if tv == iv else -1))
    out = {"installed": installed_image, "target": target_image, "dV": dv, "dC": len(novel),
           "candidate_chunks": len(cand), "rollback_authorized": rollback_authorized}
    if dv is not None and dv <= 0:
        if not rollback_authorized:
            out.update(decision="FAIL", reason="UNAUTHORIZED_ROLLBACK")
        else:
            out.update(decision="PASS", reason="AUTHORIZED_ROLLBACK")
        return out
    if len(novel) == 0:
        out.update(decision="FAIL", reason="NO_NOVEL_CHUNK")
    else:
        out.update(decision="PASS", reason="")
    return out


class ProtectedContent:
    def __init__(self, path: Path):
        self.path = Path(path)

    def load(self) -> Dict[str, Any]:
        if not self.path.exists():
            return {"units": []}
        return json.loads(self.path.read_text(encoding="utf-8"))

    def evaluate(self, layout: Path) -> Dict[str, Any]:
        policy = self.load()
        img = oci.read_image(layout)
        layer_digests = [l["digest"] for l in img["layers"]]
        findings = []
        for unit in policy.get("units", []):
            revoked = set(unit.get("revoked_layers") or [])
            present = revoked.intersection(layer_digests)
            if not present:
                continue  # no security-revoked layer in the candidate: nothing to analyse
            eff = oci.effective_layers_for(layout, img["layers"], unit.get("paths") or [])
            for path, dig in eff.items():
                if dig in revoked:
                    findings.append({"unit": unit.get("name"), "path": path, "layer": dig})
        return {"decision": "FAIL" if findings else "PASS",
                "reason": "REVOKED_LAYER_EFFECTIVE" if findings else "",
                "findings": findings, "layers": layer_digests}

    def commit(self, layout: Path) -> Dict[str, Any]:
        """Record the currently approved protected-layer identity of each unit."""
        policy = self.load()
        if not policy.get("units"):
            return policy
        img = oci.read_image(layout)
        for unit in policy["units"]:
            eff = oci.effective_layers_for(layout, img["layers"], unit.get("paths") or [])
            digs = {d for d in eff.values() if d}
            revoked = set(unit.get("revoked_layers") or [])
            if len(digs) == 1 and not (digs & revoked):
                unit["approved_layer"] = digs.pop()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        _atomic_json(self.path, policy)
        return policy
