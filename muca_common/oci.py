"""OCI image layout helpers (manifest resolution, effective-path analysis with whiteouts)."""
from __future__ import annotations

import json
import tarfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}


def blob_path(layout: Path | str, digest: str) -> Path:
    algo, hexd = digest.split(":", 1)
    return Path(layout) / "blobs" / algo / hexd


def _read_json(layout: Path, digest: str) -> Dict[str, Any]:
    return json.loads(blob_path(layout, digest).read_text(encoding="utf-8"))


def read_image(layout: Path | str, platform_arch: Optional[str] = None) -> Dict[str, Any]:
    """Resolve index.json -> image manifest -> config; returns ordered layer descriptors."""
    layout = Path(layout)
    index = json.loads((layout / "index.json").read_text(encoding="utf-8"))
    desc = index["manifests"][0]
    manifest = _read_json(layout, desc["digest"])
    depth = 0
    while manifest.get("mediaType") in INDEX_TYPES or "manifests" in manifest:
        cands = manifest["manifests"]
        chosen = None
        if platform_arch:
            chosen = next((m for m in cands if (m.get("platform") or {}).get("architecture") == platform_arch), None)
        chosen = chosen or next((m for m in cands if blob_path(layout, m["digest"]).exists()), cands[0])
        desc = chosen
        manifest = _read_json(layout, desc["digest"])
        depth += 1
        if depth > 4:
            raise ValueError("index nesting too deep")
    return {
        "manifest_digest": desc["digest"],
        "manifest": manifest,
        "config_digest": manifest["config"]["digest"],
        "layers": [{"digest": l["digest"], "mediaType": l.get("mediaType", ""), "size": l.get("size")} for l in manifest["layers"]],
    }


def _norm(name: str) -> str:
    name = name.replace("\\", "/")
    while name.startswith("./"):
        name = name[2:]
    name = name.lstrip("/")
    return name.rstrip("/")


def _layer_effect(layer_tar: Path, path: str) -> Optional[str]:
    """Effect of one layer on ``path`` (normalised, no leading '/').

    Returns 'supplies' if the layer contains the path itself, 'removes' if the layer
    deletes it (whiteout, opaque directory or a non-directory replacing an ancestor),
    or None if the layer does not touch it.
    """
    result = None
    with tarfile.open(layer_tar, "r:*") as tf:
        for m in tf:
            name = _norm(m.name)
            if not name:
                continue
            base = name.rsplit("/", 1)[-1]
            parent = name.rsplit("/", 1)[0] if "/" in name else ""
            if base == ".wh..wh..opq":
                if path.startswith(parent + "/") if parent else True:
                    # opaque dir hides lower content; the same layer may still supply the path
                    result = result or "removes"
                continue
            if base.startswith(".wh."):
                removed = (parent + "/" if parent else "") + base[4:]
                if path == removed or path.startswith(removed + "/"):
                    result = result or "removes"
                continue
            if name == path:
                return "supplies"
            if not m.isdir() and path.startswith(name + "/"):
                result = "removes"
    return result


def effective_layer_for(layout: Path | str, layers: List[Dict[str, Any]], path: str) -> Optional[str]:
    """Digest of the layer that supplies ``path`` in the final filesystem (None if absent).

    Layers are applied in manifest order, so the topmost layer that touches the path
    decides: scanning top-down stops at the first layer that supplies or removes it.
    """
    p = _norm(path)
    for layer in reversed(layers):
        eff = _layer_effect(blob_path(layout, layer["digest"]), p)
        if eff == "supplies":
            return layer["digest"]
        if eff == "removes":
            return None
    return None


def effective_layers_for(layout: Path | str, layers: List[Dict[str, Any]], paths: Iterable[str]) -> Dict[str, Optional[str]]:
    return {p: effective_layer_for(layout, layers, p) for p in paths}
