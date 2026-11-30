"""Persistent trusted-metadata state for the *stateful* Uptane baseline (R5 A1).

Per repository (director / image) and role (root, timestamp, snapshot, targets, and each
delegated Targets document) the vehicle stores the last trusted ``version``, the
SHA-256 of the canonical ``signed`` body and ``expires``.

Rules (applied after signature/expiry/consistency checks succeed):
  new.version <  stored.version                    -> METADATA_ROLLBACK
  new.version == stored.version, different content -> METADATA_SAME_VERSION_MISMATCH
  otherwise accepted; the new state is staged and committed atomically
  (tmp file + fsync + rename) once *all* metadata of the update cycle verified —
  i.e. at metadata-verification time, not at installation time (Uptane behaviour; R5 decision:
  the evaluation covers verification up to, not including, installation).
Root is the provisioned local root metadata of each repository (no rotation in the prototype);
its version is stored and checked like the other roles.

Missing or corrupt state file -> fail closed (TRUSTED_STATE_MISSING / TRUSTED_STATE_CORRUPT).
Provision an empty store once with ``Prime_ECU.py --init-trusted-store``.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict

from .verifier import MetadataError, signed_digest

SCHEMA = 1


class TrustedStore:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.state: Dict[str, Any] = {}
        self.pending: Dict[str, Dict[str, Any]] = {}

    @staticmethod
    def init_empty(path: Path) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write(p, {"schema": SCHEMA, "repos": {"director": {}, "image": {}}})

    def load(self) -> None:
        if not self.path.exists():
            raise MetadataError("TRUSTED_STATE_MISSING", f"{self.path} (provision with --init-trusted-store)")
        try:
            st = json.loads(self.path.read_text(encoding="utf-8"))
            if st.get("schema") != SCHEMA or not isinstance(st.get("repos"), dict):
                raise ValueError("bad schema")
        except Exception as e:
            raise MetadataError("TRUSTED_STATE_CORRUPT", f"{self.path}: {e}")
        self.state = st

    def check(self, repo: str, role: str, meta: Dict[str, Any]) -> None:
        new_v = int(meta["signed"].get("version", 0))
        digest = signed_digest(meta)
        cur = (self.state["repos"].get(repo) or {}).get(role)
        if cur is not None:
            if new_v < int(cur["version"]):
                raise MetadataError("METADATA_ROLLBACK", f"{repo}/{role} version {new_v} < trusted {cur['version']}")
            if new_v == int(cur["version"]) and digest != cur["sha256"]:
                raise MetadataError("METADATA_SAME_VERSION_MISMATCH", f"{repo}/{role} version {new_v} with different content")
        self.pending.setdefault(repo, {})[role] = {
            "version": new_v, "sha256": digest, "expires": meta["signed"].get("expires")}

    def commit(self) -> int:
        """Write staged state atomically; return the file size in bytes."""
        for repo, roles in self.pending.items():
            self.state["repos"].setdefault(repo, {}).update(roles)
        self.pending = {}
        _atomic_write(self.path, self.state)
        return self.path.stat().st_size


def _atomic_write(path: Path, obj: Any) -> None:
    tmp = path.with_name(path.name + ".tmp")
    data = json.dumps(obj, indent=1, sort_keys=True).encode("utf-8")
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    try:
        dfd = os.open(str(path.parent), os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass
