"""Vehicle-side Uptane metadata verification (manuscript III-A, V-A2).

Checks performed (both baseline modes and MUCA):
  Director : signature threshold per role, expiration, timestamp->snapshot->targets
             version links, binding (VIN and ECU identifiers of this vehicle)
  Image    : timestamp (signature, expiration) -> snapshot (hash/length from timestamp,
             signature, expiration, version) -> targets (signature, expiration, version
             from snapshot)
  Cross-repository: every Director target exists in Image targets with identical
             sha256, sha512 and length
  Delegated Targets (CCM, MUCA only): signature by the delegated role keys listed in the
             verified Image targets, expiration, image binding

Every failure raises :class:`MetadataError` with a reason code used in the result log.
Persistent trusted state (stateful baseline) is handled separately in trusted_store.py.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from muca_common import crypto
from muca_common.canon import canonical_json_bytes

JsonMeta = Dict[str, Any]


class MetadataError(Exception):
    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


@dataclass
class VerifyResult:  # kept for compatibility with ecu/updater.py
    ok: bool
    reason: Optional[str] = None


def parse_time(s: str) -> datetime:
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def signed_digest(meta: JsonMeta) -> str:
    return hashlib.sha256(canonical_json_bytes(meta["signed"])).hexdigest()


class Verifier:
    def __init__(self, director_root_path: str | Path = "./root.json", image_root_path: str | Path = "./meta/root.json",
                 now_fn=None):
        self.director_root = json.loads(Path(director_root_path).read_text(encoding="utf-8"))
        self.image_root = json.loads(Path(image_root_path).read_text(encoding="utf-8"))
        self.keydb_director = crypto.keydb_from_root(self.director_root)
        self.keydb_image = crypto.keydb_from_root(self.image_root)
        self._now = now_fn or (lambda: datetime.now(timezone.utc))
        # Root metadata is provisioned locally; verify its self-signature once.
        for name, root, kdb in (("director", self.director_root, self.keydb_director),
                                ("image", self.image_root, self.keydb_image)):
            self._check_role(root, kdb, "root", name)

    # ------------------------------------------------------------------ helpers
    def _check_role(self, meta: JsonMeta, keydb: Dict[str, Any], role: str, repo: str) -> None:
        signed = meta.get("signed") or {}
        if signed.get("_type") != role:
            raise MetadataError("METADATA_TYPE", f"{repo} {role}: _type={signed.get('_type')}")
        try:
            crypto.verify_role(meta, keydb, role)
        except crypto.SignatureError as e:
            raise MetadataError("METADATA_SIGNATURE", f"{repo} {e}")
        exp = signed.get("expires")
        if not exp:
            raise MetadataError("METADATA_EXPIRED", f"{repo} {role}: no expires")
        if self._now() >= parse_time(exp):
            raise MetadataError("METADATA_EXPIRED", f"{repo} {role}: expired at {exp}")

    # ------------------------------------------------------------------ Director
    def verify_director(self, timestamp: JsonMeta, snapshot: JsonMeta, targets: JsonMeta,
                        vin: str, ecu_serials: Iterable[str]) -> List[Dict[str, Any]]:
        kdb = self.keydb_director
        self._check_role(timestamp, kdb, "timestamp", "director")
        self._check_role(snapshot, kdb, "snapshot", "director")
        self._check_role(targets, kdb, "targets", "director")

        snap_ref = (timestamp["signed"].get("meta") or {}).get("snapshot.json") or {}
        if snap_ref.get("version") != snapshot["signed"].get("version"):
            raise MetadataError("METADATA_VERSION_LINK",
                                f"director timestamp->snapshot {snap_ref.get('version')} != {snapshot['signed'].get('version')}")
        tgt_ref = (snapshot["signed"].get("meta") or {}).get("targets.json") or {}
        if tgt_ref.get("version") != targets["signed"].get("version"):
            raise MetadataError("METADATA_VERSION_LINK",
                                f"director snapshot->targets {tgt_ref.get('version')} != {targets['signed'].get('version')}")

        t_vin = targets["signed"].get("vin")
        if t_vin is not None and t_vin != vin:
            raise MetadataError("METADATA_BINDING", f"targets for vin={t_vin}, this vehicle is {vin}")
        serials = set(ecu_serials)
        tlist = targets["signed"].get("targets") or []
        for t in tlist:
            if t.get("ecu") not in serials:
                raise MetadataError("METADATA_BINDING", f"target for unknown ECU '{t.get('ecu')}'")
        return tlist

    # ------------------------------------------------------------------ Image repository
    def verify_image(self, timestamp: JsonMeta, fetch) -> Tuple[JsonMeta, JsonMeta, JsonMeta]:
        """``fetch(path) -> bytes`` downloads metadata from the Image repository."""
        kdb = self.keydb_image
        self._check_role(timestamp, kdb, "timestamp", "image")
        ref = (timestamp["signed"].get("meta") or {}).get("snapshot.json") or {}

        raw_snapshot = fetch("meta/snapshot.json")
        hashes = ref.get("hashes") or {}
        if "sha256" not in hashes:
            raise MetadataError("METADATA_HASH_MISMATCH", "image timestamp has no snapshot hash")
        if hashlib.sha256(raw_snapshot).hexdigest() != hashes["sha256"]:
            raise MetadataError("METADATA_HASH_MISMATCH", "image snapshot sha256 differs from timestamp")
        if "length" in ref and ref["length"] != len(raw_snapshot):
            raise MetadataError("METADATA_HASH_MISMATCH", "image snapshot length differs from timestamp")
        snapshot = json.loads(raw_snapshot)
        self._check_role(snapshot, kdb, "snapshot", "image")
        if "version" in ref and ref["version"] != snapshot["signed"].get("version"):
            raise MetadataError("METADATA_VERSION_LINK", "image timestamp->snapshot version")

        targets = json.loads(fetch("meta/targets.json"))
        self._check_role(targets, kdb, "targets", "image")
        tref = (snapshot["signed"].get("meta") or {}).get("targets.json") or {}
        if tref.get("version") != targets["signed"].get("version"):
            raise MetadataError("METADATA_VERSION_LINK",
                                f"image snapshot->targets {tref.get('version')} != {targets['signed'].get('version')}")
        return timestamp, snapshot, targets

    # ------------------------------------------------------------------ cross check
    @staticmethod
    def cross_check(director_targets: List[Dict[str, Any]], image_targets: JsonMeta) -> List[Dict[str, Any]]:
        img = image_targets["signed"].get("targets") or {}
        for t in director_targets:
            name = t["images"]["image_name"]
            d_info = t["images"]["image_info"]
            i_info = img.get(name)
            if i_info is None:
                raise MetadataError("CROSS_CHECK_MISMATCH", f"{name} not in Image targets")
            for alg in ("sha256", "sha512"):
                if d_info["hashes"].get(alg) != i_info["hashes"].get(alg):
                    raise MetadataError("CROSS_CHECK_MISMATCH", f"{name} {alg} differs")
            if d_info.get("length") != i_info.get("length"):
                raise MetadataError("CROSS_CHECK_MISMATCH", f"{name} length differs")
        return director_targets

    # ------------------------------------------------------------------ delegated CCM
    def verify_ccm(self, ccm: JsonMeta, image_targets: JsonMeta, role: str, image_name: str) -> JsonMeta:
        deleg = image_targets["signed"].get("delegations") or {}
        r = next((x for x in deleg.get("roles") or [] if x.get("name") == role), None)
        if r is None:
            raise MetadataError("CCM_SIGNATURE", f"no delegated role '{role}' in Image targets")
        keys = {kid: {"keytype": k.get("keytype"), "public": k["keyval"]["public"]}
                for kid, k in (deleg.get("keys") or {}).items()}
        try:
            crypto.verify_threshold(ccm, keys, r.get("keyids") or [], int(r.get("threshold", 1)), f"delegated {role}")
        except crypto.SignatureError as e:
            raise MetadataError("CCM_SIGNATURE", str(e))
        s = ccm.get("signed") or {}
        if s.get("expires") and self._now() >= parse_time(s["expires"]):
            raise MetadataError("METADATA_EXPIRED", f"CCM {image_name} expired")
        if s.get("image") not in (None, image_name):
            raise MetadataError("CCM_BINDING", f"CCM describes {s.get('image')}, target is {image_name}")
        if not isinstance(s.get("chunks"), dict):
            raise MetadataError("CCM_FORMAT", "CCM has no chunks map")
        return ccm
