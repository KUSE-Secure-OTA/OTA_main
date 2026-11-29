"""Signing / verification helpers (Ed25519 hex signatures, RSA-PSS root keys)."""
from __future__ import annotations

import binascii
import hashlib
from pathlib import Path
from typing import Any, Dict, Iterable, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding

from .canon import canonical_json_bytes


class SignatureError(Exception):
    pass


def load_private_key(path: Path | str):
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"private key not found: {p}")
    return serialization.load_pem_private_key(p.read_bytes(), password=None)


def ed25519_pub_hex_from_pem(path: Path | str) -> str:
    pub = serialization.load_pem_public_key(Path(path).read_bytes())
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return raw.hex()


def ed25519_pub_hex_from_private(priv) -> str:
    raw = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return raw.hex()


def ed25519_keyobj(pub_hex: str, hash_algs: Iterable[str] = ("sha256", "sha512")) -> Dict[str, Any]:
    return {
        "keytype": "ed25519",
        "scheme": "ed25519",
        "keyid_hash_algorithms": list(hash_algs),
        "keyval": {"public": pub_hex},
    }


def keyid(keyobj: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json_bytes(keyobj)).hexdigest()


def sign_ed25519_hex(priv, signed: Dict[str, Any]) -> str:
    return binascii.hexlify(priv.sign(canonical_json_bytes(signed))).decode("ascii")


def keydb_from_root(root_doc: Dict[str, Any]) -> Dict[str, Any]:
    signed = root_doc["signed"]
    keys = {kid: {"keytype": k.get("keytype"), "public": k["keyval"]["public"]} for kid, k in signed["keys"].items()}
    roles = {name: {"threshold": int(r["threshold"]), "keyids": list(r["keyids"])} for name, r in signed["roles"].items()}
    return {"keys": keys, "roles": roles}


def _verify_one(keytype: str, public: str, sig: bytes, data: bytes) -> bool:
    try:
        if keytype == "ed25519":
            ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(sig, data)
            return True
        if keytype == "rsa":
            pub = serialization.load_pem_public_key(public.encode("utf-8"))
            pub.verify(sig, data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
            return True
    except (InvalidSignature, ValueError):
        return False
    return False


def verify_threshold(meta: Dict[str, Any], keys: Dict[str, Dict[str, str]], allowed_keyids: Iterable[str],
                     threshold: int, role: Optional[str] = None) -> int:
    """Count valid signatures from distinct allowed keys; raise SignatureError below threshold."""
    data = canonical_json_bytes(meta["signed"])
    allowed = set(allowed_keyids)
    good = set()
    for s in meta.get("signatures") or []:
        kid = s.get("keyid")
        if kid not in allowed or kid in good or kid not in keys:
            continue
        try:
            sig = bytes.fromhex(s.get("sig", ""))
        except ValueError:
            continue
        if _verify_one(keys[kid].get("keytype"), keys[kid]["public"], sig, data):
            good.add(kid)
    if len(good) < max(1, int(threshold)):
        raise SignatureError(f"{role or meta['signed'].get('_type')}: {len(good)} valid signature(s), threshold {threshold}")
    return len(good)


def verify_role(meta: Dict[str, Any], keydb: Dict[str, Any], role: str) -> int:
    if role not in keydb["roles"]:
        raise SignatureError(f"role '{role}' not in root")
    r = keydb["roles"][role]
    return verify_threshold(meta, keydb["keys"], r["keyids"], r["threshold"], role)
