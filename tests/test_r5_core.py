"""Unit tests for the R5 verification logic (run: .venv/bin/python -m pytest tests)."""
from __future__ import annotations

import copy
import io
import json
import sys
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "Primary_ECU"))

from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402

from muca_common import canon, crypto, oci  # noqa: E402
from ecu.history import evaluate_history, ProtectedContent  # noqa: E402
from ecu.trusted_store import TrustedStore  # noqa: E402
from ecu.verifier import MetadataError, Verifier  # noqa: E402


def _exp(days=1):
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------- canonical tar
def _layout(d: Path, payload: bytes = b"x" * 1000):
    (d / "blobs" / "sha256").mkdir(parents=True)
    (d / "blobs" / "sha256" / "aa").write_text('{"schemaVersion":2,"config":{"digest":"sha256:cc"},"layers":[{"digest":"sha256:ll"}]}')
    (d / "blobs" / "sha256" / "cc").write_text("{}")
    (d / "blobs" / "sha256" / "ll").write_bytes(payload)
    (d / "index.json").write_text('{"schemaVersion":2,"manifests":[{"digest":"sha256:aa","annotations":{"a":"b"}}]}')
    (d / "oci-layout").write_text('{"imageLayoutVersion": "1.0.0"}')
    (d / "manifest.json").write_text("[]")


def test_canonical_tar_is_deterministic(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    _layout(a)
    _layout(b)
    canon.normalize_oci_layout(a)
    canon.normalize_oci_layout(b)
    # pre-existing docker manifest replaced by the canonical Docker-compatible one
    assert json.loads((a / "manifest.json").read_text()) == [
        {"Config": "blobs/sha256/cc", "Layers": ["blobs/sha256/ll"], "RepoTags": ["localhost/muca-candidate:latest"]}]
    ha = canon.write_canonical_tar(a, tmp_path / "a.tar")
    hb = canon.write_canonical_tar(b, tmp_path / "b.tar")
    assert ha == hb
    assert ha == canon.file_hashes(tmp_path / "a.tar")


# ---------------------------------------------------------------- trusted store (A1)
def _meta(version, body="x"):
    return {"signed": {"_type": "targets", "version": version, "expires": _exp(), "body": body}, "signatures": []}


def test_trusted_store_rules(tmp_path):
    p = tmp_path / "trusted.json"
    st = TrustedStore(p)
    with pytest.raises(MetadataError) as e:
        st.load()
    assert e.value.reason == "TRUSTED_STATE_MISSING"
    TrustedStore.init_empty(p)
    st.load()
    st.check("director", "targets", _meta(5))
    size = st.commit()
    assert size > 0

    st = TrustedStore(p); st.load()
    with pytest.raises(MetadataError) as e:
        st.check("director", "targets", _meta(4))
    assert e.value.reason == "METADATA_ROLLBACK"
    with pytest.raises(MetadataError) as e:
        st.check("director", "targets", _meta(5, "different"))
    assert e.value.reason == "METADATA_SAME_VERSION_MISMATCH"
    st.check("director", "targets", _meta(5))     # same version, same content
    st.check("director", "targets", _meta(6))     # newer
    st.commit()

    p.write_text("{not json")
    with pytest.raises(MetadataError) as e:
        TrustedStore(p).load()
    assert e.value.reason == "TRUSTED_STATE_CORRUPT"


# ---------------------------------------------------------------- history policy (IV-A)
def test_history_policy():
    h = {"a", "b"}
    assert evaluate_history("ivi_1.0.0.tar", "ivi_2.0.0", ["a", "b"], h, False)["reason"] == "NO_NOVEL_CHUNK"
    assert evaluate_history("ivi_1.0.0.tar", "ivi_2.0.0", ["a", "c"], h, False)["decision"] == "PASS"
    assert evaluate_history("ivi_2.0.0.tar", "ivi_1.0.0", ["a"], h, False)["reason"] == "UNAUTHORIZED_ROLLBACK"
    assert evaluate_history("ivi_2.0.0.tar", "ivi_2.0.0", ["a"], h, False)["reason"] == "UNAUTHORIZED_ROLLBACK"
    r = evaluate_history("ivi_2.0.0.tar", "ivi_1.0.0", ["a"], h, True)
    assert r["decision"] == "PASS" and r["reason"] == "AUTHORIZED_ROLLBACK"


# ---------------------------------------------------------------- protected content (V-A2)
def _layer(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in entries:
            ti = tarfile.TarInfo(name)
            if data is None:
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
            else:
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _image(d: Path, layers):
    import hashlib
    (d / "blobs" / "sha256").mkdir(parents=True)
    descs = []
    for data in layers:
        h = hashlib.sha256(data).hexdigest()
        (d / "blobs" / "sha256" / h).write_bytes(data)
        descs.append({"digest": f"sha256:{h}", "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "size": len(data)})
    cfg = b"{}"
    ch = hashlib.sha256(cfg).hexdigest()
    (d / "blobs" / "sha256" / ch).write_bytes(cfg)
    man = json.dumps({"schemaVersion": 2, "config": {"digest": f"sha256:{ch}"}, "layers": descs}).encode()
    mh = hashlib.sha256(man).hexdigest()
    (d / "blobs" / "sha256" / mh).write_bytes(man)
    (d / "index.json").write_text(json.dumps({"manifests": [{"digest": f"sha256:{mh}"}]}))
    (d / "oci-layout").write_text("{}")
    return [x["digest"] for x in descs]


BASE = _layer([("usr/", None), ("usr/bin/sh", b"sh")])
L1 = _layer([("usr/local/bin/verify-probe", b"v1")])
L2 = _layer([("usr/local/bin/verify-probe", b"v2")])
LN = _layer([("opt/muca/novel.txt", b"novel")])
WH = _layer([("usr/local/bin/.wh.verify-probe", b"")])
OPQ = _layer([("usr/local/bin/.wh..wh..opq", b""), ("usr/local/bin/other", b"o")])


@pytest.mark.parametrize("layers,expect", [
    ([BASE, L1, LN], "FAIL"),          # regression candidate: revoked Lv1 effective
    ([BASE, L2, LN], "PASS"),          # control: approved Lv2
    ([BASE, L1, L2, LN], "PASS"),      # Lv1 present but overwritten by Lv2
    ([BASE, L1, WH, LN], "PASS"),      # Lv1 present but whiteout removes the path
    ([BASE, L1, OPQ], "PASS"),         # opaque directory hides Lv1 content
])
def test_protected_content(tmp_path, layers, expect):
    import hashlib
    lay = tmp_path / "img"
    _image(lay, layers)
    pol = tmp_path / "pc.json"
    pol.write_text(json.dumps({"units": [{"name": "probe", "paths": ["/usr/local/bin/verify-probe"],
                                          "approved_layer": "sha256:" + hashlib.sha256(L2).hexdigest(),
                                          "revoked_layers": ["sha256:" + hashlib.sha256(L1).hexdigest()]}]}))
    assert ProtectedContent(pol).evaluate(lay)["decision"] == expect


# ---------------------------------------------------------------- metadata verification (III-A)
class Keys:
    def __init__(self):
        self.k = {r: ed25519.Ed25519PrivateKey.generate() for r in ("root", "timestamp", "snapshot", "targets")}
        self.kid = {r: crypto.keyid(crypto.ed25519_keyobj(crypto.ed25519_pub_hex_from_private(k))) for r, k in self.k.items()}

    def root(self):
        s = {"_type": "root", "expires": _exp(365), "version": 1,
             "keys": {self.kid[r]: crypto.ed25519_keyobj(crypto.ed25519_pub_hex_from_private(k)) for r, k in self.k.items()},
             "roles": {r: {"keyids": [self.kid[r]], "threshold": 1} for r in self.k}}
        return self.sign("root", s)

    def sign(self, role, s):
        return {"signed": s, "signatures": [{"keyid": self.kid[role], "sig": crypto.sign_ed25519_hex(self.k[role], s)}]}


def _director(keys, vin="VIN1", ecu="ivi", t_exp=None, snap_ver_in_ts=1):
    tg = keys.sign("targets", {"_type": "targets", "version": 3, "expires": t_exp or _exp(), "vin": vin,
                               "targets": [{"ecu": ecu, "images": {"image_name": "ivi_2.0.0", "image_info": {}}}]})
    sn = keys.sign("snapshot", {"_type": "snapshot", "version": 1, "expires": _exp(), "meta": {"targets.json": {"version": 3}}})
    ts = keys.sign("timestamp", {"_type": "timestamp", "version": 7, "expires": _exp(), "meta": {"snapshot.json": {"version": snap_ver_in_ts}}})
    return ts, sn, tg


@pytest.fixture
def verifier(tmp_path):
    keys = Keys()
    (tmp_path / "root.json").write_text(json.dumps(keys.root()))
    return keys, Verifier(tmp_path / "root.json", tmp_path / "root.json")


def test_director_ok(verifier):
    keys, v = verifier
    assert len(v.verify_director(*_director(keys), "VIN1", ["ivi"])) == 1


@pytest.mark.parametrize("kw,reason", [
    ({"vin": "OTHER"}, "METADATA_BINDING"),
    ({"ecu": "cluster9"}, "METADATA_BINDING"),
    ({"t_exp": "2000-01-01T00:00:00Z"}, "METADATA_EXPIRED"),
    ({"snap_ver_in_ts": 2}, "METADATA_VERSION_LINK"),
])
def test_director_failures(verifier, kw, reason):
    keys, v = verifier
    with pytest.raises(MetadataError) as e:
        v.verify_director(*_director(keys, **kw), "VIN1", ["ivi"])
    assert e.value.reason == reason


def test_director_bad_signature(verifier):
    keys, v = verifier
    ts, sn, tg = _director(keys)
    tg = copy.deepcopy(tg)
    tg["signed"]["targets"][0]["images"]["image_name"] = "ivi_9.9.9"
    with pytest.raises(MetadataError) as e:
        v.verify_director(ts, sn, tg, "VIN1", ["ivi"])
    assert e.value.reason == "METADATA_SIGNATURE"


def test_cross_check():
    d = [{"images": {"image_name": "ivi_2.0.0", "image_info": {"hashes": {"sha256": "a", "sha512": "b"}, "length": 3}}}]
    ok = {"signed": {"targets": {"ivi_2.0.0": {"hashes": {"sha256": "a", "sha512": "b"}, "length": 3}}}}
    Verifier.cross_check(d, ok)
    bad = copy.deepcopy(ok)
    bad["signed"]["targets"]["ivi_2.0.0"]["length"] = 4
    with pytest.raises(MetadataError):
        Verifier.cross_check(d, bad)


def test_tar_from_parts_matches_layout(tmp_path):
    """Optimised reassembly (chunks -> canonical tar) yields the same target as layout -> tar."""
    import os
    from muca_common import canon, oci
    lay = tmp_path / "lay"
    (lay / "blobs/sha256").mkdir(parents=True)
    data = {"index.json": b'{"manifests":[{"digest":"sha256:aa"}]}', "oci-layout": b'{"imageLayoutVersion":"1.0.0"}',
            "blobs/sha256/aa": b'{"config":{"digest":"sha256:bb"},"layers":[]}', "blobs/sha256/bb": os.urandom(5000)}
    parts, i = {}, 0
    for rel, b in data.items():
        (lay / rel).write_bytes(b)
        srcs = []
        for off in range(0, len(b), 1500):
            c = tmp_path / f"c{i}"
            c.write_bytes(b[off:off + 1500])
            srcs.append(c)
            i += 1
        parts[rel] = srcs
    a = canon.write_canonical_tar(lay, tmp_path / "a.tar")
    b = canon.write_canonical_tar_from_parts(parts, tmp_path / "b.tar")
    assert a == b
    assert (tmp_path / "a.tar").read_bytes() == (tmp_path / "b.tar").read_bytes()
    tl = canon.TarLayout(tmp_path / "b.tar")
    assert oci.read_image(tl)["config_digest"] == "sha256:bb"
    import pytest
    with pytest.raises(ValueError):
        canon.write_canonical_tar_from_parts({"../x": parts["index.json"]}, tmp_path / "c.tar")
