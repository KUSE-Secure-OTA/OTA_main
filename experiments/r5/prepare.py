#!/usr/bin/env python3
"""Prepare the initial vehicle states and the replay bundle (run once per campaign, on the Pi).

Prerequisites: server running with all artifacts ingested (scripts/release.sh ingest ...),
config/muca.env on the Pi pointing to the server, MUCA_ADMIN_TOKEN identical on both sides,
and MUCA_TIMESTAMP_EXPIRES_HOURS on the server long enough to cover the campaign
(the replayed bundle must stay unexpired; Director snapshot/targets expire after 7/14 days).

Steps
  S_v0   snapshot of the factory state (installed ivi_0.0.0, empty histories) — taken once
  b_v1   replay bundle: a vehicle at ivi_0.0.0 receives the ivi_1.0.0 release; the served
         Director + Image metadata are captured on the server
  S_v1   installed ivi_1.0.0, chunk history v1, protected unit approved = Lv1, trusted metadata
  S_v2   installed ivi_2.0.0, history v1+v2, protected unit approved = Lv2, revoked = Lv1,
         trusted metadata newer than b_v1
Installation is provisioned with state_tool (download + verification + commit) instead of the
full static/dynamic pipeline, to keep preparation short.
"""
from __future__ import annotations

import argparse
import json
import shutil
import tempfile
from pathlib import Path

from harness import MANIFEST, Server, ecu_run, settings, state

PROBE_PATH = "/usr/local/bin/verify-probe"
UNIT = "verification-module"


def metadata_only(mode: str, tag: str) -> dict:
    d = Path(tempfile.mkdtemp(prefix="muca_prep_"))
    rc = ecu_run(mode, ["metadata"], {"MUCA_ARTIFACT": f"prepare:{tag}", "OTA_METRICS_FILE": str(d / "m.tsv")},
                 d / "r.json", d / "log.txt", timeout=600)
    res = json.loads((d / "r.json").read_text()) if (d / "r.json").exists() else {}
    print(f"[prepare] {tag}: rc={rc} decision={res.get('final_decision')} reason={res.get('reason_code')}")
    if res.get("final_decision") not in ("PASS", "NO_UPDATE"):
        raise SystemExit(f"metadata run failed, see {d / 'log.txt'}")
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-replay", action="store_true")
    ap.add_argument("--extra-state", action="append", default=[], metavar="NAME:STEM",
                    help="additional initial state: factory S_v0 + STEM installed (e.g. A4 size variants "
                         "S_s200_v1:ivi_5.0.0). Can be repeated; run after the main states exist.")
    ap.add_argument("--only-extra", action="store_true", help="only build the --extra-state snapshots")
    ap.add_argument("--fresh", action="store_true",
                    help="(re)create S_v0 from the factory state: empty histories/chunk storage, vvm.factory.json")
    a = ap.parse_args()
    srv = Server()
    st = srv.status()
    need = {v["activate"] for v in MANIFEST["artifacts"].values() if "activate" in v} | {"ivi_1.0.0", "ivi_2.0.0"}
    missing = sorted(need - set(st["catalog"]))
    if missing:
        print(f"[prepare] WARNING: not ingested on the server: {missing}")
    srv.replay(None)

    states_dir = settings.env_path("MUCA_STATES_DIR", settings.REPO_ROOT / "experiments" / "r5" / "states")
    if a.only_extra:
        for spec in a.extra_state:
            extra_state(srv, spec)
        return

    if a.fresh or not (states_dir / "S_v0").exists():
        ecu = settings.REPO_ROOT / "Primary_ECU"
        factory = ecu / "vvm.factory.json"
        if a.fresh:
            if not factory.exists():
                raise SystemExit("Primary_ECU/vvm.factory.json missing (created by tools/gen_keys.py)")
            shutil.copy2(factory, ecu / "vvm.json")
            shutil.rmtree(ecu / "state", ignore_errors=True)
            shutil.rmtree(settings.env_path("MUCA_DOWNLOAD_DIR", ecu / "downloads"), ignore_errors=True)
        print("[prepare]", state("snapshot", "S_v0"))
    print("[prepare]", state("restore", "S_v0"))

    if not a.skip_replay:
        state("init-trust")
        srv.activate("ivi_1.0.0")
        metadata_only("stateless", "b_v1-delivery")
        srv.capture("b_v1")
        print("[prepare] replay bundle b_v1 captured")

    # S_v1
    print("[prepare]", state("restore", "S_v0"))
    srv.activate("ivi_1.0.0")
    print("[prepare]", state("provision", "--image", "ivi_1.0.0"))
    print("[prepare]", state("protected-from-image", "--unit", UNIT, "--path", PROBE_PATH, "--image", "ivi_1.0.0", "--as", "approved"))
    state("init-trust")
    metadata_only("stateful", "S_v1-trust")
    print("[prepare]", state("snapshot", "S_v1", "--hardlink"))

    # S_v2 (security update: Lv1 designated security-revoked)
    srv.activate("ivi_1.0.0")
    print("[prepare]", state("protected-from-image", "--unit", UNIT, "--path", PROBE_PATH, "--image", "ivi_1.0.0", "--as", "revoked"))
    srv.activate("ivi_2.0.0")
    print("[prepare]", state("provision", "--image", "ivi_2.0.0"))
    print("[prepare]", state("protected-from-image", "--unit", UNIT, "--path", PROBE_PATH, "--image", "ivi_2.0.0", "--as", "approved"))
    state("init-trust")
    metadata_only("stateful", "S_v2-trust")
    print("[prepare]", state("snapshot", "S_v2", "--hardlink"))
    for spec in a.extra_state:
        extra_state(srv, spec)
    print("[prepare] done: states S_v0, S_v1, S_v2" + ("" if a.skip_replay else " and replay bundle b_v1")
          + "".join(f", {x.split(':')[0]}" for x in a.extra_state))


def extra_state(srv, spec: str) -> None:
    name, stem = spec.split(":", 1)
    print("[prepare]", state("restore", "S_v0"))
    srv.activate(stem)
    print("[prepare]", state("provision", "--image", stem))
    state("init-trust")
    metadata_only("stateful", f"{name}-trust")
    print("[prepare]", state("snapshot", name, "--hardlink"))


if __name__ == "__main__":
    main()
