#!/usr/bin/env python3
"""Primary ECU update client (R5).

One update cycle per invocation; the exit code reports the decision
(0 PASS/PASS(WARN), 3 FAIL, 4 NO_UPDATE, 5 ERROR) and a JSON result is written
to ``--result-file`` / ``MUCA_RESULT_FILE``.

Modes (manuscript VI-A + R5 A1)
  --baseline-mode stateless   Uptane-based dual-repository verification without
                              persistent trusted metadata (manuscript baseline)
  --baseline-mode stateful    + persistent trusted metadata versions (A1)
  --muca / --no-muca          MUCA stages (CCM history, chunks, protected content,
                              static, dynamic) on/off
  -> stateless, stateful, stateless+muca, stateful+muca

Stages (--stages, comma separated): metadata,transfer,static,dynamic,install

Run from Primary_ECU/ (scripts/vehicle_run.sh does this).
"""
from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import threading
import time
import traceback
import uuid
from pathlib import Path

import paho.mqtt.client as mqtt

from ecu import vconfig  # sets sys.path for muca_common and loads config/muca.env
from ecu import vvm as vvm_mod
from ecu.dynamic import PodmanDynamicVerifier, run_spawner
from ecu.history import ChunkHistory, ProtectedContent, ccm_chunks, evaluate_history
from ecu.installer import Installer, TransferError
from ecu.reporter import Reporter
from ecu.result import RunResult, StageFailure
from ecu.trusted_store import TrustedStore
from ecu.verifier import MetadataError, Verifier
from muca_common import canon, settings, tls
from utils.metrics import measure, record
from utils.metrics_static import measure_static

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

TOPIC_NOTIFY_VERSION = "primary/version"
TOPIC_DIRECTOR_TIMESTAMP = "director/timestamp"
TOPIC_DIRECTOR_SNAPSHOT = "director/snapshot"
TOPIC_DIRECTOR_TARGETS = "director/targets"
TOPIC_REPORT = "primary/report"
TOPIC_REQUEST_UPDATE = "primary/request"
TOPIC_IMAGE_META = "image/metaData"

SYSTEM = os.environ.get("SYSTEM_NAME", "")
TC = os.environ.get("TEST_CASE", "")


def M(step):
    return measure(step, system_name=SYSTEM, test_case=TC)


class Bus:
    def __init__(self, cfg):
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"primary-{uuid.uuid4().hex[:8]}")
        tls.configure_mqtt_tls(self.client, cfg.mqtt_ca, cfg.mqtt_cert, cfg.mqtt_key, settings.mqtt_tls_insecure())
        self.client.on_connect = self._on_connect
        self.client.on_subscribe = self._on_subscribe
        self.client.on_message = self._on_message
        self.cfg = cfg
        self.subscribed = threading.Event()
        self._subs = 0
        self.director = {}
        self.director_ready = threading.Event()
        self.image_meta = None
        self.image_ready = threading.Event()
        self.reporter = Reporter(self.client, TOPIC_REPORT, TOPIC_REQUEST_UPDATE)

    def _on_connect(self, client, userdata, flags, rc, properties=None):
        print(f"[Prime ECU] Connected: {rc}")
        for t in (TOPIC_DIRECTOR_TIMESTAMP, TOPIC_DIRECTOR_SNAPSHOT, TOPIC_DIRECTOR_TARGETS, TOPIC_IMAGE_META):
            client.subscribe(t, qos=1)

    def _on_subscribe(self, client, userdata, mid, reason_codes, properties=None):
        self._subs += 1
        if self._subs >= 4:
            self.subscribed.set()

    def _on_message(self, client, userdata, msg):
        try:
            payload = json.loads(msg.payload.decode("utf-8"))
        except Exception as e:
            print(f"[Prime ECU] invalid JSON on {msg.topic}: {e}")
            return
        role = {TOPIC_DIRECTOR_TIMESTAMP: "timestamp", TOPIC_DIRECTOR_SNAPSHOT: "snapshot",
                TOPIC_DIRECTOR_TARGETS: "targets"}.get(msg.topic)
        if role:
            self.director[role] = payload
            print(f"[Prime ECU] received Director {role} metadata")
            if len(self.director) == 3:
                self.director_ready.set()
        elif msg.topic == TOPIC_IMAGE_META:
            self.image_meta = payload
            self.image_ready.set()

    def start(self):
        self.client.connect(self.cfg.broker_host, self.cfg.broker_port, 60)
        self.client.loop_start()
        if not self.subscribed.wait(30):
            raise StageFailure("metadata", "MQTT_SUBSCRIBE_TIMEOUT", decision="ERROR")

    def publish_vvm(self, vvm):
        self.client.publish(TOPIC_NOTIFY_VERSION, json.dumps(vvm, ensure_ascii=False).encode("utf-8"), qos=1)

    def close(self):
        try:
            time.sleep(0.5)
            self.client.loop_stop()
            self.client.disconnect()
        except Exception:
            pass


class Pipeline:
    def __init__(self, cfg):
        self.cfg = cfg
        self.res = RunResult(cfg, settings.REPO_ROOT)
        self.verifier = Verifier(cfg.director_root, cfg.image_root)
        self.inst = Installer(download_dir=cfg.download_dir, https_verify=cfg.https_verify, workers=cfg.chunk_workers,
                              retries=cfg.chunk_retries)
        self.store = TrustedStore(cfg.state_dir / "trusted_metadata.json") if cfg.baseline_mode == "stateful" else None
        self.history = ChunkHistory(cfg.state_dir / "chunk_history.json")
        self.protected = ProtectedContent(cfg.state_dir / "protected_content.json")
        self.bus = None
        self.candidate = None
        self.kept_ref = None

    # -------------------------------------------------------------- helpers
    def _drop_kept(self):
        if self.kept_ref:
            import subprocess
            subprocess.run(["podman", "rmi", "-f", self.kept_ref], capture_output=True)
            self.kept_ref = None

    def _meta_fail(self, e: MetadataError):
        raise StageFailure("metadata", e.reason, e.detail)

    def _stateful_check(self, repo, metas, label):
        """A1 version rule, timed as its own step ("Stateful Check: <label>") so that Table 8 can report
        the cost of the stateful baseline separately from signature/expiry/consistency verification."""
        if self.store is None:
            return
        with M(f"Stateful Check: {label}"), self.res.timed(f"stateful_check_{label.lower()}"):
            try:
                for role, meta in metas:
                    self.store.check(repo, role, meta)
            except MetadataError as e:
                self._meta_fail(e)

    # -------------------------------------------------------------- main flow
    def run(self) -> RunResult:
        cfg, res = self.cfg, self.res
        try:
            self._run()
        except StageFailure as f:
            res.stage(f.stage, f.decision, f.reason, f.detail)
            res.finish(f.decision, f.stage, f.reason)
            if self.candidate and f.decision == "FAIL" and not settings.env_bool("MUCA_KEEP_ARTIFACTS", False):
                self.inst.cleanup_candidate(self.candidate)
            self._drop_kept()
        except Exception as e:  # noqa: BLE001
            traceback.print_exc()
            res.info(error=f"{type(e).__name__}: {e}")
            res.finish("ERROR", None, "UNEXPECTED_ERROR")
        finally:
            if self.bus is not None:
                d = res.data
                self.bus.reporter.report("update_result", {"decision": d["final_decision"], "stage": d["decided_stage"],
                                                           "reason": d["reason_code"], "mode": d["mode"]})
                self.bus.close()
            res.write(cfg.result_file)
            print(res.summary())
        return res

    def _run(self):
        cfg, res, v = self.cfg, self.res, self.verifier
        vvm = vvm_mod.load(cfg.vvm_path)
        vin = vvm["signed"]["vin"]
        serials = vvm_mod.ecu_serials(vvm)
        if self.store is not None:
            try:
                self.store.load()
            except MetadataError as e:
                self._meta_fail(e)

        # ---------------------------------------------------------- metadata (III-A)
        self.bus = Bus(cfg)
        self.bus.start()
        self.bus.publish_vvm(vvm)
        if not self.bus.director_ready.wait(cfg.wait_timeout_sec):
            raise StageFailure("metadata", "NO_DIRECTOR_METADATA", decision="ERROR")
        d = self.bus.director
        with M("Director Metadata Verification"), res.timed("director_metadata"):
            try:
                dtargets = v.verify_director(d["timestamp"], d["snapshot"], d["targets"], vin, serials)
            except MetadataError as e:
                self.bus.reporter.report("director_meta_verify_failed", {"reason": e.reason, "detail": e.detail})
                self._meta_fail(e)
        self._stateful_check("director", [("root", v.director_root), ("timestamp", d["timestamp"]),
                                          ("snapshot", d["snapshot"]), ("targets", d["targets"])], "Director")
        self.bus.reporter.report("director_meta_verify_ok", {})
        self.bus.reporter.request_image_metadata()

        if not self.bus.image_ready.wait(cfg.wait_timeout_sec):
            raise StageFailure("metadata", "NO_IMAGE_METADATA", decision="ERROR")
        image_ts = dict(self.bus.image_meta)
        base_url = image_ts.pop("url")
        with M("Image Metadata Verification"), res.timed("image_metadata"):
            try:
                _, i_snap, i_targets = v.verify_image(image_ts, lambda rel: self.inst.fetch(base_url, rel))
            except MetadataError as e:
                self._meta_fail(e)
        self._stateful_check("image", [("root", v.image_root), ("timestamp", image_ts), ("snapshot", i_snap),
                                       ("targets", i_targets)], "Image")
        with M("Cross check metadatas"), res.timed("cross_check"):
            try:
                v.cross_check(dtargets, i_targets)
            except MetadataError as e:
                self._meta_fail(e)

        ccms = {}
        if cfg.muca:
            for t in dtargets:
                name = t["images"]["image_name"]
                deleg = t.get("delegations") or {}
                ccm_rel = deleg.get("ccm") or f"targets/{t['ecu']}/{t['ecu']}_image/{name}.json"
                with M("CCM Download"), res.timed("ccm_download"):
                    try:
                        ccm = self.inst.download_ccm(base_url, ccm_rel, name)
                    except TransferError as e:
                        raise StageFailure("metadata", e.reason, e.detail)
                    except Exception as e:  # noqa: BLE001
                        raise StageFailure("metadata", "CCM_DOWNLOAD_FAILED", f"{type(e).__name__}: {e}")
                res.info(ccm_wire_bytes=self.inst.last_ccm_bytes)
                with M("Delegated CCM Verification"), res.timed("ccm_verification"):
                    try:
                        v.verify_ccm(ccm, i_targets, deleg.get("role") or t["ecu"], name)
                    except MetadataError as e:
                        self._meta_fail(e)
                self._stateful_check("image", [(f"delegated:{ccm_rel}", ccm)], "CCM")
                ccms[name] = ccm
                res.info(ccm_bytes=len(canon.canonical_json_bytes(ccm)), ccm_chunks=len(ccm_chunks(ccm)))

        if self.store is not None:
            with M("Trusted Metadata Commit"), res.timed("trusted_commit"):
                res.info(trusted_store_bytes=self.store.commit())
        res.stage("metadata", "PASS")

        if not dtargets:
            res.finish("NO_UPDATE", "metadata", "NO_UPDATE")
            return
        if "transfer" not in cfg.stages:
            res.finish("PASS", "metadata", "")
            return

        warn = False
        for t in dtargets:
            warn |= self._update_one(t, base_url, ccms.get(t["images"]["image_name"]), vvm)
        res.finish("PASS(WARN)" if warn else "PASS", None, "")

    # -------------------------------------------------------------- one target
    def _update_one(self, t, base_url, ccm, vvm) -> bool:
        cfg, res, inst = self.cfg, self.res, self.inst
        ecu = t["ecu"]
        name = t["images"]["image_name"]
        info = t["images"]["image_info"]
        version = name.rsplit("_", 1)[-1]
        self.candidate = name
        warn = False
        layout = None

        if not cfg.muca:
            # ------------------------------------------------------ baseline transfer
            with M("Download Images"), res.timed("download_image"):
                try:
                    target_tar = inst.download_image(base_url, name)
                except TransferError as e:
                    raise StageFailure("transfer", e.reason, e.detail)
            with M("Target Verification"), res.timed("target_verification"):
                try:
                    inst.check_target(canon.file_hashes(target_tar), info)
                except TransferError as e:
                    raise StageFailure("transfer", e.reason, e.detail)
            res.stage("transfer", "PASS")
        else:
            # ------------------------------------------------------ composition history (IV-A)
            installed = vvm_mod.installed_image(vvm, ecu)
            with M("History Comparison"), res.timed("history_comparison"):
                h = evaluate_history(installed, name, ccm_chunks(ccm), self.history.load(),
                                     bool(t["images"].get("rollback_authorized")))
            res.info(history=h)
            if h["decision"] == "FAIL":
                raise StageFailure("history", h["reason"], {"dV": h["dV"], "dC": h["dC"]})
            res.stage("history", "PASS", h["reason"], {"dV": h["dV"], "dC": h["dC"]})

            # ------------------------------------------------------ chunk transfer + checks (V-A2)
            plan = inst.plan_transfer(ccm, t["images"].get("required_chunks") or [], cfg.transfer)
            res.info(transfer={k: v for k, v in plan.items() if k != "to_download"})
            try:
                with M("Download Chunks"), res.timed("download_chunks"):
                    res.info(transfer_result=inst.transfer(base_url, plan["to_download"]))
                if cfg.image_flow == "optimized":
                    # canonical target written (and hashed) straight from the chunks; layout read from the tar
                    with M("Reassemble chunks"), res.timed("reassemble"):
                        target_tar, got = inst.reassemble_to_target(ccm, name)
                    with M("Final Target Verification"), res.timed("final_target_verification"):
                        inst.check_target(got, info)
                    layout = canon.TarLayout(target_tar)
                else:
                    with M("Reassemble chunks"), res.timed("reassemble"):
                        layout = inst.reassemble(ccm, name)
                    with M("Final Target Verification"), res.timed("final_target_verification"):
                        target_tar, got = inst.canonical_target(layout, name)
                        inst.check_target(got, info)
            except TransferError as e:
                raise StageFailure("transfer", e.reason, e.detail)
            res.stage("transfer", "PASS")

            with M("Protected-Content Check"), res.timed("protected_content"):
                pc = self.protected.evaluate(layout)
            if pc["decision"] == "FAIL":
                raise StageFailure("history", pc["reason"], pc["findings"])
            res.stage("protected_content", "PASS")

            # ------------------------------------------------------ static (V-B)
            static_archive = None
            if "static" in cfg.stages:
                if cfg.image_flow == "optimized":
                    static_archive = target_tar  # Trivy and the policy evaluator read the OCI archive directly
                else:
                    with M("Prepare Static Archive"), res.timed("prepare_static_archive"):
                        static_archive = inst.prepare_static_archive(target_tar, name)
                with measure_static("Static Verification", system_name=SYSTEM, test_case=TC), res.timed("static"):
                    st = inst.run_static(static_archive)
                for step, ms in (st.get("substep_ms") or {}).items():
                    record(f"Static: {step}", ms, SYSTEM, TC)
                res.info(static={k: st.get(k) for k in ("decision", "reason_codes", "warning_codes", "substep_ms", "out_dir")})
                if st["decision"] in ("FAIL", "ERROR"):
                    codes = st.get("reason_codes") or ["STATIC_POLICY"]
                    raise StageFailure("static", codes[0], codes, decision=st["decision"])
                warn = st["decision"] == "PASS(WARN)"
                res.stage("static", st["decision"], ",".join(st.get("warning_codes") or []))
            else:
                res.stage("static", "SKIPPED")

            # ------------------------------------------------------ dynamic (V-C)
            if "dynamic" in cfg.stages and cfg.dynamic_backend != "off":
                dyn_in = str(static_archive or target_tar)
                with M("Dynamic Verification"), res.timed("dynamic"):
                    if cfg.dynamic_backend == "spawner":
                        dyn = run_spawner(dyn_in, name, settings.env_str("MUCA_SPAWNER_IO_DIR", "/home/kuse/ota/OTA_main/dynamic_testing/agent-io"),
                                          settings.env_str("MUCA_SPAWNER_HOST", "127.0.0.1"), settings.env_int("MUCA_SPAWNER_PORT", 31321),
                                          settings.env_float("MUCA_DYNAMIC_TIMEOUT_SEC", 2400))
                    else:
                        keep = cfg.image_flow == "optimized" and "install" in cfg.stages
                        dyn = PodmanDynamicVerifier(cfg.isolation_profile, timeout_sec=settings.env_float("MUCA_DYNAMIC_TIMEOUT_SEC", 2400)).run(
                            dyn_in, name, inst.dl / "dynamic" / res.data["run_id"] / "report.txt", keep_image=keep)
                        self.kept_ref = dyn.get("kept_ref")
                labels = {"image_loading_ms": "Dynamic: Image Loading", "container_startup_ms": "Dynamic: Container Startup",
                          "runtime_verification_ms": "Dynamic: Runtime Verification", "teardown_ms": "Dynamic: Teardown",
                          "scenario_ms": "Dynamic: Scenario (probes)", "observation_ms": "Dynamic: Observation"}
                for k, ms in (dyn.get("timings") or {}).items():
                    record(labels.get(k, f"Dynamic: {k}"), ms, SYSTEM, TC)
                res.info(dynamic={k: dyn.get(k) for k in ("decision", "reason", "findings", "timings", "profile", "run_args", "report",
                                                          "probes", "processes", "container_state", "isolation_effective", "residue")})
                if dyn["decision"] != "PASS":
                    raise StageFailure("dynamic", dyn.get("reason") or "RUNTIME_POLICY", dyn.get("findings"), decision=dyn["decision"])
                res.stage("dynamic", "PASS")
            else:
                res.stage("dynamic", "SKIPPED")

        # ---------------------------------------------------------- install + commit
        if "install" in cfg.stages:
            step = "Build container image" if not cfg.muca else "Install"
            with M(step), res.timed("install"):
                ref = inst.install(target_tar, ecu, version, run=cfg.install_run, preloaded_ref=self.kept_ref)
                self.kept_ref = None
            with M("Commit History"), res.timed("commit"):
                if cfg.muca:
                    res.info(chunk_history_size=self.history.commit(ccm_chunks(ccm)))
                    self.protected.commit(layout)
                vvm_mod.update_and_sign(cfg.vvm_path, cfg.vvm_key, ecu, name, info)
            res.info(installed_ref=ref)
            res.stage("install", "PASS")
            if not settings.env_bool("MUCA_KEEP_ARTIFACTS", False):
                inst.cleanup_candidate(name)
        else:
            res.stage("install", "SKIPPED")
            self._drop_kept()
        self.candidate = None
        return warn


def main(argv=None, defaults=None) -> int:
    ap = argparse.ArgumentParser(description="MUCA Primary ECU update client")
    ap.add_argument("--baseline-mode", choices=["stateless", "stateful"])
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--muca", dest="muca", action="store_true", default=None)
    g.add_argument("--no-muca", dest="muca", action="store_false")
    ap.add_argument("--stages", help="comma separated subset of " + ",".join(vconfig.ALL_STAGES))
    ap.add_argument("--isolation-profile", choices=["current", "hardened"])
    ap.add_argument("--transfer", choices=["dedup", "all"])
    ap.add_argument("--dynamic-backend", choices=["podman", "spawner", "off"])
    ap.add_argument("--result-file")
    ap.add_argument("--init-trusted-store", action="store_true", help="provision an empty trusted-metadata store and exit")
    a = ap.parse_args(argv)
    ov = dict(defaults or {})
    ov.update({k: v for k, v in {
        "baseline_mode": a.baseline_mode, "muca": a.muca, "isolation_profile": a.isolation_profile,
        "transfer": a.transfer, "dynamic_backend": a.dynamic_backend, "result_file": a.result_file,
        "stages": a.stages.split(",") if a.stages else None}.items() if v is not None})
    cfg = vconfig.load(ov)
    if a.init_trusted_store:
        p = cfg.state_dir / "trusted_metadata.json"
        TrustedStore.init_empty(p)
        print(f"[Prime ECU] trusted-metadata store initialised: {p}")
        return 0
    print(f"[Prime ECU] mode={cfg.mode_label} stages={','.join(cfg.stages)} transfer={cfg.transfer} "
          f"profile={cfg.isolation_profile} broker={cfg.broker_host}:{cfg.broker_port}")
    res = Pipeline(cfg).run()
    return res.exit_code()


if __name__ == "__main__":
    sys.exit(main())
