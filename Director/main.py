# Director/main.py
import json, logging, queue
from pathlib import Path

from config import ( DIRECTOR_METADATA_DIR, TOPIC_DIRECTOR_TARGETS,
                    TOPIC_DIRECTOR_SNAPSHOT, TOPIC_DIRECTOR_TIMESTAMP )
from mqtt_handler import MQTTBus

from muca_common import settings
from src.targets_per_vehicle import make_targets_for_car
from src.snapshot import generate_snapshot
from src.timestamp import generate_timestamp
from src.vvm_verify import verify_vvm_signature

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("director-main")


def _load_json(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def _load_global_targets_fixed() -> dict:
    p = DIRECTOR_METADATA_DIR / "targets.json"
    return _load_json(p) if p.exists() else {}


def _drain(q: "queue.Queue") -> None:
    while True:
        try:
            q.get_nowait()
        except queue.Empty:
            return


def main():
    bus = MQTTBus()
    bus.connect_and_loop()
    log.info("Director service started. Waiting for VVM...")

    while True:
        vvm = bus.vvm_queue.get()
        vin = (vvm.get("signed") or vvm).get("vin", "unknown")
        _drain(bus.report_queue)  # drop stale reports from the previous update cycle

        # (0) VVM 서명 검증
        if not verify_vvm_signature(vvm):
            log.error(f"VVM signature invalid → drop (vin={vin})")
            continue
        log.info(f"VVM verified (vin={vin})")

        replay = settings.active_replay()
        if replay is not None:
            # DNS-redirection scenario: the attacker endpoint answers with a previously
            # captured, validly signed bundle instead of fresh metadata.
            d = replay / "director_meta"
            timestamp = _load_json(d / "timestamp.json")
            snapshot = _load_json(d / "snapshot.json")
            targets = _load_json(d / "targets_per_vehicle.json")
            log.warning(f"[REPLAY] serving captured bundle '{replay.name}' to vin={vin}")
        else:
            global_targets = _load_global_targets_fixed()
            t_path = make_targets_for_car(vvm, global_targets)
            targets = _load_json(t_path)
            snapshot = _load_json(generate_snapshot())
            timestamp = _load_json(generate_timestamp())

        # Publish 순서: timestamp → snapshot → targets
        bus.publish_meta(TOPIC_DIRECTOR_TIMESTAMP, "timestamp", timestamp)
        bus.publish_meta(TOPIC_DIRECTOR_SNAPSHOT, "snapshot", snapshot)
        bus.publish_meta(TOPIC_DIRECTOR_TARGETS, "targets", targets)
        log.info(f"Published meta for vin={vin} (targets v{targets['signed'].get('version')})")

        try:
            report = bus.report_queue.get(timeout=10.0)
        except queue.Empty:
            log.warning(f"[Prime ECU] No Prime ECU report within timeout for vin={vin} (continue)")
            continue

        status = report.get("status")
        reason = report.get("reason") or {}
        if status == "director_meta_verify_ok":
            log.info(f"[OK] Prime ECU verified metadata for {vin}")
        else:
            log.error(f"[FAIL] Prime ECU rejected metadata for {vin}: {reason}")


if __name__ == "__main__":
    main()
