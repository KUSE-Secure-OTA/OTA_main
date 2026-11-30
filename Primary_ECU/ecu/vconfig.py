"""Vehicle-side configuration (environment variables, see config/muca.env.example)."""
from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import List

ECU_DIR = Path(__file__).resolve().parents[1]          # Primary_ECU/
sys.path.insert(0, str(ECU_DIR.parent))
from muca_common import bootstrap, settings  # noqa: E402

bootstrap.init()

ALL_STAGES = ["metadata", "transfer", "static", "dynamic", "install"]


@dataclass
class VehicleConfig:
    baseline_mode: str = "stateless"          # stateless | stateful
    muca: bool = True                         # MUCA stages on/off
    stages: List[str] = field(default_factory=lambda: list(ALL_STAGES))
    isolation_profile: str = "current"        # current | hardened
    transfer: str = "dedup"                   # dedup | all
    chunk_workers: int = 8
    chunk_retries: int = 2
    image_flow: str = "optimized"          # optimized | legacy (pre-optimisation I/O path)
    dynamic_backend: str = "podman"           # podman | spawner | off
    result_file: str = ""
    install_run: bool = False                 # run the GUI container after install (pre-R5 behaviour)
    wait_timeout_sec: float = 180.0
    https_verify: object = False              # False (pre-R5) or a CA bundle path

    # paths
    ecu_dir: Path = ECU_DIR
    state_dir: Path = ECU_DIR / "state"
    download_dir: Path = ECU_DIR / "downloads"
    vvm_path: Path = ECU_DIR / "vvm.json"
    vvm_key: Path = ECU_DIR / "ed25519_private_key.pem"
    director_root: Path = ECU_DIR / "root.json"
    image_root: Path = ECU_DIR / "meta" / "root.json"

    # MQTT
    broker_host: str = ""
    broker_port: int = 8883
    mqtt_ca: str = ""
    mqtt_cert: str = ""
    mqtt_key: str = ""

    @property
    def mode_label(self) -> str:
        return self.baseline_mode + ("+muca" if self.muca else "")


def load(overrides: dict | None = None) -> VehicleConfig:
    e = settings
    c = VehicleConfig(
        baseline_mode=e.env_str("MUCA_BASELINE_MODE", "stateless"),
        muca=e.env_bool("MUCA_ENABLE", True),
        stages=[s for s in e.env_str("MUCA_STAGES", ",".join(ALL_STAGES)).split(",") if s],
        isolation_profile=e.env_str("MUCA_ISOLATION_PROFILE", "current"),
        transfer=e.env_str("MUCA_TRANSFER", "dedup"),
        chunk_workers=e.env_int("MUCA_CHUNK_WORKERS", 8),
        chunk_retries=e.env_int("MUCA_CHUNK_RETRIES", 2),
        image_flow=e.env_str("MUCA_IMAGE_FLOW", "optimized"),
        dynamic_backend=e.env_str("MUCA_DYNAMIC_BACKEND", "podman"),
        result_file=e.env_str("MUCA_RESULT_FILE", ""),
        install_run=e.env_bool("MUCA_INSTALL_RUN", False),
        wait_timeout_sec=e.env_float("MUCA_WAIT_TIMEOUT_SEC", 180.0),
        state_dir=e.env_path("MUCA_STATE_DIR", ECU_DIR / "state"),
        download_dir=e.env_path("MUCA_DOWNLOAD_DIR", ECU_DIR / "downloads"),
        vvm_path=e.env_path("MUCA_VVM_PATH", ECU_DIR / "vvm.json"),
        vvm_key=e.env_path("MUCA_VVM_KEY", ECU_DIR / "ed25519_private_key.pem"),
        broker_host=e.broker_host(),
        broker_port=e.broker_port(),
        mqtt_ca=str(e.env_path("MUCA_VEHICLE_MQTT_CA", ECU_DIR / "utils/certs/mqtt_ca.crt")),
        mqtt_cert=str(e.env_path("MUCA_VEHICLE_MQTT_CERT", ECU_DIR / "utils/certs/mqtt_client.crt")),
        mqtt_key=str(e.env_path("MUCA_VEHICLE_MQTT_KEY", ECU_DIR / "utils/certs/mqtt_client.key")),
    )
    hv = e.env_str("MUCA_HTTPS_VERIFY", "0")
    c.https_verify = False if hv in ("0", "false", "False", "") else (True if hv in ("1", "true") else hv)
    for k, v in (overrides or {}).items():
        if v is not None:
            setattr(c, k, v)
    if c.baseline_mode not in ("stateless", "stateful"):
        raise ValueError(f"baseline mode must be stateless|stateful: {c.baseline_mode}")
    if c.image_flow not in ("optimized", "legacy"):
        raise ValueError(f"MUCA_IMAGE_FLOW must be optimized|legacy: {c.image_flow}")
    unknown = set(c.stages) - set(ALL_STAGES)
    if unknown:
        raise ValueError(f"unknown stages: {unknown}")
    return c
