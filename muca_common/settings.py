"""Environment-driven configuration.

All values that used to be hard-coded (broker IP, ports, certificate paths,
experiment modes) are read from environment variables. ``scripts/*.sh``
load ``config/muca.env`` before starting a component, so the same
repository can run on the server PC, inside Docker and on the Raspberry Pi.

Defaults keep the behaviour of the pre-R5 code (main 31dc7ad1) where a
default exists.
"""
from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def env_str(name: str, default: str = "") -> str:
    v = os.environ.get(name)
    return default if v is None or v == "" else v


def env_int(name: str, default: int) -> int:
    v = os.environ.get(name)
    if v is None or v.strip() == "":
        return default
    return int(v)


def env_float(name: str, default: float) -> float:
    v = os.environ.get(name)
    if v is None or v.strip() == "":
        return default
    return float(v)


def env_bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    if v is None or v.strip() == "":
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def env_path(name: str, default: Path | str) -> Path:
    v = os.environ.get(name)
    p = Path(v) if v else Path(default)
    if not p.is_absolute():
        p = (REPO_ROOT / p).resolve()
    return p


def load_env_file(path: Path | str, override: bool = False) -> None:
    """Minimal KEY=VALUE loader (used when a component is started without the shell scripts)."""
    p = Path(path)
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if " #" in v or "\t#" in v:  # inline comment (same as bash)
            v = v.split("#", 1)[0].rstrip()
        v = v.strip('"').strip("'")
        if override or k not in os.environ:
            os.environ[k] = v


# --- network ---------------------------------------------------------------
def broker_host() -> str:
    return env_str("MUCA_BROKER_HOST", "192.168.0.6")


def broker_port() -> int:
    return env_int("MUCA_BROKER_PORT", 8883)


def public_repo_url() -> str:
    """URL the vehicle uses for the Image repository (sent in image/metaData)."""
    default = f"https://{broker_host()}:{env_int('MUCA_HTTPS_PORT', 8443)}"
    return env_str("MUCA_PUBLIC_URL", default)


def mqtt_tls_insecure() -> bool:
    # Pre-R5 code disabled hostname verification everywhere.
    return env_bool("MUCA_MQTT_TLS_INSECURE", True)


# --- FastCDC -----------------------------------------------------------------
def cdc_avg_bytes() -> int:
    # Manuscript V-A1: 256 KB average chunk size (min = avg/2, max = avg*2).
    return env_int("MUCA_CDC_AVG_KB", 256) * 1024


# --- metadata expiry ------------------------------------------------------------
def timestamp_expires_hours() -> int:
    # Pre-R5 behaviour: TIMESTAMP_EXPIRES_DAYS=2 was applied as hours.
    return env_int("MUCA_TIMESTAMP_EXPIRES_HOURS", 2)


def snapshot_expires_days() -> int:
    return env_int("MUCA_SNAPSHOT_EXPIRES_DAYS", 7)


def targets_expires_days() -> int:
    return env_int("MUCA_TARGETS_EXPIRES_DAYS", 14)


# --- replay (DNS-redirection scenario) ----------------------------------------
def replay_dir() -> Path:
    return env_path("MUCA_REPLAY_DIR", REPO_ROOT / "OTA_Director_Server" / "Image_Repo" / "replay")


def active_replay() -> Path | None:
    """Return the active replay bundle directory, if the attacker endpoint is enabled."""
    marker = replay_dir() / "ACTIVE"
    if not marker.exists():
        return None
    name = marker.read_text(encoding="utf-8").strip()
    if not name:
        return None
    d = replay_dir() / name
    return d if d.is_dir() else None
