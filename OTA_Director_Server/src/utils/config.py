# Director/config.py
import os, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from muca_common import bootstrap, settings  # noqa: E402
bootstrap.init()

# === 기준 경로: 이 파일이 들어있는 Director 폴더 ===
ROOT = Path(__file__).resolve().parent

# --- 디렉터리 ---
DIRECTOR_METADATA_DIR = settings.env_path("MUCA_IMAGE_REPO_DIR", (ROOT / "../../Image_Repo").resolve()) / "meta"
DIRECTOR_KEYS_DIR     = settings.env_path("MUCA_SERVER_KEYS_DIR", (ROOT / "../../keys").resolve())

# --- MQTT (mTLS) ---
MQTT_BROKER = settings.broker_host()
MQTT_PORT   = settings.broker_port()

# cert/key는 프로젝트 구조: Director/src/utils/certs/...
MQTT_CA   = os.environ.get("MUCA_DIRECTOR_MQTT_CA", "./utils/certs/mqtt_ca.crt")
MQTT_CERT = os.environ.get("MUCA_DIRECTOR_MQTT_CERT", "./utils/certs/mqtt_client.crt")
MQTT_KEY  = os.environ.get("MUCA_DIRECTOR_MQTT_KEY", "./utils/certs/mqtt_client.key")

# --- Topics ---
TOPIC_VVM    = "primary/version"
TOPIC_REPORT = "primary/report"
TOPIC_UPDATE = "director/updateMeta"
TOPIC_DIRECTOR_TIMESTAMP  = "director/timestamp"
TOPIC_DIRECTOR_SNAPSHOT   = "director/snapshot"
TOPIC_DIRECTOR_TARGETS    = "director/targets"

# --- 만료일 ---
TARGETS_EXPIRES_DAYS   = settings.targets_expires_days()
SNAPSHOT_EXPIRES_DAYS  = settings.snapshot_expires_days()
# NOTE: used as HOURS by timestamp.py (pre-R5 behaviour); set MUCA_TIMESTAMP_EXPIRES_HOURS
TIMESTAMP_EXPIRES_DAYS = settings.timestamp_expires_hours()
TIMESTAMP_EXPIRES_HOURS = TIMESTAMP_EXPIRES_DAYS

# (옵션) 메타/키 폴더 보장
DIRECTOR_METADATA_DIR.mkdir(parents=True, exist_ok=True)
DIRECTOR_KEYS_DIR.mkdir(parents=True, exist_ok=True)