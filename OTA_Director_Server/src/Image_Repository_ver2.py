"""Image Repository (Flask over HTTPS + MQTT), R5.

Serves
  GET /meta/<path>     Uptane metadata and CCMs (from the replay bundle when replay is ON)
  GET /chunks/<hash>   FastCDC chunks (MUCA)
  GET /images/<stem>.tar  canonical target file (stateless/stateful baseline)
Admin (experiment control, needs header ``X-MUCA-Token: $MUCA_ADMIN_TOKEN``)
  GET  /admin/status
  POST /admin/ingest   {"path": "<server path to tar>", "activate": bool}
  POST /admin/activate {"stem": "ivi_2.0.0", "rollback_authorized": false}
  POST /admin/capture  {"name": "bundle"}
  POST /admin/replay   {"name": "bundle" | null}
MQTT
  primary/request -> publish image/metaData = timestamp.json + {"url": MUCA_PUBLIC_URL}

Run from OTA_Director_Server/src (relative paths are kept for compatibility).
"""
import json
import os
import ssl
import sys
import threading
import time
from pathlib import Path

from flask import Flask, abort, jsonify, request, send_from_directory
import paho.mqtt.client as mqtt
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

import release  # also bootstraps muca_common and config
from muca_common import settings
from utils.snapshot import generate_snapshot
from utils.timestamp import generate_timestamp

META_DIR = release.IMAGE_META
CHUNKS_DIR = release.CHUNKS_DIR
IMAGE_DIR = release.IMAGE_STORAGE
CHUNKS_DIR.mkdir(parents=True, exist_ok=True)
IMAGE_DIR.mkdir(parents=True, exist_ok=True)

ADMIN_TOKEN = settings.env_str("MUCA_ADMIN_TOKEN", "")


def served_meta_dir() -> Path:
    r = settings.active_replay()
    return (r / "image_meta") if r is not None else META_DIR


def regenerate_meta() -> None:
    with release.LOCK:
        s = generate_snapshot()
        t = generate_timestamp()
    print(f"[Image] snapshot -> {s}, timestamp -> {t}")


def regenerate_if_stale() -> None:
    """Idempotent: only regenerate when snapshot does not reference the current targets version."""
    with release.LOCK:
        try:
            tv = json.loads((META_DIR / "targets.json").read_text(encoding="utf-8"))["signed"]["version"]
            sv = json.loads((META_DIR / "snapshot.json").read_text(encoding="utf-8"))["signed"]["meta"]["targets.json"]["version"]
            if tv == sv:
                return
        except Exception:
            pass
        regenerate_meta()


class FlaskServer:
    def __init__(self):
        self.app = Flask(__name__)
        self.host = settings.env_str("MUCA_HTTPS_BIND", "0.0.0.0")
        self.port = settings.env_int("MUCA_HTTPS_PORT", 8443)
        self.cert = settings.env_str("MUCA_HTTPS_CERT", "./utils/certs/https_server.crt")
        self.key = settings.env_str("MUCA_HTTPS_KEY", "./utils/certs/https_server.key")
        self._register_routes()

    def _register_routes(self):
        app = self.app

        @app.route("/chunks/<path:chunk_name>", methods=["GET"])
        def get_chunk(chunk_name):
            if not (CHUNKS_DIR / chunk_name).is_file():
                return jsonify({"error": "chunk not found"}), 404
            return send_from_directory(CHUNKS_DIR, chunk_name, as_attachment=True)

        @app.route("/images/<path:image_name>", methods=["GET"])
        def get_image(image_name):
            if not (IMAGE_DIR / image_name).is_file():
                return jsonify({"error": "image not found"}), 404
            return send_from_directory(IMAGE_DIR, image_name, as_attachment=True)

        @app.route("/meta/<path:meta_type>", methods=["GET"])
        def get_meta(meta_type):
            d = served_meta_dir()
            if not (d / meta_type).is_file():
                return jsonify({"error": "manifests not ready"}), 404
            return send_from_directory(d, meta_type, as_attachment=True)

        def _auth():
            if not ADMIN_TOKEN or request.headers.get("X-MUCA-Token") != ADMIN_TOKEN:
                abort(403)

        def _meta_versions(d: Path):
            out = {}
            for n in ("timestamp.json", "snapshot.json", "targets.json"):
                try:
                    out[n] = json.loads((d / n).read_text(encoding="utf-8"))["signed"]["version"]
                except Exception:
                    out[n] = None
            return out

        @app.route("/admin/status", methods=["GET"])
        def admin_status():
            _auth()
            r = settings.active_replay()
            return jsonify({
                "active": json.loads((release.IMAGE_REPO / "active.json").read_text()) if (release.IMAGE_REPO / "active.json").exists() else {},
                "catalog": sorted(release.load_catalog().keys()),
                "replay": r.name if r else None,
                "replay_bundles": sorted(x.name for x in settings.replay_dir().iterdir() if x.is_dir())
                if settings.replay_dir().exists() else [],
                "meta_versions": _meta_versions(META_DIR),
            })

        @app.route("/admin/ingest", methods=["POST"])
        def admin_ingest():
            _auth()
            body = request.get_json(force=True) or {}
            e = release.ingest(body["path"], force=bool(body.get("force")))
            if body.get("activate"):
                release.activate(e["stem"])
                regenerate_meta()
            return jsonify(e)

        @app.route("/admin/activate", methods=["POST"])
        def admin_activate():
            _auth()
            body = request.get_json(force=True) or {}
            a = release.activate(body["stem"], bool(body.get("rollback_authorized")))
            regenerate_meta()
            return jsonify({"active": a, "meta_versions": _meta_versions(META_DIR)})

        @app.route("/admin/capture", methods=["POST"])
        def admin_capture():
            _auth()
            body = request.get_json(force=True) or {}
            return jsonify({"captured": str(release.capture(body["name"]))})

        @app.route("/admin/replay", methods=["POST"])
        def admin_replay():
            _auth()
            body = request.get_json(force=True) or {}
            release.set_replay(body.get("name"))
            return jsonify({"replay": body.get("name")})

    def run(self):
        """HTTP backend: MUCA_HTTP_SERVER=gunicorn (default when installed; multi-process, so TLS and file
        serving of concurrent chunk requests are not serialised by one Python process) or flask
        (pre-R5 single-process development server)."""
        backend = settings.env_str("MUCA_HTTP_SERVER", "gunicorn")
        if backend == "gunicorn":
            try:
                import gunicorn  # noqa: F401
            except ImportError:
                print("[Image] gunicorn not installed -> flask development server")
                backend = "flask"
        if backend == "gunicorn":
            import atexit
            import subprocess
            import sys
            workers = settings.env_int("MUCA_HTTP_WORKERS", min(4, os.cpu_count() or 1))
            threads = settings.env_int("MUCA_HTTP_THREADS", 8)
            cmd = [sys.executable, "-m", "gunicorn", "-k", "gthread", "-w", str(workers), "--threads", str(threads),
                   "-b", f"{self.host}:{self.port}", "--certfile", self.cert, "--keyfile", self.key,
                   "--timeout", "600", "--graceful-timeout", "5", "wsgi:app"]
            self.proc = subprocess.Popen(cmd, cwd=str(Path(__file__).resolve().parent))
            atexit.register(self.proc.terminate)
            print(f"[Image] gunicorn HTTPS on {self.host}:{self.port} (workers={workers}, threads={threads})")
            return
        threading.Thread(
            target=self.app.run,
            kwargs={"host": self.host, "port": self.port, "ssl_context": (self.cert, self.key), "threaded": True},
            daemon=True,
        ).start()


def configure_tls(client, ca_cert, client_cert, client_key):
    from muca_common import tls
    tls.configure_mqtt_tls(client, ca_cert, client_cert, client_key, settings.mqtt_tls_insecure())


class MqttFrontend:
    REQUEST_TOPIC = "primary/request"
    META_TOPIC = "image/metaData"

    def __init__(self):
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="image-repo-001")
        configure_tls(
            self.client,
            settings.env_str("MUCA_IMAGE_MQTT_CA", "./utils/certs/mqtt_ca.crt"),
            settings.env_str("MUCA_IMAGE_MQTT_CERT", "./utils/certs/mqtt_client.crt"),
            settings.env_str("MUCA_IMAGE_MQTT_KEY", "./utils/certs/mqtt_client.key"),
        )
        self.client.on_connect = self.on_connect
        self.client.on_message = self.on_message

    def start(self):
        self.client.connect(settings.broker_host(), settings.broker_port(), 60)
        self.client.loop_start()

    def on_connect(self, client, userdata, flags, rc, properties=None):
        print(f"[MQTT] Connected: {rc}")
        client.subscribe(self.REQUEST_TOPIC, qos=1)

    def on_message(self, client, userdata, msg):
        if msg.topic != self.REQUEST_TOPIC:
            return
        d = served_meta_dir()
        data = json.loads((d / "timestamp.json").read_text(encoding="utf-8"))
        data["url"] = settings.public_repo_url()
        self.client.publish(self.META_TOPIC, json.dumps(data, ensure_ascii=False).encode("utf-8"), qos=2)
        print(f"[MQTT] image metadata published ({'replay ' + d.parent.name if d != META_DIR else 'live'})")


class TargetsWatcher(FileSystemEventHandler):
    """Regenerate snapshot/timestamp when targets.json is changed by an external tool."""

    def __init__(self):
        self._timer = None
        self._lock = threading.Lock()

    def _schedule(self):
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
            self._timer = threading.Timer(0.8, regenerate_if_stale)
            self._timer.daemon = True
            self._timer.start()

    def _check(self, path):
        if os.path.basename(path) == "targets.json" and Path(path).parent == META_DIR:
            self._schedule()

    def on_modified(self, event):
        if not event.is_directory:
            self._check(event.src_path)

    on_created = on_modified

    def on_moved(self, event):
        if not event.is_directory:
            self._check(event.dest_path)


def main():
    import signal
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))  # run atexit hooks (stops gunicorn) on kill
    FlaskServer().run()
    print("[Image] Flask repository server started")
    MqttFrontend().start()
    if settings.env_bool("MUCA_IMAGE_WATCH_TARGETS", True):
        obs = Observer()
        obs.schedule(TargetsWatcher(), str(META_DIR), recursive=False)
        obs.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("[Image] shutting down")


if __name__ == "__main__":
    main()
