"""OEM-side watchdog (R5).

Watches ``OTA_Director_Server/src_add/stage`` for ``<ecu>_<X.Y.Z>.tar`` uploads.
For each upload: release.ingest (canonical target tar + FastCDC chunks + signed CCM)
and, when the version is newer than the active release (pre-R5 behaviour), release.activate.
The Image repository regenerates snapshot/timestamp when targets.json changes.

Experiments use ``release.py`` / the admin API instead, to choose the active release
explicitly per scenario.
"""
from __future__ import annotations

import os
import time

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

import release
from muca_common import settings

WATCH_DIR = settings.env_path("MUCA_STAGE_DIR", release.SERVER_DIR / "src_add" / "stage")


def wait_until_file_stable(path: str, interval_sec: float = 1.0, stable_rounds: int = 3, timeout_sec: float = 600.0) -> bool:
    start, last, stable = time.time(), None, 0
    while time.time() - start < timeout_sec:
        try:
            st = os.stat(path)
            cur = (st.st_size, st.st_mtime)
            stable = stable + 1 if cur == last else 0
            last = cur
            if stable >= stable_rounds:
                return True
        except OSError:
            stable = 0
        time.sleep(interval_sec)
    return False


class StageHandler(FileSystemEventHandler):
    def _handle(self, path: str):
        if not path.endswith(".tar"):
            return
        try:
            ecu, ver, stem = release.parse_stem(path)
        except ValueError as e:
            print(f"[watchdog] {e}")
            return
        print(f"[watchdog] new image: {path}")
        if not wait_until_file_stable(path):
            print(f"[watchdog] upload did not finish in time: {path}")
            return
        entry = release.ingest(path)
        cur = release.current_active(ecu)
        cur_ver = release.parse_stem(cur)[1] if cur else None
        if cur_ver is None or release.ver_tuple(ver) > release.ver_tuple(cur_ver):
            release.activate(entry["stem"])
        else:
            print(f"[watchdog] {stem} ingested but not activated (active release {cur} is newer)")

    def on_created(self, event):
        if not event.is_directory:
            self._handle(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self._handle(event.dest_path)


def main():
    WATCH_DIR.mkdir(parents=True, exist_ok=True)
    obs = Observer()
    obs.schedule(StageHandler(), str(WATCH_DIR), recursive=False)
    obs.start()
    print(f"[watchdog] watching {WATCH_DIR}")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        obs.stop()
    obs.join()


if __name__ == "__main__":
    main()
