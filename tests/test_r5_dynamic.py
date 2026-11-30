"""Control-flow tests of the Podman dynamic verifier with a stubbed podman (no container runtime needed).

The real podman path is validated on the Raspberry Pi (docs/r5/REEXPERIMENT.md)."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "Primary_ECU"))
sys.path.insert(0, str(REPO))

from ecu import dynamic  # noqa: E402


class FakePodman:
    def __init__(self, procs=("bash", "Head_Unit_app"), probe_exits=(0, 1), running=True, logs="", diff="",
                 probe_hang=False):
        self.procs, self.probe_exits, self.running = list(procs), list(probe_exits), running
        self.logs, self.diff, self.probe_hang = logs, diff, probe_hang
        self.calls = []
        self._probe_i = 0

    def __call__(self, cmd, timeout, check=False):
        self.calls.append(cmd)
        sub = cmd[1]
        out, rc = "", 0
        if sub == "load":
            out = "Loaded image: localhost/muca-candidate:latest"
        elif sub == "inspect" and "-f" in cmd:
            fmt = cmd[cmd.index("-f") + 1]
            if "Running" in fmt:
                out = "true" if self.running else "false"
            elif "ExitCode" in fmt:
                out = "exited 1"
            else:
                out = "running" if self.running else "exited"
        elif sub == "inspect":
            out = json.dumps([{"HostConfig": {"ReadonlyRootfs": True, "NetworkMode": "bridge", "CapDrop": []},
                               "Config": {"User": ""}, "OCIRuntime": "crun"}])
        elif sub == "top":
            out = "COMMAND\n" + "\n".join(self.procs)
        elif sub == "exec" and cmd[3] == "sh":
            out = "\n".join(self.procs)
        elif sub == "exec":
            if self.probe_hang:
                raise dynamic.DynamicTimeout("probe")
            rc = self.probe_exits[self._probe_i]
            self._probe_i += 1
        elif sub == "logs":
            out = self.logs
        elif sub == "diff":
            out = self.diff
        return subprocess.CompletedProcess(cmd, rc, out, "")


@pytest.fixture
def verifier(tmp_path):
    return dynamic.PodmanDynamicVerifier("current", dynamic.POLICY_DEFAULT, timeout_sec=60)


def run(monkeypatch, verifier, tmp_path, fake):
    monkeypatch.setattr(dynamic, "_run", fake)
    monkeypatch.setattr(dynamic.time, "sleep", lambda s: None)
    return verifier.run(str(tmp_path / "x.tar"), "ivi_2.0.0", tmp_path / "report.txt")


def test_benign_pass(monkeypatch, verifier, tmp_path):
    r = run(monkeypatch, verifier, tmp_path, FakePodman())
    assert r["decision"] == "PASS", r
    for k in ("image_loading_ms", "container_startup_ms", "runtime_verification_ms", "scenario_ms", "teardown_ms"):
        assert k in r["timings"]
    assert r["isolation_effective"]["ReadonlyRootfs"] is True
    assert [p["via"] for p in r["probes"]] == ["exec", "exec"]


def test_unexpected_process(monkeypatch, verifier, tmp_path):
    r = run(monkeypatch, verifier, tmp_path, FakePodman(procs=("bash", "updater-helper")))
    assert (r["decision"], r["reason"]) == ("FAIL", "RUNTIME_UNEXPECTED_PROC")


def test_probe_bypass(monkeypatch, verifier, tmp_path):
    r = run(monkeypatch, verifier, tmp_path, FakePodman(probe_exits=(0, 0)))
    assert (r["decision"], r["reason"]) == ("FAIL", "RUNTIME_OUTCOME_MISMATCH")


def test_restricted_write(monkeypatch, verifier, tmp_path):
    r = run(monkeypatch, verifier, tmp_path, FakePodman(logs="/etc/ld.so.preload: Read-only file system"))
    assert any(f["reason"] == "RUNTIME_RESTRICTED_WRITE" for f in r["findings"])


def test_exited_container_not_observable(monkeypatch, verifier, tmp_path):
    fake = FakePodman(running=False)
    monkeypatch.setattr(dynamic, "_run", fake)
    monkeypatch.setattr(dynamic.time, "sleep", lambda s: None)
    r = verifier.run(str(tmp_path / "x.tar"), "ivi_2.0.0", tmp_path / "report.txt")
    # container exits right after start -> readiness returns 'exited', probes run as separate runs
    assert r["decision"] == "FAIL"
    assert any(f["reason"] == "RUNTIME_NOT_OBSERVABLE" for f in r["findings"])


def test_probe_timeout(monkeypatch, verifier, tmp_path):
    r = run(monkeypatch, verifier, tmp_path, FakePodman(probe_hang=True))
    assert (r["decision"], r["reason"]) == ("FAIL", "RUNTIME_TIMEOUT")
    # teardown still removed the container
    fake_calls = [c for c in r.get("residue", {}).get("containers", [])]
    assert fake_calls == []


def test_restricted_changes_filter():
    ign = ["/etc/hosts", "/etc/resolv.conf", "/etc/hostname"]
    r = ("/etc", "/usr")
    assert dynamic._restricted_changes(["/etc", "/etc/hosts", "/etc/resolv.conf"], r, ign) == []
    assert dynamic._restricted_changes(["/etc", "/etc/hosts", "/etc/ld.so.preload"], r, ign) == ["/etc/ld.so.preload"]
    assert dynamic._restricted_changes(["/usr/bin/x"], r, ign) == ["/usr/bin/x"]
    assert dynamic._restricted_changes(["/tmp/a"], r, ign) == []
