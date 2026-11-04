"""The M1 exit test from docs/roadmap.md, against the real lab.

1. `knight run` against the lab produces a typed asset inventory.
2. An out-of-scope call is refused with its reason in the audit log.
3. After a halt, the last packet leaves within 5 seconds.

Runs with KNIGHT_LAB_TESTS=1 and Docker; CI runs it in the `lab` job.
"""

import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest

import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from knight import audit, cli, lab, run, scope

ROOT = Path(__file__).resolve().parents[1]
live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)


# Each test below failed before its fix: the wait was the test's own loop, and a docker ps that failed read as no containers.


def test_the_halt_wait_fails_instead_of_passing_when_nothing_stopped(monkeypatch):
    # A daemon that never stops the container: the wait fails at its limit, and never returns as if the halt had worked.
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    asked = []

    def daemon(cmd, **kwargs):
        asked.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "0123456789ab\n", "")

    monkeypatch.setattr(subprocess, "run", daemon)
    with pytest.raises(AssertionError, match="still running"):
        livelab.wait_stopped("m1-x", time.monotonic(), seconds=0.3)
    assert len(asked) > 1 and all("label=knight.engagement=m1-x" in cmd for cmd in asked)
    # A docker ps that fails proves nothing about the containers, so it fails the wait too.
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kwargs: subprocess.CompletedProcess(cmd, 1, "", "Cannot connect to the Docker daemon"))
    with pytest.raises(AssertionError, match="Cannot connect"):
        livelab.wait_stopped("m1-x", time.monotonic(), seconds=0.3)


@pytest.fixture
def engagement(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    lab.up()
    # An engagement of its own: the halt below kills every container of its engagement on the whole host.
    eng = livelab.engagement("m1")
    path, public, _ = livelab.signed(tmp_path, eng, limits={"requests_per_second_per_target": 5})
    return path, public, tmp_path, eng


@live
def test_m1_exit(engagement, capsys):
    path, public, tmp, eng = engagement
    base = ["run", "--scope", str(path), "--pub", str(public), "--call"]

    # 1. A typed asset inventory from the lab.
    good = tmp / "good.json"
    good.write_text(json.dumps({"engagement": eng, "run_id": "exit", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test", "inputs": {"port_profile": "top100"}}))
    assert cli.main([*base, str(good)]) == 0
    inventory = run.assets(eng, "exit")
    assert any(a["port"] == 3000 and a["state"] == "open" and a["basis"]["state"] == "observed" for a in inventory)
    assert all({"address", "port", "protocol", "state", "basis", "target"} <= set(a) for a in inventory)

    # 2. An out-of-scope call is refused, and the reason is in the audit chain.
    bad = tmp / "bad.json"
    bad.write_text(json.dumps({"engagement": eng, "run_id": "exit", "lane": "scout", "tool": "nmap", "target": "example.com"}))
    assert cli.main([*base, str(bad)]) == 2
    refused = [e for e in audit.read(eng) if e["kind"] == "call" and e["data"]["status"] == "refused"]
    assert refused and 'target "example.com" is not in scope' in refused[-1]["data"]["reasons"]

    # 3. A halt stops traffic within 5 seconds: guards drop everything, then containers die.
    slow = dict(json.loads(good.read_text()), run_id="exit-slow", inputs={"port_profile": "top1000"})
    verified = scope.verify(path, public)
    verified["limits"] = {"requests_per_second_per_target": 1}
    out = {}
    worker = threading.Thread(target=lambda: out.update(result=run.execute(slow, verified, public)))
    worker.start()
    deadline = time.monotonic() + 60
    # The tool itself, not any two containers: a hostname call's lookup and its guard come first, and a halt that
    # lands during the lookup reads as refused with no tool guard to drop.
    while not livelab.tool_running(eng):
        assert time.monotonic() < deadline, "the slow scan never started"
        time.sleep(0.2)
    time.sleep(2)
    started = time.monotonic()
    doc = audit.halt(eng, "M1 exit test", "ci")
    elapsed = livelab.wait_stopped(eng, started, seconds=5)
    worker.join(30)
    assert doc["guards_dropped"], "the halt did not reach the egress guard"
    assert out["result"].status == "halted"
    assert audit.verify(audit.chain_path(eng)) >= 4
    with capsys.disabled():
        print(f"\nM1 exit: inventory {len(inventory)} records; refusal chained; halt to silence {elapsed:.2f}s")
