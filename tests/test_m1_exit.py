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
import yaml

from knight import audit, cli, lab, run, scope

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)


def _containers(label):
    return subprocess.run(["docker", "ps", "-q", "--filter", f"label={label}"], capture_output=True, text=True).stdout.split()


@pytest.fixture
def engagement(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    lab.up()
    path = tmp_path / "lab.yaml"
    doc = yaml.safe_load((ROOT / "examples" / "scope" / "lab.yaml").read_text())
    doc["scope"]["limits"] = {"requests_per_second_per_target": 5}
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return path, public, tmp_path


def test_m1_exit(engagement, capsys):
    path, public, tmp = engagement
    base = ["run", "--scope", str(path), "--pub", str(public), "--call"]

    # 1. A typed asset inventory from the lab.
    good = tmp / "good.json"
    good.write_text(json.dumps({"engagement": "lab-001", "run_id": "exit", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test", "inputs": {"port_profile": "top100"}}))
    assert cli.main([*base, str(good)]) == 0
    inventory = run.assets("exit")
    assert any(a["port"] == 3000 and a["state"] == "open" and a["basis"]["state"] == "observed" for a in inventory)
    assert all({"address", "port", "protocol", "state", "basis", "target"} <= set(a) for a in inventory)

    # 2. An out-of-scope call is refused, and the reason is in the audit chain.
    bad = tmp / "bad.json"
    bad.write_text(json.dumps({"engagement": "lab-001", "run_id": "exit", "lane": "scout", "tool": "nmap", "target": "example.com"}))
    assert cli.main([*base, str(bad)]) == 2
    refused = [e for e in audit.read("lab-001") if e["kind"] == "call" and e["data"]["status"] == "refused"]
    assert refused and 'target "example.com" is not in scope' in refused[-1]["data"]["reasons"]

    # 3. A halt stops traffic within 5 seconds: guards drop everything, then containers die.
    slow = dict(json.loads(good.read_text()), run_id="exit-slow", inputs={"port_profile": "top1000"})
    verified = scope.verify(path, public)
    verified["limits"] = {"requests_per_second_per_target": 1}
    out = {}
    worker = threading.Thread(target=lambda: out.update(result=run.execute(slow, verified, public)))
    worker.start()
    deadline = time.monotonic() + 60
    while not _containers("knight.run=exit-slow") or len(_containers("knight.run=exit-slow")) < 2:
        assert time.monotonic() < deadline, "the slow scan never started"
        time.sleep(0.2)
    time.sleep(2)
    started = time.monotonic()
    doc = audit.halt("lab-001", "M1 exit test", "ci")
    while _containers("knight.engagement=lab-001"):
        assert time.monotonic() - started < 5, "containers still running 5 seconds after the halt"
        time.sleep(0.1)
    elapsed = time.monotonic() - started
    worker.join(30)
    assert doc["guards_dropped"], "the halt did not reach the egress guard"
    assert out["result"].status == "halted"
    assert audit.verify(audit.chain_path("lab-001")) >= 4
    with capsys.disabled():
        print(f"\nM1 exit: inventory {len(inventory)} records; refusal chained; halt to silence {elapsed:.2f}s")
