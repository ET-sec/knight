"""Slice 3.2 exit: a halt from a shell whose Docker context is Docker Desktop still kills on knight-re.

Runs on a Mac with the CyberLab volume open and knight-re started by
`sandbox/vm/knight-re.sh start`, with Docker Desktop's VM stopped, as it always is
while knight-re runs (docs/runtime.md). Opt in with KNIGHT_RE_TESTS=1.

The halt runs as its own process, from an environment whose docker config
names Docker Desktop's context as the current one and holds no knight.toml
setting, so every command the halt sends without naming its daemon would
reach Desktop's socket, where nothing answers. The unit test of the same
exit is test_halt_from_a_shell_whose_context_is_docker_desktop_still_kills_on_knight_re
in tests/test_audit.py.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

import pytest

import childenv
from knight import audit, confine, container, daemons

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_RE_TESTS") != "1" or sys.platform != "darwin",
    reason="set KNIGHT_RE_TESTS=1 on a Mac with knight-re running",
)

# Pinned by index digest; sandbox/vm/provision.sh pulls exactly this while the build profile allows it.
ALPINE = "alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a"


@pytest.fixture(scope="module")
def vm():
    inst = confine.instance()
    if inst is None or inst.get("status") != "Running":
        pytest.fail("knight-re is not running; sandbox/vm/knight-re.sh start")
    return inst


def on_re(re: daemons.Daemon, *args: str, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(re.argv(*args), capture_output=True, text=True, timeout=timeout, check=False, env=re.env())


def desktop_shell(tmp_path: Path) -> dict[str, str]:
    """A docker config whose current context is Docker Desktop's, as Desktop writes it, and nothing else."""
    config = tmp_path / "docker-config"
    sock = f"unix://{Path.home()}/.docker/run/docker.sock"
    meta = config / "contexts" / "meta" / hashlib.sha256(b"desktop-linux").hexdigest() / "meta.json"
    meta.parent.mkdir(parents=True)
    meta.write_text(json.dumps({"Name": "desktop-linux", "Metadata": {}, "Endpoints": {"docker": {"Host": sock, "SkipTLSVerify": False}}}))
    (config / "config.json").write_text(json.dumps({"auths": {"knight.invalid": {}}, "currentContext": "desktop-linux"}))
    return {"DOCKER_CONFIG": str(config)}


def test_halt_from_a_docker_desktop_shell_kills_a_running_knight_re_container(vm, tmp_path, monkeypatch):
    assert not confine.docker_desktop_vm_running(), "stop Docker Desktop's VM first: it and knight-re never run together"
    re = daemons.knight_re()
    assert re is not None, "knight-re's docker socket is not where Lima forwards it"
    shell = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], **desktop_shell(tmp_path)}
    # The precondition: a docker command that names no daemon reaches Docker Desktop's context from this shell.
    shown = subprocess.run(["docker", "context", "show"], capture_output=True, text=True, timeout=30, check=False, env=shell)
    assert shown.stdout.strip() == "desktop-linux", shown.stderr
    home = tmp_path / "knight-home"
    monkeypatch.setenv("KNIGHT_HOME", str(home))
    eng = f"live-halt-{secrets.token_hex(4)}"
    started = on_re(re, "run", "-d", "--rm", "--runtime", "runsc", "--network", "none",
                    "--label", f"knight.engagement={eng}", "--label", "knight.run=live-halt", "--label", "knight.lane=re",
                    ALPINE, "sleep", "600")
    assert started.returncode == 0, started.stderr
    cid = started.stdout.strip()
    try:
        # Recorded as the run loop records a call's start: the daemon's name, socket and the id it reports now.
        ident = container.backend(re).identity()
        audit.append(eng, audit.CALL_STARTED, {"run_id": "live-halt", "lane": "re", "tool": "sleep", "plan": None, "daemon": {k: ident[k] for k in ("name", "host", "id")}})
        # child_env puts tests/noanchor on the Python import path, so the child sets the anchor seams and never reaches the pinned home.
        lima = {"LIMA_HOME": os.environ["LIMA_HOME"]} if os.environ.get("LIMA_HOME") else {}
        env = childenv.child_env(home, HOME=shell["HOME"], DOCKER_CONFIG=shell["DOCKER_CONFIG"], **lima)
        halted = subprocess.run([sys.executable, "-m", "knight.cli", "halt", eng, "--reason", "live"], capture_output=True, text=True, timeout=120, check=False, env=env)
        assert halted.returncode == 0, halted.stderr
        deadline = time.monotonic() + 5
        while on_re(re, "ps", "-q", "--filter", f"label=knight.engagement={eng}").stdout.strip():
            assert time.monotonic() < deadline, "the knight-re container still runs 5 seconds after the halt"
            time.sleep(0.2)
        entries = audit.read(eng)
        assert [e["kind"] for e in entries] == ["call_started", "halt"]
        rows = {r["name"]: r for r in entries[-1]["data"]["daemons"]}
        engine = on_re(re, "info", "--format", "{{.ID}}").stdout.strip()
        assert rows["knight-re"]["reached"] is True and rows["knight-re"]["id"] == engine and cid[:12] in [k[:12] for k in rows["knight-re"]["killed"]]
        assert rows["desktop-linux"]["reached"] is False
    finally:
        on_re(re, "rm", "-f", cid)
