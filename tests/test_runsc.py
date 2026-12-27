"""gVisor (`runsc`, systrap) holds what Knight's gvisor class promises: its own kernel,
no capabilities, and the memory and pids limits Knight passes on every call.

Runs against any Docker daemon with `runsc` registered: in CI on a clean runner, and on
the Mac against knight-re with
KNIGHT_RUNSC_DOCKER_HOST=unix:///Volumes/CyberLab/vms/knight-re/sock/docker.sock.
Opt in with KNIGHT_RUNSC_TESTS=1.
"""

from __future__ import annotations

import os
import subprocess

import pytest

import livelab
from knight import confine, container, daemons, profile

pytestmark = pytest.mark.skipif(os.environ.get("KNIGHT_RUNSC_TESTS") != "1",
                                reason="set KNIGHT_RUNSC_TESTS=1 where a Docker daemon has runsc registered")

# Pinned by index digest; sandbox/vm/provision.sh pulls exactly this into knight-re.
ALPINE = "alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a"
LOCKED = ["--rm", "--network", "none", "--cap-drop", "ALL", "--user", "65534:65534", "--read-only",
          "--security-opt", "no-new-privileges"]


def docker(*args, stdin=None, timeout=180):
    host = os.environ.get("KNIGHT_RUNSC_DOCKER_HOST")
    argv = ["docker", *(["--host", host] if host else []), *args]
    return subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=timeout, check=False,
                          env=confine.docker_env())


def test_runsc_is_registered_on_systrap():
    out = docker("info", "--format", "{{json .Runtimes.runsc}}")
    assert out.returncode == 0, out.stderr
    assert "--platform=systrap" in out.stdout


def test_gvisor_kernel_and_no_capabilities():
    # PID 1's sets, the bounding set included: a non-root uid has no effective capabilities
    # under any runtime, so CapEff of the shell alone could not fail.
    out = docker("run", *LOCKED, "--runtime", "runsc", ALPINE, "sh", "-c", "uname -r; grep -E '^Cap(Eff|Prm|Bnd)' /proc/1/status")
    assert out.returncode == 0, out.stderr
    assert "gvisor" in out.stdout
    for cap in ("CapEff", "CapPrm", "CapBnd"):
        assert f"{cap}:\t0000000000000000" in out.stdout, out.stdout


def test_gvisor_container_over_its_memory_limit_is_killed():
    out = docker("run", "--rm", "--network", "none", "--runtime", "runsc", "--memory", "64m", "--memory-swap", "64m",
                 ALPINE, "sh", "-c", "head -c 268435456 /dev/zero | tail >/dev/null; echo survived")
    assert out.returncode == 137
    assert "survived" not in out.stdout


FORK = """i=0
while [ $i -lt 400 ]; do sleep 20 2>/dev/null & [ $? -ne 0 ] && break; i=$((i+1)); done
sleep 1; echo "started=$i"
"""


def test_gvisor_container_over_its_pids_limit_is_killed():
    # Under runsc the sandbox itself holds about 30 host pids, and a fork past the limit
    # ends the whole sandbox (no partial "can't fork" as under runc).
    out = docker("run", "-i", "--rm", "--network", "none", "--runtime", "runsc", "--pids-limit", "128", ALPINE,
                 "sh", "-s", stdin=FORK)
    assert out.returncode != 0
    assert "started=400" not in out.stdout
    roomy = docker("run", "-i", "--rm", "--network", "none", "--runtime", "runsc", "--pids-limit", "1024", ALPINE,
                   "sh", "-s", stdin=FORK)
    assert "started=400" in roomy.stdout


def test_the_backend_runs_a_gvisor_call_under_runsc(real_identity):
    # Slice 3.3: a none spec of the gvisor class, through container.Docker as a call's tool runs, is judged on this
    # daemon's own docker info (real_identity lifts conftest's stand-in for it) and runs under runsc, with Knight's
    # hardening flags and no network: the kernel it reports is gVisor's and it holds no capabilities.
    host = os.environ.get("KNIGHT_RUNSC_DOCKER_HOST") or "unix:///var/run/docker.sock"
    box = container.Docker(daemons.Daemon("runsc-test", host))
    assert daemons.runtime_refusal(box.identity(), "gvisor") is None
    prof = profile.Profile({"id": "runsc.kernel", "binary": "sh", "memory": "64m", "pids": 128, "timeout_seconds": 120, "capabilities": []})
    spec = container.Isolation("none", "runsc-test", livelab.engagement("runsc"), "artifact", mode=container.NONE, isolation="gvisor")
    argv = ["sh", "-c", "uname -r; grep -E '^Cap(Eff|Prm|Bnd)' /proc/1/status"]
    outcome = box.run(prof, argv, ALPINE, spec)
    assert outcome.proc is not None and outcome.proc.returncode == 0, outcome.proc and outcome.proc.stderr
    out = outcome.proc.stdout.decode()
    assert "gvisor" in out and not outcome.guarded
    for cap in ("CapEff", "CapPrm", "CapBnd"):
        assert f"{cap}:\t0000000000000000" in out, out
