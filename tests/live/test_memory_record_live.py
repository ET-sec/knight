"""Docker's own record of a memory kill decides the call, on a real daemon.

Each live test runs one call through `run.execute` and Knight's own container path: `container.Docker.run` on the
lanes daemon (daemons.lanes) starts the tool container through `container_argv` with no `--rm`, reads its State
with `docker inspect` (`Docker._memory`, `container.memory_record`) and removes it with `docker rm -f`. Only the tool
container is real. The name lookup, the images the call readies and the manifest rows are tests/fakebackend.py's,
so no lab service is reached and no guard starts: the tool runs as a none spec, on Docker's none network, as an
alpine shell under the probe profile's 64 MiB memory limit, and prints nmap's XML for the parser.

| Case | The shell runs | docker run exits | The call |
|---|---|---|---|
| A | a pipe whose last process the memory limit kills | 137 | failed, "killed by its memory limit (Docker recorded it)" |
| B | the same pipe, then prints the scan and exits 0 | 0 | failed, the daemon recorded an out-of-memory kill |
| C | as B, then exits 3 | 3 | failed, the daemon recorded an out-of-memory kill |
| control | prints the scan | 0 | done, with the scan's one port |

Under runc (no `--runtime`) each test asserts the call's verdict and the record the reader made. The same four then
run under runsc where the daemon registers it, as in CI's lab jobs. No call on main reaches runsc (the gate takes the
gvisor class only for a none spec, and no profile names it), so that half tests the reader, not any call: it asserts
the property, that an over-limit tool never ends as a clean success and the reader never refuses a clean tool, and
never the record. A runsc State that reads differently from runc's is a finding for the owner, never a reason to
loosen the reader. Every test prints what State read into the test output.

Opt in with KNIGHT_LAB_TESTS=1, in CI's lab-2 job.
"""

from __future__ import annotations

import json
import os
import shutil
from collections.abc import Callable
from typing import Any

import pytest
import yaml
from opabin import needs_opa

import fakebackend
import livelab
import sealed
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from knight import audit, container, daemons, profile, run, supply

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

# Pinned by index digest, as tests/test_runsc.py and the measurement that found case B pin it.
ALPINE = "alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a"
TARGET = "juice-shop.lab.test"
NMAP_XML = (
    '<nmaprun><host><address addr="172.18.0.2" addrtype="ipv4"/><ports>'
    '<port protocol="tcp" portid="3000"><state state="open"/><service name="ppp" method="table" conf="3"/></port>'
    "</ports></host></nmaprun>"
)
# 512 MiB through a tail that keeps it all, against a 64 MiB limit: the kernel kills the tail.
OVER = "head -c 536870912 /dev/zero | tail"
CASES: dict[str, tuple[str, int]] = {
    "A": (OVER, 137),
    "B": (f"{OVER} >/dev/null; printf '%s' \"$1\"", 0),
    "C": (f"{OVER} >/dev/null; printf '%s' \"$1\"; exit 3", 3),
    "control": ("printf '%s' \"$1\"", 0),
}
# The tool container's limits: those of the measurement, and of tests/test_runsc.py's memory test.
PROBE_SECONDS = 120
PROBE: dict[str, Any] = {"id": "oom.probe", "binary": "/bin/sh", "memory": "64m", "pids": 128, "timeout_seconds": PROBE_SECONDS, "capabilities": []}


class Probe(fakebackend.FakeBackend):
    """The fake daemon for all but the tool's container, which `real` runs in isolation class `runtime` with the
    case's script; `outcomes` keeps what Docker.run gave back."""

    def __init__(self, real: container.Docker, script: str, runtime: str) -> None:
        super().__init__(names={TARGET: "172.18.0.2"})
        self.real, self.script, self.runtime = real, script, runtime
        self.outcomes: list[container.Outcome] = []

    def run(self, prof: profile.Profile, argv: list[str], image: str | None, isolation: container.Isolation, **kwargs: Any) -> container.Outcome:
        if isolation.mode == container.RESOLVE:
            looked: container.Outcome = super().run(prof, argv, image, isolation, **kwargs)
            return looked
        # The call's own labels, so a leftover is found by its engagement; no guard, no network, no broker.
        spec = container.Isolation(
            container.NONE, isolation.run_id, isolation.engagement, isolation.lane, mode=container.NONE,
            call_id=isolation.call_id, attempt=isolation.attempt, deadline=isolation.deadline,
            isolation=self.runtime, max_output=isolation.max_output,
        )
        timeout: int | None = kwargs.pop("timeout", None)
        outcome = self.real.run(
            profile.Profile(dict(PROBE)), ["/bin/sh", "-c", self.script, "sh", NMAP_XML], ALPINE, spec,
            timeout=min(timeout or PROBE_SECONDS, PROBE_SECONDS), **kwargs,
        )
        self.outcomes.append(outcome)
        return outcome


def _unwrapped_nmap(monkeypatch: pytest.MonkeyPatch) -> None:
    """nmap's scout profile with no `output`, so the call reads the tool's standard output as the probe prints it."""
    real_read = profile.read
    data = {key: value for key, value in real_read("scout", "nmap")[0].data.items() if key != "output"}
    profile.validate(data, "scout", "nmap")

    def read(lane: str, name: str, root: Any = None, catalog_profile: Any = None) -> Any:
        if lane == "scout" and name == "nmap" and catalog_profile is None:
            return profile.Profile(data), f"profiles/{lane}/{name}.yaml", yaml.safe_dump(data).encode()
        return real_read(lane, name, root, catalog_profile)

    monkeypatch.setattr(profile, "read", read)


def _fake_tools() -> None:
    """The fake daemon's manifest rows in place of the seeded install's, as a unit test's home holds them: the seeded
    files are removed (livelab.seed writes a folder once) and fakebackend.installed writes its rows."""
    folder = supply.machine_lock_path().parent
    for name in (supply.MANIFEST, supply.MACHINE_LOCK, supply.TOOLS_CHAIN):
        (folder / name).unlink(missing_ok=True)
    fakebackend.installed()


def _states(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """What each docker inspect of a tool container printed, kept as the reader reads it."""
    seen: list[str] = []
    real: Callable[..., container.MemoryRecord] = container.memory_record

    def spy(proc: Any, code: int) -> container.MemoryRecord:
        seen.append(proc.stdout.decode("utf-8", "replace").strip() if proc.returncode == 0 else f"docker inspect exited {proc.returncode}")
        return real(proc, code)

    monkeypatch.setattr(container, "memory_record", spy)
    return seen


def _call(tmp_path: Any, monkeypatch: pytest.MonkeyPatch, case: str, runtime: str, real: container.Docker) -> tuple[run.Result, Probe, list[str], str]:
    eng = livelab.engagement("oom")
    _, public, verified = livelab.signed(tmp_path, eng)
    _unwrapped_nmap(monkeypatch)
    _fake_tools()
    probe = Probe(real, CASES[case][0], runtime)
    monkeypatch.setattr(container, "backend", lambda daemon=None: probe)
    states = _states(monkeypatch)
    call = {"engagement": eng, "run_id": "r1", "lane": "scout", "tool": "nmap", "target": TARGET, "inputs": {"port_profile": "top100"}}
    return run.execute(call, verified, public), probe, states, eng


def _print(request: pytest.FixtureRequest, runtime: str, case: str, result: run.Result, probe: Probe, states: list[str]) -> None:
    reporter = request.config.pluginmanager.get_plugin("terminalreporter")
    if reporter is None:
        return
    record = probe.outcomes[-1].memory if probe.outcomes else None
    reporter.write_line(
        f"State runtime={runtime} case={case} docker_run_exit={result.exit_code} "
        f"oom_killed={None if record is None else record.oom_killed} status={result.status} reasons={result.reasons} "
        f"state={states[-1] if states else 'not read'}"
    )


def _left(eng: str) -> list[str]:
    """Every container on the lanes daemon, in any state, carrying the engagement's label."""
    left: list[str] = livelab.ps("-a", "--filter", f"label=knight.engagement={eng}", "-q")
    return left


@needs_opa
@pytest.mark.parametrize("case", list(CASES))
def test_dockers_record_of_a_memory_kill_decides_the_call_under_runc(tmp_path: Any, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest, case: str) -> None:
    result, probe, states, eng = _call(tmp_path, monkeypatch, case, "runc", container.Docker(daemons.lanes()))
    _print(request, "runc", case, result, probe, states)
    code = CASES[case][1]
    assert len(probe.outcomes) == 1 and len(states) == 1
    record = probe.outcomes[0].memory
    assert record is not None and record.oom_killed is (case != "control"), (record, states)
    assert json.loads(states[0])["ExitCode"] == code
    assert result.record is not None
    failure = json.loads(sealed.text(result.record)).get("failure")
    if case == "control":
        assert result.status == "done", result.reasons
        assert [a["port"] for a in run.assets(eng, "r1")] == [3000]
    elif case == "A":
        assert result.status == "failed"
        assert result.reasons == ["tool exited with 137: killed by its memory limit (Docker recorded it)"]
        assert failure == "tool_exit"
    else:
        assert result.status == "failed"
        assert result.reasons == [f"the tool exited {code}; the daemon recorded an out-of-memory kill in its container"]
        assert failure == "tool_exit" and result.assets is None
    calls = [e["data"] for e in audit.read(eng) if e["kind"] == "call"]
    assert calls[-1]["status"] == result.status
    # Knight removed the tool container once it read the record.
    assert _left(eng) == []


@needs_opa
@pytest.mark.parametrize("case", list(CASES))
def test_under_runsc_an_over_limit_tool_never_ends_clean_and_a_clean_one_is_never_refused(tmp_path: Any, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest, case: str) -> None:
    # A test of the reader where the daemon registers runsc: no call on main reaches runsc. The record is printed and
    # never asserted.
    real = container.Docker(daemons.lanes())
    why = daemons.runtime_refusal(real.identity(), "gvisor")
    if why is not None:
        pytest.skip(f"runsc cannot run on the lanes daemon: {why}")
    result, probe, states, eng = _call(tmp_path, monkeypatch, case, "gvisor", real)
    _print(request, "runsc", case, result, probe, states)
    assert len(probe.outcomes) == 1
    if case == "control":
        assert result.status == "done", result.reasons
    else:
        assert result.status != "done", (result.reasons, states)
    assert _left(eng) == []
