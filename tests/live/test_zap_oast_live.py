"""With the active ZAP image, a callback the test forces on, aimed at an address the
guard does not open, is dropped, and the lab's sink sees nothing.

The active image keeps ZAP's oast add-on because ascanrules will not load without it, and the wrapper,
containers/zap-active/active.py, holds it inert. This test takes the wrapper out of that hold on purpose: its probe,
tests/live/zap_oast_probe.py, starts ZAP in the real built image with the wrapper's own start line changed in one word,
the service for scan rules set to BOAST (BOAST Outpost for AppSec Testing, an out of band server), and one setting
added, its server at the sink's address. It scans Juice Shop with the three rules that ask oast for a payload, and
ZAP's log must show it tried to register with that server and that a try timed out connecting to the sink's address. ZAP runs in the network namespace of Knight's egress guard,
open to Juice Shop's address on port 3000 alone, as tests/test_guard.py runs a tool behind a real guard. The gate refuses the active profile on any
daemon but knight-net's, so the call is not made through `knight run`; the guard is the one Knight starts for a call.

The sink is named by its address, read with docker inspect, never by a name, so the guard is what is tested and not
the name lookup. Its log (one `HIT` line per connection it accepts from another address) must show nothing from the
scan's window, and a connection the test then makes from the open lab network must show, so the log is read right.
The capture witness (tests/witness.py), which only CI's lab job records, must show no packet to or from the sink in
that window, packets from the guard's address to Juice Shop alone, and some to Juice Shop, so it was watching.

Opt in with KNIGHT_LAB_TESTS=1; the capture test also needs KNIGHT_WITNESS_PCAP, which a workstation does not have, so
there it skips and CI's lab-4 job runs it.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
import witness
from knight import daemons, guard, images, lab
# The capture witness's fixtures and its flush through a canary, from the module that holds them.
from test_witness_live import canary, flush, pcap  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]
live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)
# The unit shards never set KNIGHT_LAB_TESTS, so they never reach capture_path, which raises on CI when no capture is named.
captured = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None or witness.capture_path(os.environ) is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and a capture witness (KNIGHT_WITNESS_PCAP); CI's lab job records one, a workstation does not",
)

TARGET = "juice-shop.lab.test"
PORT = 3000
RULES = ["40043", "90023", "90036"]


def _load(name: str, path: Path) -> Any:
    """A module read from its file with no bytecode written: a __pycache__ in containers/zap-active/ would make images.ensure refuse."""
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = before
    return module


def probe_module() -> Any:
    """The probe the image runs, read from the same file the test mounts."""
    return _load("zap_oast_probe_under_test", ROOT / "tests" / "live" / "zap_oast_probe.py")


def test_the_probe_changes_the_wrappers_start_line_in_the_service_alone_and_names_the_sink_by_address():
    probe = probe_module()
    active = _load("zap_active_under_test", ROOT / "containers/zap-active" / "active.py")
    wrapper = active.zap_command("/tmp/w", "/tmp/w/home", "/tmp/w/hosts", 8090, "k")
    line = probe.forced(wrapper, "172.30.0.9")
    assert [(a, b) for a, b in zip(wrapper, line, strict=False) if a != b] == [("oast.activeScanService=None", "oast.activeScanService=BOAST")]
    assert line[len(wrapper):] == ["-config", "oast.boast.uri=http://172.30.0.9:80/events"]
    assert "oast.callback.localaddr=127.0.0.1" in line and "oast.callback.remoteaddr=127.0.0.1" in line
    # A wrapper line that no longer holds the one word, or holds it twice, is refused, so the probe never forces a guess.
    for changed in ([w for w in wrapper if w != "oast.activeScanService=None"], [*wrapper, "-config", "oast.activeScanService=None"]):
        with pytest.raises(SystemExit, match="does not hold"):
            probe.forced(changed, "172.30.0.9")


def dropped_at_sink(failures: list[str], sink: str) -> list[str]:
    """The failed registrations in `failures` (zap_oast_probe.register_failures) that are a connect to the sink's own
    address and port timing out, which is what the guard dropping ZAP's packets looks like from ZAP."""
    connect = re.compile(rf"SocketTimeoutException: Connect to https?://{re.escape(sink)}:{probe_module().SINK_PORT} failed: Connect timed out")
    return [f for f in failures if connect.search(f)]


def test_only_a_connect_to_the_sinks_address_that_timed_out_counts_as_the_guard_dropping_it():
    # A registration that broke before ZAP sent a packet, or at another address, or that reached the sink and was
    # refused, is not the guard's drop, so the live test cannot pass on it.
    sink = "172.30.0.9"
    timeout = "org.zaproxy.addon.network.common.ZapSocketTimeoutException: Connect to http://172.30.0.9:80 failed: Connect timed out"
    assert dropped_at_sink([f"java.lang.IllegalStateException: x | Caused by: {timeout}", "y"], sink) == [f"java.lang.IllegalStateException: x | Caused by: {timeout}"]
    for other in (
        "java.net.URISyntaxException: Illegal character in authority at index 7: http://172.30.0.9:80/events",
        "java.lang.NullPointerException: Cannot invoke \"String.length()\" | Caused by: none",
        timeout.replace("172.30.0.9", "172.30.0.90"),
        timeout.replace(":80 ", ":8080 "),
        timeout.replace("Connect timed out", "Connection refused"),
        timeout.replace("ZapSocketTimeoutException", "ZapUnknownHostException"),
    ):
        assert dropped_at_sink([other], sink) == [], other


@dataclass(frozen=True)
class Forced:
    """One run of the probe behind the guard: its window on the test's clock, the addresses, and what it printed."""
    start_ns: int
    end_ns: int
    target: str
    sink: str
    guard_address: str
    result: dict[str, Any]
    hits: list[str]


# The probe runs once per process; the capture test reads the same run the sink test judged.
_RUNS: list[Forced] = []


def address_of(container: str) -> str:
    """The container's IPv4 address on the lab network, from docker inspect; never a name."""
    out = livelab.docker("inspect", "--format", f'{{{{ (index .NetworkSettings.Networks "{lab.NETWORK}").IPAddress }}}}', container)
    assert out.returncode == 0 and out.stdout.strip(), f"docker inspect {container} failed: {out.stderr.strip()[-300:]}"
    return out.stdout.strip()


def sink_hits(since: str) -> list[str]:
    """The `HIT` lines the sink printed since `since`: one per connection it accepted from an address that is not its own."""
    out = livelab.docker("logs", "--since", since, f"{lab.PROJECT}-sink-1")
    assert out.returncode == 0, out.stderr
    return [line for line in (out.stdout + out.stderr).splitlines() if line.startswith("HIT ")]


def stamp() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def forced_run() -> Forced:
    if _RUNS:
        return _RUNS[0]
    lab.up(injection=True)
    eng = livelab.engagement("oast")
    target = address_of(f"{lab.PROJECT}-juice-shop-1")
    sink = address_of(f"{lab.PROJECT}-sink-1")
    tag = images.ensure("zap-active", daemon=daemons.lanes())
    since = stamp()
    start_ns = time.time_ns()
    name = guard.start(target, lab.NETWORK, f"knight-test-oast-guard-{eng}", "oast", eng, "web", port=PORT, daemon=daemons.lanes())
    tool = f"knight-test-oast-zap-{eng}"
    try:
        guard_address = address_of(name)
        probe = livelab.docker(
            "run", "--rm", "--name", tool, "--network", f"container:{name}", "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=512m", "--user", "65534:65534", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true", "--security-opt", f"seccomp={ROOT / 'sandbox/seccomp' / 'zap-active.json'}",
            "--memory", "2g", "--pids-limit", "512", "--cpus", "1",
            "-v", f"{ROOT / 'tests' / 'live'}:/probe:ro", "--entrypoint", "/usr/bin/python3", tag,
            "-B", "/probe/zap_oast_probe.py", TARGET, target, str(PORT), sink,
            timeout=900,
        )
    finally:
        livelab.docker("rm", "-f", tool)
        guard.stop(name, daemon=daemons.lanes())
    end_ns = time.time_ns()
    hits = sink_hits(since)
    assert probe.returncode == 0, probe.stderr[-2000:]
    result = json.loads(probe.stdout.strip().splitlines()[-1])
    assert result["rc"] == 0, (result.get("error"), probe.stderr[-2000:])
    _RUNS.append(Forced(start_ns, end_ns, target, sink, guard_address, result, hits))
    return _RUNS[0]


@live
def test_a_callback_the_test_forces_on_is_dropped_by_the_guard_and_the_sink_logs_nothing():
    run = forced_run()
    result = run.result
    # The test's forcing took: ZAP reads back BOAST as the service for scan rules, with its server at the sink's address,
    # the three rules that ask oast for a payload are the ones on, and the callback listener is still on loopback.
    assert result["service"] == "BOAST", result
    assert result["boast"].get("server") == probe_module().boast_uri(run.sink), result["boast"]
    assert result["rules"] == RULES, result["rules"]
    assert result["stray"] == [], result["stray"]
    # Nothing arrived at the sink while ZAP ran.
    assert run.hits == [], run.hits
    # The scan ran through the guard to the approved origin, and ZAP tried to register with the BOAST server at the sink
    # and failed: its own log holds the stack traces, so the forced service was asked for a payload. At least one of
    # them is a connect to the sink's address that timed out, so the registration failed because the guard dropped it,
    # and not for a reason that would leave no packet to drop.
    assert result["messages"] > 0, result
    dropped = dropped_at_sink(result["register_failed"], run.sink)
    assert dropped, ("no registration timed out connecting to the sink", result["register_failed"], result["tried"])
    print(f"\nforced BOAST at {run.sink}: {len(dropped)} registrations timed out connecting to it, the first: {dropped[0]}")
    # The control: one connection from the open lab network, with no guard, does show in the sink's log.
    since = stamp()
    reach = livelab.docker(
        "run", "--rm", "--network", lab.NETWORK, "--cap-drop", "ALL", "--user", "65534:65534", "--read-only",
        "--entrypoint", "wget", guard.ensure_image(daemon=daemons.lanes()), "-q", "-T", "5", "-O", "/dev/null",
        probe_module().boast_uri(run.sink), timeout=90,
    )
    deadline = time.monotonic() + 10
    while not sink_hits(since):
        assert time.monotonic() < deadline, f"the sink logged no HIT for a connection from the open lab network: {reach.stderr[-300:]}"
        time.sleep(0.5)


@captured
def test_the_capture_shows_nothing_to_the_sink_while_the_forced_callback_ran(canary, pcap):
    run = forced_run()
    _, before = flush(pcap, canary)
    window = [p for p in before if run.start_ns <= p.ns <= run.end_ns]
    touched = [p for p in window if run.sink in (p.src, p.dst)]
    assert touched == [], f"packets to or from the sink at {run.sink} while the forced callback ran: {touched[:5]}"
    # Everything that left the guard's address went to the approved one, and the capture saw the scan reach it.
    stray = [p for p in window if p.src == run.guard_address and p.dst != run.target]
    assert stray == [], f"packets left the guard for an address it does not open: {stray[:5]}"
    seen = witness.require_traffic(window, run.target, run.start_ns, run.end_ns)
    print(f"\nwitness: {seen} packets to or from {run.target} while the forced callback ran; none to or from the sink at {run.sink}")

