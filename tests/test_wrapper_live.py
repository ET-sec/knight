"""The in-image wrapper on a real Docker daemon, seen only from the harness.

Each test runs with KNIGHT_LAB_TESTS=1 and Docker, in continuous integration's (CI's) `lab` job, and never on a
workstation by an agent. Eight of them run a wrapped call of a small test tool through the production path: container
Docker.run with a `none` spec, so the call gets the hardening every call gets (a read-only root, user 65534, every
capability dropped, no-new-privileges, no network at all, no host mount, no shared process or interprocess communication namespace) under the
runtime its spec names, and its control stream goes through container.control_feed and daemons.bounded. One more
runs a scout nmap call against the bundled lab through run.execute. Two tests here are not live: one reads the
probe's source and holds it to the attempts listed below, and one drives the probe_image fixture with Docker stubbed
and holds it to a private home and anchor seams of its own.

The test tool's image is built here from tests/live/images/wrapper-probe/: the wrapper stage of nmap/Dockerfile, with
wrapper/ staged into the context by images.stage_wrapper, beside a POSIX sh probe. The probe acts only inside its own
container, on process 1, on its own streams and on its own child, and attempts exactly seven things: it holds
/proc/1/fd/0 open, writes bytes to /proc/1/fd/1 and to its own stdout, reads /proc/1/mem once, reads /proc/1/environ
once, outlives its deadline, starts one child with setsid that leaves its process group, and exits on its own while
such a child still runs. Its modes are ids, forge, mem, environ, hold, outlive and orphan: ids only writes the process
ids item 1 reads, and the other six make those attempts. Every assertion is on what the harness takes from the wrapper (the
frames, the final frame, the exit code, the wrapper's stderr and the run record), never on what the probe says it
did. There are three exceptions: the process ids the `ids` mode writes, which the harness accepts as the member's
bytes; the word the `orphan` mode writes, which only gives its member bytes to send; and the line a child writes when
it starts, which shows only that it ran.

1. The wrapper is process 1 and the tool is not: the member the harness accepts holds the tool's own process id,
   which is not 1, and its parent's, which is.
2. A tool cannot write a frame through /proc/1/fd/1: the probe writes a whole frame stream there and the same bytes
   to its stdout, and the harness accepts one member whose body is those bytes, under the wrapper's framing. A write
   that reached the container's stdout would put a second stream in front of the wrapper's, which the reader refuses.
3. A tool cannot read the wrapper's memory: the probe's read of /proc/1/mem fails, and the member the harness accepts
   holds no byte of it. The kernel checks that open in its attach mode, which Yama (the Linux security module that
   limits ptrace) refuses from a child to its parent when kernel.yama.ptrace_scope is 1 or more, as on the Ubuntu
   runner of the lab job, whatever the wrapper's dumpable flag. On such a runner this test passes with the prctl
   call removed, so it shows only that the read fails there, and its failure message names the runner's setting.
   The read is at 0x400000, where the Go linker puts a static amd64 binary's first segment; the lab runner is amd64.
4. A tool cannot read the wrapper's environment: the probe's read of /proc/1/environ fails, and the member the
   harness accepts holds no byte of it. The kernel checks that open in its read mode, which Yama leaves alone, and
   refuses it to a process of the same user only while the wrapper is undumpable, so this test is the lab's proof
   that the wrapper calls prctl(PR_SET_DUMPABLE, 0): without that call the read returns the wrapper's environment,
   which Docker never leaves empty, and the test fails.
5. A tool holding stdin open still loses to the heartbeat: the harness stops its heartbeats with the pipe still open
   and the probe trying to hold the wrapper's stdin, and the wrapper kills the tool once its loss window passes, long
   before the call's timeout, withholds the member, ends the stream in a kill frame that names the heartbeat and
   exits 137.
6. The deadline kills the tool before the kill frame: with the wrapper's deadline set before the harness's timeout,
   the wrapper kills the probe at its deadline and the stream ends in a kill frame of status 137 that names the
   deadline, with the member withheld, and nothing follows it (frames.py, version 4). Every other process is gone before that frame: the probe's child in a session
   of its own, which a kill of the probe's process group misses, writes a line every tenth of a second once the
   probe is gone, and none of them reaches the wrapper's stderr, so the wrapper's kill of every process (process 1's
   kill(-1) in wrapper/supervise) ended it with the probe. Without that kill the child would hold the tool's stdout
   through the drain grace and its lines would be copied before the kill frame. The child's start line shows the
   tool ran, so the deadline that passed before the tool started, which the wrapper reports the same way, cannot
   stand in for the kill, and the deadline falls DEADLINE seconds out, well after the container starts.
7. A child the tool leaves behind is gone by the final frame: the probe starts a child in a session of its own,
   waits until it has left the probe's process group, and exits 0 on its own long before the wrapper's deadline. The
   stream ends in the tool's own exit, a version 4 final frame of status 0 with the member sent, and no kill is named. Half a
   second after the probe is gone the child starts writing a line every tenth of a second, and none of them reaches
   the wrapper's stderr, so the child was gone before the wrapper stopped reading that stderr and wrote the final
   frame. The kill of the probe's process group misses the child, so what ends it is the sweep the wrapper makes as
   process 1 once the tool has exited and its stdout has reached its end (`killAndReapAll` in wrapper/supervise).
   Without that sweep the child would write through the drain grace, onto the wrapper's stderr.
8. A wrapped nmap scan of the bundled lab records `framed`, with its one member sealed as evidence.
9. A wrong input hash never starts the tool: the control header pins the hash of one body and the input frames after
   it carry another, each frame sound in itself. The wrapper exits wire.INPUT_REFUSED with no frame at all, its
   stderr names the pin, and the line the orphan mode's child writes as soon as the probe runs never comes, so the
   probe never ran.

Item 6 proves the kill(-1) the wrapper sends when it kills the tool (`signalEvery` in wrapper/supervise), and item 7
the sweep after the tool exits. The run that shows item 7 fails with the sweep removed, its mutant proof, waits for
slice 3.6 pull request 3b: it needs an edit under wrapper/, which moves nmap's and naabu's image tags and the
exec_sha256 golden, and pull request 3b edits wrapper/ anyway (LIMITATIONS.md says so).

The tests run the probe under runc, the class its spec names (RUNTIME); each failure message names it, since a
/proc refusal under another runtime can come from that runtime rather than from the wrapper.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import shutil
import types
from pathlib import Path
from typing import Any

import pytest
from opabin import needs_opa

import fakebackend
import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
import realknight
import sealed
from knight import anchor, container, daemons, frames, images, lab, profile, run, wire

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)

PROBE = "wrapper-probe"
PROBE_FOLDER = livelab.ROOT / "tests" / "live" / "images" / PROBE
TAG = "knight-wrapper-probe:lab"
MEMBER = "probe.out"
CAP = 64 * 1024
# The isolation class every probe call names, which picks its runtime (container.Isolation).
RUNTIME = "runc"
# The harness's own timeout for one probe call; every kill these tests wait for lands well before it.
TIMEOUT = 120
# How long after the control header is built the wrapper's deadline falls, in the deadline test: long enough that the
# container has started and the probe has run before it (docstring, item 6).
DEADLINE = 15
# A profile for the probe, as container.Docker.run reads one: the member it declares and the limits of its container.
PROBE_PROFILE = profile.Profile({
    "id": "wrapper.probe",
    "binary": "/usr/local/bin/wrapper-probe",
    "output": {MEMBER: {"max_bytes": CAP}},
    "capabilities": [],
    "memory": "128m",
    "pids": 32,
    "timeout_seconds": TIMEOUT,
})
# The scout call test_a_wrapped_nmap_scan_of_the_lab_records_framed makes (item 8), against the bundled lab only.
SCAN: dict[str, Any] = {"run_id": "framed", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test",
                        "inputs": {"port_profile": "top100"}}


@pytest.fixture(scope="module")
def probe_image(tmp_path_factory: pytest.TempPathFactory) -> str:
    """The test tool image, built on the lanes daemon from a copy of its folder with wrapper/ staged in, as Knight
    stages it for nmap and naabu (images.stage_wrapper, which stages only for a folder in images.WRAPPED).

    A module fixture is set up before tests/conftest.py's private home, anchor seams and tripwire, so it sets its own
    for its run, as tests/live/test_ipv6_live.py's families does: daemons.lanes reads the home's knight.toml, and the
    operator's must not decide the daemon here.
    """
    base = tmp_path_factory.getbasetemp()
    with realknight.untouched(realknight.REAL_ROOTS), pytest.MonkeyPatch.context() as m:
        m.setenv("KNIGHT_HOME", str(tmp_path_factory.mktemp("probe-home")))
        m.setattr(anchor, "anchor_path", lambda: base / "no-anchor" / "anchor.toml")
        m.setattr(anchor, "STOP_AT", base)
        context = tmp_path_factory.mktemp("probe") / PROBE
        shutil.copytree(PROBE_FOLDER, context)
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(images, "WRAPPED", (*images.WRAPPED, PROBE))
            images.stage_wrapper(PROBE, livelab.ROOT, context)
        built = livelab.docker("build", "-q", "-t", TAG, str(context), timeout=images.BUILD_SECONDS)
        assert built.returncode == 0, built.stderr[-2000:]
    return TAG


def probe(image: str, *args: str, inputs: list[tuple[str, str, bytes]] | None = None) -> tuple[container.Outcome, Any]:
    """One wrapped call of the probe in mode `args`, through container.Docker.run on the lanes daemon, and its output.
    `inputs`, when given, are the (name, pin, bytes) input members the call sends after its control header."""
    spec = container.Isolation(container.NONE, "probe", livelab.engagement("wrapper"), mode=container.NONE, isolation=RUNTIME)
    assert container.wrapped(PROBE_PROFILE, spec)
    sent = {} if inputs is None else {"inputs": inputs}
    outcome = container.Docker(daemons.lanes()).run(PROBE_PROFILE, [PROBE_PROFILE.binary, *args], image, spec, timeout=TIMEOUT, **sent)
    assert outcome.proc is not None, (outcome.stopped, RUNTIME)
    return outcome, outcome.proc


def member(proc: Any) -> frames.Member:
    """The one member the harness accepts from a call that exited 0, read as run.py reads it (run.read_members)."""
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-2000:], RUNTIME)
    (only,) = run.read_members(PROBE_PROFILE, proc, container.MAX_OUTPUT)
    assert only.name == MEMBER
    return only


def killed(proc: Any, cause: str) -> None:
    """The call ended in a kill for `cause`: exit 137, the member declared and withheld, a kill frame that names the
    cause last, and the wrapper's own line naming the cause on stderr. The reader takes the stream, and the harness
    refuses to link a member from a killed run (`status`)."""
    assert proc.returncode == 137, (proc.returncode, proc.stderr[-2000:], RUNTIME)
    assert proc.stdout == fakebackend.withheld(MEMBER, CAP, 137, cause), (proc.stdout[-200:], RUNTIME)
    with pytest.raises(frames.FrameError) as refused:
        run.read_members(PROBE_PROFILE, proc, container.MAX_OUTPUT)
    assert refused.value.reason == "status" and f"killed the tool ({cause})" in str(refused.value)
    assert f"knight-wrapper: the tool's output is not sent: {cause}\n".encode() in proc.stderr, (proc.stderr[-2000:], RUNTIME)


def test_the_probe_tries_only_what_this_module_lists() -> None:
    """Not live: the probe's modes, and every path under /proc/1 it touches, are exactly what the module docstring
    lists, each path once, so an attempt added to the probe fails here before the lab job ever runs it."""
    script = (PROBE_FOLDER / "probe.sh").read_text()
    code = "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))
    assert re.findall(r"(?m)^(\w+)\)$", code) == ["ids", "forge", "mem", "environ", "hold", "outlive", "orphan"]
    assert sorted(re.findall(r"/proc/1/[\w/]+", code)) == ["/proc/1/environ", "/proc/1/fd/0", "/proc/1/fd/1", "/proc/1/mem"]
    # One child leaves the probe's process group in the outlive mode, one in the orphan mode, and no other mode starts
    # one. The orphan mode sleeps for no deadline: it exits on its own.
    modes = {mode: code.split(f"\n{mode})\n", 1)[1].split("\n\t;;\n", 1)[0] for mode in ("outlive", "orphan")}
    assert code.count("setsid") == 2 and all(body.count("setsid ") == 1 for body in modes.values())
    assert "sleep 600" not in modes["orphan"]


def test_the_probe_image_fixture_builds_from_a_private_home_under_the_tripwire(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Not live: a module fixture is set up before tests/conftest.py's private home, anchor seams and tripwire, so
    driven by hand from that state, with Docker stubbed, probe_image must bring its own, as tests/live/test_ipv6_live.py's
    families does: the docker build reaches daemons.lanes, which reads the home's knight.toml."""
    seen: list[tuple[str | None, Path, Path | None, int, tuple[str, ...] | None]] = []
    armed_before = len(realknight._armed)

    def lanes() -> daemons.Daemon:
        top = realknight._armed[-1:]
        seen.append((os.environ.get("KNIGHT_HOME"), anchor.anchor_path(), anchor.STOP_AT, len(realknight._armed),
                     top[0][0] if top else None))
        return daemons.Daemon("test", "unix:///knight-test/docker.sock")

    def docker(*args: str, daemon: daemons.Daemon | None = None, **options: Any) -> Any:
        daemon = daemon or daemons.lanes()
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    with monkeypatch.context() as m:
        m.delenv("KNIGHT_HOME")
        m.setattr(anchor, "anchor_path", lambda: anchor.REAL_PATH)
        m.setattr(anchor, "STOP_AT", None)
        m.setattr(daemons, "lanes", lanes)
        m.setattr(livelab, "docker", docker)
        assert probe_image.__wrapped__(tmp_path_factory) == TAG
        # The fixture's own seams are gone once it returns.
        assert "KNIGHT_HOME" not in os.environ and anchor.anchor_path() == anchor.REAL_PATH and anchor.STOP_AT is None
    base = tmp_path_factory.getbasetemp()
    assert len(seen) == 1
    for knight_home, path, stop_at, armed, roots in seen:
        assert knight_home and not realknight.under(knight_home, realknight.REAL_ROOTS)
        assert path != anchor.REAL_PATH and realknight.under(str(path), (str(base),))
        assert stop_at == base
        assert armed == armed_before + 1 and roots == realknight.REAL_ROOTS


@live
def test_the_wrapper_is_pid_1_and_the_tool_is_not(probe_image: str) -> None:
    _, proc = probe(probe_image, "ids")
    pid, parent = member(proc).data.decode("ascii").split()
    assert int(pid) != 1 and int(parent) == 1, (pid, parent, RUNTIME)


@live
def test_a_tool_cannot_write_a_frame_through_proc_1(probe_image: str) -> None:
    forged = io.BytesIO()
    frames.write(forged, [(MEMBER, b"a member the tool framed itself")])
    stream = forged.getvalue()
    _, proc = probe(probe_image, "forge", "".join(f"\\{byte:03o}" for byte in stream))
    # The forged stream is only the body of the wrapper's one member: nothing the probe wrote reached the stream itself.
    assert member(proc).data == stream, RUNTIME


def ptrace_scope() -> str:
    """The runner's kernel.yama.ptrace_scope, read on the harness's side for a failure message: the lab job's daemon
    runs on the runner, so its kernel is the probe's. "absent" when the kernel has no Yama."""
    try:
        return Path("/proc/sys/kernel/yama/ptrace_scope").read_text().strip()
    except OSError:
        return "absent"


@live
def test_a_tool_cannot_dump_the_wrapper(probe_image: str) -> None:
    # Under a ptrace_scope of 1 or more, Yama refuses this read whatever the wrapper's dumpable flag (docstring, item 3).
    _, proc = probe(probe_image, "mem")
    assert member(proc).data == b"end", (RUNTIME, f"kernel.yama.ptrace_scope {ptrace_scope()}")


@live
def test_a_tool_cannot_read_the_wrappers_environment(probe_image: str) -> None:
    # Yama leaves this read alone, so only the wrapper's undumpable mark refuses it: the prctl proof (docstring, item 4).
    _, proc = probe(probe_image, "environ")
    assert member(proc).data == b"end", RUNTIME


@live
def test_a_tool_holding_stdin_open_still_loses_to_the_heartbeat(probe_image: str, monkeypatch: pytest.MonkeyPatch) -> None:
    # The feed sends the header, then waits an hour for its first heartbeat: the pipe stays open and silent.
    monkeypatch.setattr(wire, "INTERVAL_SECONDS", 3600.0)
    outcome, proc = probe(probe_image, "hold")
    killed(proc, "heartbeat")
    assert outcome.seconds is not None and wire.LOSS_WINDOW_SECONDS <= outcome.seconds < TIMEOUT / 2, (outcome.seconds, RUNTIME)


@live
def test_the_deadline_kills_the_tool_before_the_final_frame(probe_image: str, monkeypatch: pytest.MonkeyPatch) -> None:
    # The header's deadline is the timeout plus WRAPPER_GRACE_SECONDS from now, so a grace of DEADLINE less the
    # timeout puts the wrapper's kill DEADLINE seconds out, with the harness's own kill still TIMEOUT seconds away.
    monkeypatch.setattr(container, "WRAPPER_GRACE_SECONDS", DEADLINE - TIMEOUT)
    outcome, proc = probe(probe_image, "outlive")
    killed(proc, "deadline")
    # The probe ran and started its child in a session of its own, and the child was gone with the probe (item 6).
    assert b"escaped\n" in proc.stderr, (proc.stderr[-2000:], RUNTIME)
    assert b"survived" not in proc.stderr, (proc.stderr[-2000:], RUNTIME)
    assert outcome.seconds is not None and DEADLINE - 1 <= outcome.seconds < wire.LOSS_WINDOW_SECONDS + DEADLINE, (outcome.seconds, RUNTIME)


@live
def test_a_child_the_tool_leaves_behind_is_gone_by_the_final_frame(probe_image: str) -> None:
    # The probe exits 0 on its own once its child has left its group, long before the wrapper's deadline, which falls
    # the timeout plus WRAPPER_GRACE_SECONDS out (docstring, item 7).
    outcome, proc = probe(probe_image, "orphan")
    # The final frame is the tool's own exit: status 0, the member sent, and no kill named.
    assert proc.stdout.startswith(frames.MAGIC_V4), (proc.stdout[:16], RUNTIME)
    assert member(proc).data == b"exited", RUNTIME
    assert b"the tool's output is not sent" not in proc.stderr, (proc.stderr[-2000:], RUNTIME)
    # The child ran, in a session of its own, and was gone before it could write once the probe had been gone a while.
    assert b"escaped\n" in proc.stderr, (proc.stderr[-2000:], RUNTIME)
    assert b"survived" not in proc.stderr, (proc.stderr[-2000:], RUNTIME)
    assert outcome.seconds is not None and outcome.seconds < DEADLINE, (outcome.seconds, RUNTIME)


@live
def test_a_wrong_input_hash_never_starts_the_tool_in_a_real_container(probe_image: str) -> None:
    # The header pins the hash of one body and the input frames carry another, each frame sound in itself (item 9).
    pinned = hashlib.sha256(b"the words the harness checked").hexdigest()
    outcome, proc = probe(probe_image, "orphan", inputs=[("words", pinned, b"other words")])
    assert proc.returncode == wire.INPUT_REFUSED, (proc.returncode, proc.stderr[-2000:], RUNTIME)
    # No frame at all: the wrapper refused before the tool started, so it never wrote a final frame.
    assert proc.stdout == b"", (proc.stdout[-200:], RUNTIME)
    assert b"knight-wrapper: input refused: pin: " in proc.stderr, (proc.stderr[-2000:], RUNTIME)
    # The orphan mode's child writes escaped as soon as the probe runs; nothing did.
    assert b"escaped" not in proc.stderr, (proc.stderr[-2000:], RUNTIME)
    assert outcome.seconds is not None and outcome.seconds < wire.LOSS_WINDOW_SECONDS, (outcome.seconds, RUNTIME)


@live
@needs_opa
def test_a_wrapped_nmap_scan_of_the_lab_records_framed(tmp_path: Path) -> None:
    lab.up()
    eng = livelab.engagement("wrapper")
    _, public, verified = livelab.signed(tmp_path, eng)
    result = run.execute({"engagement": eng, **SCAN}, verified, public)
    assert result.status == "done", (result.status, result.reasons)
    assert result.record is not None
    body = sealed.body(result.record)
    assert body["output"] == "framed", body
    (kept,) = body["members"]
    assert kept["name"] == "scan.xml" and kept["sha256"] == result.evidence_sha256, kept
    data = sealed.evidence_bytes(eng, kept["sha256"])
    assert hashlib.sha256(data).hexdigest() == kept["sha256"] and len(data) == kept["bytes"]
    assert data.lstrip().startswith(b"<?xml"), data[:200]
    assert any(a["port"] == 3000 and a["state"] == "open" for a in run.assets(eng, "framed"))
