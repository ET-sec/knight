"""The in-image wrapper on a real Docker daemon, seen only from the harness.

Each test runs with KNIGHT_LAB_TESTS=1 and Docker, in continuous integration's (CI's) `lab` job, and never on a
workstation by an agent. Eleven of them run a wrapped call of a small test tool through the production path: container
Docker.run with a `none` spec, so the call gets the hardening every call gets (a read-only root, user 65534, every
capability dropped, no-new-privileges, no network at all, no host mount, no shared process or interprocess communication namespace) under the
runtime its spec names, and its control stream goes through container.control_feed and daemons.bounded. One more
runs a scout nmap call against the bundled lab through run.execute. The tests with no live marker reach no Docker: one
reads the probe's source and holds it to the attempts listed below, one drives the probe_image fixture with Docker stubbed
and holds it to a private home and anchor seams of its own, and the others give left_nowhere a stand-in `docker info` and
folders of their own, and hold it to where Docker keeps a container's layer.

The test tool's image is built here from tests/live/images/wrapper-probe/: the wrapper stage of containers/nmap/Dockerfile, with
sandbox/wrapper/ staged into the context by images.stage_wrapper, beside a POSIX sh probe. The probe acts only inside its own
container, on process 1, on its own streams and on its own child, and attempts exactly seven things: it holds
/proc/1/fd/0 open, writes bytes to /proc/1/fd/1 and to its own stdout, reads /proc/1/mem once, reads /proc/1/environ
once, outlives its deadline, starts one child with setsid that leaves its process group, and exits on its own while
such a child still runs. Its modes are ids, forge, mem, environ, hold, outlive, orphan, canary, canaryhold and
canaryflood: ids only writes the process ids item 1 reads, the three canary modes only write a canary to their own
stdout (items 10 to 12), and the other six make those attempts. Every assertion is on what the harness takes from the
wrapper (the frames, the final frame, the exit code, the wrapper's stderr and the run record), never on what the probe
says it did. There are four exceptions: the process ids the `ids` mode writes, which the harness accepts as the
member's bytes; the word the `orphan` mode writes, which only gives its member bytes to send; the line a child writes
when it starts, which shows only that it ran; and the canary the `canary` mode writes, which the harness seals as the
member's bytes.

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
   which Docker never leaves empty, and the test fails. Items 2, 3 and 4 each make their try twice: as user 65534, and as
   the capture container's user, root inside with NET_RAW alone (container.CAPTURE_USER).
5. A tool holding stdin open still loses to the heartbeat: the harness stops its heartbeats with the pipe still open
   and the probe trying to hold the wrapper's stdin, and the wrapper kills the tool once its loss window passes, long
   before the call's timeout, withholds the member, ends the stream in a kill frame that names the heartbeat and
   exits 137.
6. The deadline kills the tool before the kill frame: with the wrapper's deadline set before the harness's timeout,
   the wrapper kills the probe at its deadline and the stream ends in a kill frame of status 137 that names the
   deadline, with the member withheld, and nothing follows it (frames.py, version 4). Every other process is gone before that frame: the probe's child in a session
   of its own, which a kill of the probe's process group misses, writes a line every tenth of a second once the
   probe is gone, and none of them reaches the wrapper's stderr, so the wrapper's kill of every process (process 1's
   kill(-1) in sandbox/wrapper/supervise) ended it with the probe. Without that kill the child would hold the tool's stdout
   through the drain grace and its lines would be copied before the kill frame. The child's start line shows the
   tool ran, so the deadline that passed before the tool started, which the wrapper reports the same way, cannot
   stand in for the kill, and the deadline falls DEADLINE seconds out, well after the container starts.
7. A child the tool leaves behind is gone by the final frame: the probe starts a child in a session of its own,
   waits until it has left the probe's process group, and exits 0 on its own long before the wrapper's deadline. The
   stream ends in the tool's own exit, a version 4 final frame of status 0 with the member sent, and no kill is named. Half a
   second after the probe is gone the child starts writing a line every tenth of a second, and none of them reaches
   the wrapper's stderr, so the child was gone before the wrapper stopped reading that stderr and wrote the final
   frame. The kill of the probe's process group misses the child, so what ends it is the sweep the wrapper makes as
   process 1 once the tool has exited and its stdout has reached its end (`killAndReapAll` in sandbox/wrapper/supervise).
   Without that sweep the child would write through the drain grace, onto the wrapper's stderr.
8. A wrapped nmap scan of the bundled lab records `framed`, with its one member sealed as evidence.
9. A wrong input hash never starts the tool: the control header pins the hash of one body and the input frames after
   it carry another, each frame sound in itself. The wrapper exits wire.INPUT_REFUSED with no frame at all, its
   stderr names the pin, and the line the orphan mode's child writes as soon as the probe runs never comes, so the
   probe never ran.

Items 10 to 12 are the slice's data root clause: no plaintext of a framed
call's output is left under KNIGHT_HOME, the system temporary folder or the Docker daemon's data root. Each call hands
its stdout to run.FramedCapture, the capture run.execute hands box.run, in an engagement with its own evidence key, and
links a member only as run.execute does: once the call exited 0 and its final frame matched. Every other way out
discards what the capture sealed, as run.execute's exit stack does. The probe writes a canary: the letters of a fresh
random seed, each turned thirteen places along the alphabet. The seed goes to the container only in the control header
on stdin, so the canary exists only in the probe's output, and the test writes it nowhere. After the call the test reads
every file under KNIGHT_HOME, every file in the temporary folder and every file in the daemon's data root whose status
changed since the call started, on that folder's own file system, and finds the canary in none. On Docker's containerd
store a container's own layer lies in containerd's root, /var/lib/containerd when dockerd runs on the system's containerd,
so that folder is read too; before, a pass there had not read it. The daemon's folders are read
last. The test skips, naming why, once every folder it can read is clean, when it cannot tell where the layers lie, when the daemon's data root is
not this host's own (the daemon names itself other than this host, or this host is not Linux: Docker Desktop and
knight-re keep theirs inside a virtual machine), or when this process cannot read every folder in it, as a root owned
data root refuses a user who is not root. It never reads one with sudo. Run from the Mac against knight-re, it skips
the same way, so the knight-re data root stays the owner's to check.

10. A framed call leaves no plaintext: the `canary` mode writes the canary and exits 0, and the harness seals it as the
    member, which opens to the canary under the engagement's key.
11. A halted framed call leaves no plaintext: the `canaryhold` mode writes the canary and sleeps, and the kill a halt
    sends the lanes daemon (container.Docker.kill, which audit.sweep calls there) ends the container while the wrapper
    holds the canary, with no frame sent and nothing sealed. audit.halt itself is not called, since it also dials
    knight-re's socket when that socket is there.
12. A violating stream leaves no plaintext: the `canaryflood` mode writes the canary and then twice the member's cap in
    zero bytes, and the wrapper kills the probe at the cap, withholds the member and ends the stream in a kill frame
    that names `oversize`, so nothing is sealed.

Item 6 proves the kill(-1) the wrapper sends when it kills the tool (`signalEvery` in sandbox/wrapper/supervise), and item 7
the sweep after the tool exits. Item 7 was run against a wrapper with the sweep removed, on
Docker Desktop under runc: it fails there, with the child's `survived` lines on the wrapper's stderr, and passes
with the sweep in place.

The tests run the probe under runc, the class its spec names (RUNTIME); each failure message names it, since a
/proc refusal under another runtime can come from that runtime rather than from the wrapper.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import secrets
import shutil
import socket
import stat
import string
import sys
import tempfile
import threading
import time
import tomllib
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
from knight import anchor, container, daemons, frames, images, lab, paths, profile, run, wire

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
# A canary mode's seed is drawn from these letters, and the probe writes each one turned thirteen places along them
# (items 10 to 12), as TURN turns it here.
LETTERS = string.ascii_lowercase
TURN = str.maketrans(LETTERS, LETTERS[13:] + LETTERS[:13])
# How much of one file the plaintext walk reads at a time.
READ = 1 << 20
# Docker's containerd store, as `docker info` names it, the socket of the system's containerd, its configuration file and
# the folder it keeps its data in when that file names none (containerd's own defaults).
SNAPSHOTTER = "io.containerd.snapshotter.v1"
CONTAINERD_SOCKET = "/run/containerd/containerd.sock"
CONTAINERD_CONFIG = Path("/etc/containerd/config.toml")
CONTAINERD_ROOT = Path("/var/lib/containerd")
# How the socket of a containerd dockerd started itself ends under dockerd's own run folder (moby's supervisor), and the drivers, of either store, that
# keep every layer in plain folders of one file system, which is all the search reads.
OWN_SOCKET = "/docker/containerd/containerd.sock"
WALKED = frozenset({"overlay2", "vfs", "overlayfs", "native", "fuse-overlayfs"})
# How long the halt test waits for the probe's container to show, in tenths of a second, and then for the probe to
# have written its canary, in seconds, before it sends the kill.
SHOW_POLLS = 300
WRITTEN_SECONDS = 2


@pytest.fixture(scope="module")
def probe_image(tmp_path_factory: pytest.TempPathFactory) -> str:
    """The test tool image, built on the lanes daemon from a copy of its folder with sandbox/wrapper/ staged in, as Knight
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


def capture_words(cmd: list[str]) -> list[str]:
    """A tool container's command with the capture container's user and its one capability, every other word as it was."""
    cmd = list(cmd)
    cmd[cmd.index("--user") + 1] = container.CAPTURE_USER
    cmd[cmd.index("--cap-drop") + 2:cmd.index("--cap-drop") + 2] = ["--cap-add", container.CAPTURE_CAPABILITY]
    return cmd


def probe(
    image: str, *args: str, inputs: list[tuple[str, str, bytes]] | None = None, engagement: str | None = None,
    consume: daemons.Consumer | None = None, as_capture: bool = False,
) -> tuple[container.Outcome, Any]:
    """One wrapped call of the probe in mode `args`, through container.Docker.run on the lanes daemon, and its output.
    `inputs`, when given, are the (name, pin, bytes) input members the call sends after its control header.
    `engagement` labels the container (a fresh one when not given), and `consume`, when given, is handed the call's
    stdout as it arrives, as run.execute hands its FramedCapture, so the outcome holds none of it. `as_capture` runs it
    as the one capture container runs: root inside, with NET_RAW and no other capability (capture_words)."""
    spec = container.Isolation(container.NONE, "probe", engagement or livelab.engagement("wrapper"), mode=container.NONE, isolation=RUNTIME)
    assert container.wrapped(PROBE_PROFILE, spec)
    sent: dict[str, Any] = {} if inputs is None else {"inputs": inputs}
    if consume is not None:
        sent["consume"] = consume
    ran: list[list[str]] = []
    with pytest.MonkeyPatch.context() as patch:
        if as_capture:
            real = container.container_argv
            patch.setattr(container, "container_argv", lambda *a, **k: ran.append(capture_words(real(*a, **k))) or ran[-1])
        outcome = container.Docker(daemons.lanes()).run(PROBE_PROFILE, [PROBE_PROFILE.binary, *args], image, spec, timeout=TIMEOUT, **sent)
    assert outcome.proc is not None, (outcome.stopped, RUNTIME)
    if as_capture:  # the command the call ran is the one made here, so a try as root never turns into one as 65534 unseen
        (cmd,) = ran
        assert cmd[cmd.index("--user") + 1] == "0:0" and cmd.count("--cap-add") == 1 and cmd[cmd.index("--cap-add") + 1] == "NET_RAW", cmd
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
    assert re.findall(r"(?m)^(\w+)\)$", code) == ["ids", "forge", "mem", "environ", "hold", "outlive", "orphan",
                                                    "canary", "canaryhold", "canaryflood"]
    assert sorted(re.findall(r"/proc/1/[\w/]+", code)) == ["/proc/1/environ", "/proc/1/fd/0", "/proc/1/fd/1", "/proc/1/mem"]
    # One child leaves the probe's process group in the outlive mode, one in the orphan mode, and no other mode starts
    # one. The orphan mode sleeps for no deadline: it exits on its own.
    modes = {mode: code.split(f"\n{mode})\n", 1)[1].split("\n\t;;\n", 1)[0] for mode in ("outlive", "orphan")}
    assert code.count("setsid") == 2 and all(body.count("setsid ") == 1 for body in modes.values())
    assert "sleep 600" not in modes["orphan"]
    # The canary modes write to their own stdout and nowhere else: no redirection, so the canary is never in a file of
    # the container's (items 10 to 12).
    canaries = {mode: code.split(f"\n{mode})\n", 1)[1].split("\n\t;;\n", 1)[0] for mode in ("canary", "canaryhold", "canaryflood")}
    turn = code.split("\nturn() {\n", 1)[1].split("\n}\n", 1)[0]
    assert ">" not in turn and all(">" not in body and 'turn "$2"' in body for body in canaries.values()), (turn, canaries)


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
    for as_capture in (False, True):
        _, proc = probe(probe_image, "forge", "".join(f"\\{byte:03o}" for byte in stream), as_capture=as_capture)
        # The forged stream is only the body of the wrapper's one member: nothing the probe wrote reached the stream itself.
        assert member(proc).data == stream, (RUNTIME, as_capture)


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
    for as_capture in (False, True):
        _, proc = probe(probe_image, "mem", as_capture=as_capture)
        assert member(proc).data == b"end", (RUNTIME, as_capture, f"kernel.yama.ptrace_scope {ptrace_scope()}")


@live
def test_a_tool_cannot_read_the_wrappers_environment(probe_image: str) -> None:
    # Yama leaves this read alone, so only the wrapper's undumpable mark refuses it: the prctl proof (docstring, item 4).
    for as_capture in (False, True):
        _, proc = probe(probe_image, "environ", as_capture=as_capture)
        assert member(proc).data == b"end", (RUNTIME, as_capture)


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


def canary() -> tuple[str, bytes]:
    """A fresh seed for a canary mode and the canary the probe writes for it: each letter turned thirteen places, so no
    letter of the canary is the seed's letter at that place, and the seed the control header carries never holds it."""
    seed = "".join(secrets.choice(LETTERS) for _ in range(32))
    return seed, seed.translate(TURN).encode("ascii")


def holding(root: Path, mark: bytes, since: float | None = None, *, strict: bool = True) -> list[str]:
    """Every regular file under `root`, on root's own file system, whose bytes hold `mark`, by its path.

    `since`, a time.time reading, passes over a file whose status last changed before it: `mark` did not exist then, so
    such a file cannot hold it, and a data root's image layers stay unread. A folder or file this process cannot open
    raises PermissionError when `strict` is set; otherwise it is passed over, as in the temporary folder, where other
    users keep folders of their own while the harness and the docker command line write only as this user. A file that
    goes away during the walk is passed over too.
    """
    device = root.stat().st_dev
    found: list[str] = []

    def refused(exc: OSError) -> None:
        if strict and not isinstance(exc, FileNotFoundError):
            raise exc

    for folder, dirs, files in os.walk(root, onerror=refused):
        # A mount below the folder is another file system: an overlay a running container's root is merged on, whose
        # writable half is already under the data root, or a container's in-memory /dev/shm.
        dirs[:] = [name for name in dirs if _device(Path(folder, name)) == device]
        for name in files:
            path = Path(folder, name)
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_dev != device or (since is not None and info.st_ctime < since):
                    continue
                if _holds(path, mark):
                    found.append(str(path))
            except FileNotFoundError:
                continue
            except PermissionError:
                if strict:
                    raise
    return found


def _device(path: Path) -> int | None:
    """The device a folder lies on, or None for one that went away or is a link."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    return info.st_dev if stat.S_ISDIR(info.st_mode) else None


def _holds(path: Path, mark: bytes) -> bool:
    """Whether the file holds `mark`, read READ bytes at a time with the tail of each read kept, so a mark split across
    two reads is still found."""
    tail = b""
    with path.open("rb") as fh:
        while chunk := fh.read(READ):
            if mark in tail + chunk:
                return True
            tail = chunk[-(len(mark) - 1):]
    return False


def _readable(root: Path, where: str) -> str:
    """Why this process cannot list `root`, or nothing."""
    try:
        next(os.scandir(root), None)
    except OSError as exc:
        return f"{where}, which user id {os.getuid()} cannot read ({exc.strerror}), and this test never reads it with sudo"
    return ""


def _unwalked(root: Path, kept: str, driver: object) -> str:
    """Why a walk of `root` (holding) would leave out the layers in `kept`, a folder below it, or nothing: it follows no
    link, stays on root's own file system, and so passes over every layer of a driver that gives each its own."""
    if driver not in WALKED:
        return f"the layers there are the {driver!r} driver's, which this search does not know how to read"
    device, folder = root.stat().st_dev, root
    for part in Path(kept).parts:
        folder = folder / part
        if _device(folder) != device:
            return f"{folder} is not a folder on {root}'s own file system, so the search would leave the layers out"
    return ""


def _named_elsewhere(config: dict[str, Any], kept: str, driver: object) -> bool:
    """Whether containerd's configuration gives the snapshotter a folder of its own, or a table this cannot read."""
    plugins = config.get("plugins", {})
    tables = [plugins.get(name, {}) for name in (kept, driver)] if isinstance(plugins, dict) else [None]
    return any(not isinstance(table, dict) or table.get("root_path") for table in tables)


def layers_root(info: dict[str, Any]) -> tuple[Path | None, str]:
    """The folder outside the data root that holds a container's own layer, as `docker info` describes the daemon; None
    and nothing when the layers lie under the data root, and None and why when this cannot tell, or when a walk of the
    folder would leave them out.

    On Docker's containerd store (the driver type SNAPSHOTTER) containerd keeps the layers, not dockerd. dockerd takes
    the system's containerd when its socket is there, and that one keeps them under its own root; with none, dockerd
    starts one of its own under the data root (moby's initializeContainerd and supervisor.Start, read at 29.1.0). A
    system containerd started with --root or --config of its own is not seen here: its command line is not read."""
    data, driver, kept = Path(info["DockerRootDir"]), info.get("Driver"), f"{SNAPSHOTTER}.{info.get('Driver')}"
    if ["driver-type", SNAPSHOTTER] not in (info.get("DriverStatus") or []):
        return None, _unwalked(data, str(driver), driver)
    address = (info.get("Containerd") or {}).get("Address")
    where = "the lanes daemon keeps its containers' layers in containerd's store"
    if address != CONTAINERD_SOCKET:
        own = f"containerd/daemon/{kept}"
        if str(address).endswith(OWN_SOCKET) and (data / own).is_dir():
            return None, _unwalked(data, f"{own}/snapshots", driver)
        return None, f"{where}, whose containerd at {address!r} is neither the system's nor one under the data root, so its folder is not known"
    try:
        config = tomllib.loads(CONTAINERD_CONFIG.read_text(encoding="utf-8"))
    except FileNotFoundError:
        config = {}
    except (OSError, ValueError) as exc:
        return None, f"{where}, and {CONTAINERD_CONFIG}, which may name another folder, cannot be read ({type(exc).__name__})"
    if config.get("imports"):
        return None, f"{where}, and {CONTAINERD_CONFIG} imports other files, any of which may name another folder"
    if _named_elsewhere(config, kept, driver):
        return None, f"{where}, and {CONTAINERD_CONFIG} gives the {driver!r} snapshotter a folder of its own (root_path)"
    root = Path(config.get("root") or CONTAINERD_ROOT)
    why = _readable(root, f"{where} at {root}") or _unwalked(root, f"{kept}/snapshots", driver)
    return (None, why) if why else (root, "")


def data_roots() -> tuple[list[Path], str]:
    """The folders the lanes daemon keeps its containers in that this test can search: its data root, when it is on this
    host's own file system and this process can read it, and containerd's root where the layers lie there (layers_root).
    Beside them, why one of the two is not among them, for the skip (docstring, items 10 to 12)."""
    shown = livelab.docker("info", "--format", "{{json .}}")
    assert shown.returncode == 0, shown.stderr[-2000:]
    info = json.loads(shown.stdout)
    root, name = Path(info["DockerRootDir"]), info["Name"]
    where = f"the lanes daemon {name!r} keeps its data root at {root}"
    if not sys.platform.startswith("linux") or name != socket.gethostname():
        return [], f"{where} on a machine other than this {sys.platform} host, such as Docker Desktop's or knight-re's virtual machine, which this test never reads into"
    if why := _readable(root, where):
        return [], why
    layers, why = layers_root(info)
    return [root, *([layers] if layers else [])], why


def left_nowhere(mark: bytes, since: float) -> None:
    """No file under KNIGHT_HOME, in the temporary folder or in a folder the lanes daemon keeps its containers in holds
    `mark`. The daemon's folders come last, and where one of them is not read the test skips, naming why, once every
    other is clean: a pass says all of them were read."""
    assert holding(paths.home(), mark) == [], f"plaintext of the call under KNIGHT_HOME ({RUNTIME})"
    assert holding(Path(tempfile.gettempdir()), mark, since, strict=False) == [], f"plaintext of the call in the temporary folder ({RUNTIME})"
    roots, why = data_roots()
    read = ["KNIGHT_HOME", "the temporary folder"]
    for root in roots:
        try:
            held = holding(root, mark, since)
        except PermissionError as exc:
            pytest.skip(f"{', '.join(read[:-1])} and {read[-1]} hold no plaintext of the call, and {root} was not read whole: user id {os.getuid()} cannot read {exc.filename} "
                        "there, and this test never reads it with sudo")
        assert held == [], (held, RUNTIME)
        read.append(str(root))
    if why:
        pytest.skip(f"{', '.join(read[:-1])} and {read[-1]} hold no plaintext of the call, and {'not every folder the lanes daemon keeps layers in' if roots else 'the data root'} was {'' if roots else 'not '}read: {why}")


def capture_for(engagement: str) -> run.FramedCapture:
    """The capture run.execute hands box.run for a framed call of the probe, in `engagement`, its evidence key made."""
    sealed.key(engagement)
    return run.FramedCapture(engagement, container.member_caps(PROBE_PROFILE.output_manifest or {}, container.MAX_OUTPUT), PROBE_PROFILE.may_be_empty)


def stand_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **changed: Any) -> dict[str, Path]:
    """A lanes daemon on Docker's containerd store that runs on the system's containerd, by a stand-in `docker info` and
    folders of its own, with `changed` in place of what it says; the folder a container's layer would lie in, by whose it is."""
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "tmp"))
    kept = f"{SNAPSHOTTER}.overlayfs"
    layers = {"system": tmp_path / "containerd" / kept / "snapshots", "own": tmp_path / "docker" / "containerd" / "daemon" / kept / "snapshots", "classic": tmp_path / "docker" / "overlay2"}
    for folder in (tmp_path / "tmp", tmp_path / "docker", tmp_path / "containerd"):
        folder.mkdir()
    monkeypatch.setattr(sys.modules[__name__], "CONTAINERD_CONFIG", tmp_path / "config.toml")
    monkeypatch.setattr(sys.modules[__name__], "CONTAINERD_ROOT", tmp_path / "containerd")
    info = {"DockerRootDir": str(tmp_path / "docker"), "Name": socket.gethostname(), "Driver": "overlayfs", "DriverStatus": [["driver-type", SNAPSHOTTER]],
            "Containerd": {"Address": CONTAINERD_SOCKET}} | changed
    monkeypatch.setattr(livelab, "docker", lambda *args, **kwargs: types.SimpleNamespace(returncode=0, stdout=json.dumps(info), stderr=""))
    return layers


def leave(folder: Path, mark: bytes) -> Path:
    """A file in a container's own layer under `folder` that holds `mark`."""
    left = folder / "7" / "fs" / "tmp" / "left"
    left.parent.mkdir(parents=True)
    left.write_bytes(b"before " + mark + b" after")
    return left


@pytest.mark.parametrize(("whose", "changed"), [
    ("system", {}),
    ("own", {"Containerd": {"Address": "/var/run/docker/containerd/containerd.sock"}}),
    ("classic", {"Driver": "overlay2", "DriverStatus": [["Backing Filesystem", "extfs"]], "Containerd": None}),
], ids=["the system's containerd", "dockerd's own containerd", "the classic store"])
def test_plaintext_left_in_a_containers_layer_is_found_wherever_docker_keeps_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, whose: str, changed: dict[str, Any]) -> None:
    # On Docker's containerd store the search read the data root alone, which holds no layer there, so it passed over
    # whatever a call had left. The first case failed before.
    layers, (_seed, mark) = stand_in(tmp_path, monkeypatch, **changed), canary()
    since = time.time() - 1
    layers[whose].mkdir(parents=True)
    left_nowhere(mark, since)
    left = leave(layers[whose], mark)
    with pytest.raises(AssertionError, match=re.escape(str(left))):
        left_nowhere(mark, since)


def test_the_folder_containerds_own_configuration_names_is_the_one_searched(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _layers, (_seed, mark) = stand_in(tmp_path, monkeypatch), canary()
    CONTAINERD_CONFIG.write_text(f'version = 3\nroot = "{tmp_path / "moved"}"\n', encoding="utf-8")
    left = leave(tmp_path / "moved" / f"{SNAPSHOTTER}.overlayfs" / "snapshots", mark)
    with pytest.raises(AssertionError, match=re.escape(str(left))):
        left_nowhere(mark, time.time() - 1)


@pytest.mark.parametrize(("config", "changed", "why"), [
    (None, {"Containerd": {"Address": "/srv/other/containerd.sock"}}, "is neither the system's nor one under the data root"),
    (None, {"Containerd": None}, "is neither the system's nor one under the data root"),
    ('imports = ["/etc/containerd/conf.d/*.toml"]\n', {}, "imports other files"),
    ("root = \n", {}, "cannot be read (TOMLDecodeError)"),
    ('[plugins."io.containerd.snapshotter.v1.overlayfs"]\nroot_path = "/srv/layers"\n', {}, "a folder of its own (root_path)"),
    ('[plugins.overlayfs]\nroot_path = "/srv/layers"\n', {}, "a folder of its own (root_path)"),
    ("plugins = 3\n", {}, "a folder of its own (root_path)"),
    (None, {"Driver": "btrfs"}, "the 'btrfs' driver's"),
    (None, {"Driver": "zfs", "DriverStatus": [["Zpool", "tank"]]}, "the 'zfs' driver's"),
    (None, {"Driver": "native"}, "is not a folder on"),
], ids=["another containerd", "none named", "imports", "broken configuration", "a root_path", "a root_path by its short name", "plugins not a table",
        "btrfs layers", "the classic store's zfs", "no such snapshotter"])
def test_a_layer_folder_this_cannot_name_skips_and_never_passes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, config: str | None, changed: dict[str, Any], why: str) -> None:
    layers, (_seed, mark) = stand_in(tmp_path, monkeypatch, **changed), canary()
    layers["system"].mkdir(parents=True)
    if changed.get("Driver") == "btrfs":  # its folder is there, and each layer in it is a subvolume the walk passes over
        (tmp_path / "containerd" / f"{SNAPSHOTTER}.btrfs").mkdir()
    if config is not None:
        CONTAINERD_CONFIG.write_text(config, encoding="utf-8")
    since = time.time() - 1
    with pytest.raises(pytest.skip.Exception) as skipped:
        left_nowhere(mark, since)
    assert why in str(skipped.value) and "not every folder the lanes daemon keeps layers in was read" in str(skipped.value), skipped.value
    # The data root is searched first all the same, so what is left there still fails.
    left = leave(tmp_path / "docker" / "containers", mark)
    with pytest.raises(AssertionError, match=re.escape(str(left))):
        left_nowhere(mark, since)


@pytest.mark.parametrize(("whose", "link", "changed"), [
    ("system", "containerd/io.containerd.snapshotter.v1.overlayfs", {}),
    ("system", "containerd/io.containerd.snapshotter.v1.overlayfs/snapshots", {}),
    ("own", "docker/containerd", {"Containerd": {"Address": "/var/run/docker/containerd/containerd.sock"}}),
    ("classic", "docker/overlay2", {"Driver": "overlay2", "DriverStatus": [["Backing Filesystem", "extfs"]], "Containerd": None}),
], ids=["the system's containerd", "its snapshots alone", "dockerd's own containerd", "the classic store"])
def test_layers_behind_a_link_skip_since_the_search_follows_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, whose: str, link: str, changed: dict[str, Any]) -> None:
    # The folder was asked for with is_dir, which follows a link, and the walk follows none, so it passed unread.
    layers, (_seed, mark) = stand_in(tmp_path, monkeypatch, **changed), canary()
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / link).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / link).symlink_to(tmp_path / "elsewhere")
    leave(layers[whose], mark)
    with pytest.raises(pytest.skip.Exception, match="the search would leave the layers out"):
        left_nowhere(mark, time.time() - 1)


@pytest.mark.parametrize("address", ["/srv/other.sock", "/run/user/1000/containerd/containerd.sock", "/var/run/containerd/containerd.sock"])
def test_an_old_folder_under_the_data_root_does_not_stand_in_for_a_containerd_elsewhere(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, address: str) -> None:
    # A dockerd that once ran its own containerd and is now given another keeps the old folder.
    layers, (_seed, mark) = stand_in(tmp_path, monkeypatch, Containerd={"Address": address}), canary()
    layers["own"].mkdir(parents=True)
    with pytest.raises(pytest.skip.Exception, match="its folder is not known"):
        left_nowhere(mark, time.time() - 1)


def test_a_folder_that_cannot_be_read_half_way_is_named_in_the_skip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The skip said the data root was clean and, in the same sentence, not read.
    layers, (_seed, mark) = stand_in(tmp_path, monkeypatch), canary()
    layers["system"].mkdir(parents=True)
    real = holding

    def half_way(root: Path, *args: Any, **kwargs: Any) -> list[str]:
        if root == tmp_path / "containerd":
            raise PermissionError(13, "Permission denied", str(layers["system"]))
        return real(root, *args, **kwargs)

    monkeypatch.setattr(sys.modules[__name__], "holding", half_way)
    with pytest.raises(pytest.skip.Exception) as skipped:
        left_nowhere(mark, time.time() - 1)
    said = str(skipped.value)
    assert f"{tmp_path / 'docker'} hold no plaintext" in said and f"{tmp_path / 'containerd'} was not read whole" in said and "the data root was not" not in said, said


@live
def test_a_framed_call_leaves_no_plaintext_in_the_docker_data_root(probe_image: str) -> None:
    eng = livelab.engagement("wrapper")
    capture = capture_for(eng)
    seed, mark = canary()
    since = time.time() - 1
    try:
        _, proc = probe(probe_image, "canary", seed, engagement=eng, consume=capture)
        assert proc.returncode == 0, (proc.returncode, proc.stderr[-2000:], RUNTIME)
        # Linked as run.execute links: the call exited 0 and its final frame matched, with no kill named (docstring, item 10).
        assert capture.error is None and capture.fault is None, (capture.error, capture.fault, RUNTIME)
        assert capture.end is not None and (capture.end.status, capture.end.kill) == (0, ""), (capture.end, RUNTIME)
        (kept,) = capture.link()
    finally:
        capture.discard()
    # The canary went through the call: the sealed member opens to it, and nothing else of it is left in clear.
    assert kept["name"] == MEMBER and sealed.evidence_bytes(eng, kept["sha256"]) == mark, (kept, RUNTIME)
    left_nowhere(mark, since)


@live
def test_a_halted_framed_call_leaves_no_plaintext_anywhere(probe_image: str) -> None:
    eng = livelab.engagement("wrapper")
    capture = capture_for(eng)
    seed, mark = canary()
    since = time.time() - 1
    stopped: list[str] = []
    errors: list[BaseException] = []

    def halt() -> None:
        # The kill a halt sends the lanes daemon, once the probe's container shows and has had time to write its canary
        # (docstring, item 11).
        try:
            for _ in range(SHOW_POLLS):
                if livelab.tool_running(eng):
                    break
                time.sleep(0.1)
            time.sleep(WRITTEN_SECONDS)
            stopped.extend(container.Docker(daemons.lanes()).kill(eng))
        except BaseException as exc:  # noqa: BLE001 - raised in the test's own thread below
            errors.append(exc)

    worker = threading.Thread(target=halt)
    worker.start()
    try:
        outcome, proc = probe(probe_image, "canaryhold", seed, engagement=eng, consume=capture)
    finally:
        worker.join(TIMEOUT)
        # A halted call links nothing: run.execute's exit stack discards what the capture sealed.
        capture.discard()
    assert not errors, errors
    assert stopped, f"the halt's kill found no container of {eng} ({RUNTIME})"
    assert proc.returncode == 137, (proc.returncode, proc.stderr[-2000:], RUNTIME)
    # The wrapper died holding the canary: no final frame came and no member was verified or sealed.
    assert capture.end is None and capture.first is None, (capture.end, RUNTIME)
    assert outcome.seconds is not None and outcome.seconds < TIMEOUT / 2, (outcome.seconds, RUNTIME)
    left_nowhere(mark, since)


@live
def test_a_violating_stream_leaves_no_plaintext_anywhere(probe_image: str) -> None:
    eng = livelab.engagement("wrapper")
    capture = capture_for(eng)
    seed, mark = canary()
    since = time.time() - 1
    try:
        _, proc = probe(probe_image, "canaryflood", seed, str(2 * CAP), engagement=eng, consume=capture)
    finally:
        # A call that did not exit 0 links nothing (docstring, item 12).
        capture.discard()
    assert proc.returncode == 137, (proc.returncode, proc.stderr[-2000:], RUNTIME)
    # The wrapper killed the probe at the member's cap and sent no member: the stream ends in a kill frame naming it.
    assert capture.error is None and capture.end is not None, (capture.error, RUNTIME)
    assert (capture.end.status, capture.end.kill) == (137, "oversize") and capture.first is None, (capture.end, RUNTIME)
    assert b"knight-wrapper: the tool's output is not sent: oversize\n" in proc.stderr, (proc.stderr[-2000:], RUNTIME)
    left_nowhere(mark, since)
