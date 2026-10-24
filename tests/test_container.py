"""container.Docker and the FakeBackend the pipeline suite runs on, held to one contract.

tests/injection/test_pipeline.py drives the run loop on tests/fakebackend.py,
so the order in which Docker.run asks the stop check, starts the guard, runs
the tool and removes the guard is no longer exercised there. Each test below
runs both backends through the same steps and expects the same answer, so
the fake cannot drift from the backend it stands in for. The Docker variant
fakes only the functions Docker.run calls (guard.start, guard.stop, the
bounded reader and the kill by name), and logs each in the shape the fake's
own event log uses.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess

import pytest

import dockerargv
import dockerinfo
import fakebackend
from knight import container, daemons, guard, profile

REAL_RUN = subprocess.run
REAL_WHICH = shutil.which
PROF = profile.load("scout", "nmap")
ARGV = ["nmap", "-sT", "--top-ports", "100", "172.18.0.2"]
GUARDED = container.Isolation("knight-lab", "r1", "lab-001", "scout", allowed="172.18.0.2", guard_image="knight-guard:test")
NAME = "knight-contract"


@pytest.fixture(params=["docker", "fake"])
def backend(request, monkeypatch):
    """A backend, the log of what it did (containers started and removed, kills by name), and a switch that hangs its tool."""
    if request.param == "fake":
        fake = fakebackend.FakeBackend()
        fake.answers = {"nmap.service_scan": lambda r: b"<nmaprun/>"}

        def hang_fake():
            fake.hang = lambda r: True

        return fake, fake.events, hang_fake
    log, hung = [], []
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    # The guard's name is guard.start's third argument, whatever keywords it grows.
    monkeypatch.setattr(guard, "start", lambda *a, **k: log.append(("start", a[2])) or a[2])
    monkeypatch.setattr(guard, "stop", lambda name, **_: log.append(("remove", name)))

    def capture(cmd, name, timeout, **_):
        log.append(("start", name))
        if hung:
            raise subprocess.TimeoutExpired(cmd, timeout)
        return subprocess.CompletedProcess(cmd, 0, b"<nmaprun/>", b"")

    def kill(cmd, **kwargs):
        if cmd[0] != "/usr/bin/docker":
            return REAL_RUN(cmd, **kwargs)
        assert dockerargv.sub(cmd) == "kill", cmd
        log.append(("kill_name", *dockerargv.split(cmd)[2]))
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setattr(container, "_capture", capture)
    monkeypatch.setattr(container.subprocess, "run", kill)
    return container.Docker(daemons.lanes()), log, lambda: hung.append(True)


@pytest.mark.parametrize("stop_at", [None, False, True])
def test_both_backends_ask_and_guard_in_the_same_order(backend, stop_at):
    # The run loop's stops rest on this order: asked before the guard starts and again once it is up, the tool
    # only after both, `ran` while the guard still stands, and the guard removed whatever came of the tool.
    box, log, _ = backend

    def stopped(guard_up):
        log.append(("asked", guard_up))
        return "drill stop" if stop_at is not None and guard_up == stop_at else None

    outcome = box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, stopped=stopped, ran=lambda: log.append(("ran",)))
    full = [("asked", False), ("start", f"{NAME}-guard"), ("asked", True), ("start", NAME), ("ran",), ("remove", f"{NAME}-guard")]
    if stop_at is False:
        assert log == full[:1]
        assert outcome.stopped == "drill stop" and not outcome.guarded and outcome.proc is None
    elif stop_at is True:
        assert log == [*full[:3], full[-1]]
        assert outcome.stopped == "drill stop" and outcome.guarded and outcome.proc is None
    else:
        assert log == full
        assert outcome.stopped is None and outcome.guarded and outcome.proc.returncode == 0


def test_both_backends_turn_a_hung_tool_into_a_knight_timeout(backend):
    # run.py records a RunError caused by TimeoutExpired as knight_timeout, so both must raise exactly that, and both
    # must kill the tool by name before `ran` and the guard's removal, so a hung container does not outlive its call.
    box, log, hang = backend
    hang()
    with pytest.raises(container.RunError, match=r"^tool did not finish in 7 seconds and was killed$") as raised:
        box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7, stopped=lambda guard_up: None, ran=lambda: log.append(("ran",)))
    assert isinstance(raised.value.__cause__, subprocess.TimeoutExpired)
    assert log == [("start", f"{NAME}-guard"), ("start", NAME), ("kill_name", NAME), ("ran",), ("remove", f"{NAME}-guard")]


# --- Each call reads who its daemon is ------------------------------------------
# Each test below failed before its fix.

WHERE = f"the Docker daemon test at {dockerinfo.HOST}"


def test_identity_asks_its_own_daemon_and_reads_its_id_and_runtime(real_identity, monkeypatch):
    # No call asked its daemon anything, so no record could say which daemon ran it, and the rootless check asked
    # the shell's daemon. One bounded docker info to the call's own socket, with the call's own environment.
    info = dockerinfo.Info()
    monkeypatch.setattr(subprocess, "Popen", info)
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    box = container.Docker(daemons.lanes())
    assert box.identity() == {"name": "test", "host": dockerinfo.HOST, "id": dockerinfo.ENGINE_ID, "rootless": False, "version": "28.5.1"}
    assert info.calls == [(dockerinfo.ARGV, daemons.lanes().env())]
    monkeypatch.setattr(subprocess, "Popen", dockerinfo.Info(dockerinfo.reply(options=dockerinfo.ROOTLESS)))
    assert box.identity()["rootless"] is True


@pytest.mark.parametrize("engine_id", ["", "a" * 129, "../../etc/passwd", "id\x1b[31mred", "two words", "id\nsecond line", 42, None, ["x"]])
def test_identity_refuses_an_id_knight_cannot_record(real_identity, monkeypatch, engine_id):
    # The id goes into every run record and the audit chain, and knight-re's daemon answers in VM root's words
    # (decision 0020), so anything but an engine id's letters, digits, colons and dashes never reaches them.
    monkeypatch.setattr(subprocess, "Popen", dockerinfo.Info(dockerinfo.reply(engine_id)))
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(WHERE)} reported an id Knight cannot record$"):
        container.Docker(daemons.lanes()).identity()


@pytest.mark.parametrize("engine_id", [dockerinfo.ENGINE_ID, "WXYZ:ABCD:2345:EFGH:6789:IJKL:MNOP:QRST:UVWX:YZ23:4567:ABCD"])
def test_identity_keeps_both_forms_of_engine_id_docker_has_used(real_identity, monkeypatch, engine_id):
    monkeypatch.setattr(subprocess, "Popen", dockerinfo.Info(dockerinfo.reply(engine_id)))
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    assert container.Docker(daemons.lanes()).identity()["id"] == engine_id


CANNOT = f"Cannot connect to the Docker daemon at {dockerinfo.HOST}. Is the docker daemon running?"


@pytest.mark.parametrize(("answer", "why"), [
    # The docker command line's own words, on its last line of stderr.
    (dockerinfo.Info(b"", f"Client: Docker Engine\n{CANNOT}\n".encode(), 1), CANNOT),
    # With a format, docker info prints what it has and puts the server's error in ServerErrors.
    (dockerinfo.Info(json.dumps({"ServerErrors": [CANNOT]}).encode()), CANNOT),
    # Control characters from a daemon's error never reach a record or the terminal.
    (dockerinfo.Info(b"", f"\x1b{CANNOT}\u202e\x07\n".encode(), 1), CANNOT),
    (dockerinfo.Info(b"", b"", 1), "docker info exited with 1"),
    (dockerinfo.Info(hang=True), "docker info did not finish in 5 seconds"),
])
def test_a_daemon_that_does_not_answer_is_refused_in_the_docker_command_lines_words(real_identity, monkeypatch, answer, why):
    monkeypatch.setattr(subprocess, "Popen", answer)
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(WHERE)} did not answer: {re.escape(why)}$"):
        container.Docker(daemons.lanes()).identity()


@pytest.mark.parametrize(("out", "why"), [
    (b"x" * (2 * 1024 * 1024), "answered docker info with more than 1048576 bytes"),
    (b"not json", "answered docker info with something other than a JSON object"),
    (b"[1, 2]", "answered docker info with something other than a JSON object"),
])
def test_a_reply_knight_cannot_read_is_refused_and_read_only_to_its_cap(real_identity, monkeypatch, out, why):
    # VM root can send an endless reply (decision 0020's residual list), so Knight keeps at most 1 MiB and stops the
    # docker command line as soon as it passes that.
    info = dockerinfo.Info(out)
    monkeypatch.setattr(subprocess, "Popen", info)
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(WHERE)} {re.escape(why)}$"):
        container.Docker(daemons.lanes()).identity()
    assert info.processes[0].killed is (len(out) > container.MAX_INFO)


def test_both_backends_describe_their_daemon_in_one_shape(backend, real_identity, monkeypatch):
    # The run loop and the osint lane record name, host and id and judge rootless and the engine version from the same
    # five keys, whichever backend runs the call.
    box, _, _ = backend
    monkeypatch.setattr(subprocess, "Popen", dockerinfo.Info(dockerinfo.reply("test-daemon")))
    assert box.identity() == {"name": "test", "host": dockerinfo.HOST, "id": "test-daemon", "rootless": False, "version": "28.5.1"}


def test_both_backends_refuse_a_daemon_that_does_not_answer_in_the_same_words(backend, real_identity, monkeypatch):
    box, _, _ = backend
    monkeypatch.setattr(subprocess, "Popen", dockerinfo.Info(b"", f"{CANNOT}\n".encode(), 1))
    if isinstance(box, fakebackend.FakeBackend):
        box.down = CANNOT
    with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(WHERE)} did not answer: {re.escape(CANNOT)}$"):
        box.identity()


# --- Every container runs behind a guard, and a name lookup only on the lab ----------
# Each test below failed before its fix.

LOOKUP = PROF.resolve_argv("juice-shop.lab.test")


def test_an_isolation_with_no_address_runs_nothing(backend):
    # A spec with no allowed address ran its container straight on the network with no guard, which is how the name
    # lookup reached every lab service and, on the egress network, the whole internet. Both backends now refuse it
    # before the stop question, a guard or a container.
    box, log, _ = backend
    open_spec = container.Isolation("knight-lab", "r1", "lab-001", "scout")
    with pytest.raises(container.RunError, match=r"^the isolation spec names no address for its guard, and Knight runs no container on an open network$"):
        box.run(PROF, LOOKUP, "knight-nmap:test", open_spec, name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


@pytest.mark.parametrize("network", ["knight-egress", "bridge", "host"])
def test_both_backends_refuse_a_resolve_spec_off_the_lab(backend, network):
    # Docker's resolver forwards nothing from the host only on an internal network; on any other one it forwards a
    # lookup from the daemon's own namespace, past the guard. So a resolve spec runs on the lab network alone, and both
    # backends refuse it elsewhere in the same words, before anything is asked or started.
    box, log, _ = backend
    spec = container.Isolation(network, "r1", "lab-001", "scout", allowed=guard.EMBEDDED_RESOLVER, mode=container.RESOLVE)
    with pytest.raises(container.RunError, match=rf"^a name lookup runs only on the lab network 'knight-lab', where Docker's resolver forwards nothing; not on {re.escape(repr(network))}$"):
        box.run(PROF, LOOKUP, "knight-nmap:test", spec, name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


@pytest.mark.parametrize(("change", "why"), [
    ({"allowed": "172.18.0.2"}, "a resolve spec opens only Docker's resolver '127.0.0.11', not '172.18.0.2'"),
    ({"port": 53}, "a resolve spec opens Docker's resolver alone and takes no port"),
    ({"mode": "open"}, "isolation mode 'open' is not one of 'guarded', 'resolve'"),
])
def test_both_backends_refuse_a_resolve_spec_that_opens_anything_but_dockers_resolver(backend, change, why):
    # The lookup's guard opens Docker's resolver on the lab and nothing else, so a spec asking for an address, a
    # port or a mode Knight does not know is refused before a guard could open it.
    box, log, _ = backend
    spec = container.Isolation(**{"network": "knight-lab", "run_id": "r1", "engagement": "lab-001", "lane": "scout", "allowed": guard.EMBEDDED_RESOLVER, "mode": container.RESOLVE, **change})
    with pytest.raises(container.RunError, match=rf"^{re.escape(why)}$"):
        box.run(PROF, LOOKUP, "knight-nmap:test", spec, name=NAME, stopped=lambda guard_up: log.append(("asked", guard_up)))
    assert log == []


def test_both_backends_put_a_lab_lookup_behind_its_guard_in_the_same_order(backend):
    # The lookup now has a guard of its own, so it is asked, guarded and cleaned up exactly as a tool is: the run
    # loop's stops reach it, and its guard is gone before the call's tool guard starts.
    box, log, _ = backend
    spec = container.Isolation("knight-lab", "r1", "lab-001", "scout", allowed=guard.EMBEDDED_RESOLVER, guard_image="knight-guard:test", mode=container.RESOLVE)
    outcome = box.run(PROF, LOOKUP, "knight-nmap:test", spec, name=NAME, timeout=60, stopped=lambda guard_up: log.append(("asked", guard_up)), ran=lambda: log.append(("ran",)))
    assert log == [("asked", False), ("start", f"{NAME}-guard"), ("asked", True), ("start", NAME), ("ran",), ("remove", f"{NAME}-guard")]
    assert outcome.guarded and outcome.stopped is None


# --- A kill or a guard drop on a daemon that does not answer -------------------------
# Each test below failed before its fix.


def test_both_backends_refuse_a_kill_and_a_guard_drop_when_their_daemon_does_not_answer(backend, real_drop_all, monkeypatch):
    # Docker read a docker ps that failed as an empty list, so a halt that reached no daemon killed nothing and said
    # it killed nothing. Both backends now refuse a kill and a guard drop on a daemon that does not answer, alike.
    box, _, _ = backend
    if isinstance(box, fakebackend.FakeBackend):
        box.down = CANNOT
    monkeypatch.setattr(container.subprocess, "run", lambda cmd, **k: subprocess.CompletedProcess(cmd, 1, "", f"{CANNOT}\n"))
    for step in (lambda: box.kill("lab-001"), lambda: box.drop_guards("lab-001")):
        with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(WHERE)} did not answer: {re.escape(CANNOT)}$"):
            step()
