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
import dockercli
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
    # A pin beside the refusals above: Docker 26 and later name the engine with a UUID and older engines with
    # colon-separated base32 groups, so a pattern that kept only one form would refuse every call on the other.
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
    # The refusal reaches the run record, the chain and the operator's terminal, so it says what the docker command
    # line said, cleaned of control characters, and a daemon that hangs costs a call five seconds, not a stall.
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
    # The pipeline suite runs on the fake, so a fake that refused in other words would pin refusal text Docker never
    # writes, and a test of the run loop's refusal would pass on the fake and fail on Docker.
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
    def down(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, "", f"{CANNOT}\n")

    monkeypatch.setattr(container.subprocess, "run", down)
    monkeypatch.setattr(subprocess, "Popen", dockercli.popen_from(down))
    for step in (lambda: box.kill("lab-001"), lambda: box.drop_guards("lab-001")):
        with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(WHERE)} did not answer: {re.escape(CANNOT)}$"):
            step()


# --- The lab's subnets, a kill by name, and the daemon each command reaches ------
# Each test below failed before its fix.

OTHER = daemons.Daemon("other", "unix:///knight-test/other.sock")


class Inspect:
    """subprocess.Popen for `docker network inspect knight-lab`: `out`, `err` and `code` are its answer, and `hang` makes it never finish."""

    def __init__(self, out: bytes = b"", err: bytes = b"", code: int = 0, hang: bool = False) -> None:
        self.out, self.err, self.code, self.hang = out, err, code, hang
        self.calls: list[list[str]] = []

    def __call__(self, cmd, **kwargs):
        if dockerargv.args(cmd)[:3] != ["network", "inspect", "knight-lab"]:
            pytest.fail(f"the network inspect fake answers docker network inspect knight-lab, not {list(cmd)!r}")
        self.calls.append(list(cmd))
        return dockerinfo.Process(list(cmd), self.out, self.err, self.code, self.hang)


@pytest.mark.parametrize(("answer", "why"), [
    (Inspect(err=f"{CANNOT}\n".encode(), code=1), f"did not answer: {CANNOT}"),
    (Inspect(hang=True), "did not answer: docker network inspect did not finish in 10 seconds"),
    (Inspect(b"172.18.0.1/16 "), "gave the lab network a subnet Knight cannot read: '172.18.0.1/16'"),
    (Inspect(b"not-a-subnet "), "gave the lab network a subnet Knight cannot read: 'not-a-subnet'"),
], ids=["down", "hang", "host-bits", "garbage"])
def test_a_daemon_that_cannot_name_the_labs_subnets_is_refused(monkeypatch, answer, why):
    # Any failure read as "no lab network", so the run loop sent a lab address to the egress bridge, where its packets
    # left by the Docker host's default route for whatever holds that address on the operator's network; a hang held
    # the call with no record, and a subnet with host bits set raised ValueError out of run.execute.
    monkeypatch.setattr(subprocess, "Popen", answer)
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(WHERE)} {re.escape(why)}$"):
        container.Docker(daemons.lanes()).lab_subnets()


@pytest.mark.parametrize(("answer", "subnets"), [
    (Inspect(err=b"Error response from daemon: network knight-lab not found\n", code=1), []),
    (Inspect(err=b"Error: No such network: knight-lab\n", code=1), []),
    (Inspect(b"172.18.0.0/16 fd00:18::/64 "), ["172.18.0.0/16", "fd00:18::/64"]),
    (Inspect(b""), []),
], ids=["not-found", "no-such-network", "two-subnets", "no-config"])
def test_only_dockers_own_words_for_a_missing_lab_network_mean_no_lab(monkeypatch, answer, subnets):
    # A pin beside the refusals above: with no lab network up there is no lab address, and a call to an address goes
    # to the egress bridge as before; both spellings Docker has used for a missing network count.
    monkeypatch.setattr(subprocess, "Popen", answer)
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    assert [str(n) for n in container.Docker(daemons.lanes()).lab_subnets()] == subnets
    assert answer.calls[0][:3] == ["/usr/bin/docker", "--host", dockerinfo.HOST]


def test_both_backends_refuse_a_lab_network_they_cannot_read_in_the_same_words(backend, monkeypatch):
    # The pipeline suite and the run loop's tests run on the fake, so it refuses as Docker does now, not with the empty
    # list both used to give.
    box, _, _ = backend
    monkeypatch.setattr(subprocess, "Popen", Inspect(err=f"{CANNOT}\n".encode(), code=1))
    if isinstance(box, fakebackend.FakeBackend):
        box.lab_down = CANNOT
    with pytest.raises(daemons.DaemonError, match=rf"^{re.escape(WHERE)} did not answer: {re.escape(CANNOT)}$"):
        box.lab_subnets()


def other_daemon(monkeypatch, out: bytes = b"<nmaprun/>", hang: bool = False):
    """container.Docker on a daemon that is not the lanes daemon, with guard.start and guard.stop logging the daemon each was given."""
    log = []
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
    monkeypatch.setattr(guard, "start", lambda *a, daemon, **k: log.append(("start", a[2], daemon.host)) or a[2])
    monkeypatch.setattr(guard, "stop", lambda name, *, daemon: log.append(("remove", name, daemon.host)))

    def popen(cmd, **kwargs):
        log.append(("run", cmd[:3]))
        return dockerinfo.Process(list(cmd), out, b"", 0, hang)

    def run(cmd, **kwargs):
        if kwargs.get("timeout") is None:
            pytest.fail(f"the kill by name ran with no time limit: {cmd!r}")
        log.append(("kill", cmd[:3], dockerargv.args(cmd)))
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setattr(subprocess, "Popen", popen)
    monkeypatch.setattr(subprocess, "run", run)
    return container.Docker(OTHER), log


@pytest.mark.parametrize("why", ["timeout", "cap"])
def test_every_command_of_a_run_goes_to_the_daemon_its_backend_was_built_on(monkeypatch, why):
    # Every Docker in the run loop's tests was built on the lanes daemon, so a kill rebuilt from daemons.lanes(), or a
    # guard started there, sent the same argv and passed. On a daemon of its own, the guard's start and removal, the
    # tool and the kill at its timeout or for output over the cap all name that daemon, and the kill has a time limit.
    monkeypatch.setattr(container, "MAX_OUTPUT", 10)
    box, log = other_daemon(monkeypatch, out=b"x" * 64 if why == "cap" else b"", hang=why == "timeout")
    if why == "timeout":
        with pytest.raises(container.RunError, match="did not finish in 7 seconds and was killed"):
            box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7)
    else:
        assert len(box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7).proc.stdout) == 11
    host = ["/usr/bin/docker", "--host", OTHER.host]
    assert log == [("start", f"{NAME}-guard", OTHER.host), ("run", host), ("kill", host, ["kill", NAME]), ("remove", f"{NAME}-guard", OTHER.host)]


def test_a_guard_that_cannot_be_removed_fails_the_call_on_the_harnesss_side(monkeypatch):
    # guard.stop now gives up on a stalled daemon with a GuardError, and it runs in Docker.run's finally, once the
    # guard is up and the tool may have run. Let out as it is, run and osint would record a refusal, which says nothing
    # reached the network; it is the harness's failure instead, with the guard's egress in the record.
    box, _ = other_daemon(monkeypatch)

    def stuck(name, *, daemon):
        raise guard.GuardError(f"egress guard {name} may not have been removed: docker rm did not finish in 60 seconds")

    monkeypatch.setattr(guard, "stop", stuck)
    with pytest.raises(container.RunError, match=rf"^egress guard {NAME}-guard may not have been removed: docker rm did not finish in 60 seconds$") as raised:
        box.run(PROF, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7)
    assert isinstance(raised.value.__cause__, guard.GuardError)
