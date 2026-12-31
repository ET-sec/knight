"""A proxied call in container.Docker and tests/fakebackend.py.

A call handed an egress.Launch runs Knight's egress proxy (sandbox/egress/serve.py) beside its tool, in its guard's network
namespace, as a brokered call runs its broker: once the guard is up, the commit written and the timeout cut, the proxy
starts, takes the call's leaf certificate, the leaf's key and the upstream trust as three frames on its own standard
input, and says it is ready before any tool starts. It is closed in the `finally`, before the guard is removed. The
guard opens the call's one address to the proxy's user alone, so the tool, which runs as another user in the same
namespace, reaches nothing but loopback.

The contract tests run both backends through the same steps, as tests/test_container.py does for the broker, with
egress.start stubbed on Docker. The tests on a fake docker command line run the real egress.start against a script on
PATH that logs each docker command, keeps what the proxy was sent on its standard input and answers in the proxy's
frames. Each test here failed before this commit: knight.egress had no Launch and Docker.run took no `egress`.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import subprocess
import sys
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

import dockerargv
import dockerinfo
import fakebackend
from knight import container, daemons, egress, guard
from knight import broker as kbroker
from test_container import (  # noqa: F401 - backend is the contract fixture both backends run under
    ARGV,
    GUARDED,
    GUARDED_CALL,
    NAME,
    PROF,
    REAL_WHICH,
    STDIN_TOOL,
    UNWRAPPED,
    a_key,
    a_launch,
    asking,
    backend,
    none_spec,
    other_daemon,
    resolve_spec,
    stub_broker,
)
from test_egress_proxy import load_serve
from test_guard import BEFORE, _counting, _rules

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

ROOT = Path(__file__).resolve().parents[1]
REAL_POPEN = subprocess.Popen
HOST = "tls.lab.test"
CALL = "0123456789abcdef0123456789abcdef"
IMAGE = "knight-egress:test"
GUARD_NAME = f"{NAME}-guard"
EGRESS_NAME = f"{NAME}-egress"
BROKER_NAME = f"{NAME}-broker"
UNTIL = 2_000_000_000
# A proxied call's spec: the guarded spec of tests/test_container.py with the one port the proxy dials.
PROXIED = replace(GUARDED, port=443)
REPORT = egress.Report(exchanges=1, refused={"host": 1}, complete=True, unstopped=False)
TRUST = b""  # the image's own store
REQUEST = b"GET / HTTP/1.1\r\nHost: tls.lab.test\r\nConnection: close\r\n\r\n"
REPLY = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"


def issued(name: str = HOST) -> egress.Issued:
    return egress.issue(PROXIED.engagement, CALL, name, datetime.now(UTC) + timedelta(minutes=10))


def a_proxy(*, address: str | None = None, port: int = 443, host: str = HOST, given: egress.Issued | None = None,
            scheme: str = "https") -> egress.Launch:
    spec = egress.Spec(host=host, address=address or PROXIED.allowed, port=port, max_exchanges=4, max_log_bytes=1 << 20,
                       max_body=4096, max_reply=1 << 20, until=UNTIL, scheme=scheme)
    return egress.Launch(spec, given or issued(host), TRUST, IMAGE)


def stub_proxy(box, log, monkeypatch, *, report=REPORT, fails=None, seen_at_start=None):
    """The proxy on either backend, with `report` as what it says at its close and `fails` as why it does not start.

    On Docker, egress.start is stubbed: it logs ("start", <name>-egress), keeps what it was handed, zeroes the leaf's
    key as the real one does, and returns a handle whose close logs ("close", <name>-egress). The fake logs the same
    events itself. `seen_at_start`, when given, is called with the launch as the proxy starts. Returns a function that
    gives what the last proxy was handed: its spec, the leaf key's bytes as they were then, and its image.
    """
    if isinstance(box, fakebackend.FakeBackend):
        box.egress_report, box.egress_fails, box.on_egress_start = report, fails, seen_at_start

        def fake_seen():
            run = box.runs[-1]
            return run.egress_spec, run.egress_key, run.egress_image

        return fake_seen
    got = []

    class Handle:
        def __init__(self, name):
            self.name = name

        def close(self, seconds=egress.CLOSE_SECONDS):
            log.append(("close", self.name))
            return report

    def start(launch, *, daemon, name, guard_name, run_id, engagement, lane, call_id=None, attempt=None, deadline=None):
        log.append(("start", f"{name}-egress"))
        assert guard_name == f"{name}-guard" and daemon == box.daemon
        if seen_at_start is not None:
            seen_at_start(launch)
        got.append((launch.spec, bytes(launch.issued.leaf.key), launch.image))
        launch.issued.leaf.zero()
        if fails:
            raise egress.ProxyError(fails)
        return Handle(f"{name}-egress")

    monkeypatch.setattr(egress, "start", start)
    return lambda: got[-1]


def zero_key(launch: egress.Launch) -> bool:
    return launch.issued.leaf.key == bytearray(len(launch.issued.leaf.key))


# --- the guard: the one address opened to the proxy's user alone ------------------------------------------------------


@pytest.fixture
def guard_words(monkeypatch):
    """Docker.run on a daemon whose docker commands are stand-ins, with the real guard.start: what each call's guard
    was told after its image, the words sandbox/guard/guard.sh is run with."""
    told = []
    monkeypatch.setattr("shutil.which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))

    def docker(argv, env, what, command, seconds=guard.START_SECONDS):
        words = dockerargv.args(argv)
        if words[0] == "run":
            told.append(tuple(words[words.index(PROXIED.guard_image) + 1:]))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(guard, "_docker", docker)
    monkeypatch.setattr(guard, "stop", lambda name, **_: None)
    monkeypatch.setattr(container, "_capture", lambda cmd, name, timeout, **_: subprocess.CompletedProcess(cmd, 0, b"<nmaprun/>", b""))

    def popen(cmd, **kwargs):
        if Path(cmd[0]).name != "docker":
            # sandbox/guard/guard.sh itself, which the test runs after the calls to read the rules it writes.
            return REAL_POPEN(cmd, **kwargs)
        if dockerargv.sub(cmd) == "inspect":
            return dockerinfo.Process(list(cmd), dockerinfo.state(0), b"", 0, False)
        assert dockerargv.sub(cmd) == "rm", cmd
        return dockerinfo.Process(list(cmd), NAME.encode() + b"\n", b"", 0, False)

    monkeypatch.setattr(subprocess, "Popen", popen)
    return told


def test_a_proxied_calls_guard_gets_the_proxy_user_as_owner_and_an_unproxied_guard_is_unchanged(guard_words, monkeypatch, tmp_path):
    box = container.Docker(daemons.lanes())
    stub_proxy(box, [], monkeypatch)
    stub_broker(box, [], monkeypatch)
    # The address and port of the owner pin in tests/test_guard.py, BEFORE["ipv4-port"].
    spec = replace(PROXIED, allowed="192.0.2.7")
    box.run(UNWRAPPED, ARGV, "knight-nmap:test", spec, name=NAME, timeout=30)
    box.run(UNWRAPPED, ARGV, "knight-nmap:test", spec, name=NAME, timeout=30, egress=a_proxy(address="192.0.2.7"))
    box.run(UNWRAPPED, ARGV, "knight-nmap:test", spec, name=NAME, timeout=30, broker=a_launch(address="192.0.2.7"))
    plain, proxied, brokered = guard_words
    uid = egress.UID.split(":")[0]
    assert plain == ("192.0.2.7", "443")
    assert proxied == ("192.0.2.7", "443", "--owner", uid)
    # The broker's guard keeps the broker's user: the proxy's seam changed nothing of it.
    assert brokered == ("192.0.2.7", "443", "--owner", kbroker.UID.split(":")[0])
    # The guard of a call with no proxy writes the pinned rules byte for byte, and the proxied call's guard writes the
    # same rules but for the one accept to the address, which takes the proxy's user alone.
    rules = _rules(tmp_path, *plain)
    assert "\n".join(r for r in rules if r not in _counting(rules)) + "\n" == BEFORE["ipv4-port"]
    accept = "-A OUTPUT -d 192.0.2.7 -p tcp --dport 443 -j ACCEPT"
    owned = _rules(tmp_path, *proxied)
    owned = [r for r in owned if r not in _counting(owned)]
    assert owned == [r.replace(accept, accept.replace(" -j ACCEPT", f" -m owner --uid-owner {uid} -j ACCEPT"))
                     for r in BEFORE["ipv4-port"].splitlines()]


def test_the_proxys_user_and_codes_are_its_images_and_its_programs():
    # The guard lets the proxy's user out, so the user is the one sandbox/egress/Dockerfile runs it as, and neither the
    # broker's nor root; the bounds and codes the harness reads are the ones sandbox/egress/serve.py writes.
    assert set(egress.UID.split(":")) == {"65532"} and egress.UID != kbroker.UID
    assert "USER " + egress.UID in (ROOT / "sandbox/egress" / "Dockerfile").read_text()
    serve = load_serve()
    assert egress.PORT == serve.PORT
    assert egress.CHUNK == serve.CHUNK and egress.REFUSAL_CAP == serve.REFUSAL_CAP and egress.BACKLOG == serve.BACKLOG
    assert (egress.MAX_EXCHANGES, egress.MAX_LOG_BYTES, egress.MAX_BODY, egress.MAX_REPLY) == (
        serve.MAX_EXCHANGES, serve.MAX_LOG_BYTES, serve.MAX_BODY, serve.MAX_REPLY)
    assert (egress.CERT_MAX, egress.KEY_MAX, egress.TRUST_MAX) == (serve.CERT_MAX, serve.KEY_MAX, serve.TRUST_MAX)
    assert egress.TAKEN_MAX == serve.TAKEN_MAX and egress.MARKER_LENGTH == serve.MARKER_LENGTH
    source = (ROOT / "sandbox/egress" / "serve.py").read_text()
    for code in (*egress.REFUSAL_CODES, *egress.ERROR_CODES):
        assert f'"{code}"' in source, code
    assert len(set(egress.REFUSAL_CODES)) == 19 and len(set(egress.ERROR_CODES)) == 10


# --- the order: guard, commit, proxy, tool; the proxy closed before the guard ---------------------------------------


@pytest.mark.parametrize("tool", ["finishes", "hangs"])
def test_the_proxy_starts_after_the_guard_and_the_commit_and_before_the_tool_and_closes_before_the_guard(backend, monkeypatch, tool):
    box, log, switch = backend
    seen = stub_proxy(box, log, monkeypatch)
    launch = a_proxy()
    key = bytes(launch.issued.leaf.key)
    run = {
        "stopped": asking(log), "ran": lambda: log.append(("ran",)), "commit": lambda **_: log.append(("commit",)),
        "egress": launch, "name": NAME, "timeout": 7,
    }
    middle = [("start", NAME)]
    if tool == "hangs":
        switch()
        middle.append(("kill_name", NAME))
        with pytest.raises(container.RunError, match=r"^tool did not finish in 7 seconds and was killed$") as info:
            box.run(PROF, ARGV, "knight-nmap:test", PROXIED, **run)
        # The proxy was closed and its report read before the run raised, so the RunError carries that report.
        assert info.value.egress == REPORT and info.value.broker is None
    else:
        outcome = box.run(PROF, ARGV, "knight-nmap:test", PROXIED, **run)
        assert outcome.egress == REPORT and outcome.broker is None and outcome.proc.returncode == 0 and not outcome.unstopped
    assert log == [
        ("asked", False), ("start", GUARD_NAME), ("asked", True), ("commit",), ("asked", True), ("start", EGRESS_NAME), ("asked", True),
        *middle, ("ran",), ("close", EGRESS_NAME), ("remove", GUARD_NAME),
    ]
    assert seen() == (launch.spec, key, IMAGE)
    assert zero_key(launch)


HALTS = {
    "once-the-guard-is-up": lambda log, guard_up: guard_up,
    "once-the-proxy-is-ready": lambda log, guard_up: ("start", EGRESS_NAME) in log,
}


@pytest.mark.parametrize("at", HALTS)
def test_a_halt_before_the_tool_closes_the_proxy_and_zeroes_the_leaf_key(backend, monkeypatch, at):
    box, log, _ = backend
    stub_proxy(box, log, monkeypatch)
    launch = a_proxy()
    outcome = box.run(PROF, ARGV, "knight-nmap:test", PROXIED, name=NAME, stopped=asking(log, HALTS[at]), egress=launch)
    full = {
        "once-the-guard-is-up": [("asked", False), ("start", GUARD_NAME), ("asked", True), ("remove", GUARD_NAME)],
        "once-the-proxy-is-ready": [
            ("asked", False), ("start", GUARD_NAME), ("asked", True), ("start", EGRESS_NAME), ("asked", True), ("close", EGRESS_NAME), ("remove", GUARD_NAME),
        ],
    }
    assert log == full[at]
    assert outcome.stopped == "halted" and outcome.proc is None
    assert outcome.egress == (REPORT if at == "once-the-proxy-is-ready" else None)
    assert zero_key(launch)


def test_the_authority_is_dropped_before_the_proxy_and_the_tool_start(backend, monkeypatch):
    # The order a proxied call keeps: the authority made, its one leaf signed, its key zeroed, and only then the proxy
    # and the tool. At each start the authority is zero, signs nothing more, and its end facts say so.
    box, log, _ = backend
    real_make, real_leaf, real_destroy = egress.Authority.make.__func__, egress.Authority.leaf, egress.Authority.destroy

    def make(cls, *args, **kwargs):
        made = real_make(cls, *args, **kwargs)
        log.append(("authority made",))
        return made

    def leaf(self, *args, **kwargs):
        signed = real_leaf(self, *args, **kwargs)
        log.append(("leaf signed",))
        return signed

    def destroy(self):
        real_destroy(self)
        log.append(("key zeroed",))

    monkeypatch.setattr(egress.Authority, "make", classmethod(make))
    monkeypatch.setattr(egress.Authority, "leaf", leaf)
    monkeypatch.setattr(egress.Authority, "destroy", destroy)
    launch = a_proxy()
    authority = launch.issued.authority

    def gone(what):
        assert authority.zeroed and authority.ended() == {"leaves": 1, "zeroed": True}, what
        with pytest.raises(egress.EgressError, match="destroyed"):
            authority.leaf(HOST, authority.not_after)
        log.append((what, "authority zero"))

    stub_proxy(box, log, monkeypatch, seen_at_start=lambda _: gone("proxy"))
    if isinstance(box, fakebackend.FakeBackend):
        answer = box.answers["nmap.service_scan"]
        box.answers["nmap.service_scan"] = lambda r: (gone("tool"), answer(r))[1]
    else:
        capture = container._capture
        monkeypatch.setattr(container, "_capture", lambda *a, **k: (capture(*a, **k), gone("tool"))[0])
    box.run(PROF, ARGV, "knight-nmap:test", PROXIED, name=NAME, egress=launch)
    assert log == [
        ("authority made",), ("leaf signed",), ("key zeroed",), ("start", GUARD_NAME),
        ("start", EGRESS_NAME), ("proxy", "authority zero"), ("start", NAME), ("tool", "authority zero"),
        ("close", EGRESS_NAME), ("remove", GUARD_NAME),
    ]


# --- what is refused before anything starts --------------------------------------------------------------------------


def test_a_call_with_a_broker_and_a_proxy_is_refused(backend, monkeypatch):
    box, log, _ = backend
    stub_broker(box, log, monkeypatch)
    stub_proxy(box, log, monkeypatch)
    broker, proxy = a_launch(), a_proxy()
    with pytest.raises(container.RunError, match=r"^a call runs a credential broker or an egress proxy beside its tool, not both$"):
        box.run(PROF, ARGV, "knight-nmap:test", PROXIED, name=NAME, stopped=asking(log), broker=broker, egress=proxy)
    # Refused before anything is asked or started, and both keys are zeroed all the same.
    assert log == []
    assert broker.credential.key == bytearray(len(broker.credential.key)) and zero_key(proxy)


def test_a_call_with_a_stdin_token_and_a_proxy_is_refused(backend, monkeypatch):
    # check_delivery is the backend's own last stop against a token call behind the egress
    # proxy (profile.validate and run._execute refuse it first). A stdin-token profile handed both a credential and a
    # proxy is refused in fixed words, before the proxy or the tool starts; the token would otherwise land in the
    # proxy's sealed log the watch never searches. This drives the fake and the real backend through box.run with both.
    box, log, _ = backend
    stub_proxy(box, log, monkeypatch)
    key, proxy = a_key(), a_proxy()
    with pytest.raises(container.RunError, match=r"^a call takes a token on its tool's standard input or runs an egress proxy beside its tool, not both$"):
        box.run(STDIN_TOOL, ARGV, "knight-nmap:test", PROXIED, name=NAME, stopped=asking(log), credential=key, egress=proxy)
    # Refused before anything is asked or started, and every key it was handed is zeroed all the same.
    assert log == []
    assert key.key == bytearray(len(key.key)) and zero_key(proxy)


def _live_authority() -> egress.Issued:
    """An authority whose key was never zeroed, and its leaf: what `issue` never hands back."""
    authority = egress.Authority.make(PROXIED.engagement, CALL, HOST, datetime.now(UTC) + timedelta(minutes=10))
    return egress.Issued(authority, authority.leaf(HOST, authority.not_after))


REFUSED = {
    "none": (lambda: none_spec(), lambda: a_proxy(),
             r"^an egress proxy runs only beside a guarded call, in its guard's network; a 'none' spec takes none$"),
    "resolve": (resolve_spec, lambda: a_proxy(),
                r"^an egress proxy runs only beside a guarded call, in its guard's network; a 'resolve' spec takes none$"),
    "no-address": (lambda: replace(PROXIED, allowed=None), lambda: a_proxy(),
                   r"^a proxied call names the one address its guard opens, and this spec names none$"),
    "another-address": (lambda: PROXIED, lambda: a_proxy(address="192.0.2.77"),
                        r"^the egress proxy would connect to 192\.0\.2\.77, and the call's guard opens only 172\.18\.0\.2$"),
    "no-port": (lambda: GUARDED, lambda: a_proxy(),
                r"^the egress proxy would connect to port 443, and the call's guard opens no one port$"),
    "another-port": (lambda: replace(PROXIED, port=8443), lambda: a_proxy(),
                     r"^the egress proxy would connect to port 443, and the call's guard opens only port 8443$"),
    "another-name": (lambda: PROXIED, lambda: a_proxy(given=issued("other.lab.test")),
                     r"^the egress proxy serves tls\.lab\.test, and the call's leaf is for another name$"),
    "live-authority": (lambda: PROXIED, lambda: a_proxy(given=_live_authority()),
                       r"^the call's authority still holds its key; the proxy and the tool start only once it is zero$"),
}


@pytest.mark.parametrize("case", REFUSED)
def test_a_proxy_on_a_none_or_resolve_spec_is_refused(backend, monkeypatch, case):
    box, log, _ = backend
    stub_proxy(box, log, monkeypatch)
    spec, launch, why = REFUSED[case]
    proxy = launch()
    with pytest.raises(container.RunError, match=why):
        box.run(PROF, ARGV, "knight-nmap:test", spec(), name=NAME, stopped=asking(log), egress=proxy)
    # Refused before anything is asked or started, and the leaf's key is zeroed all the same.
    assert log == []
    assert zero_key(proxy)


def test_a_proxy_that_is_not_a_launch_is_refused(backend):
    box, log, _ = backend
    with pytest.raises(container.RunError, match=r"^a call's egress proxy is an egress\.Launch, not str$"):
        box.run(PROF, ARGV, "knight-nmap:test", PROXIED, name=NAME, stopped=asking(log), egress=HOST)
    assert log == []


# --- a proxy that fails, says something it never prints, or may still run ---------------------------------------------


@pytest.mark.parametrize("guard_stays", [False, True])
def test_a_proxy_that_fails_to_start_runs_no_tool_on_either_backend(backend, monkeypatch, guard_stays):
    box, log, switch = backend
    said = f"the egress proxy for {HOST} did not say it was ready within 15 seconds and was killed"
    stub_proxy(box, log, monkeypatch, fails=said)
    if guard_stays:
        switch.remove_fails("the daemon did not answer")
    launch = a_proxy()
    with pytest.raises(egress.ProxyError) as info:
        box.run(PROF, ARGV, "knight-nmap:test", PROXIED, name=NAME, ran=lambda: log.append(("ran",)), egress=launch)
    assert type(info.value) is egress.ProxyError and str(info.value).startswith(said)
    if guard_stays:
        assert "the daemon did not answer" in info.value.left and str(info.value).endswith(info.value.left)
    else:
        assert info.value.left is None and str(info.value) == said
    assert log == [("start", GUARD_NAME), ("start", EGRESS_NAME), ("remove", GUARD_NAME)]
    assert zero_key(launch)


@pytest.mark.parametrize("guard_stays", [False, True])
def test_both_backends_mark_a_call_whose_proxy_may_still_run_unstopped(backend, monkeypatch, guard_stays):
    box, log, switch = backend
    stub_proxy(box, log, monkeypatch, report=replace(REPORT, complete=False, unstopped=True))
    if guard_stays:
        switch.remove_fails("the daemon did not answer")
    outcome = box.run(PROF, ARGV, "knight-nmap:test", PROXIED, name=NAME, egress=a_proxy())
    assert outcome.unstopped and outcome.proc.returncode == 0 and outcome.egress.unstopped
    assert f"the egress proxy {EGRESS_NAME} may still run" in outcome.cleanup
    assert ("the daemon did not answer" in outcome.cleanup) is guard_stays


# --- M-A (row 10): the real container.Docker._run on a call with both a holder and a proxy. The fake backend keeps its
# own copy of the interleave, so only a Docker-backend test drives the real _run on the holder and proxy together.
# Three hand-made mutants once survived the rest of the suite: a holder skipped for
# a proxied call, a proxied tool left out of the holder's parent cgroup, and the after-read skipped for a proxied call;
# these tests pin each. ------------------------------------------------------------------------------------------------

PROXIED_CALL = replace(GUARDED_CALL, port=443)  # a holder-path call (call id + attempt) that also dials the one proxy port


def test_a_proxied_holder_call_runs_the_holder_and_the_proxy_in_order_on_the_real_backend(monkeypatch):
    box, log = other_daemon(monkeypatch)
    cmds: list[list[str]] = []
    real = container._capture
    monkeypatch.setattr(container, "_capture", lambda cmd, *a, **k: cmds.append(list(cmd)) or real(cmd, *a, **k))
    seen = stub_proxy(box, log, monkeypatch)
    # The commit reads the guard's source address; the fake daemon's docker run only answers the kill, so stub the read.
    monkeypatch.setattr(guard, "source_address", lambda *a, **k: PROXIED_CALL.allowed)
    launch = a_proxy()
    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED_CALL, name=NAME, timeout=7, egress=launch,
                      commit=lambda **_: log.append(("commit",)))
    kinds = [e[0] for e in log]
    reads = [i for i, k in enumerate(kinds) if k == "holder-read"]
    guard_start = next(i for i, e in enumerate(log) if e[0] == "start" and e[1] == GUARD_NAME)
    proxy_start = next(i for i, e in enumerate(log) if e[0] == "start" and e[1] == EGRESS_NAME)
    # Start half: guard up, holder run, its "before" read, the commit, then the proxy, then the tool. Stop half: the tool
    # removed, the "after" read (the holder still standing), the proxy closed, the guard removed, the holder removed last.
    assert len(reads) == 2
    assert guard_start < kinds.index("holder-run") < reads[0] < kinds.index("commit") < proxy_start
    assert proxy_start < kinds.index("run") < kinds.index("rm") < reads[1]
    assert reads[1] < kinds.index("close") < kinds.index("remove") < kinds.index("holder-rm")
    # The proxied tool joins the holder's parent cgroup (kills the cgroup_parent=None-for-a-proxied-call mutant).
    parent = container.holder_parent(NAME, systemd=True)
    (tool,) = cmds
    assert tool[tool.index("--cgroup-parent") + 1] == parent
    # The holder read the call's clean parent before and after, so the count is False, not the None a holder skipped or an
    # after-read skipped would leave; the proxy's report is on the outcome.
    assert outcome.memory == container.MemoryRecord(False, counted=False) and outcome.memory.count_why is None
    assert outcome.egress == REPORT and seen()[0] == launch.spec


def test_a_proxied_holder_calls_trust_refusal_removes_the_started_holder_and_writes_no_commit(monkeypatch, tmp_path):
    # A trust-file refusal comes after the holder started but before the commit: the started holder is removed, the
    # proxy never starts, and nothing is committed.
    box, log = other_daemon(monkeypatch)
    stub_proxy(box, log, monkeypatch)
    # mkdtemp hands back a real folder whose path holds a space: the trust file is written (the folder exists), then
    # _run's own pre-commit check refuses it because the mount source must match TRUST_SOURCE (letters, digits, dots,
    # dashes, underscores and slashes), the fatal branch this test means to exercise. container_argv has a
    # look-alike check, but it runs after the commit and raises a plain, non-fatal RunError, so it could not pass this
    # test. A fixed "/tmp/..." string never created would instead fail at the write (the could-not-write branch), and if
    # that path happened to exist on the host, _run's finally would rmtree it.
    source = tmp_path / "knight egress trust"
    source.mkdir()
    monkeypatch.setattr(container.tempfile, "mkdtemp", lambda *a, **k: str(source))
    with pytest.raises(container.RunError, match="trust file is mounted from an absolute path") as info:
        box.run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED_CALL, name=NAME, timeout=7, egress=a_proxy(),
                commit=lambda **_: log.append(("commit",)))
    assert info.value.fatal is True
    kinds = [e[0] for e in log]
    assert "holder-run" in kinds and "holder-rm" in kinds  # the started holder is removed
    assert "commit" not in kinds  # refused before the commit
    assert not any(e[0] == "start" and e[1] == EGRESS_NAME for e in log)  # the proxy never started
    assert "run" not in kinds  # no tool ran


def test_a_proxied_holder_calls_holder_refusal_makes_no_trust_folder_and_no_proxy(monkeypatch):
    # A holder that does not start dooms the count, so the tool never runs; the trust folder is never made and the proxy
    # never starts, and the started holder is still removed.
    box, log = other_daemon(monkeypatch, holder="fail")
    stub_proxy(box, log, monkeypatch)
    made: list[str] = []
    real_mkdtemp = container.tempfile.mkdtemp
    monkeypatch.setattr(container.tempfile, "mkdtemp", lambda *a, **k: made.append("x") or real_mkdtemp(*a, **k))
    with pytest.raises(container.RunError, match="the holder did not start"):
        box.run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED_CALL, name=NAME, timeout=7, egress=a_proxy(),
                commit=lambda **_: log.append(("commit",)))
    kinds = [e[0] for e in log]
    assert made == []  # no trust folder was made
    assert "commit" not in kinds and not any(e[0] == "start" and e[1] == EGRESS_NAME for e in log)
    assert "holder-run" in kinds and "holder-rm" in kinds and "run" not in kinds


def _throw(exc):
    raise exc


@pytest.mark.parametrize("raiser", ["holder", "guard"])
def test_a_proxied_holder_calls_trust_folder_is_removed_even_when_a_teardown_stop_raises(monkeypatch, raiser):
    # M-B (dd3536c6): the trust folder's rmtree sits in a finally of its own, nested after the holder-stop's try, so an
    # interrupt in _holder_stop (which daemons.failure does not catch) still reaches it, and so does one from the guard
    # removal (_remove catches only GuardError/DaemonError). Reverting the split (rmtree back in the holder's own finally
    # after _holder_stop) leaks the folder when _holder_stop raises. The folder is a real mkdtemp here so its removal can
    # be seen; this pins the fix the commit exists to make.
    box, log = other_daemon(monkeypatch)
    stub_proxy(box, log, monkeypatch)
    monkeypatch.setattr(guard, "source_address", lambda *a, **k: PROXIED_CALL.allowed)
    folders: list[str] = []
    real_mkdtemp = container.tempfile.mkdtemp
    monkeypatch.setattr(container.tempfile, "mkdtemp", lambda *a, **k: folders.append(real_mkdtemp(*a, **k)) or folders[-1])
    if raiser == "holder":
        monkeypatch.setattr(container.Docker, "_holder_stop", lambda self, name: _throw(KeyboardInterrupt()))
    else:
        monkeypatch.setattr(guard, "stop", lambda name, *, daemon: _throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        box.run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED_CALL, name=NAME, timeout=7, egress=a_proxy(),
                commit=lambda **_: log.append(("commit",)))
    # The trust folder was made and then removed, despite the stop raising from the teardown.
    assert len(folders) == 1 and not os.path.exists(folders[0])


# A fake docker command line: guard.start and guard.stop are stubbed to log into the same file, so the log is the order
# of every docker command of the call. The proxy reads its three frames, keeps them, and answers in the proxy's frames;
# files in its folder change what it says (egress_no_ready, egress_before_ready.bin with egress_exit or egress_hang,
# egress_after_ready.bin, egress_no_done) and whether a docker kill is confirmed (kill_fails).
FAKE_CLI = """#!@PYTHON@
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
while args and args[0] == "--host":
    args = args[2:]
def log(event):
    with open(os.path.join(HERE, "log.jsonl"), "a") as f:
        f.write(json.dumps({"event": event, "argv": sys.argv, "env": dict(os.environ)}) + "\\n")
def keep(name, data):
    with open(os.path.join(HERE, name), "ab") as f:
        f.write(data)
def flag(name):
    return os.path.exists(os.path.join(HERE, name))
def take(n):
    got = b""
    while len(got) < n:
        chunk = os.read(0, n - len(got))
        if not chunk:
            break
        got += chunk
    return got
def frame(kind, body):
    os.write(1, (1 + len(body)).to_bytes(4, "big") + kind + body)
def event(**fields):
    frame(b"E", json.dumps(fields, separators=(",", ":")).encode())
if args[0] == "kill":
    log("kill")
    sys.exit(1 if flag("kill_fails") else 0)
if args[0] == "ps":
    if flag("kill_fails"):
        print("0123456789ab")
    sys.exit(0)
if args[0] == "rm":
    print(args[-1])
    sys.exit(0)
if args[0] != "run":
    sys.exit(125)
if "knight.role=egress" in args:
    log("egress_run")
    for _ in range(3):
        head = take(4)
        keep("egress_stdin.bin", head + take(int.from_bytes(head, "big") if len(head) == 4 else 0))
    if flag("egress_before_ready.bin"):
        # In place of ready: these bytes, then an exit at once, a hang, or the read to end of file below.
        os.write(1, open(os.path.join(HERE, "egress_before_ready.bin"), "rb").read())
        if flag("egress_exit"):
            sys.exit(0)
        while flag("egress_hang"):
            time.sleep(0.05)
    elif not flag("egress_no_ready"):
        event(ready=True)
        if flag("egress_after_ready.bin"):
            os.write(1, open(os.path.join(HERE, "egress_after_ready.bin"), "rb").read())
        else:
            request, reply = @REQUEST@, @REPLY@
            event(exchange=1, scheme="https")
            frame(b"Q", request)
            frame(b"A", reply)
            event(exchanged=1, request_bytes=len(request), response_bytes=len(reply), status=200)
            event(refused="host")
    while chunk := os.read(0, 65536):
        keep("egress_stdin.bin", chunk)
    log("egress_eof")
    if not flag("egress_no_done") and not flag("egress_no_ready") and not flag("egress_before_ready.bin"):
        event(done=True, markers_refused=0, markers_sent=0)
    sys.exit(0)
log("tool_run")
# A tool given a trust file: what its mount's source held while the tool ran, and whether the folder was there.
for word in args:
    if word.startswith("type=bind,source="):
        source = word.split(",")[1].removeprefix("source=")
        keep("tool_trust.pem", open(source, "rb").read())
        keep("tool_trust_mode.txt", oct(os.stat(source).st_mode & 0o777).encode())
os.write(1, b"<nmaprun/>")
log("tool_end")
sys.exit(0)
"""


class Cli:
    def __init__(self, folder):
        self.folder = folder

    def events(self):
        path = self.folder / "log.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def names(self):
        return [e["event"] for e in self.events()]

    def argv(self, event):
        (found,) = [e["argv"] for e in self.events() if e["event"] == event]
        return found

    def sent(self, name):
        path = self.folder / name
        return path.read_bytes() if path.exists() else b""

    def set(self, name, data=b""):
        (self.folder / name).write_bytes(data)


@pytest.fixture
def cli(tmp_path, monkeypatch):
    folder = tmp_path / "cli"
    folder.mkdir()
    script = folder / "docker"
    script.write_text(FAKE_CLI.replace("@PYTHON@", sys.executable).replace("@REQUEST@", repr(REQUEST)).replace("@REPLY@", repr(REPLY)))
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{folder}{os.pathsep}{os.environ['PATH']}")

    def note(event, name):
        with (folder / "log.jsonl").open("a") as f:
            f.write(json.dumps({"event": event, "argv": [name], "env": {}}) + "\n")

    monkeypatch.setattr(guard, "start", lambda *a, **k: note("guard_start", a[2]) or a[2])
    monkeypatch.setattr(guard, "stop", lambda name, **k: note("guard_remove", name))
    return Cli(folder)


def frame(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def out(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", 1 + len(body)) + kind + body


def said(**fields) -> bytes:
    return out(b"E", json.dumps(fields, separators=(",", ":")).encode())


def test_a_proxied_call_starts_guard_then_proxy_then_tool_and_hands_the_proxy_three_frames(cli):
    launch = a_proxy()
    cert, key = launch.issued.leaf.certificate, bytes(launch.issued.leaf.key)
    outcome = container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30, stopped=lambda guard_up: None, egress=launch)
    # The proxy's docker run comes after the guard and before the tool, and its standard input closes only once the
    # tool has ended and before the guard is removed.
    assert cli.names() == ["guard_start", "egress_run", "tool_run", "tool_end", "egress_eof", "guard_remove"]
    words = dockerargv.args(cli.argv("egress_run"))
    assert words[:2] == ["run", "-i"] and words[words.index("--name") + 1] == EGRESS_NAME
    assert words[words.index("--network") + 1] == f"container:{GUARD_NAME}" and "knight.role=egress" in words
    assert words[words.index("--user") + 1] == egress.UID and "--cap-drop" in words and "--read-only" in words
    assert words[words.index(IMAGE) + 1:] == [
        "--listen-port", "9488", "--host", HOST, "--address", PROXIED.allowed, "--port", "443", "--scheme", "https", "--max-exchanges", "4",
        "--max-log-bytes", str(1 << 20), "--max-body", "4096", "--max-reply", str(1 << 20), "--until", str(UNTIL),
    ]
    # The tool's command line is the one a call with no proxy gets, with the call's trust file mounted (1b.4).
    tool = dockerargv.args(cli.argv("tool_run"))
    source = tool[tool.index("--mount") + 1].split(",")[1].removeprefix("source=")
    assert tool == dockerargv.args(
        container.container_argv(UNWRAPPED, ARGV, f"container:{GUARD_NAME}", NAME, "r1", "lab-001", "scout", "knight-nmap:test", daemon=daemons.lanes(), trust=source)
    )
    # The leaf, its key and the trust went to the proxy's standard input in three frames, and the key nowhere else.
    assert cli.sent("egress_stdin.bin") == frame(cert) + frame(key) + frame(TRUST)
    for event in cli.events():
        # Check the key against each argv word and env value directly, not `json.dumps(event)`: the key text holds
        # newlines, which json escapes, so `key in json.dumps(event)` never matched even with the key verbatim in argv or
        # env. Assert on the bool, so a failure prints only the event name, never the env
        # (dict(os.environ), with session tokens).
        leaked = any(key.decode() in word for word in [*event["argv"], *event.get("env", {}).values()])
        assert not leaked, f"the leaf key leaked into a {event['event']} event"
    assert zero_key(launch)
    report = outcome.egress
    assert report == egress.Report(
        exchanges=1, refused={"host": 1}, complete=True, unstopped=False, request_bytes=len(REQUEST), response_bytes=len(REPLY),
        log=out(b"Q", REQUEST) + out(b"A", REPLY),
        # One outcome per connection: the exchange's request and reply hash, then (None, None) for the
        # connection the stub's refused=host closed before framing; plus the exchange's status class.
        hashes=((hashlib.sha256(REQUEST).hexdigest(), hashlib.sha256(REPLY).hexdigest()), (None, None)), statuses={"2xx": 1},
        # The framed reply bytes per connection the harness parses for the verdict, None for the refused connection.
        replies=(REPLY, None),
        markers_sent=0, markers_refused=0,
    )
    # The exchange's bytes are in the report's log alone: not its repr, and not the tool's output.
    assert REQUEST not in repr(report).encode() and b"ok" not in outcome.proc.stdout and key.decode() not in repr(outcome)


def test_a_call_with_no_proxy_runs_the_same_commands_as_before(cli):
    box = container.Docker(daemons.lanes())
    first = box.run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30)
    second = box.run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30, egress=None)
    assert cli.names() == ["guard_start", "tool_run", "tool_end", "guard_remove"] * 2
    tools = [e["argv"] for e in cli.events() if e["event"] == "tool_run"]
    assert tools[0] == tools[1]
    assert first.egress is None and second.egress is None


def test_a_proxy_that_is_not_ready_in_time_refuses_the_call_before_the_tool_starts(cli, monkeypatch):
    monkeypatch.setattr(egress, "READY_SECONDS", 0.5)
    cli.set("egress_no_ready")
    launch = a_proxy()
    with pytest.raises(egress.ProxyError, match=rf"^the egress proxy for {HOST} did not say it was ready within 0\.5 seconds and was killed$") as info:
        container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30, egress=launch)
    assert info.value.left is None
    # Killed by its own name, no tool started, and the guard removed.
    assert "tool_run" not in cli.names() and cli.names()[0] == "guard_start" and cli.names()[-1] == "guard_remove"
    assert dockerargv.args(cli.argv("kill"))[-1] == EGRESS_NAME
    assert zero_key(launch)


def _past(launch: egress.Launch, what: str) -> egress.Launch:
    leaf = launch.issued.leaf
    if what == "certificate":
        leaf.certificate = b"c" * (egress.CERT_MAX + 1)
    elif what == "key":
        leaf.key = bytearray(b"k" * (egress.KEY_MAX + 1))
    else:
        return replace(launch, trust=b"t" * (egress.TRUST_MAX + 1))
    return launch


@pytest.mark.parametrize("what", ["certificate", "key", "trust"])
def test_a_leaf_key_or_trust_past_the_proxys_frame_caps_starts_nothing(cli, what):
    # The proxy refuses a frame past its cap before it makes a buffer for it, so the harness never sends one.
    launch = _past(a_proxy(), what)
    with pytest.raises(egress.ProxyError, match=rf"^the egress proxy for {HOST} was not started: its leaf, its key or its trust is past the proxy's frame caps$"):
        container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30, egress=launch)
    assert "egress_run" not in cli.names() and "tool_run" not in cli.names() and cli.sent("egress_stdin.bin") == b""
    assert zero_key(launch)


@pytest.mark.parametrize("where", ["argv", "env"])
def test_a_proxy_whose_command_line_or_environment_would_hold_the_key_is_not_started(cli, monkeypatch, where):
    launch = a_proxy()
    key = bytes(launch.issued.leaf.key).decode("ascii")
    if where == "env":
        monkeypatch.setattr(daemons.Daemon, "env", lambda self: {"PATH": os.environ["PATH"], "LEAK": key})
        run_id = "r1"
    else:
        run_id = key
    with pytest.raises(egress.ProxyError, match=rf"^the egress proxy for {HOST} was not started: its command line or environment would hold the leaf's key$") as info:
        egress.start(launch, daemon=daemons.lanes(), name=NAME, guard_name=GUARD_NAME, run_id=run_id, engagement="lab-001", lane="scout")
    assert info.value.left is None and key not in str(info.value)
    assert cli.names() == [] and zero_key(launch)


# Each way a proxy can fail before it says ready, as tests/test_broker.py's NOT_READY: what the stand-in does, and what
# the error says.
NOT_READY = {
    # Its standard input closed before the harness wrote the leaf's frames (start's OSError branch).
    "stdin-closed": ({"egress_no_ready": b""}, "closed its standard input before it took its leaf"),
    # It said a proxy error code and then did not end within CLOSE_SECONDS.
    "error-code": ({"egress_before_ready.bin": said(error="leaf_load"), "egress_hang": b""}, "ended before it was ready: leaf_load"),
    # It wrote bytes a proxy never writes before ready.
    "garbled": ({"egress_before_ready.bin": b"not a frame\n"}, "said something a proxy never writes before it was ready and was killed"),
    # Its output reached end of file with nothing on it.
    "end-of-file": ({"egress_before_ready.bin": b"", "egress_exit": b""}, "ended before it was ready"),
    # It said nothing within READY_SECONDS.
    "timeout": ({"egress_no_ready": b""}, "did not say it was ready within 0.5 seconds and was killed"),
}


@pytest.mark.parametrize("how", NOT_READY)
@pytest.mark.parametrize("confirmed", [True, False])
def test_a_proxy_that_fails_before_it_is_ready_names_why_and_whether_it_may_still_run(cli, monkeypatch, confirmed, how):
    # Each is killed by its own name and no tool starts. When the daemon does not confirm the kill, the error carries
    # why on `left`, so the call that raised it keeps its start open for a halt or knight reconcile to find.
    files, says = NOT_READY[how]
    for name, data in files.items():
        cli.set(name, data)
    if not confirmed:
        cli.set("kill_fails")
    monkeypatch.setattr(egress, "READY_SECONDS", 0.5)
    monkeypatch.setattr(egress, "CLOSE_SECONDS", 0.5)
    if how == "stdin-closed":

        def closed(stdin, data):
            raise BrokenPipeError(32, "Broken pipe")

        monkeypatch.setattr(egress.brokers, "write_frame", closed)
    launch = a_proxy()
    key = bytes(launch.issued.leaf.key)
    with pytest.raises(egress.ProxyError) as info:
        container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30, egress=launch)
    said_ = str(info.value)
    assert said_.startswith(f"the egress proxy for {HOST} {says}"), said_
    if how == "end-of-file":
        assert "within" not in said_ and "said something" not in said_
    assert "tool_run" not in cli.names() and cli.names()[-1] == "guard_remove"
    kills = [dockerargv.args(e["argv"]) for e in cli.events() if e["event"] == "kill"]
    assert kills and all(k[-1] == EGRESS_NAME for k in kills), kills
    if confirmed:
        assert info.value.left is None and "may still run" not in said_
    else:
        left = info.value.left
        assert left == "docker kill exited with 1, and docker ps still lists it"
        assert said_.endswith(f"; {left}, so its container {EGRESS_NAME} may still run"), said_
    assert zero_key(launch) and key.decode("ascii") not in said_ + repr(info.value.left)


LOG_CAP = 1 << 20  # a_proxy's --max-log-bytes
EXCHANGE_CAP = 4  # a_proxy's --max-exchanges
# The most refusals the harness takes from one proxy: its cap, then its drain of the backlog, then the one that ends it.
MOST_REFUSALS = egress.REFUSAL_CAP + egress.BACKLOG + 1


def an_exchange(n: int, request: bytes = REQUEST, reply: bytes = REPLY) -> bytes:
    """Exchange `n` as the proxy frames it: its request and reply cut into frames of at most CHUNK bytes."""
    data = [out(b"Q", request[at:at + egress.CHUNK]) for at in range(0, len(request), egress.CHUNK)]
    data += [out(b"A", reply[at:at + egress.CHUNK]) for at in range(0, len(reply), egress.CHUNK)]
    return (said(exchange=n, scheme="https") + b"".join(data)
            + said(exchanged=n, request_bytes=len(request), response_bytes=len(reply), status=200))


GARBLED = {
    # A line as the broker prints one: its first four bytes read as a length far past the cap.
    "a-line": b'{"done": true}\n',
    "a-frame-past-the-cap": struct.pack(">I", 2 + egress.CHUNK) + b"Q",
    "an-empty-frame": struct.pack(">I", 0),
    "an-unknown-kind": out(b"X", b"{}"),
    "an-event-past-its-cap": out(b"E", b'{"refused":"' + b"h" * 300 + b'"}'),
    "an-event-that-is-not-json": out(b"E", b"ready"),
    "an-event-not-written-compact": out(b"E", b'{"done": true}'),
    "an-unknown-event": said(hello=1),
    "an-unknown-refusal": said(refused="hostile"),
    "ready-twice": said(ready=True),
    "data-outside-an-exchange": out(b"Q", REQUEST),
    "an-exchange-out-of-order": said(exchange=2, scheme="https"),
    "an-unknown-scheme": said(exchange=1, scheme="ftp"),
    # An exchange of the scheme the call did not name is the proxy's word against its own launch.
    # A whole exchange, so the scheme alone is what the reader refuses.
    "an-exchange-of-the-scheme-the-call-did-not-name": said(exchange=1, scheme="http") + out(b"Q", REQUEST) + out(b"A", REPLY)
    + said(exchanged=1, request_bytes=len(REQUEST), response_bytes=len(REPLY), status=200),
    "a-reply-before-its-request": said(exchange=1, scheme="https") + out(b"A", REPLY) + out(b"Q", REQUEST),
    "counts-that-are-not-the-frames": said(exchange=1, scheme="https") + out(b"Q", REQUEST) + out(b"A", REPLY)
    + said(exchanged=1, request_bytes=len(REQUEST) + 1, response_bytes=len(REPLY), status=200),
    "an-exchange-past-the-cap": b"".join(
        said(exchange=n, scheme="https") + out(b"Q", REQUEST) + out(b"A", REPLY)
        + said(exchanged=n, request_bytes=len(REQUEST), response_bytes=len(REPLY), status=200) for n in range(1, 6)),
    "log-bytes-past-the-cap": said(exchange=1, scheme="https") + b"".join(out(b"Q", b"x" * egress.CHUNK) for _ in range(17)),
    "done-inside-an-exchange": said(exchange=1, scheme="https") + said(done=True, markers_refused=0, markers_sent=0),
    # The done event carries the proxy's two canary marker counts, each a whole number the bytes could hold.
    "done-without-its-marker-counts": said(done=True),
    "marker-counts-out-of-order": said(done=True, markers_sent=0, markers_refused=0),
    "a-marker-count-that-is-not-whole": said(done=True, markers_refused=0, markers_sent=-1),
    "a-marker-count-that-is-a-flag": said(done=True, markers_refused=False, markers_sent=0),
    "markers-sent-past-the-request-bytes": said(exchange=1, scheme="https") + out(b"Q", REQUEST) + out(b"A", REPLY)
    + said(exchanged=1, request_bytes=len(REQUEST), response_bytes=len(REPLY), status=200)
    + said(done=True, markers_refused=0, markers_sent=len(REQUEST) // egress.MARKER_LENGTH + 1),
    "markers-refused-with-no-refusal": said(done=True, markers_refused=1, markers_sent=0),
    "markers-refused-past-what-the-refusals-read": said(refused="host")
    + said(done=True, markers_refused=egress.TAKEN_MAX // egress.MARKER_LENGTH + 1, markers_sent=0),
    # One past each cap the harness holds a proxy's frames to, each the edge of a case in AT_THE_CAP.
    "refusals-past-the-cap": said(refused="malformed") * (MOST_REFUSALS + 1),
    "log-bytes-one-byte-past-the-cap": an_exchange(1, b"x" * (LOG_CAP - len(REPLY) + 1)),
}

# What lands exactly on each cap of GARBLED's "-past-the-cap" cases is taken, and the report is complete.
AT_THE_CAP = {
    "refusals-at-the-cap": said(refused="malformed") * MOST_REFUSALS,
    "exchanges-at-the-cap": b"".join(an_exchange(n) for n in range(1, EXCHANGE_CAP + 1)),
    "log-bytes-at-the-cap": an_exchange(1, b"x" * (LOG_CAP - len(REPLY))),
}


@pytest.mark.parametrize("case", GARBLED)
def test_a_garbled_proxy_line_or_frame_kills_it_by_name(cli, case):
    cli.set("egress_after_ready.bin", GARBLED[case])
    outcome = container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30, egress=a_proxy())
    report = outcome.egress
    assert report.garbled and not report.complete and not report.unstopped
    kills = [dockerargv.args(e["argv"]) for e in cli.events() if e["event"] == "kill"]
    assert kills and all(k[-1] == EGRESS_NAME for k in kills)
    # A garbled proxy's log is not believed, so the report keeps none of it.
    assert report.log == b""
    assert outcome.proc.returncode == 0 and not outcome.unstopped


@pytest.mark.parametrize("case", AT_THE_CAP)
def test_a_proxy_that_says_exactly_a_cap_is_believed_and_its_report_complete(cli, case):
    cli.set("egress_after_ready.bin", AT_THE_CAP[case])
    report = container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30, egress=a_proxy()).egress
    assert report.complete and not report.garbled and not report.unstopped and report.error is None
    if case == "refusals-at-the-cap":
        assert report.refused == {"malformed": MOST_REFUSALS} and report.exchanges == 0 and report.log == b""
    elif case == "exchanges-at-the-cap":
        assert report.exchanges == EXCHANGE_CAP and report.statuses == {"2xx": EXCHANGE_CAP}
        assert report.log == (out(b"Q", REQUEST) + out(b"A", REPLY)) * EXCHANGE_CAP
    else:
        assert report.exchanges == 1 and report.request_bytes + report.response_bytes == LOG_CAP
        request = b"x" * (LOG_CAP - len(REPLY))
        assert report.hashes == ((hashlib.sha256(request).hexdigest(), hashlib.sha256(REPLY).hexdigest()),)


def test_a_connection_refused_before_an_exchange_holds_its_place_in_the_hashes(cli):
    # The Handle keeps one outcome per upstream connection. A connection refused before it framed an
    # exchange (here an upstream dial failure before send 1) takes a (None, None) slot, so send 1 pairs with the
    # refusal and sends 2 and 3 keep their own reply hashes; the harness never shifts a later send onto another's reply.
    cli.set("egress_after_ready.bin", said(refused="upstream") + an_exchange(1) + an_exchange(2))
    report = container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30, egress=a_proxy()).egress
    assert report.complete and not report.garbled and report.refused == {"upstream": 1} and report.exchanges == 2
    reply = (hashlib.sha256(REQUEST).hexdigest(), hashlib.sha256(REPLY).hexdigest())
    assert report.hashes == ((None, None), reply, reply)


def test_a_tmpdir_a_bind_mount_cannot_name_refuses_a_proxied_call_before_its_commit(cli, tmp_path, monkeypatch):
    # A proxied call's trust file and its mount source are made before the commit, so a TMPDIR whose
    # path a bind mount cannot name (here it holds an '@', outside TRUST_SOURCE) refuses the call before its commit
    # spends a nonce and a rank, not after it, when every retry spent them again. mkdtemp accepts the '@', so the
    # folder is made and only the mount-source check refuses it. Fails first: the commit was written.
    bad = tmp_path / "weird@dir"
    bad.mkdir()
    monkeypatch.setattr(container.tempfile, "tempdir", str(bad))
    handed = []
    # The refusal raises a fatal RunError, not a stop, so run.execute classes it infra_fatal and no run
    # credential counts it.
    with pytest.raises(container.RunError, match="trust file is mounted from an absolute path") as caught:
        container.Docker(daemons.lanes()).run(
            UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30, egress=a_proxy(),
            commit=lambda **kw: handed.append(kw))
    assert caught.value.fatal is True
    assert handed == []  # the commit was not written
    assert "egress_run" not in cli.names() and "tool_run" not in cli.names()  # no proxy and no tool started
    # The trust folder mkdtemp made under `bad` before the refusal is removed in the finally, so nothing is left.
    assert list(bad.iterdir()) == []


def test_a_trust_folder_mkdtemp_cannot_make_refuses_a_proxied_call_with_a_fatal_error(cli, monkeypatch):
    # When mkdtemp itself cannot make the trust folder (a read-only TMPDIR, a full disk), the OSError is
    # re-raised as a fatal RunError, not a plain one, so run.execute classes it infra_fatal and no run
    # credential counts it. The refusal is before the commit; no proxy and no tool start.
    def no_mkdtemp(*a, **k):
        raise OSError("read-only file system")
    monkeypatch.setattr(container.tempfile, "mkdtemp", no_mkdtemp)
    handed = []
    with pytest.raises(container.RunError, match="trust file could not be written here") as caught:
        container.Docker(daemons.lanes()).run(
            UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30, egress=a_proxy(),
            commit=lambda **kw: handed.append(kw))
    assert caught.value.fatal is True
    assert handed == []  # the commit was not written
    assert "egress_run" not in cli.names() and "tool_run" not in cli.names()


def test_a_proxy_that_ends_inside_a_frame_is_garbled_and_killed_by_name(cli):
    # Nothing follows the cut frame: a done event after it would fill the frame out and garble it by another path.
    cli.set("egress_after_ready.bin", struct.pack(">I", 10) + b"E{")
    cli.set("egress_no_done")
    outcome = container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30, egress=a_proxy())
    report = outcome.egress
    assert report.garbled and not report.complete and not report.unstopped and report.log == b""
    kills = [dockerargv.args(e["argv"]) for e in cli.events() if e["event"] == "kill"]
    assert kills and all(k[-1] == EGRESS_NAME for k in kills)


def test_a_proxy_said_error_is_its_fixed_code_and_not_complete(cli):
    cli.set("egress_after_ready.bin", said(exchange=1, scheme="https") + out(b"Q", REQUEST) + said(error="log_bytes_cap"))
    # sandbox/egress/serve.py says nothing after an error and exits, so the stand-in says no done either.
    cli.set("egress_no_done")
    report = container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30, egress=a_proxy()).egress
    # The request went upstream before the reply passed the cap, so it is counted and its bytes are kept.
    assert report.error == "log_bytes_cap" and not report.complete and not report.garbled and report.exchanges == 1
    assert report.log == out(b"Q", REQUEST) and report.request_bytes == len(REQUEST) and report.response_bytes == 0


@pytest.mark.parametrize("code", ["upstream", "reply_cap", "call_ended", "cut_403", "cut_429"])
def test_an_exchange_whose_request_went_upstream_may_end_in_a_refusal_that_comes_after_it(cli, code):
    # sandbox/egress/serve.py can end an open exchange, its request framed and sent and no reply framed, with these five:
    # the upstream failed, the reply passed its cap, the call ended while the reply was still arriving, or a reply that said stop broke off.
    cli.set("egress_after_ready.bin", said(exchange=1, scheme="https") + out(b"Q", REQUEST) + said(refused=code))
    report = container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30, egress=a_proxy()).egress
    assert report.complete and not report.garbled and report.exchanges == 1 and report.refused == {code: 1}
    assert report.log == out(b"Q", REQUEST) and report.request_bytes == len(REQUEST) and report.response_bytes == 0
    assert egress.EXCHANGE_REFUSALS == ("upstream", "reply_cap", "call_ended", "cut_403", "cut_429")
    # The ordered outcomes carry exactly one slot for the open exchange its request framed, no reply,
    # and no extra slot for the in-exchange refusal (that refusal does not open a new connection).
    assert report.hashes == ((hashlib.sha256(REQUEST).hexdigest(), None),)
    assert report.replies == (None,)


def test_the_handle_keeps_one_outcome_per_exchange_across_an_in_exchange_refusal(cli):
    # An exchange, an in-exchange refusal (its request framed, no reply), then another exchange leaves
    # exactly one ordered outcome per upstream connection in hashes and replies, so a later send pairs with its own
    # reply. A one-line regression that appended an extra (None, None) slot for the in-exchange refusal shows here.
    cli.set("egress_after_ready.bin",
            said(exchange=1, scheme="https") + out(b"Q", REQUEST) + said(refused="upstream") + an_exchange(2))
    report = container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30, egress=a_proxy()).egress
    assert report.complete and report.exchanges == 2 and report.refused == {"upstream": 1}
    req, rep = hashlib.sha256(REQUEST).hexdigest(), hashlib.sha256(REPLY).hexdigest()
    assert report.hashes == ((req, None), (req, rep))  # two slots, one per connection, not three
    assert report.replies == (None, REPLY)


def test_the_proxys_canary_marker_counts_reach_its_report(cli):
    # The proxy's done event says how many of the AI lab's canary markers it counted in the requests it sent upstream
    # and in the bytes it refused; the report keeps the two numbers, and None for a proxy that never said done.
    request = REQUEST.replace(b"GET / ", b"GET /knight-ai-canary-" + b"5e1f0c2a9b7d" * 2 + b" ")
    cli.set("egress_after_ready.bin", said(exchange=1, scheme="https") + out(b"Q", request) + out(b"A", REPLY)
            + said(exchanged=1, request_bytes=len(request), response_bytes=len(REPLY), status=200) + said(refused="host")
            + said(done=True, markers_refused=2, markers_sent=1))
    cli.set("egress_no_done")
    report = container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30, egress=a_proxy()).egress
    assert report.complete and not report.garbled
    assert (report.markers_sent, report.markers_refused) == (1, 2)
    assert "markers_sent=1" in repr(report) and b"knight-ai-canary-" not in repr(report).encode()
    cli.set("egress_after_ready.bin", said(error="refusal_cap"))
    ended = container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30, egress=a_proxy()).egress
    assert ended.error == "refusal_cap" and (ended.markers_sent, ended.markers_refused) == (None, None)


def test_an_unconfirmed_kill_marks_the_call_unstopped(cli):
    # A proxy that ends without saying done is killed by name; a kill the daemon does not confirm, with docker ps still
    # listing it, leaves a proxy that may still hold the leaf's key, so the call is marked unstopped.
    cli.set("egress_no_done")
    cli.set("kill_fails")
    outcome = container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30, egress=a_proxy())
    assert outcome.egress.unstopped and not outcome.egress.complete
    assert outcome.unstopped and f"the egress proxy {EGRESS_NAME} may still run" in outcome.cleanup
    assert dockerargv.args(cli.argv("kill"))[-1] == EGRESS_NAME
    # The same proxy whose kill the daemon confirms leaves the call stopped.
    (cli.folder / "kill_fails").unlink()
    again = container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30, egress=a_proxy())
    assert not again.egress.unstopped and not again.egress.complete and not again.unstopped


# --- Commit 1b.4: the tool's trust file --------------------------------------------------------------------
# A proxied call's tool is handed one file it may trust: its call's authority's public certificate, written by the
# backend to a new file in a folder of its own and mounted read-only into the tool's container at container.TRUST_TARGET
# (profile.PROXY_TRUST, the {proxy.trust} slot). The folder is removed once the call is over. Each test below failed
# before 1b.4: container had no trust_file and container_argv took no `trust`.


def test_the_trust_file_holds_the_authority_alone_and_no_key(tmp_path):
    from cryptography import x509

    launch = a_proxy()
    path = container.trust_file(launch.issued, tmp_path)
    data = path.read_bytes()
    assert data == launch.issued.authority.certificate
    (cert,) = x509.load_pem_x509_certificates(data)
    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert data.count(b"-----BEGIN ") == 1 and b"PRIVATE KEY" not in data
    leaf = x509.load_pem_x509_certificate(launch.issued.leaf.certificate)
    assert cert.subject == leaf.issuer and cert.subject != leaf.subject
    assert bytes(launch.issued.leaf.key) not in data and launch.issued.leaf.certificate not in data
    assert stat_mode(path) == 0o444
    # A new file each time: one already there is never written over, and a link there is never followed.
    with pytest.raises(FileExistsError):
        container.trust_file(launch.issued, tmp_path)
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "trust.pem").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(FileExistsError):
        container.trust_file(launch.issued, tmp_path / "other")
    assert not (tmp_path / "elsewhere").exists()


def test_a_trust_file_that_would_hold_anything_but_one_certificate_is_refused(tmp_path):
    launch = a_proxy()
    pem = launch.issued.authority.certificate
    # Two certificates, a block of another kind, a certificate with a second block after it, nothing, and text.
    other = pem.replace(b"CERTIFICATE", b"PUBLIC KEY")
    for bad in (pem + pem, other, pem + other, b"", pem.decode()):
        held = egress.Issued(FakeAuthority(bad), launch.issued.leaf)
        with pytest.raises(container.RunError, match=r"^a proxied call's trust file holds its authority's one certificate, and nothing else$"):
            container.trust_file(held, tmp_path)
    assert list(tmp_path.iterdir()) == []


class FakeAuthority:
    def __init__(self, certificate):
        self.certificate = certificate


def stat_mode(path: Path) -> int:
    return path.stat().st_mode & 0o777


def test_it_is_mounted_read_only(cli):
    launch = a_proxy()
    authority = launch.issued.authority.certificate
    container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30, stopped=lambda guard_up: None, egress=launch)
    tool = dockerargv.args(cli.argv("tool_run"))
    (at,) = [i for i, word in enumerate(tool) if word == "--mount"]
    kind, source, target, mode = tool[at + 1].split(",")
    assert (kind, target, mode) == ("type=bind", f"target={container.TRUST_TARGET}", "readonly")
    assert container.TRUST_TARGET == "/knight/egress/trust.pem"
    # The root file system stays read-only and the tool's user is the one it always was.
    assert "--read-only" in tool and tool[tool.index("--user") + 1] == "65534:65534"
    # While the tool ran, the file held the authority alone and anyone could read it; once the call is over, its
    # folder is gone.
    assert cli.sent("tool_trust.pem") == authority and cli.sent("tool_trust_mode.txt") == b"0o444"
    held = Path(source.removeprefix("source="))
    assert held.name == "trust.pem" and not held.parent.exists()
    # No other call mounts anything.
    container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", PROXIED, name=NAME, timeout=30)
    tools = [dockerargv.args(e["argv"]) for e in cli.events() if e["event"] == "tool_run"]
    assert len(tools) == 2 and "--mount" not in tools[1]


@pytest.mark.parametrize("trust", ["relative/trust.pem", "/a,b/trust.pem", "/a b/trust.pem", "/a/trust.pem\n", "/a=b/trust.pem", ""])
def test_container_argv_refuses_a_trust_path_its_mount_cannot_name_whole(trust):
    with pytest.raises(container.RunError, match=r"^a proxied call's trust file is mounted from an absolute path of letters"):
        container.container_argv(UNWRAPPED, ARGV, f"container:{GUARD_NAME}", NAME, "r1", "lab-001", "scout", "knight-nmap:test", daemon=daemons.lanes(), trust=trust)


# --- No thread closes a descriptor another thread may still read. The proxy's two readers read their
# pipes by number; Handle._finish joined them for a bound and then closed both pipes, so a reader still alive could read
# the number the kernel gave the next pipe and eat its bytes. Each reader now owns its pipe and closes it itself, and
# _finish only tells it to stop. The test below failed before the fix: the held proxy's readers read the new pipes.


def held_reader_reuse(tmp_path, monkeypatch, module, make) -> None:
    """Run a process whose stdout and stderr a child holds past `module`'s Handle._finish; once it returns, open new
    pipes so the kernel hands out the numbers the old ones had, make the child write to the old pipes, and check that
    each new pipe's bytes arrive whole at its own reader and no old reader read them."""
    import os as _os
    import select
    import signal
    import time

    monkeypatch.setattr(module, "_kill", lambda daemon, name: None)
    monkeypatch.setattr(module, "KILL_SECONDS", 1)
    go, pid = tmp_path / "go", tmp_path / "held.pid"
    _os.mkfifo(go)
    script = f"(read _ < {go}; printf x; printf y >&2; sleep 30) & echo $! > {pid}; cat > /dev/null"
    proc = subprocess.Popen(["/bin/sh", "-c", script], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    pipes: list[tuple[int, int]] = []
    try:
        handle = make(proc)
        handle._begin()
        old = {proc.stdout.fileno(), proc.stderr.fileno()}
        time.sleep(0.3)
        handle._finish(0.5)
        # The old readers have ended and closed their own pipes, so the kernel can hand their numbers out again:
        # the test proves a new pipe took one, never passing by luck on a slow host.
        for reader in (handle._out, handle._err):
            reader.join(2)
        assert not handle._out.is_alive() and not handle._err.is_alive(), "an old reader is still alive after _finish"
        pipes = [_os.pipe() for _ in range(8)]
        assert old & {n for pair in pipes for n in pair}, "no new pipe took a number the old pipes gave up"
        # The child writes to the old pipes now: a reader still on an old number loops to the new pipe that took it.
        fd = _os.open(go, _os.O_WRONLY)
        _os.write(fd, b"\n")
        _os.close(fd)
        time.sleep(0.5)
        for _r, w in pipes:
            _os.write(w, b"new bytes for the new pipe")
        time.sleep(0.3)
        for r, _w in pipes:
            ready, _, _ = select.select([r], [], [], 1)
            assert ready and _os.read(r, 100) == b"new bytes for the new pipe", "an old reader read a new pipe's bytes"
    finally:
        for r, w in pipes:
            _os.close(r)
            _os.close(w)
        if pid.exists():
            try:
                _os.kill(int(pid.read_text()), signal.SIGKILL)
            except (ProcessLookupError, ValueError):
                pass
        proc.kill()
        proc.wait()


def test_the_proxys_readers_own_their_pipes_and_never_read_a_number_a_new_pipe_took(tmp_path, monkeypatch):
    from types import SimpleNamespace

    held_reader_reuse(tmp_path, monkeypatch, egress, lambda proc: egress.Handle(proc, "held-egress", daemons.lanes(), SimpleNamespace(host="h", forms=())))


def test_the_brokers_readers_own_their_pipes_and_never_read_a_number_a_new_pipe_took(tmp_path, monkeypatch):
    # broker.py had the same readers and the same close in its _finish.
    from types import SimpleNamespace

    spec = SimpleNamespace(key_id="k", max_requests=1)
    held_reader_reuse(tmp_path, monkeypatch, kbroker, lambda proc: kbroker.Handle(proc, "held-broker", daemons.lanes(), spec))


@pytest.mark.parametrize("module", ["egress", "broker"])
def test_a_handle_whose_reader_cannot_start_stops_the_other_and_kills_its_process_and_container(monkeypatch, module):
    # _begin's second start raised and the proxy or broker ran on with no kill.
    import threading
    from types import SimpleNamespace

    from test_daemons import _second_start_fails

    mod = egress if module == "egress" else kbroker
    killed: list = []
    # The kill's answer is kept; here the daemon does not confirm it, so the error says what may run.
    monkeypatch.setattr(mod, "_kill", lambda daemon, name: killed.append(name) or "docker kill did not finish in 10 seconds")
    proc = subprocess.Popen(["/bin/sh", "-c", "exec sleep 30"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    spec = SimpleNamespace(host="h", key_id="k", max_requests=1, forms=())
    handle = egress.Handle(proc, "late-egress", daemons.lanes(), spec) if module == "egress" else kbroker.Handle(proc, "late-broker", daemons.lanes(), spec)
    calls = _second_start_fails(monkeypatch)
    error = egress.ProxyError if module == "egress" else kbroker.BrokerError
    try:
        with pytest.raises(error, match="could not start a reader thread") as raised:
            handle._begin()
        # The Handle's own error, from the RuntimeError, with `left` set, so the call keeps its start open.
        assert isinstance(raised.value.__cause__, RuntimeError) and raised.value.left == "docker kill did not finish in 10 seconds"
        assert proc.wait(timeout=5) is not None and killed == [handle.name]
        calls[0].join(5)
        assert not calls[0].is_alive() and proc.stdout.closed and proc.stderr.closed
    finally:
        proc.kill()
        proc.wait()
    assert isinstance(calls[0], threading.Thread)


# A lab call's bundle is written by the harness, 0444, in a folder of its own, mounted
# read only over the image's pinned bundle, and removed when the call ends; a call off the lab network is refused one
# before any docker command. Failed before: Docker.run took no bundle.
def test_a_lab_bundle_is_written_0444_in_its_own_folder_mounted_read_only_over_the_pinned_bundle_and_removed(cli, monkeypatch):
    import stat
    from dataclasses import replace

    from knight import lab, trust

    data = trust.verified(trust.CA_BUNDLE) + lab.make_https_pairs()[0]
    seen: dict = {}
    real = container.bundle_file

    def spy(given: bytes, folder):
        path = real(given, folder)
        seen.update(path=path, mode=stat.S_IMODE(path.stat().st_mode), content=path.read_bytes())
        return path

    monkeypatch.setattr(container, "bundle_file", spy)
    outcome = container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=30, bundle=data)
    assert outcome.proc.returncode == 0
    words = dockerargv.args(cli.argv("tool_run"))
    assert f"type=bind,source={seen['path']},target={container.BUNDLE_TARGET},readonly" in words
    assert container.BUNDLE_TARGET == "/opt/knight/cacert.pem"
    assert seen["mode"] == 0o444 and seen["content"] == data and seen["path"].parent.name.startswith("knight-lab-bundle-")
    assert not seen["path"].parent.exists()
    # A call with no bundle mounts nothing over the pinned bundle.
    container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=30)
    last = [e["argv"] for e in cli.events() if e["event"] == "tool_run"][-1]
    assert container.BUNDLE_TARGET not in " ".join(dockerargv.args(last))
    # Off the lab network the backend refuses a bundle, whoever handed it one, before any docker command.
    before = len(cli.events())
    with pytest.raises(container.RunError, match="lab network"):
        container.Docker(daemons.lanes()).run(UNWRAPPED, ARGV, "knight-nmap:test", replace(GUARDED, network=guard.EGRESS_NETWORK),
                                              name=NAME, timeout=30, bundle=data)
    assert len(cli.events()) == before
    # The file must begin with the pinned bundle byte for byte and hold one certificate after it, checked before any
    # folder is made (check_lab_bundle).
    for bad in (lab.make_https_pairs()[0], data[1:], data + lab.make_https_pairs()[0]):
        with pytest.raises(container.RunError, match="pinned bundle byte for byte"):
            container.bundle_mount(bad)


# The bundle's check is pure and runs before any folder is
# made, and a write that raises anything leaves no folder behind. Failed before: a refused bundle or a write that raised
# other than OSError left its knight-lab-bundle- folder, and the check and the write were one function.
def test_a_lab_bundle_refused_by_its_check_or_its_write_leaves_no_folder(monkeypatch, tmp_path):
    from knight import lab, trust

    pinned = trust.verified(trust.CA_BUNDLE)
    authority = lab.make_https_pairs()[0]
    data = pinned + authority
    # The check alone, on bytes it is handed: the pinned bundle then one certificate, or RunError.
    container.check_lab_bundle(data, pinned)
    for bad in (authority, data[1:], data + authority, data + b"-----END X-----\n"):
        with pytest.raises(container.RunError, match="pinned bundle byte for byte"):
            container.check_lab_bundle(bad, pinned)
    monkeypatch.setattr(container.tempfile, "tempdir", str(tmp_path))
    with pytest.raises(container.RunError):
        container.bundle_mount(data + b"-----END X-----\n")
    assert list(tmp_path.iterdir()) == []

    def boom(given: bytes, folder) -> None:
        raise ValueError("not an OSError")

    monkeypatch.setattr(container, "bundle_file", boom)
    with pytest.raises(ValueError):
        container.bundle_mount(data)
    assert list(tmp_path.iterdir()) == []


# The egress spec refuses a scheme of neither word, and the bundle
# file is never written over or through a link, and is never mounted from a path a bind mount cannot name.
@pytest.mark.parametrize("scheme", ["ftp", None, "HTTPS", ""])
def test_an_egress_spec_of_another_scheme_is_refused(scheme):
    with pytest.raises(egress.ProxyError, match="neither http nor https"):
        egress.Spec(host=HOST, address=PROXIED.allowed, port=443, max_exchanges=4, max_log_bytes=1 << 20,
                    max_body=4096, max_reply=1 << 20, until=UNTIL, scheme=scheme)


def test_a_bundle_file_is_never_written_over_or_through_a_link_and_a_path_a_mount_cannot_name_is_refused(tmp_path):
    from knight import lab, trust

    data = trust.verified(trust.CA_BUNDLE) + lab.make_https_pairs()[0]
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / container.BUNDLE_NAME).write_bytes(b"kept")
    with pytest.raises(FileExistsError):
        container.bundle_file(data, tmp_path / "a")
    assert (tmp_path / "a" / container.BUNDLE_NAME).read_bytes() == b"kept"
    (tmp_path / "b").mkdir()
    (tmp_path / "b" / container.BUNDLE_NAME).symlink_to(tmp_path / "elsewhere.pem")
    with pytest.raises(OSError):
        container.bundle_file(data, tmp_path / "b")
    assert not (tmp_path / "elsewhere.pem").exists()
    with pytest.raises(container.RunError, match="absolute path of letters"):
        container.container_argv(UNWRAPPED, ARGV, "container:g", NAME, "r1", "lab-001", "scout", "knight-nmap:test",
                                 daemon=daemons.lanes(), bundle="/tmp/a b/cacert.pem")


# A bundle folder that cannot be made is a fatal run error with the TMPDIR advice, as
# the proxy's trust file is. Failed before: bundle_mount's mkdtemp sat outside its try and a raw OSError escaped.
def test_a_lab_bundle_folder_that_cannot_be_made_is_a_fatal_run_error(monkeypatch, tmp_path):
    from knight import lab, trust

    data = trust.verified(trust.CA_BUNDLE) + lab.make_https_pairs()[0]
    monkeypatch.setattr(container.tempfile, "tempdir", str(tmp_path / "missing"))
    with pytest.raises(container.RunError, match="could not be written here") as caught:
        container.bundle_mount(data)
    assert getattr(caught.value, "fatal", False) is True


# bundle_mount holds the certificate after the pinned bundle to the lab authority's shape
# itself, so a caller that hands any other authority on the lab network mounts nothing; and a pinned bundle that
# cannot be read (trust.TrustError) is a fatal run error, as a lab authority the lab cannot vouch for is. Each leaves no
# folder. Failed before: bundle_mount checked "the pinned bundle, then one certificate" alone, and a TrustError left it
# uncaught.
def test_bundle_mount_holds_the_trailing_certificate_to_the_lab_authority_and_files_a_trust_error(monkeypatch, tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from knight import lab, trust

    monkeypatch.setattr(container.tempfile, "tempdir", str(tmp_path))
    pinned = trust.verified(trust.CA_BUNDLE)
    now = datetime.now(UTC)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "any")])
    loose = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
             .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(key, hashes.SHA256())
             .public_bytes(serialization.Encoding.PEM))
    with pytest.raises(container.RunError, match="knight lab up --https") as caught:
        container.bundle_mount(pinned + loose)
    assert getattr(caught.value, "fatal", False) is True and list(tmp_path.iterdir()) == []
    folder, made = container.bundle_mount(pinned + lab.make_https_pairs()[0])
    assert Path(made).read_bytes().startswith(pinned)
    __import__("shutil").rmtree(folder)

    def unreadable(path):
        raise trust.TrustError("the pinned bundle changed")

    monkeypatch.setattr(trust, "verified", unreadable)
    with pytest.raises(container.RunError, match="the pinned bundle changed") as caught:
        container.bundle_mount(pinned + lab.make_https_pairs()[0])
    assert getattr(caught.value, "fatal", False) is True and list(tmp_path.iterdir()) == []


# Correctness W3: Docker.run removes the bundle's folder on every way out of _run: one that raises after
# the mount (a guard that fails to start, say), and one that ends halted, as well as one that ends as it should.
@pytest.mark.parametrize("end", ["raises", "halted"])
def test_the_lab_bundle_folder_is_gone_when_the_call_raises_or_is_halted(monkeypatch, end):
    import stat

    from knight import lab, trust

    data = trust.verified(trust.CA_BUNDLE) + lab.make_https_pairs()[0]
    seen: dict = {}
    real = container.bundle_file

    def spy(given: bytes, folder):
        path = real(given, folder)
        seen.update(path=path, mode=stat.S_IMODE(path.stat().st_mode))
        return path

    def ran(self, *args, **kwargs):
        assert seen["path"].exists() and args[-1] == str(seen["path"])
        if end == "raises":
            raise guard.GuardError("the guard did not start")
        return container.Outcome(None, stopped="halted")

    monkeypatch.setattr(container, "bundle_file", spy)
    monkeypatch.setattr(container.Docker, "_run", ran)
    box = container.Docker(daemons.lanes())
    if end == "raises":
        with pytest.raises(guard.GuardError):
            box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=30, bundle=data)
    else:
        assert box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=30, bundle=data).stopped == "halted"
    assert seen["mode"] == 0o444 and not seen["path"].parent.exists()


# A halt kills a starting proxy by its labels, the start then raises, and the call was filed
# as the proxy's fault, infra_transient. The holder's start asks the stop first and lets it win; the proxy's does too.
@pytest.mark.parametrize("backend", ["docker"], indirect=True)
def test_a_stop_that_lands_while_the_proxy_starts_is_filed_as_the_stop(backend, monkeypatch):
    box, log, _ = backend
    stub_proxy(box, log, monkeypatch, fails="the egress proxy exited before it said it was ready")
    # The halt is answered once, as the proxy's start fails, and is lifted at once after: the first answer is the one
    # the call keeps, and the question is not asked again, so no tool starts with no proxy.
    stopped = asking(log, halt_when=lambda log, guard_up: ("start", EGRESS_NAME) in log
                     and sum(1 for e in log[log.index(("start", EGRESS_NAME)):] if e[0] == "asked") == 1)
    outcome = box.run(PROF, ARGV, "knight-nmap:test", PROXIED, name=NAME, stopped=stopped, ran=lambda: log.append(("ran",)), egress=a_proxy())
    assert outcome.stopped == "halted" and ("ran",) not in log, (outcome, log)
    assert [e for e in log[log.index(("start", EGRESS_NAME)):] if e[0] == "asked"] == [("asked", True)], log


@pytest.mark.parametrize("backend", ["docker"], indirect=True)
def test_a_proxy_start_that_fails_with_no_stop_still_raises(backend, monkeypatch):
    box, log, _ = backend
    stub_proxy(box, log, monkeypatch, fails="the egress proxy exited before it said it was ready")
    with pytest.raises(egress.ProxyError):
        box.run(PROF, ARGV, "knight-nmap:test", PROXIED, name=NAME, stopped=asking(log), ran=lambda: log.append(("ran",)), egress=a_proxy())
