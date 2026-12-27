"""A relay call in container.Docker and tests/fakebackend.py (17B's relay wiring, W2).

A browser map call runs the recording relay (sandbox/proxy/relay.py) beside its tool, in its guard's network namespace, as a
proxied call runs the egress proxy: once the guard is up and the commit written, the relay starts and says it is ready
before any tool starts, and it is closed in the `finally`, before the guard is removed. The guard opens the call's one
address and port to the relay's user alone. Every backend holds the relay to the profile both ways
(container.check_relay): a profile that maps pages runs with one, and every other profile with none. When the relay,
or the tool beside it, may still run, this call's guard alone is told to drop all traffic before its removal
(guard.drop_one), and a drop not confirmed leaves the guard standing, named as left.

The contract tests run both backends through the same steps, with relaycall.start and guard.drop_one stubbed on Docker.
Each test here failed before this commit: container.Docker.run took no `relay`, and guard had no drop_one.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

import dockerargv
import dockercli
import fakebackend
from knight import container, daemons, guard, profile, relaycall
from knight import run as krun
from test_container import (  # noqa: F401 - backend is the contract fixture both backends run under
    ARGV,
    GUARDED,
    GUARDED_CALL,
    NAME,
    REAL_WHICH,
    UNWRAPPED,
    a_key,
    a_launch,
    asking,
    backend,
    none_spec,
    resolve_spec,
)
from test_container_egress import a_proxy, guard_words  # noqa: F401 - guard_words is a fixture
from test_guard import BEFORE, _counting, _rules

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

ROOT = Path(__file__).resolve().parents[1]
GUARD_NAME = f"{NAME}-guard"
RELAY_NAME = f"{NAME}-relay"
IMAGE = "knight-proxy:test"
# A profile that maps pages: nmap's, unwrapped, with the browser map's page slot on each command line, so the contract
# tests run the backends' own tool stand-ins; the last test here holds the shipped browser map to the same rule.
PAGES = profile.Profile({**UNWRAPPED.data, "argv_by_profile": {
    name: [*words, "--pages", "{" + profile.API_MAP_PAGES_SLOT + "}"] for name, words in UNWRAPPED.data["argv_by_profile"].items()}})
# A relay call's spec: the guarded spec of tests/test_container.py with the one port the relay dials.
RELAYED = replace(GUARDED, port=3000)
# The markers and the request cap the exec hash binds (relaycall.map_bound), which check_relay holds a launch to.
SPEC = relaycall.Spec(address="172.18.0.2", port=3000, name="juice-shop.lab.test", markers=relaycall.API_MAP_MARKERS,
                      max_requests=relaycall.MAP_MAX_REQUESTS)
COUNTS = dict.fromkeys(relaycall.COUNTS, 0)
REPORT = relaycall.Report(refused={"read_only_refused:cookie": 1}, complete=True, unstopped=False, counts=COUNTS, capture=b"{}")
LEFT = "docker kill exited with 1, and docker ps still lists it"
# The connections a relay call's guard let out, as the fake backend says them by default and the Docker stub reads them.
COUNTED = guard.Counts(v4=3, v6=0, dropped4=0, dropped6=0, cb4=0, cb6=0)
NOT_READY = "the relay for juice-shop.lab.test did not say it was ready within 15 seconds and was killed"


def a_relay(**change) -> relaycall.Launch:
    return relaycall.Launch(replace(SPEC, **change), IMAGE)


def stub_relay(box, log, monkeypatch, *, report=REPORT, fails=None, left=None, drop_fails=None):
    """The relay on either backend, with `report` as what it says at its close, `fails` as why it does not start and
    `left` as why its kill then was not confirmed; and the drop of the call's guard, which logs ("drop", <guard>) and
    fails with `drop_fails`. On Docker, relaycall.start is stubbed as test_container_egress stubs egress.start, and
    guard.drop_one too; the fake logs the same events itself. Returns a function that gives the last relay's launch."""
    if isinstance(box, fakebackend.FakeBackend):
        box.relay_report, box.relay_fails, box.relay_left, box.drop_fails = report, fails, left, drop_fails

        def fake_seen():
            return relaycall.Launch(box.runs[-1].relay_spec, box.runs[-1].relay_image)

        return fake_seen
    got = []

    class Handle:
        def __init__(self, name):
            self.name = name

        def close(self, seconds=relaycall.CLOSE_SECONDS):
            log.append(("close", self.name))
            return report

    def start(launch, *, daemon, name, guard_name, run_id, engagement, lane, call_id=None, attempt=None, deadline=None):
        log.append(("start", f"{name}-relay"))
        assert guard_name == f"{name}-guard" and daemon == box.daemon
        assert (run_id, engagement, lane) == (RELAYED.run_id, RELAYED.engagement, RELAYED.lane)
        got.append((launch, {"call_id": call_id, "attempt": attempt, "deadline": deadline}))
        if fails:
            raise relaycall.RelayError(fails, left=left)
        return Handle(f"{name}-relay")

    def drop_one(name, *, daemon):
        assert daemon == box.daemon
        log.append(("drop", name))
        return drop_fails

    def counts(name, *, daemon, seconds=guard.COUNTS_SECONDS):
        # Read on the call's own daemon, as the drop is.
        assert daemon == box.daemon
        log.append(("counts", name))
        return COUNTED

    monkeypatch.setattr(relaycall, "start", start)
    monkeypatch.setattr(guard, "drop_one", drop_one)
    monkeypatch.setattr(guard, "counts", counts)

    def seen():
        return got[-1][0]

    # The labels the relay was started with beyond the run, engagement and lane, for a test on a call with an id.
    seen.labels = lambda: got[-1][1]
    return seen


# --- the order: after the guard and the commit, before the tool; closed before the guard ------------------------------


@pytest.mark.parametrize("tool", ["finishes", "hangs"])
def test_the_relay_starts_after_the_guard_and_the_commit_and_before_the_tool_and_closes_before_the_guard(backend, monkeypatch, tool):
    """The relay says it is ready before the tool starts, and is closed, its report read, before the
    guard is removed, whether the tool finished or was killed at its timeout. Neither asks for a drop."""
    box, log, switch = backend
    seen = stub_relay(box, log, monkeypatch)
    launch = a_relay()
    run = {"stopped": asking(log), "ran": lambda: log.append(("ran",)), "commit": lambda **_: log.append(("commit",)),
           "relay": launch, "name": NAME, "timeout": 7}
    middle = [("start", NAME)]
    if tool == "hangs":
        switch()
        middle.append(("kill_name", NAME))
        with pytest.raises(container.RunError, match=r"^tool did not finish in 7 seconds and was killed$") as info:
            box.run(PAGES, ARGV, "knight-nmap:test", RELAYED, **run)
        assert info.value.relay == REPORT and info.value.egress is None and info.value.broker is None and info.value.relay_guard == COUNTED
    else:
        outcome = box.run(PAGES, ARGV, "knight-nmap:test", RELAYED, **run)
        assert outcome.relay == REPORT and outcome.egress is None and outcome.broker is None and outcome.relay_guard == COUNTED
        assert outcome.proc.returncode == 0 and not outcome.unstopped
    assert log == [
        ("asked", False), ("start", GUARD_NAME), ("asked", True), ("commit",), ("asked", True), ("start", RELAY_NAME), ("asked", True),
        *middle, ("ran",), ("close", RELAY_NAME), ("counts", GUARD_NAME), ("remove", GUARD_NAME),
    ]
    assert (seen().spec, seen().image, seen().key) == (launch.spec, launch.image, None)  # a launch is never compared whole (its key)


@pytest.mark.parametrize("guard_stays", [False, True])
def test_a_relay_that_fails_to_start_runs_no_tool_on_either_backend(backend, monkeypatch, guard_stays):
    box, log, switch = backend
    stub_relay(box, log, monkeypatch, fails=NOT_READY)
    if guard_stays:
        switch.remove_fails("the daemon did not answer")
    with pytest.raises(relaycall.RelayError) as info:
        box.run(PAGES, ARGV, "knight-nmap:test", RELAYED, name=NAME, ran=lambda: log.append(("ran",)), relay=a_relay())
    assert type(info.value) is relaycall.RelayError and str(info.value).startswith(NOT_READY)
    if guard_stays:
        assert "the daemon did not answer" in info.value.left and str(info.value).endswith(info.value.left)
    else:
        assert info.value.left is None and str(info.value) == NOT_READY
    # A relay killed at its start with the kill confirmed leaves nothing in the guard's network: no drop.
    assert log == [("start", GUARD_NAME), ("start", RELAY_NAME), ("remove", GUARD_NAME)]


# The recording relay's start stood outside the stop question the broker's and the proxy's take,
# so a halt that killed the starting relay by its labels was filed as the relay's fault, infra_transient. It is that
# stop now, asked once, and no tool starts; with no stop, the start's error is raised as before.
@pytest.mark.parametrize("backend", ["docker"], indirect=True)
@pytest.mark.parametrize("halted", [True, False])
def test_a_halt_that_lands_while_the_relay_starts_is_filed_as_the_halt(backend, monkeypatch, halted):
    box, log, _ = backend
    stub_relay(box, log, monkeypatch, fails=NOT_READY)
    stopped = asking(log, halt_when=lambda log, guard_up: halted and ("start", RELAY_NAME) in log
                     and sum(1 for e in log[log.index(("start", RELAY_NAME)):] if e[0] == "asked") == 1)
    if not halted:
        with pytest.raises(relaycall.RelayError):
            box.run(PAGES, ARGV, "knight-nmap:test", RELAYED, name=NAME, stopped=stopped, ran=lambda: log.append(("ran",)), relay=a_relay())
        return
    outcome = box.run(PAGES, ARGV, "knight-nmap:test", RELAYED, name=NAME, stopped=stopped, ran=lambda: log.append(("ran",)), relay=a_relay())
    assert outcome.stopped == "halted" and ("ran",) not in log, (outcome, log)
    assert [e for e in log[log.index(("start", RELAY_NAME)):] if e[0] == "asked"] == [("asked", True)], log


# --- the drop: this call's guard alone, before its removal, when something beside the tool may still run ---------------


@pytest.mark.parametrize("drop", ["confirmed", "unconfirmed"])
def test_a_relay_whose_kill_at_its_start_is_unconfirmed_gets_its_guards_drop_before_the_removal(backend, monkeypatch, drop):
    """And the guard is told to drop all traffic first. Removing the guard takes its network card away, so it is removed
    whether the drop was confirmed or not; a guard left standing would keep the road open until its `until`. Failed
    before: an unconfirmed drop left it standing, with no removal."""
    box, log, _ = backend
    stub_relay(box, log, monkeypatch, fails=NOT_READY, left=LEFT, drop_fails=None if drop == "confirmed" else "guard.sh drop exited with 1")
    with pytest.raises(relaycall.RelayError) as info:
        box.run(PAGES, ARGV, "knight-nmap:test", RELAYED, name=NAME, relay=a_relay())
    assert log == [("start", GUARD_NAME), ("start", RELAY_NAME), ("drop", GUARD_NAME), ("remove", GUARD_NAME)]
    assert info.value.left == LEFT and "left standing" not in info.value.left


def test_an_interrupt_during_the_guards_drop_still_removes_it(backend, monkeypatch):
    """Ctrl-C, a stop signal or a closed terminal during the drop, which may take seconds,
    jumped over the removal, in the one case where a relay or a tool may still run. The removal is in the drop's
    finally now, on both backends. Failed before: no removal."""
    box, log, _ = backend
    stub_relay(box, log, monkeypatch, fails=NOT_READY, left=LEFT)
    if isinstance(box, fakebackend.FakeBackend):
        box.drop_raises = KeyboardInterrupt()
    else:
        def interrupted(name, *, daemon):
            log.append(("drop", name))
            raise KeyboardInterrupt

        monkeypatch.setattr(guard, "drop_one", interrupted)
    with pytest.raises(KeyboardInterrupt):
        box.run(PAGES, ARGV, "knight-nmap:test", RELAYED, name=NAME, relay=a_relay())
    assert log[-2:] == [("drop", GUARD_NAME), ("remove", GUARD_NAME)]


def test_a_guard_whose_drop_and_removal_are_both_unconfirmed_is_named_with_both_and_its_until(backend, monkeypatch):
    """Only a removal not confirmed leaves `until` as the last cut, and the call names it so."""
    box, log, _ = backend
    stub_relay(box, log, monkeypatch, fails=NOT_READY, left=LEFT, drop_fails="guard.sh drop exited with 1")
    why = "docker rm exited with 1"
    if isinstance(box, fakebackend.FakeBackend):
        box.remove_fails = why
    else:
        monkeypatch.setattr(container.Docker, "_remove", lambda self, name: log.append(("remove", name)) or guard.GuardError(why))
    with pytest.raises(relaycall.RelayError) as info:
        box.run(PAGES, ARGV, "knight-nmap:test", RELAYED, name=NAME, relay=a_relay())
    assert ("drop", GUARD_NAME) in log and ("remove", GUARD_NAME) in log
    assert (f"the guard {GUARD_NAME} was told to drop all traffic and did not confirm it (guard.sh drop exited with 1), and its "
            "removal was not confirmed") in info.value.left and "so it may stand until its `until`" in info.value.left


@pytest.mark.parametrize("drop", ["confirmed", "unconfirmed"])
def test_both_backends_mark_a_call_whose_relay_may_still_run_unstopped_and_drop_its_guard_first(backend, monkeypatch, drop):
    box, log, _ = backend
    stub_relay(box, log, monkeypatch, report=replace(REPORT, complete=False, unstopped=True, counts={}),
               drop_fails=None if drop == "confirmed" else "guard.sh drop exited with 1")
    outcome = box.run(PAGES, ARGV, "knight-nmap:test", RELAYED, name=NAME, relay=a_relay())
    assert outcome.unstopped and outcome.proc.returncode == 0 and outcome.relay.unstopped
    assert f"the relay {RELAY_NAME} may still run" in outcome.cleanup
    # No count read stands between a relay that may still run and its guard's drop, which
    # clears the counts, so they are unread in fixed words, never 0.
    # Removed whether the drop was confirmed or not, since the removal cuts the road.
    tail = [("close", RELAY_NAME), ("drop", GUARD_NAME), ("remove", GUARD_NAME)]
    assert log[-len(tail):] == tail and ("counts", GUARD_NAME) not in log
    assert outcome.relay_guard == container.RELAY_COUNTS_DROPPED
    assert f"the guard {GUARD_NAME} was told to drop all traffic" not in outcome.cleanup


def unremoved(box, monkeypatch):
    """The tool container's removal, which Docker asks after the tool, not confirmed on either backend."""
    why = "the daemon did not answer"
    if isinstance(box, fakebackend.FakeBackend):
        box.discard_fails = why
    else:
        monkeypatch.setattr(container.Docker, "_discard", lambda self, name: container.RunError(f"container {name} may not have been removed: {why}"))


def test_a_tool_whose_removal_is_unconfirmed_beside_the_relay_gets_its_guards_drop_and_marks_the_call(backend, monkeypatch):
    """The tool's stop, not only the relay's. Both backends read the one sign
    Docker has, a removal of the tool's container its daemon did not confirm, and name the container as left."""
    box, log, _ = backend
    stub_relay(box, log, monkeypatch)
    unremoved(box, monkeypatch)
    outcome = box.run(PAGES, ARGV, "knight-nmap:test", RELAYED, name=NAME, relay=a_relay())
    assert outcome.proc.returncode == 0 and outcome.unstopped
    assert f"container {NAME} may not have been removed: the daemon did not answer" in outcome.cleanup
    # The tool may still run, so its guard is dropped at once, its counts unread.
    assert log[-3:] == [("close", RELAY_NAME), ("drop", GUARD_NAME), ("remove", GUARD_NAME)] and ("counts", GUARD_NAME) not in log
    assert outcome.relay_guard == container.RELAY_COUNTS_DROPPED


def test_a_tool_whose_kill_is_unconfirmed_and_removal_confirmed_gets_no_drop_on_either_backend(backend, monkeypatch):
    """Docker removes a tool whose kill it could not confirm with docker rm -f, and a
    removal it confirms leaves nothing in the guard's network, so neither backend drops the guard for the kill alone."""
    box, log, switch = backend
    stub_relay(box, log, monkeypatch)
    switch()
    switch.kill_unconfirmed()
    with pytest.raises(container.UnstoppedError):
        box.run(PAGES, ARGV, "knight-nmap:test", RELAYED, name=NAME, timeout=7, relay=a_relay())
    assert ("drop", GUARD_NAME) not in log and log[-3:] == [("close", RELAY_NAME), ("counts", GUARD_NAME), ("remove", GUARD_NAME)]


@pytest.mark.parametrize("backend", ["docker"], indirect=True)
def test_a_relay_whose_close_raised_gets_its_guards_drop_and_the_call_is_marked_unstopped(monkeypatch, backend):
    """A close that raised leaves no report to say the relay is gone: Docker drops the guard as for one unconfirmed,
    and names the relay as left, so the call is marked unstopped, the error kept. The
    fake's close cannot raise, so this runs on Docker alone."""
    box, log, _ = backend
    stub_relay(box, log, monkeypatch)
    started = relaycall.start

    def raising(*args, **kwargs):
        handle = started(*args, **kwargs)
        handle.close = lambda seconds=relaycall.CLOSE_SECONDS: (log.append(("close", handle.name)), 1 / 0)
        return handle

    monkeypatch.setattr(relaycall, "start", raising)
    with pytest.raises(container.UnstoppedError, match=f"division by zero.*the relay {RELAY_NAME} may still run") as info:
        box.run(PAGES, ARGV, "knight-nmap:test", RELAYED, name=NAME, relay=a_relay())
    assert log[-3:] == [("close", RELAY_NAME), ("drop", GUARD_NAME), ("remove", GUARD_NAME)] and ("counts", GUARD_NAME) not in log
    assert info.value.relay_guard == container.RELAY_COUNTS_DROPPED


@pytest.mark.parametrize("backend", ["docker"], indirect=True)
@pytest.mark.parametrize("raised", [UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"), KeyboardInterrupt()],
                         ids=["not-utf-8", "interrupt"])
def test_a_guard_counts_read_that_raises_never_keeps_the_guard_from_its_removal(monkeypatch, backend, raised):
    """The read and the guard's end shared one try, so anything the read raised but a
    GuardError (a reply that is not UTF-8, an interrupt) skipped the guard's drop and removal. An error is unread in
    fixed words, and an interrupt still goes up, after the guard is removed. Docker alone reads the counts."""
    box, log, _ = backend
    stub_relay(box, log, monkeypatch)

    def failing(name, *, daemon, seconds=guard.COUNTS_SECONDS):
        log.append(("counts", name))
        raise raised

    monkeypatch.setattr(guard, "counts", failing)
    if isinstance(raised, KeyboardInterrupt):
        with pytest.raises(KeyboardInterrupt):
            box.run(PAGES, ARGV, "knight-nmap:test", RELAYED, name=NAME, relay=a_relay())
    else:
        outcome = box.run(PAGES, ARGV, "knight-nmap:test", RELAYED, name=NAME, relay=a_relay())
        assert outcome.relay_guard == "guard counts unread: the read raised UnicodeDecodeError" and not outcome.unstopped
    assert log[-3:] == [("close", RELAY_NAME), ("counts", GUARD_NAME), ("remove", GUARD_NAME)]


@pytest.mark.parametrize("backend", ["docker"], indirect=True)
def test_a_relay_start_that_raised_something_else_gets_its_guards_drop_before_the_removal(monkeypatch, backend):
    """A relay whose start raised anything but a RelayError with a confirmed kill may have
    left its container up, so the guard is told to drop all traffic first."""
    box, log, _ = backend
    stub_relay(box, log, monkeypatch)
    started = relaycall.start

    def broken(*args, **kwargs):
        started(*args, **kwargs)
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(relaycall, "start", broken)
    with pytest.raises(RuntimeError, match="can't start new thread"):
        box.run(PAGES, ARGV, "knight-nmap:test", RELAYED, name=NAME, ran=lambda: log.append(("ran",)), relay=a_relay())
    assert log == [("start", GUARD_NAME), ("start", RELAY_NAME), ("drop", GUARD_NAME), ("remove", GUARD_NAME)]


@pytest.mark.parametrize("backend", ["docker"], indirect=True)
def test_the_relay_carries_the_calls_id_attempt_and_deadline_so_a_sweep_by_call_finds_it(monkeypatch, backend):
    """The labels a halt or a sweep by call finds the relay's container by."""
    box, log, _ = backend
    seen = stub_relay(box, log, monkeypatch)
    deadline = datetime(2030, 1, 1, tzinfo=UTC)
    box.run(PAGES, ARGV, "knight-nmap:test", replace(GUARDED_CALL, port=3000, deadline=deadline), name=NAME, relay=a_relay())
    assert seen.labels() == {"call_id": GUARDED_CALL.call_id, "attempt": GUARDED_CALL.attempt, "deadline": deadline}


def test_a_profile_with_no_command_line_table_maps_no_pages_and_runs_as_before(backend, monkeypatch):
    """Every backend asks check_relay on every call, and a profile built with no
    argv_by_profile, as tests/test_runsc.py and the wrapper's live probe build theirs, maps no pages, where reading the
    table raised KeyError before anything started."""
    box, log, _ = backend
    # A call with no relay reads no guard counts.
    monkeypatch.setattr(guard, "counts", lambda *a, **k: pytest.fail("a call with no relay read its guard's counts"))
    bare = profile.Profile({key: value for key, value in UNWRAPPED.data.items() if key != "argv_by_profile"})
    assert not profile.maps_pages(bare)
    outcome = box.run(bare, ARGV, "knight-nmap:test", GUARDED, name=NAME)
    assert outcome.proc.returncode == 0 and outcome.relay is None and outcome.relay_guard is None


# --- the guard: the one address and port opened to the relay's user alone ---------------------------------------------


def test_a_relay_calls_guard_gets_the_relays_user_as_owner(guard_words, monkeypatch, tmp_path):
    box = container.Docker(daemons.lanes())
    stub_relay(box, [], monkeypatch)
    # The address and port of the owner pin in tests/test_guard.py, BEFORE["ipv4-port"].
    spec = replace(RELAYED, allowed="192.0.2.7", port=443)
    box.run(PAGES, ARGV, "knight-nmap:test", spec, name=NAME, timeout=30, relay=a_relay(address="192.0.2.7", port=443))
    (relayed,) = guard_words
    uid = relaycall.UID.split(":")[0]
    assert relayed == ("192.0.2.7", "443", "--owner", uid)
    accept = "-A OUTPUT -d 192.0.2.7 -p tcp --dport 443 -j ACCEPT"
    owned = _rules(tmp_path, *relayed)
    owned = [r for r in owned if r not in _counting(owned)]
    assert owned == [r.replace(accept, accept.replace(" -j ACCEPT", f" -m owner --uid-owner {uid} -j ACCEPT"))
                     for r in BEFORE["ipv4-port"].splitlines()]


# --- check_relay: both ways, with one owner ----------------------------------------------------------------------------


CHECKS = {
    "pages with no relay": (PAGES, RELAYED, None, {}, "runs behind its recording relay, and the call was handed no relay"),
    "a relay for no pages": (UNWRAPPED, RELAYED, "launch", {}, "runs behind no relay, so the call takes no relay"),
    "no launch": (PAGES, RELAYED, object(), {}, "a call's relay is a relaycall.Launch"),
    "no image": (PAGES, RELAYED, relaycall.Launch(SPEC, ""), {}, "a call's relay is a relaycall.Launch"),
    "no spec": (PAGES, RELAYED, relaycall.Launch("spec", IMAGE), {}, "a call's relay is a relaycall.Launch"),
    "beside a broker": (PAGES, RELAYED, "launch", {"broker": "broker"}, "one of a broker, an egress proxy and a relay"),
    "beside an egress proxy": (PAGES, RELAYED, "launch", {"egress": "egress"}, "one of a broker, an egress proxy and a relay"),
    "a key on stdin": (PAGES, RELAYED, "launch", {"credential": "key"}, "takes no key on its tool's standard input"),
    "a model pipe": (PAGES, RELAYED, "launch", {"pipe": object()}, "takes no model pipe"),
    "a none spec": (PAGES, "none", "launch", {}, "a relay runs only beside a guarded call"),
    "a resolve spec": (PAGES, "resolve", "launch", {}, "a relay runs only beside a guarded call"),
    "another address": (PAGES, RELAYED, a_relay(address="172.18.0.3"), {}, "would connect to 172.18.0.3, and the call's guard opens only 172.18.0.2"),
    "another port": (PAGES, RELAYED, a_relay(port=3001), {}, "would connect to port 3001, and the call's guard opens only port 3000"),
    "no port": (PAGES, GUARDED, "launch", {}, "a relay runs only behind a guard that opens its one port, and the call's guard names none"),
}


@pytest.mark.parametrize("case", CHECKS)
def test_check_relay_refuses_a_relay_the_call_cannot_take_and_a_page_map_with_none(case):
    prof, spec, relay, beside, said = CHECKS[case]
    spec = {"none": none_spec, "resolve": resolve_spec}[spec]() if isinstance(spec, str) else spec
    relay = a_relay() if relay == "launch" else relay
    made = {"broker": a_launch, "egress": a_proxy, "key": a_key}
    beside = {key: made[value]() if isinstance(value, str) else value for key, value in beside.items()}
    with pytest.raises(container.RunError) as info:
        container.check_relay(prof, spec, relay, **beside)
    assert said in str(info.value)


def test_check_relay_takes_a_page_map_with_its_relay_and_any_other_profile_with_none():
    container.check_relay(PAGES, RELAYED, a_relay())
    container.check_relay(UNWRAPPED, RELAYED, None)
    container.check_relay(UNWRAPPED, none_spec(), None)


@pytest.mark.parametrize("prof, relay, said", [
    (PAGES, None, "runs behind its recording relay, and the call was handed no relay"),
    (UNWRAPPED, "launch", "runs behind no relay, so the call takes no relay"),
])
def test_every_backend_refuses_a_relay_the_profile_does_not_take_before_anything_starts(backend, monkeypatch, prof, relay, said):
    box, log, _ = backend
    stub_relay(box, log, monkeypatch)
    with pytest.raises(container.RunError, match=said):
        box.run(prof, ARGV, "knight-nmap:test", RELAYED, name=NAME, relay=a_relay() if relay == "launch" else relay)
    assert log == []


def test_the_backends_page_rule_reads_every_shipped_profile_as_the_run_loop_does():
    """profile.maps_pages, which every backend asks, and run.maps_pages, which the run loop asks, agree on every
    shipped profile; the browser map is the one that maps pages, and the stand-in above maps them too. A relay is taken
    by the map, by the disguised crawl and by the signed-in workflow map, which map none."""
    root = ROOT / "profiles"
    mapping, relayed = [], []
    for path in sorted(root.glob("*/*.yaml")):
        tool, _, named = path.stem.partition(".")
        prof = profile.load(path.parent.name, tool, catalog_profile=named or None)
        assert profile.maps_pages(prof) is krun.maps_pages(prof), path.name
        if profile.maps_pages(prof):
            mapping.append(path.name)
        if profile.behind_relay(prof):
            relayed.append(path.name)
    assert mapping == ["api-map.browser.yaml"] and relayed == ["api-map.browser.yaml", "playwright.variant.yaml", "playwright.workflow.yaml", "stealth.crawl.yaml"]
    assert profile.maps_pages(PAGES) and not profile.maps_pages(UNWRAPPED)


# --- guard.drop_one: the one guard it names, and no other ---------------------------------------------------------------


G1, G2 = "0123456789ab", "0123456789cd"


class Drops:
    """docker ps and docker exec on a daemon whose running guards named as asked are `listed`; an exec exits `code`.
    A `cut` reply runs past daemons.MAX_PS, so the listing is read in part."""

    def __init__(self, listed=(G1,), code=0, ps_code=0, cut=False):
        self.calls, self.listed, self.code, self.ps_code, self.cut = [], list(listed), code, ps_code, cut

    def __call__(self, cmd, **kwargs):
        args = dockerargv.args(cmd)
        self.calls.append(args)
        if args[0] == "ps":
            out = "".join(f"{i}\n" for i in self.listed) + ("0" * daemons.MAX_PS if self.cut else "")
            return subprocess.CompletedProcess(cmd, self.ps_code, out, "" if self.ps_code == 0 else "Cannot connect to the Docker daemon")
        if args[0] == "exec":
            return subprocess.CompletedProcess(cmd, self.code, "", "" if self.code == 0 else "guard.sh: iptables-restore failed")
        pytest.fail(f"guard.drop_one ran {args!r}")


@pytest.fixture
def drops(monkeypatch, real_drop_one):
    def install(**kw):
        fake = Drops(**kw)
        monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: "/usr/bin/docker" if cmd == "docker" else REAL_WHICH(cmd, *a, **k))
        monkeypatch.setattr(subprocess, "Popen", dockercli.popen_from(fake))
        return fake
    return install


def test_drop_one_tells_the_one_guard_it_names_and_no_other(drops):
    fake = drops()
    assert guard.drop_one(GUARD_NAME, daemon=daemons.lanes()) is None
    named = f"name=^/?{re.escape(GUARD_NAME)}$"
    assert [c for c in fake.calls if c[0] == "ps"] == [["ps", "-q", "--filter", named, "--filter", "label=knight.role=guard"]]
    assert [c for c in fake.calls if c[0] == "exec"] == [["exec", G1, "/bin/sh", "/usr/local/bin/guard.sh", "drop"]]


def test_drop_one_lists_its_guard_by_the_name_itself_never_as_a_pattern(drops):
    """docker ps reads a name filter as a regular expression, so a dot in a name would
    also match another call's guard (knight-aXb-guard for knight-a.b-guard); the name is escaped whole."""
    fake = drops()
    guard.drop_one("knight-a.b-guard", daemon=daemons.lanes())
    assert [c[3] for c in fake.calls if c[0] == "ps"] == [r"name=^/?knight\-a\.b\-guard$"]


@pytest.mark.parametrize("listed, code, ps_code, cut, said", [
    ((), 0, 0, False, f"docker ps lists 0 running guards named {GUARD_NAME}"),
    ((G1, G2), 0, 0, False, f"docker ps lists 2 running guards named {GUARD_NAME}"),
    # A listing read in part cannot show the one id it holds is the only guard.
    ((G1,), 0, 0, True, f"docker ps's reply was cut, so it cannot show {GUARD_NAME} is one guard"),
    ((G1,), 1, 0, False, "guard.sh: iptables-restore failed"),
    ((G1,), 0, 1, False, "Cannot connect to the Docker daemon"),
])
def test_drop_one_says_why_when_it_cannot_confirm_the_drop(drops, listed, code, ps_code, cut, said):
    fake = drops(listed=listed, code=code, ps_code=ps_code, cut=cut)
    why = guard.drop_one(GUARD_NAME, daemon=daemons.lanes())
    assert why is not None and said in why
    assert len([c for c in fake.calls if c[0] == "exec"]) == (1 if len(listed) == 1 and ps_code == 0 and not cut else 0)


def test_drop_one_with_no_answer_in_time_says_so(drops, monkeypatch):
    drops()
    monkeypatch.setattr(guard, "_drops", lambda daemon, ids: {})
    assert guard.drop_one(GUARD_NAME, daemon=daemons.lanes()) == f"its drop did not answer within {guard.DROP_SECONDS:g} seconds"


def test_drop_one_that_cannot_start_its_drop_says_so(drops, monkeypatch):
    drops()

    def no_thread(daemon, ids):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(guard, "_drops", no_thread)
    assert guard.drop_one(GUARD_NAME, daemon=daemons.lanes()) == "its drop could not start: can't start new thread"


def test_a_relay_calls_guard_counts_that_cannot_be_read_say_why_and_never_read_as_zero(backend, monkeypatch):
    """17B's relay wiring, W3b: the backend reads a relay call's guard counts
    while it stands, and a read that fails is carried as its reason, which the record names as unread."""
    box, log, _ = backend
    stub_relay(box, log, monkeypatch)
    why = "guard counts unread: docker exec exited with 1"
    if isinstance(box, fakebackend.FakeBackend):
        box.relay_guard = why
    else:
        def unread(name, *, daemon, seconds=guard.COUNTS_SECONDS):
            log.append(("counts", name))
            raise guard.GuardError(why)

        monkeypatch.setattr(guard, "counts", unread)
    outcome = box.run(PAGES, ARGV, "knight-nmap:test", RELAYED, name=NAME, relay=a_relay())
    assert outcome.relay_guard == why and not outcome.unstopped
    assert log[-3:] == [("close", RELAY_NAME), ("counts", GUARD_NAME), ("remove", GUARD_NAME)]



# The backend holds a launch's request cap and markers to the ones the exec hash binds
# (relaycall.map_bound), so the hash can never say 576 while 4,096 runs. Failed before: both were taken.
@pytest.mark.parametrize("change", [{"max_requests": relaycall.MAX_REQUESTS}, {"markers": ("knight-canary-a1",)},
                                    {"markers": relaycall.API_MAP_MARKERS[:3]}, {"call_max": relaycall.CALL_MOST}])
def test_check_relay_refuses_a_launch_whose_cap_or_markers_the_hash_does_not_bind(change):
    with pytest.raises(container.RunError, match="exec hash binds"):
        container.check_relay(PAGES, RELAYED, a_relay(**change))
    container.check_relay(PAGES, RELAYED, a_relay())
