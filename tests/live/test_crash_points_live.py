"""Slice 1.7 exit: at each named crash point of scenario S13, one knight reconcile leaves zero double fires at a
counting service, exactly one `call` entry per commit, zero orphan containers and no open claim.

The counting service is the lab's `counter` (lab/counter/counter.py, the `crash` profile of lab/compose.yaml):
counter.lab.test on the internal lab network, port 8080, one `FIRE` line on its standard output for each
connection it accepts from another address. Every call's tool runs inside its own guard's network namespace, so one
tool run is one source address, and a fire is a source address in the lines the counter printed during the test.

Each live test signs a scope of its own whose one target is the counter, records a plan, and runs the plan's naabu
sweep of the counter, a real call on the real lab, in a child process that dies by os._exit at one point of the
crash table (map section 3); a `finally` block cannot run after it, as after a kill -9. The parent then runs
`knight reconcile` and checks what is left, waits long enough for a tool that outlived its harness to fire again,
and tries the same planned job once more: a job whose commit was written stays claimed, so it can never fire twice.

| Point | The child dies | What one reconcile must leave |
|---|---|---|
| 1 | After the tool's guard is up, before the commit | No claim and no start; the guard killed by its knight.call label in one orphan_killed entry; the job runs once afterwards |
| 2 | After the commit entry, before docker run | `abandoned` with no unstopped; the guard gone; no fire; the rank stays claimed |
| 3 | After docker run started the tool and it fired | Tool and guard killed by label; `abandoned`; the counter saw the job once |
| 4 | After the evidence and run record, before the `call` entry | `abandoned`; one fire |
| 5 | In the middle of the commit's chain write | Reconcile refuses and names knight audit repair and knight halt; the halt kills; after the signed repair nothing is open |
| 6 | Inside reconcile, after the kill and before its entry | The second reconcile writes `abandoned` with no unstopped |

Crash point 3 relies on reconcile's kill by the `knight.call` label. Where a tool has the in-image wrapper, the
wrapper ends it once the harness is gone; any other tool outlives a dead harness until its guard's deadline cuts its
traffic or reconcile removes it.

The live tests opt in with KNIGHT_LAB_TESTS=1 and run in the CI `lab-4` job; the tests without the marker run in the
unit suite and check the counter's program, the reading of its lines, that every crash point has its test, and that
the counter fixture runs inside a private home and anchor seams of its own.
"""

from __future__ import annotations

import asyncio
import importlib.util
import inspect
import json
import os
import re
import shutil
import threading
import time
import types
import warnings
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from opabin import needs_opa

import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
import realknight
from knight import anchor, audit, cli, container, daemons, decision, guard, lab, run

ROOT = Path(__file__).resolve().parents[2]
live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running to start the lab's counting service",
)

CRASH = "crash"
TARGET = "counter.lab.test"
COUNTER = f"{lab.PROJECT}-counter-1"
# How long the point 3 child waits for its tool's first fire, and how long the parent waits for a late one.
FIRE_SECONDS = 120
SETTLE_SECONDS = 10


def _counter() -> ModuleType:
    """lab/counter/counter.py, loaded from its file: it is the lab image's program, not part of Knight."""
    spec = importlib.util.spec_from_file_location("knight_lab_counter", ROOT / "lab" / "counter" / "counter.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fires(lines: list[str]) -> list[str]:
    """The source addresses of the counter's FIRE lines, each once, in the order they first fired."""
    seen: list[str] = []
    for line in lines:
        words = line.split()
        if len(words) == 4 and words[0] == "FIRE" and words[2] not in seen:
            seen.append(words[2])
    return seen


# --- unit checks: these run in every unit suite, with no Docker -------------------------------------------------------


def test_the_counter_prints_one_line_per_connection_from_another_address_and_none_for_its_healthcheck(capsys):
    # Failed before its change: there was no lab/counter/counter.py.
    counter = _counter()
    when = datetime(2026, 10, 29, 12, 0, tzinfo=UTC)
    assert counter.line("172.18.0.7", 41000, when) == "FIRE 2026-10-29T12:00:00.000000Z 172.18.0.7 41000"
    assert counter.line("127.0.0.1", 41000, when) is None

    class Peer:
        """The writer side of one accepted connection, from a lab address."""

        closed = False

        def get_extra_info(self, key: str) -> Any:
            return ("172.18.0.7", 41000) if key == "peername" else None

        def close(self) -> None:
            self.closed = True

        async def wait_closed(self) -> None:
            return None

    peer = Peer()
    asyncio.run(counter.accepted(None, peer))
    out = capsys.readouterr().out.splitlines()
    assert peer.closed and len(out) == 1 and out[0].startswith("FIRE ") and out[0].endswith(" 172.18.0.7 41000")

    async def healthcheck() -> bytes:
        # A real connection over loopback, as the compose healthcheck makes: accepted, closed, and never counted.
        server = await asyncio.start_server(counter.accepted, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            return await asyncio.wait_for(reader.read(), 5)
        finally:
            writer.close()
            server.close()
            await server.wait_closed()

    assert asyncio.run(healthcheck()) == b""
    assert capsys.readouterr().out == ""


def test_a_fire_is_one_source_address_however_often_it_connects():
    lines = [
        "FIRE 2026-10-29T12:00:00.000001Z 172.18.0.7 41000",
        "FIRE 2026-10-29T12:00:00.000002Z 172.18.0.7 41001",
        "some other line",
        "FIRE 2026-10-29T12:00:01.000000Z 172.18.0.9 5000",
    ]
    assert fires(lines) == ["172.18.0.7", "172.18.0.9"]
    assert fires([]) == []


class Left(Exception):
    """How the stand-in for os._exit leaves, with the code the child would exit by."""


def _leave(code: int) -> None:
    raise Left(code)


def test_the_point_3_child_lets_the_lookup_run_and_waits_for_the_tools_fire_alone():
    # Failed before its fix: the child's capture took every container, the lab name lookup's list scan
    # first, and waited for a fire that a list scan never makes, so the child always left by exit 4 before its tool.
    ran, asked = [], []

    def real(cmd, name, timeout, **kwargs):
        ran.append(name)
        return "listed"

    capture = _dies_once_fired(real, lambda: asked.append(1) or ["172.18.0.7"], _leave, wait=5, poll=0.01)
    call_id = "0" * 32
    assert capture(["docker", "run"], f"knight-{call_id}-1-resolve", 60, kill=None) == "listed"
    assert ran == [f"knight-{call_id}-1-resolve"] and asked == []
    with pytest.raises(Left) as left:
        capture(["docker", "run"], f"knight-{call_id}-1", 60, kill=None)
    assert left.value.args == (21,) and asked
    # Any other container is not the call's tool: the child leaves by exit 5 before it waits for a fire.
    asked.clear()
    with pytest.raises(Left) as left:
        capture(["docker", "run"], "knight-other", 60, kill=None)
    assert left.value.args == (5,) and asked == []


def test_the_counter_fixture_composes_from_a_private_home_under_the_tripwire(tmp_path_factory, monkeypatch):
    # A module fixture is set up before tests/conftest.py's private home, anchor seams and tripwire, so driven by hand
    # from that state, with Docker stubbed, counter must bring its own, as tests/live/test_ipv6_live.py's families
    # does, for its teardown too: each docker compose reaches daemons.lanes, which reads the home's knight.toml.
    seen, verbs = [], []
    armed_before = len(realknight._armed)

    def lanes():
        top = realknight._armed[-1:]
        seen.append((os.environ.get("KNIGHT_HOME"), anchor.anchor_path(), anchor.STOP_AT, len(realknight._armed),
                     top[0][0] if top else None))
        return daemons.Daemon("test", "unix:///knight-test/docker.sock")

    def docker(*args, daemon=None, **options):
        daemon = daemon or daemons.lanes()
        verbs.append(args[args.index(CRASH) + 1])
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    box = types.SimpleNamespace(lab_subnets=lambda: [])
    with monkeypatch.context() as m:
        m.delenv("KNIGHT_HOME")
        m.setattr(anchor, "anchor_path", lambda: anchor.REAL_PATH)
        m.setattr(anchor, "STOP_AT", None)
        m.setattr(daemons, "lanes", lanes)
        m.setattr(container, "backend", lambda daemon: box)
        m.setattr(livelab, "docker", docker)
        fixture = counter.__wrapped__
        given = {"tmp_path_factory": tmp_path_factory}
        up = fixture(**{name: given[name] for name in inspect.signature(fixture).parameters})
        next(up)
        with pytest.raises(StopIteration):
            next(up)
        # The fixture's own seams are gone once it is torn down.
        assert "KNIGHT_HOME" not in os.environ and anchor.anchor_path() == anchor.REAL_PATH and anchor.STOP_AT is None
    base = tmp_path_factory.getbasetemp()
    assert verbs == ["up", "rm"] and len(seen) == 4
    for knight_home, path, stop_at, armed, roots in seen:
        assert knight_home and not realknight.under(knight_home, realknight.REAL_ROOTS)
        assert path != anchor.REAL_PATH and realknight.under(str(path), (str(base),))
        assert stop_at == base
        assert armed == armed_before + 1 and roots == realknight.REAL_ROOTS


def test_every_crash_point_of_the_table_has_a_live_test():
    tests = {name: fn for name, fn in globals().items() if name.startswith("test_crash_point_")}
    assert sorted(int(name.split("_")[3]) for name in tests) == [1, 2, 3, 4, 5, 6]
    for name, fn in tests.items():
        reasons = [str(m.kwargs.get("reason", "")) for m in getattr(fn, "pytestmark", []) if m.name == "skipif"]
        assert any("KNIGHT_LAB_TESTS=1" in r for r in reasons), name


# --- the live crash points --------------------------------------------------------------------------------------------


@dataclass
class Crash:
    engagement: str
    path: Path
    public: Path
    key: Path
    verified: dict[str, Any]
    call: dict[str, Any]
    # How many lines the counter had printed before this test's call, so only this test's fires count.
    seen: int


def _compose(*args: str) -> None:
    # The same files lab.up named: with the IPv6 override when the lab network carries IPv6, so compose finds the
    # network as it was made and does not try to change it.
    six = any(net.version == 6 for net in container.backend(daemons.lanes()).lab_subnets())
    files = ["-f", str(lab.compose_file()), *(["-f", str(lab.ipv6_file())] if six else [])]
    out = livelab.docker("compose", "-p", lab.PROJECT, *files, "--profile", CRASH, *args, timeout=lab.WAIT_SECONDS + 60)
    assert out.returncode == 0, f"docker compose {' '.join(args[:1])} failed: {out.stderr.strip()[-500:]}"


def _lines() -> list[str]:
    out = livelab.docker("logs", COUNTER)
    assert out.returncode == 0, f"docker logs {COUNTER} failed: {out.stderr.strip()[-300:]}"
    return out.stdout.splitlines()


def _fired(c: Crash) -> list[str]:
    return fires(_lines()[c.seen :])


def _containers(engagement: str) -> list[str]:
    """Every container of the engagement on the lanes daemon, in any state."""
    return livelab.ps("-a", "-q", "--filter", f"label=knight.engagement={engagement}")


def _reconcile(c: Crash, capsys) -> tuple[int, str, str]:
    code = cli.main(["reconcile", c.engagement])
    out, err = capsys.readouterr()
    return code, out, err


def _again(c: Crash) -> run.Result:
    return run.execute(dict(c.call), c.verified, c.public)


def _dies(fn, code: int) -> None:
    """Run `fn` in a child process that must leave by os._exit(code)."""
    with warnings.catch_warnings():
        # The child runs only Knight's own code and leaves by os._exit, so a thread of the parent's is never waited on.
        warnings.simplefilter("ignore", DeprecationWarning)
        pid = os.fork()
    if pid == 0:
        try:
            fn()
        finally:
            os._exit(3)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == code


def _dying_append(kind: str, code: int):
    """audit.append that dies with `code` right after writing an entry of `kind`, or, for `call`, just before it."""
    real = audit.append

    def append(engagement, k, data, *a, **kw):
        if k == kind == "call":
            os._exit(code)
        entry = real(engagement, k, data, *a, **kw)
        if k == kind:
            os._exit(code)
        return entry

    return append


def _dies_once_fired(real, fired, leave, *, wait: float = FIRE_SECONDS, poll: float = 0.5):
    """container._capture for the point 3 child: the tool starts as it always does, and the child leaves by
    `leave(21)` once `fired()` names a fire, or by `leave(4)` when none comes in `wait` seconds.

    The counter is a lab name, so the call's first container is its name lookup, `knight-<call id>-1-resolve`, whose
    list scan sends nothing to the counter: it runs through `real` unchanged. Only the call's tool, `knight-<call
    id>-1`, is waited on; any other name leaves by `leave(5)` before any wait.
    """

    def capture(cmd, name, *args, **kwargs):
        if name.endswith("-resolve"):
            return real(cmd, name, *args, **kwargs)
        if re.fullmatch(r"knight-[0-9a-f]{32}-1", name) is None:
            leave(5)
        threading.Thread(target=real, args=(cmd, name, *args), kwargs=kwargs, daemon=True).start()
        end = time.monotonic() + wait
        while time.monotonic() < end:
            if fired():
                leave(21)
            time.sleep(poll)
        leave(4)

    return capture


def _abandoned(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [e for e in entries if e["kind"] == "call" and e["data"].get("status") == "abandoned"]


def _settled(c: Crash, *, fired: int) -> list[dict[str, Any]]:
    """What must hold once reconcile has run: the exit criterion of the slice, for this test's engagement."""
    # A tool that outlived its harness would fire again in this time.
    time.sleep(SETTLE_SECONDS)
    entries = audit.read(c.engagement)
    starts = [e["seq"] for e in entries if e["kind"] == audit.CALL_STARTED]
    named = [e["data"]["start_entry"] for e in entries if e["kind"] == "call" and isinstance(e["data"].get("start_entry"), int)]
    # Exactly one `call` entry per commit, and none naming anything else.
    assert sorted(named) == starts
    assert audit.open_starts(entries) == [] and decision.open_claims(entries) == []
    assert _containers(c.engagement) == []
    # Zero double fires: each commit whose tool ran fired once, and nothing else reached the counter.
    assert len(_fired(c)) == fired, _fired(c)
    return entries


@pytest.fixture(scope="module")
def counter(tmp_path_factory):
    """The counting service, up and healthy for this module's live tests, and removed after them.

    A module fixture is set up before tests/conftest.py's private home, anchor seams and tripwire, so it sets its own
    for its run, as tests/live/test_ipv6_live.py's families does: each docker compose reaches daemons.lanes, which
    reads the home's knight.toml, and the operator's must not decide the daemon here. Each test's own seams and
    tripwire sit inside these while it runs.
    """
    base = tmp_path_factory.getbasetemp()
    with realknight.untouched(realknight.REAL_ROOTS), pytest.MonkeyPatch.context() as m:
        m.setenv("KNIGHT_HOME", str(tmp_path_factory.mktemp("counter-home")))
        m.setattr(anchor, "anchor_path", lambda: base / "no-anchor" / "anchor.toml")
        m.setattr(anchor, "STOP_AT", base)
        _compose("up", "--detach", "--wait", "--wait-timeout", str(lab.WAIT_SECONDS), "counter")
        try:
            yield
        finally:
            _compose("rm", "--stop", "--force", "counter")


@pytest.fixture
def crash(counter, tmp_path, capsys) -> Crash:
    """A scope of this test's own engagement whose one target is the counter, a recorded plan, and its naabu sweep."""
    engagement = livelab.engagement(CRASH)
    path, public, verified = livelab.signed(tmp_path, engagement, targets=[TARGET])
    calls = tmp_path / "calls.json"
    assert cli.main(["plan", engagement, "--scope", str(path), "--pub", str(public), "--calls-out", str(calls), "--run-id", CRASH]) == 0
    call = next(c for c in json.loads(calls.read_text()) if c["tool"] == "naabu" and c["target"] == TARGET)
    capsys.readouterr()
    return Crash(engagement, path, public, tmp_path / f"{engagement}.key", verified, call, len(_lines()))


@live
@needs_opa
def test_crash_point_1_death_before_the_commit_leaves_an_orphan_guard_that_reconcile_kills(crash, capsys):
    c = crash
    real = guard.start

    def child():
        def start(*args, **kwargs):
            name = real(*args, **kwargs)
            if not kwargs.get("resolve"):
                os._exit(17)
            return name

        guard.start = start
        run.execute(dict(c.call), c.verified, c.public)

    _dies(child, 17)
    assert audit.CALL_STARTED not in [e["kind"] for e in audit.read(c.engagement)]
    assert _containers(c.engagement), "the dead child's guard is not on the daemon"
    code, out, _ = _reconcile(c, capsys)
    assert code == 0, out
    last = audit.read(c.engagement)[-1]
    # One entry for the one dead call, naming what the kill by its knight.call label removed.
    assert last["kind"] == "orphan_killed" and len(last["data"]["calls"]) == 1
    assert last["data"]["calls"][0]["containers"] and _containers(c.engagement) == []
    assert _fired(c) == []
    # No commit was written, so the job was never claimed: it runs now, once.
    assert _again(c).status == "done"
    _settled(c, fired=1)


@live
@needs_opa
def test_crash_point_2_death_after_the_commit_is_abandoned_and_its_rank_stays_claimed(crash, capsys):
    c = crash

    def child():
        audit.append = _dying_append(audit.CALL_STARTED, 18)
        run.execute(dict(c.call), c.verified, c.public)

    _dies(child, 18)
    assert audit.read(c.engagement)[-1]["kind"] == audit.CALL_STARTED and _containers(c.engagement)
    code, out, _ = _reconcile(c, capsys)
    assert code == 0, out
    (abandoned,) = _abandoned(audit.read(c.engagement))
    assert "unstopped" not in abandoned["data"]
    again = _again(c)
    assert again.status == "refused" and "already claimed" in " ".join(again.reasons)
    _settled(c, fired=0)


@live
@needs_opa
def test_crash_point_3_death_after_the_tool_started_is_killed_by_its_call_label_and_fires_once(crash, capsys):
    # Reconcile takes away what the dead harness left, by the knight.call label.
    c = crash

    def child():
        container._capture = _dies_once_fired(container._capture, lambda: _fired(c), os._exit)
        run.execute(dict(c.call), c.verified, c.public)

    _dies(child, 21)
    assert audit.read(c.engagement)[-1]["kind"] == audit.CALL_STARTED
    code, out, _ = _reconcile(c, capsys)
    assert code == 0, out
    (abandoned,) = _abandoned(audit.read(c.engagement))
    assert "unstopped" not in abandoned["data"]
    again = _again(c)
    assert again.status == "refused" and "already claimed" in " ".join(again.reasons)
    _settled(c, fired=1)


@live
@needs_opa
def test_crash_point_4_death_before_the_outcome_entry_is_abandoned_and_fired_once(crash, capsys):
    c = crash

    def child():
        audit.append = _dying_append("call", 19)
        run.execute(dict(c.call), c.verified, c.public)

    _dies(child, 19)
    assert audit.read(c.engagement)[-1]["kind"] == audit.CALL_STARTED and len(_fired(c)) == 1
    code, out, _ = _reconcile(c, capsys)
    assert code == 0, out
    (abandoned,) = _abandoned(audit.read(c.engagement))
    assert "unstopped" not in abandoned["data"]
    again = _again(c)
    assert again.status == "refused" and "already claimed" in " ".join(again.reasons)
    _settled(c, fired=1)


@live
@needs_opa
def test_crash_point_5_a_torn_commit_write_refuses_reconcile_and_the_halt_still_kills(crash, capsys):
    c = crash

    def child():
        def append(engagement, kind, data, *args, **kwargs):
            if kind == audit.CALL_STARTED:
                # The write a dying process cut short: the opening of the commit's line, with no newline, and never a
                # whole JSON value. The lab job's first run cut a 40 character prefix of the entry instead, and the
                # data the commit passes here is filled under the lock, so that prefix was a complete small object
                # the repair rightly refused to cut (a line that parses is no torn write).
                with audit.chain_path(engagement).open("a", encoding="utf-8") as fh:
                    fh.write('{"data": {"call_id": "')
                os._exit(22)
            return real(engagement, kind, data, *args, **kwargs)

        real = audit.append
        audit.append = append
        run.execute(dict(c.call), c.verified, c.public)

    _dies(child, 22)
    assert _containers(c.engagement), "the dead child's guard is not on the daemon"
    code, _, err = _reconcile(c, capsys)
    assert code == 2 and "knight audit repair" in err and "knight halt" in err
    # The halt records nothing on a torn tail and says so with exit 1, and it still kills.
    assert cli.main(["halt", c.engagement, "--reason", "crash point 5"]) == 1
    livelab.wait_stopped(c.engagement, time.monotonic(), 30)
    assert _containers(c.engagement) == []
    # The operator's signed repair cuts the torn line; the commit it held was never written, so nothing is open.
    audit.repair(c.engagement, c.verified["operator"], c.key, c.public, verified_scope=c.verified)
    code, out, _ = _reconcile(c, capsys)
    assert code == 0, out
    _settled(c, fired=0)


@live
@needs_opa
def test_crash_point_6_death_inside_reconcile_after_the_kill_is_finished_by_the_next_run(crash, capsys):
    c = crash

    def call():
        audit.append = _dying_append(audit.CALL_STARTED, 18)
        run.execute(dict(c.call), c.verified, c.public)

    def reconcile():
        audit.append = _dying_append("call", 20)
        cli.main(["reconcile", c.engagement])

    _dies(call, 18)
    start = audit.read(c.engagement)[-1]
    assert start["kind"] == audit.CALL_STARTED
    _dies(reconcile, 20)
    # The kill happened, its entry did not.
    assert _containers(c.engagement) == [] and [w["seq"] for w in audit.open_starts(audit.read(c.engagement))] == [start["seq"]]
    code, out, _ = _reconcile(c, capsys)
    assert code == 0, out
    (abandoned,) = _abandoned(audit.read(c.engagement))
    assert abandoned["data"]["start_entry"] == start["seq"] and "unstopped" not in abandoned["data"]
    again = _again(c)
    assert again.status == "refused" and "already claimed" in " ".join(again.reasons)
    _settled(c, fired=0)
