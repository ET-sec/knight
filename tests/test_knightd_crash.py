"""knightd after a death: it comes back paused, keeps every unfinished call, and never queues a
call again once that call reached its commit.

At start, before the pump takes anything, knightd reads each engagement with unfinished rows from its chain. Whether
a call reached its commit is read from the chain alone: its `call_started` entry, the commit run.py and osint.py
write (commit.py), found by the call id the queue gave it. A row with no start goes back to queued, counted in one
`sched` requeue entry per engagement; a row with a start takes the state of the outcome that names that start, the
last one, as reconcile.py reads it, and is `abandoned` when knight reconcile, run first, leaves it with none. A chain
that does not verify, or a reconcile that raises, keeps the engagement paused with its rows as they were. Every
engagement with unfinished rows is paused, so no call starts before knight continue.

The exit clause "`kill -9` restarts paused with the queue intact" runs a real knightd as a child process
(tests/knightd_child.py) on the test's short home, kills it with SIGKILL while its stub holds two calls open, and
starts a second one. Nothing but those children is ever signalled. Every child is stopped and reaped when its block
ends, however it ends, and `_reaped` checks that after each test. The other tests run knightd in this process, on
the fake container backend, so knight reconcile reaches no daemon.
"""

from __future__ import annotations

import faulthandler
import json
import os
import re
import secrets
import signal
import sqlite3
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

import fakebackend
import knightd_child as child_script
import knightd_fixtures as kf
import queue_rows
from childenv import child_env
from knight import audit, commitsvc, control, knightd, passkey, paths, queuestore, reconcile, run
from knight.queuestore import Row, SqliteQueue, Submission
from knightd_fixtures import short_home  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test", "short_home")

ENG = kf.ENGAGEMENT
CHILD = Path(__file__).resolve().parent / "knightd_child.py"
# What a commit on the fake daemon records about it, as tests/test_reconcile.py writes one.
DAEMON = {"name": "test", "host": "unix:///knight-test/docker.sock", "id": "test-daemon"}
ADDRESS = "172.18.0.2"
# Every child a test here started, for `_reaped`.
STARTED: list[subprocess.Popen[bytes]] = []


@pytest.fixture(autouse=True)
def _reaped():
    """After each test, no child it started is left running or unreaped."""
    yield
    children, STARTED[:] = list(STARTED), []
    for child in children:
        assert child.returncode is not None, f"knightd child {child.pid} was left running"
        assert knightd.process_started(child.pid) is None, f"knightd child {child.pid} is still a process"


@pytest.fixture
def signed(tmp_path):
    return kf.signed_scope(tmp_path)


# A real knightd in a child process.


def reap(child: subprocess.Popen[bytes]) -> None:
    """Kill the child with SIGKILL when it still runs, then wait for it. Only that one process is signalled."""
    if child.poll() is None:
        child.kill()
    child.wait(timeout=60)


@contextmanager
def knightd_child(mode: str, log: Path, out: Path) -> Iterator[subprocess.Popen[bytes]]:
    """A knightd child on this test's home whose run.execute is the `mode` stub of tests/knightd_child.py, reaped when
    the block ends however it ends. What it prints goes to `out`."""
    with open(out, "ab") as sink:
        child = subprocess.Popen([sys.executable, str(CHILD), mode, str(log)], env=child_env(paths.home()),
                                 stdin=subprocess.DEVNULL, stdout=sink, stderr=subprocess.STDOUT, cwd=paths.home())
    STARTED.append(child)
    try:
        yield child
    finally:
        reap(child)


def ready(child: subprocess.Popen[bytes], out: Path, seconds: float = 60) -> dict[str, Any]:
    """Wait until the child's control socket answers status as that child, then return the answer."""
    deadline = time.monotonic() + seconds
    while True:
        assert child.poll() is None, f"knightd exited {child.returncode}: {out.read_text(errors='replace')}"
        try:
            found = kf.ask({"verb": "status", "token": kf.operator_token()}, kf.control_path(), 5)
            if found.get("pid") == child.pid:
                return found
        except (OSError, ValueError):
            pass
        assert time.monotonic() < deadline, f"knightd did not answer in {seconds} seconds: {out.read_text(errors='replace')}"
        time.sleep(0.05)


def lines(log: Path) -> list[str]:
    return log.read_text(encoding="ascii").split() if log.exists() else []


# Reading and setting up the queue and the chain.


def wait_for(done: Callable[[], bool], seconds: float = 60, what: str = "the condition") -> None:
    deadline = time.monotonic() + seconds
    while not done():
        assert time.monotonic() < deadline, f"waited {seconds} seconds for {what}"
        time.sleep(0.02)


def stored(engagement: str = ENG) -> dict[str, Row]:
    """The engagement's rows by call id, as a reader of queue.db sees them."""
    reader = SqliteQueue(queuestore.queue_path())
    try:
        return {r.call_id: r for r in reader.rows(engagement)}
    finally:
        reader.close()


def counted(state: str) -> int:
    return sum(1 for r in stored().values() if r.state == state)


@contextmanager
def writer() -> Iterator[SqliteQueue]:
    """The queue opened to write by the test, with no knightd running, to leave it as a dead knightd would."""
    store = SqliteQueue(queuestore.queue_path(), writer=True)
    try:
        yield store
    finally:
        store.close()


def sched(op: str, engagement: str = ENG) -> list[dict[str, Any]]:
    return [e for e in audit.entries(engagement) if e["kind"] == commitsvc.SCHED and e["data"].get("op") == op]


def admitted(signed: tuple[Path, Path], batch: list[dict[str, Any]]) -> list[str]:
    """Admit `batch` through a knightd in this process that runs none of it, stop that knightd and take its pause flag
    away, so the queue is as a knightd that died before running a call leaves it, under epoch 1."""
    with kf.running() as daemon:
        assert kf.ask({"verb": "pause", "token": kf.operator_token(), "engagement": ENG}, kf.control_path())["refused"] == []
        found = kf.ask(kf.submit(signed, batch, kf.operator_token(), workers=1))
        assert found["refused"] == [] and len(found["admitted"]) == len(batch)
        assert daemon.epoch == 1
    assert control.clear_pause(ENG)
    return list(found["admitted"])


def start(call_id: str) -> dict[str, Any]:
    """A commit as run.execute writes it (commit.entry_data), on the fake daemon."""
    return audit.append(ENG, audit.CALL_STARTED, {
        "call_id": call_id, "run_id": "r1", "lane": "scout", "tool": "nmap", "plan": None, "daemon": dict(DAEMON),
        "target": "h0.lab.test", "address": ADDRESS, "deadline": "2099-01-01T00:00:00Z"})


def outcome(started: dict[str, Any], status: str) -> dict[str, Any]:
    """The call's own `call` entry naming its start, as run._record_call writes one."""
    d = started["data"]
    return audit.append(ENG, "call", {"call_id": d["call_id"], "status": status, "run_id": d["run_id"], "lane": d["lane"],
                                      "tool": d["tool"], "target": d["target"], "plan": None, "daemon": d["daemon"],
                                      "start_entry": started["seq"], "reasons": []})


class Seen:
    """Stands in for run.execute in this process: notes each call id it is handed and answers done."""

    def __init__(self) -> None:
        self.ids: list[str | None] = []

    def __call__(self, c: dict[str, Any], *args: Any, **kwargs: Any) -> run.Result:
        self.ids.append(kwargs.get("call_id"))
        return run.Result("done", dict(c))


def proceed(signed: tuple[Path, Path] | None = None) -> dict[str, Any]:
    """A continue at the terminal, naming the signed scope and the operator's public key in `signed` when given, as
    knight continue --scope --pub does."""
    request = {"verb": "continue", "token": kf.operator_token(), "engagement": ENG, "presence": "terminal"}
    if signed is not None:
        request.update({"scope": str(signed[0]), "pub": str(signed[1])})
    return kf.ask(request, kf.control_path())


# The tests.


def test_kill_9_knightd_restarts_paused_with_the_queue_intact(signed, tmp_path):
    """Exit clause 4."""
    held_log, done_log = tmp_path / "held.log", tmp_path / "done.log"
    first_out, second_out = tmp_path / "first.out", tmp_path / "second.out"
    with knightd_child("hold", held_log, first_out) as first:
        assert ready(first, first_out)["epoch"] == 1
        found = kf.ask(kf.submit(signed, kf.calls(50), kf.operator_token(), workers=2), timeout=120)
        assert found["refused"] == [] and len(found["admitted"]) == 50
        ids = list(found["admitted"])
        wait_for(lambda: len(lines(held_log)) == 2 and counted("leased") == 2, what="the stub to hold two calls open")
        held = lines(held_log)
        os.kill(first.pid, signal.SIGKILL)
        assert first.wait(timeout=60) == -signal.SIGKILL
    before = stored()
    assert {i for i, r in before.items() if r.state == "leased"} == set(held)
    with knightd_child("done", done_log, second_out) as second:
        status = ready(second, second_out)
        assert status["epoch"] == 2
        assert status["paused"] == {ENG: "knightd_restart"}
        rows = stored()
        # Every call id is still there, all 50 unfinished, and the two the dead knightd held are queued again.
        assert set(rows) == set(ids)
        assert [r.state for r in rows.values()] == ["queued"] * 50
        for call_id in held:
            assert (rows[call_id].lease_count, rows[call_id].epoch) == (1, None)
            assert rows[call_id].payload == before[call_id].payload is not None
        flag = control.read_pause(ENG)
        assert flag is not None and (flag["reason"], flag["client"], flag["pid"]) == ("knightd_restart", "knightd", second.pid)
        requeued = sched("requeue")
        assert [e["data"] for e in requeued] == [
            {"op": "requeue", "reason": "knightd_restart", "count": 2, "client": {"kind": "knightd", "pid": second.pid}}]
        # Paused: no call starts before continue.
        time.sleep(1.0)
        assert lines(done_log) == [] and counted("queued") == 50
        # The restart settled two calls the dead knightd took, so the continue takes a signed statement.
        assert kf.signed_continue(signed)["refused"] == []
        wait_for(lambda: counted("done") == 50, what="the 50 calls to run after continue")
        # Each call ran once, the two the dead knightd held included, since neither reached its commit.
        assert sorted(lines(done_log)) == sorted(ids)
        second.terminate()
        assert second.wait(timeout=60) == 0
    assert "Traceback" not in first_out.read_text(errors="replace") + second_out.read_text(errors="replace")


def test_a_call_that_reached_its_commit_is_never_queued_again(monkeypatch, signed):
    fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address=ADDRESS))
    seen = Seen()
    monkeypatch.setattr(run, "execute", seen)
    finished, unfinished, leased, waiting = admitted(signed, kf.calls(4))
    with writer() as store:
        for call_id in (finished, unfinished, leased):
            assert store.lease(call_id, 1)
    done_at = outcome(start(finished), "done")
    open_start = start(unfinished)
    with kf.running() as daemon:
        rows = stored()
        # The call with a start and its outcome takes that outcome; the one with a start and none is abandoned by
        # knight reconcile, run first, and takes that; only the call that never reached its commit is queued again.
        assert (rows[finished].state, rows[finished].outcome_seq) == ("done", done_at["seq"])
        abandoned = [e for e in audit.entries(ENG) if e["kind"] == "call" and e["data"].get("start_entry") == open_start["seq"]]
        assert [e["data"]["status"] for e in abandoned] == [reconcile.ABANDONED]
        assert (rows[unfinished].state, rows[unfinished].outcome_seq) == ("abandoned", abandoned[0]["seq"])
        assert rows[finished].payload is None and rows[unfinished].payload is None
        assert (rows[leased].state, rows[leased].lease_count) == ("queued", 1)
        assert (rows[waiting].state, rows[waiting].lease_count) == ("queued", 0)
        assert [e["data"]["count"] for e in sched("requeue")] == [1]
        assert daemon.holds.reason(ENG) == "knightd_restart"
        assert kf.signed_continue(signed)["refused"] == []
        wait_for(lambda: counted("done") == 3, what="the two queued calls to run")
    assert sorted(seen.ids) == sorted([leased, waiting])
    # Run again on what is now settled, a start changes nothing: the next knightd requeues nothing.
    with kf.running() as daemon:
        assert daemon.holds.reason(ENG) is None
    assert [e["data"]["count"] for e in sched("requeue")] == [1]


def test_a_crash_between_the_rows_and_the_admit_entry_records_the_entry_at_restart(monkeypatch, signed):
    seen = Seen()
    monkeypatch.setattr(run, "execute", seen)
    paths.private_dir(paths.home())
    subs: list[Submission] = []
    ids: list[str] = []
    with writer() as store:
        assert store.bump_epoch() == 1
        for _ in range(2):
            sub = Submission(sub_id=secrets.token_hex(8), engagement=ENG, run_ids=("r1",), scope_path=str(signed[0]),
                             pub_path=str(signed[1]), batch_path=None, workers=1, per_target=1, client_kind="operator",
                             payload_sha256=secrets.token_hex(32), admitted_at="2026-11-03T00:00:00+00:00")
            new = [Row(call_id=(call_id := secrets.token_hex(16)), sub_id=sub.sub_id, idx=n, engagement=ENG, run_id="r1",
                       lane="scout", tool="nmap", rank=n + 1, payload=queue_rows.document(ENG, call_id, c))
                   for n, c in enumerate(kf.calls(2))]
            assert store.enqueue(sub, new, 1000) == 2
            subs.append(sub)
            ids += [r.call_id for r in new]
    # The second died after its admit entry and before its sequence was recorded; the first before the entry.
    written = audit.append(ENG, commitsvc.SCHED, {"op": "admit", "sub_id": subs[1].sub_id, "count": 2,
                                                  "payload_sha256": subs[1].payload_sha256,
                                                  "client": {"kind": "operator", "pid": 4242}})
    with kf.running() as daemon:
        admits = sched("admit")
        assert [e["data"]["sub_id"] for e in admits] == [subs[1].sub_id, subs[0].sub_id]
        assert admits[1]["data"] == {"op": "admit", "sub_id": subs[0].sub_id, "count": 2,
                                     "payload_sha256": subs[0].payload_sha256, "submitted_by": "operator",
                                     "recovered": True, "client": {"kind": "knightd", "pid": os.getpid()}}
        assert daemon.commit.submission(subs[0].sub_id).admit_seq == admits[1]["seq"]
        assert daemon.commit.submission(subs[1].sub_id).admit_seq == written["seq"]
        assert [r.state for r in stored().values()] == ["queued"] * 4
        assert daemon.holds.reason(ENG) == "knightd_restart"
        assert seen.ids == []
        assert proceed()["refused"] == []
        wait_for(lambda: counted("done") == 4, what="both submissions to run")
    assert sorted(seen.ids) == sorted(ids)


def test_a_recovered_admit_entry_counts_the_ranks_a_loop_submission_sent_and_admission_ignored(monkeypatch, signed):
    monkeypatch.setattr(run, "execute", Seen())
    paths.private_dir(paths.home())
    calls = kf.calls(3)
    calls[1]["rank"] = 0
    calls[2]["rank"] = "2"
    with writer() as store:
        assert store.bump_epoch() == 1
        loop = Submission(sub_id=secrets.token_hex(8), engagement=ENG, run_ids=("r1",), scope_path=str(signed[0]),
                          pub_path=str(signed[1]), batch_path=None, workers=1, per_target=1, client_kind="loop",
                          payload_sha256=secrets.token_hex(32), admitted_at="2026-11-03T00:00:00+00:00",
                          ranks_ignored=1)
        mine = replace(loop, sub_id=secrets.token_hex(8), client_kind="operator", ranks_ignored=0)
        for sub in (loop, mine):
            # Admission stores no rank on a loop row, and the document keeps the one the loop sent sealed; the count
            # of ranks it ignored goes on the submission, since recovery cannot read a sealed document.
            new = [Row(call_id=(call_id := secrets.token_hex(16)), sub_id=sub.sub_id, idx=n, engagement=ENG, run_id="r1",
                       lane="scout", tool="nmap", rank=None, payload=queue_rows.document(ENG, call_id, c))
                   for n, c in enumerate(calls)]
            assert store.enqueue(sub, new, 1000) == 3
    # Both died before their admit entries. Only the first of the loop's three ranks is one admission counts.
    with kf.running():
        admits = {e["data"]["sub_id"]: e["data"] for e in sched("admit")}
        assert admits[loop.sub_id]["ranks_ignored"] == 1
        assert admits[loop.sub_id]["recovered"] is True
        assert "ranks_ignored" not in admits[mine.sub_id]


def test_a_recovered_admit_entry_counts_the_ranks_of_a_loop_submission_an_older_knightd_queued_in_plaintext(signed):
    """The test above sets the count on the submission and reads it back. Here a version 2 queue, as
    an older knightd left it and written by hand as tests/test_knightd.py `older_queue` writes one, holds a loop
    submission with no admit entry recorded and no count of its own, and its documents in plaintext with ranks 1, 0
    and "2": the recovered entry counts the one rank admission reads, from the documents themselves."""
    from test_queuestore import V2_COLUMNS, VERSION_2

    path = queuestore.queue_path()
    paths.private_dir(path.parent)
    sub_id = secrets.token_hex(8)
    raw = sqlite3.connect(path)
    raw.execute("PRAGMA journal_mode = WAL")
    with raw:
        for sql in VERSION_2:
            raw.execute(sql)
        raw.execute("UPDATE meta SET value = '1' WHERE key = 'epoch'")
        raw.execute("INSERT INTO submissions VALUES (?, ?, '[\"r1\"]', ?, ?, NULL, 1, 1, 'loop', ?, "
                    "'2026-11-01T00:00:00+00:00', NULL)", (sub_id, ENG, str(signed[0]), str(signed[1]), "0" * 64))
        for n, rank in enumerate((1, 0, "2")):
            doc = json.dumps({**kf.calls(1)[0], "rank": rank}, sort_keys=True).encode()
            raw.execute(f"INSERT INTO calls ({', '.join(V2_COLUMNS)}) VALUES ({', '.join('?' * len(V2_COLUMNS))})",
                        (secrets.token_hex(16), sub_id, n, ENG, "r1", "scout", "nmap", None, doc, "queued",
                         "behind_submission", None, 0, None, "2026-11-01T00:00:00+00:00", "P3", 300))
    raw.close()
    path.chmod(0o600)
    with kf.running() as daemon:
        assert daemon.commit.submission(sub_id).ranks_ignored == 0
        (admit,) = sched("admit")
        assert admit["data"]["sub_id"] == sub_id and admit["data"]["submitted_by"] == "loop"
        assert (admit["data"]["ranks_ignored"], admit["data"]["recovered"]) == (1, True)
        assert daemon.commit.submission(sub_id).admit_seq == admit["seq"]


def test_a_chain_that_does_not_verify_keeps_its_engagement_paused_and_names_knight_audit_repair(monkeypatch, signed, capsys):
    monkeypatch.setattr(reconcile, "reconcile", lambda *a, **k: pytest.fail("reconcile ran on a chain that does not verify"))
    ids = admitted(signed, kf.calls(3))
    with writer() as store:
        assert store.lease(ids[0], 1)
    chain = audit.chain_path(ENG)
    text = chain.read_text(encoding="utf-8").splitlines(keepends=True)
    last = json.loads(text[-1])
    last["data"]["reason"] = "rewritten"
    chain.write_text("".join(text[:-1]) + json.dumps(last) + "\n", encoding="utf-8")
    broken = chain.read_bytes()
    before = stored()
    capsys.readouterr()
    with kf.running() as daemon:
        assert daemon.holds.reason(ENG) == "chain_broken"
        assert stored() == before
    err = capsys.readouterr().err
    assert f"knight audit repair {ENG}" in err
    assert chain.read_bytes() == broken
    flag = control.read_pause(ENG)
    assert flag is not None and flag["reason"] == "chain_broken"


def test_a_failed_reconcile_keeps_the_engagement_paused_with_its_rows_untouched(monkeypatch, signed, capsys):
    def fails(engagement, clock=None):
        raise reconcile.ReconcileError("the drill's reconcile fails")

    monkeypatch.setattr(reconcile, "reconcile", fails)
    ids = admitted(signed, kf.calls(3))
    with writer() as store:
        assert store.lease(ids[0], 1) and store.lease(ids[1], 1)
    before = stored()
    capsys.readouterr()
    with kf.running() as daemon:
        assert daemon.holds.reason(ENG) == "reconcile_failed"
        assert stored() == before
        assert [before[i].state for i in ids] == ["leased", "leased", "queued"]
    assert "the drill's reconcile fails" in capsys.readouterr().err
    assert sched("requeue") == []
    flag = control.read_pause(ENG)
    assert flag is not None and flag["reason"] == "reconcile_failed"


def test_a_start_whose_lease_cannot_be_taken_keeps_the_engagement_paused_as_a_failed_reconcile(monkeypatch, signed, capsys):
    """Failed before its change: once reconcile's passes went on past a lease they could not take,
    a start left that way no longer stopped the restart. knightd finished its row as abandoned and paused the
    engagement as an ordinary restart, which one signed continue lifts, with that start open and its containers not
    looked at. Before, reconcile raised there and the engagement stayed paused as a failed reconcile; it does again,
    now after both passes ran and every entry is written."""
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address=ADDRESS))
    seen = Seen()
    monkeypatch.setattr(run, "execute", seen)
    unreached, dead, leased, waiting = admitted(signed, kf.calls(4))
    with writer() as store:
        for call_id in (unreached, dead, leased):
            assert store.lease(call_id, 1)
    not_looked_at, settled = start(unreached), start(dead)
    # What stands at the first start's lease path is a named pipe, so its lease cannot be taken.
    path = reconcile.lease_path(ENG, unreached)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.mkfifo(path, 0o600)
    orphan = secrets.token_hex(16)
    kept = fake.place(ENG, "scout", role="guard", call_id=unreached)
    gone = fake.place(ENG, "scout", role="guard", call_id=dead)
    swept = fake.place(ENG, "scout", role="guard", call_id=orphan)
    before = stored()
    capsys.readouterr()
    with kf.running() as daemon:
        assert daemon.holds.reason(ENG) == "reconcile_failed"
        # Every row is as the dead knightd left it, as when reconcile raised.
        assert stored() == before and [before[i].state for i in (unreached, dead, leased, waiting)] == ["leased", "leased", "leased", "queued"]
        assert sched("requeue") == []
        # Both passes ran to their end: the other start has its outcome, and what the orphan pass removed is recorded.
        entries = audit.entries(ENG)
        abandoned = [e["data"] for e in entries if e["kind"] == "call" and e["data"].get("status") == reconcile.ABANDONED]
        assert [(d["call_id"], d["start_entry"], d["containers_removed"]) for d in abandoned] == [(dead, settled["seq"], [gone.id])]
        (killed,) = [e["data"] for e in entries if e["kind"] == audit.ORPHAN_KILLED]
        assert [(c["call_id"], c["containers"]) for c in killed["calls"]] == [(orphan, [swept.id])]
        assert [w["seq"] for w in audit.open_starts(entries)] == [not_looked_at["seq"]]
        assert (kept.state, gone.state, swept.state) == ("running", "removed", "removed")
        err = capsys.readouterr().err
        assert "its lease could not be taken" in err and "the engagement stays paused" in err
        # Continue runs the restart again and is refused while the pipe stands, with nothing lifted.
        found = proceed()
        assert [r["reason_code"] for r in found["refused"]] == ["reconcile_failed"]
        assert daemon.holds.reason(ENG) == "reconcile_failed" and stored() == before
        flag = control.read_pause(ENG)
        assert flag is not None and flag["reason"] == "reconcile_failed"
        # The pipe removed, the same continue settles the start it could not look at, and the engagement goes on.
        path.unlink()
        assert kf.signed_continue(signed)["refused"] == []
        wait_for(lambda: counted("done") == 2, what="the two calls that never reached their commit to run")
        rows = stored()
        assert (rows[unreached].state, rows[dead].state, kept.state) == ("abandoned", "abandoned", "removed")
        assert audit.open_starts(audit.entries(ENG)) == []
    assert sorted(seen.ids) == sorted([leased, waiting])


def test_a_lease_only_the_orphan_pass_could_not_take_keeps_the_restart_paused_as_a_failed_reconcile(monkeypatch, signed, capsys):
    """The other side of the test above: a lease only the orphan pass could not take. A call with no open start whose
    lease cannot be taken is left by the orphan pass and named, and the restart stays paused as a failed reconcile,
    with no row requeued: knightd cannot tell that call from a leased row's last attempt, whose next attempt would meet
    its containers by name. The orphan pass still removes what it could and records it. (In an older Knight the restart
    went on to its ordinary pause.)"""
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address=ADDRESS))
    leased, waiting = admitted(signed, kf.calls(2))
    with writer() as store:
        assert store.lease(leased, 1)
    stuck, orphan = "a" * 32, "b" * 32
    path = reconcile.lease_path(ENG, stuck)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.mkfifo(path, 0o600)
    kept = fake.place(ENG, "scout", role="guard", call_id=stuck)
    swept = fake.place(ENG, "scout", role="guard", call_id=orphan)
    capsys.readouterr()
    with kf.running() as daemon:
        assert daemon.holds.reason(ENG) == "reconcile_failed"
        rows = stored()
        assert (rows[leased].state, rows[waiting].state) == ("leased", "queued")
        assert sched("requeue") == []
        (killed,) = [e["data"] for e in audit.entries(ENG) if e["kind"] == audit.ORPHAN_KILLED]
        assert [(c["call_id"], c["containers"]) for c in killed["calls"]] == [(orphan, [swept.id])]
        assert (kept.state, swept.state) == ("running", "removed")
        err = capsys.readouterr().err
        assert f"call {stuck} on " in err and "its lease could not be taken" in err and "the engagement stays paused" in err
    flag = control.read_pause(ENG)
    assert flag is not None and flag["reason"] == "reconcile_failed"


@pytest.mark.parametrize("why", ["lease", "daemon"])
def test_a_leased_row_whose_left_containers_the_orphan_pass_could_not_sweep_is_never_requeued(monkeypatch, signed, capsys, why):
    """knightd died with a call leased, its lookup's guard, holder and
    container up and no start written. The orphan pass could not sweep them: the call's lease could not be taken (a
    pipe stands at its path) or the daemon did not answer its listing. Requeued then, the call's next attempt runs under
    the same call id, attempt and run id, so it meets those containers by name and removes or reads them. Now the
    restart stays paused as a failed reconcile, the row stays leased and nothing is requeued or run, the containers are
    untouched, and continue is refused the same way; once a reconcile has swept them, continue requeues and runs it."""
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address=ADDRESS))
    seen = Seen()
    monkeypatch.setattr(run, "execute", seen)
    left, waiting = admitted(signed, kf.calls(2))
    with writer() as store:
        assert store.lease(left, 1)
    # What the dead attempt left: its lease file, and its lookup's three containers on the lanes daemon.
    path = reconcile.lease_path(ENG, left)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if why == "lease":
        os.mkfifo(path, 0o600)
    else:
        path.write_bytes(b"")
        fake.down = "the drill's daemon is down"
    boxes = [fake.place(ENG, "scout", role=role, run_id="r1", state=state, call_id=left)
             for role, state in (("guard", "running"), ("holder", "exited"), ("tool", "exited"))]
    before = stored()
    capsys.readouterr()
    with kf.running() as daemon:
        assert daemon.holds.reason(ENG) == "reconcile_failed"
        assert stored() == before and (before[left].state, before[waiting].state) == ("leased", "queued")
        assert sched("requeue") == [] and seen.ids == []
        assert [b.state for b in boxes] == ["running", "exited", "exited"]
        assert [e for e in audit.entries(ENG) if e["kind"] == audit.ORPHAN_KILLED] == []
        err = capsys.readouterr().err
        assert "could not sweep" in err and "the engagement stays paused" in err
        found = proceed()
        assert [r["reason_code"] for r in found["refused"]] == ["reconcile_failed"]
        assert daemon.holds.reason(ENG) == "reconcile_failed" and stored() == before and sched("requeue") == []
        assert [b.state for b in boxes] == ["running", "exited", "exited"]
        # Mended: the pipe gone or the daemon up again, the same continue sweeps the call's containers, then requeues it.
        if why == "lease":
            path.unlink()
        else:
            fake.down = None
        assert kf.signed_continue(signed)["refused"] == []
        assert [b.state for b in boxes] == ["removed", "removed", "removed"]
        (killed,) = [e["data"] for e in audit.entries(ENG) if e["kind"] == audit.ORPHAN_KILLED]
        assert [(c["call_id"], sorted(c["containers"])) for c in killed["calls"]] == [(left, sorted(b.id for b in boxes))]
        assert [e["data"]["count"] for e in sched("requeue")] == [1]
        wait_for(lambda: counted("done") == 2, what="both calls to run once the left containers were swept")
    assert sorted(seen.ids) == sorted([left, waiting])


def test_continue_after_a_failed_reconcile_settles_what_the_dead_knightd_left(monkeypatch, signed):
    fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address=ADDRESS))
    seen = Seen()
    monkeypatch.setattr(run, "execute", seen)
    real = reconcile.reconcile
    tries: list[str] = []

    def fails_once(engagement, clock=None):
        tries.append(engagement)
        if len(tries) == 1:
            raise reconcile.ReconcileError("the drill's reconcile fails once")
        return real(engagement, clock)

    monkeypatch.setattr(reconcile, "reconcile", fails_once)
    ids = admitted(signed, kf.calls(3))
    with writer() as store:
        assert store.lease(ids[0], 1) and store.lease(ids[1], 1)
    with kf.running() as daemon:
        assert daemon.holds.reason(ENG) == "reconcile_failed"
        # The first restart recorded the crash before its reconcile failed; continue runs the restart again, which
        # records nothing more, and then asks for the signed statement.
        assert kf.signed_continue(signed)["refused"] == []
        assert len(sched("crash")) == 1
        # Continue ran the restart again: the two rows the dead knightd leased, with no start, went back to queued.
        assert len(tries) == 2
        assert [e["data"]["count"] for e in sched("requeue")] == [2]
        wait_for(lambda: counted("done") == 3, what="every call to run after continue")
        assert daemon.commit.unfinished_engagements() == []
    assert sorted(seen.ids) == sorted(ids)


def test_continue_is_refused_with_the_reason_when_the_restart_fails_again(monkeypatch, signed):
    def fails(engagement, clock=None):
        raise reconcile.ReconcileError("the drill's reconcile fails")

    monkeypatch.setattr(reconcile, "reconcile", fails)
    ids = admitted(signed, kf.calls(3))
    with writer() as store:
        assert store.lease(ids[0], 1)
    before = stored()
    with kf.running() as daemon:
        found = proceed()
        assert [r["reason_code"] for r in found["refused"]] == ["reconcile_failed"]
        assert daemon.holds.reason(ENG) == "reconcile_failed"
        assert stored() == before
        assert sched("continue") == [] and sched("requeue") == []
    flag = control.read_pause(ENG)
    assert flag is not None and flag["reason"] == "reconcile_failed"


def test_continue_after_a_broken_chain_is_mended_records_the_missing_admit_and_runs_it(monkeypatch, signed):
    seen = Seen()
    monkeypatch.setattr(run, "execute", seen)
    paths.private_dir(paths.home())
    with writer() as store:
        assert store.bump_epoch() == 1
        sub = Submission(sub_id=secrets.token_hex(8), engagement=ENG, run_ids=("r1",), scope_path=str(signed[0]),
                         pub_path=str(signed[1]), batch_path=None, workers=1, per_target=1, client_kind="operator",
                         payload_sha256=secrets.token_hex(32), admitted_at="2026-11-03T00:00:00+00:00")
        new = [Row(call_id=(call_id := secrets.token_hex(16)), sub_id=sub.sub_id, idx=n, engagement=ENG, run_id="r1",
                   lane="scout", tool="nmap", rank=n + 1, payload=queue_rows.document(ENG, call_id, c))
               for n, c in enumerate(kf.calls(2))]
        assert store.enqueue(sub, new, 1000) == 2
    # The chain reads as broken at start, and is mended (knight audit repair) before continue.
    real = knightd._chain
    broken = [True]
    monkeypatch.setattr(knightd, "_chain", lambda e: None if broken[0] else real(e))
    with kf.running() as daemon:
        assert daemon.holds.reason(ENG) == "chain_broken"
        assert daemon.commit.submission(sub.sub_id).admit_seq is None
        broken[0] = False
        assert proceed()["refused"] == []
        admits = sched("admit")
        assert [e["data"]["sub_id"] for e in admits] == [sub.sub_id] and admits[0]["data"]["recovered"] is True
        assert daemon.commit.submission(sub.sub_id).admit_seq == admits[0]["seq"]
        wait_for(lambda: counted("done") == 2, what="the recovered submission to run")
    assert sorted(seen.ids) == sorted(r.call_id for r in new)


def test_continue_after_a_broken_chain_is_mended_withdraws_the_plaintext_rows_and_runs_the_sealed_ones(monkeypatch,
                                                                                                       signed):
    """Failed before its change: the start left alone the plaintext rows of an engagement whose
    chain did not verify, and the continue that settled it once the chain was mended withdrew none of them, so they
    held the engagement `payload_unreadable` and its sealed rows never ran. Now the continue's rerun of the restart
    withdraws them (`payload_unsealed`, one entry) before the pause lifts, and the sealed rows run."""
    seen = Seen()
    monkeypatch.setattr(run, "execute", seen)
    batch = kf.calls(4)
    ids = admitted(signed, batch)
    # An older knightd stored the first two documents in plaintext.
    plain = {ids[n]: json.dumps(batch[n], sort_keys=True).encode() for n in (0, 1)}
    raw = sqlite3.connect(queuestore.queue_path())
    with raw:
        for call_id, doc in plain.items():
            assert raw.execute("UPDATE calls SET payload = ? WHERE call_id = ?", (doc, call_id)).rowcount == 1
    raw.close()
    # The chain does not verify at the start, and is mended (knight audit repair) before continue.
    chain = audit.chain_path(ENG)
    whole = chain.read_bytes()
    text = whole.decode("utf-8").splitlines(keepends=True)
    last = json.loads(text[-1])
    last["data"]["tampered"] = True
    chain.write_text("".join(text[:-1]) + json.dumps(last) + "\n", encoding="utf-8")
    with kf.running() as daemon:
        assert daemon.holds.reason(ENG) == "chain_broken"
        assert [stored()[i].payload for i in plain] == list(plain.values())
        chain.write_bytes(whole)
        assert proceed()["refused"] == []
        withdrawn = sched("withdraw")
        assert [(e["data"]["reason"], e["data"]["count"]) for e in withdrawn] == [("payload_unsealed", 2)]
        rows = stored()
        for call_id in plain:
            assert (rows[call_id].state, rows[call_id].wait_reason, rows[call_id].payload) == (
                "refused", "payload_unsealed", None)
        wait_for(lambda: counted("done") == 2, what="the sealed rows to run")
        assert daemon.holds.reason(ENG) is None
    assert sorted(seen.ids) == sorted(ids[2:])


def test_a_started_row_with_no_start_in_the_chain_is_abandoned_and_not_counted_as_requeued(monkeypatch, signed):
    fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address=ADDRESS))
    ids = admitted(signed, kf.calls(3))
    with writer() as store:
        assert store.lease(ids[0], 1) and store.transition(ids[0], "started")
        assert store.lease(ids[1], 1)
    with kf.running():
        rows = stored()
        assert (rows[ids[0]].state, rows[ids[0]].outcome_seq, rows[ids[0]].payload) == ("abandoned", None, None)
        assert (rows[ids[1]].state, rows[ids[1]].lease_count) == ("queued", 1)
        assert [e["data"]["count"] for e in sched("requeue")] == [1]


# Each layer that tells a closed engagement alone, then both as knight close leaves them: its marker, its entry.
@pytest.mark.parametrize("layers", [("marker", "entry"), ("marker",), ("entry",)])
def test_a_restart_over_a_closed_engagements_rows_holds_it_and_appends_nothing(monkeypatch, signed, layers):
    monkeypatch.setattr(reconcile, "reconcile", lambda *a, **k: pytest.fail("reconcile ran on a closed engagement"))
    ids = admitted(signed, kf.calls(3))
    with writer() as store:
        assert store.lease(ids[0], 1)
    if "entry" in layers:
        audit.append(ENG, audit.CLOSED, {"shred": {"status": "complete"}})
    if "marker" in layers:
        marker = audit.closed_path(ENG)
        paths.private_dir(marker.parent)
        marker.write_text("", encoding="utf-8")
    chain = audit.chain_path(ENG).read_bytes()
    before = stored()
    # Once its verified chain holds engagement_closed, the restart purges its queued rows
    # and the one the dead knightd leased, which no knightd holds now; the marker alone
    # leaves every row as it was.
    after = {} if "entry" in layers else before
    with kf.running() as daemon:
        assert daemon.holds.reason(ENG) == "halted"
        time.sleep(4 * knightd.POLL_SECONDS)
        assert stored() == after
        assert audit.chain_path(ENG).read_bytes() == chain
        assert [r["reason_code"] for r in proceed()["refused"]] == ["halted"]
    assert audit.chain_path(ENG).read_bytes() == chain
    flag = control.read_pause(ENG)
    assert flag is not None and flag["reason"] == "halted"


def test_every_child_is_reaped(tmp_path):
    """The helper's own cleanup: a child whose test fails inside the block is killed and reaped all the same."""
    log, out = tmp_path / "held.log", tmp_path / "child.out"
    with pytest.raises(AssertionError, match="a failed assertion"):
        with knightd_child("hold", log, out) as child:
            ready(child, out)
            raise AssertionError("a failed assertion")
    assert child.returncode == -signal.SIGKILL
    assert knightd.process_started(child.pid) is None
    # A child that has already left is waited for, never signalled again.
    with knightd_child("hold", log, out) as gone:
        ready(gone, out)
        gone.terminate()
        assert gone.wait(timeout=60) == 0
    assert gone.returncode == 0


# --- An operator's flag left with knightd down is kept by the restart -------------------------


def test_an_operators_flag_written_with_knightd_down_survives_the_restart_byte_for_byte(signed):
    admitted(signed, kf.calls(3))
    doc = control.write_pause(ENG, "operator", "operator", 4242)
    flag = control.pause_path(ENG).read_bytes()
    with kf.running() as daemon:
        # The restart pauses every engagement with unfinished rows, and keeps the flag the operator left.
        assert control.pause_path(ENG).read_bytes() == flag
        assert daemon.holds.reason(ENG) == "operator"
        assert sched("pause")[-1]["data"] == {"op": "pause", "client": {"kind": "operator", "pid": 4242},
                                              "reason": "operator", "nonce": doc["nonce"]}
    assert control.pause_path(ENG).read_bytes() == flag
    assert [e["data"]["nonce"] for e in sched("pause")].count(doc["nonce"]) == 1


# --- A child whose parent is killed leaves with it --------------------------------------------

# A parent that starts the knightd child with its output in argv[1], prints the child's pid, and waits for it.
PARENT = """import subprocess, sys
with open(sys.argv[1], "ab") as sink:
    child = subprocess.Popen(sys.argv[2:], stdin=subprocess.DEVNULL, stdout=sink, stderr=subprocess.STDOUT)
print(child.pid, flush=True)
child.wait()
"""


def test_a_knightd_child_whose_parent_is_killed_leaves_with_it(tmp_path):
    """As when a pytest worker is killed before its block reaps the child: the parent goes with SIGKILL, and the
    child it started sees its parent pid change and exits, so no knightd is left running. Only those two processes
    are signalled, the child only if it outlived the check and is still the process that started."""
    out, log = tmp_path / "out.txt", tmp_path / "log.txt"
    parent = subprocess.Popen([sys.executable, "-c", PARENT, str(out), sys.executable, str(CHILD), "hold", str(log)],
                              env=child_env(paths.home()), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              cwd=paths.home())
    STARTED.append(parent)
    pid, started = 0, None
    try:
        assert parent.stdout is not None
        pid = int(parent.stdout.readline())
        started = knightd.process_started(pid)
        assert started is not None
        deadline = time.monotonic() + 60
        while True:
            assert knightd.process_started(pid) == started, f"knightd exited: {out.read_text(errors='replace')}"
            try:
                if kf.ask({"verb": "status", "token": kf.operator_token()}, kf.control_path(), 5).get("pid") == pid:
                    break
            except (OSError, ValueError):
                pass
            assert time.monotonic() < deadline, "knightd never answered status"
            time.sleep(0.05)
        reap(parent)
        deadline = time.monotonic() + 10
        while knightd.process_started(pid) is not None:
            assert time.monotonic() < deadline, f"knightd child {pid} outlived its parent"
            time.sleep(0.05)
    finally:
        reap(parent)
        assert parent.stdout is not None
        parent.stdout.close()
        if started is not None and knightd.process_started(pid) == started:
            os.kill(pid, signal.SIGKILL)


# --- A real knightd's dead man's switch, and the receiver that waits on it -----------------------
#
# The child pings every knightd_child.PING_SECONDS through its stub sender, which writes each ping to a log and opens
# no connection. The receiver here is the test's own function, the scaled form of a receiver that expects a ping every
# 60 seconds and alerts after 90 seconds of silence: inside the two minutes of a knightd's death. A ping goes on the
# first poll at least INTERVAL after the last, and the stub logs it when its thread runs, so a gap the stub sees is
# INTERVAL to INTERVAL + POLL, give or take a thread's start; the bounds allow one poll below and GRACE above.

INTERVAL = child_script.PING_SECONDS
POLL = knightd.POLL_SECONDS
GRACE = 1.5 * INTERVAL
PING_URL = "https://receiver.example.com/ping"
END_URL = "https://receiver.example.com/end"


def alerts_toml(end: bool = False) -> None:
    """The owner's receiver file, owner-only, on this test's home."""
    text = f'[deadman]\nurl = "{PING_URL}"\n' + (f'end_url = "{END_URL}"\n' if end else "")
    fd = os.open(paths.home() / "alerts.toml", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, text.encode("ascii"))
    finally:
        os.close(fd)


def pings(log: Path) -> list[tuple[float, str]]:
    """What the child's stub sender saw: the time each ping was sent and its event, in order."""
    sent = Path(f"{log}.pings")
    if not sent.exists():
        return []
    return [(float(at), event) for at, event in (line.split() for line in sent.read_text(encoding="ascii").splitlines())]


def receiver_alerts(seen: list[tuple[float, str]], now: float) -> bool:
    """The receiver's rule at `now`: once a ping has come, it alerts when the last one before `now` is an alive ping
    sent `GRACE` or more ago. An end ping tells it the run is over, so it stays quiet."""
    before = [p for p in seen if p[0] <= now]
    return bool(before) and before[-1][1] == "alive" and now - before[-1][0] >= GRACE


def gaps(seen: list[tuple[float, str]]) -> list[float]:
    alive = [at for at, event in seen if event == "alive"]
    return [b - a for a, b in zip(alive, alive[1:], strict=False)]


def held_one(signed: tuple[Path, Path], log: Path) -> None:
    found = kf.ask(kf.submit(signed, kf.calls(3), kf.operator_token(), workers=1), timeout=120)
    assert found["refused"] == [] and len(found["admitted"]) == 3
    wait_for(lambda: len(lines(log)) == 1 and counted("leased") == 1, what="the stub to hold one call open")


def test_kill_9_of_a_real_knightd_stops_its_pings_within_one_interval(signed, tmp_path):
    """Exit clause 1, the automatic half.

    Only the checks on the pings before the kill can fail: the gap checks, when a ping comes early, late or not at
    all, and the check that the receiver was quiet up to the kill, when the last gap before it reached GRACE. The
    checks after the kill cannot fail once the child is dead: a killed process sends nothing, and with every ping
    before the kill, the last one is less than GRACE before `killed + 2 * INTERVAL` only if it came after the kill.
    They state what the receiver sees, so a change to INTERVAL or GRACE that broke the clause would show there."""
    alerts_toml()
    log, out = tmp_path / "held.log", tmp_path / "child.out"
    with knightd_child("hold-ping", log, out) as child:
        ready(child, out)
        held_one(signed, log)
        wait_for(lambda: len(pings(log)) >= 4, seconds=30, what="four pings while the call is held")
        killed = time.time()
        os.kill(child.pid, signal.SIGKILL)
        assert child.wait(timeout=60) == -signal.SIGKILL
        dead = time.time()
        # Two intervals after the kill, no ping has come since it.
        time.sleep(max(0.0, killed + 2 * INTERVAL - time.time()))
        seen = pings(log)
    assert seen and {event for _, event in seen} == {"alive"}
    assert all(at < dead for at, _ in seen)
    assert all(INTERVAL - POLL <= gap < GRACE for gap in gaps(seen)), gaps(seen)
    # The receiver was quiet up to the kill and alerts no later than two intervals after it.
    assert not receiver_alerts(seen, killed)
    assert seen[-1][0] + GRACE <= killed + 2 * INTERVAL
    assert receiver_alerts(seen, killed + 2 * INTERVAL)
    assert "receiver.example.com" not in out.read_text(errors="replace")


def test_pings_keep_their_interval_while_a_call_is_held_open(signed, tmp_path):
    alerts_toml()
    log, out = tmp_path / "held.log", tmp_path / "child.out"
    with knightd_child("hold-ping", log, out) as child:
        ready(child, out)
        assert pings(log) == []
        held_one(signed, log)
        wait_for(lambda: len(pings(log)) >= 6, seconds=30, what="six pings while the call is held")
        seen = pings(log)
        # The call is still the one the stub took, and still unfinished.
        assert len(lines(log)) == 1 and counted("leased") == 1
    assert {event for _, event in seen} == {"alive"}
    assert len(gaps(seen)) >= 5
    assert all(INTERVAL - POLL <= gap < GRACE for gap in gaps(seen)), gaps(seen)
    assert not any(receiver_alerts(seen, at + gap * 0.99) for (at, _), gap in zip(seen, gaps(seen), strict=False))
    text = out.read_text(errors="replace")
    assert "knightd: dead man's switch: on" in text and "receiver.example.com" not in text


def test_a_knightd_whose_calls_finish_sends_the_end_ping_and_the_receiver_rule_stays_quiet(signed, tmp_path):
    """The engagement is paused before its calls come, so the switch pings for the queued calls of a paused
    engagement, and the calls finish only after a ping went out."""
    alerts_toml(end=True)
    log, out = tmp_path / "done.log", tmp_path / "child.out"
    with knightd_child("done-ping", log, out) as child:
        ready(child, out)
        assert kf.ask({"verb": "pause", "token": kf.operator_token(), "engagement": ENG}, kf.control_path())["refused"] == []
        found = kf.ask(kf.submit(signed, kf.calls(3), kf.operator_token(), workers=1), timeout=120)
        assert found["refused"] == [] and len(found["admitted"]) == 3
        wait_for(lambda: len(pings(log)) >= 2, seconds=30, what="two pings while the engagement is paused")
        assert lines(log) == [] and counted("queued") == 3
        assert proceed()["refused"] == []
        wait_for(lambda: counted("done") == 3, what="the three calls to finish")
        wait_for(lambda: pings(log)[-1][1] == "end", seconds=30, what="the end ping")
        ended = time.time()
        time.sleep(2 * INTERVAL)
        seen = pings(log)
        child.terminate()
        assert child.wait(timeout=60) == 0
    assert [event for _, event in seen].count("end") == 1 and seen[-1][1] == "end"
    assert all(INTERVAL - POLL <= gap < GRACE for gap in gaps(seen)), gaps(seen)
    assert not receiver_alerts(seen, ended + 2 * INTERVAL)
    assert pings(log) == seen
    text = out.read_text(errors="replace")
    assert "Traceback" not in text and "receiver.example.com" not in text


def test_a_knightd_with_no_alerts_toml_sends_no_ping(signed, tmp_path):
    log, out = tmp_path / "held.log", tmp_path / "child.out"
    with knightd_child("hold-ping", log, out) as child:
        ready(child, out)
        held_one(signed, log)
        time.sleep(2.5 * INTERVAL)
        assert counted("leased") == 1
    assert pings(log) == []
    assert not Path(f"{log}.pings").exists()
    assert "knightd: dead man's switch: off: no receiver set" in out.read_text(errors="replace")


# A restart that settles a call the dead knightd took records the crash, and only a
# statement signed as knight resume signs one continues past it. Each failed before its change, but the queued-only
# one: knightd wrote no crash entry and took the continue at the terminal.


def answered_by(crash: dict[str, Any]) -> list[dict[str, Any]]:
    return [e["data"] for e in sched("continue") if e["seq"] > crash["seq"]]


def test_continue_after_a_crash_needs_a_passkey(tmp_path):
    """Map row 2.3/13."""
    from softauth import SoftAuthenticator

    auth = SoftAuthenticator()
    folder = tmp_path / "scope"
    folder.mkdir()
    signed = kf.passkey_scope(folder, auth)
    held_log, done_log = tmp_path / "held.log", tmp_path / "done.log"
    first_out, second_out = tmp_path / "first.out", tmp_path / "second.out"
    with knightd_child("hold", held_log, first_out) as first:
        assert ready(first, first_out)["epoch"] == 1
        found = kf.ask(kf.submit(signed, kf.calls(6), kf.operator_token(), workers=2), timeout=120)
        assert found["refused"] == [] and len(found["admitted"]) == 6
        ids = list(found["admitted"])
        wait_for(lambda: len(lines(held_log)) == 2 and counted("leased") == 2, what="the stub to hold two calls open")
        os.kill(first.pid, signal.SIGKILL)
        assert first.wait(timeout=60) == -signal.SIGKILL
    with knightd_child("done", done_log, second_out) as second:
        status = ready(second, second_out)
        assert status["epoch"] == 2 and status["paused"] == {ENG: "knightd_restart"}
        (crash,) = sched("crash")
        assert crash["data"] == {"op": "crash", "taken": 2, "client": {"kind": "knightd", "pid": second.pid}}
        # The crash is recorded before anything settles what the dead knightd held.
        (requeued,) = sched("requeue")
        assert crash["seq"] < requeued["seq"]
        # At the terminal, the continue is refused, naming the crash entry and this knightd's epoch, and no call starts.
        found = proceed()
        assert [r["reason_code"] for r in found["refused"]] == ["passkey_required"]
        assert found["crash_entry"] == {"seq": crash["seq"], "hash": crash["hash"]} and found["epoch"] == 2
        time.sleep(1.0)
        assert lines(done_log) == [] and counted("queued") == 6 and sched("continue") == []
        # The key file alone does not sign for a scope that lists an approver.
        found = kf.signed_continue(signed)
        assert [r["reason_code"] for r in found["refused"]] == ["signature_refused"]
        assert lines(done_log) == [] and sched("continue") == []
        # Signed with the key file and the passkey, it lets the engagement go, and the entry names who signed.
        found = kf.signed_continue(signed, passkey_signer=auth.signer())
        assert found["refused"] == [] and found["paused"] is False
        (entry,) = answered_by(crash)
        assert {k: entry[k] for k in ("presence", "signer", "signer_name", "crash_seq")} == {
            "presence": "signed", "signer": "webauthn", "signer_name": "laptop", "crash_seq": crash["seq"]}
        # The entry keeps the statement, the pair's document and the passkey's own answer, its four fields and no more, since every
        # reader checks the answer again under the scope in force (audit.touched).
        assert len(entry["signature_sha256"]) == 64 and isinstance(entry["statement"], str) and set(entry["passkey"]) == set(passkey.ASSERTION_FIELDS)
        assert set(entry["signature"]) == {"format", "ed25519", "mldsa65"}
        wait_for(lambda: counted("done") == 6, what="the six calls to run after the signed continue")
        assert sorted(lines(done_log)) == sorted(ids)
        second.terminate()
        assert second.wait(timeout=60) == 0
    assert "Traceback" not in first_out.read_text(errors="replace") + second_out.read_text(errors="replace")


def test_a_restart_with_only_queued_calls_writes_no_crash_entry_and_continues_at_the_terminal(monkeypatch, signed):
    """A knightd that died holding no call leaves no crash. Passes before the change too; it keeps
    the crash entry to restarts that settle a taken call."""
    seen = Seen()
    monkeypatch.setattr(run, "execute", seen)
    ids = admitted(signed, kf.calls(3))
    with kf.running() as daemon:
        assert daemon.holds.reason(ENG) == "knightd_restart"
        assert sched("crash") == []
        assert proceed()["refused"] == []
        wait_for(lambda: counted("done") == 3, what="the three calls to run")
    assert sorted(seen.ids) == sorted(ids)
    assert [e["data"]["presence"] for e in sched("continue")] == ["terminal"]


def test_a_crash_under_an_operator_pause_still_needs_the_signed_continue(monkeypatch, signed):
    """A pause flag of any reason never hides the crash: the operator's own flag, written while knightd was down,
    holds the engagement under its reason, and the continue still needs the signed statement."""
    fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address=ADDRESS))
    seen = Seen()
    monkeypatch.setattr(run, "execute", seen)
    ids = admitted(signed, kf.calls(3))
    with writer() as store:
        assert store.lease(ids[0], 1)
    flag = control.write_pause(ENG, control.DEFAULT_REASON, "operator", 4242)
    with kf.running() as daemon:
        assert daemon.holds.reason(ENG) == flag["reason"] != "knightd_restart"
        (crash,) = sched("crash")
        assert crash["data"]["taken"] == 1
        found = proceed()
        assert [r["reason_code"] for r in found["refused"]] == ["passkey_required"]
        assert found["crash_entry"]["seq"] == crash["seq"]
        assert seen.ids == [] and control.read_pause(ENG) == flag
        assert kf.signed_continue(signed)["refused"] == []
        assert [e["crash_seq"] for e in answered_by(crash)] == [crash["seq"]]
        wait_for(lambda: counted("done") == 3, what="the three calls to run")
    assert sorted(seen.ids) == sorted(ids)


def test_a_crash_a_second_restart_leaves_unanswered_still_needs_the_signed_continue(monkeypatch, signed):
    """The restart that settled the crash wrote its entry, and nobody continued; the next restart finds only queued
    calls and writes none, and still asks for the statement, naming the first entry and its own epoch."""
    fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address=ADDRESS))
    seen = Seen()
    monkeypatch.setattr(run, "execute", seen)
    ids = admitted(signed, kf.calls(3))
    with writer() as store:
        assert store.lease(ids[0], 1)
    with kf.running() as daemon:
        assert daemon.epoch == 2
        (crash,) = sched("crash")
    assert [r.state for r in stored().values()] == ["queued"] * 3
    with kf.running() as daemon:
        assert daemon.epoch == 3 and daemon.holds.reason(ENG) == "knightd_restart"
        assert sched("crash") == [crash]
        found = proceed()
        assert [r["reason_code"] for r in found["refused"]] == ["passkey_required"]
        assert found["crash_entry"] == {"seq": crash["seq"], "hash": crash["hash"]} and found["epoch"] == 3
        assert seen.ids == []
        assert kf.signed_continue(signed)["refused"] == []
        wait_for(lambda: counted("done") == 3, what="the three calls to run")
        # One more call, admitted under a pause, waits for the third restart.
        assert kf.ask({"verb": "pause", "token": kf.operator_token(), "engagement": ENG},
                      kf.control_path())["refused"] == []
        found = kf.ask(kf.submit(signed, kf.calls(1), kf.operator_token(), workers=1))
        assert found["refused"] == [] and len(found["admitted"]) == 1
        (last,) = found["admitted"]
    assert sorted(seen.ids) == sorted(ids)
    assert control.clear_pause(ENG)
    # Answered, the crash asks no more: the third restart holds the queued call for a continue, and the terminal
    # alone is enough for it, with no crash entry written, once it names the signed scope and the operator's public
    # key, by which the answer is verified. Without them the answer counts for nothing, and the
    # signed continue is asked.
    with kf.running() as daemon:
        assert daemon.epoch == 4 and daemon.holds.reason(ENG) == "knightd_restart"
        assert [r["reason_code"] for r in proceed()["refused"]] == ["passkey_required"]
        found = proceed(signed)
        assert found["refused"] == [] and "crash_entry" not in found
        assert sched("crash") == [crash]
        wait_for(lambda: counted("done") == 4, what="the call the third restart held to run")
    assert sorted(seen.ids) == sorted([*ids, last])


# --- SIGUSR1 writes every thread's stack to knightd's log -----------------------------

# What faulthandler writes for each thread: a header, then one line a frame naming the file, the line and the function.
# A collection running when the signal came adds one line under the current thread's header.
DUMP_LINE = (r'(Current thread|Thread) 0x[0-9a-f]+( \[[^\]\n]*\])? \(most recent call first\):'
             r'|  File "[^"\n]+", line \d+ in [\w<>.]+'
             r'|  <no Python frame>'
             r'|  Garbage-collecting'
             r'|  \.\.\.')
HEADER = "(most recent call first):"
# What Python 3.14's faulthandler writes when its walk meets a thread that is ending: `<freed thread state>` ends the
# dump there, and `<invalid frame>`, `<freed frame>` or a frame with `???` for its file, line or function stand for one
# it could not read. A dump can also stop after a thread's header with no mark at all, which SETTLE_SECONDS catches.
# The thread that ends is the control socket's connection thread that answered the test's own status request just
# before the signal (flakes.md row 26: a done child's first dump held only `<freed thread state>`, and the old wait sat
# 30 seconds on that one signal). The same walk can kill knightd with SIGSEGV, which no resend recovers, so `quiet`
# waits for that thread to end before every signal.
CUT = re.compile(r"^\s*<(?!no Python frame>)[^>\n]*>$|^  File \?\?\?|, line \?\?\? in |\bin \?\?\?$", re.MULTILINE)
# A thread's header with no frame line under it: the walk stopped there with no mark. Every line faulthandler writes
# under a header is indented two spaces, `<no Python frame>` and `Garbage-collecting` included.
BARE = re.compile(r"\(most recent call first\):\n(?!  )")
# How long a dump with fewer headers than asked for and no mark must stay unchanged before it counts as ended.
SETTLE_SECONDS = 1.0
# How long a dump that holds every header asked for, or a `CUT` mark, must stay unchanged before it counts as ended:
# the last header asked for can come before the walk has reached its last thread, which may still be cut, and a mark
# can be followed by a SIGSEGV on the next thread.
WHOLE_SETTLE_SECONDS = 0.2
# How long a signal may bring no header at all before it is sent again: faulthandler drops a signal that reaches
# another thread while a dump is still being written.
NO_DUMP_SECONDS = 5.0
# How long knightd's threads and output must stay as they are before a signal is sent.
QUIET_SECONDS = 0.3


def core_dumping(pid: int) -> bool:
    """Whether the kernel is writing `pid`'s core now (`CoreDumping:` in /proc/<pid>/status, Linux 4.15 and later);
    False where it cannot tell."""
    try:
        status = Path(f"/proc/{pid}/status").read_text(encoding="ascii", errors="replace")
    except OSError:
        return False
    return re.search(r"^CoreDumping:\s*1$", status, re.MULTILINE) is not None


def died(child: subprocess.Popen[bytes], wrote: str) -> int | None:
    """The child's exit status, or None while it runs. A SIGSEGV is its own named failure, never sent for again: a
    product fault, counted in flakes.md as one. `wrote` is what the child wrote since the last signal, for the
    message, since the dump that ended it may have been taken as ended before the process was reaped. While the kernel
    hands a dying process's core to a collector (`core_pattern` a pipe, as apport's is), the process cannot be reaped
    and `poll` says it runs, so a child the kernel marks `CoreDumping` is waited for first."""
    code = child.poll()
    if code is None and core_dumping(child.pid):
        try:
            code = child.wait(timeout=120)
        except subprocess.TimeoutExpired:
            code = None
    if code == -signal.SIGSEGV:
        pytest.fail(f"KNIGHTD SIGSEGV IN THE STACK DUMP: knightd died with SIGSEGV inside Python's all-threads "
                    f"faulthandler dump ({sys.version.split()[0]}); docs/events.md 'The stack dump'. It wrote: "
                    f"{wrote[-1500:]!r}", pytrace=False)
    return code


def quiet(child: subprocess.Popen[bytes], out: Path, wrote: str = "", sent: bool = False, seconds: float = 30) -> None:
    """Wait until knightd's threads and its output have stayed as they are for `QUIET_SECONDS`, and, where the kernel
    lists its threads by name (Linux on Python 3.14, which names them), no connection thread of a socket is alive: the
    listener of the control socket is `knightd-control`, and a connection's thread is `knightd-control-connection`, cut
    by the kernel to the same 15 characters. A dump sent while such a thread ends can be cut or kill knightd. `sent`
    is whether a signal came before, and `wrote` what the child wrote since it, for a failure to show."""
    tasks = Path(f"/proc/{child.pid}/task")
    deadline = time.monotonic() + seconds
    seen: tuple[object, ...] = ()
    since = time.monotonic()
    names: list[str] = []
    while True:
        code = died(child, wrote)
        assert code is None, (f"knightd exited {code} {'after the last SIGUSR1' if sent else 'before SIGUSR1'}, "
                              f"having written: {wrote[-1500:]!r}")
        names = []
        if tasks.is_dir():
            for task in sorted(tasks.iterdir()):
                try:
                    names.append((task / "comm").read_text(encoding="utf-8", errors="replace").strip())
                except OSError:
                    names.append("(ended)")
        now = time.monotonic()
        state = (out.stat().st_size, tuple(names))
        if state != seen:
            seen, since = state, now
        connected = names.count("knightd-control") > 1 or "knightd-intake-" in names
        if not connected and now - since >= QUIET_SECONDS:
            return
        assert now < deadline, f"knightd's threads or output did not settle in {seconds} seconds: {names}"
        time.sleep(0.02)


def dumped(child: subprocess.Popen[bytes], out: Path, before: int, threads: int, seconds: float = 30) -> str:
    """The text the child wrote to `out` past byte `before` once a dump there has ended: it holds `threads` thread
    headers, or faulthandler marked it cut (`CUT`), and has not changed for `WHOLE_SETTLE_SECONDS`, or it holds at
    least one header and has not changed for `SETTLE_SECONDS`. With no header after `NO_DUMP_SECONDS` it returns what
    there is, for `dump` to send again. The child must still run while it is waited for; a failure says what it
    wrote."""
    start = time.monotonic()
    deadline = start + seconds
    size, since = -1, start
    while True:
        found = out.read_bytes()[before:].decode("utf-8", errors="replace")
        code = died(child, found)
        assert code is None, f"knightd exited {code} on SIGUSR1, having written: {found[-1500:]!r}"
        now = time.monotonic()
        if len(found) != size:
            size, since = len(found), now
        still = now - since
        if found.endswith("\n") and ((still >= WHOLE_SETTLE_SECONDS
                                      and (found.count(HEADER) >= threads or CUT.search(found)))
                                     or (HEADER in found and still >= SETTLE_SECONDS)):
            return found
        if HEADER not in found and now - start >= NO_DUMP_SECONDS:
            return found
        assert now < deadline, (f"waited {seconds} seconds for a stack dump of {threads} threads; after the signal "
                                f"knightd wrote {len(found)} bytes: {found[-1500:]!r}")
        time.sleep(0.02)


def dump(child: subprocess.Popen[bytes], out: Path, threads: int, named: tuple[str, ...]) -> str:
    """Send the child SIGUSR1, each time once it is `quiet`, until one whole dump, with `threads` headers and no `CUT`
    mark, names every function in `named`, and return that dump. The socket answers a moment before the main thread
    reaches its loop, so a first dump may come before it does, and a dump cut short is sent for again."""
    deadline = time.monotonic() + 60
    signals = 0
    text = ""
    while True:
        quiet(child, out, text, signals > 0)
        before = out.stat().st_size
        os.kill(child.pid, signal.SIGUSR1)
        signals += 1
        text = dumped(child, out, before, threads)
        mark = CUT.search(text) or BARE.search(text)
        if text.count(HEADER) >= threads and mark is None and all(f" in {name}\n" in text for name in named):
            # A process the kernel was still dumping when the dump stopped growing dies here, by name.
            code = died(child, text)
            assert code is None, f"knightd exited {code} on SIGUSR1, having written: {text[-1500:]!r}"
            return text
        assert time.monotonic() < deadline, (
            f"no whole dump of {threads} threads naming {named} after {signals} signals in 60 seconds; the last held "
            f"{text.count(HEADER)} headers, mark {mark.group(0).strip() if mark else None!r}: {text[-1500:]!r}")


def test_sigusr1_to_a_real_knightd_writes_every_thread_stack_and_it_keeps_running(signed, tmp_path):
    log, out = tmp_path / "held.log", tmp_path / "child.out"
    with knightd_child("hold", log, out) as child:
        ready(child, out)
        held_one(signed, log)
        # The main thread's loop, the pump, the sockets' threads and the worker the stub holds: every one is named.
        text = dump(child, out, 4, ("serve", "execute"))
        assert "Current thread 0x" in text and text.count("Thread 0x") >= 4, text
        # It keeps running: it still answers status as itself, and a second signal writes a second dump.
        assert child.poll() is None
        assert ready(child, out)["pid"] == child.pid
        dump(child, out, 4, ("serve", "execute"))
        assert child.poll() is None and counted("leased") == 1
    # The stop signals are as they were: a knightd that dumped its stacks still stops with status 0 on SIGTERM. The held
    # call above was leased when its knightd was killed, so this one starts with the engagement paused and runs none.
    done_log, done_out = tmp_path / "done.log", tmp_path / "done.out"
    with knightd_child("done", done_log, done_out) as child:
        ready(child, done_out)
        dump(child, done_out, 3, ("serve",))
        child.terminate()
        assert child.wait(timeout=60) == 0
    assert "Traceback" not in out.read_text(errors="replace") + done_out.read_text(errors="replace")


def test_the_stack_dump_names_no_argument_or_target(signed, tmp_path):
    log, out = tmp_path / "held.log", tmp_path / "child.out"
    with knightd_child("hold", log, out) as child:
        ready(child, out)
        held_one(signed, log)
        text = dump(child, out, 4, ("serve", "execute"))
        assert child.poll() is None
    # The held call's target, the operator's token, the scope and the home are in the process; none is in the dump.
    for canary in ("lab.test", kf.operator_token(), str(signed[0]), str(paths.home()), lines(log)[0]):
        assert canary not in text, canary
    # Every line is a thread header or a frame: a file, a line number and a function name, and no value. A line of
    # knightd's own log may fall between two threads of the dump, since both go to its standard error.
    assert re.search(DUMP_LINE, text)
    for line in text.splitlines():
        if line and not line.startswith("knightd: "):
            assert re.fullmatch(DUMP_LINE, line), line


def test_the_handler_is_removed_when_main_returns(monkeypatch, capfd):
    """knightd.main takes SIGUSR1 for the stack dump while it runs and gives it back as it found it, whether the start
    fails or the daemon exits."""
    previous = signal.getsignal(signal.SIGUSR1)
    held: list[bool] = []

    def failed_start(stop: knightd.Stop) -> knightd.Daemon:
        # While main runs, the dump is registered: unregistering it here says so, and it is put back for main's finally.
        held.append(faulthandler.unregister(signal.SIGUSR1))
        faulthandler.register(signal.SIGUSR1, all_threads=True)
        raise knightd.KnightdError("the test's start stops here")

    monkeypatch.setattr(knightd, "start", failed_start)
    assert knightd.main([]) == 2
    assert held == [True]
    assert "the test's start stops here" in capfd.readouterr().err
    # Once main has returned nothing is registered for SIGUSR1, and the handler it found is back.
    assert faulthandler.unregister(signal.SIGUSR1) is False
    assert signal.getsignal(signal.SIGUSR1) == previous
