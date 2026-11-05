"""The scheduler's records: every dispatch writes one `sched` entry naming its snapshot frame
before the call is handed to a worker, a deferral is written only when a call's reason changes, and the frames are
kept in a journal that holds no target.

Each test runs a real commit service over its own Knight home and a scheduler whose clock is a number the test moves.
Nothing here runs a call: a call "starts" when `pick_for` hands it to a worker. The queue's writer and the journal ask
Time Machine to leave them out of backups, so every test points `queuestore.TMUTIL` at None or at a fake.
"""

from __future__ import annotations

import dataclasses
import json
import os
import secrets
import stat
import subprocess
import threading
import zlib
from collections.abc import Iterator
from typing import Any

import pytest

import queue_rows
from knight import audit, commitsvc, control, decide, decision, paths, pump, queuestore, sched, schedjournal
from knight.commitsvc import CommitService
from knight.queuestore import Row, SqliteQueue, Submission

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

ENG = "eng-sched"
CLIENT = {"kind": "operator", "pid": 4242}
TARGETS = ("198.51.100.23", "web.example.test", "203.0.113.9", "mail.example.test")


@pytest.fixture(autouse=True)
def _no_time_machine(monkeypatch):
    monkeypatch.setattr(queuestore, "TMUTIL", None)


@pytest.fixture
def service() -> Iterator[CommitService]:
    svc = CommitService()
    svc.start()
    try:
        yield svc
    finally:
        svc.stop()


class Clock:
    def __init__(self) -> None:
        self.now = 1_000.0

    def __call__(self) -> float:
        return self.now


class Unwritten:
    """Stands in for the pump's callback: each engagement whose record could not be written, and why."""

    def __init__(self) -> None:
        self.seen: list[tuple[str, str]] = []

    def __call__(self, engagement: str, why: str) -> None:
        self.seen.append((engagement, why))


def submission(engagement: str = ENG, workers: int = 4, per_target: int = 1) -> Submission:
    return Submission(sub_id=secrets.token_hex(8), engagement=engagement, run_ids=("r1",), scope_path="/scope.yaml",
                      pub_path="/scope.pub", batch_path=None, workers=workers, per_target=per_target,
                      client_kind="operator", payload_sha256=secrets.token_hex(32), admitted_at="")


def rows(sub: Submission, count: int, targets: tuple[str, ...] = TARGETS, extra: dict[str, Any] | None = None,
         wait_reason: str | None = None) -> list[Row]:
    out = []
    for i in range(count):
        call = {"engagement": sub.engagement, "run_id": "r1", "lane": "recon", "tool": "nmap",
                "target": targets[i % len(targets)], **(extra or {})}
        call_id = secrets.token_hex(16)
        out.append(Row(call_id=call_id, sub_id=sub.sub_id, idx=i, engagement=sub.engagement, run_id="r1", lane="recon",
                       tool="nmap", rank=None, payload=queue_rows.document(sub.engagement, call_id, call),
                       wait_reason=wait_reason))
    return out


def admitted(svc: CommitService, count: int, engagement: str = ENG, **kwargs: Any) -> tuple[Submission, list[Row]]:
    """A submission admitted through the service, and its rows as the queue holds them, in index order, each document
    opened as the pump opens it before it hands them to the scheduler."""
    sub = submission(engagement)
    new = rows(sub, count, **kwargs)
    assert svc.admit(sub, new, cap=10_000, client=CLIENT).admitted
    return sub, queue_rows.in_memory(svc.queued(sub.sub_id, 10_000))


def recording(svc: CommitService, slots: int, clock: Clock | None = None) -> tuple[sched.Scheduler, Unwritten]:
    unwritten = Unwritten()
    scheduler = sched.Scheduler(slots, clock or Clock())
    scheduler.record(svc, unwritten)
    return scheduler, unwritten


def now(scheduler: sched.Scheduler, sub: Submission) -> int | None:
    return scheduler.pick_for(sub.sub_id, lambda: True)


def scheds(engagement: str = ENG, op: str | None = None) -> list[dict[str, Any]]:
    found = [e["data"] for e in audit.entries(engagement) if e["kind"] == commitsvc.SCHED]
    return [d for d in found if op is None or d["op"] == op]


def journal_files() -> dict[str, bytes]:
    folder = schedjournal.folder()
    return {p.name: p.read_bytes() for p in sorted(folder.iterdir())} if folder.exists() else {}


def test_every_dispatch_writes_one_sched_record_before_the_call_starts(service):
    sub, queued = admitted(service, 6)
    ids = [r.call_id for r in queued]
    scheduler, unwritten = recording(service, 2)
    scheduler.add(sub, queued)
    started: list[str] = []
    while len(started) < len(ids):
        n = now(scheduler, sub)
        assert n is not None
        # Handed to a worker only once its dispatch entry is in the chain and its frame is in the journal.
        written = [d for d in scheds(op="dispatch") if d["call_id"] == ids[n]]
        assert len(written) == 1
        (entry,) = written
        assert entry["frame"] + ".frame" in journal_files()
        assert entry["class"] == "P3" and entry["why"] == decide.SHARE and entry["rules"] == decide.DECIDE_RULES == "3"
        assert type(entry["tick"]) is int and entry["client"] == {"kind": "knightd", "pid": os.getpid()}
        scheduler.took(ids[n])
        started.append(ids[n])
        scheduler.finished(ids[n])
    # A started call waits no more, so its row names no reason.
    assert all(r.wait_reason is None for r in service.rows(ENG))
    # One entry for each start and no other: each call was started once.
    assert sorted(d["call_id"] for d in scheds(op="dispatch")) == sorted(ids)
    assert unwritten.seen == []
    # The entries come in the order decide() started them, and each names the call after it that waited.
    dispatched = scheds(op="dispatch")
    assert dispatched[0]["runner_up"] == dispatched[2]["call_id"]


def test_a_deferral_is_written_only_when_the_reason_changes(service):
    sub, queued = admitted(service, 4)
    ids = [r.call_id for r in queued]
    scheduler, _ = recording(service, 1)
    # The last row is handed over already waiting for capacity, so its first deferral, for capacity, writes nothing.
    scheduler.add(sub, [*queued[:3], dataclasses.replace(queued[3], wait_reason=decide.CAPACITY)])

    def deferred() -> list[tuple[str, str]]:
        return [(d["call_id"], d["reason"]) for d in scheds(op="defer")]

    assert deferred() == [(ids[1], "capacity"), (ids[2], "capacity")]
    assert [r.wait_reason for r in service.queued(sub.sub_id, 10)] == [None, "capacity", "capacity", None]
    # Another tick with the same reasons writes nothing.
    n = now(scheduler, sub)
    assert n == 0
    scheduler.took(ids[0])
    assert deferred() == [(ids[1], "capacity"), (ids[2], "capacity")]
    # A hold changes every reason, and a release changes it back: one entry each time, each followed by its row.
    scheduler.set_held({ENG})
    assert deferred()[2:] == [(ids[1], "held"), (ids[2], "held"), (ids[3], "held")]
    assert [r.wait_reason for r in service.queued(sub.sub_id, 10)] == [None, "held", "held", "held"]
    scheduler.set_held(())
    assert deferred()[5:] == [(ids[1], "capacity"), (ids[2], "capacity"), (ids[3], "capacity")]
    for entry in scheds(op="defer"):
        assert set(entry) == {"op", "call_id", "reason", "frame", "client"}
        assert entry["frame"] + ".frame" in journal_files()
    scheduler.finished(ids[0])


def test_only_the_first_deferrals_of_a_tick_are_written(service):
    # A deferral costs one chain entry, so a tick writes those of the calls nearest to starting and no more.
    window = sched.DEFER_WINDOW
    sub, queued = admitted(service, 2 * window + 10, targets=tuple(f"h{i}.example.test" for i in range(60)))
    scheduler, _ = recording(service, 1)
    scheduler.add(sub, queued)
    order = [r.call_id for r in queued]
    assert [d["call_id"] for d in scheds(op="defer")] == order[1:1 + window]
    n = now(scheduler, sub)
    assert n == 0
    # took() runs one tick. The calls already written keep their reason and write nothing, so the window takes the
    # next calls whose reason changed, and no more.
    scheduler.took(order[n])
    assert [d["call_id"] for d in scheds(op="defer")][window:] == order[1 + window:1 + 2 * window]
    # finished() runs the next tick, which writes the rest.
    scheduler.finished(order[n])
    assert [d["call_id"] for d in scheds(op="defer")][2 * window:] == order[1 + 2 * window:]


def test_a_held_engagement_whose_reasons_are_unchanged_leaves_the_window_to_a_call_whose_reason_changed(service):
    # Twenty calls of a held engagement come first in order, each already recorded as held. Their deferrals write
    # nothing, so they take no place in the window, and the later call of another engagement has its reason written.
    held_sub, held = admitted(service, sched.DEFER_WINDOW + 4)
    other, beside = admitted(service, 2, engagement="eng-other")
    scheduler, unwritten = recording(service, 1)
    scheduler.set_held({ENG})
    scheduler.add(held_sub, [dataclasses.replace(r, wait_reason=decide.HELD) for r in held])
    assert scheds(op="defer") == []
    scheduler.add(other, beside)
    assert [(d["call_id"], d["reason"]) for d in scheds("eng-other", op="defer")] == [(beside[1].call_id, "capacity")]
    assert scheds(op="defer") == [] and unwritten.seen == []
    n = now(scheduler, other)
    assert n == 0
    scheduler.took(beside[0].call_id)
    scheduler.finished(beside[0].call_id)


def test_a_dispatch_whose_record_cannot_be_written_starts_no_call_and_holds_the_engagement(service, monkeypatch,
                                                                                          capsys):
    sub, queued = admitted(service, 2)
    other, beside = admitted(service, 1, engagement="eng-other")
    real = audit.append

    def refused(engagement, kind, data, *args, **kwargs):
        if engagement == ENG and kind == commitsvc.SCHED and data.get("op") == "dispatch":
            raise audit.AuditError("the disk is full")
        return real(engagement, kind, data, *args, **kwargs)

    monkeypatch.setattr(audit, "append", refused)
    scheduler, unwritten = recording(service, 4)
    scheduler.add(sub, queued)
    scheduler.add(other, beside)
    # Nothing of the engagement is handed out; the other engagement's call starts.
    assert now(scheduler, sub) is None
    assert now(scheduler, other) == 0
    assert [e for e, _ in unwritten.seen] == [ENG]
    assert "the disk is full" in unwritten.seen[0][1]
    assert scheduler.snapshot().held == frozenset({0})
    assert {r.call_id for r in service.queued(sub.sub_id, 10)} == {r.call_id for r in queued}
    assert scheds(op="dispatch") == []
    assert [d["call_id"] for d in scheds("eng-other", op="dispatch")] == [beside[0].call_id]
    # Later ticks start nothing of it and ask again for nothing while it stays held.
    scheduler.took(beside[0].call_id)
    scheduler.finished(beside[0].call_id)
    assert now(scheduler, sub) is None and len(unwritten.seen) == 1

    # Under the pump, the engagement is held sched_unwritten and run/knightd.log names it.
    holds = control.Holds()
    again = sched.Scheduler(4, Clock())
    runner = pump.Pump(service, holds, again)
    again.add(sub, queue_rows.in_memory(service.queued(sub.sub_id, 10)))
    assert now(again, sub) is None
    assert holds.reason(ENG) == pump.SCHED_UNWRITTEN == "sched_unwritten"
    err = capsys.readouterr().err
    assert f"engagement {ENG} is held" in err and "the disk is full" in err
    # The pump's own sync of the holds keeps it held, and a continue's release lets it start again.
    runner.sync_held()
    assert now(again, sub) is None
    monkeypatch.setattr(audit, "append", real)
    holds.release(ENG)
    runner.sync_held()
    assert now(again, sub) is not None


def test_a_failed_journal_write_starts_no_call(service, monkeypatch):
    sub, queued = admitted(service, 2)

    def full(path, data):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(paths, "write_private", full)
    monkeypatch.setattr(paths, "replace_private", full)
    scheduler, unwritten = recording(service, 2)
    scheduler.add(sub, queued)
    assert now(scheduler, sub) is None
    assert [e for e, _ in unwritten.seen] == [ENG] and "No space left" in unwritten.seen[0][1]
    # No entry names a frame the journal does not hold, and every row stays queued and unleased.
    assert scheds(op="dispatch") == [] and scheds(op="defer") == []
    assert all(r.state == "queued" and r.lease_count == 0 for r in service.queued(sub.sub_id, 10))
    assert journal_files() == {}


def test_the_journal_holds_no_target_engagement_or_call_document_text(service):
    canaries = [f"canary-{secrets.token_hex(6)}" for _ in range(4)]
    engagement = f"eng-{canaries[0]}"
    targets = (f"{canaries[1]}.example.test", "198.51.100.77")
    sub, queued = admitted(service, 8, engagement=engagement, targets=targets,
                           extra={"args": [f"--script={canaries[2]}"], "run_id": canaries[3]})
    other, beside = admitted(service, 3, targets=targets)
    scheduler, _ = recording(service, 2)
    scheduler.add(sub, queued)
    scheduler.add(other, beside)
    for _ in range(3):
        n = now(scheduler, sub)
        if n is not None:
            scheduler.took(queued[n].call_id)
            scheduler.finished(queued[n].call_id)
    scheduler.set_held({engagement})
    scheduler.set_held(())
    files = journal_files()
    assert any(name.endswith(".frame") for name in files) and any(name.endswith(".block") for name in files)
    for name, data in files.items():
        plain = zlib.decompress(data)
        for text in (*canaries, engagement, *targets, ENG, "nmap", "recon", "--script"):
            assert text.encode() not in data and text.encode() not in plain, (name, text)
    for eng in (engagement, ENG):
        for entry in scheds(eng, op="dispatch") + scheds(eng, op="defer"):
            text = json.dumps(entry)
            assert not any(c in text for c in (*canaries, *targets, "nmap"))


def test_the_journal_folder_and_files_are_owner_only_and_excluded_from_backups(service, monkeypatch):
    seen: list[list[str]] = []

    def tmutil(argv, **kwargs):
        seen.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(queuestore, "TMUTIL", "/usr/bin/tmutil")
    monkeypatch.setattr(subprocess, "run", tmutil)
    folder = paths.home() / "journal-drill" / "sched"
    journal = schedjournal.Journal(folder)
    assert seen == [["/usr/bin/tmutil", "addexclusion", str(folder)]]
    assert journal.not_excluded == []
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700 and stat.S_IMODE(folder.parent.stat().st_mode) == 0o700
    sub, queued = admitted(service, 3)
    scheduler = sched.Scheduler(1, Clock())
    frames: list[schedjournal.Frame] = []

    class Keep:
        def dispatch(self, engagement, start, frame, tick):
            frames.append(frame)

        def defer(self, engagement, deferral, frame):
            frames.append(frame)

    scheduler.record(Keep(), Unwritten())
    scheduler.add(sub, queued)
    for frame in frames:
        journal.write(frame)
    names = sorted(p.name for p in folder.iterdir())
    assert names and all(stat.S_IMODE((folder / n).stat().st_mode) == 0o600 for n in names)
    # The service's own journal sits beside queue.db, and knightd says at start what Time Machine could not leave out.
    assert schedjournal.folder() == queuestore.queue_path().parent / "sched"
    assert stat.S_IMODE(schedjournal.folder().stat().st_mode) == 0o700
    # A folder others can reach is refused.
    shared = paths.home() / "shared" / "sched"
    shared.mkdir(parents=True, mode=0o755)
    shared.chmod(0o755)
    with pytest.raises(schedjournal.JournalError, match="owner-only"):
        schedjournal.Journal(shared)


def test_a_frame_for_5000_waiting_calls_stays_under_4_kib_after_the_first_for_its_submission(service, capsys):
    sub, queued = admitted(service, 5000, targets=tuple(f"h{i}.example.test" for i in range(50)))
    scheduler, unwritten = recording(service, 8)
    scheduler.add(sub, queued)
    first = journal_files()
    (block,) = [n for n in first if n.endswith(".block")]
    sizes: list[int] = []
    for _ in range(6):
        n = now(scheduler, sub)
        assert n is not None
        before = set(journal_files())
        scheduler.took(queued[n].call_id)
        scheduler.finished(queued[n].call_id)
        new = {name: data for name, data in journal_files().items() if name not in before}
        assert new and all(name.endswith(".frame") for name in new)
        sizes += [len(data) for data in new.values()]
    assert unwritten.seen == []
    assert max(sizes) < 4096, sizes
    with capsys.disabled():
        print(f"\nframe sizes: first block {len(first[block])} bytes, later frames {sorted(sizes)} bytes")


def test_sched_dispatch_entries_name_no_target_and_stay_under_16_kib(service):
    sub, queued = admitted(service, 40)
    scheduler, _ = recording(service, 4)
    scheduler.add(sub, queued)
    for _ in range(4):
        n = now(scheduler, sub)
        assert n is not None
        scheduler.took(queued[n].call_id)
    entries = [e for e in audit.entries(ENG) if e["kind"] == commitsvc.SCHED and e["data"]["op"] in ("dispatch", "defer")]
    assert {e["data"]["op"] for e in entries} == {"dispatch", "defer"}
    for entry in entries:
        text = json.dumps(entry)
        assert len(text.encode()) < commitsvc.SCHED_MAX_BYTES
        assert not any(target in text for target in TARGETS)
        assert commitsvc.check_sched(entry["data"]) == entry["data"]
        if entry["data"]["op"] == "dispatch":
            assert set(entry["data"]) == {"op", "call_id", "class", "why", "runner_up", "frame", "tick", "rules", "client"}
    # The service refuses a start or a deferral that is not decide()'s.
    frame = schedjournal.Frame(sha="0" * 64, body=b"{}", blocks=())
    with pytest.raises(commitsvc.CommitError):
        service.dispatch(ENG, decide.Start(queued[9].call_id, "P9", decide.SHARE, None), frame, 1)
    with pytest.raises(commitsvc.CommitError):
        service.defer(ENG, decide.Defer(queued[9].call_id, "the target is busy"), frame)
    for n in range(4):
        scheduler.finished(queued[n].call_id)


def test_a_sched_entry_never_makes_a_plan_stale(service):
    sub, queued = admitted(service, 3)
    head = audit.entries(ENG)[-1]
    scheduler, _ = recording(service, 1)
    scheduler.add(sub, queued)
    entries = audit.entries(ENG)
    assert [e["data"]["op"] for e in entries[head["seq"] + 1:]] == ["dispatch", "defer", "defer"]
    assert decision.moved(entries, {"seq": head["seq"], "hash": head["hash"]}) == []


def test_only_the_commit_thread_writes_the_journal(service, monkeypatch):
    seen: dict[str, set[str]] = {}

    def watch(owner, name):
        real = getattr(owner, name)

        def wrapper(*args, **kwargs):
            seen.setdefault(name, set()).add(threading.current_thread().name)
            return real(*args, **kwargs)

        monkeypatch.setattr(owner, name, wrapper)

    for owner, name in ((paths, "write_private"), (paths, "replace_private"), (audit, "append"),
                        (SqliteQueue, "set_wait"), (schedjournal.Journal, "write")):
        watch(owner, name)
    sub, queued = admitted(service, 12)
    seen.clear()
    scheduler, unwritten = recording(service, 3)
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            while (n := scheduler.pick_for(sub.sub_id, lambda: False)) is not None:
                scheduler.took(queued[n].call_id)
                scheduler.finished(queued[n].call_id)
        except BaseException as exc:  # noqa: BLE001 - reported below on the test's thread
            errors.append(exc)

    scheduler.add(sub, queued)
    workers = [threading.Thread(target=worker, name=f"worker-{n}") for n in range(3)]
    for w in workers:
        w.start()
    scheduler.set_held({ENG})
    scheduler.set_held(())
    for w in workers:
        w.join(30)
    assert errors == [] and unwritten.seen == []
    assert {"write_private", "append", "set_wait", "write"} <= set(seen)
    assert all(names == {commitsvc.THREAD} for names in seen.values()), seen


def test_replay_refuses_a_journal_file_that_is_a_fifo_or_too_large_without_reading_it_whole(tmp_path):
    # Failed before its change, as the read of a FIFO blocked for good and
    # an oversized file was read and uncompressed whole.
    where = tmp_path / "sched"
    where.mkdir(mode=0o700)
    fifo = "a" * 64
    os.mkfifo(where / f"{fifo}.frame", 0o600)
    found: list[BaseException] = []

    def read() -> None:
        try:
            schedjournal.recorded(fifo, where)
        except BaseException as exc:  # noqa: BLE001 - the test reads what was raised
            found.append(exc)

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    reader.join(2)
    if reader.is_alive():
        # Let the blocked open go, so the thread ends.
        os.close(os.open(where / f"{fifo}.frame", os.O_WRONLY | os.O_NONBLOCK))
        reader.join(2)
        pytest.fail("the read of a FIFO in the journal blocked")
    assert isinstance(found[0], schedjournal.JournalError) and "not a regular file" in str(found[0])
    # A file over the size a journal file may take is refused before it is read.
    big = "b" * 64
    with open(where / f"{big}.frame", "wb") as handle:
        handle.truncate(schedjournal.MAX_PACKED + 1)
    with pytest.raises(schedjournal.JournalError, match="over the"):
        schedjournal.recorded(big, where)
    # A small file that uncompresses past the limit is refused once the limit is reached.
    bomb = "c" * 64
    (where / f"{bomb}.frame").write_bytes(zlib.compress(b"0" * (schedjournal.MAX_DATA + 1), 9))
    with pytest.raises(schedjournal.JournalError, match="uncompresses to more than"):
        schedjournal.recorded(bomb, where)


def test_a_journal_file_another_user_owns_is_refused_and_no_read_uncompresses_past_the_limit(tmp_path, monkeypatch):
    # The owner check and the bound on what one read uncompresses, each pinned on its own.
    path = tmp_path / f"{'d' * 64}.frame"
    path.write_bytes(zlib.compress(b"{}"))
    asked: list[Any] = []
    real = zlib.decompressobj

    class Bounded:
        def __init__(self) -> None:
            self.inner = real()

        def decompress(self, data: bytes, max_length: int = 0) -> bytes:
            asked.append(max_length)
            return self.inner.decompress(data, max_length)

        def __getattr__(self, name: str) -> Any:
            return getattr(self.inner, name)

    monkeypatch.setattr(schedjournal.zlib, "decompressobj", Bounded)
    assert schedjournal._unpacked(path) == b"{}"
    assert asked == [schedjournal.MAX_DATA + 1]
    mine = os.geteuid()
    monkeypatch.setattr(schedjournal.os, "geteuid", lambda: mine + 1)
    with pytest.raises(schedjournal.JournalError, match="not a regular file this user owns"):
        schedjournal._unpacked(path)
