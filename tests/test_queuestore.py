"""The queue admitted calls wait in: tests/queue_contract.py run against `SqliteQueue` and the
in-memory reference, then what only the file does.

The SQLite store lives at `$KNIGHT_HOME/queue/queue.db` in each test's own home. Its Time Machine exclusion runs
`tmutil` on macOS, so every test here points `queuestore.TMUTIL` at None or at a fake and the attribute call at a
recorder: no test reaches the machine's Time Machine or sets an attribute it did not ask for.
"""

from __future__ import annotations

import os
import plistlib
import sqlite3
import stat
import subprocess
import warnings

import pytest

import memqueue
import queue_contract
from knight import queuestore
from knight.queuestore import QueueError, SqliteQueue
from queue_contract import ENGAGEMENT, rows, submission


@pytest.fixture(autouse=True)
def _no_time_machine(monkeypatch):
    def refuse(*_a, **_kw):
        raise AssertionError("a test set the backup exclusion attribute it did not ask for")

    monkeypatch.setattr(queuestore, "TMUTIL", None)
    monkeypatch.setattr(queuestore, "_setxattr", refuse)


def writer() -> SqliteQueue:
    return SqliteQueue(queuestore.queue_path(), writer=True)


class TestSqliteQueue(queue_contract.QueueContract):
    def make(self) -> queuestore.QueueStore:
        path = queuestore.queue_path()
        for name in (path.name, path.name + "-wal", path.name + "-shm"):
            (path.parent / name).unlink(missing_ok=True)
        return SqliteQueue(path, writer=True)


class TestMemQueue(queue_contract.QueueContract):
    def make(self) -> queuestore.QueueStore:
        return memqueue.MemQueue()


def test_pragmas_are_on(monkeypatch) -> None:
    store = writer()
    got = {name: store._db.execute(f"PRAGMA {name}").fetchone()[0] for name, _, _ in queuestore.PRAGMAS}
    assert got == {"journal_mode": "wal", "synchronous": 2, "fullfsync": 1, "checkpoint_fullfsync": 1, "secure_delete": 1,
                   "foreign_keys": 1, "busy_timeout": 5000, "journal_size_limit": 0}
    store.close()
    # A setting SQLite does not keep refuses the open, naming it.
    monkeypatch.setattr(queuestore, "PRAGMAS", (*queuestore.PRAGMAS, ("cache_size", "-2000", "-4000")))
    with pytest.raises(QueueError, match="cache_size"):
        writer()


def test_the_queue_file_and_folder_are_owner_only() -> None:
    store = writer()
    sub = submission()
    assert store.enqueue(sub, rows(sub, 3), cap=10) == 3
    path = queuestore.queue_path()
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    for name in (path.name, path.name + "-wal", path.name + "-shm"):
        found = path.parent / name
        assert found.exists(), name
        assert stat.S_IMODE(found.stat().st_mode) == 0o600, name
        assert found.stat().st_uid == os.geteuid()
    store.close()
    # A queue file others can read, or a folder others can enter, refuses to open.
    path.chmod(0o640)
    with pytest.raises(QueueError, match="owner"):
        writer()
    path.chmod(0o600)
    path.parent.chmod(0o750)
    with pytest.raises(QueueError, match="owner"):
        writer()
    path.parent.chmod(0o700)
    # A link in the queue file's place is never followed.
    target = path.parent.parent / "elsewhere.db"
    for name in (path.name, path.name + "-wal", path.name + "-shm"):
        (path.parent / name).unlink(missing_ok=True)
    path.symlink_to(target)
    with pytest.raises(QueueError):
        writer()
    assert not target.exists()


def test_a_reader_cannot_write() -> None:
    store = writer()
    sub = submission()
    new = rows(sub, 2)
    assert store.enqueue(sub, new, cap=10) == 2
    reader = SqliteQueue(queuestore.queue_path())
    other = submission()
    attempts = (
        lambda: reader.enqueue(other, rows(other, 1), cap=10),
        lambda: reader.lease(new[0].call_id, 1),
        lambda: reader.transition(new[0].call_id, "done"),
        lambda: reader.requeue_older(5),
        lambda: reader.bump_epoch(),
        lambda: reader.admit_seq(sub.sub_id, 1),
        lambda: reader.wait(sub.sub_id, "behind_submission"),
    )
    for attempt in attempts:
        with pytest.raises(QueueError, match="read only"):
            attempt()
    # The connection under it is read only too.
    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        reader._db.execute("UPDATE calls SET state = 'done'")
    assert [r.state for r in store.rows()] == ["queued", "queued"]
    assert store.bump_epoch() == 1
    reader.close()
    store.close()


def test_a_reader_sees_rows_a_writer_committed() -> None:
    store = writer()
    reader = SqliteQueue(queuestore.queue_path())
    assert reader.rows() == []
    sub = submission()
    new = rows(sub, 3)
    assert store.enqueue(sub, new, cap=10) == 3
    assert [r.call_id for r in reader.rows()] == [r.call_id for r in new]
    assert store.lease(new[0].call_id, 1) and store.transition(new[0].call_id, "done")
    assert reader.counts(ENGAGEMENT)["done"] == 1 and reader.counts(ENGAGEMENT)["queued"] == 2
    assert reader.unfinished_engagements() == [ENGAGEMENT]
    # With the writer gone, a new reader still reads what it committed.
    store.close()
    reader.close()
    again = SqliteQueue(queuestore.queue_path())
    assert [r.state for r in again.rows()] == ["done", "queued", "queued"]
    again.close()


def test_a_reader_of_a_missing_queue_refuses() -> None:
    with pytest.raises(QueueError, match="no queue"):
        SqliteQueue(queuestore.queue_path())
    assert not queuestore.queue_path().exists()


def _dies(fn, code):
    """Run `fn` in a child process that must leave by os._exit(code), as tests/test_reconcile.py `_dies` does."""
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


def test_a_child_killed_inside_enqueue_leaves_nothing() -> None:
    writer().close()
    sub = submission()
    new = rows(sub, 4 * queuestore.CHUNK)

    def child():
        real = SqliteQueue._insert_chunk
        done = []

        def insert(self, chunk):
            real(self, chunk)
            done.append(len(chunk))
            if len(done) == 3:
                os._exit(19)

        SqliteQueue._insert_chunk = insert
        writer().enqueue(sub, new, cap=10_000)

    _dies(child, 19)
    store = writer()
    assert store.rows() == [] and store.submission(sub.sub_id) is None
    assert store._db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    # The same submission goes in whole afterwards.
    assert store.enqueue(sub, new, cap=10_000) == len(new)
    store.close()


def test_an_unknown_schema_version_refuses_to_open() -> None:
    writer().close()
    raw = sqlite3.connect(queuestore.queue_path())
    with raw:
        raw.execute("UPDATE meta SET value = '2' WHERE key = 'schema'")
    raw.close()
    with pytest.raises(QueueError, match="schema version '2'"):
        writer()
    with pytest.raises(QueueError, match="schema version '2'"):
        SqliteQueue(queuestore.queue_path())


def _tmutil(monkeypatch, status=0):
    """subprocess.run as a fake tmutil sees it: the argument lists it was given, answering with `status`."""
    seen: list[list[str]] = []

    def run(argv, **kw):
        seen.append(list(argv))
        assert kw.get("check") is False and kw.get("timeout")
        return subprocess.CompletedProcess(argv, status, "", "tmutil said no" if status else "")

    monkeypatch.setattr(queuestore, "TMUTIL", "/usr/bin/tmutil")
    monkeypatch.setattr(queuestore.subprocess, "run", run)
    return seen


def test_the_queue_and_its_folder_are_kept_out_of_time_machine(monkeypatch) -> None:
    seen = _tmutil(monkeypatch)
    store = writer()
    path = queuestore.queue_path()
    assert seen == [["/usr/bin/tmutil", "addexclusion", str(path.parent)], ["/usr/bin/tmutil", "addexclusion", str(path)]]
    assert store.not_excluded == []
    store.close()
    # A reader asks nothing.
    seen.clear()
    SqliteQueue(path).close()
    assert seen == []


def test_when_tmutil_cannot_exclude_the_backup_attribute_is_set(monkeypatch) -> None:
    _tmutil(monkeypatch, status=1)
    marked: list[tuple[str, str, bytes]] = []
    monkeypatch.setattr(queuestore, "_setxattr", lambda path, name, value: marked.append((path, name, value)))
    store = writer()
    path = queuestore.queue_path()
    value = plistlib.dumps("com.apple.backupd", fmt=plistlib.FMT_BINARY)
    assert marked == [(str(path.parent), queuestore.EXCLUDE_ATTRIBUTE, value), (str(path), queuestore.EXCLUDE_ATTRIBUTE, value)]
    assert queuestore.EXCLUDE_ATTRIBUTE == "com.apple.metadata:com_apple_backup_excludeItem"
    assert store.not_excluded == []
    store.close()

    # When the attribute cannot be set either, the store still opens and names each path it could not exclude.
    def refuse(path, name, value):
        raise OSError(1, "Operation not permitted")

    monkeypatch.setattr(queuestore, "_setxattr", refuse)
    store = writer()
    assert len(store.not_excluded) == 2 and all("tmutil exited 1" in why and "Operation not permitted" in why
                                                 for why in store.not_excluded)
    store.close()


def test_without_time_machine_nothing_is_excluded(monkeypatch) -> None:
    def run(*_a, **_kw):
        raise AssertionError("tmutil was run where there is no Time Machine")

    monkeypatch.setattr(queuestore.subprocess, "run", run)
    store = writer()
    assert store.not_excluded == []
    store.close()
