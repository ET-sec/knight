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
from dataclasses import replace

import pytest

import memqueue
import queue_contract
import queue_rows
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
        raw.execute("UPDATE meta SET value = '0' WHERE key = 'schema'")
    raw.close()
    with pytest.raises(QueueError, match="schema version '0'"):
        writer()
    with pytest.raises(QueueError, match="schema version '0'"):
        SqliteQueue(queuestore.queue_path())


# --- Schema version 2 adds each row's priority class and cost --------------------------------------

# The queue file as an older Knight wrote it, schema version 1, word for word.
VERSION_1 = (
    "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "CREATE TABLE submissions (sub_id TEXT PRIMARY KEY, engagement TEXT NOT NULL, run_ids TEXT NOT NULL, "
    "scope_path TEXT NOT NULL, pub_path TEXT NOT NULL, batch_path TEXT, workers INTEGER NOT NULL, "
    "per_target INTEGER NOT NULL, client_kind TEXT NOT NULL, payload_sha256 TEXT NOT NULL, admitted_at TEXT NOT NULL, "
    "admit_seq INTEGER)",
    "CREATE TABLE calls (call_id TEXT PRIMARY KEY CHECK (length(call_id) = 32), sub_id TEXT NOT NULL REFERENCES "
    "submissions, idx INTEGER NOT NULL, engagement TEXT NOT NULL, run_id TEXT NOT NULL, lane TEXT NOT NULL, "
    "tool TEXT NOT NULL, rank INTEGER, state TEXT NOT NULL CHECK (state IN ('queued', 'leased', 'started', 'done', "
    "'failed', 'halted', 'refused', 'abandoned')), wait_reason TEXT, "
    "epoch INTEGER, lease_count INTEGER NOT NULL DEFAULT 0, payload BLOB, outcome_seq INTEGER, "
    "updated_at TEXT NOT NULL, UNIQUE (sub_id, idx))",
    "CREATE INDEX calls_engagement_state ON calls (engagement, state)",
    "INSERT INTO meta (key, value) VALUES ('schema', '1'), ('epoch', '0')",
)
V1_COLUMNS = ("call_id", "sub_id", "idx", "engagement", "run_id", "lane", "tool", "rank", "payload", "state", "wait_reason",
              "epoch", "lease_count", "outcome_seq", "updated_at")


def version_1_file(schema: str = "1") -> list[tuple[object, ...]]:
    """A queue file as an older Knight left it: a write-ahead log, epoch 4, two submissions, one row in every state; its rows."""
    path = queuestore.queue_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    raw = sqlite3.connect(path)
    raw.execute("PRAGMA journal_mode = WAL")
    sub_a, sub_b = submission(), submission()
    with raw:
        for sql in VERSION_1:
            raw.execute(sql)
        raw.execute("UPDATE meta SET value = ? WHERE key = 'schema'", (schema,))
        raw.execute("UPDATE meta SET value = '4' WHERE key = 'epoch'")
        for sub, seq in ((sub_a, 11), (sub_b, None)):
            raw.execute("INSERT INTO submissions VALUES (?, ?, '[\"r1\"]', '/scope.yaml', '/scope.pub', NULL, 4, 1, "
                        "'operator', ?, '2026-11-01T00:00:00+00:00', ?)", (sub.sub_id, sub.engagement, "0" * 64, seq))
        kept = []
        for n, state in enumerate(queuestore.STATES):
            final = state in queuestore.FINAL
            kept.append((f"{n:032x}", sub_a.sub_id if n < 5 else sub_b.sub_id, n, ENGAGEMENT, "r1", "scout", "nmap",
                         n + 1 if n % 3 else None, None if final else f'{{"idx": {n}}}'.encode(), state,
                         "behind_submission" if state == "queued" else None, None if state == "queued" else 3,
                         0 if state == "queued" else 2, 40 + n if final else None, f"2026-11-01T00:00:0{n}+00:00"))
        raw.executemany(f"INSERT INTO calls ({', '.join(V1_COLUMNS)}) VALUES ({', '.join('?' * len(V1_COLUMNS))})", kept)
    raw.close()
    path.chmod(0o600)
    return kept


def _schema_of(path, table: str = "calls") -> tuple[str, list[tuple[object, ...]]]:
    raw = sqlite3.connect(path)
    try:
        version = raw.execute("SELECT value FROM meta WHERE key = 'schema'").fetchone()[0]
        return version, raw.execute(f"PRAGMA table_info({table})").fetchall()
    finally:
        raw.close()


def test_a_version_1_queue_file_is_upgraded_in_place_and_keeps_every_row(monkeypatch) -> None:
    kept = version_1_file()
    path = queuestore.queue_path()
    before = _schema_of(path)
    assert before[0] == "1" and len(before[1]) == len(V1_COLUMNS)
    # An upgrade that fails part way leaves the file as it was: both columns and the version go in one transaction.
    upgrade = queuestore.UPGRADE_1
    monkeypatch.setattr(queuestore, "UPGRADE_1", (*upgrade, "ALTER TABLE calls ADD COLUMN cost INTEGER"))
    with pytest.raises(QueueError, match="upgrade"):
        writer()
    assert _schema_of(path) == before
    monkeypatch.setattr(queuestore, "UPGRADE_1", upgrade)
    store = writer()
    assert _schema_of(path)[0] == "3"
    assert store._db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    got = store.rows()
    assert [tuple(getattr(r, c) for c in V1_COLUMNS) for r in got] == kept
    assert {(r.priority_class, r.cost) for r in got} == {("P3", 0)}
    assert store.epoch() == 4 and store.submission(got[0].sub_id).admit_seq == 11  # type: ignore[union-attr]
    # The upgraded table is the table a new file gets, and it takes new rows of every class.
    sub = submission()
    assert store.enqueue(sub, [replace(r, priority_class="P2", cost=900) for r in rows(sub, 2)], cap=100) == 2
    assert [(r.priority_class, r.cost) for r in store.rows()][-2:] == [("P2", 900), ("P2", 900)]
    with pytest.raises(sqlite3.IntegrityError):
        store._db.execute("UPDATE calls SET priority_class = 'P9' WHERE call_id = ?", (got[0].call_id,))
    store.close()
    upgraded = _schema_of(path)[1]
    for name in (path.name, path.name + "-wal", path.name + "-shm"):
        (path.parent / name).unlink(missing_ok=True)
    writer().close()
    assert _schema_of(path) == ("3", upgraded)
    # Opened again, the upgraded file is version 3 and changes no more.
    writer().close()


def test_a_reader_still_opens_a_version_1_file() -> None:
    kept = version_1_file()
    path = queuestore.queue_path()
    before = path.read_bytes()
    reader = SqliteQueue(path)
    got = reader.rows()
    assert [tuple(getattr(r, c) for c in V1_COLUMNS) for r in got] == kept
    assert {(r.priority_class, r.cost) for r in got} == {("P3", 0)}
    assert [r.call_id for r in reader.next_queued(got[0].sub_id, 10)] == [kept[0][0]]
    assert reader.counts(ENGAGEMENT) == dict.fromkeys(queuestore.STATES, 1)
    assert reader.queued_submissions() == [got[0].sub_id] and reader.epoch() == 4
    with pytest.raises(QueueError, match="read only"):
        reader.wait(got[0].sub_id, None)
    reader.close()
    # The reader changed nothing: the file is still version 1, column for column.
    assert path.read_bytes() == before
    assert _schema_of(path)[0] == "1" and len(_schema_of(path)[1]) == len(V1_COLUMNS)


# --- Schema version 3 adds each row's alias, dedup key and expiry ------------------

# The calls table as a later Knight wrote it, schema version 2, word for word; its other tables are version 1's.
VERSION_2 = (
    *VERSION_1[:2],
    "CREATE TABLE calls (call_id TEXT PRIMARY KEY CHECK (length(call_id) = 32), sub_id TEXT NOT NULL REFERENCES "
    "submissions, idx INTEGER NOT NULL, engagement TEXT NOT NULL, run_id TEXT NOT NULL, lane TEXT NOT NULL, "
    "tool TEXT NOT NULL, rank INTEGER, state TEXT NOT NULL CHECK (state IN ('queued', 'leased', 'started', 'done', "
    "'failed', 'halted', 'refused', 'abandoned')), wait_reason TEXT, "
    "epoch INTEGER, lease_count INTEGER NOT NULL DEFAULT 0, payload BLOB, outcome_seq INTEGER, "
    "updated_at TEXT NOT NULL, priority_class TEXT NOT NULL DEFAULT 'P3' CHECK (priority_class IN ('P1', 'P2', 'P3', "
    "'P4')), cost INTEGER NOT NULL DEFAULT 0, UNIQUE (sub_id, idx))",
    VERSION_1[3],
    "INSERT INTO meta (key, value) VALUES ('schema', '2'), ('epoch', '0')",
)
V2_COLUMNS = (*V1_COLUMNS, "priority_class", "cost")


def version_2_file() -> list[tuple[object, ...]]:
    """A queue file as the next Knight left it: version 1's rows, each with a class and a cost; its rows."""
    path = queuestore.queue_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    raw = sqlite3.connect(path)
    raw.execute("PRAGMA journal_mode = WAL")
    sub_a, sub_b = submission(), submission()
    with raw:
        for sql in VERSION_2:
            raw.execute(sql)
        raw.execute("UPDATE meta SET value = '4' WHERE key = 'epoch'")
        for sub, seq in ((sub_a, 11), (sub_b, None)):
            raw.execute("INSERT INTO submissions VALUES (?, ?, '[\"r1\"]', '/scope.yaml', '/scope.pub', NULL, 4, 1, "
                        "'operator', ?, '2026-11-01T00:00:00+00:00', ?)", (sub.sub_id, sub.engagement, "0" * 64, seq))
        kept = []
        for n, state in enumerate(queuestore.STATES):
            final = state in queuestore.FINAL
            kept.append((f"{n:032x}", sub_a.sub_id if n < 5 else sub_b.sub_id, n, ENGAGEMENT, "r1", "scout", "nmap",
                         n + 1 if n % 3 else None, None if final else f'{{"idx": {n}}}'.encode(), state,
                         "behind_submission" if state == "queued" else None, None if state == "queued" else 3,
                         0 if state == "queued" else 2, 40 + n if final else None, f"2026-11-01T00:00:0{n}+00:00",
                         queuestore.PRIORITY_CLASSES[n % 4], 60 * n))
        raw.executemany(f"INSERT INTO calls ({', '.join(V2_COLUMNS)}) VALUES ({', '.join('?' * len(V2_COLUMNS))})", kept)
    raw.close()
    path.chmod(0o600)
    return kept


def _remove_queue() -> None:
    path = queuestore.queue_path()
    for name in (path.name, path.name + "-wal", path.name + "-shm"):
        (path.parent / name).unlink(missing_ok=True)


def test_a_version_2_queue_file_is_upgraded_in_place_and_keeps_every_row(monkeypatch) -> None:
    kept = version_2_file()
    path = queuestore.queue_path()
    before = (_schema_of(path), _schema_of(path, "submissions"))
    assert before[0][0] == "2" and len(before[0][1]) == len(V2_COLUMNS)
    # An upgrade that fails part way leaves the file as it was: every column and the version go in one transaction.
    upgrade = queuestore.UPGRADE_2
    monkeypatch.setattr(queuestore, "UPGRADE_2", (*upgrade, "ALTER TABLE calls ADD COLUMN dedup_key TEXT"))
    with pytest.raises(QueueError, match="upgrade"):
        writer()
    assert (_schema_of(path), _schema_of(path, "submissions")) == before
    monkeypatch.setattr(queuestore, "UPGRADE_2", upgrade)
    store = writer()
    assert _schema_of(path)[0] == "3"
    assert store._db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    got = store.rows()
    assert [tuple(getattr(r, c) for c in V2_COLUMNS) for r in got] == kept
    assert {(r.target_alias, r.dedup_key, r.approval_expires) for r in got} == {(None, None, None)}
    subs = [store.submission(s) for s in dict.fromkeys(r.sub_id for r in got)]
    assert [(s.admit_seq, s.ranks_ignored) for s in subs] == [(11, 0), (None, 0)]  # type: ignore[union-attr]
    assert store.epoch() == 4
    # The upgraded file takes new rows with every new field.
    sub = replace(submission(), ranks_ignored=3)
    new = [replace(r, target_alias="a" * 64, dedup_key="b" * 64, approval_expires="2026-11-05T00:00:00Z")
           for r in rows(sub, 2)]
    assert store.enqueue(sub, new, cap=100) == 2
    assert store.rows()[-2:] == [replace(n, updated_at=r.updated_at) for n, r in zip(new, store.rows()[-2:], strict=True)]
    assert store.submission(sub.sub_id) == sub
    store.close()
    # The upgraded tables are the tables a new file gets.
    upgraded = (_schema_of(path), _schema_of(path, "submissions"))
    _remove_queue()
    writer().close()
    assert (_schema_of(path), _schema_of(path, "submissions")) == upgraded
    writer().close()
    assert (_schema_of(path), _schema_of(path, "submissions")) == upgraded


def test_a_reader_still_opens_version_1_and_version_2_files() -> None:
    path = queuestore.queue_path()
    for make, columns, version in ((version_1_file, V1_COLUMNS, "1"), (version_2_file, V2_COLUMNS, "2")):
        _remove_queue()
        kept = make()
        before = path.read_bytes()
        reader = SqliteQueue(path)
        got = reader.rows()
        assert [tuple(getattr(r, c) for c in columns) for r in got] == kept
        assert {(r.target_alias, r.dedup_key, r.approval_expires) for r in got} == {(None, None, None)}
        assert [r.call_id for r in reader.next_queued(got[0].sub_id, 10)] == [kept[0][0]]
        assert reader.submission(got[0].sub_id).ranks_ignored == 0  # type: ignore[union-attr]
        assert reader.unfinished_costs() == [(ENGAGEMENT, None, r.cost) for r in got if r.state in queuestore.UNFINISHED]
        with pytest.raises(QueueError, match="read only"):
            reader.purge(ENGAGEMENT)
        reader.close()
        # The reader changed nothing: the file is still its version, column for column.
        assert path.read_bytes() == before
        assert _schema_of(path)[0] == version and len(_schema_of(path)[1]) == len(columns)


def test_a_version_4_file_refuses_to_open() -> None:
    version_1_file(schema="4")
    path = queuestore.queue_path()
    before = _schema_of(path)
    for open_it in (writer, lambda: SqliteQueue(path)):
        with pytest.raises(QueueError, match=r"schema version '4', and this Knight reads versions '1', '2' and '3'"):
            open_it()
    assert _schema_of(path) == before


def test_a_queue_file_that_is_not_a_database_refuses_with_a_queue_error() -> None:
    """Failed before its change: SQLite's DatabaseError from a queue.db that is not a database
    escaped the writer's pragmas and the reader's schema read, past every caller that catches QueueError. Both now
    refuse with a QueueError naming the file, and the file is left as it was."""
    writer().close()
    path = queuestore.queue_path()
    for name in (path.name + "-wal", path.name + "-shm"):
        (path.parent / name).unlink(missing_ok=True)
    garbage = b"this is not a sqlite database " * 256
    path.write_bytes(garbage)
    for open_it in (writer, lambda: SqliteQueue(path)):
        with pytest.raises(QueueError, match=str(path)):
            open_it()
    assert path.read_bytes() == garbage


def test_a_purge_sqlite_fails_raises_a_queue_error_and_takes_nothing() -> None:
    """Failed before its change: an SQLite error inside purge escaped as sqlite3.DatabaseError.
    It is a QueueError now. The error is raised on the submissions delete, after the calls delete has run, so only the
    rollback of the one transaction keeps every row and the submission."""
    store = writer()
    try:
        sub = submission()
        assert store.enqueue(sub, rows(sub, 2), cap=10) == 2
        real = store._db

        class Failing:
            def execute(self, sql, *args):
                if sql.startswith("DELETE FROM submissions"):
                    raise sqlite3.DatabaseError("database disk image is malformed")
                return real.execute(sql, *args)

            def __getattr__(self, name):
                return getattr(real, name)

        store._db = Failing()  # type: ignore[assignment]
        with pytest.raises(QueueError, match="malformed"):
            store.purge(ENGAGEMENT)
        store._db = real
        assert [r.state for r in store.rows()] == ["queued", "queued"]
        assert store.submission(sub.sub_id) is not None
    finally:
        store.close()


def test_a_purged_row_leaves_no_byte_of_its_document_in_the_file_or_its_log() -> None:
    marker = b"purge-marker-" + os.urandom(8).hex().encode()
    store = writer()
    sub = submission()
    # A small document, and one large enough to spill onto overflow pages.
    docs = [{"note": marker.decode()}, {"note": (marker * 2_000).decode()}, {"note": marker.decode(), "n": 3}]
    new = [replace(r, payload=queue_rows.document(sub.engagement, r.call_id, d))
           for r, d in zip(rows(sub, 3), docs, strict=True)]
    assert store.enqueue(sub, new, cap=100) == 3
    assert store.lease(new[2].call_id, 1) and store.transition(new[2].call_id, "refused")
    theirs = submission(queue_contract.OTHER)
    assert store.enqueue(theirs, rows(theirs, 2), cap=100) == 2
    path = queuestore.queue_path()
    files = [path.parent / n for n in (path.name, path.name + "-wal", path.name + "-shm")]
    # The queue holds each document sealed, so the marker never reaches it and the bytes to lose are the sealed ones:
    # 32 byte slices of each, taken every 997 bytes, so a part left on any overflow page is found. A sealed document
    # starts on its row's own page, so its first slice is there whole before the purge.
    blobs = [r.payload or b"" for r in new]
    pieces = [blob[k:k + 32] for blob in blobs for k in range(0, len(blob) - 32, 997)]
    assert all(any(blob[:32] in f.read_bytes() for f in files if f.exists()) for blob in blobs)
    assert store.purge(ENGAGEMENT) == (3, [])
    assert store.checkpoint()
    for found in files:
        if found.exists():
            assert not [p for p in pieces if p in found.read_bytes()], found.name
    assert len(store.rows(engagement=queue_contract.OTHER)) == 2
    store.close()
    for found in files:
        if found.exists():
            assert not [p for p in pieces if p in found.read_bytes()], found.name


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


def test_a_finish_on_a_row_already_final_moves_nothing_and_says_so() -> None:
    # Settled by reading: a row in a final state has no move out of it (MOVES), so a second
    # transition, as a late worker's on_result after settle gave up would ask, changes nothing and returns False. The
    # row keeps the state the dispatcher's answer gave it.
    store = writer()
    sub = submission()
    new = rows(sub, 1)
    assert store.enqueue(sub, new, cap=10) == 1
    assert store.lease(new[0].call_id, 1) and store.transition(new[0].call_id, "failed")
    assert store.transition(new[0].call_id, "done") is False
    assert store.counts(ENGAGEMENT)["failed"] == 1 and store.counts(ENGAGEMENT)["done"] == 0
