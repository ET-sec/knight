"""The queue admitted calls wait in until knightd runs them: one SQLite file per Knight home, behind `QueueStore`.

`QueueStore` is the interface; `SqliteQueue` is the store knightd uses, and tests/memqueue.py holds an in-memory
reference. tests/queue_contract.py is one suite both must pass, so what the interface promises is written once.

What every store keeps:

- A submission goes in whole or not at all. `enqueue` counts the engagement's unfinished rows (queued, leased or
  started) and refuses, storing nothing, when those plus the new rows would pass the cap; the count and the insert
  are one transaction, so two submissions cannot pass the cap together.
- One row per call id, 32 lowercase hexadecimal characters, which only the caller that mints it chooses.
- A row moves only by `MOVES`: queued to leased (only through `lease`, which stamps the epoch and counts the lease),
  leased back to queued, to started or to any final state, and started to any final state. A final state (done,
  failed, halted, refused, abandoned) never changes, and the move to it drops the call document in the same step.
  done says that the call ended so; its run record and chain entry say whether it did all it was asked.
- `requeue_older(epoch)` returns the leased rows of an older epoch to queued, keeping their lease count; a started
  row is left as it is, since its call may have reached its commit.
- `wait(sub_id, reason)` names why the submission's queued rows wait, such as `behind_submission` until the pump takes
  the submission up, and `queued_submissions()` lists the submissions with a queued row, oldest admitted first.
  `set_wait(call_id, reason)` names why one queued row waits: the reason the scheduler last recorded for it.
- `withdraw(sub_id)` takes a submission back whole, rows and all, only while its admit entry is unrecorded and every
  row is still queued: the commit service's undo when that entry cannot be written.
- `refuse_queued(call_id, epoch, wait_reason)` leases one queued row under `epoch` and moves it to refused, waiting
  `wait_reason`, with its document dropped, in one transaction, by the same two moves `lease` and `transition` make: a
  failure takes both back, so the row is never left leased by a withdraw.
- Each row carries its priority class (`PRIORITY_CLASSES`, P1 to P4) and its expected seconds (`cost`), which
  admission sets and nothing after it changes: no move and no method sets either, and `check_new` refuses a class
  outside the four.
- Each row also carries its target alias and dedup key, keyed names of 64 lowercase hexadecimal characters, and the
  expiry its approval states (`YYYY-MM-DDTHH:MM:SSZ`), each None where there is none; each submission carries how
  many ranks admission ignored. Admission sets them, no move or method changes them, and `check_new` refuses one out
  of form.
- `purge(engagement, older_than)` takes away, in one transaction, every queued or final row of the engagement and
  then each of its submissions left with no row. A leased or started row is a worker's and stays, unless
  `older_than` names an epoch and the row's epoch is unset or older: a knightd that is gone took it, and it goes too.
  The call ids of the rows that stay come back in queue order. `unfinished_costs()` names the engagement, target alias and cost of each unfinished row.
- `checkpoint()`, on the file store only, copies the write-ahead log into the file and cuts the log to nothing. The
  commit service runs it after each write that drops call documents, so no copy of a finished one stays in the log.

The file, `$KNIGHT_HOME/queue/queue.db`, is owner-only in an owner-only folder. The writer, which only knightd's
commit service opens, sets write-ahead logging (WAL), full synchronous writes with the drive's cache flushed, secure
delete, foreign keys and a log size limit of 0 (a log cut back is cut to nothing), and refuses to open when SQLite reads any of them back otherwise. Every other open is read
only (`mode=ro`), and its write methods raise before SQLite is asked. Schema version 2 adds each row's class and
cost. The writer upgrades a version 1 file, as an older Knight wrote it, in place: both columns and the new version go in
one transaction (`UPGRADE_1`), and every row keeps its state, lease count and payload and reads as class P3 with cost
0. Schema version 3 adds each row's target alias, dedup key and approval expiry and each submission's ignored ranks.
The writer upgrades a version 1 or 2 file to version 3 in one transaction (`UPGRADE_1`, then `UPGRADE_2`), and every
row reads the new fields as None and every submission 0. A reader opens versions 1 and 2 as they are, changing
nothing, and reads their rows the same way. A file of any other version refuses to open.

A new row's call document is sealed under its engagement's payload key (records.seal_payload) and starts with
`SEALED_PREFIX`; `check_new` refuses a row whose document does not, so no store takes a document in plaintext. This
module never seals or opens one. A row an older knightd queued may still hold its document in plaintext, so the
writer still asks Time Machine to leave the folder and the file out of backups each time it opens (`tmutil
addexclusion`, or the backup exclusion attribute when tmutil cannot); what it could not exclude is in `not_excluded`
for the caller.

This module never writes the audit chain and never imports audit.py; the commit service records what the queue did.
"""

from __future__ import annotations

import ctypes
import json
import os
import plistlib
import re
import sqlite3
import stat
import subprocess
import sys
import threading
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from knight import paths

SCHEMA = "3"
# The versions a reader opens; the writer upgrades the older ones in place.
READS = ("1", "2", SCHEMA)
STATES = ("queued", "leased", "started", "done", "failed", "halted", "refused", "abandoned")
FINAL = frozenset({"done", "failed", "halted", "refused", "abandoned"})
UNFINISHED = tuple(s for s in STATES if s not in FINAL)
MOVES: dict[str, frozenset[str]] = {
    "queued": frozenset({"leased"}),
    "leased": frozenset({"queued", "started"}) | FINAL,
    "started": FINAL,
}
# Why a queued row waits until the pump takes its submission up and hands its rows to the scheduler (pump.py);
# admission stores each new row with it.
BEHIND_SUBMISSION = "behind_submission"
# The priority classes of a row, highest first. Admission sets P2, P3 or P4; nothing in this release sets P1.
PRIORITY_CLASSES = ("P1", "P2", "P3", "P4")
# The class and cost a row of a version 1 file reads as, and has once it is upgraded.
DEFAULT_CLASS = "P3"
DEFAULT_COST = 0
_CLASSES = ", ".join(f"'{c}'" for c in PRIORITY_CLASSES)
# The columns version 2 adds, with how each is declared; a new file and an upgraded one declare them the same.
ADDED_2 = (
    ("priority_class", f"TEXT NOT NULL DEFAULT '{DEFAULT_CLASS}' CHECK (priority_class IN ({_CLASSES}))"),
    ("cost", f"INTEGER NOT NULL DEFAULT {DEFAULT_COST}"),
)
# What a reader of a version 1 file reads for each added column: the value the upgrade gives every row.
V1_READS = {"priority_class": f"'{DEFAULT_CLASS}'", "cost": str(DEFAULT_COST)}
# The upgrade of a version 1 file to version 2. A writer runs it, then `UPGRADE_2`, in one transaction.
UPGRADE_1 = (
    *(f"ALTER TABLE calls ADD COLUMN {name} {declared}" for name, declared in ADDED_2),
    "UPDATE meta SET value = '2' WHERE key = 'schema'",
)
# The columns version 3 adds to calls and to submissions, declared the same in a new file and an upgraded one: each
# row's target alias and dedup key (keyed names, records.queue_alias and records.queue_dedup) and the expiry its
# approval states, and how many ranks admission ignored in each submission.
ADDED_3 = (("target_alias", "TEXT"), ("dedup_key", "TEXT"), ("approval_expires", "TEXT"))
SUB_ADDED_3 = (("ranks_ignored", "INTEGER NOT NULL DEFAULT 0"),)
# What a reader of a version 1 or 2 file reads for each column version 3 adds.
V2_READS = {"target_alias": "NULL", "dedup_key": "NULL", "approval_expires": "NULL", "ranks_ignored": "0"}
# The upgrade of a version 2 file, run in one transaction.
UPGRADE_2 = (
    *(f"ALTER TABLE calls ADD COLUMN {name} {declared}" for name, declared in ADDED_3),
    *(f"ALTER TABLE submissions ADD COLUMN {name} {declared}" for name, declared in SUB_ADDED_3),
    f"UPDATE meta SET value = '{SCHEMA}' WHERE key = 'schema'",
)
# The fields a move may set beside the state.
MOVE_FIELDS = ("wait_reason", "outcome_seq")
CALL_ID = re.compile(r"[0-9a-f]{32}")
# A target alias or a dedup key: an HMAC-SHA256 in lowercase hexadecimal (hash-based message authentication code).
KEYED_NAME = re.compile(r"[0-9a-f]{64}")
# An approval's expiry as approval.STAMP writes it.
EXPIRY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
EXPIRY_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
# The states purge takes away: a queued row and a final one. A leased or started row is a worker's and stays.
PURGED = ("queued", *sorted(FINAL))
# The first bytes of a call document sealed under its engagement's payload key (records.seal_payload). This module
# never seals or opens a document; it names the format's prefix, once, and `check_new` refuses a new row without it.
SEALED_PREFIX = b"KNQP\x01"
# Rows go in this many at a time, all inside the submission's one transaction.
CHUNK = 500

# Each pragma the writer sets, the value it sets and the value SQLite must read back.
PRAGMAS: tuple[tuple[str, str, str], ...] = (
    ("busy_timeout", "5000", "5000"),
    ("journal_mode", "WAL", "wal"),
    ("synchronous", "FULL", "2"),
    ("fullfsync", "ON", "1"),
    ("checkpoint_fullfsync", "ON", "1"),
    ("secure_delete", "ON", "1"),
    ("foreign_keys", "ON", "1"),
    # A write-ahead log cut back is cut to nothing, so it keeps no old page past a checkpoint.
    ("journal_size_limit", "0", "0"),
)

# Time Machine's command line; None where there is no Time Machine. Tests point it at None or at a fake.
TMUTIL: str | None = "/usr/bin/tmutil" if sys.platform == "darwin" else None
# The extended attribute Time Machine reads as "leave this out", and the value tmutil itself writes.
EXCLUDE_ATTRIBUTE = "com.apple.metadata:com_apple_backup_excludeItem"
EXCLUDE_VALUE = plistlib.dumps("com.apple.backupd", fmt=plistlib.FMT_BINARY)
# macOS setxattr's option that sets the attribute on a link itself, never on what it points to.
XATTR_NOFOLLOW = 0x0001


class QueueError(Exception):
    """The queue refused a request or could not be opened as it must be."""


@dataclass(frozen=True)
class Submission:
    """One admitted request: what the pump needs to run its calls again, and who sent it."""

    sub_id: str
    engagement: str
    run_ids: tuple[str, ...]
    scope_path: str
    pub_path: str
    batch_path: str | None
    workers: int
    per_target: int
    client_kind: str
    payload_sha256: str
    admitted_at: str
    admit_seq: int | None = None
    # How many ranks admission ignored, as a client other than the operator sent them.
    ranks_ignored: int = 0


@dataclass(frozen=True)
class Row:
    """One call in the queue. A new row is queued, unleased and has its call document as `payload`."""

    call_id: str
    sub_id: str
    idx: int
    engagement: str
    run_id: str
    lane: str
    tool: str
    rank: int | None
    payload: bytes | None
    state: str = "queued"
    wait_reason: str | None = None
    epoch: int | None = None
    lease_count: int = 0
    outcome_seq: int | None = None
    updated_at: str = ""
    priority_class: str = DEFAULT_CLASS
    # The seconds the call is expected to hold a slot, set at admission.
    cost: int = DEFAULT_COST
    # Set at admission and never changed: the keyed name of the call's target, the keyed name of its identity, and
    # the expiry its approval states (`YYYY-MM-DDTHH:MM:SSZ`); None where there is none.
    target_alias: str | None = None
    dedup_key: str | None = None
    approval_expires: str | None = None


COLUMNS = ("call_id", "sub_id", "idx", "engagement", "run_id", "lane", "tool", "rank", "payload", "state", "wait_reason",
           "epoch", "lease_count", "outcome_seq", "updated_at", "priority_class", "cost", "target_alias", "dedup_key",
           "approval_expires")
SUB_COLUMNS = ("sub_id", "engagement", "run_ids", "scope_path", "pub_path", "batch_path", "workers", "per_target",
               "client_kind", "payload_sha256", "admitted_at", "admit_seq", "ranks_ignored")


class QueueStore(Protocol):
    def enqueue(self, submission: Submission, rows: Sequence[Row], cap: int) -> int | None:
        """Store `submission` and every one of `rows`, returning how many; None, storing nothing, past `cap`."""
        ...

    def next_queued(self, sub_id: str, limit: int) -> list[Row]:
        """Up to `limit` queued rows of the submission, by index."""
        ...

    def lease(self, call_id: str, epoch: int) -> bool:
        """Move a queued row to leased under `epoch`, counting the lease; False for any other row."""
        ...

    def transition(self, call_id: str, to_state: str, **fields: object) -> bool:
        """Move a row to `to_state` when `MOVES` allows it, setting `fields`; False otherwise."""
        ...

    def refuse_queued(self, call_id: str, epoch: int, wait_reason: str) -> bool:
        """Lease a queued row under `epoch` and move it to refused, waiting `wait_reason`, in one step; False, moving
        nothing, for any other row."""
        ...

    def requeue_older(self, epoch: int) -> list[str]:
        """Return each leased row of an epoch before `epoch` to queued; their call ids, in queue order."""
        ...

    def rows(self, engagement: str | None = None, states: Iterable[str] | None = None) -> list[Row]:
        """Rows in the order their submissions were admitted, each submission's by index."""
        ...

    def counts(self, engagement: str) -> dict[str, int]:
        """The engagement's rows counted by state, every state named."""
        ...

    def unfinished_engagements(self) -> list[str]:
        """The engagements with a queued, leased or started row, sorted."""
        ...

    def bump_epoch(self) -> int:
        """Take the next epoch and return it."""
        ...

    def admit_seq(self, sub_id: str, seq: int) -> bool:
        """Record the chain sequence of the submission's admit entry, once; False when it has one or is unknown."""
        ...

    def submission(self, sub_id: str) -> Submission | None:
        """The stored submission, or None."""
        ...

    def withdraw(self, sub_id: str) -> bool:
        """Remove the submission and its rows while its admit entry is unrecorded and every row is queued; else False."""
        ...

    def wait(self, sub_id: str, reason: str | None) -> int:
        """Set why every queued row of the submission waits, or clear it with None; return how many rows."""
        ...

    def set_wait(self, call_id: str, reason: str | None) -> bool:
        """Set why one queued row waits, or clear it with None; False for a row that is not queued or not there."""
        ...

    def queued_submissions(self) -> list[str]:
        """The submissions that hold a queued row, oldest admitted first."""
        ...

    def purge(self, engagement: str, older_than: int | None = None) -> tuple[int, list[str]]:
        """In one step, remove every queued or final row of the engagement, and, given `older_than`, each of its leased
        and started rows whose epoch is unset or older, then each of its submissions left with no row; return how many
        rows went and the call ids of the leased and started rows that stay, in queue order."""
        ...

    def unfinished_costs(self) -> list[tuple[str, str | None, int]]:
        """The engagement, target alias and cost of each queued, leased or started row, in queue order."""
        ...


def queue_path() -> Path:
    """Where the Knight home keeps its queue."""
    return paths.home() / "queue" / "queue.db"


def now() -> str:
    return datetime.now(UTC).isoformat()


def check_new(submission: Submission, rows: Sequence[Row]) -> None:
    """Raise QueueError unless `rows` are new rows of `submission`: each queued and unleased, with its own valid call id
    and index, and holding its call document."""
    if not (isinstance(submission.sub_id, str) and paths.safe_id(submission.sub_id)):
        raise QueueError(f"submission id {submission.sub_id!r} cannot name a submission")
    if not (isinstance(submission.engagement, str) and paths.safe_id(submission.engagement)):
        raise QueueError(f"engagement {submission.engagement!r} cannot name an engagement")
    if not rows:
        raise QueueError(f"submission {submission.sub_id} holds no call")
    ids: set[str] = set()
    indexes: set[int] = set()
    for n, row in enumerate(rows):
        if not (isinstance(row.call_id, str) and CALL_ID.fullmatch(row.call_id)):
            raise QueueError(f"row {n}: call id {row.call_id!r} is not 32 lowercase hexadecimal characters")
        if row.call_id in ids:
            raise QueueError(f"row {n}: call id {row.call_id} appears twice in submission {submission.sub_id}")
        ids.add(row.call_id)
        if type(row.idx) is not int or row.idx in indexes:
            raise QueueError(f"row {n}: index {row.idx!r} is not a whole number of its own")
        indexes.add(row.idx)
        if row.sub_id != submission.sub_id or row.engagement != submission.engagement:
            raise QueueError(f"row {n} names submission {row.sub_id} of {row.engagement}, and it is in "
                             f"{submission.sub_id} of {submission.engagement}")
        if (row.state, row.epoch, row.lease_count, row.outcome_seq) != ("queued", None, 0, None):
            raise QueueError(f"row {n} is not a new row: it is {row.state} with lease count {row.lease_count}")
        if not isinstance(row.payload, bytes):
            raise QueueError(f"row {n} holds no call document")
        if not row.payload.startswith(SEALED_PREFIX):
            raise QueueError(f"row {n}: its call document is not sealed under its engagement's payload key, and the "
                             "queue takes no document in plaintext")
        if not (isinstance(row.priority_class, str) and row.priority_class in PRIORITY_CLASSES):
            raise QueueError(f"row {n}: class {row.priority_class!r} is not one of {', '.join(PRIORITY_CLASSES)}")
        if type(row.cost) is not int or row.cost < 0:
            raise QueueError(f"row {n}: cost {row.cost!r} is not a whole number of seconds, 0 or more")
        for what, value in (("target alias", row.target_alias), ("dedup key", row.dedup_key)):
            if value is not None and not (isinstance(value, str) and KEYED_NAME.fullmatch(value)):
                raise QueueError(f"row {n}: {what} {value!r} is not 64 lowercase hexadecimal characters")
        if row.approval_expires is not None and not _expiry(row.approval_expires):
            raise QueueError(f"row {n}: approval expiry {row.approval_expires!r} is not a time written "
                             "YYYY-MM-DDTHH:MM:SSZ")


def _expiry(value: object) -> bool:
    """True when `value` is a real time written as approval.STAMP writes one."""
    if not (isinstance(value, str) and EXPIRY.fullmatch(value)):
        return False
    try:
        datetime.strptime(value, EXPIRY_FORMAT)
    except ValueError:
        return False
    return True


def check_move(to_state: str, fields: dict[str, object]) -> dict[str, object]:
    """The fields a move to `to_state` sets, checked; raise QueueError for a state or field no move takes."""
    if to_state not in STATES:
        raise QueueError(f"unknown state {to_state!r}")
    if to_state == "leased":
        raise QueueError("a row is leased only through lease(), which stamps its epoch")
    unknown = sorted(set(fields) - set(MOVE_FIELDS))
    if unknown:
        raise QueueError(f"a move sets no field {', '.join(unknown)}; it sets {', '.join(MOVE_FIELDS)}")
    if not isinstance(fields.get("wait_reason"), (str, type(None))):
        raise QueueError("the field wait_reason is a string or None")
    seq = fields.get("outcome_seq")
    if seq is not None and type(seq) is not int:
        raise QueueError("the field outcome_seq is a whole number or None")
    return dict(fields)


def check_states(states: Iterable[str] | None) -> frozenset[str] | None:
    if states is None:
        return None
    wanted = frozenset(states)
    unknown = sorted(wanted - set(STATES))
    if unknown:
        raise QueueError(f"unknown state {', '.join(map(repr, unknown))}")
    return wanted


def _setxattr(path: str, name: str, value: bytes) -> None:
    """Set extended attribute `name` on `path` itself through macOS's setxattr, or raise OSError."""
    libc = ctypes.CDLL(None, use_errno=True)
    call = libc.setxattr
    call.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]
    call.restype = ctypes.c_int
    if call(os.fsencode(path), name.encode(), value, len(value), 0, XATTR_NOFOLLOW) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), path)


def exclude_from_backups(targets: Sequence[Path]) -> list[str]:
    """Keep each of `targets` out of Time Machine; for each one neither tmutil nor the attribute could exclude, why not.

    `tmutil addexclusion` first, then, when tmutil cannot run or refuses, the backup exclusion attribute Time Machine
    reads. An exclusion that already holds is set again, which both accept. Where there is no Time Machine (`TMUTIL`
    None) nothing is done.
    """
    if TMUTIL is None:
        return []
    missed: list[str] = []
    for path in targets:
        try:
            done = subprocess.run([TMUTIL, "addexclusion", str(path)], capture_output=True, text=True, timeout=30, check=False)
            why = None if done.returncode == 0 else f"tmutil exited {done.returncode}: {done.stderr.strip()[:200]}"
        except (OSError, subprocess.SubprocessError) as exc:
            why = f"tmutil: {exc}"
        if why is None:
            continue
        try:
            _setxattr(str(path), EXCLUDE_ATTRIBUTE, EXCLUDE_VALUE)
        except OSError as exc:
            missed.append(f"{path}: {why}; the backup exclusion attribute: {exc}")
    return missed


def _owner_only(path: Path, kind: str) -> os.stat_result:
    """lstat `path` and raise QueueError unless it is a `kind` ("folder" or "file") this user owns that no one else can reach."""
    found = os.lstat(path)
    right = stat.S_ISDIR(found.st_mode) if kind == "folder" else stat.S_ISREG(found.st_mode)
    if not right or found.st_uid != os.geteuid() or found.st_mode & 0o077:
        raise QueueError(f"the queue {kind} {path} must be a {kind} this user owns, owner-only; it has mode "
                         f"{stat.filemode(found.st_mode)} and owner uid {found.st_uid}")
    return found


def _schema_sql() -> list[str]:
    states = ", ".join(f"'{s}'" for s in STATES)
    return [
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
        "CREATE TABLE submissions (sub_id TEXT PRIMARY KEY, engagement TEXT NOT NULL, run_ids TEXT NOT NULL, "
        "scope_path TEXT NOT NULL, pub_path TEXT NOT NULL, batch_path TEXT, workers INTEGER NOT NULL, "
        "per_target INTEGER NOT NULL, client_kind TEXT NOT NULL, payload_sha256 TEXT NOT NULL, admitted_at TEXT NOT NULL, "
        f"admit_seq INTEGER, {', '.join(f'{name} {declared}' for name, declared in SUB_ADDED_3)})",
        "CREATE TABLE calls (call_id TEXT PRIMARY KEY CHECK (length(call_id) = 32), sub_id TEXT NOT NULL REFERENCES "
        "submissions, idx INTEGER NOT NULL, engagement TEXT NOT NULL, run_id TEXT NOT NULL, lane TEXT NOT NULL, "
        f"tool TEXT NOT NULL, rank INTEGER, state TEXT NOT NULL CHECK (state IN ({states})), wait_reason TEXT, "
        "epoch INTEGER, lease_count INTEGER NOT NULL DEFAULT 0, payload BLOB, outcome_seq INTEGER, "
        f"updated_at TEXT NOT NULL, {', '.join(f'{name} {declared}' for name, declared in (*ADDED_2, *ADDED_3))}, "
        "UNIQUE (sub_id, idx))",
        "CREATE INDEX calls_engagement_state ON calls (engagement, state)",
        f"INSERT INTO meta (key, value) VALUES ('schema', '{SCHEMA}'), ('epoch', '0')",
    ]


def _marks(count: int) -> str:
    return ", ".join("?" * count)


class SqliteQueue:
    """The queue in one SQLite file. `writer=True` opens it to write, creating it; anything else opens it read only."""

    def __init__(self, path: Path, writer: bool = False) -> None:
        self.path = Path(path)
        self.writer = writer
        # What Time Machine could not be told to leave out, one reason each; the caller says so where it records.
        self.not_excluded: list[str] = []
        self._lock = threading.Lock()
        # For an older file a reader opened, what it reads for each column the file does not have (`V1_READS`,
        # `V2_READS`); empty for a file of this version.
        self._reads: dict[str, str] = {}
        self._db = self._open_writer() if writer else self._open_reader()
        try:
            self._schema()
        except BaseException:
            self._db.close()
            raise

    def _open_writer(self) -> sqlite3.Connection:
        folder = paths.private_dir(self.path.parent)
        _owner_only(folder, "folder")
        try:
            fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        except OSError as exc:
            raise QueueError(f"cannot open the queue file {self.path}: {exc}") from exc
        os.close(fd)
        _owner_only(self.path, "file")
        self.not_excluded = exclude_from_backups([folder, self.path])
        try:
            db = sqlite3.connect(str(self.path), isolation_level=None, check_same_thread=False)
        except sqlite3.Error as exc:
            raise QueueError(f"cannot open the queue file {self.path}: {exc}") from exc
        try:
            for name, value, expected in PRAGMAS:
                db.execute(f"PRAGMA {name} = {value}")
                got = db.execute(f"PRAGMA {name}").fetchone()
                if got is None or str(got[0]).lower() != expected:
                    raise QueueError(f"the queue file {self.path} kept {name} as {got[0] if got else None!r}, and it must "
                                     f"be {expected}; it is not opened")
        except sqlite3.Error as exc:
            db.close()
            raise QueueError(f"cannot open the queue file {self.path}: {exc}; it is not opened") from exc
        except BaseException:
            db.close()
            raise
        return db

    def _open_reader(self) -> sqlite3.Connection:
        if not self.path.is_file():
            raise QueueError(f"there is no queue at {self.path}")
        try:
            db = sqlite3.connect(self.path.absolute().as_uri() + "?mode=ro", uri=True, isolation_level=None,
                                 check_same_thread=False)
            db.execute("PRAGMA busy_timeout = 5000")
            db.execute("PRAGMA query_only = ON")
        except sqlite3.Error as exc:
            raise QueueError(f"cannot read the queue file {self.path}: {exc}") from exc
        return db

    def _schema(self) -> None:
        """Create the tables in a new file and upgrade a version 1 or 2 file the writer opens; refuse a file of a
        version this code does not read."""
        db = self._db
        with self._lock:
            try:
                if self.writer:
                    db.execute("BEGIN IMMEDIATE")
                try:
                    self._read_schema()
                    if self.writer:
                        db.execute("COMMIT")
                except BaseException:
                    if db.in_transaction:
                        try:
                            db.execute("ROLLBACK")
                        except sqlite3.Error:
                            pass  # the error that ended the transaction is the one to name
                    raise
            except sqlite3.Error as exc:
                raise QueueError(f"cannot read the queue file {self.path}: {exc}; it is not opened") from exc

    def _read_schema(self) -> None:
        """`_schema`'s body, inside the transaction it holds when it writes."""
        db = self._db
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if not tables and self.writer:
            for sql in _schema_sql():
                db.execute(sql)
        elif "meta" not in tables:
            raise QueueError(f"{self.path} is not a Knight queue: it has no meta table")
        else:
            found = db.execute("SELECT value FROM meta WHERE key = 'schema'").fetchone()
            version = found[0] if found else None
            if version not in READS:
                named = [repr(v) for v in READS]
                raise QueueError(f"{self.path} has schema version {version!r}, and this Knight reads versions "
                                 f"{', '.join(named[:-1])} and {named[-1]}; it is not opened")
            if version != SCHEMA and self.writer:
                self._upgrade(version)
            elif version != SCHEMA:
                self._reads = {**(V1_READS if version == "1" else {}), **V2_READS}

    def _upgrade(self, version: str) -> None:
        """Bring a version 1 or 2 file to this version inside the transaction `_schema` holds."""
        steps = (*(UPGRADE_1 if version == "1" else ()), *UPGRADE_2)
        try:
            for sql in steps:
                self._db.execute(sql)
        except sqlite3.Error as exc:
            raise QueueError(f"cannot upgrade {self.path} from schema version {version!r} to {SCHEMA!r}: {exc}; it is "
                             "left as it was") from exc

    def _select(self, prefix: str = "", columns: Sequence[str] = COLUMNS) -> str:
        """The `columns` to select, each under `prefix`; in an older file, what it reads for a column it lacks."""
        return ", ".join(self._reads.get(c, prefix + c) for c in columns)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def checkpoint(self) -> bool:
        """Copy the write-ahead log into the file and cut the log to nothing (`wal_checkpoint(TRUNCATE)`), so no call
        document a move to a final state dropped stays in it. False, with the log left for the next one, when a reader
        kept it or SQLite failed; the move it follows is committed either way."""
        self._writable()
        with self._lock:
            try:
                found = self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            except sqlite3.Error:
                return False
        return found is not None and found[0] == 0

    def _writable(self) -> None:
        if not self.writer:
            raise QueueError(f"the queue at {self.path} is open read only; only knightd's commit service writes it")

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        """One write transaction under the store's lock: committed when the block ends, rolled back when it raises."""
        self._writable()
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    def _insert_chunk(self, chunk: Sequence[Row]) -> None:
        self._db.executemany(f"INSERT INTO calls ({', '.join(COLUMNS)}) VALUES ({_marks(len(COLUMNS))})",
                             [tuple(getattr(r, c) for c in COLUMNS) for r in chunk])

    def enqueue(self, submission: Submission, rows: Sequence[Row], cap: int) -> int | None:
        self._writable()
        if type(cap) is not int or cap < 0:
            raise QueueError(f"the cap {cap!r} is not a whole number")
        check_new(submission, rows)
        stamped = [replace(r, updated_at=now()) for r in rows]
        with self._write() as db:
            if db.execute("SELECT 1 FROM submissions WHERE sub_id = ?", (submission.sub_id,)).fetchone():
                raise QueueError(f"submission {submission.sub_id} is already in the queue")
            (unfinished,) = db.execute(f"SELECT count(*) FROM calls WHERE engagement = ? AND state IN ({_marks(len(UNFINISHED))})",
                                       (submission.engagement, *UNFINISHED)).fetchone()
            if unfinished + len(rows) > cap:
                return None
            sub = replace(submission, admit_seq=None)
            values = [json.dumps(list(v)) if c == "run_ids" else v for c, v in ((c, getattr(sub, c)) for c in SUB_COLUMNS)]
            db.execute(f"INSERT INTO submissions ({', '.join(SUB_COLUMNS)}) VALUES ({_marks(len(SUB_COLUMNS))})", values)
            try:
                for start in range(0, len(stamped), CHUNK):
                    self._insert_chunk(stamped[start:start + CHUNK])
            except sqlite3.IntegrityError as exc:
                raise QueueError(f"a call id of submission {submission.sub_id} is already in the queue: {exc}") from exc
        return len(rows)

    def next_queued(self, sub_id: str, limit: int) -> list[Row]:
        with self._lock:
            found = self._db.execute(f"SELECT {self._select()} FROM calls WHERE sub_id = ? AND state = 'queued' "
                                     "ORDER BY idx LIMIT ?", (sub_id, max(limit, 0)))
            return [Row(*r) for r in found]

    def lease(self, call_id: str, epoch: int) -> bool:
        if type(epoch) is not int:
            raise QueueError(f"the epoch {epoch!r} is not a whole number")
        with self._write() as db:
            done = db.execute("UPDATE calls SET state = 'leased', epoch = ?, lease_count = lease_count + 1, updated_at = ? "
                              "WHERE call_id = ? AND state = 'queued'", (epoch, now(), call_id))
            return done.rowcount == 1

    def transition(self, call_id: str, to_state: str, **fields: object) -> bool:
        self._writable()
        changes = check_move(to_state, fields)
        froms = [s for s, moves in MOVES.items() if to_state in moves]
        sets = ["state = ?", "updated_at = ?", *(f"{k} = ?" for k in changes)]
        if to_state == "queued":
            sets.append("epoch = NULL")
        if to_state in FINAL:
            sets.append("payload = NULL")
        with self._write() as db:
            done = db.execute(f"UPDATE calls SET {', '.join(sets)} WHERE call_id = ? AND state IN ({_marks(len(froms))})",
                              (to_state, now(), *changes.values(), call_id, *froms))
            return done.rowcount == 1

    def refuse_queued(self, call_id: str, epoch: int, wait_reason: str) -> bool:
        if type(epoch) is not int:
            raise QueueError(f"the epoch {epoch!r} is not a whole number")
        check_move("refused", {"wait_reason": wait_reason})
        with self._write() as db:
            stamp = now()
            leased = db.execute("UPDATE calls SET state = 'leased', epoch = ?, lease_count = lease_count + 1, "
                                "updated_at = ? WHERE call_id = ? AND state = 'queued'", (epoch, stamp, call_id))
            if leased.rowcount != 1:
                return False
            done = db.execute("UPDATE calls SET state = 'refused', updated_at = ?, wait_reason = ?, payload = NULL "
                              "WHERE call_id = ? AND state = 'leased'", (stamp, wait_reason, call_id))
            if done.rowcount != 1:
                raise QueueError(f"call {call_id} was leased and could not be refused")
            return True

    def requeue_older(self, epoch: int) -> list[str]:
        if type(epoch) is not int:
            raise QueueError(f"the epoch {epoch!r} is not a whole number")
        with self._write() as db:
            moved = [r[0] for r in db.execute("SELECT c.call_id FROM calls c JOIN submissions s ON s.sub_id = c.sub_id "
                                              "WHERE c.state = 'leased' AND c.epoch < ? ORDER BY s.rowid, c.idx", (epoch,))]
            db.execute("UPDATE calls SET state = 'queued', epoch = NULL, updated_at = ? WHERE state = 'leased' AND epoch < ?",
                       (now(), epoch))
            return moved

    def rows(self, engagement: str | None = None, states: Iterable[str] | None = None) -> list[Row]:
        wanted = check_states(states)
        where: list[str] = []
        args: list[object] = []
        if engagement is not None:
            where.append("c.engagement = ?")
            args.append(engagement)
        if wanted is not None:
            where.append(f"c.state IN ({_marks(len(wanted))})")
            args.extend(sorted(wanted))
        clause = f"WHERE {' AND '.join(where)} " if where else ""
        with self._lock:
            found = self._db.execute(f"SELECT {self._select('c.')} FROM calls c JOIN submissions s "
                                     f"ON s.sub_id = c.sub_id {clause}ORDER BY s.rowid, c.idx", args)
            return [Row(*r) for r in found]

    def counts(self, engagement: str) -> dict[str, int]:
        found = dict.fromkeys(STATES, 0)
        with self._lock:
            for state, count in self._db.execute("SELECT state, count(*) FROM calls WHERE engagement = ? GROUP BY state",
                                                 (engagement,)):
                found[state] = count
        return found

    def unfinished_engagements(self) -> list[str]:
        with self._lock:
            found = self._db.execute(f"SELECT DISTINCT engagement FROM calls WHERE state IN ({_marks(len(UNFINISHED))}) "
                                     "ORDER BY engagement", UNFINISHED)
            return [r[0] for r in found]

    def bump_epoch(self) -> int:
        with self._write() as db:
            (value,) = db.execute("SELECT value FROM meta WHERE key = 'epoch'").fetchone()
            epoch = int(value) + 1
            db.execute("UPDATE meta SET value = ? WHERE key = 'epoch'", (str(epoch),))
            return epoch

    def epoch(self) -> int:
        """The last epoch taken, 0 before any; a read, so `knight status` names knightd's epoch from the file."""
        with self._lock:
            found = self._db.execute("SELECT value FROM meta WHERE key = 'epoch'").fetchone()
        return int(found[0]) if found else 0

    def admit_seq(self, sub_id: str, seq: int) -> bool:
        if type(seq) is not int:
            raise QueueError(f"the sequence {seq!r} is not a whole number")
        with self._write() as db:
            done = db.execute("UPDATE submissions SET admit_seq = ? WHERE sub_id = ? AND admit_seq IS NULL", (seq, sub_id))
            return done.rowcount == 1

    def withdraw(self, sub_id: str) -> bool:
        with self._write() as db:
            found = db.execute("SELECT admit_seq FROM submissions WHERE sub_id = ?", (sub_id,)).fetchone()
            if found is None or found[0] is not None:
                return False
            if db.execute("SELECT 1 FROM calls WHERE sub_id = ? AND state != 'queued' LIMIT 1", (sub_id,)).fetchone():
                return False
            db.execute("DELETE FROM calls WHERE sub_id = ?", (sub_id,))
            db.execute("DELETE FROM submissions WHERE sub_id = ?", (sub_id,))
            return True

    def wait(self, sub_id: str, reason: str | None) -> int:
        check_move("queued", {"wait_reason": reason})
        with self._write() as db:
            done = db.execute("UPDATE calls SET wait_reason = ?, updated_at = ? WHERE sub_id = ? AND state = 'queued'",
                              (reason, now(), sub_id))
            return done.rowcount

    def set_wait(self, call_id: str, reason: str | None) -> bool:
        check_move("queued", {"wait_reason": reason})
        with self._write() as db:
            done = db.execute("UPDATE calls SET wait_reason = ?, updated_at = ? WHERE call_id = ? AND state = 'queued'",
                              (reason, now(), call_id))
            return done.rowcount == 1

    def queued_submissions(self) -> list[str]:
        with self._lock:
            found = self._db.execute("SELECT s.sub_id FROM submissions s WHERE EXISTS (SELECT 1 FROM calls c WHERE "
                                     "c.sub_id = s.sub_id AND c.state = 'queued') ORDER BY s.rowid")
            return [r[0] for r in found]

    def purge(self, engagement: str, older_than: int | None = None) -> tuple[int, list[str]]:
        if older_than is not None and type(older_than) is not int:
            raise QueueError(f"the epoch {older_than!r} is not a whole number")
        try:
            with self._write() as db:
                # A leased or started row stays unless an epoch is given and the row's is older or unset.
                kept = [r[0] for r in db.execute("SELECT c.call_id FROM calls c JOIN submissions s ON s.sub_id = "
                                                 "c.sub_id WHERE c.engagement = ? AND c.state IN ('leased', 'started') "
                                                 "AND (? IS NULL OR c.epoch >= ?) ORDER BY s.rowid, c.idx",
                                                 (engagement, older_than, older_than))]
                done = db.execute(f"DELETE FROM calls WHERE engagement = ? AND (state IN ({_marks(len(PURGED))}) OR "
                                  "(state IN ('leased', 'started') AND ? IS NOT NULL AND (epoch IS NULL OR epoch < ?)))",
                                  (engagement, *PURGED, older_than, older_than))
                db.execute("DELETE FROM submissions WHERE engagement = ? AND NOT EXISTS (SELECT 1 FROM calls c "
                           "WHERE c.sub_id = submissions.sub_id)", (engagement,))
                return done.rowcount, kept
        except sqlite3.Error as exc:
            raise QueueError(f"the queue rows of {engagement} in {self.path} were not purged: {exc}") from exc

    def unfinished_costs(self) -> list[tuple[str, str | None, int]]:
        with self._lock:
            found = self._db.execute(f"SELECT {self._select('c.', ('engagement', 'target_alias', 'cost'))} FROM calls c "
                                     f"JOIN submissions s ON s.sub_id = c.sub_id WHERE c.state IN "
                                     f"({_marks(len(UNFINISHED))}) ORDER BY s.rowid, c.idx", UNFINISHED)
            return [(r[0], r[1], r[2]) for r in found]

    def submission(self, sub_id: str) -> Submission | None:
        with self._lock:
            found = self._db.execute(f"SELECT {self._select(columns=SUB_COLUMNS)} FROM submissions WHERE sub_id = ?",
                                     (sub_id,)).fetchone()
        if found is None:
            return None
        values = dict(zip(SUB_COLUMNS, found, strict=True))
        values["run_ids"] = tuple(json.loads(values["run_ids"]))
        return Submission(**values)
