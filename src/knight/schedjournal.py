"""The scheduler's journal: the snapshot frame behind each decision knightd records, kept so a decision can be replayed.

Every `sched` dispatch or defer entry (commitsvc.py) names a frame by its hash. A frame is what one tick of the
scheduler gave `decide.decide`: the slot count, the clock reading `now`, the share credits, the held engagements, the
running calls and the waiting calls. It holds no target, engagement id or call document: engagements, submissions and
target keys are the scheduler's ordinal numbers (decide.py), and a call is named by its queue call id.

The waiting calls take most of a snapshot and change little from one tick to the next, so a frame stores them in two
parts:

- A block holds the scheduling fields of every call one submission handed the scheduler (`decide.Item`), in the order
  of its rows. Nothing in it changes while the scheduler holds the submission, so it is written once, named by the
  hash of its bytes.
- A frame names the block of each submission with a waiting call and a bitmap over that block's calls, one bit per
  call, set for each that waits. The rest of the snapshot is in the frame itself.

A frame's hash is the hash of its bytes, which name each block by the hash of its own bytes, so the hash of a frame
covers the whole snapshot it was made from: a snapshot rebuilt from the journal is checked against the hash its entry
records. A frame over 5,000 waiting calls of one submission takes under 4 KiB (kibibytes) once its block is written.

The journal is `queue/sched/` in the Knight home (`folder`), beside queue.db: an owner-only folder made through
`paths.private_dir`, kept out of Time Machine by the same call `queuestore.exclude_from_backups` makes for queue.db.
Each block and frame is one owner-only file, `<hash>.block` or `<hash>.frame`, compressed with zlib and written new
through `paths.write_private`, which flushes it and the folder before the entry naming it is written. A file already
there under the name is kept when it holds the same bytes, and replaced when it does not (a write a crash cut short).
Only the commit service writes the journal, on its own thread. Nothing purges it in this release, and nothing
encrypts it: it holds no target.

`recorded` reads a frame back for `knight sched replay`: it checks the frame's bytes against the hash the entry
names, then each block's against the hash the frame names, and rebuilds the `decide.Snapshot` and `now` the tick
used. It reads only; it never makes the folder, and a frame or block that is missing, unreadable or changed raises
JournalError naming it.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import zlib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from knight import decide, paths, queuestore

# The version of the block and frame layout below.
FORMAT = 1
FOLDER = "sched"
BLOCK = ".block"
FRAME = ".frame"


class JournalError(Exception):
    pass


def folder() -> Path:
    """Where the Knight home keeps the scheduler's journal: beside queue.db."""
    return queuestore.queue_path().parent / FOLDER


def canonical(doc: Any) -> bytes:
    """The one byte form of `doc` its hash is taken over."""
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Block:
    """The scheduling fields of one submission's calls, in row order, as bytes, and the hash that names them."""

    sha: str
    data: bytes
    count: int


@dataclass(frozen=True)
class Frame:
    """One tick's snapshot as the journal stores it: its bytes, their hash, and the blocks they name."""

    sha: str
    body: bytes
    blocks: tuple[Block, ...]


def make_block(items: Sequence[decide.Item]) -> Block:
    """The block of one submission's calls, `items` in the order of its rows."""
    data = canonical({"v": FORMAT, "items": [
        [i.call_id, i.engagement, i.submission, i.priority_class, i.rank, i.enq, i.key, i.cost, i.per_target, i.workers]
        for i in items]})
    return Block(sha=digest(data), data=data, count=len(items))


def bitmap(count: int, waiting: Iterable[int]) -> str:
    """One bit for each of a block's `count` calls, set for each index in `waiting`, as hexadecimal: bit n is bit n % 8
    of byte n // 8."""
    bits = bytearray((count + 7) // 8)
    for n in waiting:
        bits[n // 8] |= 1 << (n % 8)
    return bits.hex()


def make_frame(snapshot: decide.Snapshot, now: float, waiting: Sequence[tuple[Block, str]]) -> Frame:
    """The frame of a tick that gave `decide.decide` `snapshot` and `now`. `waiting` holds, for each submission with a
    waiting call, in submission order, its block and the bitmap of its calls in `snapshot.items`; the caller builds
    both from the rows it was given, so the frame stores the waiting calls without listing them."""
    body = canonical({
        "v": FORMAT,
        "slots": snapshot.slots,
        "now": now,
        "credits": [snapshot.credits.p3, snapshot.credits.p4],
        "held": sorted(snapshot.held),
        "waiting": [[block.sha, bits] for block, bits in waiting],
        "running": [[r.call_id, r.submission, r.key, r.per_target, r.ends_at]
                    for r in sorted(snapshot.running, key=lambda r: r.call_id)],
    })
    return Frame(sha=digest(body), body=body, blocks=tuple(block for block, _ in waiting))


def _owner_only(path: Path) -> None:
    found = os.lstat(path)
    if not stat.S_ISDIR(found.st_mode) or found.st_uid != os.geteuid() or found.st_mode & 0o077:
        raise JournalError(f"the scheduler journal folder {path} must be a folder this user owns, owner-only; it has "
                           f"mode {stat.filemode(found.st_mode)} and owner uid {found.st_uid}")


def _unpacked(path: Path) -> bytes | None:
    """What the file at `path` holds once uncompressed, or None when it cannot be read as a journal file."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as handle:
            return zlib.decompress(handle.read())
    except (OSError, zlib.error):
        return None


class Journal:
    """The journal's folder, opened to write: made owner-only if missing, refused if anyone else can reach it, and
    kept out of backups. `not_excluded` holds why Time Machine could not be told to leave it out, as queue.db's does."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path if path is not None else folder()
        paths.private_dir(self.path)
        _owner_only(self.path)
        self.not_excluded = queuestore.exclude_from_backups([self.path])
        # The files this journal wrote or found whole, so a frame named by many entries of one tick is written once.
        self._written: set[str] = set()

    def write(self, frame: Frame) -> None:
        """Write the frame's blocks the journal does not hold, then the frame, each flushed with its folder. Raise
        OSError when one cannot be written."""
        for block in frame.blocks:
            self._put(block.sha + BLOCK, block.data)
        self._put(frame.sha + FRAME, frame.body)

    def _put(self, name: str, data: bytes) -> None:
        if name in self._written:
            return
        path = self.path / name
        packed = zlib.compress(data)
        try:
            paths.write_private(path, packed)
        except FileExistsError:
            if _unpacked(path) != data:
                paths.replace_private(path, packed)
        self._written.add(name)


# Reading the journal back (knight sched replay). Nothing below makes the folder or writes a file.

SHA = re.compile(r"[0-9a-f]{64}")


def _number(value: Any) -> bool:
    return type(value) in (int, float) and value == value


def _whole(value: Any) -> bool:
    return type(value) is int


def _read(where: Path, sha: Any, suffix: str, what: str) -> Any:
    """The document the journal holds under `sha`, once its bytes are checked against that hash. Raise JournalError
    naming the file when it is missing, cannot be read, or holds other bytes."""
    if not (isinstance(sha, str) and SHA.fullmatch(sha)):
        raise JournalError(f"a {what} is named by 64 lowercase hexadecimal characters, and {sha!r} is not")
    path = where / (sha + suffix)
    if not os.path.lexists(path):
        raise JournalError(f"the {what} {sha} is not in the scheduler journal at {where}")
    data = _unpacked(path)
    if data is None:
        raise JournalError(f"the {what} {sha} in the scheduler journal cannot be read")
    found = digest(data)
    if found != sha:
        raise JournalError(f"the {what} {sha} does not match its recorded hash: its bytes hash to {found}")
    try:
        doc = json.loads(data)
    except ValueError as exc:
        raise JournalError(f"the {what} {sha} is not a journal {what}: {exc}") from exc
    if not (isinstance(doc, dict) and doc.get("v") == FORMAT):
        raise JournalError(f"the {what} {sha} is not of journal format {FORMAT}")
    return doc


def _item(row: Any) -> decide.Item:
    if not (isinstance(row, list) and len(row) == 10 and isinstance(row[0], str) and isinstance(row[3], str)
            and all(_whole(v) for v in (*row[1:3], *row[4:]))):
        raise ValueError("a call is a call id, a class and eight whole numbers")
    return decide.Item(*row)


def _running(row: Any) -> decide.Running:
    if not (isinstance(row, list) and len(row) == 5 and isinstance(row[0], str) and all(_whole(v) for v in row[1:4])
            and _number(row[4])):
        raise ValueError("a running call is a call id, three whole numbers and an end time")
    return decide.Running(*row)


def recorded(sha: str, path: Path | None = None) -> tuple[decide.Snapshot, float]:
    """The snapshot and the `now` behind the frame `sha`, rebuilt from the journal at `path` (the Knight home's when
    None) after the frame and each block it names are checked against their hashes. Raise JournalError when one is
    missing, unreadable or changed, or does not hold what a frame or block holds."""
    where = path if path is not None else folder()
    if os.path.lexists(where):
        _owner_only(where)
    body = _read(where, sha, FRAME, "frame")
    try:
        items: list[decide.Item] = []
        for block_sha, bits in body["waiting"]:
            block = _read(where, block_sha, BLOCK, "block")
            calls = block["items"]
            mask = bytes.fromhex(bits)
            if not isinstance(calls, list) or len(mask) != (len(calls) + 7) // 8:
                raise ValueError(f"the bitmap of block {block_sha} does not cover its {len(calls)} calls")
            items.extend(_item(call) for n, call in enumerate(calls) if mask[n // 8] >> (n % 8) & 1)
        p3, p4 = body["credits"]
        slots, now, held = body["slots"], body["now"], body["held"]
        if not (_whole(slots) and _whole(p3) and _whole(p4) and _number(now) and isinstance(held, list)
                and all(_whole(h) for h in held)):
            raise ValueError("the slots, credits and held engagements are whole numbers, and now is a number")
        snapshot = decide.Snapshot(slots=slots, items=tuple(items), running=tuple(_running(r) for r in body["running"]),
                                   held=frozenset(held), credits=decide.Credits(p3=p3, p4=p4))
    except JournalError:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise JournalError(f"the frame {sha} does not hold a snapshot this release reads: {exc}") from exc
    return snapshot, float(now)
