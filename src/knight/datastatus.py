"""knight data status: per engagement and per data class, how much Knight keeps on this machine and where.

It reports and judges nothing. Each engagement's files are found in four places: its sealed store
(records.engagement_dir), its audit chain (audit.chain_path), its report folder (records.report_dir) and its event log
folder. Each file found is counted in the class of the data map row whose place matches it (datamap.ROWS, the `H/`
paths in each row's `where`, the deepest match winning), so a new writer shows up here once it has a row. A file no
row matches is listed as unclassed, never dropped.

It reads by stat alone: os.lstat and os.scandir, never following a symbolic link. A symbolic link is listed as a link
and its target is never counted or walked. No file under the sealed store or the keys folder is opened, so no key is unwrapped and no
writer card is read. The only files it opens are the audit chain, through audit.entries, and queue.db, read only;
either one is left unread when it, or a folder between the Knight home and it, is a symbolic link. A hard link cannot
be told from the file by its lstat, so a hard link of a key file under the chain's name is still read; nothing of it is
shown.

Every name it took from the disk (an engagement read from a folder name, a link, an unclassed file) passes through
knight.output before it is shown, in the text and in the JSON alike. The numbers are labelled with the time they were
read, since knightd may write while they are read.
"""
from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from knight import approval, audit, close, datamap, eventlog, keystore, paths, queuestore, records, schedjournal
from knight.output import terminal as t

SCHEMA = "knight.data-status/1"
# The classes this counter finds files of. Class F leaves the machine, so no file holds it.
COUNTED = ("A", "B", "C", "D", "E")
# What close due says until a retention period is set.
CLOSE_DUE = "not set: no retention period (DM3)"
STAMP = "%Y-%m-%dT%H:%M:%SZ"
CHAIN_TIME = "%Y-%m-%dT%H:%M:%S.%fZ"
NOINDEX = ".noindex"
CHAIN_SUFFIX = ".jsonl"
OPERATOR_PATH = "operator path"
# A name any engagement could have: records.report_dir(ANY).parent is the folder every engagement's report folder is
# in, so records.py stays the one module that names it.
ANY = "any"

# An `H/` path in a row's `where`: placeholders such as <keyed name> may hold a space.
HOME_PATH = re.compile(r"H/(?:<[^<>]*>|[^\s,;<])*")
PLACEHOLDER = re.compile(r"<[^<>]*>")


@dataclass(frozen=True)
class Place:
    """One `H/` path of a data map row, one pattern per folder level. It matches a path of the same depth, and every
    path below one it matches."""

    row: str
    cls: str
    parts: tuple[re.Pattern[str], ...]

    def depth(self, rel: tuple[str, ...]) -> int | None:
        if len(self.parts) > len(rel) or not all(p.fullmatch(s) for p, s in zip(self.parts, rel, strict=False)):
            return None
        return len(self.parts)


def _segment(text: str) -> re.Pattern[str]:
    pieces = PLACEHOLDER.split(text)
    return re.compile("[^/]+".join(re.escape(piece) for piece in pieces))


def _places() -> tuple[Place, ...]:
    found = []
    for row in datamap.ROWS:
        for token in HOME_PATH.findall(row.where):
            levels = [level for level in token[2:].split("/") if level]
            if levels:
                found.append(Place(row.id, row.cls, tuple(_segment(level) for level in levels)))
    return tuple(found)


PLACES = _places()


def classify(rel: tuple[str, ...]) -> Place | None:
    """The data map place a path under the Knight home falls in: the deepest that matches, or None when none does or
    the deepest ones disagree on the class."""
    best: list[Place] = []
    deepest = 0
    for place in PLACES:
        depth = place.depth(rel)
        if depth is None or depth < deepest:
            continue
        if depth > deepest:
            best, deepest = [], depth
        best.append(place)
    return best[0] if best and len({place.cls for place in best}) == 1 else None


@dataclass
class Count:
    files: int = 0
    bytes: int = 0
    oldest: float | None = None
    newest: float | None = None

    def add(self, st: os.stat_result) -> None:
        self.files += 1
        self.bytes += st.st_size
        self.oldest = st.st_mtime if self.oldest is None else min(self.oldest, st.st_mtime)
        self.newest = st.st_mtime if self.newest is None else max(self.newest, st.st_mtime)

    def view(self) -> dict[str, Any]:
        return {"files": self.files, "bytes": self.bytes, "oldest": _stamp(self.oldest), "newest": _stamp(self.newest)}


@dataclass
class Walk:
    """What a stat walk found: each file with its lstat, each link and each folder that could not be listed."""

    files: list[tuple[Path, os.stat_result]] = field(default_factory=list)
    links: list[Path] = field(default_factory=list)
    unreadable: list[Path] = field(default_factory=list)


def _stamp(when: float | None) -> str | None:
    """A file time as a UTC stamp, or None when there is none or no calendar holds it (a RAM volume can keep 2**40)."""
    if when is None:
        return None
    try:
        return datetime.fromtimestamp(when, UTC).strftime(STAMP)
    except (ValueError, OverflowError, OSError):
        return None


def _linked(path: Path) -> bool:
    """Whether `path`, or a folder between the Knight home and it, is a link, by os.lstat alone. A file that would be
    opened through a link is never opened, so a link into the sealed store or the keys folder cannot be read."""
    home = paths.home()
    try:
        steps = path.relative_to(home).parts
    except ValueError:
        steps = path.parts
        home = Path(path.anchor)
    here = home
    for step in steps:
        here = here / step
        try:
            if stat.S_ISLNK(os.lstat(here).st_mode):
                return True
        except FileNotFoundError:
            return False
        except OSError:
            return True
    return False


def walk(top: Path, found: Walk | None = None) -> Walk:
    """Every file at or under `top`, by os.lstat and os.scandir alone; a link is listed and never followed."""
    found = Walk() if found is None else found
    stack = [top]
    while stack:
        path = stack.pop()
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError:
            found.unreadable.append(path)
            continue
        if stat.S_ISLNK(st.st_mode):
            found.links.append(path)
        elif not stat.S_ISDIR(st.st_mode):
            found.files.append((path, st))
        else:
            try:
                with os.scandir(path) as listing:
                    names = sorted(entry.name for entry in listing)
            except OSError:
                found.unreadable.append(path)
                continue
            stack.extend(path / name for name in reversed(names))
    return found


def _shown(home: Path, path: Path) -> str:
    """A path under the home as the data map writes it, H/..., through knight.output."""
    return t("H/" + "/".join(path.relative_to(home).parts))


def _event_folder(engagement: str) -> Path:
    return paths.home() / eventlog.FOLDER / eventlog.ENGAGEMENTS / engagement


def machine_places() -> dict[str, Path]:
    """The machine-wide places, from the code that writes each."""
    return {"knightd_log": paths.home() / "run" / "knightd.log", "event_logs": paths.home() / eventlog.FOLDER,
            "sched_journal": schedjournal.folder(), "approvals_db": approval.default_ledger(),
            "kek_file": keystore.FileCustody.path()}


def _chain(engagement: str) -> Path:
    """The engagement's audit chain file. An id that differs only by case from another chain's is refused by
    audit.chain_path; its own name under the home's audit folder is used then, and that chain is counted under its own
    id."""
    try:
        return audit.chain_path(engagement)
    except audit.AuditError:
        return records.home() / "audit" / f"{engagement}{CHAIN_SUFFIX}"


def _unseen(note: str | None, what: str, why: str | None) -> str | None:
    """The state's note, with the reason added when the state comes from a file that could not be looked at
    (audit.marker_look, audit.halt_look) and not from a file seen, so the page never gives that state bare."""
    if why is None:
        return note
    said = t(f"the {what} could not be looked at: {why}")
    return said if note is None else f"{note}; {said}"


def _state(engagement: str, now: datetime) -> tuple[str, str | None, int | None]:
    """The engagement's state, a note on it, and the whole days since its chain's first entry."""
    if _linked(_chain(engagement)):
        return "unknown", "the audit chain is a symbolic link; not read", None
    try:
        entries = audit.entries(engagement)
    except (audit.AuditError, OSError, UnicodeDecodeError) as exc:
        return "unknown", t(f"the audit chain cannot be read: {exc}"), None
    try:
        closed_marker, marker_why = audit.marker_look(engagement)
        halt_file, halt_why = audit.halt_look(engagement)
    except (audit.AuditError, OSError) as exc:
        return "unknown", t(f"the closed marker or the halt file cannot be looked up: {exc}"), None
    age = None
    if entries:
        try:
            first = datetime.strptime(str(entries[0].get("time")), CHAIN_TIME).replace(tzinfo=UTC)
            age = (now - first).days
        except ValueError:
            age = None
    shut = audit.closed_entry(entries)
    note = None if entries else "no audit chain"
    if shut is not None or closed_marker:
        return "closed", (f"closed at audit chain entry {shut.get('seq')}" if shut is not None
                          else _unseen(note, "closed marker", marker_why)), age
    if halt_file:
        return "halted", _unseen(note, "halt file", halt_why), age
    # Read without the operator's key, so a release the operator signed is not counted (audit.legal_hold).
    hold = audit.legal_hold(entries, None)
    if hold is not None:
        return "on hold", (f"set at audit chain entry {hold.get('seq')} ({t(hold.get('kind'))}); read without the "
                           "operator's key, so a signed release is not counted"), age
    return "open", note, age


class Queue:
    """queue.db opened read only once for the whole run, or the reason it could not be."""

    def __init__(self) -> None:
        self.path = queuestore.queue_path()
        self.present = os.path.lexists(self.path)
        self.error: str | None = None
        self.store: queuestore.SqliteQueue | None = None
        if self.present and _linked(self.path):
            self.error = "queue.db is a symbolic link; not read"
        elif self.present:
            try:
                self.store = queuestore.SqliteQueue(self.path, writer=False)
            except (queuestore.QueueError, OSError) as exc:
                self.error = t(exc)

    def rows(self, engagement: str) -> int | None:
        if self.store is None:
            return None
        try:
            return sum(self.store.counts(engagement).values())
        except Exception as exc:  # noqa: BLE001 - a read that fails is said, never fatal
            self.error = t(exc)
            return None

    def close(self) -> None:
        if self.store is not None:
            self.store.close()

    def view(self) -> dict[str, Any]:
        return {"present": self.present, "error": self.error}


def _engagement(engagement: str, home: Path, queue: Queue, now: datetime) -> dict[str, Any]:
    state, note, age = _state(engagement, now)
    chain = _chain(engagement)
    places = {"store": records.engagement_dir(engagement), "chain": chain,
              "reports": records.report_dir(engagement), "event_log": _event_folder(engagement)}
    classes = {cls: Count() for cls in COUNTED}
    totals: dict[str, dict[str, int]] = {}
    links: list[str] = []
    unclassed: list[dict[str, Any]] = []
    unreadable: list[str] = []
    for name, top in places.items():
        found = walk(top)
        totals[name] = {"files": len(found.files), "bytes": sum(st.st_size for _path, st in found.files)}
        for path, st in found.files:
            place = classify(path.relative_to(home).parts)
            if place is None or place.cls not in classes:
                unclassed.append({"path": _shown(home, path), "bytes": st.st_size})
            else:
                classes[place.cls].add(st)
        links.extend(_shown(home, path) for path in found.links)
        unreadable.extend(_shown(home, path) for path in found.unreadable)
    shown = {cls: count.view() for cls, count in classes.items()}
    shown["A"]["queue_rows"] = queue.rows(engagement)
    after = None
    if state == "closed":
        after = {"reports": totals["reports"]["bytes"], "chain": totals["chain"]["bytes"],
                 "event_log": totals["event_log"]["bytes"]}
    return {"engagement": t(engagement), "state": state, "state_note": note, "age_days": age, "classes": shown,
            "places": totals, "links": sorted(links), "unclassed": sorted(unclassed, key=lambda u: u["path"]),
            "unreadable": sorted(unreadable), "close_due": CLOSE_DUE, "after_close": after}


def _found_names(home: Path) -> tuple[list[str], list[Path]]:
    """Every engagement named on the disk, and each entry of the folders searched that can name none."""
    names: set[str] = set()
    stray: list[Path] = []
    searched = ((records.engagements_dir(), NOINDEX, True), (home / "audit", CHAIN_SUFFIX, False),
                (records.report_dir(ANY).parent, "", True), (home / eventlog.FOLDER / eventlog.ENGAGEMENTS, "", True))
    for folder, suffix, folders in searched:
        try:
            with os.scandir(folder) as listing:
                entries = [(entry.name, entry.is_dir(follow_symlinks=False)) for entry in listing]
        except OSError:
            continue
        for name, is_dir in entries:
            stem = name[: -len(suffix)] if suffix and name.endswith(suffix) else (None if suffix else name)
            if stem is not None and is_dir == folders and paths.safe_id(stem):
                names.add(stem)
            else:
                stray.append(folder / name)
    return sorted(names), stray


def not_counted() -> list[str]:
    """What this counter cannot see, said on every run: close.UNREACHED and every data map row at an operator path."""
    operator = [f"{row.id}: {row.where}" for row in datamap.ROWS if row.where.startswith(OPERATOR_PATH)]
    return [*close.UNREACHED, *operator]


def view(engagement: str | None = None, now: datetime | None = None) -> dict[str, Any]:
    """The counts, as one JSON-ready object (schema knight.data-status/1). Every engagement on the disk, or the one
    named; a name that cannot name an engagement raises records.RecordError."""
    if engagement is not None:
        records.engagement_dir(engagement)
    now = datetime.now(UTC) if now is None else now
    home = records.home()
    names, stray = _found_names(home)
    queue = Queue()
    try:
        engagements = [_engagement(name, home, queue, now) for name in ([engagement] if engagement else names)]
    finally:
        queue.close()
    unclassed = []
    for path in stray:
        found = walk(path)
        size = sum(st.st_size for _path, st in found.files)
        unclassed.append({"path": _shown(home, path), "bytes": size})
    machine: dict[str, Any] = {}
    for name, place in machine_places().items():
        if name == "kek_file":
            machine[name] = os.path.lexists(place)
        else:
            count = Count()
            for _path, st in walk(place).files:
                count.add(st)
            machine[name] = count.view()
    machine["queue"] = queue.view()
    return {"schema": SCHEMA, "read_at": now.strftime(STAMP), "home": t(home), "engagements": engagements,
            "unclassed": sorted(unclassed, key=lambda u: u["path"]), "machine": machine, "not_counted": not_counted()}


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _count(count: dict[str, Any]) -> str:
    line = f"{_plural(count['files'], 'file')}, {_plural(count['bytes'], 'byte')}"
    if count["files"]:
        line += f", oldest {count['oldest']}, newest {count['newest']}"
    return line


def text(shown: dict[str, Any]) -> str:
    """The view as the lines knight data status prints."""
    lines = [f"knight data status, read at {shown['read_at']} from {t(shown['home'])}; knightd may write while it is read"]
    if not shown["engagements"]:
        lines.append("no engagement has files in this Knight home")
    for eng in shown["engagements"]:
        age = "" if eng["age_days"] is None else f", {_plural(eng['age_days'], 'day')} since its first audit chain entry"
        note = "" if eng["state_note"] is None else f" ({t(eng['state_note'])})"
        lines.append(f"engagement {t(eng['engagement'])}: {eng['state']}{note}{age}")
        for cls in COUNTED:
            count = eng["classes"][cls]
            line = f"  {cls} {datamap.CLASSES[cls].lower()}: {_count(count)}"
            if cls == "A":
                rows = count["queue_rows"]
                missing = "not read" if shown["machine"]["queue"]["present"] else "none, no queue.db"
                line += f"; queue rows {missing if rows is None else rows}"
            lines.append(line)
        lines.append(f"  close due: {eng['close_due']}")
        if eng["after_close"] is not None:
            after = eng["after_close"]
            lines.append(f"  after close: reports {_plural(after['reports'], 'byte')}, chain "
                         f"{_plural(after['chain'], 'byte')}, event log {_plural(after['event_log'], 'byte')}")
        lines.extend(f"  link, not followed: {t(link)}" for link in eng["links"])
        lines.extend(f"  unclassed: {t(u['path'])}, {_plural(u['bytes'], 'byte')}" for u in eng["unclassed"])
        lines.extend(f"  could not be listed: {t(path)}" for path in eng["unreadable"])
    lines.extend(f"unclassed: {t(u['path'])}, {_plural(u['bytes'], 'byte')}" for u in shown["unclassed"])
    machine = shown["machine"]
    lines.append("machine:")
    for name, label in (("knightd_log", "knightd.log"), ("event_logs", "event logs"),
                        ("sched_journal", "scheduler journal"), ("approvals_db", "approvals.db")):
        lines.append(f"  {label}: {_count(machine[name])}")
    lines.append(f"  kek.file: {'present' if machine['kek_file'] else 'absent'}")
    queue = machine["queue"]
    lines.append(f"  queue.db: {'present' if queue['present'] else 'absent'}"
                 + ("" if queue["error"] is None else f", not read: {t(queue['error'])}"))
    lines.append("what this count does not see, and what close cannot reach:")
    lines.extend(f"  {t(line)}" for line in shown["not_counted"])
    return "\n".join(lines) + "\n"

