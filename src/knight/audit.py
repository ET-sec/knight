"""The audit chain and the runtime halt.

Audit chain. Every proposal outcome, approval spend, halt and resume is one
line in `$KNIGHT_HOME/audit/<engagement>.jsonl`. Each entry carries the hash
of the entry before it and its own hash over everything else in it, so an
edited, deleted, reordered or inserted line breaks every hash after it.
`verify` checks a chain without trusting the code that wrote it. Nothing yet
anchors the newest hash outside this machine (docs/engineering/known-gaps.md).

Every append verifies before it writes: one given a `check` verifies the
whole chain, and one without verifies its tail (`_tail`: the last line ends
in a newline, and its seq, its digest and its link to the line before hold).
A chain whose tail does not verify takes no new entry but a halt's, which is
written on top of a last line that parses and not at all on a torn one. The
recovery is a new engagement id (docs/engineering/known-gaps.md), except for a torn last line
that `repair` may cut (below). `entries` is the verified
read. `read` is unverified, for display and tests, and so is the halt's own
read (`_sweep_entries`), so a broken chain never stops a kill. Every write
and read waits at most LOCK_SECONDS for the chain's lock and then raises
LockTimeout, class `infra_transient` (decision 0039), so a writer that hangs
holding it stops no halt: the halt sweeps the daemons it knows and says it
could neither read nor record the chain. While `append` or `repair` holds the
exclusive lock it names itself in a sidecar file (observe.py `hold_chain`),
so a LockTimeout on the chain says which process held it, by its pid and one
fixed word, or that the holder is unknown. The sidecar is never part of the
chain: a write of it that fails is passed over, and the halt neither writes
nor reads one.

Durability. An append writes its line whole, in as many writes as the
system takes, and flushes it to the drive before it returns (`paths.flush`:
F_FULLFSYNC on macOS, where fsync can leave the line in the drive's cache,
and fsync on a volume that refuses it or on any other system); the first
entry of a chain flushes the chain's folder too. A write or flush that fails,
on a full disk or past a file size limit, cuts the file back to where the
chain ended and raises, so it leaves no torn last line. Every entry this
version writes carries `"sync": "full"` inside the body its hash covers;
an older entry has none and verifies as it did. Run records and evidence are
flushed with their folders before the entry that names them is written
(`paths.write_private`).

Torn tail repair. A last line with no newline that does not parse is a write
that never returned. When the chain before it verifies and its entries carry
the `sync` marker (the last one, and every one from the first marked one),
`knight audit repair` cuts it (`repair`): the operator signs a statement
naming the entry the fragment hangs from and the fragment's length and
SHA-256 hash, with a passkey beside the key file when the scope's
`approval_signers` ask for one, as for a resume. The cut is flushed and a
`chain_repair` entry records the statement, the signature and the signer.
Nothing cuts a tail by itself: `append` and `halt` still refuse a torn one
and record nothing. A last line that parses, an older chain with no marker
and any other break are still refused, and their recovery is a new
engagement id. A `chain_repair` entry makes plans made before it stale.

Paused runs. An `injection_suspected` or `credential_revoke` entry pauses
the run ids it names in every process (`paused`), until the operator signs
a `pause_acknowledged` entry naming that pause's seq and hash with the
operator's key, and a passkey when the scope's `approval_signers` ask for
one, as for a resume (`acknowledge`, decision 0016).

Legal hold. An injection pause, a lane stopped at a decoy, a revoked
owner's proof, a revoked run credential, and a call or lookup refused with
class `target_caused` each set a legal hold on the engagement
(`legal_hold`), which closing it will refuse. The chain is the only record
of a hold, so deleting a file lifts nothing. The operator lifts it with a
signed `legal_hold_released` entry naming the hold and the newest trigger it
covers, with a passkey when the scope's `approval_signers` ask for one, as
for a resume (`release_hold`); a trigger written later sets a new hold.
Nothing keeps evidence for a minimum time: only a hold delays close.

Close. `knight engagement close` (close.py) appends `engagement_closed`, a
fact and the engagement's last word, then shreds its evidence. The entry is
read by what refuses after it: `commit.check` and a claim refuse on it
(`closed_entry`), a resume refuses it, and the key store gives no key. A
`closed/<engagement>` marker beside the halt files keeps the engagement
halted with no halt file (`halted`); deleting the marker reopens nothing,
since the entry stays. Reopening needs a new engagement id. A run's credential
and a phone callback record refuse on it too, under the chain's lock
(X-seal-after-close). An append with no check of its own is still
taken after it, the halt among them; `after_close` names every entry after
the close, expected or not expected, and `knight audit verify` and doctor
print what it names, refusing nothing. Just ahead of `engagement_closed`, in
the same append, close chains `notebook_closed` (`NOTEBOOK_CLOSED`), the count
of notebook slots it removed once its checks held again under the lock
(decision 0033, its note of 2026-12-05).

Runtime halt. `$KNIGHT_HOME/halt/<engagement>.json` is the kill switch. It
needs no signature, because the person stopping a test in a hurry may not
hold the key. It is written to a temp file, flushed, renamed, and then its
folder is flushed, so after a power loss it is there whole or not at all.
While it is there in any form the harness hands the gate a halted scope, and
`halt` also kills every running container labelled with the engagement.
Resuming needs the operator's key, and a passkey when the scope's
`approval_signers` ask for one, as for an approval (decision 0013). The
`resume` entry names the halt entry it lifts and who signed, and lands before
the halt file is removed, on a chain that verifies. A resume lifts only a halt
the chain records, and the file goes in the same step as the entry, under the
chain's lock: it is renamed aside first (`_aside`, which counts as halted too)
and removed only when it is still the file the resume was signed for. A halt
takes no lock, so one can land at any point of that; its file stands
(`_lift_file`).

A halt reaches every Docker daemon that may hold the engagement's work, not
only the one the shell names: the daemons Knight is configured with (the
lanes daemon and knight-re, daemons.py), and every daemon an open claim or
an open call start in the chain records. A call writes `call_started`, with
the name, socket and id of its daemon, before its tool starts (an osint
query before its first container; a lab name's lookup runs on the lanes
daemon before the start), and its `call` or `osint_query` entry
closes it, unless that entry says a container
of the call may still run (`unstopped`): that start stays open until a halt
reaches its daemon or knight reconcile confirms the kill and writes a
`slot_release`. The daemons Knight is configured with are swept at once,
beside the read of the chain, since a process that hangs on the chain's lock
keeps that read waiting for LOCK_SECONDS; when the read came late they are
swept once more after it. The halt reads the chain only once
the halt file exists: a call that writes its start later finds the file
before its tool starts, and the second sweep reads the chain again for a
start that landed meanwhile. A chain that does not verify still names
daemons from its lines. On
every daemon, each on a thread of its own so a hung socket costs no other
daemon its time, the halt asks the daemon who it is, tells its guards to
drop all traffic, then kills its containers by label and removes the ones
docker run has made and not yet started (the created state, which docker ps
lists only with -a); the same thread sweeps that daemon again a second
after its first pass, so a stalled daemon delays no other daemon's second
pass, and kills what started meanwhile. A daemon that does not say who it
is in time gets no second pass, and the halt is then incomplete. A halt
file that cannot be written, as on a full disk, never stops the sweep: the
halt says new calls are not refused and is incomplete. No guard runs on
knight-re, so no drop is sent there: one would only run commands in
containers the guest picked.

The `halt` entry lists every daemon swept, whether it answered and the id it
reported; a daemon that listed, dropped and killed but did not say who it is
is marked `answered`, so it counts as a daemon the halt reached, though no
recorded work can be matched to it. Work whose recorded id no daemon
reported is not known to have stopped: its daemon did not answer, or the
daemon at its socket now reports another id (knight-re is recreated behind
the same socket). Then, or when no
daemon answered at all, or when the chain did not verify, or when a daemon
still lists a container after the kill (docker kill failed, or the second
sweep lists an id the first one killed), or when a daemon's second sweep
was skipped, a `halt_incomplete` entry says why and `knight halt` exits 1.
A daemon whose sweep has not finished after SWEEP_SECONDS counts as not
answering. A chain the halt cannot read, or
cannot write its entry to, never stops the kill. A daemon that
does not answer and holds no recorded work does not make a halt incomplete,
since Docker Desktop and knight-re never run together. Work whose daemon was
replaced closes after one such report; work on a daemon that did not answer
stays open for the next halt. What knight-re's daemon reports is the guest's
word (decision 0020).
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import json
import os
import signal
import stat
import sys
import threading
import subprocess
import time
from collections.abc import Callable, Container, Collection, Iterable
from datetime import UTC, datetime
from dataclasses import dataclass, field, fields
from functools import partial
from pathlib import Path
from typing import Any

from knight import failure, paths
from knight.anchor import AnchorError

GENESIS = "0" * 64
# How long each daemon's thread waits after a halt's first pass on it before its second.
SECOND_SWEEP_SECONDS = 1.0
# How long a halt's read of the chain may take before the daemons swept beside it are swept once more after it.
PROMPT_READ_SECONDS = 1.0
# The longest one daemon's kill sweep, both passes, may hold a halt, and the same limit again bounds the halt's catch-up
# sweep and its stopped pass: past it the daemon's row reads as not reached and the halt goes on.
SWEEP_SECONDS = 60.0
# The time the stopped-leftover step is kept clear of its pass's own limit (`_sweep_stopped`). The step checks this
# deadline before each call it takes up, and kill_call before every docker ps and docker rm, its closing listing too, so
# no docker command starts once the deadline has passed: at most the one already running then is still to finish, and
# daemons.PS_SECONDS (10s) bounds it. This margin exceeds that, so a daemon's thread returns before the pass stops
# waiting for it, and no removal starts after the halt entry is written.
STOPPED_MARGIN = 20.0
# The most call ids one daemon's stopped listing drives in one stopped pass: the rest are left and reported, so a daemon
# whose reply names many calls (knight-re, whose reply is the guest's word) cannot drive unbounded lease and docker
# work. Together with the deadline this bounds the stopped step.
MAX_STOPPED_CALLS = 64
CALL_STARTED, HALT_INCOMPLETE = "call_started", "halt_incomplete"
# How a slot_release says that the kill was confirmed (reconcile.KILL_CONFIRMED, which a test holds equal).
RELEASE_CONFIRMED = "kill_confirmed"
# knight reconcile's entries (reconcile.py): a slot it released, naming the start, and the orphans it killed.
SLOT_RELEASE, ORPHAN_KILLED = "slot_release", "orphan_killed"
# The longest a write or a read waits for the chain's lock. A checked append on a chain of 100,000 entries takes
# about two seconds, so a few dozen writers queued behind one another can wait close to a minute.
LOCK_SECONDS = 60.0


class AuditError(Exception):
    """The chain is broken, or a halt or resume could not be carried out."""


class LockTimeout(AuditError):
    """A lock was still held by another writer when its wait ran out: Knight's own infrastructure, never a refusal a run counts."""

    failure_class = failure.INFRA_TRANSIENT


def wait_lock(fd: int, operation: int, seconds: float, what: str) -> None:
    """Take `flock` `operation` on `fd`, trying again until a monotonic deadline `seconds` away; then raise LockTimeout naming `what`."""
    deadline = time.monotonic() + seconds
    pause = 0.001
    while True:
        try:
            fcntl.flock(fd, operation | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            pass
        left = deadline - time.monotonic()
        if left <= 0:
            raise LockTimeout(f"{what} was still locked by another writer after {seconds:g} seconds; nothing was read or written, so try again once that writer finishes or is stopped")
        time.sleep(min(pause, left))
        pause = min(pause * 2, 0.05)


def _wait_chain(fd: int, operation: int, engagement: str, named: bool = True) -> None:
    """`wait_lock` on `engagement`'s chain for LOCK_SECONDS. When `named`, a LockTimeout also says who held the lock:
    the pid and the word of a lock sidecar that passes every check and whose process is alive (observe.py
    `chain_holder`), and otherwise that the holder is unknown. The halt waits with named=False and reads no sidecar."""
    try:
        wait_lock(fd, operation, LOCK_SECONDS, f"the audit chain of {engagement!r}")
    except LockTimeout as exc:
        if not named:
            raise
        raise LockTimeout(f"{exc}; {_holder(engagement)}") from None


def _holder(engagement: str) -> str:
    try:
        # Imported here, never at module level: observe.py is one of knightd's own modules.
        from knight import observe

        found = observe.chain_holder(engagement)
    except Exception:  # noqa: BLE001 - a holder that cannot be named is unknown
        found = None
    return "the lock's holder is unknown" if found is None else f"the lock's holder is process {found['pid']:d} ({found['what']})"


def _hold(engagement: str, what: str) -> Path | None:
    """Name this process as the holder of `engagement`'s chain lock in its sidecar (observe.py `hold_chain`); never raises."""
    try:
        from knight import observe

        return observe.hold_chain(engagement, what)
    except Exception:  # noqa: BLE001 - a sidecar never fails a chain write
        return None


def _let_go(sidecar: Path | None) -> None:
    """Remove the sidecar `_hold` wrote, before the lock is let go; never raises."""
    if sidecar is None:
        return
    try:
        from knight import observe

        observe.let_chain(sidecar)
    except Exception:  # noqa: BLE001 - a sidecar never fails a chain write
        pass


def _home(strict: bool = True) -> Path:
    """The Knight home the chains and halt files live in. In this module only the kill switch reads it with strict=False (paths.py `home`)."""
    return paths.home(strict=strict)


def _safe(name: str) -> str:
    if not paths.safe_id(name):
        raise AuditError(f"engagement id {name!r} cannot name a file")
    return name


def _one_case(name: str, strict: bool = True) -> str:
    """Refuse an engagement ID that differs from an existing one only by case.

    On macOS and Windows the two IDs would share one chain file and one halt
    file, so one engagement could write into the other's record.
    """
    for folder, suffix in (("audit", ".jsonl"), ("halt", ".json")):
        place = _home(strict) / folder
        if not place.is_dir():
            continue
        for entry in place.iterdir():
            stem = entry.name[: -len(suffix)] if entry.name.endswith(suffix) else None
            if stem is not None and stem != name and stem.casefold() == name.casefold():
                raise AuditError(f"engagement id {name!r} differs only by case from the existing {stem!r}; use the existing id or a different one")
    return name


def chain_path(engagement: str, strict: bool = True) -> Path:
    return _home(strict) / "audit" / f"{_one_case(_safe(engagement), strict)}.jsonl"


def _digest(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _entry_at(line: str, n: int) -> dict[str, Any]:
    """Line `n` of a chain, counted from 1, parsed as an entry, or AuditError in verified_entries' words. The line is
    read by signer.loads, so a name twice in one object is refused as not JSON."""
    from knight import signer

    if not line.strip():
        raise AuditError(f"line {n} is blank")
    try:
        entry = signer.loads(line)
    except signer.SignerError as exc:
        raise AuditError(f"line {n} is not JSON") from exc
    if not isinstance(entry, dict):
        raise AuditError(f"line {n} is not an entry")
    return entry


def _intact(entry: dict[str, Any], n: int) -> bool:
    try:
        return entry.get("hash") == _digest(entry)
    except (ValueError, TypeError, RecursionError):
        raise AuditError(f"line {n} is not an entry") from None


def _whole(text: str) -> None:
    """Refuse a chain whose last line has no newline: a write cut short, or an entry the next one would share a line with."""
    if text and not text.endswith("\n"):
        raise AuditError(f"the chain's last line, line {len(text.splitlines())}, is cut short: it has no newline")


def _tail(text: str) -> tuple[str, int]:
    """The hash and seq the next entry takes, read from the chain's last two lines, or AuditError when the tail does not verify.

    The text must be empty or end in a newline; the last line must be an entry whose seq is the line count minus 1,
    whose own digest matches, and whose `prev` is the hash of the line before it, that line's digest checked too,
    or GENESIS when it is the only line. Lines further back are verified by `verify` and by every check an append
    is given; reading only the tail keeps an append on a long chain cheap.
    """
    _whole(text)
    lines = text.splitlines()
    if not lines:
        return GENESIS, 0
    n = len(lines)
    last = _entry_at(lines[-1], n)
    if type(last.get("seq")) is not int or last["seq"] != n - 1:
        raise AuditError(f"line {n} has seq {last.get('seq')}, expected {n - 1}")
    if not _intact(last, n):
        raise AuditError(f"entry {n - 1} was changed after it was written")
    prev = GENESIS
    if n > 1:
        before = _entry_at(lines[-2], n - 1)
        if not _intact(before, n - 1):
            raise AuditError(f"entry {n - 2} was changed after it was written")
        prev = before.get("hash")
    if last.get("prev") != prev:
        raise AuditError(f"entry {n - 1} does not follow entry {n - 2}")
    return last["hash"], n


def _broken_tail(text: str, why: AuditError) -> tuple[str, int]:
    """Where a halt writes on a tail that does not verify: on top of a last line that parses as an entry, or nowhere.

    A torn last line, or one that names no whole seq and hash, still raises `why`, and the halt records nothing (docs/engineering/known-gaps.md).
    """
    lines = text.splitlines()
    if not text.endswith("\n") or not lines:
        raise why
    try:
        last = json.loads(lines[-1])
    except (ValueError, RecursionError):
        raise why from None
    if not isinstance(last, dict) or type(last.get("seq")) is not int or not isinstance(last.get("hash"), str):
        raise why
    return last["hash"], last["seq"] + 1


def _open_chain(path: Path, flags: int) -> int:
    """The chain at `path` opened for a writer: never through a link, and only when it is an ordinary file of this
    user's own. AuditError names the path otherwise. O_NONBLOCK, so a named pipe there is refused and never waited on."""
    try:
        fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise AuditError(f"the audit chain {path} is a symbolic link; it must be the file Knight wrote, so nothing is written") from exc
        raise
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
        os.close(fd)
        raise AuditError(f"the audit chain {path} is not an ordinary file of this user's own; it must be the file Knight wrote, so nothing is written")
    return fd


def refuse_stand_in(engagement: str) -> None:
    """Raise AuditError when what stands in the chain's place is a link, or no ordinary file of this user's own: every
    writer refuses it (`_open_chain`), whatever a read of it says. A chain not there yet is no stand-in."""
    with contextlib.suppress(FileNotFoundError):
        os.close(_open_chain(chain_path(engagement), os.O_RDONLY))


def ask_locked(engagement: str, ask: Callable[[list[dict[str, Any]]], Any]) -> Any:
    """Ask `ask` of the verified chain under its exclusive write lock, writing nothing, and return its answer:
    a call's commit checks and writes its start under the same lock, so nothing can pass between. A chain
    not there is asked as empty."""
    try:
        fd = _open_chain(chain_path(engagement), os.O_RDONLY)
    except FileNotFoundError:
        return ask([])
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        _wait_chain(fh.fileno(), fcntl.LOCK_EX, engagement)
        text = fh.read()
        _whole(text)
        return ask(verified_entries(text, engagement))


def append(
    engagement: str,
    kind: str,
    data: dict[str, Any],
    check: Callable[[list[dict[str, Any]]], str | None] | None = None,
    *,
    follow_broken_tail: bool = False,
    lead: list[tuple[str, dict[str, Any]]] | None = None,
    after: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Add one entry under an exclusive lock, so two writers cannot fork the chain.

    `check`, when given, reads the verified chain under the same lock and
    returns why the entry must not be written, or None. Nothing can land
    between that check and the write, which is what makes a claim atomic.
    The check may fill in `data` from what it read; the entry is built after it.
    `lead`, a list the check may fill with (kind, data) pairs, is chained in
    its order just ahead of the entry, in the same write under the same lock,
    so the lead entries and the entry are all written or none is; the entry
    is the one returned. A call's start writes its token's removed entry so.
    `after`, when given, runs once the lead entries and the entry are written
    and flushed, still under the lock, and never when the check refuses or the
    write fails; what it raises passes through with the entries written. A
    token's file is removed so, once the entry naming it removed is on disk.
    Without a check the chain's tail is verified (`_tail`). Either way a chain
    that does not verify refuses the entry with AuditError, so no entry is
    chained onto an edit, a missing line or a line cut short.
    `follow_broken_tail` is for the halt alone: it writes on top of a last line
    that parses as an entry but does not verify, so the halt is recorded where
    it can be, and still refuses a torn last line (docs/engineering/known-gaps.md). It also
    finds the chain as the kill switch does, in the pinned state folder whatever
    the environment names (paths.py `home`, strict=False).
    A chain that is a link, no ordinary file or another user's takes no entry from any writer (_open_chain), the halt's
    among them: `halt` goes on without it and says so.
    """
    path = chain_path(engagement, strict=not follow_broken_tail)
    # The places a reason must not name are worked out here, before the lock, so no look at the file system for them
    # runs while every other writer waits.
    places = paths.machine_places()
    paths.private_dir(path.parent)
    fd = _open_chain(path, os.O_RDWR | os.O_CREAT | os.O_APPEND)
    with os.fdopen(fd, "r+", encoding="utf-8") as fh:
        # The halt names no holder and writes no sidecar, so it never reads or waits on one.
        _wait_chain(fh.fileno(), fcntl.LOCK_EX, engagement, named=not follow_broken_tail)
        sidecar = None if follow_broken_tail else _hold(engagement, "append")
        try:
            fh.seek(0)
            text = fh.read()
            length = os.fstat(fh.fileno()).st_size
            if check is not None:
                _whole(text)
                verified = verified_entries(text, engagement)
                refused = check(verified)
                if refused:
                    raise AuditError(refused)
                prev, seq = (verified[-1]["hash"], verified[-1]["seq"] + 1) if verified else (GENESIS, 0)
            else:
                try:
                    prev, seq = _tail(text)
                except AuditError as exc:
                    if not follow_broken_tail:
                        raise
                    prev, seq = _broken_tail(text, exc)
            written = []
            for lead_kind, lead_data in lead or ():
                written.append(_entry(engagement, lead_kind, lead_data, prev, seq, places))
                prev, seq = written[-1]["hash"], seq + 1
            entry = _entry(engagement, kind, data, prev, seq, places)
            written.append(entry)
            line = _lines(written)
            # The first entry flushes the folder too, so a new chain keeps its name after a power loss.
            _write_entry(fh.fileno(), line, length, path.parent if length == 0 else None)
            if after is not None:
                after()
        finally:
            _let_go(sidecar)
    return entry


# The keys of an entry's data whose text is a reason, an error or a cleanup's words: a refusal's or a failure's words,
# which can quote a place on the operator's machine. Every string under one of them, at any depth, is written with
# those places as fixed words (paths.unplaced). No other key is touched: a call start's daemon
# socket can sit in the home folder, and the halt and knight reconcile dial it from the chain.
# A halt row's `left_why`, a call's `gate_no_answer` and a plan note's `unavailable` hold such words too.
REASON_KEYS = frozenset({"reason", "reasons", "kill_error", "stopped_error", "cleanup", "error", "why", "left_why", "gate_no_answer",
                         "unavailable"})


def _signed(value: Any) -> bool:
    """Whether `value` is a signed document: a mapping that holds a non-empty `signature`, at the top of an entry's data
    or at any depth, or a `statement` beside a `signature`. Its words are what was signed, so it is never rewritten."""
    return isinstance(value, dict) and bool(value.get("signature")) and (isinstance(value.get("signature"), (str, dict)) or "statement" in value)


def _unplaced(data: dict[str, Any], places: list[tuple[str, str]] | None = None) -> dict[str, Any]:
    """`data` with every string under a key of REASON_KEYS passed through paths.unplaced (`places`, or machine_places
    when None), a tuple read as a list. A signed document (_signed), the whole data or one inside it, is kept as it is.
    Data nested past the interpreter's limit raises AuditError, so nothing is written."""
    if _signed(data):
        return data
    found = paths.machine_places() if places is None else places

    def walk(value: Any, under: bool) -> Any:
        if _signed(value):
            return value
        if isinstance(value, dict):
            return {key: walk(item, under or key in REASON_KEYS) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [walk(item, under) for item in value]
        return paths.unplaced(value, found) if under and isinstance(value, str) else value

    try:
        return {key: walk(item, key in REASON_KEYS) for key, item in data.items()}
    except RecursionError as exc:
        raise AuditError("the entry's data is nested too deep to write; nothing is written") from exc


def _entry(engagement: str, kind: str, data: dict[str, Any], prev: str, seq: int, places: list[tuple[str, str]] | None = None) -> dict[str, Any]:
    # "sync" sits in the hashed body, so the hash vouches that the entry was written with a full flush. The data is
    # hashed as written, after a place on this machine in a reason has become fixed words (_unplaced).
    entry = {"seq": seq, "time": _now(), "engagement": engagement, "kind": kind, "prev": prev, "data": _unplaced(data, places), "sync": "full"}
    entry["hash"] = _digest(entry)
    return entry


def _lines(written: list[dict[str, Any]]) -> bytes:
    """The chain lines of `written`, one entry each, or AuditError before anything is written when an entry holds a
    number that is not finite: json writes it as Infinity or NaN, which the chain's reader (signer.loads) refuses as
    not JSON, so one such line would leave the whole chain unreadable."""
    try:
        return "".join(json.dumps(each, sort_keys=True, allow_nan=False) + "\n" for each in written).encode("utf-8")
    except ValueError as exc:
        raise AuditError(f"the {written[-1].get('kind')} entry holds a number that is not finite ({exc}); nothing is written") from exc


def _write_entry(fd: int, line: bytes, length: int, folder: Path | None) -> None:
    """Write `line` whole and flush it, then `folder` when given; on any failure cut the file back to `length` bytes and raise.

    A write cut short by a full disk or a file size limit would otherwise leave a torn last line, which refuses every
    later append. The caller holds the chain's lock, so `length` is still the end of the chain.
    """
    try:
        view = memoryview(line)
        while view:
            view = view[os.write(fd, view) :]
        paths.flush(fd)
        if folder is not None:
            paths.fsync_dir(folder)
    except BaseException:
        try:
            os.ftruncate(fd, length)
            paths.flush(fd)
        except OSError:
            pass
        raise


def verify(path: Path) -> int:
    """Return the number of entries if the chain is whole; raise at the first break."""
    return len(verified_entries(path.read_text(encoding="utf-8")))


def verified_entries(text: str, engagement: str | None = None) -> list[dict[str, Any]]:
    """Parse and check a chain read once, so the entries used are the entries checked.

    Given `engagement`, the chain is that engagement's only when every entry names it, as append writes each one: an
    entry naming another engagement, or none, breaks the chain there, so a chain copied under another engagement's
    name, which keeps every seq, link and hash, verifies as no one's but its own (the bundle checker holds
    the same rule). Its words name the engagement asked for and never the value the entry holds. With
    no engagement, as the tools chain is read, the field is not read."""
    prev = GENESIS
    entries: list[dict[str, Any]] = []
    for n, line in enumerate(text.splitlines()):
        entry = _entry_at(line, n + 1)
        if type(entry.get("seq")) is not int or entry["seq"] != n:
            raise AuditError(f"line {n + 1} has seq {entry.get('seq')}, expected {n}")
        if entry.get("prev") != prev:
            raise AuditError(f"entry {n} does not follow entry {n - 1}")
        if entry.get("hash") != _digest(entry):
            raise AuditError(f"entry {n} was changed after it was written")
        if engagement is not None and entry.get("engagement") != engagement:
            raise AuditError(f"entry {n} names another engagement than {engagement!r}")
        prev = entry["hash"]
        entries.append(entry)
    return entries


def read_text(engagement: str, errors: str = "strict", strict: bool = True) -> str | None:
    """The chain's text, read under a shared lock so a write in progress is never seen half done. None if there is no chain.

    `errors` is how bytes that are not UTF-8 are decoded; a halt reads with "replace", so such a byte breaks the
    chain's verification instead of the halt. A sweep reads with strict=False, so it finds the chain as the halt does.
    A read follows a link, since the chain behind it may name the daemons a halt has to reach, and refuses whatever is
    no ordinary file: a halt reads before it kills, and a named pipe would hold it there.
    """
    path = chain_path(engagement, strict)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise AuditError(f"the audit chain {path} is not an ordinary file")
    with os.fdopen(fd, "r", encoding="utf-8", errors=errors) as fh:
        # The halt's read (strict=False) names no holder, so it never reads a sidecar.
        _wait_chain(fh.fileno(), fcntl.LOCK_SH, engagement, named=strict)
        return fh.read()


def entries(engagement: str) -> list[dict[str, Any]]:
    """The chain's entries, verified, read once under a shared lock; empty when no chain exists. Raises AuditError at the first break."""
    text = read_text(engagement)
    return [] if text is None else verified_entries(text, engagement)


def whole_lines(text: str) -> tuple[str, str]:
    """The chain's text split before an unterminated last line: (every line that ends in a newline, the rest)."""
    cut = text.rfind("\n") + 1
    return text[:cut], text[cut:]


def read(engagement: str) -> list[dict[str, Any]]:
    """Every line of the chain as written, unverified: for display and tests. Code that decides anything reads `entries`."""
    path = chain_path(engagement)
    if not path.exists():
        return []
    text = path.read_text(encoding="utf-8")
    try:
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    except (ValueError, RecursionError) as exc:
        raise AuditError("a line of the chain is not JSON") from exc


# --- runtime halt ------------------------------------------------------------


def halt_path(engagement: str, strict: bool = True) -> Path:
    return _home(strict) / "halt" / f"{_one_case(_safe(engagement), strict)}.json"


# The kind `knight engagement close` appends (close.py): a fact, after which the engagement takes nothing new.
CLOSED = "engagement_closed"
# The kind close chains just ahead of CLOSED, in the same write: it removed every notebook slot of the engagement
# (records.remove_notes), with data {"slots": <how many>}, 0 included, on every close.
NOTEBOOK_CLOSED = "notebook_closed"


def closed_path(engagement: str) -> Path:
    """The marker close writes, so a closed engagement stays halted once its halt file is gone."""
    return _home() / "closed" / _one_case(_safe(engagement))


def closed_entry(entries: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The chain's `engagement_closed` entry, or None. `entries` must come from a verified read."""
    return next((e for e in entries if e.get("kind") == CLOSED), None)


def closed_refusal(engagement: str, entry: dict[str, Any]) -> str:
    """Why a closed engagement takes no call, claim or key."""
    return (f"engagement {engagement} was closed at audit chain entry {entry.get('seq')}: it takes no call, no claim and no "
            "new key, and its evidence key is destroyed; reopening it needs a new engagement id")


def not_closed(engagement: str, then: Callable[[list[dict[str, Any]]], str | None] | None = None) -> Callable[[list[dict[str, Any]]], str | None]:
    """An append check that refuses the entry once the chain holds `engagement_closed` or the closed marker is there
    (`marker_refusal`), then asks `then`, when given.

    A call or a lookup that outlived close (its start closed by a halt while its process ran on) records nothing after it,
    and a closed engagement whose chain was removed takes no entry in a new one.
    """

    def check(entries: list[dict[str, Any]]) -> str | None:
        shut = closed_entry(entries)
        if shut is not None:
            return closed_refusal(engagement, shut)
        marked = marker_refusal(engagement)
        if marked is not None:
            return marked
        return then(entries) if then is not None else None

    return check


def marker_refusal(engagement: str) -> str | None:
    """Why a closed engagement takes nothing when its closed marker is there, whatever its chain holds; None when not.

    The marker is looked at and never followed (lstat), as keystore._marker_refusal looks at it: a link that leads
    nowhere, a link loop and a marker that cannot be looked at for any reason but its absence all count as there, so
    the chain refuses an entry wherever the keystore refuses a key (`marker_there`)."""
    if not marker_there(engagement):
        return None
    return (f"engagement {engagement} is closed ({closed_path(engagement)}): it takes no call, no claim and no new key, "
            "whatever its audit chain holds; reopening it needs a new engagement id")


def _there(path: Path) -> tuple[bool, str | None]:
    """Whether a file is at `path`, looked at and never followed (lstat), and why when no look gave the answer.

    Only its absence reads as not there. A link that leads nowhere, a link loop, a folder, and a name that cannot be
    looked at for any other reason (any other OSError) all read as there, so a reader of it fails closed. The second
    value is None when lstat answered, there or absent, and the error's own words when the file reads as there only
    because it could not be looked at, so a reader that shows the answer can say it saw no file. Nothing is opened.
    An OSError from building the path, such as a halt or audit folder that cannot be listed (`_one_case`), comes
    before this look, so it escapes `marker_look`, `halt_look`, `marker_there`, `halt_there` and `halted`, and is the
    caller's to handle."""
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False, None
    except OSError as exc:
        return True, exc.strerror or type(exc).__name__
    return True, None


def marker_look(engagement: str) -> tuple[bool, str | None]:
    """Whether the closed marker (`closed_path`) is there, and why when no look gave the answer, by the rule of `_there`."""
    return _there(closed_path(engagement))


def _aside(path: Path) -> Path:
    """Where a resume holds the halt file at `path` for the moment it compares it (`_lift_file`), in the same folder."""
    return path.with_name(f".{path.name}.lifting")


def halt_look(engagement: str) -> tuple[bool, str | None]:
    """Whether the halt file (`halt_path`) is there, and why when no look gave the answer, by the rule of `_there`.

    A file a resume holds aside (`_aside`) counts as there: it is a halt's until the resume has shown it is the one it
    lifts. The halt file is looked at again after it, since a newer halt's file taken aside goes back before the name
    aside is let go (`_lift_file`), so no order of the looks and the steps of one lift reads a standing halt as gone."""
    path = halt_path(engagement)
    for each in (path, _aside(path), path):
        there, why = _there(each)
        if there:
            return True, why
    return False, None


def marker_there(engagement: str) -> bool:
    """Whether the closed marker is there: the first value of `marker_look`."""
    return marker_look(engagement)[0]


def halt_there(engagement: str) -> bool:
    """Whether the halt file is there: the first value of `halt_look`."""
    return halt_look(engagement)[0]


def halted(engagement: str) -> bool:
    return halt_there(engagement) or marker_there(engagement)


def _halt_file_seen(engagement: str) -> bool:
    """Whether a plain look finds the halt file where `halt` writes it (`halt_path`, strict=False). Never raises.

    The opposite of the gate's fail closed reading (`_there`, `halted`): here any doubt reads as not there. It is asked
    before a halt's stopped pass takes a dead call's lease, which is safe only while the halt file refuses every new
    call, so a name that could not be looked at, or a halt folder that could not be resolved, keeps the removal off.
    """
    try:
        return _there(halt_path(engagement, strict=False)) == (True, None)
    except Exception:  # noqa: BLE001 - asked inside a kill switch's sweep: a look that fails is an answer (no), never a raise
        return False


def _halt_bytes(engagement: str) -> bytes:
    """The halt file's bytes, for resume, read through a descriptor opened with O_NOFOLLOW from an ordinary file alone.

    Knight writes the halt file by rename (`halt`) and never makes it a link, so a link of any kind, to a real file as
    well as to nowhere, is refused, as is anything that is not an ordinary file and a file that cannot be read: the
    halt is not lifted and the name is left as it is. `knight halt` writes the file again by rename, over a link, a
    pipe or a file that cannot be read. A rename cannot replace a folder, so a folder at that name is refused in words
    of its own, which say to remove it by hand first. A halt file that cannot be opened and cannot be looked at
    either (lstat fails for a reason but its absence, as in a halt folder that cannot be searched) is refused in
    words that give the error and say to put the halt folder right by hand, since knight halt cannot write there;
    so is a halt file whose halt or audit folder cannot be listed (`halt_path`, `_one_case`), in words that name that
    folder and the error."""
    try:
        path = halt_path(engagement)
    except OSError as exc:
        raise AuditError(f"the halt file of engagement {engagement} cannot be looked up: "
                         f"{exc.filename or 'the halt or audit folder'} cannot be listed ({exc.strerror}): the halt is "
                         "not lifted and the file is left as it is; once that folder can be read, knight resume lifts it") from exc
    unread = (f"the halt file of engagement {engagement} ({path}) is a link or cannot be read as a file: the halt is not "
              f"lifted and the file is left as it is; knight halt {engagement} writes it again as a file, then knight "
              "resume lifts it")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
    except OSError as exc:
        try:
            os.lstat(path)
        except FileNotFoundError:
            if os.path.lexists(_aside(path)):
                raise AuditError(f"the halt file of engagement {engagement} lies aside: an earlier knight resume ended before it was done, and "
                                 f"the engagement stays halted; run knight halt {engagement}, then knight resume lifts it") from exc
        except OSError as hidden:
            raise AuditError(f"the halt file of engagement {engagement} ({path}) cannot be looked at ({hidden.strerror}): "
                             "the halt is not lifted and the file is left as it is; knight halt cannot write the file in "
                             "a folder it cannot search, so put the halt folder right by hand, run knight halt "
                             f"{engagement}, then knight resume lifts it") from exc
        raise AuditError(unread) from exc
    try:
        mode = os.fstat(fd).st_mode
        if stat.S_ISDIR(mode):
            raise AuditError(f"the halt file of engagement {engagement} ({path}) is a folder: the halt is not lifted and "
                             "the folder is left as it is; knight halt cannot write the file over a folder, so remove "
                             f"the folder and what it holds by hand, run knight halt {engagement}, then knight resume "
                             "lifts it")
        if not stat.S_ISREG(mode):
            raise AuditError(unread)
        chunks: list[bytes] = []
        while chunk := os.read(fd, 65536):
            chunks.append(chunk)
    except OSError as exc:
        raise AuditError(unread) from exc
    finally:
        os.close(fd)
    return b"".join(chunks)


def _halt_recorded(chain: list[dict[str, Any]], held: bytes) -> bool:
    """Whether a `halt` entry of `chain` is of the halt whose file holds `held`: the same engagement, `by` and `time`,
    which halt writes into both and the entry's reason rule leaves as they are (REASON_KEYS). Bytes that are no halt
    document are recorded by nothing."""
    try:
        doc = json.loads(held)
    except (ValueError, RecursionError):
        return False
    if not isinstance(doc, dict) or not isinstance(doc.get("time"), str):
        return False
    return any(e.get("kind") == "halt" and isinstance(e.get("data"), dict)
               and all(e["data"].get(key) == doc.get(key) for key in ("engagement", "by", "time")) for e in chain)


def _is_file_of(path: Path, held: bytes) -> bool:
    """Whether `path` is an ordinary file that holds exactly `held`, opened as `_halt_bytes` opens the halt file; any
    doubt is no."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return False
        found = b""
        while len(found) <= len(held) and (chunk := os.read(fd, 65536)):
            found += chunk
        return found == held
    except OSError:
        return False
    finally:
        os.close(fd)


def _stand_again(engagement: str, path: Path, raw: bytes, *, always: bool) -> tuple[bool, list[str]]:
    """As a halt ends: write its own halt file `raw` again when none stands at `path`, or whatever stands there when
    `always`. Returns whether a halt file stands, and why the halt is incomplete, as a list of one reason or none.

    The file has one name, so a second halt's file takes the place of a first one still at work, and a resume that
    lifts the second takes the only file away. The first then ended as a halt the chain records, no resume answers and
    no file shows. Its entry's `after` step looks under the chain's lock, which a lift holds
    too, so a file that stands there stays: it is a halt's no resume has lifted. A halt the chain took no entry of holds
    no lock, so it always writes: a resume lifts only a halt the chain records, and this one it does not. It may write
    over the file of a newer halt still at work, which looks for its own again as it ends.

    A halt that had to write its file again is incomplete: between the resume and this moment nothing refused a call,
    and its own sweeps may have been over by then, so a call that started runs on until knight halt runs once more."""
    if not always and os.path.lexists(path):
        return True, []
    try:
        paths.private_dir(path.parent)
        paths.replace_private(path, raw)
    except OSError as exc:
        return False, [f"the halt file could not be written again as the halt ended ({exc}); new calls may not be refused"]
    return True, [] if always else ["another halt was lifted while this one was at work, so calls may have started since and may still run: "
                                    f"new calls are refused again; run knight halt {engagement} again to stop what started"]


def _lift_file(engagement: str, held: bytes) -> None:
    """Remove the halt file that holds `held`, the one the resume just written names, and no other. Runs as append's
    `after` step, under the chain's write lock, so no other writer of the chain, close among them, ever finds the
    resume entry beside the file it lifted.

    A halt waits for no lock: it renames its file into place whatever the chain's writers do. So the file is not
    compared and then removed, which would erase a halt that lands between the two. It is renamed aside, one step
    nothing can divide, and only then compared. A halt that lands after the rename makes a new file nobody touches. A
    file taken aside that is not `held` is a newer halt's: it goes back by a link, which never replaces a still newer
    file at the name, and only then is the name aside let go. While it lies aside the engagement reads as halted
    (halt_look), and so it stays when any step here fails: the kill switch fails closed."""
    path = halt_path(engagement)
    aside = _aside(path)
    # Left by a resume that ended before it was done. It can be the halt file itself under a second name, and a rename
    # of one name of a file onto another does nothing. The halt file stands meanwhile: resume read it under this lock.
    if os.path.lexists(aside):
        os.unlink(aside)
    try:
        os.rename(path, aside)
    except FileNotFoundError:
        return
    if not _is_file_of(aside, held):
        try:
            os.link(aside, path, follow_symlinks=False)
        except FileExistsError:
            pass
    os.unlink(aside)
    paths.fsync_dir(path.parent)


def apply_halt(verified_scope: dict[str, Any]) -> dict[str, Any]:
    """The scope the gate sees: halted if the signed value says so, or if the halt file or the closed marker is there
    in any form (`halted`, by lstat: a link to nowhere and a name that cannot be looked at count as there)."""
    engagement = verified_scope.get("engagement")
    if isinstance(engagement, str) and halted(engagement):
        return {**verified_scope, "halted": True}
    return verified_scope


def reached_by(halt: dict[str, Any], daemon: Any) -> bool:
    """Whether a `halt` entry's sweep reached the daemon some work was recorded on: the socket the work was recorded on gave a
    whole answer, with the recorded id.

    Nothing another socket says counts: two virtual machines copied from one report the same id, so an id elsewhere does not
    say which machine answered. A socket the halt has no row for, as when it could not read the chain that names it, was not
    reached. One that answered in full as another daemon was not either: the halt tells it as replaced (`_gaps`).

    A record that names no socket goes by the id. A halt or a piece of work an older Knight wrote names no daemons, and such
    a halt kills by label alone, so it counts as reaching everything, as every halt did then.
    """
    rows = halt.get("daemons")
    if not isinstance(rows, list) or not isinstance(daemon, dict):
        return True
    host, known, found = daemon.get("host"), daemon.get("id"), [r for r in rows if isinstance(r, dict)]
    if isinstance(host, str):
        own = [r for r in found if r.get("host") == host]
        return isinstance(known, str) and bool(own) and all(r.get("reached") is True and r.get("id") == known for r in own)
    return any(r.get("reached") is True and isinstance(r.get("id"), str) and r["id"] == known for r in found)


def replaced(incomplete: dict[str, Any]) -> set[Any]:
    """The entries a `halt_incomplete` reports on a daemon that now answers with another id: work no later halt can reach."""
    rows = incomplete.get("daemons")
    # Only whole numbers are entries: a chain that did not verify can hold anything, and a list is no set member.
    return {seq for r in rows if isinstance(r, dict) and isinstance(r.get("reported_id"), str) and isinstance(r.get("entries"), list) for seq in r["entries"] if type(seq) is int} if isinstance(rows, list) else set()


def open_starts(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Call starts that nothing has closed yet: work whose containers may still run.

    A `call` or an `osint_query` naming the start closes it, unless it says a container of the call may still run
    (`unstopped`: its daemon did not confirm the kill at the timeout or the guard's removal). A `slot_release` naming
    the start closes it too: knight reconcile writes one only after such an outcome, once the kill is confirmed
    (reconcile.py). A halt that reached the daemon the start recorded (`reached_by`) closes it, and so does a `halt_incomplete`
    that reported that daemon replaced.
    """
    open_: dict[Any, dict[str, Any]] = {}
    for e in entries:
        kind = e.get("kind")
        data = e.get("data") if isinstance(e.get("data"), dict) else {}
        if kind == CALL_STARTED and type(e.get("seq")) is int:
            open_[e["seq"]] = e
        elif kind in ("call", "osint_query") and type(data.get("start_entry")) is int and data.get("unstopped") is not True:
            open_.pop(data["start_entry"], None)
        elif kind == SLOT_RELEASE and type(data.get("start_entry")) is int:
            open_.pop(data["start_entry"], None)
        elif kind == "halt":
            open_ = {seq: w for seq, w in open_.items() if not reached_by(data, w["data"].get("daemon") if isinstance(w.get("data"), dict) else None)}
        elif kind == HALT_INCOMPLETE:
            gone = replaced(data)
            open_ = {seq: w for seq, w in open_.items() if seq not in gone}
    return list(open_.values())


# What every reader says of a started call with no outcome (`no_outcome_starts`): it is listed, never refused, since a
# report cut while a call runs is true when it says so.
NO_OUTCOME_WORDS = "the tool started and may have reached the target; nothing records how it ended"
# The lane of an OSINT lookup (osint.LANE, named here since osint imports this module). A lookup's start names its
# source as `tool`, the source's endpoint as `address` and no target (osint.execute refuses a source the catalog does
# not list before it writes the start): it asks a public source and never touches the client's target, so every
# reader names it as a lookup of that source in these words, and the activity log gives it no row (`is_lookup`).
LOOKUP_LANE = "osint"
NO_OUTCOME_LOOKUP_WORDS = "the lookup started and may have reached its public source; nothing records how it ended"


def is_lookup(start: dict[str, Any]) -> bool:
    """True when the `call_started` entry `start` is an OSINT lookup's: its data names LOOKUP_LANE as its lane."""
    data = start.get("data")
    return isinstance(data, dict) and data.get("lane") == LOOKUP_LANE


def no_outcome_starts(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The started calls with no outcome at the head `entries` ends at: each `call_started` entry whose seq no `call`
    or `osint_query` entry among them names as its `start_entry`, in chain order.

    Only an outcome entry counts. Unlike `open_starts`, a halt that reached the start's daemon, a `slot_release` and a
    `halt_incomplete` leave the start listed, since none of them records how the call ended, and an `unstopped` call
    entry takes it off, since that entry is its outcome. The report's section 7, `knight audit attempts` and its
    activity log list these starts, and the stand-alone checker holds a copy of this rule (checker/knight_check.py).
    """
    named: set[int] = set()
    for e in entries:
        data = e.get("data")
        if e.get("kind") in ("call", "osint_query") and isinstance(data, dict) and type(data.get("start_entry")) is int:
            named.add(data["start_entry"])
    return [e for e in entries if e.get("kind") == CALL_STARTED and type(e.get("seq")) is int and e["seq"] not in named]


def open_work(entries: list[dict[str, Any]]) -> list[tuple[int, dict[str, Any]]]:
    """The chain entry and recorded daemon of every open claim and open call start that names one, oldest first.

    One row per entry: a call start that holds its claim (decision.claims) is open work once, however many views name it.
    """
    from knight import decision

    found: dict[int, dict[str, Any]] = {}
    for w in [*decision.open_claims(entries), *open_starts(entries)]:
        recorded = w["data"].get("daemon") if isinstance(w.get("data"), dict) else None
        # Knight writes the three as text; anything else came from a chain that did not verify, which already makes the halt incomplete.
        if type(w.get("seq")) is int and isinstance(recorded, dict) and all(isinstance(recorded.get(k), str) for k in ("name", "host", "id")):
            found.setdefault(w["seq"], recorded)
    return sorted(found.items(), key=lambda item: item[0])


def told_replaced(entries: list[dict[str, Any]]) -> list[tuple[int, dict[str, Any]]]:
    """The chain entry and recorded daemon of all work a `halt_incomplete` closed as replaced (`replaced`) and nothing has
    confirmed stopped since: no outcome of the call without `unstopped`, no release with its kill confirmed, no halt that
    reached that daemon. Such work holds no slot any more, since the machine may be gone for good, and a halt that never
    asked it cannot say that it is done."""
    from knight import decision

    ran: dict[int, dict[str, Any]] = {}
    waiting: dict[int, dict[str, Any]] = {}
    for e in entries:
        kind, seq = e.get("kind"), e.get("seq")
        data: dict[str, Any] = e["data"] if isinstance(e.get("data"), dict) else {}
        recorded, start = data.get("daemon"), data.get("start_entry")
        if kind in (CALL_STARTED, decision.CLAIM):
            if type(seq) is int and isinstance(recorded, dict) and all(isinstance(recorded.get(k), str) for k in ("name", "host", "id")):
                ran[seq] = recorded
        elif kind == HALT_INCOMPLETE:
            waiting.update({s: ran[s] for s in replaced(data) if s in ran})
        elif kind == "halt":
            waiting = {s: d for s, d in waiting.items() if not reached_by(data, d)}
        elif type(start) is int and ((kind in ("call", "osint_query") and data.get("unstopped") is not True) or (kind == SLOT_RELEASE and data.get("how") == RELEASE_CONFIRMED)):
            waiting.pop(start, None)
    return sorted(waiting.items(), key=lambda item: item[0])


def _sweep_entries(engagement: str) -> tuple[list[dict[str, Any]], str | None]:
    """The chain a sweep reads for recorded daemons, and why it did not verify, or None. Never raises.

    A chain that does not verify cannot be trusted to name every daemon, but its lines may still name some, so they
    are read as they are, keeping only lines shaped like entries: a broken chain must never stop a kill. Bytes that
    are not UTF-8, a line nested past Python's recursion limit and a value of the wrong type all count as broken.
    """
    try:
        text = read_text(engagement, errors="replace", strict=False)
    except (AuditError, OSError, ValueError) as exc:
        return [], str(exc)
    if text is None:
        return [], None
    try:
        return verified_entries(text, engagement), None
    except (AuditError, ValueError, TypeError, RecursionError) as exc:
        broken = str(exc) or type(exc).__name__
    found = []
    for line in text.splitlines():
        try:
            entry = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(entry, dict) and type(entry.get("seq")) is int and isinstance(entry.get("data"), dict):
            found.append(entry)
    return found, broken


def _recorded(entries: list[dict[str, Any]], told: bool = False) -> tuple[list[tuple[int, dict[str, Any]]], str | None]:
    """open_work, or with `told` the work told_replaced gives; or nothing and why it could not be read: whatever a chain holds,
    the sweep of the known daemons goes on."""
    try:
        return told_replaced(entries) if told else open_work(entries), None
    except Exception as exc:  # noqa: BLE001 - a kill switch sweeps the daemons it knows and says what it could not read
        return [], f"{type(exc).__name__}: {exc}"


@dataclass
class _Leftovers:
    """What the stopped-leftover step did on one daemon (`_stopped`), each list filled as the step goes.

    The step appends to these lists and never rebinds them, so a reader that stops waiting for a slow step still reads
    what was confirmed by then. `listed` is every id the stopped listing named, so the ids the
    step had not accounted for when the reader gave up can be told from the ones it had.
    """

    swept: list[str] = field(default_factory=list)
    also_removed: list[str] = field(default_factory=list)
    unconfirmed: list[str] = field(default_factory=list)
    left: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    held: list[str] = field(default_factory=list)
    listed: list[str] = field(default_factory=list)

    def as_it_stands(self) -> _Leftovers:
        """A copy of every list as it stands now, for a reader on another thread than the step's.

        `listed` is copied first. Every list only grows, so each list copied after it is at least as current, and an id
        the copy lists is never missing from a list the step had already put it in when `listed` was read.
        """
        listed = list(self.listed)
        return _Leftovers(**{f.name: list(getattr(self, f.name)) for f in fields(self) if f.name != "listed"}, listed=listed)


def _stopped(
    box: Any, engagement: str, lane: str | None, deadline: float, remove: bool, into: _Leftovers | None = None, allowed: Callable[[], bool] | None = None,
) -> _Leftovers:
    """List the engagement's stopped (exited or dead) leftovers on one daemon, and, for a halt, remove the free-lease ones.

    A stopped leftover is a holder or tool a crashed process left behind, or a container the halt's own kill just
    stopped (a real docker kill of a no-`--rm` container leaves it exited). Only the halt removes them (`remove`, the
    pass it runs after its kill sweeps, while its halt file is there): it removes a stopped one only when the lease of the call it
    names (`knight.call`) is free, the same test reconcile's orphan pass takes (`try_lease`): a free lease means the
    owner is gone. A held lease means a process holds that lease now (a live call that owns the cleanup, or a reconcile,
    a close or another halt's stopped pass reading it); the container is left to whoever holds it, and its id is reported in `held`, so a
    held lease is never silently clean. Removal is by the call label narrowed to this engagement and lane (`kill_call`),
    with that method's own confirmation, so it never reaches another engagement's or lane's container; within them it
    takes every container of that dead call, in any state, and one it confirmed gone that the stopped listing had not
    named is recorded apart (`also_removed`). A leftover with no call id, or one whose lease cannot be read, is left and
    reported, never removed on a guess.

    When `remove` is false (a lane stop, a revoked proof: paths run inside a live run), Knight takes no lease
    and removes nothing: taking a dead call's lease here would let a knight-net call in another lane read that call as
    live and slip past the spent-daemon check before the lease is dropped. It lists every stopped leftover
    and reports it as `left` for a halt or reconcile to clear; the reasons go to `notes` for display but the caller does
    not let a lane stop's expected leftovers keep it from `reached`.

    A halt hands in `allowed`, its look at the halt file (`_halt_file_seen`), and the removing step asks it again for
    every call: before it takes the call's lease, and once more with the lease in hand, just before the removal. The
    lease-taking is safe only while the halt file refuses every new call, so when a `knight resume` lifts the halt
    while the step is at work, the step takes no further lease, drops the one it holds without removing, and reports
    the rest as `left`. What is left of the window is one removal already under way.

    The removing step works to `deadline` (a time.monotonic): it starts no removal once the deadline has passed,
    reporting the calls it did not reach as `left`, so no removal runs after the sweep's own limit. The call ids one
    listing drives are capped at MAX_STOPPED_CALLS; the rest are left and reported, so a daemon's reply cannot drive
    unbounded work.

    Fills and returns `into` (a new record when none is given), so a caller that hands one in can read it while the
    step is still running:
    - `swept`: the ids it listed as stopped and removed by a free lease, confirmed gone (never an id it did not list); a
      halt only.
    - `also_removed`: the ids a free-lease removal confirmed gone that the stopped listing had not named: the removal
      is by the call's label in any state, so it also takes a container of that dead call that was not stopped when
      listed (a tool still running because its docker kill failed). Recorded apart, so `swept` stays what was listed
      and no removal is lost from the record; a halt only.
    - `unconfirmed`: the ids of a free-lease removal the daemon did not confirm, which may still be there; a halt only.
    - `left`: the ids of a leftover Knight did not remove (every stopped leftover for a lane stop or revoked proof, and
      for a halt whose file could not be written or was not found by the look; else, for a halt, one with no call id, one
      whose lease could not be read, one not reached before the deadline or the call cap, or one whose turn came after
      the halt file was gone).
    - `errors`: the step's own failures (a listing that failed or was cut at the docker ps byte cap, daemons.MAX_PS, a
      removal the daemon did not confirm), kept apart from the kill's: they go to the row's `stopped_error`, never its `error` (`_sweep_stopped`).
    - `notes`: why each `left` id was left, for display (`left_why`).
    - `held`: the ids skipped because a process held the lease; a halt only.
    - `listed`: every id the stopped listing named.
    """
    from knight import daemons, reconcile  # deferred: reconcile imports audit, and daemons as sweep imports it

    out = _Leftovers() if into is None else into
    swept, also_removed, unconfirmed, left, errors, notes, held = out.swept, out.also_removed, out.unconfirmed, out.left, out.errors, out.notes, out.held
    try:
        listing = box.labelled_stopped(engagement, lane)
    except daemons.DaemonError as exc:
        errors.append(str(exc))
        return out
    out.listed.extend(listing.calls)
    if not remove:
        # Only the halt, once its halt file is written, removes stopped leftovers: a lane stop, a revoked
        # proof, and a halt whose file could not be written or was not found by the look list every one and leave it, for
        # a halt or reconcile to clear. No lease is taken and nothing is removed, so the knight-net window cannot open.
        all_ids = list(listing.calls)
        if all_ids:
            left += all_ids
            notes.append(f"left the stopped containers {daemons.named(all_ids)}: Knight did not remove this stopped leftover in this sweep; knight halt (once its halt file is written) or knight reconcile clears it")
        if listing.more:
            errors.append(daemons.cut(listing, "stopped containers"))
        return out
    no_call = sorted(cid for cid, call in listing.calls.items() if not call)
    if no_call:
        left += no_call
        notes.append(f"left stopped {daemons.named(no_call)} that carry no call id, so Knight cannot tell whose they are or whether a live process owns them")
    if listing.more:
        errors.append(daemons.cut(listing, "stopped containers"))
    by_call: dict[str, list[str]] = {}
    for cid, call in listing.calls.items():
        if call:
            by_call.setdefault(call, []).append(cid)
    ordered = sorted(by_call)
    if len(ordered) > MAX_STOPPED_CALLS:
        # A daemon's reply names more calls than Knight drives in one sweep (knight-re's reply is the guest's word): the
        # rest are left and reported, so the listing cannot drive unbounded lease and docker work.
        over = [cid for call in ordered[MAX_STOPPED_CALLS:] for cid in by_call[call]]
        left += over
        notes.append(f"left the stopped containers {daemons.named(over)} of {len(ordered) - MAX_STOPPED_CALLS} calls past the {MAX_STOPPED_CALLS} Knight removes in one sweep of a daemon")
        ordered = ordered[:MAX_STOPPED_CALLS]
    for call_id in ordered:
        cids = by_call[call_id]
        if time.monotonic() >= deadline:
            # The stopped step's time ran out: the calls not yet reached are left and reported, never removed after the
            # sweep's own limit, so no removal runs once the halt entry is written.
            left += cids
            notes.append(f"left the stopped containers {daemons.named(cids)} of call {call_id}: the sweep's time for the stopped step ran out before Knight reached them")
            continue
        lifted = f"left the stopped containers {daemons.named(cids)} of call {call_id}: the halt file is no longer there, so new calls are not refused and Knight takes no lease of a call that has ended"
        if allowed is not None and not allowed():
            left += cids
            notes.append(lifted)
            continue
        try:
            # Only a failure to take the lease reads as "its lease could not be read": an open or lock that failed (OSError,
            # an O_NOFOLLOW symlink among them), no ordinary file at the path (ReconcileError, a named pipe; a
            # label not shaped like a call id is no call, so lease_path never raises here), or a home that could not be
            # resolved (AnchorError, HomeError among them). Knight cannot tell whose the container is, so it is left and
            # reported, never removed on a guess. A per-call body: one call's failure records its error and goes on.
            lease = reconcile.try_lease(engagement, call_id)
            try:
                free = lease.__enter__()
            except (OSError, AnchorError, reconcile.ReconcileError) as exc:
                left += cids
                notes.append(f"left the stopped containers {daemons.named(cids)} of call {call_id}: its lease could not be read ({exc})")
                continue
            try:
                if not free:
                    # A process holds the lease: leave the container to whoever holds it, and report it as held, never
                    # silently clean, since a held lease no longer always means a live call owns the cleanup.
                    held += cids
                    continue
                if allowed is not None and not allowed():
                    # Looked at again with the lease in hand: a resume that landed between the look above and the lease
                    # must not leave the lease held through a removal. The `finally` below drops it at once.
                    left += cids
                    notes.append(lifted)
                    continue
                try:
                    removed = box.kill_call(call_id, engagement, lane, deadline)
                    swept += [cid for cid in removed if cid in cids]
                    also_removed += [cid for cid in removed if cid not in cids]
                except daemons.UnconfirmedError as exc:
                    swept += [cid for cid in exc.done if cid in cids]
                    also_removed += [cid for cid in exc.done if cid not in cids]
                    # Every listed cid the removal did not confirm gone is reported unconfirmed, so a kill_call that could
                    # not confirm its removals (a later listing failed, or the deadline cut it) never drops the leftover
                    # from the record and the halt stays incomplete. A first listing
                    # that failed is the plain DaemonError below, and is reported the same way.
                    unconfirmed += [cid for cid in dict.fromkeys([*exc.left, *cids]) if cid not in swept]
                    errors.append(str(exc))
                except daemons.DaemonError as exc:
                    unconfirmed += [cid for cid in cids if cid not in swept]
                    errors.append(str(exc))
            finally:
                try:
                    lease.__exit__(None, None, None)
                except Exception:  # noqa: BLE001 - a lease file unlink that fails after the container is already removed is not a leftover; the container is gone
                    pass
        except Exception as exc:  # noqa: BLE001 - a kill switch records one call's failure and goes on, keeping the earlier removals
            # The leftover is reported unconfirmed, never silently dropped, even on a failure this step did not foresee.
            unconfirmed += [cid for cid in cids if cid not in swept]
            errors.append(str(exc) or type(exc).__name__)
    return out


def sweep(
    engagement: str, lane: str | None = None, entries: list[dict[str, Any]] | None = None, *, guards: bool = True, twice: bool = False, swept: Collection[str] = (),
    targeted: Callable[[Collection[str]], None] | None = None, told: bool = False,
) -> list[dict[str, Any]]:
    """Kill this engagement's containers, or one lane's, on every daemon that may run them; one row per daemon. Never raises.

    The daemons are the lanes daemon, knight-re and knight-net each when its socket is there, and every daemon an open claim or an open
    call start in `entries` (read from the chain when not given) records, matched by socket. A recorded socket that
    is not an absolute `unix://` path is never dialled, so a line planted in the chain cannot make a halt reach out.
    Each daemon gets a thread: asked who it is, its guards told to drop all traffic when `guards` is set, then its
    containers killed. A row says whether it answered all of that (`reached`), the id it reported, what it dropped
    and killed, and the first error, and, only when there are some, the ids it listed that Knight could not confirm
    stopped (`unconfirmed`). A sweep only kills. The stopped leftovers a plain docker ps hides are no part of it, so no
    kill pass on any path waits on a cleanup: `_sweep_stopped` takes these rows once every kill is done, lists the
    leftovers, removes them for a halt, and adds its own fields (`swept` is empty until then). With `twice` (a halt),
    each thread waits SECOND_SWEEP_SECONDS after its first pass and runs a second, with no guard drop, and its row
    merges both (`_merge`), so a daemon that stalls delays no other daemon's second pass. A daemon that did not say who it is within its time limit (daemons.DaemonTimeout) is slow
    or stalled: its first pass still tries every step, its second is skipped, and its row says so
    (`second_sweep_skipped`). A daemon whose thread has not finished after SWEEP_SECONDS is left to it and reported
    as not reached, with what its first pass did when that finished, so one stalled daemon never holds the halt.
    With `told` (a halt) the sockets of work an earlier halt told as replaced are asked again too (`told_replaced`).
    Sockets in `swept` are not swept again. `targeted`, when given, is told the sockets this sweep takes, before it dials
    one, so a halt's sweep beside it takes none of them.
    """
    from knight import container, daemons

    if entries is None:
        entries = _sweep_entries(engagement)[0]
    rows: list[dict[str, Any]] = []
    targets: dict[str, daemons.Daemon] = {}
    try:
        lanes = daemons.lanes()
        targets[lanes.host] = lanes
    except Exception as exc:  # noqa: BLE001 - whatever naming one daemon raises, the others are still swept
        # The lanes daemon cannot be named (no docker command line, a knight.toml Knight cannot read): said, not hidden.
        rows.append({"name": "lanes", "host": None, "reached": False, "id": None, "guards_dropped": [], "killed": [], "swept": [], "error": str(exc) or type(exc).__name__})
    try:
        found = daemons.knight_re()
    except OSError:
        # A volume that cannot be read holds no socket Knight could dial; work recorded there is still swept below.
        found = None
    if found is not None:
        # knight-re's own entry wins its socket, whatever reached it first, so it is dialled with its own environment.
        targets[found.host] = found
    try:
        net = daemons.knight_net()
    except OSError:
        net = None
    if net is not None:
        # As knight-re's: knight-net's own entry wins its socket. Its calls run guards, so its guards are dropped too.
        targets[net.host] = net
    # Read once and never allowed to raise: the lanes daemon and the VMs above are swept whatever the chain holds.
    work, _ = _recorded(entries)
    for _, recorded in [*work, *(_recorded(entries, told=True)[0] if told else [])]:
        host, name = recorded["host"], recorded["name"]
        if host.startswith("unix:///") and name and host not in targets:
            targets[host] = daemons.Daemon(name, host)
    for host in swept:
        targets.pop(host, None)
    if targeted is not None:
        targeted(list(targets))

    def one(daemon: daemons.Daemon, guards: bool) -> tuple[dict[str, Any], bool]:
        # One pass on one daemon: its row, and whether it did not say who it is within its time limit.
        row: dict[str, Any] = {"name": daemon.name, "host": daemon.host, "reached": False, "id": None, "guards_dropped": [], "killed": [], "swept": [], "error": None}
        slow = False
        errors: list[str] = []
        # Kept apart from the rest: a daemon that listed, dropped and killed but did not say who it is still answered.
        unnamed: list[str] = []
        unconfirmed: list[str] = []

        def tried(step: Callable[[], Any], default: Any, left: list[str] | None = None, failures: list[str] | None = None) -> Any:
            # Every step is tried whatever came of the one before: a daemon whose id Knight cannot record still has
            # its containers killed. Any failure on one daemon is that daemon's row, never the end of the halt.
            into = errors if failures is None else failures
            try:
                return step()
            except daemons.UnconfirmedError as exc:
                # The daemon answered and did part of it: what it did is kept, what it still lists is said.
                into.append(str(exc))
                if left is not None:
                    left.extend(exc.left)
                return exc.done
            except Exception as exc:  # noqa: BLE001 - a kill switch reports a failure and goes on to the next step
                into.append(str(exc) or type(exc).__name__)
                return default

        def named() -> Any:
            nonlocal slow
            try:
                return box.identity()["id"]
            except daemons.DaemonTimeout:
                slow = True
                raise

        box = tried(lambda: container.backend(daemon), None)
        if box is not None:
            row["id"] = tried(named, None, failures=unnamed)
            # No guard runs on knight-re (the lanes never do), so a drop there would only run commands in containers
            # the guest picked; its containers are still killed below.
            if guards and not daemon.on_knight_re:
                row["guards_dropped"] = tried(lambda: box.drop_guards(engagement), [])
            row["killed"] = tried(lambda: box.kill(engagement, lane), [], unconfirmed)
            # Then the containers docker run made and has not started yet, which docker ps leaves out without -a: one
            # left there would start after the kill. Each one removed counts with the killed. The stopped leftovers
            # docker ps leaves out too are not this pass's: a kill never waits on them (`_sweep_stopped`).
            row["killed"] = row["killed"] + tried(lambda: box.remove_created(engagement, lane), [], unconfirmed)
        said = unnamed + errors
        row["reached"], row["error"] = not errors and row["id"] is not None, (said[0] if said else None)
        if not errors and row["id"] is None:
            # Every docker ps, drop and kill answered, so this daemon is known to have stopped what it listed; without
            # its id no recorded work can be matched to it, so the row is not reached.
            row["answered"] = True
        if unconfirmed:
            row["unconfirmed"] = unconfirmed
        return row, slow

    first: dict[str, dict[str, Any]] = {}
    done: dict[str, dict[str, Any]] = {}

    def both(host: str, daemon: daemons.Daemon) -> None:
        row, slow = one(daemon, guards)
        if twice and slow:
            # Asked who it is, it did not answer in time: a second pass would wait on it again, so it is skipped,
            # and what started there after the first pass was never looked for.
            row["second_sweep_skipped"] = True
        first[host] = row
        if not twice or slow:
            done[host] = row
            return
        time.sleep(SECOND_SWEEP_SECONDS)
        done[host] = _merge([row], [one(daemon, False)[0]])[0]

    _on_threads([partial(both, host, daemon) for host, daemon in targets.items()], time.monotonic() + SWEEP_SECONDS)
    for host, daemon in targets.items():
        late = {
            "name": daemon.name, "host": daemon.host, "reached": False, "id": None, "guards_dropped": [], "killed": [], "swept": [],
            "error": f"the Docker daemon {daemon.name} at {daemon.host} did not finish its sweep in {SWEEP_SECONDS:g} seconds",
        }
        found = done.get(host)
        if found is None:
            # A first pass that finished still counts for what it dropped and killed; the second did not finish.
            found = _merge([first[host]], [late])[0] if host in first else late
        rows.append(found)
    return rows


def _on_threads(work: list[Callable[[], None]], deadline: float) -> None:
    """Run each of `work` on a daemon thread of its own and join them all against `deadline`, a monotonic time: a daemon
    that stalls keeps its thread, never the halt or the exit. Work the machine gives no thread for runs here, once the
    others have theirs: later, and never left out."""
    started, left = [], []
    for each in work:
        thread = threading.Thread(target=each, daemon=True)
        try:
            thread.start()
        except RuntimeError:
            left.append(each)
        else:
            started.append(thread)
    for each in left:
        each()
    for thread in started:
        thread.join(max(0.0, deadline - time.monotonic()))


def _sweep_stopped(engagement: str, lane: str | None, rows: list[dict[str, Any]], *, halt: bool, remove: bool = False) -> list[dict[str, Any]]:
    """The stopped-leftover pass over the daemons a kill sweep's `rows` name: those rows with what it found. Never raises.

    It runs only once every kill pass before it has finished or reached its time limit, on every daemon (a kill thread
    its sweep gave up on may still be at work), so no kill on any path waits on a cleanup: a
    halt runs it after both its kill sweeps, the catch-up one too, and a lane stop or a revoked proof after its one.
    Each daemon a row names by socket gets a thread, which lists the daemon's stopped leftovers and, with `remove`,
    removes the ones whose call has a free lease (`_stopped`). Only a halt passes `remove`, and only when its halt file
    was written; a lane stop and a revoked proof list and report, and take no lease. Whatever the caller
    passes, the removal is off unless a look finds the engagement's halt file (`_halt_file_seen`): the lease-taking is
    safe only while that file refuses every new call, so it is never left behind a flag alone.
    The look is made as the pass begins and again for every call the step takes up, before its lease and with it in
    hand (`_stopped`), so a halt lifted while the pass is at work stops the removals.

    What the step found goes into the daemon's row: `swept`, the ids a halt removed by a free lease (apart from
    `killed`); `also_removed`, the ids such a removal confirmed gone that the stopped listing had not named; `left`,
    the stopped leftovers it did not remove, with `left_why` the reason; `held`, the ids a halt left to whoever holds
    the call's lease; `unconfirmed`, joined by the ids of a removal the daemon did not confirm and without any id the
    step confirmed gone, listed as stopped or not; and `stopped_error`, the step's first failure (a listing that failed or was
    cut, a removal not confirmed, a step that did not finish in its time). The step's failures are kept apart from the
    kill's: `error` and `answered` read only the kill, so a daemon that listed and killed in full still answered when
    only the extra listing failed, and nothing the kill passes confirmed is carried as unconfirmed because of it.
    For a halt (`halt`) a failure of the step, and a leftover the halt was meant to remove and
    left, clear `reached`; `_gaps` gives a left leftover a line, and a failure of the step a line when the daemon
    answered its kill or said who it is; for a lane stop and a revoked proof they are reported and
    `reached` stands, since those paths are not meant to remove anything. An id the kill passes listed again after a
    kill (`_merge`, the row's `again`) that the step then confirmed gone is no longer listed anywhere: the "listed
    again" error is built again from the ids not removed, and `reached` with it.

    The removing step works to a deadline STOPPED_MARGIN inside this pass's own SWEEP_SECONDS; a daemon whose thread has
    not finished when the pass's SWEEP_SECONDS run out is left to it, and its row says first that the step did not finish.
    """
    from knight import container, daemons

    # `unseen`: the caller passed the removal on and the look as this pass begins did not find the halt file. Every
    # leftover is then left, and its row says why, so a halt that says its file was written never gives only the lane
    # stop's reason for removing nothing.
    asked = remove
    remove = remove and _halt_file_seen(engagement)
    unseen = asked and not remove
    # One record a daemon, made before its thread starts and filled by the step as it goes, and the daemons whose step
    # returned: a step that has not returned when this pass stops waiting is read as it stands, so what it had already
    # confirmed removed stays in the row.
    live = {r["host"]: _Leftovers() for r in rows if isinstance(r.get("host"), str)}
    finished: set[str] = set()
    deadline = time.monotonic() + SWEEP_SECONDS
    stopped_deadline = deadline - STOPPED_MARGIN

    def one(name: str, host: str) -> None:
        try:
            _stopped(container.backend(daemons.Daemon(name, host)), engagement, lane, stopped_deadline, remove, live[host], lambda: _halt_file_seen(engagement))
        except Exception as exc:  # noqa: BLE001 - the stopped step never crashes the kill switch; an unexpected failure is the row's, not clean
            live[host].errors.append(str(exc) or type(exc).__name__)
        finished.add(host)

    def fold(row: dict[str, Any], got: _Leftovers) -> dict[str, Any]:
        row = dict(row)
        was_answered, reached = answered(row), row["reached"]
        row["swept"] = got.swept
        if got.also_removed:
            row["also_removed"] = got.also_removed
        # An id the step removed is confirmed gone, so it is dropped from `unconfirmed`, even one a failed kill of the
        # same free-lease call had put there: what the record calls removed never also reads as "may still run".
        gone = {*got.swept, *got.also_removed}
        still = [cid for cid in dict.fromkeys([*row.get("unconfirmed", []), *got.unconfirmed]) if cid not in gone]
        row.pop("unconfirmed", None)
        if still:
            row["unconfirmed"] = still
        # The same for an id the kill passes listed again after a kill: when "listed again" is the row's whole error,
        # it is built again from the ids not removed, and `reached` with it, as `_merge` computes both. A real failure
        # in `error` is left as it is.
        again = row.pop("again", [])
        if again and row["error"] == _listed_again(row, again):
            kept = [cid for cid in again if cid not in gone]
            row["error"] = _listed_again(row, kept) if kept else None
            reached = row["id"] is not None and row["error"] is None
        if got.left:
            # The reason a leftover is left is kept in `left_why`, apart from `error` (the kill's real failures).
            row["left"], row["left_why"] = got.left, "; ".join([*got.notes, *(["no look found the halt file as this pass began, so nothing was removed"] if unseen else [])])
        if got.held:
            row["held"] = got.held
        if got.errors:
            row["stopped_error"] = got.errors[0]
        if halt:
            # A leftover clears `reached` only when the halt was meant to remove it (`remove`): a halt whose file could
            # not be written only lists, as a lane stop does, and is incomplete for that file already.
            row["reached"] = reached and not got.errors and not (remove and got.left)
            row.pop("answered", None)
            if was_answered and not row["reached"]:
                row["answered"] = True
        return row

    _on_threads(list({r["host"]: partial(one, r["name"], r["host"]) for r in rows if isinstance(r.get("host"), str)}.values()), deadline)
    out: list[dict[str, Any]] = []
    for r in rows:
        if not isinstance(r.get("host"), str):
            # A row with no socket (the lanes daemon could not be named) has no daemon to ask.
            out.append(r)
            continue
        done = r["host"] in finished
        got = live[r["host"]].as_it_stands()
        if not done:
            # The step is left to its thread. What it confirmed removed, left or held by now is kept; the ids it listed
            # and had not accounted for are unconfirmed, since a removal of one may be under way: it may still be there.
            # Said first, since `stopped_error` is the first failure: the step was still at work when the row was made,
            # whatever it had failed at before (a listing cut at the cap, a removal not confirmed).
            late = f"the Docker daemon {r['name']} at {r['host']} did not finish with its stopped containers in {SWEEP_SECONDS:g} seconds"
            got.errors[:] = [f"{late}; its first failure before that: {got.errors[0]}" if got.errors else late, *got.errors]
            told = {*got.swept, *got.also_removed, *got.unconfirmed, *got.left, *got.held}
            got.unconfirmed.extend(cid for cid in got.listed if cid not in told)
        out.append(fold(r, got))
    return out


def answered(row: dict[str, Any]) -> bool:
    """Whether a sweep row's daemon answered every docker ps, drop and kill, whether or not it said who it is."""
    return row["reached"] is True or row.get("answered") is True


def _listed_again(row: dict[str, Any], ids: list[str]) -> str:
    """The error for ids a daemon listed again after docker kill said they were killed (`_merge`, `_sweep_stopped`)."""
    return f"the Docker daemon {row['name']} at {row['host']} listed {', '.join(ids)} again a second after docker kill said they were killed"


def _merge(first: list[dict[str, Any]], second: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per daemon over both sweeps: what each dropped and killed, reached only if it answered every time.

    An id the first sweep killed that the second lists again was not killed: docker kill said it was, and the
    daemon a second later says otherwise. It moves to `unconfirmed`, with what the second sweep could not confirm,
    and what the first could not unless the second listed and killed in full: a second sweep that only failed to
    say who its daemon is still listed every container that runs there. A daemon either sweep listed and killed
    in full is `answered`: what it listed then is known to have stopped. The ids listed again are also kept in the
    row's `again`, for the stopped pass alone: it drops the key, and with it any id it then confirmed gone
    (`_sweep_stopped`).
    """
    # By its socket, whatever name reached it: one socket under two names is one daemon's answer. No socket, by the name.
    merged = {r["host"] or (None, r["name"]): dict(r) for r in first}
    for r in second:
        key = r["host"] or (None, r["name"])
        if key not in merged:
            merged[key] = dict(r)
            continue
        row = merged[key]
        again = [cid for cid in r["killed"] if cid in row["killed"]]
        left = set(r.get("unconfirmed", [])) | set(again) | (set() if answered(r) else set(row.get("unconfirmed", [])))
        either = answered(row) or answered(r)
        row["guards_dropped"] = row["guards_dropped"] + r["guards_dropped"]
        row["killed"] = [cid for cid in row["killed"] if cid not in again] + [cid for cid in r["killed"] if cid not in again]
        # A socket that changed hands between the two sweeps gave no whole answer as either daemon.
        two = (f"the Docker daemon {row['name']} at {row['host']} reported id {row['id']} and then {r['id']} within this halt, so neither gave it a whole answer"
               if row["id"] is not None and r["id"] is not None and row["id"] != r["id"] else None)
        if two is not None:
            # Both are kept, so work recorded on either is seen to stand here unfinished (`_gaps`).
            row["second_id"] = r["id"]
        fail = row["error"] or r["error"] or two or (_listed_again(r, again) if again else None)
        row["id"] = row["id"] or r["id"]
        row["reached"] = row["id"] is not None and fail is None
        row["error"] = fail
        row.pop("answered", None)
        if either and not row["reached"]:
            row["answered"] = True
        row.pop("unconfirmed", None)
        if left:
            row["unconfirmed"] = sorted(left)
        row.pop("again", None)
        if again:
            row["again"] = again
    return list(merged.values())


def _gaps(entries: list[dict[str, Any]], rows: list[dict[str, Any]], broken: str | None) -> dict[str, Any] | None:
    """What a halt could not confirm stopped, as a `halt_incomplete` body without its halt entry; None when it confirmed everything."""
    # Of two rows for one socket, the one that was not reached says why.
    at = {r["host"]: r for r in sorted(rows, key=lambda r: not r["reached"]) if r["host"]}
    groups: dict[tuple[Any, Any], dict[str, Any]] = {}
    work, unread = _recorded(entries)
    for seq, recorded in work:
        if reached_by({"daemons": rows}, recorded):
            continue
        group = groups.setdefault((recorded.get("id"), recorded.get("host")), {
            "name": recorded.get("name"), "host": recorded.get("host"), "recorded_id": recorded.get("id"), "reported_id": None, "why": "", "entries": [],
        })
        group["entries"].append(seq)
    lines = []
    for g in groups.values():
        row = at.get(g["host"])
        if row is None:
            dialled = str(g["host"]).startswith("unix:///")
            g["why"] = f"the Docker daemon {g['name']} at {g['host']} was not swept: {'its sweep ended in an error' if dialled else 'Knight dials only absolute unix:// sockets'}"
        elif row["reached"] and row["id"] != g["recorded_id"]:
            g["why"] = f"the Docker daemon {g['name']} at {g['host']} now reports id {row['id']}, not {g['recorded_id']}, the daemon this work ran on; "
            seen = [r for r in rows if g["recorded_id"] in (r["id"], r.get("second_id"))]
            unfinished = next((r for r in seen if not r["reached"]), None)
            if unfinished is not None:
                g["why"] += f"the Docker daemon {unfinished['name']} at {unfinished['host']} reports that id and did not finish what this halt asked of it, so the work stays open"
            else:
                # A reported id closes the work (`replaced`): another daemon answered here in full, and nowhere does the
                # recorded one stand unfinished.
                g["reported_id"] = row["id"]
                g["why"] += (f"the Docker daemon {seen[0]['name']} at {seen[0]['host']} answered with that id, which does not show that it is the machine this work ran on"
                             if seen else "that daemon cannot be reached")
        else:
            g["why"] = row["error"] or row.get("stopped_error") or row.get("left_why") or f"the Docker daemon {g['name']} at {g['host']} did not answer"
            if row["id"] is not None and row["id"] != g["recorded_id"]:
                g["why"] += f"; besides, it reports id {row['id']}, not {g['recorded_id']}, the daemon this work ran on"
            twin = next((r for r in rows if r["reached"] and r["id"] is not None and r["id"] == g["recorded_id"]), None)
            if twin is not None:
                g["why"] += f"; the Docker daemon {twin['name']} at {twin['host']} answered with the same id, which does not show that this one stopped (docs/engineering/known-gaps.md says what to do)"
        lines.append(g["why"])
    earlier, untold = _recorded(entries, told=True)
    unread = unread or untold
    before: dict[tuple[str, str, str], list[int]] = {}
    for seq, recorded in earlier:
        if not reached_by({"daemons": rows}, recorded):
            before.setdefault((recorded["name"], recorded["host"], recorded["id"]), []).append(seq)
    for (name, host, known), seqs in before.items():
        lines.append(f"the Docker daemon {name} at {host} with id {known} ran the work at audit chain {'entry' if len(seqs) == 1 else 'entries'} {', '.join(map(str, seqs))}, an earlier halt "
                     "told it as replaced, and nothing has confirmed since that it stopped; a machine that is gone for good stays told, and nothing more is asked of you for it (docs/engineering/known-gaps.md)")
    for r in rows:
        if r.get("second_sweep_skipped"):
            lines.append(f"the Docker daemon {r['name']} at {r['host']} did not say who it is in time, so its second sweep was skipped and what started there after its first sweep was never looked for")
        if r.get("unconfirmed"):
            # Listed after the kill and not confirmed killed or removed, whether or not the chain holds work there: a
            # running one the kill missed may still run, a stopped one whose removal was not confirmed may still be there.
            lines.append(f"the Docker daemon {r['name']} at {r['host']} still listed {', '.join(r['unconfirmed'])} after the halt's kill, so they may still run or still be there: {r['error'] or r.get('stopped_error')}")
        if r.get("stopped_error") and (answered(r) or r["id"] is not None):
            # The daemon is there (its kill answered, or it said who it is) and the stopped step failed: a leftover may
            # stand that nothing looked for or removed, so the halt is not complete (a daemon that said
            # who it is and failed a step of its kill gets the line too, since no other rule gives
            # it one when it holds no recorded work). A daemon that answered nothing at all is down: it is not reached,
            # and, as before the stopped step existed, does not by that alone make the halt incomplete.
            lines.append(f"the Docker daemon {r['name']} at {r['host']} did not finish with its stopped containers, so one a crashed call left may still be there: {r['stopped_error']}")
        if r.get("left"):
            # Stopped, and the halt left it: no call id or an unreadable lease (it cannot be told whose it is), the
            # deadline or the call cap cut it short, or the halt file was not written, not found, or gone by its turn.
            lines.append(f"the Docker daemon {r['name']} at {r['host']} left the stopped containers {', '.join(r['left'])}, which Knight does not remove without a free lease and a call id: {r.get('left_why') or 'no reason given'}")
    if unread is not None:
        lines.append(f"the audit chain's open work could not be read ({unread}), so halt could not tell which daemons hold this engagement's work")
    # A daemon that listed and killed counts here even when it did not say who it is: its containers are known to have stopped.
    none_reached = not any(answered(r) for r in rows)
    if none_reached:
        said = [r["error"] for r in rows if r["error"]]
        lines.append(f"halt reached no Docker daemon, so no container is known to have stopped: {'; '.join(said) or 'Knight knows of no daemon'}")
    if broken is not None:
        lines.append(f"the audit chain did not verify ({broken}), so halt could not trust it to name every daemon running this engagement's work")
    if not lines:
        return None
    return {"reason": "halt could not confirm every container stopped: " + "; ".join(lines), "why": lines, "daemons": list(groups.values()), "none_reached": none_reached, "chain_verified": broken is None}


class Killed(list):
    """The ids a lane stop or a revoked proof killed, `errors`: why each daemon whose kill was not confirmed was not, `swept`: always empty, since a lane stop and a revoked proof remove no stopped leftover (it is kept so the field is there when only the halt fills it), `left`: every stopped leftover they listed and left for a halt or reconcile to clear, so the entry that records the stop never reads clean while one is known to be left, and `stopped_errors`: why the stopped pass failed on a daemon that answered its kill (its listing failed or was cut at the docker ps byte cap, or it did not finish in its time), kept apart from `errors` since the kill itself was confirmed."""

    errors: list[str]
    swept: list[str]
    left: list[str]
    stopped_errors: list[str]

    def __init__(self, ids: list[str], errors: list[str], swept: list[str], left: list[str], stopped_errors: Collection[str] = ()) -> None:
        super().__init__(ids)
        self.errors = errors
        self.swept = swept
        self.left = left
        self.stopped_errors = list(stopped_errors)


def stop_containers(engagement: str, lane: str | None = None) -> Killed:
    """Kill every running container labelled with this engagement, or with this engagement and lane, on every daemon a sweep reaches. Returns their ids.

    Used by a lane stop and by a proof that stopped holding; it never raises, and it kills before it waits for the chain
    or for anything else. It writes no entry: the caller's own comes after it and can wait for the same lock again, or
    fail, with the tools dead by then. A daemon it cannot reach kills nothing,
    and the result's `errors` say so, so the chain entry that records the stop never reads as one with nothing to kill.
    A daemon that listed and killed but did not say who it is answered (`answered`): its kills count and it is not
    named, since a lane stop matches no recorded work to a daemon's id. Once the kill is done the stopped leftovers
    are listed and reported, never removed (`_sweep_stopped`); a listing that fails on a daemon whose kill answered is
    reported in `stopped_errors` and is no kill error.
    """
    # The kill first, as a halt's: the daemons Knight knows without the chain are swept at once, in a thread beside the read
    # of the chain, whose lock a process that hangs can hold for LOCK_SECONDS while its tools run on.
    begun, taken = time.monotonic(), threading.Event()
    hosts: set[str] = set()
    failed: list[str] = []

    def takes(sockets: Collection[str]) -> None:
        hosts.update(sockets)
        taken.set()

    def known_daemons(_: bool) -> list[dict[str, Any]]:
        try:
            return sweep(engagement, lane, entries=[], guards=False, targeted=takes)
        finally:
            taken.set()

    first = _at_once(known_daemons)
    # A lane stop and a proof that stopped holding end the net relays of their calls too, as
    # soon as the chain names them and whatever the daemons do, so a guest that
    # stalls the docker commands keeps no route open meanwhile; their exits are confirmed after the sweeps.
    chain: list[dict[str, Any]] = []
    unread: str | None = None
    try:
        chain, broken = _sweep_entries(engagement)
        if broken is not None:
            unread = f"the audit chain could not be read whole, so a net relay or a Docker daemon that it alone names may have been missed ({broken})"
        relays: list[dict[str, Any]] = close_relays(chain, lane=lane)
    except Exception as exc:  # noqa: BLE001 - never raises
        relays, unread = [], f"the audit chain could not be read, so no net relay was looked for ({type(exc).__name__}: {exc})"
    late = time.monotonic() - begun > PROMPT_READ_SECONDS
    named: list[dict[str, Any]] = []
    if _recorded(chain)[0]:
        # A daemon only the chain names is swept beside the others, once the first sweep has said which it takes.
        taken.wait(SWEEP_SECONDS)
        named = _sweep_anyway([lambda: sweep(engagement, lane, entries=chain, guards=False, swept=hosts)], failed)
    # A first sweep that ended in an error is run once more here.
    rows = _merge(_sweep_anyway([first, lambda: sweep(engagement, lane, entries=[], guards=False)], failed), named)
    if late:
        # The first kill may have been over long before the chain was read, and a call past its last look started since.
        rows = _merge(rows, _sweep_anyway([lambda: sweep(engagement, lane, entries=[], guards=False)], failed))
    rows = _sweep_stopped(engagement, lane, rows, halt=False)
    return Killed(
        [cid for row in rows for cid in row["killed"]],
        [*(row["error"] or f"the Docker daemon {row['name']} at {row['host']} was not reached" for row in rows if not answered(row)), *failed,
         *([unread] if unread is not None else []), *relay_gaps(confirm_relays(relays))],
        [cid for row in rows for cid in row.get("swept", [])],
        [cid for row in rows for cid in row.get("left", [])],
        [row["stopped_error"] for row in rows if row.get("stopped_error") and answered(row)],
    )


# The largest pid a relay row may name: one beyond it is no process of this machine's (Linux's limit is 2 ** 22).
MAX_PID = 2 ** 31 - 1


def _pid_there(pid: int) -> bool:
    """Whether a process `pid` exists, asked of the kernel with signal 0: the answer when a start time cannot be read,
    since knightd.process_started gives None for no such process and for a read that failed."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def close_relays(entries: list[dict[str, Any]], skip: Collection[object] = (), lane: str | None = None) -> list[dict[str, Any]]:
    """Signal the net relay of every open start that names one, and say what became of each;
    starts whose seq is in `skip` were read already, and with `lane` only that lane's starts are read (a lane stop).

    A start of an off-lab knight-net call names its relay's `pid` and the time the system says that process `started`
    (commit.entry_data). The relay is sent SIGTERM only while a process with that pid still started at that time, read
    as knightd.process_started reads it, so a pid the system has since given to another process is reported and never
    signalled. A relay that has already exited is closed. One row per such start, oldest first; never raises.
    """
    from knight import knightd

    rows: list[dict[str, Any]] = []
    for start in open_starts(entries):
        data = start.get("data") if isinstance(start.get("data"), dict) else {}
        relay = data.get("net_relay")
        if not isinstance(relay, dict):
            continue
        # The pid only when it is a whole number: any other value never reaches a set or a signal.
        pid = relay.get("pid") if type(relay.get("pid")) is int else None
        started = relay.get("started")
        if start.get("seq") in skip or (lane is not None and data.get("lane") != lane):
            continue
        row: dict[str, Any] = {"start_entry": start.get("seq"), "pid": pid, "closed": False, "reason": None}
        rows.append(row)
        if pid is None or not 0 < pid <= MAX_PID or type(started) not in (int, float):
            row["reason"] = "the start does not name a relay by a pid and a start time, so nothing was signalled"
            continue
        try:
            now = knightd.process_started(pid)
        except Exception as exc:  # noqa: BLE001 - asked inside a kill switch: a read that fails signals nothing
            row["reason"] = f"the relay's start time could not be read ({type(exc).__name__}), so it was not signalled"
            continue
        if now is None:
            if _pid_there(pid):
                row["reason"] = "the relay's start time could not be read, so it was not signalled"
            else:
                row.update(closed=True, reason="the relay had already exited", _started=started)
            continue
        if now != started:
            row["reason"] = f"pid {pid} started at another time, so it is not the relay; it was not signalled"
            continue
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            row.update(closed=True, reason="the relay had already exited", _started=started)
            continue
        except OSError as exc:
            row["reason"] = f"the relay could not be signalled ({exc.strerror or exc})"
            continue
        # Signalled is not closed: confirm_relays reads the exit.
        row.update(signalled=True, _started=started)
    return rows


def port_relays() -> tuple[list[int], str | None]:
    """The pids of Knight's net relays that hold the relay's port, as doctor's row proves them (confine.relay_port_problems:
    the kernel's argv of the pid and its sandbox), and why they could not be read, or None. macOS alone, where the
    relay runs; elsewhere nothing. Never raises."""
    if sys.platform != "darwin":
        return [], None
    try:
        from knight import confine

        problems, relays = confine.relay_port_problems()
    except Exception as exc:  # noqa: BLE001 - asked inside a kill switch: a read that fails is said, never raised
        return [], f"the relay port's holders could not be read: {str(exc) or type(exc).__name__}"
    # What the read found that is not Knight's relay is said in the halt, never dropped.
    return relays, (f"the relay port holds what is not Knight's relay: {'; '.join(problems)}" if problems else None)


def _still_a_relay(pid: int) -> bool | None:
    """confine._is_relay asked again for a pid the port's read proved; None when it cannot say,
    so the halt's row says the read failed."""
    try:
        from knight import confine

        return bool(confine._is_relay(pid))
    except Exception:  # noqa: BLE001 - asked inside a kill switch
        return None


def _sweep_anyway(attempts: Collection[Callable[[], list[dict[str, Any]]]], failed: list[str]) -> list[dict[str, Any]]:
    """The rows of the first of `attempts` that raises nothing, or none. What one raises goes into `failed`, in words for
    the halt's report: a sweep that ends in an error never ends the halt."""
    for attempt in attempts:
        try:
            return attempt()
        except Exception as exc:  # noqa: BLE001 - inside a kill switch: said, and the next one is tried
            failed.append(f"a sweep ended in an error ({type(exc).__name__}: {exc})")
    return []


def _widened(gaps: dict[str, Any] | None, why: list[str], reason: str, verified: bool) -> dict[str, Any]:
    """`gaps` with `why` and `reason` added, or a body of `_gaps`'s shape that holds them alone."""
    base = gaps or {"reason": "", "why": [], "daemons": [], "none_reached": False, "chain_verified": verified}
    return {**base, "why": [*base["why"], *why], "reason": "; ".join(filter(None, [base["reason"], reason]))}


def _at_once(work: Callable[[bool], list[dict[str, Any]]]) -> Callable[[], list[dict[str, Any]]]:
    """Start the first sweep (`work`) of a halt or a lane stop in a thread of its own and give the function that waits for its rows, so no
    kill waits for the chain. What the sweep raises is raised by that function. A thread that cannot start sweeps here,
    before the chain is read: the kill comes first. `work` is told whether it runs beside the halt. The thread is no
    daemon thread, so a halt that ends early, by an error or by Ctrl-C, ends its process only once this sweep is done;
    the sweep holds itself to SWEEP_SECONDS."""
    got: list[list[dict[str, Any]]] = []
    failed: list[BaseException] = []

    def run(beside: bool) -> None:
        try:
            got.append(work(beside))
        except BaseException as exc:  # noqa: BLE001 - raised again where the halt asks for the rows
            failed.append(exc)

    thread = threading.Thread(target=run, args=(True,), name="halt-first-sweep", daemon=False)
    try:
        thread.start()
    except RuntimeError:
        run(False)

    def rows() -> list[dict[str, Any]]:
        if not got and not failed:
            thread.join()
        if failed:
            raise failed[0]
        return got[0]

    return rows


def _beside(read: Callable[[Collection[object]], list[dict[str, Any]]], done: Collection[object]) -> Callable[[], list[dict[str, Any]]]:
    """Start close_port_relays (`read`) in a thread of its own and give the function that waits for its rows, so a halt
    sweeps while the port is read. A thread that cannot start reads it here;
    a read that raises is one pid-less row; neither raises."""
    got: list[list[dict[str, Any]]] = []

    def work() -> None:
        try:
            got.append(read(done))
        except BaseException as exc:  # noqa: BLE001 - inside a kill switch: said, never raised
            got.append([{"start_entry": None, "pid": None, "closed": False, "proven_by": "the relay port's holders",
                         "reason": f"the relay port's holders could not be read ({type(exc).__name__}: {exc})"}])

    thread = threading.Thread(target=work, name="halt-relay-port", daemon=True)
    try:
        thread.start()
    except RuntimeError:
        # No thread: read when asked, after both sweeps, never before them.
        return lambda: (work(), got[0])[1]

    def rows() -> list[dict[str, Any]]:
        thread.join()
        return got[0] if got else []

    return rows


def close_port_relays(done: Collection[object]) -> list[dict[str, Any]]:
    """Signal each relay the port's holders prove that `done` (the pids close_relays already read) does not name:
    a relay opens before its call's guard starts and only the call's commit names it, so a halt in
    that window finds no start to read. Each is read for its start time just before the signal, so a pid given to
    another process meanwhile is not signalled. One row per relay, with start_entry None; never raises."""
    from knight import knightd

    pids, unread = port_relays()
    rows: list[dict[str, Any]] = []
    if unread is not None:
        rows.append({"start_entry": None, "pid": None, "closed": False, "reason": unread, "proven_by": "the relay port's holders"})
    for pid in pids:
        if pid in done:
            continue
        row: dict[str, Any] = {"start_entry": None, "pid": pid, "closed": False, "reason": None, "proven_by": "the relay port's holders"}
        rows.append(row)
        try:
            still = _still_a_relay(pid)
            if not still:
                # Asked again just before the signal, so a pid the port's read proved but that
                # another process holds by now is never signalled.
                row["reason"] = ("whether the pid is still Knight's net relay could not be read, so it was not signalled" if still is None
                                 else "the pid is no longer Knight's net relay, so it was not signalled")
                continue
            started = knightd.process_started(pid)
            if started is None:
                if _pid_there(pid):
                    row["reason"] = "the relay's start time could not be read, so it was not signalled"
                else:
                    row.update(closed=True, reason="the relay had already exited")
                continue
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            row.update(closed=True, reason="the relay had already exited")
            continue
        except Exception as exc:  # noqa: BLE001 - inside a kill switch: said, never raised
            row["reason"] = f"the relay could not be signalled ({type(exc).__name__}: {exc})"
            continue
        row.update(signalled=True, _started=started)
    return rows


# How long a halt waits, after its sweeps, for each relay it signalled to exit.
RELAY_EXIT_SECONDS = 5


def _relay_gone(pid: int, started: float) -> bool:
    """Whether the relay `pid`, started at `started`, has exited: no such process, another process given its pid, or a
    zombie its parent has not reaped yet, which holds no socket. Never raises; a read that fails says not gone."""
    from knight import knightd

    try:
        now = knightd.process_started(pid)
    except Exception:  # noqa: BLE001 - asked inside a kill switch
        return False
    if now is None:
        return not _pid_there(pid)
    if now != started:
        return True
    try:
        if sys.platform == "darwin":
            done = subprocess.run(["/bin/ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True, timeout=5, check=False)
            state = done.stdout.strip()
        else:
            with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as fh:
                state = fh.read().rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError, subprocess.SubprocessError):
        return False
    return state.startswith("Z")


def _nothing_runs(pid: int) -> bool:
    """Whether no process, or a zombie alone, holds `pid` now. Never raises; a read that fails says something may."""
    from knight import knightd

    try:
        now = knightd.process_started(pid)
    except Exception:  # noqa: BLE001 - asked inside a kill switch
        return False
    return not _pid_there(pid) if now is None else _relay_gone(pid, now)


def confirm_relays(rows: list[dict[str, Any]], seconds: float | None = None) -> list[dict[str, Any]]:
    """Each row a halt signalled, closed only once its relay is confirmed gone within `seconds` (RELAY_EXIT_SECONDS):
    a relay that lives on is not closed and says so, and joins the halt's `incomplete` (relay_gaps). The rows keep the
    shape close_relays gives them, without its private marks. A relay that both a start and the port's holders gave, one
    process by its pid and start time, keeps the start's row alone."""
    until = time.monotonic() + (RELAY_EXIT_SECONDS if seconds is None else seconds)
    # Each row's process, by its pid and the start time it was signalled under or, already gone, was named by; None for
    # a row that proves no process.
    who: list[tuple[int, float] | None] = []
    signalled_by_port, gone_before = set(), set()
    for row in rows:
        started = row.pop("_started", None)
        who.append((row["pid"], started) if started is not None else None)
        if not row.pop("signalled", False):
            if row["start_entry"] is not None:
                gone_before.add(who[-1])
            continue
        if row["start_entry"] is None:
            signalled_by_port.add((row["pid"], started))
        while not (gone := _relay_gone(row["pid"], started)) and time.monotonic() < until:
            time.sleep(0.1)
        if gone:
            row["closed"] = True
        else:
            row["reason"] = f"the relay was signalled and had not exited {RELAY_EXIT_SECONDS if seconds is None else seconds} s later"
    # A pid a start named but could not prove, which the port's proof then signalled and saw go, is closed too: never one
    # whose own process is another, or whose pid a process holds now, since a pid can be given again within one halt.
    closed = {row["pid"] for row in rows if row["closed"] and row["pid"] is not None}
    gone_ones = {key for row, key in zip(rows, who, strict=True) if row["closed"] and key is not None}
    for row, key in zip(rows, who, strict=True):
        if not row["closed"] and row["pid"] in closed and (key in gone_ones if key is not None else _nothing_runs(row["pid"])):
            row.update(closed=True, reason=f"{row['reason']}; the port's holders proved it Knight's relay, and it was signalled and exited")
    named = {key for row, key in zip(rows, who, strict=True) if row["start_entry"] is not None and key is not None}
    pids = {pid for pid, _started in named}
    kept = []
    for row, key in zip(rows, who, strict=True):
        if row["start_entry"] is None and (key in named if key is not None else row["closed"] and row["pid"] in pids):
            # The port's row says nothing more: it is the same process, or it signalled none and nothing of it runs.
            continue
        if key in signalled_by_port & gone_before:
            # Gone when the chain named it, since the port's proof had signalled it: not of itself.
            row["reason"] = None
        kept.append(row)
    return kept


def _handled(rows: list[dict[str, Any]]) -> set[object]:
    """The pids a halt's relay rows signalled or found gone: a pid a start named but could
    not prove is not handled, so the port's own proof still signals it."""
    return {row["pid"] for row in rows if row["pid"] is not None and (row.get("signalled") or row["closed"])}


def relay_gaps(rows: list[dict[str, Any]]) -> list[str]:
    """One line of the halt's `incomplete` for each relay row not closed."""
    lines = []
    for row in rows:
        if row["closed"]:
            continue
        if row["pid"] is None:
            lines.append(f"a net relay may still run: {row['reason']}")
            continue
        named = f"named by audit chain entry {row['start_entry']}" if row["start_entry"] is not None else "named by the port's holders"
        lines.append(f"the net relay (pid {row['pid']}) {named} may still run: {row['reason']}")
    return lines


# Who a halt names: never the user name the operating system gives, since a halt's entry goes into the full tier of the report,
# into both tiers up to knight.report/10, and, with the whole chain, to the client.
HALTED_BY = "the operator's account on this machine"


def halt(engagement: str, reason: str, by: str, tell: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Write the halt file first, so no new call starts, then sweep every daemon that may run the engagement's work.

    Returns the halt document with what was dropped, killed and removed (`containers_swept`, `containers_also_removed`),
    a row per daemon, `incomplete`: the reasons the
    halt could not confirm everything stopped, empty when it could, and `halt_file`: whether the halt file was
    written. A halt file that cannot be written (a full disk) never stops the sweep; the halt is then incomplete,
    since nothing refuses new calls. `tell` gets one line for the person who waits, when the first sweep is done and the
    chain is not read yet.
    """
    doc = {"engagement": engagement, "halted": True, "reason": reason, "by": by, "time": _now()}
    raw = json.dumps(doc).encode("utf-8")
    ended: list[tuple[bool, list[str]]] = []
    unwritten = None
    try:
        # The pinned state folder whatever the environment names, and the named one when the anchor cannot be trusted:
        # the halt never waits on the anchor (paths.py `home`, strict=False).
        # Building the name lists the audit and the halt folder (`_one_case`), and one that cannot be listed is a file that
        # cannot be written: the kill goes on by the name as typed.
        path = halt_path(engagement, strict=False)
        paths.private_dir(path.parent)
        # Flushed as a temp file, renamed, then its folder flushed: a power loss leaves the old state or the whole file.
        paths.replace_private(path, raw)
    except OSError as exc:
        unwritten = f"the halt file could not be written ({exc}); new calls are not refused"
    # Guards drop every packet first, then the containers die, on each daemon Knight knows without the chain, and at once:
    # the read of the chain below waits as long as another process holds its lock, which one that hangs does while its
    # tools run on. A call the gate allowed just before the halt file landed may start its container a moment later, so
    # each daemon's thread sweeps it a second time, SECOND_SWEEP_SECONDS after its first pass, whatever the others do.
    begun, chain_read, taken = time.monotonic(), threading.Event(), threading.Event()
    hosts: set[str] = set()

    def takes(sockets: Collection[str]) -> None:
        hosts.update(sockets)
        taken.set()

    def known_daemons(beside: bool) -> list[dict[str, Any]]:
        try:
            found = sweep(engagement, entries=[], twice=True, targeted=takes)
        finally:
            taken.set()
        if tell is not None and beside and not chain_read.wait(PROMPT_READ_SECONDS):
            with contextlib.suppress(Exception):
                tell(f"killed {sum(len(r['killed']) for r in found)} running containers on the daemons Knight knows"
                     + ("; new calls are refused" if unwritten is None else "; new calls are NOT refused")
                     + f". Still waiting for the audit chain, whose lock another process may hold: up to {LOCK_SECONDS:g} seconds each time it is asked, four times at most. "
                     "Let this halt end by itself: it kills what started since, and records the halt")
        return found

    first = _at_once(known_daemons)
    # Read only now: a call that writes its start after this finds the halt file before its tool starts.
    entries, broken = _sweep_entries(engagement)
    chain_read.set()
    late_read = time.monotonic() - begun > max(SECOND_SWEEP_SECONDS, PROMPT_READ_SECONDS)
    # An off-lab knight-net call's route is cut as soon as the chain names it, whatever the daemons do: its relay, proved
    # by pid and start time (close_relays). A turn it leaves in the guest points at a closed port, so it fails closed. The port's holders
    # are read beside the sweeps, never before them, and the read is waited
    # for only once the catch-up sweep is done too: lsof may take its whole limit twice, and no kill
    # waits on it.
    relays = close_relays(entries)
    port_read = _beside(close_port_relays, _handled(relays))
    late: list[dict[str, Any]] = []
    failed: list[str] = []
    try:
        # A daemon only the chain names is swept twice as well, beside the others: one that stalls delays none.
        named: list[dict[str, Any]] = []
        if _recorded(entries)[0] or _recorded(entries, told=True)[0]:
            # Known once the first sweep has named its daemons, which takes it one look at the docker context at most.
            taken.wait(SWEEP_SECONDS)
            named = _sweep_anyway([lambda: sweep(engagement, entries=entries, twice=True, swept=hosts, told=True)], failed)
        # A first sweep that ended in an error is run once more here, and the halt goes on to its entry either way.
        rows = _merge(_sweep_anyway([first, lambda: sweep(engagement, entries=[], twice=True)], failed), named)
        if late_read:
            # Both passes may have been over long before whoever held the chain's lock let it go and went on.
            rows = _merge(rows, _sweep_anyway([lambda: sweep(engagement, entries=[])], failed))
        # Such a call may also have written its start on a daemon no earlier read named: the chain as it stands now
        # names it, and that daemon is swept too.
        entries, broken_again = _sweep_entries(engagement)
        done = {r["host"] for r in rows if r["host"]}
        rows = _merge(rows, _sweep_anyway([lambda: sweep(engagement, entries=entries, guards=False, swept=done, told=True)], failed))
        # A call preparing as the halt landed may have started its relay after the first read;
        # the chain as it stands now names it, and only a relay not yet read is signalled, here, before the port's
        # first read is waited for. The port is read again below.
        late = close_relays(entries, skip={row["start_entry"] for row in relays if row["start_entry"] is not None})
    finally:
        relays += port_read()
    relays += late
    # A pid-less row the second read gives is kept unless one with its reason is there already.
    said = {r["reason"] for r in relays if r["pid"] is None}
    relays += [row for row in close_port_relays(_handled(relays)) if row["pid"] is not None or row["reason"] not in said]
    # Only now, with every kill pass finished or at its time limit on every daemon, the catch-up one too, the stopped leftovers: no kill waits on
    # a cleanup. The removal happens only once the halt file is written, so a halt whose file
    # could not be written only reports leftovers (it does not refuse new calls, so it must not hold a dead call's lease
    # either).
    rows = _sweep_stopped(engagement, None, rows, halt=True, remove=unwritten is None)
    dropped = [cid for row in rows for cid in row["guards_dropped"]]
    killed = [cid for row in rows for cid in row["killed"]]
    swept_ids = [cid for row in rows for cid in row.get("swept", [])]
    also_ids = [cid for row in rows for cid in row.get("also_removed", [])]
    gaps = _gaps(entries, rows, broken or broken_again)
    relays = confirm_relays(relays)
    relay_lines = relay_gaps(relays)
    if failed:
        gaps = _widened(gaps, failed, "; ".join(failed), (broken or broken_again) is None)
    if relay_lines:
        # A relay not confirmed gone may still carry the guest to its target: the halt is not complete.
        gaps = _widened(gaps, relay_lines, "halt could not confirm every net relay ended: " + "; ".join(relay_lines), (broken or broken_again) is None)
    if unwritten is not None:
        # Said first and recorded with the rest: the chain must not read as a halt that refuses new calls.
        if gaps is None:
            gaps = {"reason": f"halt is incomplete: {unwritten}", "why": [unwritten], "daemons": [], "none_reached": False, "chain_verified": (broken or broken_again) is None}
        else:
            gaps = {**gaps, "reason": f"{unwritten}; {gaps['reason']}", "why": [unwritten, *gaps["why"]]}
    why: list[str] = gaps.pop("why") if gaps is not None else []
    entry, stands = None, unwritten is None
    try:
        # The only writer that goes on past a tail that does not verify: on a last line that parses, never on a torn one.
        entry = append(engagement, "halt", {**doc, "guards_dropped": dropped, "containers_killed": killed, "containers_swept": swept_ids, "containers_also_removed": also_ids, "daemons": rows,
                                            **({"relays": relays} if relays else {})}, follow_broken_tail=True,
                       after=None if unwritten is not None else lambda: ended.append(_stand_again(engagement, path, raw, always=False)))
        stands, again = ended[0] if ended else (stands, [])
        why += again
        if again:
            base = gaps or {"reason": "", "daemons": [], "none_reached": False, "chain_verified": (broken or broken_again) is None}
            gaps = {**base, "reason": "; ".join(filter(None, [*again, base["reason"]]))}
        if gaps is not None:
            append(engagement, HALT_INCOMPLETE, {"halt_entry": entry["seq"], **gaps}, follow_broken_tail=True)
    except Exception as exc:  # noqa: BLE001 - the kill is done and the halt file stands; a chain Knight cannot write to is said, never a traceback
        said = str(exc) if isinstance(exc, AuditError) else f"{type(exc).__name__}: {exc}"
        if entry is not None:
            why.append(f"the halt is in the audit chain, but why it is incomplete could not be recorded: {said}")
        else:
            stands, again = _stand_again(engagement, path, raw, always=True) if unwritten is None else (False, [])
            why += [f"the halt could not be recorded in the audit chain: {said}" + ("; the halt file stands" if stands else ""), *again]
    return {**doc, "guards_dropped": dropped, "containers_killed": killed, "containers_swept": swept_ids, "containers_also_removed": also_ids, "daemons": rows,
            **({"relays": relays} if relays else {}), "incomplete": why, "halt_file": stands}


def _only_halts(path: Path) -> bool:
    """Whether the chain at `path` holds nothing but what knight halt writes; any doubt is no. Read line by line without
    the lock, for knight halt's screen alone, and only as far as the first line that is something else. Opened without
    waiting and read only when it is an ordinary file, so a pipe left at the name never holds the halt's answer back."""
    try:
        with open(path, encoding="utf-8", errors="replace", opener=lambda name, _: os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)) as fh:
            return stat.S_ISREG(os.fstat(fh.fileno()).st_mode) and all(json.loads(line).get("kind") in ("halt", HALT_INCOMPLETE) for line in fh if line.strip())
    except (OSError, ValueError, RecursionError, AttributeError):
        return False


def stranger(engagement: str) -> list[str] | None:
    """For knight halt, once the halt is done: None when Knight has worked for `engagement`, and otherwise the names it
    has worked for, the latest first. A halt never refuses a name, so one typed wrongly was halted, and the engagement
    that was meant runs on. Its chain holds halts alone, the second time it is typed too. Never raises."""
    try:
        if not _only_halts(chain_path(engagement, strict=False)):
            return None
        # An ordinary file alone is a chain: a link to nowhere has no time to sort by, and must not make a stranger known.
        chains = sorted((p for p in (_home(strict=False) / "audit").glob("*.jsonl") if p.is_file()), key=lambda p: p.stat().st_mtime, reverse=True)
    except (AuditError, OSError, ValueError):
        return None
    return [p.name.removesuffix(".jsonl") for p in chains if not _only_halts(p)]


def _unanswered(engagement: str, public_key: Path, verified_scope: dict[str, Any]) -> bool:
    """Whether the chain verifies and no resume that counts answered its newest halt. For a resume that finds no halt file."""
    try:
        return _halt_standing(entries(engagement), public_key, verified_scope) is not None
    except (AuditError, OSError, ValueError):
        return False


def standing(chain: list[dict[str, Any]], public_key: Path | None = None, verified_scope: dict[str, Any] | None = None) -> str | None:
    """Why nothing may start while the newest halt of `chain` is answered by no resume that counts, or None. For every start, where no
    halt file refused it already: the file can be lost, taken away, or never have been written.

    A resume counts as `_lifts` reads it: signed with the operator's key in `public_key`, and with the passkey `verified_scope`, the scope in
    force, asks for. Without the key none counts. `chain` is the whole verified chain."""
    halt = _halt_standing(chain, public_key, verified_scope)
    if halt is None:
        return None
    after = [e["seq"] for e in chain if e.get("kind") == "resume" and e["seq"] > halt["seq"]]
    return (f"audit chain entry {halt['seq']} is a halt no resume has lifted, though no halt file stands, so nothing starts"
            + (f" (the resume at entry {after[-1]} does not count: it is not signed for that halt as the scope asks)" if after else "") + "; run knight resume to lift it")


def halt_stands(engagement: str, chain: list[dict[str, Any]], public_key: Path | None, verified_scope: dict[str, Any] | None) -> bool:
    """Whether the engagement is halted, by its halt file or by the verified chain (`standing`), which still says it once the file is lost."""
    return halted(engagement) or standing(chain, public_key, verified_scope) is not None


def _halt_standing(chain: list[dict[str, Any]], public_key: Path | None, verified_scope: dict[str, Any] | None) -> dict[str, Any] | None:
    """The newest `halt` entry no resume that counts answered (`_lifts`), as its seq and hash, or None."""
    named: dict[str, Any] | None = None
    resumes: list[dict[str, Any]] = []
    for e in chain:
        if e.get("kind") == "halt":
            named, resumes = {"seq": e["seq"], "hash": e["hash"]}, []
        elif e.get("kind") == "resume":
            resumes.append(e)
    if named is None or not resumes or public_key is None:
        return named
    from knight import scope

    try:
        key = scope.public_pair(public_key)
    except Exception:  # noqa: BLE001 - loading the key, as in paused: without the operator's pair no resume can count
        return named
    place = place_for(chain, public_key)
    return None if place is not None and any(_lifts(e, named, key, place, verified_scope) for e in resumes) else named


def _lifts(entry: dict[str, Any], halt: dict[str, Any] | None, key: Any, place: int, verified_scope: dict[str, Any] | None) -> bool:
    """Whether a `resume` entry lifts `halt`, named by its seq and hash: the operator signed a resume naming this engagement and that
    halt, and its passkey half holds where the scope asks for one (touched). An entry of that kind alone lifts nothing."""
    from knight import signer

    if not statement_signed("resume", entry, key, place) or not touched(entry, verified_scope):
        return False
    data = entry["data"]
    try:
        said = signer.loads(data["statement"])
    except signer.SignerError:
        return False
    return (isinstance(said, dict) and said.get("engagement") == entry.get("engagement") and said.get("resume") is True
            and said.get("halt_entry") == halt and data.get("halt_entry") == halt)


def uncounted(chain: list[dict[str, Any]], public_key: Path | None, verified_scope: dict[str, Any]) -> frozenset[int]:
    """The `resume` and `pause_acknowledged` entries of the whole verified `chain` that no start takes for an answer under the scope in force, by
    their seq: one the operator did not sign for the halt or the pause it names, or one without the passkey's answer the scope asks
    for (`_lifts`, `_acknowledges`). All of them without the operator's key. A resume that lifted a halt file alone, with no halt of the chain left standing, names none."""
    from knight import scope

    answers = [e for e in chain if e.get("kind") in ("resume", ACKNOWLEDGED)]
    try:
        key, place = scope.public_pair(public_key) if public_key is not None else None, place_for(chain, public_key)
    except Exception:  # noqa: BLE001 - loading the key, as in paused: without the operator's pair none can count
        key, place = None, None
    if key is None or place is None:
        return frozenset(e["seq"] for e in answers)
    halt: dict[str, Any] | None = None
    pauses: dict[int, dict[str, Any]] = {}
    gone = set()
    for e in chain:
        data = e.get("data") if isinstance(e.get("data"), dict) else {}
        if e.get("kind") == "halt":
            halt = {"seq": e["seq"], "hash": e["hash"]}
        elif e.get("kind") in PAUSES:
            pauses[e["seq"]] = e
        elif e.get("kind") == "resume":
            if _lifts(e, halt, key, place, verified_scope):
                halt = None
            else:
                gone.add(e["seq"])
        elif e.get("kind") == ACKNOWLEDGED:
            named = data.get("pause_entry")
            pause = pauses.get(named["seq"]) if isinstance(named, dict) and type(named.get("seq")) is int else None
            if pause is None or not _acknowledges(e, str(pause.get("engagement", "")), str(data.get("run_id")), pause, key, place, verified_scope):
                gone.add(e["seq"])
    return frozenset(gone)


# --- the operator's signer pair in the chain --------------------------------
#
# Every statement the operator signs into the chain is signed by the pair, as a format 2 document stored whole in the
# entry's `signature`. An engagement's chain holds one `signer_pair` entry, itself signed by the pair, whose statement
# says whether what precedes it is history signed by Ed25519 alone (`"history": true`) or not (false).
# An entry before a marker that says true is read the classical way (the stored hex wrapped as format 1 by the reader,
# and checked with the pair's own Ed25519 half while the register's t1-23 row is open); every other entry, with no
# marker in the chain included, with both halves. The place decides, never the stored value's own form. Only
# `knight scope keygen --upgrade` writes a marker that says true, in each open engagement whose chain verifies, at
# once. The first pair-signed entry written to a chain with none carries one that says false just
# ahead of it, in the same write under the same lock (append's lead), as does a repair. The statement also names the
# entry the marker follows, its seq and hash (seq -1 and GENESIS on an empty chain), and a reader refuses a marker that
# does not stand just after it, so a genuine marker moved behind entries written later is no marker.

SIGNER_PAIR = "signer_pair"


def pair_follows(chain: list[dict[str, Any]]) -> dict[str, Any]:
    """The entry a signer_pair entry appended to `chain` follows, as its statement names it: the last entry's seq and
    hash, or seq -1 and GENESIS when the chain is empty."""
    return {"seq": chain[-1]["seq"], "hash": chain[-1]["hash"]} if chain else {"seq": -1, "hash": GENESIS}


ANOTHER_PAIR = "this engagement's chain is under another pair; close it or start a new one"


def under_another_pair(chain: list[dict[str, Any]], public: Any) -> bool:
    """Whether `chain` holds a `signer_pair` entry whose data or statement names a pair other than `public`, or one
    whose statement does not parse: no statement `public` signs into it can ever count there."""
    from knight import anchor, signer

    mine = anchor.fingerprint(public)
    for entry in chain:
        if entry.get("kind") != SIGNER_PAIR:
            continue
        data = entry.get("data") if isinstance(entry.get("data"), dict) else {}
        statement = data.get("statement")
        try:
            said = signer.loads(statement) if isinstance(statement, str) else None
        except signer.SignerError:
            said = None
        if data.get("pair") != mine or not isinstance(said, dict) or said.get("signer_pair") != mine:
            return True
    return False


def sign_statement(kind: str, statement: bytes, private_key: Path, public_key: Path, *, chain: list[dict[str, Any]]) -> tuple[dict[str, Any], Any]:
    """The pair's format 2 document over `statement` as a document of `kind`, checked against the operator's public key
    file before it is used, and that public pair. AnchorError passes as it is: the anchor pins another key.

    `chain` is the engagement's chain as the caller read it. When its signer_pair entry is another pair's, nothing is
    signed and the write is refused with ANOTHER_PAIR: a key rotation within an engagement is not supported."""
    from knight import scope, signer

    private = scope.private_pair(private_key)
    public = scope.public_pair(public_key)
    if under_another_pair(chain, public):
        raise AuditError(ANOTHER_PAIR)
    document = signer.sign(kind, statement, private)
    try:
        signer.verify(kind, statement, document, public)
    except signer.SignerError as exc:
        raise AuditError("the private key does not match the operator's public key") from exc
    return document, public


def _pair_statement(engagement: str, operator: str, public: Any, history: bool, follows: dict[str, Any]) -> bytes:
    from knight import anchor

    return json.dumps({"engagement": engagement, "signer_pair": anchor.fingerprint(public), "before": anchor.fingerprint(public.ed25519),
                       "operator": operator, "history": history, "follows": follows, "time": _now()}, sort_keys=True).encode()


def pair_entry(engagement: str, operator: str, private_key: Path, public_key: Path, *, follows: dict[str, Any]) -> dict[str, Any]:
    """The data of a `signer_pair` entry for this engagement, signed by the pair from the key files: it names the pair's
    fingerprint and the fingerprint its Ed25519 half had alone, the entry it follows (`pair_follows`), and says that
    nothing before it is history (the lead a pair-signed entry carries into a chain that holds no marker)."""
    from knight import scope

    statement = _pair_statement(engagement, operator, scope.public_pair(public_key), False, follows)
    # append_signed signs this only for a chain that holds no signer_pair entry, and repair only after its own statement
    # was refused for a chain under another pair, so there is no other pair's entry to look for here.
    document, public = sign_statement(SIGNER_PAIR, statement, private_key, public_key, chain=[])
    from knight import anchor

    return {"operator": operator, "statement": statement.decode(), "signature": document, "pair": anchor.fingerprint(public)}


def pair_data(engagement: str, operator: str, pair: Any, *, history: bool, follows: dict[str, Any]) -> dict[str, Any]:
    """The data of a `signer_pair` entry signed by the private pair `pair` already in hand, saying `history` of what
    precedes it and naming the entry it `follows`: `knight scope keygen --upgrade` signs its markers so, history true,
    with the pair it has just written and the head of the chain it holds the lock of."""
    from knight import anchor, signer

    public = pair.public()
    statement = _pair_statement(engagement, operator, public, history, follows)
    return {"operator": operator, "statement": statement.decode(), "signature": signer.sign(SIGNER_PAIR, statement, pair), "pair": anchor.fingerprint(public)}


MOVED = "the chain moved while the signer_pair entry was signed; run again"


def with_pair(check: Callable[[list[dict[str, Any]]], str | None] | None, lead: list[tuple[str, dict[str, Any]]],
              pair_data: dict[str, Any] | None, follows: dict[str, Any] | None, public: Any) -> Callable[[list[dict[str, Any]]], str | None]:
    """`check`, then, under the same lock, `pair_data` put ahead of the entry (append's lead) when the chain holds no
    `signer_pair` entry yet, so no pair-signed entry is ever written where a reader would take it for history. It goes
    first in `lead`, ahead of any entry `check` put there, so it stands just after the entry it follows.

    `pair_data` was signed before the lock for the chain's head as it was read then, `follows` (None when that chain
    held a marker already and none was signed). When the chain holds no marker and its head is no longer that one, the
    entry is refused with MOVED and nothing is written; the command is run again, and signs for the head it reads
    then. There is no retry here: the marker is signed by the key file alone, but running the command again
    also makes again the checks it made of the chain before it signed, against the head that stands.

    A chain that is under a pair other than `public`, the pair that signed the entry, refuses it with ANOTHER_PAIR and
    nothing is written: sign_statement asks the same of the chain it was given, before the lock, and another pair's
    `signer_pair` entry may land between that read and this one."""

    def guarded(chain: list[dict[str, Any]]) -> str | None:
        why = check(chain) if check is not None else None
        if why is None and under_another_pair(chain, public):
            return ANOTHER_PAIR
        if why is None and not any(entry.get("kind") == SIGNER_PAIR for entry in chain):
            if pair_data is None or pair_follows(chain) != follows:
                return MOVED
            lead.insert(0, (SIGNER_PAIR, pair_data))
        return why

    return guarded


def append_signed(engagement: str, kind: str, data: dict[str, Any], operator: str, private_key: Path, public_key: Path,
                  check: Callable[[list[dict[str, Any]]], str | None] | None = None,
                  lead: list[tuple[str, dict[str, Any]]] | None = None,
                  after: Callable[[], None] | None = None) -> dict[str, Any]:
    """`append` for an entry whose `data` holds a pair-signed statement: the `signer_pair` entry goes ahead of it in the
    same write when the chain has none, signed for the head read here and refused under the lock if the head moved or
    the chain is under another pair. `lead`, a list `check` may fill as append's lead, is chained after that
    `signer_pair` entry and just ahead of the entry (close's `notebook_closed`). `after` is append's."""
    from knight import scope

    public = scope.public_pair(public_key)
    lead = [] if lead is None else lead
    chain = entries(engagement)
    marker: dict[str, Any] | None = None
    follows: dict[str, Any] | None = None
    if not any(entry.get("kind") == SIGNER_PAIR for entry in chain):
        follows = pair_follows(chain)
        marker = pair_entry(engagement, operator, private_key, public_key, follows=follows)
    return append(engagement, kind, data, with_pair(check, lead, marker, follows, public), lead=lead, after=after)


def chain_engagement(chain: list[dict[str, Any]]) -> str | None:
    """The engagement every entry of `chain` names: the engagement being read, for a reader handed a chain alone.
    None when the entries name more than one, or there is none, so no signer_pair entry holds there."""
    named = {entry.get("engagement") for entry in chain}
    found = named.pop() if len(named) == 1 else None
    return found if isinstance(found, str) else None


def pair_place(chain: list[dict[str, Any]], key: Any, engagement: str | None) -> int:
    """Where the chain's history signed by Ed25519 alone ends: the seq of its `signer_pair` entry when that entry says
    history true, and 0 when it says false or the chain holds none, so no entry is history. The entry
    must verify as the pair `key`'s, name its fingerprint and, in the entry and in its statement, `engagement`, the
    engagement being read (None names none), say true or false of history, and stand just after the
    entry its statement names (its prev that entry's hash, its seq one more); any other is AuditError,
    never read as history, so a planted, broken or moved marker refuses every signed entry rather than opening Ed25519
    alone. The bundle's checker holds the entry to the manifest's engagement so."""
    from knight import anchor, signer

    for entry in chain:
        if entry.get("kind") != SIGNER_PAIR:
            continue
        data = entry.get("data") if isinstance(entry.get("data"), dict) else {}
        statement = data.get("statement")
        try:
            if not isinstance(statement, str):
                raise signer.SignerError("it holds no statement")
            signer.verify(SIGNER_PAIR, statement.encode(), data.get("signature"), key)
            said = signer.loads(statement)
        except (signer.SignerError, UnicodeEncodeError) as exc:
            raise AuditError(f"the signer_pair entry {entry.get('seq')} does not verify for the operator's pair: {exc}") from exc
        if (not isinstance(said, dict) or said.get("signer_pair") != anchor.fingerprint(key) or not isinstance(engagement, str)
                or said.get("engagement") != engagement or entry.get("engagement") != engagement):
            raise AuditError(f"the signer_pair entry {entry.get('seq')} names another pair or another engagement")
        if not isinstance(said.get("history"), bool):
            raise AuditError(f"the signer_pair entry {entry.get('seq')} does not say whether what precedes it is history")
        follows = said.get("follows")
        if not isinstance(follows, dict) or type(follows.get("seq")) is not int or not isinstance(follows.get("hash"), str):
            raise AuditError(f"the signer_pair entry {entry.get('seq')} does not name the entry it follows")
        if entry.get("prev") != follows["hash"] or entry.get("seq") != follows["seq"] + 1:
            raise AuditError(f"the signer_pair entry {entry.get('seq')} does not follow the entry its statement names")
        if not said["history"]:
            return 0
        seq = entry.get("seq")
        if type(seq) is not int:
            # No verified chain gives such a place; read as history it could open Ed25519 alone.
            raise AuditError(f"the signer_pair entry {seq} does not stand at a whole seq")
        return seq
    return 0


def statement_signed(kind: str, entry: dict[str, Any], key: Any, place: int) -> bool:
    """Whether the statement in `entry` is signed by the operator as a document of `kind`: before `place`, where the
    chain's history ends (`pair_place`), the stored hex is history, checked by the pair's Ed25519 half alone; from it
    on, the stored format 2 document with both halves. Only a SignerError, or a statement that has no
    UTF-8 bytes (a lone surrogate), reads as not signed."""
    from knight import signer

    data = entry.get("data") if isinstance(entry.get("data"), dict) else {}
    statement = data.get("statement")
    if not isinstance(statement, str):
        return False
    try:
        if entry["seq"] < place:
            signer.verify_classical(kind, statement.encode(), signer.classical_document(data.get("signature")), key.ed25519)
        else:
            signer.verify(kind, statement.encode(), data.get("signature"), key)
    except (signer.SignerError, UnicodeEncodeError):
        return False
    return True


def signed_value(entry: dict[str, Any], place: int) -> tuple[str, Any]:
    """The word and the value `passkey.check_document` digested for the signature of `entry`, one `statement_signed` passed:
    before `place`, where the chain's history ends (a signer_pair entry that says history true), "ed25519" and the base64
    text of the Ed25519 signature's bytes the hex holds, as it was recorded then; from it on, "pair" and the pair's format 2
    document itself. The place decides, never the stored value's form."""
    from knight import passkey, signer

    stored = entry["data"]["signature"]
    if entry["seq"] < place:
        return passkey.ED25519, signer.classical_document(stored)[signer.ED25519]
    return passkey.PAIR, stored


def signer_holds(entry: dict[str, Any], place: int, verified_scope: dict[str, Any]) -> bool:
    """Whether the signer `entry` records, one `statement_signed` passed, is one the scope's signer policy takes: the key
    file alone only when approval_signers lists pair, with the word and the digest this entry's signature was recorded with
    (`signed_value`), and a passkey only when it lists webauthn and names the passkey. For a passkey it is the record that is
    read here and not its signature: a report's entry, and a rejection from before that, keep its digest alone
    (docs/engineering/known-gaps.md). A finding's yes or no is held by `borne_out`."""
    from knight import passkey

    signer = entry["data"].get("signer")
    if not isinstance(signer, dict):
        return False
    kind, allowed = signer.get("kind"), passkey.approval_signers(verified_scope)
    if kind in (passkey.ED25519, passkey.PAIR):
        word, value = signed_value(entry, place)
        return kind == word and passkey.PAIR in allowed and signer.get("signature_sha256") == passkey.digest_json({word: value})
    if kind == passkey.WEBAUTHN:
        listed = {a.get("credential_id") for a in passkey.approvers(verified_scope) if isinstance(a, dict)}
        return kind in allowed and signer.get("credential_id") in listed and isinstance(signer.get("signature_sha256"), str)
    return False


def touched(entry: dict[str, Any], verified_scope: dict[str, Any] | None) -> bool:
    """Whether a resume, a pause's acknowledgement, a hold's release or a continue after a crash, one `statement_signed` passed, holds the second
    signature its engagement asks for, as its writer asked for it: none where the key file alone may sign, and else a listed passkey's
    assertion, kept in the entry and verified over the statement. The entry's `signer` proves nothing, since whoever holds the key file
    and can append to the chain writes that word too. An entry from before the assertion was kept holds none, so where a passkey is
    asked for it counts for nothing, and what it answered is answered again.

    `verified_scope` is the scope in force, so an answer lapses when its passkey leaves that scope's list. Without one in hand (None) the engagement's
    pin says it: with approvers pinned a passkey of theirs is asked for, whatever a scope might allow the key file alone."""
    from knight import passkey

    data = entry["data"]
    try:
        if verified_scope is not None:
            listed, allowed = passkey.approvers(verified_scope), passkey.approval_signers(verified_scope)
        else:
            pin = passkey.pinned(str(entry.get("engagement", "")))
            listed = pin["approvers"] if pin is not None else []
            allowed = {passkey.WEBAUTHN} if listed else {passkey.PAIR}
        if passkey.PAIR in allowed:
            return True
        if passkey.WEBAUTHN not in allowed:
            return False
        passkey.verify_assertion(data.get("passkey"), data["statement"].encode(), listed)
    except passkey.PasskeyError:
        return False
    return True


def judging_key(entries: list[dict[str, Any]], engagement: str, public_key: Path | None, verified_scope: dict[str, Any] | None) -> Path | None:
    """`public_key`, or None where nothing here can say whether an answer needs a passkey too: no scope is given, this machine keeps no pin
    for the engagement, and its chain says that passkeys were in play and not that the pin was dropped since, as for a chain read on another
    machine. An answer the key file alone signed would read as one that counts there. For a screen; every start reads the scope."""
    if public_key is None or verified_scope is not None:
        return public_key
    from knight import passkey

    try:
        if passkey.pinned(engagement) is not None:
            return public_key
    except passkey.PasskeyError:
        return None
    pins = [e["kind"] for e in entries if e.get("kind") in ("passkey_pin_moved", "passkey_pin_dropped")]
    asked = pins[-1] == "passkey_pin_moved" if pins else any(e.get("kind") in ("passkey_policy", "passkey_policy_changed") for e in entries)
    return None if asked else public_key


# What says that the signer of a finding's yes or no might sign it (borne_out): the scope in force, Knight's own note of a
# passkey whose assertion the entry does not hold, or nothing but the chain the entry stands in.
BY_SCOPE, BY_NOTE, BY_CHAIN = "scope", "note", "chain"


def carries_policy(entry: dict[str, Any]) -> bool:
    """Whether the statement of a finding's yes or no carries the signer policy it was held to, as each has.
    One the strict reader refuses counts as one that does, so it is held to more and never to less."""
    from knight import signer

    data = entry.get("data")
    statement = data.get("statement") if isinstance(data, dict) else None
    if not isinstance(statement, str):
        return True
    try:
        said = signer.loads(statement)
    except signer.SignerError:
        return True
    return not isinstance(said, dict) or "signer_policy" in said


# The entry kinds that move a finding (findings.TRANSITIONS, which this module may not import; a test holds the two equal).
FINDING_MOVES = ("finding_replayed", "finding_dropped", "finding_rejected", "finding_confirmed", "finding_retest_fixed", "finding_retest_reproduced")


def signed_head(entry: dict[str, Any]) -> tuple[int, str] | None:
    """The chain entry the statement of a finding's yes or no names as the head it was signed at, by number and hash; None when it
    names none."""
    from knight import signer

    data = entry.get("data")
    try:
        said = signer.loads(data["statement"]) if isinstance(data, dict) and isinstance(data.get("statement"), str) else None
    except signer.SignerError:
        said = None
    head = said.get("head") if isinstance(said, dict) else None
    if not isinstance(head, dict) or set(head) != {"seq", "hash"} or type(head["seq"]) is not int or not isinstance(head["hash"], str):
        return None
    return head["seq"], head["hash"]


def signed_here(entry: dict[str, Any], chain: list[dict[str, Any]]) -> bool:
    """Whether a finding's yes or no stands where it was signed: its statement's head is an entry of `chain` before it, and no
    entry between the two moves the finding, borne out or not. The writer asks the same under the chain's lock (findings._say), so
    no honest entry fails it, and a copy of a true one, from this chain or another of the same engagement id, does."""
    head = signed_head(entry)
    if head is None or not head[0] < entry["seq"] or not any(e["seq"] == head[0] and e.get("hash") == head[1] for e in chain):
        return False
    return not any(head[0] < e["seq"] < entry["seq"] and e.get("kind") in FINDING_MOVES and isinstance(e.get("data"), dict)
                   and e["data"].get("finding") == entry["data"].get("finding") for e in chain)


def answers(chain: Iterable[dict[str, Any]]) -> dict[str, tuple[int, int, int]]:
    """How many findings' confirmations and rejections in `chain` each signer gave, as (yes, no, old), by what each entry records of its
    signer: a passkey's credential ID, or passkey.PAIR for the operator's key file alone. `old` is the rejections that no change of
    signers ends: of the form before statements carried a policy, with nothing against them in the chain (old_no). It asks nothing
    else of an entry, so it only tells a person what a change of a scope's signers touches; borne_out says which of them counts."""
    from knight import passkey

    found: dict[str, tuple[int, int, int]] = {}
    chain = list(chain)
    for e in chain:
        signer = e["data"].get("signer") if isinstance(e.get("data"), dict) else None
        if e.get("kind") not in ("finding_confirmed", "finding_rejected") or not isinstance(signer, dict):
            continue
        who = str(signer.get("credential_id")) if signer.get("kind") == passkey.WEBAUTHN else passkey.PAIR
        yes, no, old = found.get(who, (0, 0, 0))
        if e["kind"] == "finding_confirmed":
            found[who] = (yes + 1, no, old)
        elif carries_policy(e):
            found[who] = (yes, no + 1, old)
        elif old_no(e, chain) is None:
            found[who] = (yes, no, old + 1)
    return found


# Why a rejection of the form before statements carried a signer policy counts for nothing (old_no). findings.STANDS_WORDS says each.
LATE, MARKED, EARLY = "late", "marked", "early"


def old_no(entry: dict[str, Any], chain: list[dict[str, Any]]) -> str | None:
    """Why a rejection whose statement carries no signer policy (carries_policy) counts for nothing, or None while it may count.
    Whoever holds the operator's key file alone can write one today, so it counts only while nothing before it in the chain says
    that it can be no honest one:

    - LATE: a confirmation or a rejection that carries a policy, since the Knight that wrote that one writes no other form.
    - MARKED: Knight's own note of the passkey settings with passkey.ANSWERS_CARRY, which the first command of a new engagement
      with approvers writes. A note an older Knight wrote has none, so its engagement keeps its answers.
    - EARLY: no finished call at all. A finding is one a finished call reported, and its id is known ahead from an earlier run on
      the same target, while a chain can be written to before its first note."""
    from knight import passkey

    before = [e for e in chain if e["seq"] < entry["seq"]]
    if any(e.get("kind") in ("finding_rejected", "finding_confirmed") and carries_policy(e) for e in before):
        return LATE
    held = [(e.get("kind"), e["data"]) for e in before if isinstance(e.get("data"), dict)]
    if any(kind in ("passkey_policy", "passkey_policy_changed") and data.get(passkey.ANSWERS_CARRY) is True for kind, data in held):
        return MARKED
    return None if any(kind == "call" and data.get("status") == "done" for kind, data in held) else EARLY


def borne_out(entry: dict[str, Any], place: int, verified_scope: dict[str, Any], chain: list[dict[str, Any]], newer: Container[str]) -> str | None:
    """What says that the signer of a `finding_confirmed` or `finding_rejected` entry, one `statement_signed` passed, might sign
    it, or None when the entry moves nothing. `chain` is the chain it stands in, from the first entry to it at least.

    BY_SCOPE is today's scope: a passkey by its assertion, kept in the entry and verified over the statement with the key that
    scope lists, or the key file alone where that scope takes it, each with the digest its signature was recorded with. A
    confirmation, and a rejection whose statement carries a signer policy, count by that alone, so each lapses when its signer
    leaves the list and is given again: whoever holds the operator's key file alone must neither confirm a finding nor hide one.
    What the statement says of the scope and the policy proves nothing, since that key signs it too.
    Each counts only where it was signed (signed_here), or a copy of a true one would count again at its new place, with no key.

    A rejection from before statements carried a policy still hides its finding where today's scope does not bear it out,
    BY_NOTE when it records a passkey that scope lists and BY_CHAIN otherwise, and every reader that shows it says how it
    stands. It counts only while `old_no` finds nothing against it in the chain. It never counts on a finding among `newer`, the ids of a kind of finding no Knight that
    wrote the older form knew (findings.newer_kind): such a one can only be forged."""
    from knight import passkey

    data, today = entry["data"], passkey.signer_policy(verified_scope)
    signer = data.get("signer") if isinstance(data.get("signer"), dict) else {}
    kind, digest = signer.get("kind"), signer.get("signature_sha256")
    old = entry["kind"] == "finding_rejected" and not carries_policy(entry)
    if old and (data.get("finding") in newer or old_no(entry, chain) is not None):
        return None
    if not old and not signed_here(entry, chain):
        return None
    other = BY_CHAIN if old else None
    if kind in (passkey.ED25519, passkey.PAIR):
        word, value = signed_value(entry, place)
        held = kind == word and passkey.PAIR in today["approval_signers"] and "passkey" not in data and digest == passkey.digest_json({word: value})
        return BY_SCOPE if held else other
    if kind != passkey.WEBAUTHN or kind not in today["approval_signers"]:
        return other
    if "passkey" not in data:
        listed = any(a["credential_id"] == signer.get("credential_id") for a in today["approvers"])
        return BY_NOTE if old and listed and isinstance(digest, str) else other
    try:
        checked = passkey.verify_assertion(data["passkey"], data["statement"].encode(), passkey.approvers(verified_scope))
    except passkey.PasskeyError:
        return other
    held = signer.get("credential_id") == checked.credential_id and digest == passkey.digest_json({"pair": data["signature"], "passkey": data["passkey"]})
    return BY_SCOPE if held else other


def resume(
    engagement: str,
    operator: str,
    private_key: Path,
    public_key: Path,
    *,
    verified_scope: dict[str, Any],
    passkey_signer: Callable[[bytes, list[dict[str, Any]], str], Any] | None = None,
) -> dict[str, Any]:
    """Lift a halt, signed as the scope's signer policy asks, naming the halt entry it lifts; return the `resume` entry.

    The operator signs a statement naming the newest halt entry no resume answered. When the scope lists passkey
    approvers, `passkey_signer` is asked for an assertion over the same statement, and `passkey.check_document` holds
    the pair to the scope's `approval_signers`, as it does for an approval: with approvers pinned, the key file alone
    lifts a halt only when the scope says so. The settings in force and the passkey's counter are recorded, then the
    `resume` entry with its signer and the assertion itself, which every start checks again (`_lifts`), checked under the chain's write lock
    against a halt that landed meanwhile. The halt file goes in the same step, under the same lock (`_lift_file`), so a
    resume the chain cannot take leaves the engagement halted, and a halt that lands at any point of it stands: the
    caller asks `halted` once more. A halt the chain does not record is not lifted: halt writes its
    file first and its entry last, so it may still be at work. A chain that does not verify refuses the resume; the
    recovery is a new engagement id (docs/engineering/known-gaps.md), or `knight audit repair` first when only the last line is torn.
    """
    from knight import passkey

    # A halt whose file was lost, or never written, still stands in the chain, and the commit refuses for it.
    lost = not halted(engagement)
    if lost and not _unanswered(engagement, public_key, verified_scope):
        raise AuditError(f"engagement {engagement!r} is not halted")
    if verified_scope.get("engagement") != engagement:
        raise AuditError(f"the scope is for {verified_scope.get('engagement')!r}, not {engagement!r}")
    try:
        refuse_stand_in(engagement)
    except AuditError as exc:
        # Said first: such a chain takes no halt either, so the way out below, another knight halt, would only come back here.
        raise AuditError(f"{exc}. No halt can be recorded there or lifted: put the chain Knight wrote back in its place, then run knight halt {engagement} and "
                         "knight resume, or start a new engagement id") from exc
    try:
        chain = entries(engagement)
    except AuditError as exc:
        raise AuditError(f"the audit chain of {engagement!r} does not verify ({exc}); a halt is lifted only on a chain that verifies, so the recovery is a new engagement id, or knight audit repair first when only the last line is torn") from exc
    shut = closed_entry(chain)
    if shut is not None or marker_there(engagement):
        raise AuditError(closed_refusal(engagement, shut) if shut else f"engagement {engagement} is closed ({closed_path(engagement)}); reopening it needs a new engagement id")
    halt_file = None if lost else _halt_bytes(engagement)
    if halt_file is not None and not _halt_recorded(chain, halt_file):
        raise AuditError(f"the audit chain of engagement {engagement} does not record the halt its halt file is of: knight halt writes the "
                         "file first and its chain entry last, so that halt may still be at work, and it is not lifted. Run knight resume "
                         f"again once knight halt has returned; if it returned and the chain took no entry, run knight halt {engagement} "
                         "again, then knight resume lifts it")
    lifts = _halt_standing(chain, public_key, verified_scope)
    statement = json.dumps({"engagement": engagement, "resume": True, "operator": operator, "halt_entry": lifts, "time": _now()}, sort_keys=True).encode()
    document, _ = sign_statement("resume", statement, private_key, public_key, chain=chain)
    listed = passkey.approvers(verified_scope)
    doc: dict[str, Any] = {"signature": document}
    # With nothing left to lift the file is of a halt a resume has answered: one that ended before it removed the file.
    where = f"the halt at audit chain entry {lifts['seq']}" if lifts else "a halt whose file still stands though its audit chain has lifted it"
    try:
        if listed and passkey_signer is not None:
            doc["passkey"] = passkey_signer(statement, listed, f"lift {where} on engagement {engagement}, as {operator}")
        signer = passkey.check_document(doc, statement, verified_scope, what="to lift a halt")
        # The settings in force, recorded again when they changed since the last record, as at an approval spend.
        passkey.record_policy(engagement, passkey.settings(), force=signer.get("kind") == passkey.WEBAUTHN)
    except passkey.PasskeyError as exc:
        raise AuditError(str(exc)) from exc
    warning = passkey.note_counter(signer)
    if warning:
        signer["counter_warning"] = warning

    def same_halt(chain: list[dict[str, Any]]) -> str | None:
        shut = closed_entry(chain)
        if shut is not None:
            return closed_refusal(engagement, shut)
        now = _halt_standing(chain, public_key, verified_scope)
        if now != lifts:
            if now is None:
                return "the halt this resume names was lifted while it was signed"
            return f"a newer halt, audit chain entry {now['seq']}, landed while this resume was signed; run knight resume again to lift it"
        try:
            same = not halted(engagement) if halt_file is None else _halt_bytes(engagement) == halt_file
        except (AuditError, OSError) as exc:
            return str(exc)
        # A halt writes its file before its chain entry, so a new file is a newer halt the chain does not show yet.
        return None if same else "a newer halt landed while this resume was signed: the halt file changed; run knight resume again to lift it"

    entry = append_signed(engagement, "resume", {"operator": operator, "halt_entry": lifts, "statement": statement.decode(), "signature": document, "signer": signer, **_kept(doc)}, operator, private_key, public_key, same_halt,
                          after=None if halt_file is None else partial(_lift_file, engagement, halt_file))
    return entry


# --- the pause that outlives its process (decision 0016) -------------------------

# Entries that pause the run ids they name until the operator acknowledges them.
PAUSES = ("injection_suspected", "credential_revoke")
ACKNOWLEDGED = "pause_acknowledged"


def _paused_ids(entry: dict[str, Any]) -> list[str]:
    # `injection_suspected` lists its run ids; `credential_revoke` joins its credential's ids with commas, which a run id
    # cannot hold (paths.safe_id).
    data = entry.get("data") if isinstance(entry.get("data"), dict) else {}
    if entry.get("kind") == "injection_suspected":
        ids = data.get("run_ids")
        return [i for i in ids if isinstance(i, str)] if isinstance(ids, list) else []
    run_id = data.get("run_id")
    return run_id.split(",") if isinstance(run_id, str) else []


def _acknowledges(entry: dict[str, Any], engagement: str, run_id: str, pause: dict[str, Any], key: Any, place: int,
                  verified_scope: dict[str, Any] | None) -> bool:
    # Counted only when the operator signed a statement naming this engagement, this run id and this pause entry: with
    # the pair, or with its Ed25519 half before a signer_pair entry that says history true (statement_signed, by place),
    # and with a passkey too where the scope asks for one (touched).
    from knight import signer

    if not statement_signed("acknowledge", entry, key, place):
        return False
    data = entry.get("data") if isinstance(entry.get("data"), dict) else {}
    try:
        said = signer.loads(data["statement"])
    except signer.SignerError:
        return False
    named = {"seq": pause["seq"], "hash": pause["hash"]}
    return (
        isinstance(said, dict)
        and said.get("engagement") == engagement
        and said.get("run_id") == run_id
        and said.get("acknowledge") == "pause"
        and said.get("pause_entry") == named
        and data.get("run_id") == run_id
        and data.get("pause_entry") == named
        and touched(entry, verified_scope)
    )


def place_for(entries: list[dict[str, Any]], public_key: Path | None) -> int | None:
    """Where the history of the whole verified chain `entries` ends for the operator's pair in `public_key`
    (`pair_place`), worked out once so a reader that judges a slice of the chain uses the place of the whole;
    None when no signed entry can count: no key, a key file that cannot be read, or a signer_pair entry that
    does not hold, its engagement held to the one every entry names (`chain_engagement`)."""
    if public_key is None:
        return None
    from knight import scope

    try:
        key = scope.public_pair(public_key)
    except Exception:  # noqa: BLE001 - loading the key, as in paused: without the operator's pair nothing counts
        return None
    try:
        return pair_place(entries, key, chain_engagement(entries))
    except AuditError:
        return None


def paused(entries: list[dict[str, Any]], run_id: str, public_key: Path | None, place: int | None = None, *,
           verified_scope: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """The newest pause entry naming `run_id` that no acknowledgement signed with the operator's key answers, or None.

    An acknowledgement also holds the passkey `verified_scope`, the scope in force, asks for (`touched`); a caller with no scope in
    hand passes none, and the engagement's pinned approvers say it.

    `entries` must come from a verified read of the chain. An acknowledgement answers only the pause entry it names, so
    a pause written after it needs one of its own. Without the operator's key (None, or a file that cannot be read)
    no acknowledgement counts, and none counts either when the chain's signer_pair entry does not verify or names
    another engagement than every entry does (`chain_engagement`).

    `place`, when given, is where the history ends in the whole chain (`place_for`), for `entries` that are a slice of
    it and may not hold its signer_pair entry; a caller whose `place_for` is None passes no key.
    """
    newest = None
    for entry in entries:
        if entry.get("kind") in PAUSES and run_id in _paused_ids(entry):
            newest = entry
    if newest is None or public_key is None:
        return newest
    from knight import scope

    try:
        key = scope.public_pair(public_key)
    except Exception:  # noqa: BLE001 - loading the key, not a verify: without the operator's pair, or with one the anchor does not pin, no acknowledgement can count
        return newest
    if place is None:
        try:
            place = pair_place(entries, key, chain_engagement(entries))
        except AuditError:
            return newest
    engagement = newest.get("engagement", "")
    for entry in entries:
        if entry["seq"] > newest["seq"] and entry.get("kind") == ACKNOWLEDGED and _acknowledges(entry, engagement, run_id, newest, key, place, verified_scope):
            return None
    return newest


def _kept(doc: dict[str, Any]) -> dict[str, Any]:
    """The passkey's assertion of a document that carries one, as its entry keeps it."""
    return {"passkey": doc["passkey"]} if "passkey" in doc else {}


def acknowledge(
    engagement: str,
    run_id: str,
    operator: str,
    private_key: Path,
    public_key: Path,
    *,
    verified_scope: dict[str, Any],
    passkey_signer: Callable[[bytes, list[dict[str, Any]], str], Any] | None = None,
) -> dict[str, Any]:
    """Lift the pause of one run id, signed as the scope's signer policy asks; return the `pause_acknowledged` entry.

    The operator signs a statement naming the pause entry it answers. As for a resume, when the scope lists passkey
    approvers `passkey_signer` is asked for an assertion over the same statement, and `passkey.check_document` holds
    the pair to the scope's `approval_signers`: with approvers pinned, the key file alone lifts a pause only when the
    scope says so. The settings in force and the passkey's counter are recorded, then the entry with its signer and the
    assertion itself, which every reader checks again (`touched`), checked under the chain's write lock against a pause that landed meanwhile.
    """
    from knight import passkey

    if verified_scope.get("engagement") != engagement:
        raise AuditError(f"the scope is for {verified_scope.get('engagement')!r}, not {engagement!r}")
    chain = entries(engagement)
    pause = paused(chain, run_id, public_key, verified_scope=verified_scope)
    if pause is None:
        raise AuditError(f"run {run_id} is not paused")
    named = {"seq": pause["seq"], "hash": pause["hash"]}
    statement = json.dumps({"engagement": engagement, "run_id": run_id, "acknowledge": "pause", "pause_entry": named, "operator": operator, "time": _now()}, sort_keys=True).encode()
    document, _ = sign_statement("acknowledge", statement, private_key, public_key, chain=chain)
    listed = passkey.approvers(verified_scope)
    doc: dict[str, Any] = {"signature": document}
    try:
        if listed and passkey_signer is not None:
            doc["passkey"] = passkey_signer(statement, listed, f"lift the pause of run {run_id} at audit chain entry {pause['seq']} on engagement {engagement}, as {operator}")
        signer = passkey.check_document(doc, statement, verified_scope, what="to lift a pause")
        # The settings in force, recorded again when they changed since the last record, as at an approval spend.
        passkey.record_policy(engagement, passkey.settings(), force=signer.get("kind") == passkey.WEBAUTHN)
    except passkey.PasskeyError as exc:
        raise AuditError(str(exc)) from exc
    warning = passkey.note_counter(signer)
    if warning:
        signer["counter_warning"] = warning

    def same_pause(chain: list[dict[str, Any]]) -> str | None:
        newer = paused(chain, run_id, public_key, verified_scope=verified_scope)
        if newer is not None and newer["seq"] != pause["seq"]:
            return f"run {run_id} was paused again at audit chain entry {newer['seq']} while this acknowledgement was signed; acknowledge that one"
        return None

    return append_signed(engagement, ACKNOWLEDGED, {"run_id": run_id, "operator": operator, "pause_entry": named, "statement": statement.decode(), "signature": document, "signer": signer, **_kept(doc)}, operator, private_key, public_key, same_pause)


# --- the signed repair of a torn tail ----------------------------------

REPAIRED = "chain_repair"


def _torn_tail(engagement: str, data: bytes) -> tuple[int, dict[str, Any], bytes]:
    """Where a torn tail starts, the entry it hangs from as its seq and hash, and the fragment; or AuditError saying why it may not be cut.

    A tail may be cut only when the chain's last line has no newline and does not parse as JSON, the text before it
    verifies in full, and the entries before it were written with the full flush and its rollback: the last one
    carries `"sync": "full"`, and so does every entry from the first one that carries it. Such a fragment is
    a write that never returned, so nothing read it as an entry.
    """
    if not data or data.endswith(b"\n"):
        raise AuditError(f"the audit chain of {engagement!r} has no torn tail: its last line ends in a newline, so there is nothing to repair")
    cut = data.rfind(b"\n") + 1
    fragment = data[cut:]
    try:
        json.loads(fragment)
    except (ValueError, RecursionError):
        pass
    else:
        raise AuditError(f"the audit chain of {engagement!r} cannot be repaired: its last line parses as JSON though it has no newline, and a repair cuts only a fragment that never parsed; the recovery is a new engagement id")
    try:
        before = verified_entries(data[:cut].decode("utf-8"), engagement)
    except (AuditError, UnicodeDecodeError) as exc:
        raise AuditError(f"the audit chain of {engagement!r} cannot be repaired: the chain before its torn tail does not verify ({exc}); the recovery is a new engagement id") from exc
    if not before:
        raise AuditError(f"the audit chain of {engagement!r} cannot be repaired: there is no entry before the torn tail to show it was written with a full flush; the recovery is a new engagement id")
    last = before[-1]
    if last.get("sync") != "full":
        raise AuditError(
            f'the audit chain of {engagement!r} cannot be repaired: entry {last["seq"]}, the last before the torn tail, carries no "sync": "full", '
            "so the fragment may come from a writer that did not roll back a failed write; the recovery is a new engagement id"
        )
    first = next(e for e in before if e.get("sync") == "full")
    for e in before[first["seq"] :]:
        if e.get("sync") != "full":
            raise AuditError(
                f'the audit chain of {engagement!r} cannot be repaired: entry {e["seq"]} carries no "sync": "full" though entry {first["seq"]} before it does, '
                "so a writer without the full flush wrote to it; the recovery is a new engagement id"
            )
    return cut, {"seq": last["seq"], "hash": last["hash"]}, fragment


def _chain_bytes(engagement: str) -> bytes | None:
    """The chain's bytes for a repair, read under a shared lock; None if there is no chain. A chain the repair could not
    write to is refused here, before anything is signed."""
    try:
        fd = _open_chain(chain_path(engagement), os.O_RDONLY)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as fh:
        _wait_chain(fh.fileno(), fcntl.LOCK_SH, engagement)
        return fh.read()


def repair(
    engagement: str,
    operator: str,
    private_key: Path,
    public_key: Path,
    *,
    verified_scope: dict[str, Any],
    passkey_signer: Callable[[bytes, list[dict[str, Any]], str], Any] | None = None,
) -> dict[str, Any]:
    """Cut a torn tail off the chain, signed as the scope's signer policy asks; return the `chain_repair` entry.

    Never automatic and never part of `append`, which still refuses a torn tail, as `halt` does. The operator signs a
    statement naming the entry the fragment hangs from and the fragment's length and SHA-256 hash; when the scope lists
    passkey approvers `passkey_signer` is asked for an assertion over the same statement, and
    `passkey.check_document` holds the pair to the scope's `approval_signers`, as for a resume. Then, under the
    chain's write lock, the chain is read again and every condition of `_torn_tail` checked once more, with the head
    and the fragment the statement names. Only then is the fragment cut and flushed, and the entry written with its
    signer (never the assertion, only its digest). A crash between the cut and the entry leaves a chain that verifies
    and no record of the cut; a second run finds no torn tail and records nothing. The passkey settings in force are
    recorded after the entry, since the torn chain took no record before it.
    """
    from knight import passkey

    if verified_scope.get("engagement") != engagement:
        raise AuditError(f"the scope is for {verified_scope.get('engagement')!r}, not {engagement!r}")
    data = _chain_bytes(engagement)
    if data is None:
        raise AuditError(f"no audit chain for {engagement!r}")
    cut, head, fragment = _torn_tail(engagement, data)
    length, sha256 = len(fragment), hashlib.sha256(fragment).hexdigest()
    statement = json.dumps({"engagement": engagement, "repair": "torn_tail", "operator": operator, "head": head, "fragment": {"length": length, "sha256": sha256}, "time": _now()}, sort_keys=True).encode()
    document, _ = sign_statement("repair", statement, private_key, public_key, chain=verified_entries(data[:cut].decode("utf-8"), engagement))
    pair_data = pair_entry(engagement, operator, private_key, public_key, follows=head)
    listed = passkey.approvers(verified_scope)
    doc: dict[str, Any] = {"signature": document}
    try:
        if listed and passkey_signer is not None:
            doc["passkey"] = passkey_signer(statement, listed, f"cut a torn tail of {length} bytes after audit chain entry {head['seq']} on engagement {engagement}, as {operator}")
        signer = passkey.check_document(doc, statement, verified_scope, what="to repair a torn chain tail")
    except passkey.PasskeyError as exc:
        raise AuditError(str(exc)) from exc
    warning = passkey.note_counter(signer)
    if warning:
        signer["counter_warning"] = warning
    try:
        fd = _open_chain(chain_path(engagement), os.O_RDWR | os.O_APPEND)
    except FileNotFoundError:
        raise AuditError(f"the audit chain of {engagement!r} was removed while this repair was signed") from None
    with os.fdopen(fd, "r+b", buffering=0) as fh:
        _wait_chain(fh.fileno(), fcntl.LOCK_EX, engagement)
        sidecar = _hold(engagement, "repair")
        try:
            raw = fh.read()
            cut, now_head, now_fragment = _torn_tail(engagement, raw)
            if now_head != head:
                raise AuditError(f"the audit chain of {engagement!r} changed while this repair was signed: the torn tail now follows entry {now_head['seq']}, not entry {head['seq']}; run knight audit repair again")
            if len(now_fragment) != length or hashlib.sha256(now_fragment).hexdigest() != sha256:
                raise AuditError(f"the torn tail changed while this repair was signed: it is now {len(now_fragment)} bytes, not the {length} the statement names; run knight audit repair again")
            # The signer_pair entry goes just ahead of the repair when the chain before the tail holds none, in the same
            # write, so the pair-signed repair is never read as history (append_signed does the same for append).
            lines: list[dict[str, Any]] = []
            prev, seq = head["hash"], head["seq"] + 1
            if not any(e.get("kind") == SIGNER_PAIR for e in verified_entries(raw[:cut].decode("utf-8"), engagement)):
                lines.append(_entry(engagement, SIGNER_PAIR, pair_data, prev, seq))
                prev, seq = lines[-1]["hash"], seq + 1
            entry = _entry(
                engagement,
                REPAIRED,
                {"operator": operator, "head": head, "length": length, "sha256": sha256, "statement": statement.decode(), "signature": document, "signer": signer},
                prev,
                seq,
            )
            lines.append(entry)
            # Built before the cut, so lines refused for a number that is not finite leave the torn tail as it
            # was.
            written = _lines(lines)
            os.ftruncate(fh.fileno(), cut)
            paths.flush(fh.fileno())
            _write_entry(fh.fileno(), written, cut, None)
        finally:
            _let_go(sidecar)
    passkey.record_policy(engagement, passkey.settings(), force=signer.get("kind") == passkey.WEBAUTHN)
    return entry


# --- the legal hold ------------------------------------------------------

# Entries that set a legal hold whatever they carry: an injection pause, a lane stopped at a decoy, a revoked owner's
# proof and a revoked run credential. A refused call or lookup of class target_caused sets one
# too (`_holds`).
HOLDS = ("injection_suspected", "lane_stopped", "authorization_revoked", "credential_revoke")
HOLD_RELEASED = "legal_hold_released"


def _holds(entry: dict[str, Any]) -> bool:
    kind = entry.get("kind")
    if kind in HOLDS:
        return True
    data: dict[str, Any] = entry["data"] if isinstance(entry.get("data"), dict) else {}
    return kind in ("call", "osint_query") and data.get("status") == "refused" and failure.of(data) == failure.TARGET_CAUSED


def _named(entry: dict[str, Any]) -> dict[str, Any]:
    return {"seq": entry.get("seq"), "hash": entry.get("hash")}


def _release_through(entry: dict[str, Any], standing: list[dict[str, Any]], key: Any, place: int,
                     verified_scope: dict[str, Any] | None, before_upgrade: bool = False) -> int | None:
    """How many of `standing`, oldest first, a `legal_hold_released` entry lifts: none unless the operator signed it, with
    the pair or, before a signer_pair entry that says history true, its Ed25519 half (statement_signed, by place), and with
    a passkey too where the scope asks for one (touched), which `before_upgrade` leaves out (`hold_under`).

    It counts only when its statement names this engagement, the oldest trigger still standing and a trigger after it
    that still stands, and its own fields say the same; it then lifts the triggers from the first through that one.
    """
    from knight import signer

    data: dict[str, Any] = entry["data"] if isinstance(entry.get("data"), dict) else {}
    if not statement_signed("release_hold", entry, key, place) or not (before_upgrade or touched(entry, verified_scope)):
        return None
    try:
        said = signer.loads(data["statement"])
    except signer.SignerError:
        return None
    if not standing or not isinstance(said, dict):
        return None
    if said.get("engagement") != standing[0].get("engagement") or said.get("release") != "legal_hold":
        return None
    if said.get("hold_entry") != _named(standing[0]) or data.get("hold_entry") != said.get("hold_entry") or data.get("through") != said.get("through"):
        return None
    for n, trigger in enumerate(standing):
        if said.get("through") == _named(trigger):
            return n + 1
    return None


def _standing(entries: list[dict[str, Any]], public_key: Path | None, verified_scope: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Every hold trigger no signed release has lifted, oldest first. Without the operator's pair, or when the chain's
    signer_pair entry does not verify, no release counts."""
    from knight import scope

    key = None
    if public_key is not None:
        try:
            key = scope.public_pair(public_key)
        except Exception:  # noqa: BLE001 - loading the key, not a verify: without the operator's pair no release can count
            key = None
    return _standing_with(entries, key, verified_scope=verified_scope)


def _standing_with(entries: list[dict[str, Any]], key: Any, history_to: int | None = None,
                   verified_scope: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """`_standing` for a pair already loaded (or None, so no release counts). `history_to`, when given, is where the
    history ends in place of the chain's own signer_pair entry (`hold_under`). That entry is held to the engagement
    every entry names (`chain_engagement`), as in `paused`."""
    place = 0
    if key is not None:
        try:
            place = pair_place(entries, key, chain_engagement(entries)) if history_to is None else history_to
        except AuditError:
            key = None
    standing: list[dict[str, Any]] = []
    for entry in entries:
        if _holds(entry):
            standing.append(entry)
        elif entry.get("kind") == HOLD_RELEASED and key is not None:
            lifted = _release_through(entry, standing, key, place, verified_scope, before_upgrade=history_to is not None)
            if lifted:
                standing = standing[lifted:]
    return standing


# --- what a closed chain holds after its close (X-seal-after-close) ----------------------------------------

# The kinds Knight's own code writes after a close and that reading the code can justify: the kill switch,
# and the passkey records a close run again and `knight evidence migrate` write through scope.verify. Every other kind
# after a close is named as not expected. The owner settles the wider list; nothing here refuses anything.
AFTER_CLOSE_EXPECTED = ("halt", HALT_INCOMPLETE, "passkey_policy", "passkey_policy_changed", "passkey_fresh_engagement",
                        "passkey_pin_dropped", "passkey_pin_moved")


def after_close(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The entries of a verified chain after its first `engagement_closed`, in chain order; empty when it has none.

    A pure function over entries already verified: it raises nothing and is never called by `verify` or
    `verified_entries`, which every reader uses. Integrity and policy are two facts, and main's own code writes after a
    close (a halt, the passkey records), so a chain holding such entries still verifies and is still read.
    """
    for at, entry in enumerate(entries):
        if entry.get("kind") == CLOSED:
            return entries[at + 1:]
    return []


@dataclass(frozen=True)
class AfterClose:
    """One finding of what a closed chain holds after its close.

    `what` is "kind" (one per kind: `seq` its first entry, `count` how many, `expected` whether in AFTER_CLOSE_EXPECTED),
    "pause" or "hold" (one per pause or legal hold trigger opened after the close: `seq` its entry, `open` whether no
    acknowledgement or release names it, `left` the runs a pause still holds). Doctor reads these fields, never a line.
    """

    what: str
    kind: str
    seq: int
    count: int
    expected: bool
    open: bool
    left: tuple[str, ...] = ()
    answer: int | None = None

    @property
    def flagged(self) -> bool:
        """A kind not expected after a close, or a pause or hold left open: what doctor warns on."""
        return not self.expected if self.what == "kind" else self.open


def after_close_findings(entries: list[dict[str, Any]]) -> list[AfterClose]:
    """What a verified chain holds after its first `engagement_closed`, as fields (AfterClose); empty when nothing.

    One finding per kind, then one per pause (PAUSES) and per legal hold trigger (`_holds`) written after the close,
    with whether an acknowledgement for each run it paused, or a release whose span holds it, follows. Signatures are not
    checked here, so a finding reads what the entries say, not whether the operator's key signed them.
    """
    later = after_close(entries)
    kinds: dict[str, list[int]] = {}
    for entry in later:
        kinds.setdefault(str(entry.get("kind")), []).append(int(entry.get("seq", -1)))
    found = [AfterClose("kind", kind, seqs[0], len(seqs), kind in AFTER_CLOSE_EXPECTED, False) for kind, seqs in kinds.items()]
    for entry in later:
        seq, kind = entry.get("seq"), str(entry.get("kind"))
        if kind in PAUSES:
            # A pause holds each run it names until an acknowledgement for that run names it (`paused`).
            answers = {str(e["data"].get("run_id")): e["seq"] for e in later if e.get("kind") == ACKNOWLEDGED
                       and isinstance(e.get("data"), dict) and isinstance(e["data"].get("pause_entry"), dict)
                       and e["data"]["pause_entry"].get("seq") == seq}
            runs = _paused_ids(entry)
            left = tuple(run for run in runs if run not in answers)
            done = bool(runs) and not left
            found.append(AfterClose("pause", kind, int(seq), 1, kind in AFTER_CLOSE_EXPECTED, not done,
                                    left if left and len(left) < len(runs) else (),
                                    max(answers[run] for run in runs) if done else None))
        if _holds(entry):
            release = next((e for e in later if e.get("kind") == HOLD_RELEASED and _releases(e, seq)), None)
            found.append(AfterClose("hold", kind, int(seq), 1, kind in AFTER_CLOSE_EXPECTED, release is None,
                                    answer=release["seq"] if release else None))
    return found


# knight audit verify is given no key and no scope, so it cannot say whether an answer counts.
UNREAD = ", its signature not read here"


def after_close_line(found: AfterClose) -> str:
    """The line `knight audit verify` prints for one finding."""
    if found.what == "kind":
        count = f"{found.count} {found.kind} entr{'y' if found.count == 1 else 'ies'}"
        first = f"at entry {found.seq}" if found.count == 1 else f"the first at entry {found.seq}"
        return f"after close: {count}, {first}, {'expected' if found.expected else 'not expected'}"
    if found.what == "pause":
        said = (f"an acknowledgement at entry {found.answer} names it{UNREAD}" if not found.open
                else "not acknowledged since" + (f" for run {', '.join(found.left)}" if found.left else ""))
        return f"after close: a pause opened at entry {found.seq} ({found.kind}), {said}"
    said = f"a release at entry {found.answer} names it{UNREAD}" if not found.open else "no release follows it"
    return f"after close: a legal hold opened at entry {found.seq} ({found.kind}), {said}"


def after_close_lines(entries: list[dict[str, Any]]) -> list[str]:
    """What `knight audit verify` says of the entries after a close, one line per finding; empty when there are none."""
    return [after_close_line(found) for found in after_close_findings(entries)]


def _releases(entry: dict[str, Any], seq: Any) -> bool:
    """Whether a `legal_hold_released` entry names a span, from its hold through its newest trigger, that holds `seq`."""
    data = entry.get("data") if isinstance(entry.get("data"), dict) else {}
    hold, through = data.get("hold_entry"), data.get("through")
    if not (isinstance(hold, dict) and isinstance(through, dict)):
        return False
    low, high = hold.get("seq"), through.get("seq")
    return all(isinstance(n, int) and not isinstance(n, bool) for n in (low, high, seq)) and low <= seq <= high


def legal_hold(entries: list[dict[str, Any]], public_key: Path | None, *, verified_scope: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """The entry that set the legal hold standing on the engagement, or None: the oldest trigger no release lifted.

    `entries` must come from a verified read of the chain. The chain is the only record of a hold, so no file sets or
    lifts one. A release lifts the triggers it names, from the hold through the newest one standing when it was
    signed, so a trigger written after that sets a new hold. Without the operator's key (None, or a file that cannot
    be read) no release counts, and none counts without the passkey the scope in force asks for (`touched`).
    """
    standing = _standing(entries, public_key, verified_scope)
    return standing[0] if standing else None


def hold_under(entries: list[dict[str, Any]], key: Any) -> dict[str, Any] | None:
    """`legal_hold` with the operator's pair already in hand: `knight scope keygen --upgrade` asks it with the pair it
    is about to write, before the key files hold it, of a chain with no signer_pair entry yet. The whole chain is read
    as history, as the entry the upgrade then writes after it says, so a release the Ed25519 half signed alone counts,
    and without the passkey's answer, which the Knight that signed it never kept: asked for here, it would bar the upgrade for good.
    Once upgraded, `legal_hold` asks for it, and the hold is released once more."""
    standing = _standing_with(entries, key, history_to=len(entries))
    return standing[0] if standing else None


def wanting_pair() -> tuple[list[tuple[str, list[dict[str, Any]]]], list[tuple[str, str]]]:
    """The engagements of the Knight home whose chain takes a `signer_pair` entry from `knight scope keygen --upgrade`,
    each with its verified entries: the chain is there, not closed (by its entry or by its marker) and holds no such
    entry yet. Second, each chain that does not verify, with why: it takes no entry now, and the first statement the
    pair signs into it once it verifies again writes one that says history false, so its Ed25519 history counts for
    nothing. A file whose name is no engagement id is passed over."""
    folder = _home() / "audit"
    names = sorted(p.name.removesuffix(".jsonl") for p in folder.glob("*.jsonl")) if folder.is_dir() else []
    wanting: list[tuple[str, list[dict[str, Any]]]] = []
    broken: list[tuple[str, str]] = []
    for name in names:
        if not paths.safe_id(name) or marker_there(name):
            continue
        try:
            chain = entries(name)
        except AuditError as exc:
            broken.append((name, str(exc)))
            continue
        if closed_entry(chain) is None and not any(entry.get("kind") == SIGNER_PAIR for entry in chain):
            wanting.append((name, chain))
    return wanting, broken


def release_hold(
    engagement: str,
    operator: str,
    private_key: Path,
    public_key: Path,
    *,
    reason: str,
    verified_scope: dict[str, Any],
    passkey_signer: Callable[[bytes, list[dict[str, Any]], str], Any] | None = None,
) -> dict[str, Any]:
    """Lift the legal hold standing, signed as the scope's signer policy asks; return the `legal_hold_released` entry.

    The operator signs a statement naming the hold entry, the newest trigger standing and a reason. As for a resume,
    when the scope lists passkey approvers `passkey_signer` is asked for an assertion over the same statement, and
    `passkey.check_document` holds the pair to the scope's `approval_signers`: with approvers pinned, the key file
    alone lifts no hold unless the scope says so. Under the chain's write lock the entry is refused when the triggers
    standing changed while the statement was signed, so a release never covers a trigger its signer did not see.
    """
    from knight import passkey

    if verified_scope.get("engagement") != engagement:
        raise AuditError(f"the scope is for {verified_scope.get('engagement')!r}, not {engagement!r}")
    if not reason.strip():
        raise AuditError("a hold release needs a reason")
    chain = entries(engagement)
    standing = _standing(chain, public_key, verified_scope)
    if not standing:
        raise AuditError(f"engagement {engagement!r} is under no legal hold")
    hold, through = _named(standing[0]), _named(standing[-1])
    statement = json.dumps({"engagement": engagement, "release": "legal_hold", "hold_entry": hold, "through": through, "reason": reason, "operator": operator, "time": _now()}, sort_keys=True).encode()
    document, _ = sign_statement("release_hold", statement, private_key, public_key, chain=chain)
    listed = passkey.approvers(verified_scope)
    doc: dict[str, Any] = {"signature": document}
    try:
        if listed and passkey_signer is not None:
            doc["passkey"] = passkey_signer(statement, listed, f"release the legal hold set at audit chain entry {hold['seq']} on engagement {engagement}, as {operator}")
        signer = passkey.check_document(doc, statement, verified_scope, what="to release a legal hold")
        # The settings in force, recorded again when they changed since the last record, as at an approval spend.
        passkey.record_policy(engagement, passkey.settings(), force=signer.get("kind") == passkey.WEBAUTHN)
    except passkey.PasskeyError as exc:
        raise AuditError(str(exc)) from exc
    warning = passkey.note_counter(signer)
    if warning:
        signer["counter_warning"] = warning

    def same_hold(chain: list[dict[str, Any]]) -> str | None:
        now = _standing(chain, public_key, verified_scope)
        if not now or _named(now[0]) != hold:
            return "the legal hold this release names was released while it was signed"
        if _named(now[-1]) != through:
            return f"a new legal hold trigger landed at audit chain entry {now[-1]['seq']} while this release was signed; run knight engagement hold release again"
        return None

    data = {"operator": operator, "reason": reason, "hold_entry": hold, "through": through, "held": len(standing), "statement": statement.decode(), "signature": document, "signer": signer, **_kept(doc)}
    return append_signed(engagement, HOLD_RELEASED, data, operator, private_key, public_key, same_hold)
