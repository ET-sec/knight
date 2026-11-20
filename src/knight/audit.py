"""The audit chain and the runtime halt.

Audit chain. Every proposal outcome, approval spend, halt and resume is one
line in `$KNIGHT_HOME/audit/<engagement>.jsonl`. Each entry carries the hash
of the entry before it and its own hash over everything else in it, so an
edited, deleted, reordered or inserted line breaks every hash after it.
`verify` checks a chain without trusting the code that wrote it. Nothing yet
anchors the newest hash outside this machine (LIMITATIONS.md).

Every append verifies before it writes: one given a `check` verifies the
whole chain, and one without verifies its tail (`_tail`: the last line ends
in a newline, and its seq, its digest and its link to the line before hold).
A chain whose tail does not verify takes no new entry but a halt's, which is
written on top of a last line that parses and not at all on a torn one. The
recovery is a new engagement id (LIMITATIONS.md), except for a torn last line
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
print what it names, refusing nothing.

Runtime halt. `$KNIGHT_HOME/halt/<engagement>.json` is the kill switch. It
needs no signature, because the person stopping a test in a hurry may not
hold the key. It is written to a temp file, flushed, renamed, and then its
folder is flushed, so after a power loss it is there whole or not at all.
While it is there in any form the harness hands the gate a halted scope, and
`halt` also kills every running container labelled with the engagement.
Resuming needs the operator's key, and a passkey when the scope's
`approval_signers` ask for one, as for an approval (decision 0013). The
`resume` entry names the halt entry it lifts and who signed, and lands before
the halt file is removed, on a chain that verifies.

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
`slot_release`. The halt reads the chain only once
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

import base64
import fcntl
import hashlib
import json
import os
import stat
import threading
import time
from collections.abc import Callable, Collection
from datetime import UTC, datetime
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from knight import failure, paths
from knight.anchor import AnchorError

GENESIS = "0" * 64
# How long each daemon's thread waits after a halt's first pass on it before its second.
SECOND_SWEEP_SECONDS = 1.0
# The longest one daemon's sweep, both passes, may hold a halt: past it the daemon's row reads as not reached and the halt goes on.
SWEEP_SECONDS = 60.0
CALL_STARTED, HALT_INCOMPLETE = "call_started", "halt_incomplete"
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
    """Line `n` of a chain, counted from 1, parsed as an entry, or AuditError in verified_entries' words."""
    if not line.strip():
        raise AuditError(f"line {n} is blank")
    try:
        entry = json.loads(line)
    except (ValueError, RecursionError) as exc:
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

    A torn last line, or one that names no whole seq and hash, still raises `why`, and the halt records nothing (LIMITATIONS.md).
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


def append(
    engagement: str,
    kind: str,
    data: dict[str, Any],
    check: Callable[[list[dict[str, Any]]], str | None] | None = None,
    *,
    follow_broken_tail: bool = False,
) -> dict[str, Any]:
    """Add one entry under an exclusive lock, so two writers cannot fork the chain.

    `check`, when given, reads the verified chain under the same lock and
    returns why the entry must not be written, or None. Nothing can land
    between that check and the write, which is what makes a claim atomic.
    The check may fill in `data` from what it read; the entry is built after it.
    Without a check the chain's tail is verified (`_tail`). Either way a chain
    that does not verify refuses the entry with AuditError, so no entry is
    chained onto an edit, a missing line or a line cut short.
    `follow_broken_tail` is for the halt alone: it writes on top of a last line
    that parses as an entry but does not verify, so the halt is recorded where
    it can be, and still refuses a torn last line (LIMITATIONS.md). It also
    finds the chain as the kill switch does, in the pinned state folder whatever
    the environment names (paths.py `home`, strict=False).
    """
    path = chain_path(engagement, strict=not follow_broken_tail)
    paths.private_dir(path.parent)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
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
                verified = verified_entries(text)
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
            entry = _entry(engagement, kind, data, prev, seq)
            # The first entry flushes the folder too, so a new chain keeps its name after a power loss.
            _write_entry(fh.fileno(), (json.dumps(entry, sort_keys=True) + "\n").encode("utf-8"), length, path.parent if length == 0 else None)
        finally:
            _let_go(sidecar)
    return entry


def _entry(engagement: str, kind: str, data: dict[str, Any], prev: str, seq: int) -> dict[str, Any]:
    # "sync" sits in the hashed body, so the hash vouches that the entry was written with a full flush.
    entry = {"seq": seq, "time": _now(), "engagement": engagement, "kind": kind, "prev": prev, "data": data, "sync": "full"}
    entry["hash"] = _digest(entry)
    return entry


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


def verified_entries(text: str) -> list[dict[str, Any]]:
    """Parse and check a chain read once, so the entries used are the entries checked."""
    prev = GENESIS
    entries: list[dict[str, Any]] = []
    for n, line in enumerate(text.splitlines()):
        if not line.strip():
            raise AuditError(f"line {n + 1} is blank")
        try:
            entry = json.loads(line)
        except (ValueError, RecursionError) as exc:
            raise AuditError(f"line {n + 1} is not JSON") from exc
        if not isinstance(entry, dict):
            raise AuditError(f"line {n + 1} is not an entry")
        if type(entry.get("seq")) is not int or entry["seq"] != n:
            raise AuditError(f"line {n + 1} has seq {entry.get('seq')}, expected {n}")
        if entry.get("prev") != prev:
            raise AuditError(f"entry {n} does not follow entry {n - 1}")
        if entry.get("hash") != _digest(entry):
            raise AuditError(f"entry {n} was changed after it was written")
        prev = entry["hash"]
        entries.append(entry)
    return entries


def read_text(engagement: str, errors: str = "strict", strict: bool = True) -> str | None:
    """The chain's text, read under a shared lock so a write in progress is never seen half done. None if there is no chain.

    `errors` is how bytes that are not UTF-8 are decoded; a halt reads with "replace", so such a byte breaks the
    chain's verification instead of the halt. A sweep reads with strict=False, so it finds the chain as the halt does.
    """
    try:
        fd = os.open(chain_path(engagement, strict), os.O_RDONLY)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "r", encoding="utf-8", errors=errors) as fh:
        # The halt's read (strict=False) names no holder, so it never reads a sidecar.
        _wait_chain(fh.fileno(), fcntl.LOCK_SH, engagement, named=strict)
        return fh.read()


def entries(engagement: str) -> list[dict[str, Any]]:
    """The chain's entries, verified, read once under a shared lock; empty when no chain exists. Raises AuditError at the first break."""
    text = read_text(engagement)
    return [] if text is None else verified_entries(text)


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


def halt_look(engagement: str) -> tuple[bool, str | None]:
    """Whether the halt file (`halt_path`) is there, and why when no look gave the answer, by the rule of `_there`."""
    return _there(halt_path(engagement))


def marker_there(engagement: str) -> bool:
    """Whether the closed marker is there: the first value of `marker_look`."""
    return marker_look(engagement)[0]


def halt_there(engagement: str) -> bool:
    """Whether the halt file is there: the first value of `halt_look`."""
    return halt_look(engagement)[0]


def halted(engagement: str) -> bool:
    return halt_there(engagement) or marker_there(engagement)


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
            pass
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


def apply_halt(verified_scope: dict[str, Any]) -> dict[str, Any]:
    """The scope the gate sees: halted if the signed value says so, or if the halt file or the closed marker is there
    in any form (`halted`, by lstat: a link to nowhere and a name that cannot be looked at count as there)."""
    engagement = verified_scope.get("engagement")
    if isinstance(engagement, str) and halted(engagement):
        return {**verified_scope, "halted": True}
    return verified_scope


def reached_by(halt: dict[str, Any], daemon: Any) -> bool:
    """Whether a `halt` entry's sweep reached the daemon some work was recorded on: a daemon that answered with the work's id.

    A halt or a piece of work an older Knight wrote names no daemons, and such a halt kills by label alone, so it
    counts as reaching everything, as every halt did then.
    """
    rows = halt.get("daemons")
    if not isinstance(rows, list) or not isinstance(daemon, dict):
        return True
    return any(isinstance(r, dict) and r.get("reached") is True and isinstance(r.get("id"), str) and r["id"] == daemon.get("id") for r in rows)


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
    (reconcile.py). A halt that reached the daemon id the start recorded closes it, and so does a `halt_incomplete`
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
        return verified_entries(text), None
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


def _recorded(entries: list[dict[str, Any]]) -> tuple[list[tuple[int, dict[str, Any]]], str | None]:
    """open_work, or nothing and why it could not be read: whatever a chain holds, the sweep of the known daemons goes on."""
    try:
        return open_work(entries), None
    except Exception as exc:  # noqa: BLE001 - a kill switch sweeps the daemons it knows and says what it could not read
        return [], f"{type(exc).__name__}: {exc}"


def sweep(
    engagement: str, lane: str | None = None, entries: list[dict[str, Any]] | None = None, *, guards: bool = True, twice: bool = False, swept: Collection[str] = (),
) -> list[dict[str, Any]]:
    """Kill this engagement's containers, or one lane's, on every daemon that may run them; one row per daemon. Never raises.

    The daemons are the lanes daemon, knight-re and knight-net each when its socket is there, and every daemon an open claim or an open
    call start in `entries` (read from the chain when not given) records, matched by socket. A recorded socket that
    is not an absolute `unix://` path is never dialled, so a line planted in the chain cannot make a halt reach out.
    Each daemon gets a thread: asked who it is, its guards told to drop all traffic when `guards` is set, then its
    containers killed. A row says whether it answered all of that (`reached`), the id it reported, what it dropped
    and killed, and the first error, and, only when there are some, the ids it listed that Knight could not confirm
    stopped (`unconfirmed`). With `twice` (a halt), each thread waits SECOND_SWEEP_SECONDS after its first pass and
    runs a second, with no guard drop, and its row merges both (`_merge`), so a daemon that stalls delays no other
    daemon's second pass. A daemon that did not say who it is within its time limit (daemons.DaemonTimeout) is slow
    or stalled: its first pass still tries every step, its second is skipped, and its row says so
    (`second_sweep_skipped`). A daemon whose thread has not finished after SWEEP_SECONDS is left to it and reported
    as not reached, with what its first pass did when that finished, so one stalled daemon never holds the halt.
    Sockets in `swept` are not swept again.
    """
    from knight import container, daemons

    if entries is None:
        entries = _sweep_entries(engagement)[0]
    rows: list[dict[str, Any]] = []
    targets: dict[str, daemons.Daemon] = {}
    try:
        lanes = daemons.lanes()
        targets[lanes.host] = lanes
    except (daemons.DaemonError, OSError) as exc:
        # The lanes daemon cannot be named (no docker command line, a knight.toml Knight cannot read): said, not hidden.
        rows.append({"name": "lanes", "host": None, "reached": False, "id": None, "guards_dropped": [], "killed": [], "error": str(exc)})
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
    for _, recorded in work:
        host, name = recorded["host"], recorded["name"]
        if host.startswith("unix:///") and name and host not in targets:
            targets[host] = daemons.Daemon(name, host)
    for host in swept:
        targets.pop(host, None)

    def one(daemon: daemons.Daemon, guards: bool) -> tuple[dict[str, Any], bool]:
        # One pass on one daemon: its row, and whether it did not say who it is within its time limit.
        row: dict[str, Any] = {"name": daemon.name, "host": daemon.host, "reached": False, "id": None, "guards_dropped": [], "killed": [], "error": None}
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
            # left there would start after the kill. Each one removed counts with the killed.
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

    # Daemon threads, joined against one deadline: a daemon that stalls keeps its thread, never the halt or the exit.
    threads = [(host, daemon, threading.Thread(target=both, args=(host, daemon), daemon=True)) for host, daemon in targets.items()]
    for _, _, thread in threads:
        thread.start()
    deadline = time.monotonic() + SWEEP_SECONDS
    for host, daemon, thread in threads:
        thread.join(max(0.0, deadline - time.monotonic()))
        late = {
            "name": daemon.name, "host": daemon.host, "reached": False, "id": None, "guards_dropped": [], "killed": [],
            "error": f"the Docker daemon {daemon.name} at {daemon.host} did not finish its sweep in {SWEEP_SECONDS:g} seconds",
        }
        found = done.get(host)
        if found is None:
            # A first pass that finished still counts for what it dropped and killed; the second did not finish.
            found = _merge([first[host]], [late])[0] if host in first else late
        rows.append(found)
    return rows


def answered(row: dict[str, Any]) -> bool:
    """Whether a sweep row's daemon answered every docker ps, drop and kill, whether or not it said who it is."""
    return row["reached"] is True or row.get("answered") is True


def _merge(first: list[dict[str, Any]], second: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per daemon over both sweeps: what each dropped and killed, reached only if it answered every time.

    An id the first sweep killed that the second lists again was not killed: docker kill said it was, and the
    daemon a second later says otherwise. It moves to `unconfirmed`, with what the second sweep could not confirm,
    and what the first could not unless the second listed and killed in full: a second sweep that only failed to
    say who its daemon is still listed every container that runs there. A daemon either sweep listed and killed
    in full is `answered`: what it listed then is known to have stopped.
    """
    merged = {(r["host"], r["name"]): dict(r) for r in first}
    for r in second:
        key = (r["host"], r["name"])
        if key not in merged:
            merged[key] = dict(r)
            continue
        row = merged[key]
        again = [cid for cid in r["killed"] if cid in row["killed"]]
        left = set(r.get("unconfirmed", [])) | set(again) | (set() if answered(r) else set(row.get("unconfirmed", [])))
        either = answered(row) or answered(r)
        row["guards_dropped"] = row["guards_dropped"] + r["guards_dropped"]
        row["killed"] = [cid for cid in row["killed"] if cid not in again] + [cid for cid in r["killed"] if cid not in again]
        row["reached"] = row["reached"] and r["reached"] and not again
        row["id"] = row["id"] or r["id"]
        row["error"] = row["error"] or r["error"] or (f"the Docker daemon {r['name']} at {r['host']} listed {', '.join(again)} again a second after docker kill said they were killed" if again else None)
        row.pop("answered", None)
        if either and not row["reached"]:
            row["answered"] = True
        row.pop("unconfirmed", None)
        if left:
            row["unconfirmed"] = sorted(left)
    return list(merged.values())


def _gaps(entries: list[dict[str, Any]], rows: list[dict[str, Any]], broken: str | None) -> dict[str, Any] | None:
    """What a halt could not confirm stopped, as a `halt_incomplete` body without its halt entry; None when it confirmed everything."""
    reached = {r["id"] for r in rows if r["reached"] and r["id"]}
    at = {r["host"]: r for r in rows if r["host"]}
    groups: dict[tuple[Any, Any], dict[str, Any]] = {}
    work, unread = _recorded(entries)
    for seq, recorded in work:
        if recorded.get("id") in reached:
            continue
        group = groups.setdefault((recorded.get("id"), recorded.get("host")), {
            "name": recorded.get("name"), "host": recorded.get("host"), "recorded_id": recorded.get("id"), "reported_id": None, "why": "", "entries": [],
        })
        group["entries"].append(seq)
    lines = []
    for g in groups.values():
        row = at.get(g["host"])
        if row is None:
            g["why"] = f"the Docker daemon {g['name']} at {g['host']} was not swept: Knight dials only absolute unix:// sockets"
        elif row["id"] is not None and row["id"] != g["recorded_id"]:
            g["reported_id"] = row["id"]
            g["why"] = f"the Docker daemon {g['name']} at {g['host']} now reports id {row['id']}, not {g['recorded_id']}, the daemon this work ran on; that daemon cannot be reached"
        else:
            g["why"] = row["error"] or f"the Docker daemon {g['name']} at {g['host']} did not answer"
        lines.append(g["why"])
    for r in rows:
        if r.get("second_sweep_skipped"):
            lines.append(f"the Docker daemon {r['name']} at {r['host']} did not say who it is in time, so its second sweep was skipped and what started there after its first sweep was never looked for")
        if r.get("unconfirmed"):
            # Listed running and not confirmed killed, whether or not the chain holds work there: it may still run.
            lines.append(f"the Docker daemon {r['name']} at {r['host']} still listed {', '.join(r['unconfirmed'])} after the halt's kill, so they may still run: {r['error']}")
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
    """The ids a lane stop or a revoked proof killed, and `errors`: why each daemon whose kill was not confirmed was not."""

    errors: list[str]

    def __init__(self, ids: list[str], errors: list[str]) -> None:
        super().__init__(ids)
        self.errors = errors


def stop_containers(engagement: str, lane: str | None = None) -> Killed:
    """Kill every running container labelled with this engagement, or with this engagement and lane, on every daemon a sweep reaches. Returns their ids.

    Used by a lane stop and by a proof that stopped holding; it never raises. A daemon it cannot reach kills nothing,
    and the result's `errors` say so, so the chain entry that records the stop never reads as one with nothing to kill.
    A daemon that listed and killed but did not say who it is answered (`answered`): its kills count and it is not
    named, since a lane stop matches no recorded work to a daemon's id.
    """
    rows = sweep(engagement, lane, guards=False)
    return Killed([cid for row in rows for cid in row["killed"]], [row["error"] or f"the Docker daemon {row['name']} at {row['host']} was not reached" for row in rows if not answered(row)])


def halt(engagement: str, reason: str, by: str) -> dict[str, Any]:
    """Write the halt file first, so no new call starts, then sweep every daemon that may run the engagement's work.

    Returns the halt document with what was dropped and killed, a row per daemon, `incomplete`: the reasons the
    halt could not confirm everything stopped, empty when it could, and `halt_file`: whether the halt file was
    written. A halt file that cannot be written (a full disk) never stops the sweep; the halt is then incomplete,
    since nothing refuses new calls.
    """
    # The pinned state folder whatever the environment names, and the named one when the anchor cannot be trusted:
    # the halt never waits on the anchor (paths.py `home`, strict=False).
    path = halt_path(engagement, strict=False)
    doc = {"engagement": engagement, "halted": True, "reason": reason, "by": by, "time": _now()}
    unwritten = None
    try:
        paths.private_dir(path.parent)
        # Flushed as a temp file, renamed, then its folder flushed: a power loss leaves the old state or the whole file.
        paths.replace_private(path, json.dumps(doc).encode("utf-8"))
    except OSError as exc:
        unwritten = f"the halt file could not be written ({exc}); new calls are not refused"
    # Read only now: a call that writes its start after this finds the halt file before its tool starts.
    entries, broken = _sweep_entries(engagement)
    # Guards drop every packet first, then the containers die, on each daemon. A call the gate allowed just before
    # the halt file landed may start its container a moment later, so each daemon's thread sweeps it a second time,
    # SECOND_SWEEP_SECONDS after its first pass, whatever the other daemons are doing.
    rows = sweep(engagement, entries=entries, twice=True)
    # Such a call may also have written its start on a daemon no earlier read named: the chain as it stands now
    # names it, and that daemon is swept too.
    entries, broken_again = _sweep_entries(engagement)
    rows = _merge(rows, sweep(engagement, entries=entries, guards=False, swept={r["host"] for r in rows if r["host"]}))
    dropped = [cid for row in rows for cid in row["guards_dropped"]]
    killed = [cid for row in rows for cid in row["killed"]]
    gaps = _gaps(entries, rows, broken or broken_again)
    if unwritten is not None:
        # Said first and recorded with the rest: the chain must not read as a halt that refuses new calls.
        if gaps is None:
            gaps = {"reason": f"halt is incomplete: {unwritten}", "why": [unwritten], "daemons": [], "none_reached": False, "chain_verified": (broken or broken_again) is None}
        else:
            gaps = {**gaps, "reason": f"{unwritten}; {gaps['reason']}", "why": [unwritten, *gaps["why"]]}
    why: list[str] = gaps.pop("why") if gaps is not None else []
    try:
        # The only writer that goes on past a tail that does not verify: on a last line that parses, never on a torn one.
        entry = append(engagement, "halt", {**doc, "guards_dropped": dropped, "containers_killed": killed, "daemons": rows}, follow_broken_tail=True)
        if gaps is not None:
            append(engagement, HALT_INCOMPLETE, {"halt_entry": entry["seq"], **gaps}, follow_broken_tail=True)
    except Exception as exc:  # noqa: BLE001 - the kill is done and the halt file stands; a chain Knight cannot write to is said, never a traceback
        said = str(exc) if isinstance(exc, AuditError) else f"{type(exc).__name__}: {exc}"
        why.append(f"the halt could not be recorded in the audit chain: {said}" + ("; the halt file stands" if unwritten is None else ""))
    return {**doc, "guards_dropped": dropped, "containers_killed": killed, "daemons": rows, "incomplete": why, "halt_file": unwritten is None}


def _unlifted(chain: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The newest `halt` entry no `resume` answered, as its seq and hash, or None."""
    named = None
    for e in chain:
        if e.get("kind") == "halt":
            named = {"seq": e["seq"], "hash": e["hash"]}
        elif e.get("kind") == "resume":
            named = None
    return named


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
    `resume` entry with its signer (never the assertion, only its digest), checked under the chain's write lock
    against a halt that landed meanwhile. Only then is the halt file removed, so a resume the chain cannot take leaves
    the engagement halted. A chain that does not verify refuses the resume; the recovery is a new engagement id
    (LIMITATIONS.md), or `knight audit repair` first when only the last line is torn.
    """
    from knight import passkey
    from knight.scope import _private_key, _public_key

    if not halted(engagement):
        raise AuditError(f"engagement {engagement!r} is not halted")
    if verified_scope.get("engagement") != engagement:
        raise AuditError(f"the scope is for {verified_scope.get('engagement')!r}, not {engagement!r}")
    try:
        chain = entries(engagement)
    except AuditError as exc:
        raise AuditError(f"the audit chain of {engagement!r} does not verify ({exc}); a halt is lifted only on a chain that verifies, so the recovery is a new engagement id, or knight audit repair first when only the last line is torn") from exc
    shut = closed_entry(chain)
    if shut is not None or marker_there(engagement):
        raise AuditError(closed_refusal(engagement, shut) if shut else f"engagement {engagement} is closed ({closed_path(engagement)}); reopening it needs a new engagement id")
    halt_file = _halt_bytes(engagement)
    lifts = _unlifted(chain)
    statement = json.dumps({"engagement": engagement, "resume": True, "operator": operator, "halt_entry": lifts, "time": _now()}, sort_keys=True).encode()
    signature = _private_key(private_key).sign(statement)
    try:
        _public_key(public_key).verify(signature, statement)
    except AnchorError:
        raise  # the anchor pins another key: say so, not that the two halves differ
    except Exception as exc:  # noqa: BLE001 - any failure means the key does not match
        raise AuditError("the private key does not match the operator's public key") from exc
    listed = passkey.approvers(verified_scope)
    doc: dict[str, Any] = {"signature": base64.b64encode(signature).decode("ascii")}
    where = f"the halt at audit chain entry {lifts['seq']}" if lifts else "a halt its audit chain does not record"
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
        now = _unlifted(chain)
        if now != lifts:
            if now is None:
                return "the halt this resume names was lifted while it was signed"
            return f"a newer halt, audit chain entry {now['seq']}, landed while this resume was signed; run knight resume again to lift it"
        try:
            same = _halt_bytes(engagement) == halt_file
        except AuditError as exc:
            return str(exc)
        # A halt writes its file before its chain entry, so a new file is a newer halt the chain does not show yet.
        return None if same else "a newer halt landed while this resume was signed: the halt file changed; run knight resume again to lift it"

    entry = append(engagement, "resume", {"operator": operator, "halt_entry": lifts, "statement": statement.decode(), "signature": signature.hex(), "signer": signer}, same_halt)
    halt_path(engagement).unlink(missing_ok=True)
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


def _acknowledges(entry: dict[str, Any], engagement: str, run_id: str, pause: dict[str, Any], key: Any) -> bool:
    # Counted only when the operator's key signed a statement naming this engagement, this run id and this pause entry.
    data = entry.get("data") if isinstance(entry.get("data"), dict) else {}
    try:
        statement = data["statement"]
        key.verify(bytes.fromhex(data["signature"]), statement.encode())
        said = json.loads(statement)
    except Exception:  # noqa: BLE001 - an acknowledgement that does not verify lifts nothing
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
    )


def paused(entries: list[dict[str, Any]], run_id: str, public_key: Path | None) -> dict[str, Any] | None:
    """The newest pause entry naming `run_id` that no acknowledgement signed with the operator's key answers, or None.

    `entries` must come from a verified read of the chain. An acknowledgement answers only the pause entry it names, so
    a pause written after it needs one of its own. Without the operator's key (None, or a file that cannot be read)
    no acknowledgement counts.
    """
    newest = None
    for entry in entries:
        if entry.get("kind") in PAUSES and run_id in _paused_ids(entry):
            newest = entry
    if newest is None or public_key is None:
        return newest
    from knight.scope import _public_key

    try:
        key = _public_key(public_key)
    except Exception:  # noqa: BLE001 - without the operator's key, or with one the anchor does not pin, no acknowledgement can count
        return newest
    engagement = newest.get("engagement", "")
    for entry in entries:
        if entry["seq"] > newest["seq"] and entry.get("kind") == ACKNOWLEDGED and _acknowledges(entry, engagement, run_id, newest, key):
            return None
    return newest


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
    scope says so. The settings in force and the passkey's counter are recorded, then the entry with its signer (never
    the assertion, only its digest), checked under the chain's write lock against a pause that landed meanwhile.
    """
    from knight import passkey
    from knight.scope import _private_key, _public_key

    if verified_scope.get("engagement") != engagement:
        raise AuditError(f"the scope is for {verified_scope.get('engagement')!r}, not {engagement!r}")
    pause = paused(entries(engagement), run_id, public_key)
    if pause is None:
        raise AuditError(f"run {run_id} is not paused")
    named = {"seq": pause["seq"], "hash": pause["hash"]}
    statement = json.dumps({"engagement": engagement, "run_id": run_id, "acknowledge": "pause", "pause_entry": named, "operator": operator, "time": _now()}, sort_keys=True).encode()
    signature = _private_key(private_key).sign(statement)
    try:
        _public_key(public_key).verify(signature, statement)
    except AnchorError:
        raise  # the anchor pins another key: say so, not that the two halves differ
    except Exception as exc:  # noqa: BLE001 - any failure means the key does not match
        raise AuditError("the private key does not match the operator's public key") from exc
    listed = passkey.approvers(verified_scope)
    doc: dict[str, Any] = {"signature": base64.b64encode(signature).decode("ascii")}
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
        newer = paused(chain, run_id, public_key)
        if newer is not None and newer["seq"] != pause["seq"]:
            return f"run {run_id} was paused again at audit chain entry {newer['seq']} while this acknowledgement was signed; acknowledge that one"
        return None

    return append(engagement, ACKNOWLEDGED, {"run_id": run_id, "operator": operator, "pause_entry": named, "statement": statement.decode(), "signature": signature.hex(), "signer": signer}, same_pause)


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
        before = verified_entries(data[:cut].decode("utf-8"))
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
    """The chain's bytes, read under a shared lock; None if there is no chain."""
    try:
        fd = os.open(chain_path(engagement), os.O_RDONLY)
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
    from knight.scope import _private_key, _public_key

    if verified_scope.get("engagement") != engagement:
        raise AuditError(f"the scope is for {verified_scope.get('engagement')!r}, not {engagement!r}")
    data = _chain_bytes(engagement)
    if data is None:
        raise AuditError(f"no audit chain for {engagement!r}")
    _, head, fragment = _torn_tail(engagement, data)
    length, sha256 = len(fragment), hashlib.sha256(fragment).hexdigest()
    statement = json.dumps({"engagement": engagement, "repair": "torn_tail", "operator": operator, "head": head, "fragment": {"length": length, "sha256": sha256}, "time": _now()}, sort_keys=True).encode()
    signature = _private_key(private_key).sign(statement)
    try:
        _public_key(public_key).verify(signature, statement)
    except AnchorError:
        raise  # the anchor pins another key: say so, not that the two halves differ
    except Exception as exc:  # noqa: BLE001 - any failure means the key does not match
        raise AuditError("the private key does not match the operator's public key") from exc
    listed = passkey.approvers(verified_scope)
    doc: dict[str, Any] = {"signature": base64.b64encode(signature).decode("ascii")}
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
        fd = os.open(chain_path(engagement), os.O_RDWR | os.O_APPEND)
    except FileNotFoundError:
        raise AuditError(f"the audit chain of {engagement!r} was removed while this repair was signed") from None
    with os.fdopen(fd, "r+b", buffering=0) as fh:
        _wait_chain(fh.fileno(), fcntl.LOCK_EX, engagement)
        sidecar = _hold(engagement, "repair")
        try:
            cut, now_head, now_fragment = _torn_tail(engagement, fh.read())
            if now_head != head:
                raise AuditError(f"the audit chain of {engagement!r} changed while this repair was signed: the torn tail now follows entry {now_head['seq']}, not entry {head['seq']}; run knight audit repair again")
            if len(now_fragment) != length or hashlib.sha256(now_fragment).hexdigest() != sha256:
                raise AuditError(f"the torn tail changed while this repair was signed: it is now {len(now_fragment)} bytes, not the {length} the statement names; run knight audit repair again")
            os.ftruncate(fh.fileno(), cut)
            paths.flush(fh.fileno())
            entry = _entry(
                engagement,
                REPAIRED,
                {"operator": operator, "head": head, "length": length, "sha256": sha256, "statement": statement.decode(), "signature": signature.hex(), "signer": signer},
                head["hash"],
                head["seq"] + 1,
            )
            _write_entry(fh.fileno(), (json.dumps(entry, sort_keys=True) + "\n").encode("utf-8"), cut, None)
        finally:
            _let_go(sidecar)
    passkey.record_policy(engagement, passkey.settings(), force=signer.get("kind") == passkey.WEBAUTHN)
    return entry


# --- the legal hold ------------------------------------------------------

# Entries that set a legal hold whatever they carry: an injection pause, a lane stopped at a decoy, a revoked owner's
# proof and a revoked run credential (map 2.1, question 9). A refused call or lookup of class target_caused sets one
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


def _release_through(entry: dict[str, Any], standing: list[dict[str, Any]], key: Any) -> int | None:
    """How many of `standing`, oldest first, a `legal_hold_released` entry lifts: none unless the operator's key signed it.

    It counts only when its statement names this engagement, the oldest trigger still standing and a trigger after it
    that still stands, and its own fields say the same; it then lifts the triggers from the first through that one.
    """
    data: dict[str, Any] = entry["data"] if isinstance(entry.get("data"), dict) else {}
    try:
        statement = data["statement"]
        key.verify(bytes.fromhex(data["signature"]), statement.encode())
        said = json.loads(statement)
    except Exception:  # noqa: BLE001 - a release that does not verify lifts nothing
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


def _standing(entries: list[dict[str, Any]], public_key: Path | None) -> list[dict[str, Any]]:
    """Every hold trigger no signed release has lifted, oldest first."""
    from knight.scope import _public_key

    key = None
    if public_key is not None:
        try:
            key = _public_key(public_key)
        except Exception:  # noqa: BLE001 - without the operator's key no release can count
            key = None
    standing: list[dict[str, Any]] = []
    for entry in entries:
        if _holds(entry):
            standing.append(entry)
        elif entry.get("kind") == HOLD_RELEASED and key is not None:
            lifted = _release_through(entry, standing, key)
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


def after_close_line(found: AfterClose) -> str:
    """The line `knight audit verify` prints for one finding."""
    if found.what == "kind":
        count = f"{found.count} {found.kind} entr{'y' if found.count == 1 else 'ies'}"
        first = f"at entry {found.seq}" if found.count == 1 else f"the first at entry {found.seq}"
        return f"after close: {count}, {first}, {'expected' if found.expected else 'not expected'}"
    if found.what == "pause":
        said = (f"acknowledged at entry {found.answer}" if not found.open
                else "not acknowledged since" + (f" for run {', '.join(found.left)}" if found.left else ""))
        return f"after close: a pause opened at entry {found.seq} ({found.kind}), {said}"
    said = f"released at entry {found.answer}" if not found.open else "no release follows it"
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


def legal_hold(entries: list[dict[str, Any]], public_key: Path | None) -> dict[str, Any] | None:
    """The entry that set the legal hold standing on the engagement, or None: the oldest trigger no release lifted.

    `entries` must come from a verified read of the chain. The chain is the only record of a hold, so no file sets or
    lifts one. A release lifts the triggers it names, from the hold through the newest one standing when it was
    signed, so a trigger written after that sets a new hold. Without the operator's key (None, or a file that cannot
    be read) no release counts.
    """
    standing = _standing(entries, public_key)
    return standing[0] if standing else None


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
    from knight.scope import _private_key, _public_key

    if verified_scope.get("engagement") != engagement:
        raise AuditError(f"the scope is for {verified_scope.get('engagement')!r}, not {engagement!r}")
    if not reason.strip():
        raise AuditError("a hold release needs a reason")
    standing = _standing(entries(engagement), public_key)
    if not standing:
        raise AuditError(f"engagement {engagement!r} is under no legal hold")
    hold, through = _named(standing[0]), _named(standing[-1])
    statement = json.dumps({"engagement": engagement, "release": "legal_hold", "hold_entry": hold, "through": through, "reason": reason, "operator": operator, "time": _now()}, sort_keys=True).encode()
    signature = _private_key(private_key).sign(statement)
    try:
        _public_key(public_key).verify(signature, statement)
    except Exception as exc:  # noqa: BLE001 - any failure means the key does not match
        raise AuditError("the private key does not match the operator's public key") from exc
    listed = passkey.approvers(verified_scope)
    doc: dict[str, Any] = {"signature": base64.b64encode(signature).decode("ascii")}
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
        now = _standing(chain, public_key)
        if not now or _named(now[0]) != hold:
            return "the legal hold this release names was released while it was signed"
        if _named(now[-1]) != through:
            return f"a new legal hold trigger landed at audit chain entry {now[-1]['seq']} while this release was signed; run knight engagement hold release again"
        return None

    data = {"operator": operator, "reason": reason, "hold_entry": hold, "through": through, "held": len(standing), "statement": statement.decode(), "signature": signature.hex(), "signer": signer}
    return append(engagement, HOLD_RELEASED, data, same_hold)
