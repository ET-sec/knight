"""What a knight-re instance has served, kept under a name the guest can neither read nor write.

One knight-re instance serves one engagement, and none after a call that may have changed it for good: an exploit class
call, a call that ended unstopped, or the engagement's close (decision 0020, decision 7). Knight never deletes or makes
a VM, so it marks the instance and refuses it until the operator recreates it.

knight-net's stamp (run.py `net_stamp_refusal`) is kept under the Docker daemon's id, which the guest reports about
itself, so a guest that reports a new id reads as a new VM. Here the name is the instance's generation: 64 random hex
digits `sandbox/vm/knight-re.sh create` writes on the host before the instance exists and `delete` removes. The daemon id is
kept inside the stamp as a check, and another one under the same generation is refused as a guest that changed.

Both files live in `paths.vm_state()`, the script's own folder, whatever KNIGHT_HOME names: one VM serves every Knight
home on the machine, so a stamp kept in one home would hide from another what the VM has served.

Two means refuse a spent instance, as on knight-net. The stamp is the first. A mark that could not be written leaves
the stamp clean, so the second is the engagement's audit chain (`chain_refusal`): each entry about a call on knight-re
names the generation in its `daemon` block (GENERATION_KEY), and a `call` entry whose call spent it says so, by
`unstopped` or by SPENDS_KEY. `commit_refusal` asks the chain once more at the call's commit, under the chain's write
lock, for a start knight reconcile was settling when the first check found its lease held.

The run loop writes those two keys and asks `read_generation`, `refusal`, `chain_refusal` and `bind` before a call's
claim (run.vm_refusal), `read_generation` again and `commit_refusal` in its commit's check (run.vm_commit_refusal), and
`mark_spent` at its end (run.mark_vm_spent).

Calls on knight-re run one at a time. A call on a binary holds no address slot, and two could ask more memory than the
VM has, so the commit's check asks `holders` too, under the same lock, and an open start on the same instance refuses
the call as `infra_transient`, naming the entry that holds it (`busy`).

The stamp says who used the VM, never that the VM is locked in: one started by hand with limactl runs outside the
sandbox with a way to the internet, and keeps its generation and its daemon's id. So a call also asks
`confine.re_problems`, every time and before `bind`, and one row that fails refuses it (decision 0020, point 5).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Any

from knight import audit, confine, container, daemons, failure, paths, reconcile

GENERATION = re.compile(r"[0-9a-f]{64}")
# The generation file is the 64 digits and one line feed, and nothing else.
GENERATION_BYTES = 65
STAMP_KEYS = frozenset({"generation", "daemon_id", "engagement", "spent"})
# The most bytes of a stamp Knight reads: 64 KiB (kibibytes). A stamp is under 500 bytes.
STAMP_MAX = 64 * 1024
# How both files are opened: never through a link, never waiting on a first-in, first-out pipe, never taking a terminal.
OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC
RECREATE = "recreate it with sandbox/vm/knight-re.sh delete, create, build and start"
SPENT_UNSTOPPED = "a call of engagement {engagement} may still run on it"
SPENT_EXPLOIT = "an exploit class call of engagement {engagement} ran on it"
SPENT_CLOSED = "engagement {engagement}, which it served, is closed"
SPENT_OPEN = "it ran under a host agent profile that lets the guest reach the internet or the host while it served engagement {engagement}"
# The generation in the `daemon` block of a knight-re call's `call_started` and `call` entries.
GENERATION_KEY = "generation"
# What a `call` entry says when its call spent the generation without ending unstopped, and the one word it may hold.
SPENDS_KEY, EXPLOIT = "vm_spent", "exploit"


class VmStampError(Exception):
    """A generation file or a stamp that cannot be read; its text is the call's refusal."""


def _read(path: Path, most: int) -> bytes | None:
    """The bytes of `path`, at most `most` of them, or None when there is no such file. ValueError when it is not a
    regular file of this user that no one else may read or write, when it is longer, and when others may write its
    folder, where they could take a stamp away."""
    try:
        fd = os.open(path, OPEN_FLAGS)
    except FileNotFoundError:
        return None
    try:
        found = os.fstat(fd)
        if not stat.S_ISREG(found.st_mode):
            raise ValueError("it is not a regular file")
        if found.st_uid != os.geteuid() or stat.S_IMODE(found.st_mode) & 0o077:
            raise ValueError(f"it is not owner-only and owned by user {os.geteuid()}")
        if paths.shared(path.parent):
            raise ValueError("others may write its folder")
        raw = os.read(fd, most + 1)
    finally:
        os.close(fd)
    if len(raw) > most:
        raise ValueError(f"it is over {most} bytes")
    return raw


def generation_path() -> Path:
    """Where sandbox/vm/knight-re.sh keeps the generation of the instance under the LIMA_HOME confine.py reads. Its key is the
    script's: the first 16 hex digits of the SHA-256 of the instance folder's path, with every link in LIMA_HOME
    resolved, as the script's `pwd -P` resolves it. OSError when LIMA_HOME is not there."""
    instance = confine.lima_home().resolve(strict=True) / confine.NAME
    return paths.vm_state() / f"generation.{hashlib.sha256(os.fsencode(instance)).hexdigest()[:16]}"


def read_generation() -> str:
    """The generation of the knight-re instance, read from the host alone, before any Docker command.

    Fail closed: no file, a file that cannot be read whole, or one that is not 64 hex digits and a line feed raises
    VmStampError, since without a generation nothing says what the instance has served.
    """
    where = "generation file"
    try:
        path = generation_path()
        where = f"generation file {path}"
        raw = _read(path, GENERATION_BYTES)
        if raw is not None:
            text = raw.decode("ascii")
            if len(text) != GENERATION_BYTES or text[-1] != "\n" or not GENERATION.fullmatch(text[:-1]):
                raise ValueError("it does not hold 64 hex digits and a line feed")
            return text[:-1]
    except (OSError, ValueError, RuntimeError) as exc:
        raise VmStampError(f"knight-re's {where} cannot be read, so what the VM has served is unknown: {exc}; {RECREATE}") from None
    raise VmStampError(f"knight-re has no {where}, so what the VM has served is unknown: sandbox/vm/knight-re.sh create writes one for each "
                       f"VM it makes; {RECREATE}")


def stamp_path(generation: str) -> Path:
    """Where the stamp of `generation` lives. ValueError for a generation the script does not write."""
    if not GENERATION.fullmatch(generation):
        raise ValueError("the generation is not 64 hex digits")
    return paths.vm_state() / f"served.{generation}.json"


def read_stamp(generation: str) -> dict[str, Any] | None:
    """The stamp of `generation`, or None when it has none. One that is there and cannot be read whole, is not JSON, or
    does not hold exactly a stamp's keys for this generation raises VmStampError."""
    where = "stamp"
    try:
        path = stamp_path(generation)
        where = f"stamp {path}"
        raw = _read(path, STAMP_MAX)
        if raw is None:
            return None
        doc = json.loads(raw)
        if not (isinstance(doc, dict) and set(doc) == STAMP_KEYS and doc["generation"] == generation
                and isinstance(doc["daemon_id"], str) and container.DAEMON_ID.fullmatch(doc["daemon_id"])
                and isinstance(doc["engagement"], str) and paths.safe_id(doc["engagement"])
                and (doc["spent"] is None or (isinstance(doc["spent"], str) and doc["spent"]))):
            raise ValueError(f"it does not hold {', '.join(sorted(STAMP_KEYS))} for this generation, each of its kind")
    except (OSError, ValueError, RecursionError) as exc:
        raise VmStampError(f"knight-re's {where} cannot be read, so which engagement the VM served is unknown: {exc}; {RECREATE}") from None
    return doc


def refusal(generation: str, daemon_id: str, engagement: str) -> str | None:
    """Why a call of `engagement` may not run on the instance `generation` names, whose daemon says it is `daemon_id`,
    by the stamp; or None.

    A spent generation refuses every call, one that served another engagement refuses this one, and one whose daemon
    gave another id when it was first used refuses as a guest that changed. A stamp that cannot be read refuses. A
    generation with no stamp refuses nothing: `bind` writes its first.
    """
    try:
        found = read_stamp(generation)
    except VmStampError as exc:
        return str(exc)
    if found is None:
        return None
    if found["spent"]:
        return f"knight-re is marked for recreate: {found['spent']}; {RECREATE} before its next call"
    if found["engagement"] != engagement:
        return f"knight-re served engagement {found['engagement']}; {RECREATE} before engagement {engagement}"
    if found["daemon_id"] != daemon_id:
        return (f"knight-re's daemon says it is {daemon_id}, and it said {found['daemon_id']} when this VM was first used, so the "
                f"guest changed under Knight; {RECREATE} before its next call")
    return None


def _stamp_bytes(generation: str, daemon_id: str, engagement: str, spent: str | None) -> bytes:
    if not container.DAEMON_ID.fullmatch(daemon_id):
        raise ValueError("the daemon id is not one Docker gives")
    if not paths.safe_id(engagement):
        raise ValueError("the engagement id is not one Knight takes")
    return json.dumps({"generation": generation, "daemon_id": daemon_id, "engagement": engagement, "spent": spent}, sort_keys=True).encode("utf-8")


def bind(generation: str, daemon_id: str, engagement: str) -> tuple[str, str] | None:
    """Bind the instance `generation` names to `engagement` when it has no stamp yet, and give None, or why the call is
    refused with its class.

    The stamp is created new and never overwritten (paths.write_private), so of two engagements racing to a fresh
    instance one binds it and the other is refused, policy, by the stamp it then reads. A stamp that cannot be written
    refuses as Knight's own state, infra_fatal: no call runs on an instance nothing records it on.
    """
    try:
        path = stamp_path(generation)
        data = _stamp_bytes(generation, daemon_id, engagement, None)
        paths.private_dir(path.parent)
        paths.write_private(path, data)
    except FileExistsError:
        stamped = refusal(generation, daemon_id, engagement)
        return (stamped, failure.POLICY) if stamped else None
    except (OSError, ValueError) as exc:
        return f"knight-re's stamp cannot be written, so the VM cannot be bound to engagement {engagement}: {exc}; {RECREATE}", failure.INFRA_FATAL
    return None


def mark_spent(generation: str, daemon_id: str, engagement: str, why: str) -> str | None:
    """Mark the instance `generation` names spent for `why`, so every later call on it is refused until it is recreated,
    and give None, or why the mark could not be written.

    The stamp keeps the engagement and the daemon id it names and the first reason it was spent for. One that cannot be
    read is replaced by a spent stamp of `engagement`, which refuses at least as much.
    """
    try:
        found = read_stamp(generation)
    except VmStampError:
        found = None
    if found is not None:
        if found["spent"]:
            return None
        daemon_id, engagement = found["daemon_id"], found["engagement"]
    try:
        path = stamp_path(generation)
        data = _stamp_bytes(generation, daemon_id, engagement, why)
        paths.private_dir(path.parent)
        paths.replace_private(path, data)
    except (OSError, ValueError) as exc:
        return f"knight-re could not be marked for recreate: {exc}; {RECREATE} before its next call"
    return None


def mark_open(generation: str) -> str | None:
    """Mark the instance `generation` names spent when its stamp binds it to an engagement already: it ran where the guest
    could reach the internet or the host, so what it serves after a restart cannot be trusted. An instance no stamp binds
    has served nothing, and its build runs under the build profile by design, so it is left as it is, and so is one whose
    stamp cannot be read, which `refusal` refuses already. None, or why the mark could not be written."""
    try:
        found = read_stamp(generation)
    except VmStampError:
        return None
    if found is None or found["spent"]:
        return None
    return mark_spent(generation, found["daemon_id"], found["engagement"], SPENT_OPEN.format(engagement=found["engagement"]))


def _on_knight_re(daemon: Any) -> bool:
    """Whether an entry's `daemon` block names knight-re's daemon, by its socket or its name (daemons.role)."""
    if not (isinstance(daemon, dict) and isinstance(daemon.get("name"), str) and isinstance(daemon.get("host"), str)):
        return False
    try:
        return daemons.role(daemons.Daemon(daemon["name"], daemon["host"])) == daemons.KNIGHT_RE
    except (daemons.DaemonError, ValueError):
        # A host Knight could not reach a daemon by: only its name can say it was knight-re's.
        return bool(daemon["name"] == daemons.KNIGHT_RE)


def _spent_by(data: dict[str, Any]) -> tuple[str, str] | None:
    """What a `call` entry says that spends its generation, as (what the entry records, the mark's template), or None.
    A SPENDS_KEY that holds any other word than EXPLOIT is one this Knight does not know, so it spends too."""
    if data.get("unstopped") is True:
        return "a call on it whose container may still stand", SPENT_UNSTOPPED
    if SPENDS_KEY in data:
        known = data[SPENDS_KEY] == EXPLOIT
        return ("an exploit class call on it", SPENT_EXPLOIT) if known else ("a call that spent it", SPENT_UNSTOPPED)
    return None


def _unanswered(chain: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    """The data of each call start in `chain` on knight-re whose outcome no `call` entry gives, by the start's seq. The
    entry knight reconcile writes for an abandoned call answers nothing: it says only that the outcome is unknown."""
    starts: dict[int, dict[str, Any]] = {}
    for entry in chain:
        data, seq = entry.get("data"), entry.get("seq")
        if not isinstance(data, dict):
            continue
        if entry.get("kind") == audit.CALL_STARTED and type(seq) is int and _on_knight_re(data.get("daemon")):
            starts[seq] = data
        elif entry.get("kind") == "call" and data.get("status") != reconcile.ABANDONED and type(data.get("start_entry")) is int:
            starts.pop(data["start_entry"], None)
    return starts


def _refused(generation: str, engagement: str, seq: object, said: str, daemon: dict[str, Any], mark: str) -> tuple[str, str, str | None] | None:
    """Why entry `seq`, which records `said` about a call on `daemon`, refuses a call on the instance `generation` names,
    as chain_refusal gives it; None when it names another generation."""
    found = daemon.get(GENERATION_KEY)
    if not isinstance(found, str):
        return (f"knight-re takes no call of engagement {engagement}: audit chain entry {seq} records {said}, and it names "
                f"no generation, so Knight cannot tell whether it was this VM"), failure.POLICY, None
    if found != generation:
        return None
    return (f"knight-re takes no further call: audit chain entry {seq} records {said}; {RECREATE} before its next call",
            failure.POLICY, mark.format(engagement=engagement))


def _entry_refusal(chain: list[dict[str, Any]], generation: str, engagement: str) -> tuple[str, str, str | None] | None:
    """The refusal of the first `call` entry of `chain` that spent the instance `generation` names, or None."""
    for entry in chain:
        data = entry.get("data")
        if entry.get("kind") != "call" or not isinstance(data, dict) or not _on_knight_re(data.get("daemon")):
            continue
        spent = _spent_by(data)
        if spent is not None and (no := _refused(generation, engagement, entry.get("seq"), spent[0], data["daemon"], spent[1])) is not None:
            return no
    return None


def _start_refusal(starts: dict[int, dict[str, Any]], generation: str, engagement: str) -> tuple[str, str, str | None] | None:
    """The refusal of the first of `starts`, starts on knight-re whose outcome was never written, or None."""
    said = "the start of a call on it whose outcome was never written, so its container may still stand"
    for seq, data in sorted(starts.items()):
        if (no := _refused(generation, engagement, seq, said, data["daemon"], SPENT_UNSTOPPED)) is not None:
            return no
    return None


def commit_refusal(chain: list[dict[str, Any]], generation: str, engagement: str) -> tuple[str, str] | None:
    """chain_refusal's check once more, on the chain a call's commit verified under the chain's write lock, with the
    refusal's class; or None. It writes nothing.

    While knight reconcile settles an open start it holds that start's lease, so the check before the claim takes the
    start for a live call's and lets this call through; reconcile then abandons it. Here a spending `call` entry refuses
    as there, and so does a start that an abandoned `call` entry names and no other outcome does: its process is gone,
    so no lease is asked. A start that no entry names at all is left to the check before the claim, since only the lease
    tells it from a call still running.
    """
    refused = _entry_refusal(chain, generation, engagement)
    if refused is None:
        abandoned = {entry["data"].get("start_entry") for entry in chain if entry.get("kind") == "call" and isinstance(entry.get("data"), dict)
                     and entry["data"].get("status") == reconcile.ABANDONED and type(entry["data"].get("start_entry")) is int}
        refused = _start_refusal({seq: data for seq, data in _unanswered(chain).items() if seq in abandoned}, generation, engagement)
    return refused[:2] if refused is not None else None


def chain_refusal(generation: str, engagement: str, lease_held: Callable[[str, object], bool]) -> tuple[str, str, str | None] | None:
    """Why a call of `engagement` may not run on the instance `generation` names, by the engagement's verified audit
    chain, with the refusal's class and, when an entry names this generation, the mark its stamp should carry; or None.
    It writes nothing; the caller tries the mark again.

    A `call` entry that spent the generation refuses, and so does a start no outcome answers, whose call died with its
    container maybe still standing, unless a live process holds that call's lease (`lease_held`, given the engagement
    and the call id). An entry on knight-re that names no generation cannot be told from one about this instance, so it
    refuses too, with no mark to try. A chain that cannot be read and verified refuses in its own class.
    """
    def unread(exc: Exception) -> tuple[str, str, None]:
        return (f"the audit chain of engagement {engagement} cannot be read and verified, so whether a call may still run on "
                f"knight-re cannot be checked, and no call runs on it: {exc}"), failure.of_error(exc, failure.POLICY), None

    try:
        chain = audit.entries(engagement)
    except (audit.AuditError, UnicodeDecodeError) as exc:
        return unread(exc)
    spent = _entry_refusal(chain, generation, engagement)
    if spent is not None:
        return spent
    free = {seq for seq, data in _unanswered(chain).items() if not lease_held(engagement, data.get("call_id"))}
    if not free:
        return None
    # A call that ended between the read and the lease probe wrote its outcome before it dropped its lease, so the chain
    # is read once more: for an outcome that spent the VM, then for the starts whose lease was found free.
    try:
        again = audit.entries(engagement)
    except (audit.AuditError, UnicodeDecodeError) as exc:
        return unread(exc)
    left = {seq: data for seq, data in _unanswered(again).items() if seq in free}
    return _entry_refusal(again, generation, engagement) or _start_refusal(left, generation, engagement)


def holders(chain: list[dict[str, Any]], generation: str) -> list[int]:
    """The chain entries of the open starts (audit.open_starts) on the knight-re instance `generation` names, oldest first.

    Calls on knight-re run one at a time: the VM has 5 GiB, one Ghidra call may ask for
    most of it, and a call on a binary has no address, so no address slot holds two apart (commit.holders). A start holds
    the VM as one holds an address: until the call's outcome names it, knight reconcile abandons it once the kill is
    confirmed, or a halt reaches the VM's daemon. A start on another generation, a VM since made again, holds nothing;
    one on knight-re that names no generation holds every one, since it cannot be told from one on this VM.
    """
    held: list[int] = []
    for entry in audit.open_starts(chain):
        data = entry.get("data")
        if not isinstance(data, dict) or not _on_knight_re(data.get("daemon")):
            continue
        found = data["daemon"].get(GENERATION_KEY)
        if not isinstance(found, str) or found == generation:
            held.append(entry["seq"])
    return held


def busy(held_by: list[int]) -> str:
    """Why a call on knight-re is refused while `held_by`, the open starts on the same instance (`holders`), are open."""
    if len(held_by) == 1:
        calls, frees = f"the call at audit chain entry {held_by[0]} holds", "that call's outcome says its containers are gone"
    else:
        calls = "the calls at audit chain entries " + ", ".join(str(seq) for seq in held_by[:-1]) + f" and {held_by[-1]} hold"
        frees = "those calls' outcomes say their containers are gone"
    return (f"{calls} knight-re, and calls on knight-re run one at a time, since two could ask more memory than the VM has;"
            f" this call may start once {frees}, or knight reconcile or knight halt releases it")
