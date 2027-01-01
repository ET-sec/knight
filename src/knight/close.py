"""knight engagement close: shred a halted engagement's evidence for good, and keep its audit chain.

Close is one way. It is refused unless the engagement is halted (its halt file an ordinary file, `_not_halted`), its verified chain holds no open call start and no
open claim, no call start that a halt closed is left with no outcome while it names a call id (knight reconcile
writes that outcome), no process holds the lease of one of its calls (reconcile.lease), no canary plant that started is left with no
finished remove unless the operator's signed statement keeps it (`keeps_planted`, `--keep-planted`), no legal hold stands (audit.legal_hold), its records were sealed (`knight evidence migrate`), and its key
is kept under a custody kind that can destroy it. The operator's signer pair signs a statement naming the chain head, with a
passkey beside the key file when the scope's `approval_signers` ask for one, as for a resume.

Under the chain's lock, where those checks are made again and the head the statement names must still be the
chain's head, `engagement_closed` is appended: a fact, so every plan
made before it is stale. It records the head, the purge rows, and the shred status: `complete`, or `partial` with
the span an `evidence_migrated` entry names, since plaintext written then may survive in copies (map 2.1, question
14). Just ahead of it, in the same write, `notebook_closed` records how many notebook slots close removed once those
checks held (records.remove_notes), 0 included; a slot that cannot be removed refuses the close with nothing written.
The slots go before that write, so the chain never names a notebook closed while a note of it is left; the cost is
that a chain write that fails after the removal leaves the engagement open with its notebook gone, and the next close
writes `notebook_closed` with slots 0. A note's bytes stay inside the sealed stdout evidence of the call that wrote it, like every prompt, until the store row
removes it. Then the `closed/<engagement>` marker is written (audit.closed_path), and the rows of PURGES run in order. A
close cut short after its entry is finished by running it again, which signs nothing and skips the checks a closed
engagement can no longer pass. The chain is kept, so what was tested stays named after the shred.

The plaintext layout row deletes what a migration's sweep may have left (records.py, its last section): the
engagement's OSINT folder whole, keys included, and the shared output and run records only its chain still needs. A
shared file another chain needs is kept and named as a step by hand; `knight evidence migrate` on the closed
engagement deletes it later (migrate.py).

The queue rows row takes the engagement's queued and finished rows out of knightd's queue.db, and the sealed call
documents with them (knightd.purge_closed_engagement): a running knightd is asked on its control socket, so it stays
the one writer of its queue, and with none running close writes queue.db under the daemon lock. A row a running
knightd's worker holds, leased or started, stays and is named as a step by hand; one a dead knightd left goes with the
rest, and with no knightd running every row goes. A knightd that does not answer fails this row alone, and close run
again finishes it.

A writer that took the engagement's writer card before close wrote its marker can still be sealing while close runs.
Every writer seals through records._sealing, which never makes the engagement's own folder and reads the marker again
after its write, so it either finds the folder gone and is refused, or takes back the file it made; the store row's
walk counts an entry such a writer took back as removed (_vanished), and walks again while a late file kept the
folder from going (WALKS), so the row says purged only once the folder is gone (X-seal-after-close).

What close cannot reach is said, never claimed: UNREACHED, the rendered reports, which are the operator's deliverable
and stay where they are, and the plans an older Knight wrote, which hold the graph a plan read in plaintext
(a plan sealed since lies in the engagement's folder, which the store row removes whole).
"""
from __future__ import annotations

import errno
import json
import os
import shutil
import stat
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from knight import audit, daemons, decision, keystore, paths, reconcile, records, vmstamp

# The custody kinds a key can be kept under, by the name its `evidence_key` entry records.
CUSTODIES: dict[str, type[keystore.Custody]] = {keystore.FileCustody.kind: keystore.FileCustody,
                                               keystore.PassphraseCustody.kind: keystore.PassphraseCustody}

# Copies of the engagement's data that close cannot delete, said on every close.
UNREACHED = (
    "Time Machine backups made before the store was excluded from them",
    "local snapshots of the disk (tmutil listlocalsnapshots /)",
    "agent client transcripts that quoted tool output, findings or loot",
    "anything exported by hand: reports sent on, copies, screenshots",
    "the engagement's event log, events/engagements/<engagement>/ in the Knight home, which close leaves in place "
    "and Time Machine is not kept out of",
)


def _custody_kind(entries: list[dict[str, Any]]) -> str | None:
    """The custody kind the chain's `evidence_key` entry names, or None when the engagement never had a key."""
    for entry in entries:
        data = entry.get("data")
        if entry.get("kind") == keystore.KEY and isinstance(data, dict):
            return str(data.get("custody"))
    return None


# How many times a removal walks a folder that a late seal made not empty again (X-seal-after-close).
WALKS = 3


def _vanished(function: Any, path: str, exc: Any) -> None:
    """shutil.rmtree's error hook: an entry gone before the walk reached it counts as removed, any other error stands.

    A late seal takes back its own file while close walks the folder (records._sealing), so an entry the walk listed can
    be gone when it gets there. Python 3.14 skips such an entry and 3.12 raises; this hook makes both skip it."""
    error = exc if isinstance(exc, BaseException) else exc[1]
    if isinstance(error, FileNotFoundError):
        return
    raise error


def _remove_tree(folder: Path) -> None:
    """Delete a folder and everything in it, links never followed, then flush the folder above it.

    An entry that vanished during the walk counts as removed (_vanished). A folder found not empty when the walk ends, a
    late seal's file having landed in it, is walked again, up to WALKS walks; past that the error stands, so the row is
    reported as not purged and never as purged with a file still there."""
    if folder.is_symlink():
        folder.unlink()
    else:
        for walk in range(WALKS):
            if not folder.exists():
                break
            try:
                if sys.version_info >= (3, 12):
                    shutil.rmtree(folder, onexc=_vanished)
                else:
                    shutil.rmtree(folder, onerror=_vanished)
                break
            except OSError as exc:
                if exc.errno != errno.ENOTEMPTY or walk == WALKS - 1:
                    raise
    if folder.parent.is_dir():
        paths.fsync_dir(folder.parent)


def _wrapped_root(engagement: str) -> str | None:
    entries = audit.entries(engagement)
    kind = _custody_kind(entries) or keystore.FileCustody.kind
    CUSTODIES.get(kind, keystore.FileCustody)().destroy(engagement)
    return _not_excluded(entries)


def _not_excluded(entries: list[dict[str, Any]]) -> str | None:
    """The backups step the `evidence_key` entry calls for: the paths tmutil would not exclude when the key was made."""
    for entry in entries:
        data = entry.get("data")
        if entry.get("kind") == keystore.KEY and isinstance(data, dict) and data.get("not_excluded"):
            missed = [str(why) for why in data["not_excluded"]]
            return (f"Time Machine was not kept out of {'; nor out of '.join(missed)}; a backup made since the key was "
                    "made holds the wrapped root and what unwraps it, and close cannot reach it: delete those backups by hand")
    return None


def _writer_card(engagement: str) -> str | None:
    path = records.keys_dir(engagement) / keystore.CARD
    path.unlink(missing_ok=True)
    if path.parent.is_dir():
        paths.fsync_dir(path.parent)
    return None


def _store(engagement: str) -> str | None:
    _remove_tree(records.engagement_dir(engagement))
    return None


def _queue_rows(engagement: str) -> str | None:
    """Purge the engagement's rows in queue.db, with the sealed call documents they hold, through knightd's one entry
    point for close (knightd.purge_closed_engagement): a running knightd is asked on its control socket, and with none
    running the rows go under the daemon lock. Imported here, so no other command loads knightd. A row the running
    knightd leased or started stays and is named in the step returned; a knightd that cannot be reached raises
    KnightdError."""
    from knight import knightd

    return knightd.purge_closed_engagement(engagement)


def _loot(engagement: str) -> str | None:
    _remove_tree(records.loot_dir(engagement))
    _remove_tree(records.plaintext_loot(engagement))
    return None


def _plaintext(engagement: str) -> list[str]:
    """Delete the engagement's plaintext layout: its OSINT folder whole, and the output and run records its chain names
    that no other chain still needs. Each file kept is a step by hand, naming the chain that needs it."""
    shared = [item for item in records.plaintext_named(engagement, audit.entries(engagement))
              if item.kind in (records.EVIDENCE, records.RUN)]
    held = _still_named(engagement, shared)
    steps = []
    for item in shared:
        if not (item.path.is_file() or item.path.is_symlink()):
            continue
        if item.path in held:
            steps.append(f"{item.path} is still named by {'; and by '.join(held[item.path])}")
            continue
        records.plaintext_remove(item.path)
    _remove_tree(records.plaintext_osint(engagement))
    return steps


def _still_named(engagement: str, items: list[records.Plaintext]) -> dict[Path, list[str]]:
    """The other chains that still need each of `items` in plaintext, by path, each with what makes it let go.

    A closed chain needs none of its plaintext, and a migrated one only what it holds no sealed copy of. A chain that
    does not verify is read as text: it needs a file whose name appears anywhere in it.
    """
    wanted = {item.path: item for item in items}
    held: dict[Path, list[str]] = {}
    folder = audit.chain_path(engagement).parent
    for chain in sorted(folder.glob("*.jsonl")) if folder.is_dir() else []:
        name = chain.name.removesuffix(".jsonl")
        if name == engagement or not paths.safe_id(name):
            continue
        try:
            entries = audit.entries(name)
            theirs = records.plaintext_named(name, entries)
        except (audit.AuditError, records.RecordError):
            try:
                text: bytes | None = chain.read_bytes()
            except OSError:
                text = None
            for path, item in wanted.items():
                if text is None or item.name.encode() in text:
                    held.setdefault(path, []).append(f"{name}, whose audit chain does not verify; once it does, run: "
                                                     f"{records.migrate_command(name)}")
            continue
        if audit.closed_entry(entries) is not None:
            continue
        card = None
        if any(entry.get("kind") == records.MIGRATED for entry in entries):
            try:
                card = keystore.writer_card(name)
            except keystore.KeystoreError:
                card = None
        for item in theirs:
            if item.path not in wanted:
                continue
            if card is not None and records.sealed_twin(name, card.name_key, item).exists():
                continue
            held.setdefault(item.path, []).append(f"{name}; run: {records.migrate_command(name)}")
    return held


def _knight_re(engagement: str) -> str | list[str] | None:
    """Mark the knight-re VM spent when its stamp says it served this engagement (vmstamp.py), so no later call runs on
    it, and name the recreate step either way. With no generation or no stamp that says so, whether the engagement ran
    work there is the operator's to know, so the step stays conditional."""
    left = "close does not recreate it, and what the work left there survives until it is"
    try:
        generation = vmstamp.read_generation()
        found = vmstamp.read_stamp(generation)
    except vmstamp.VmStampError:
        found = None
    if found is None or found["engagement"] != engagement:
        return f"if {engagement} ran work on knight-re, recreate the knight-re VM by hand: {left}"
    unmarked = vmstamp.mark_spent(generation, found["daemon_id"], engagement, vmstamp.SPENT_CLOSED.format(engagement=engagement))
    return [f"knight-re served {engagement} and takes no further call; {vmstamp.RECREATE}: {left}", *([unmarked] if unmarked else [])]


# What close deletes, in order: the wrapped root first, so nothing on this disk opens what is sealed even when a later
# row is cut short. Each row takes the engagement and returns the steps left to do by hand, or None. Running a row again
# is harmless. The queue rows row takes the engagement's rows out of knightd's queue.db, with their sealed call
# documents, through a running knightd or under its lock; one that does not answer fails that row alone, and close run
# again finishes it. knightd's other files (the pause flag, the lane flag, the scheduler journal, run/knightd.log) stay.
PURGES: tuple[tuple[str, Callable[[str], str | list[str] | None]], ...] = (
    ("wrapped root", _wrapped_root),
    ("writer card", _writer_card),
    ("sealed store", _store),
    ("queue rows", _queue_rows),
    ("loot store", _loot),
    ("plaintext layout", _plaintext),
    ("knight-re", _knight_re),
)


@dataclass
class Outcome:
    """What one close did: its `engagement_closed` entry, the rows done and failed, and what is left to do by hand."""

    entry: dict[str, Any]
    again: bool = False
    purged: list[str] = field(default_factory=list)
    failed: list[tuple[str, str]] = field(default_factory=list)
    manual: list[str] = field(default_factory=list)
    reports: Path | None = None
    plans: Path | None = None


def _head(entries: list[dict[str, Any]]) -> dict[str, Any] | None:
    return {"seq": entries[-1]["seq"], "hash": entries[-1]["hash"]} if entries else None


def _shred(entries: list[dict[str, Any]]) -> dict[str, Any]:
    for entry in entries:
        data = entry.get("data")
        if entry.get("kind") == records.MIGRATED and isinstance(data, dict) and data.get("plaintext_from") is not None:
            return {"status": "partial", "plaintext_from": data.get("plaintext_from"), "plaintext_to": data.get("plaintext_to")}
    return {"status": "complete"}


def _live_call(engagement: str) -> str | None:
    """The id of a call whose lease a live process holds (reconcile.lease), or None.

    A halt that reached the daemon closes a call's start in the chain while the process that runs the call may still
    be on its way to writing the call's record and entry; its lease is held until it returns.
    """
    folder = records.home() / "leases" / engagement
    for path in sorted(folder.iterdir()) if folder.is_dir() else []:
        if not daemons.CALL_ID.fullmatch(path.name):
            continue
        with reconcile.try_lease(engagement, path.name) as free:
            if not free:
                return path.name
    return None


def _closed_with_no_outcome(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The starts with no outcome (audit.no_outcome_starts) that audit.open_starts no longer returns, since a halt
    closed them, and that knight reconcile can settle (reconcile._settle_closed): each names a call
    id, so its lease can tell that its process has ended. A start written before calls had an id is left out: no
    reconcile can give it an outcome, and the halt reached it."""
    opened = {w["seq"] for w in audit.open_starts(entries)}
    return [s for s in audit.no_outcome_starts(entries) if s["seq"] not in opened and isinstance(s.get("data"), dict)
            and isinstance(s["data"].get("call_id"), str) and daemons.CALL_ID.fullmatch(s["data"]["call_id"])]


def _unread(path: Path) -> str | None:
    """None once the ordinary file at `path` opens without following a link and reads to its end, else why not.

    Opened as resume opens the halt file (audit._halt_bytes): never followed, never waited on, so a link, a pipe or a
    folder swapped in after close's lstat is refused too."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
    except OSError as exc:
        return exc.strerror or type(exc).__name__
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return "it is no longer an ordinary file"
        while os.read(fd, 65536):
            pass
    except OSError as exc:
        return exc.strerror or type(exc).__name__
    finally:
        os.close(fd)
    return None


def _not_halted(engagement: str) -> str | None:
    """Why close does not count the engagement as halted, or None when its halt file is an ordinary file.

    Close is the one reader that goes on when the engagement is halted, so it never takes audit.halted's answer: that
    counts a link to nowhere, a folder, a name that cannot be looked at and the closed marker alone as halted, so that
    every other reader refuses. Close counts only the file knight halt writes by rename before its sweep, looked at by
    lstat and never followed, and only once it can read it (`_unread`), as resume must to lift it; anything else at that
    name, a link to a real file and a file it may not read included, is refused in fixed words."""
    path = audit.halt_path(engagement)
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError:
        if audit.halt_there(engagement):
            return (f"the halt file of engagement {engagement} lies aside: a knight resume ended before it was done, so close does not "
                    f"count it as a halt; run: knight halt {engagement}, then close it once nothing runs")
        return f"engagement {engagement} is not halted; run: knight halt {engagement}, then close it once nothing runs"
    except OSError as exc:
        return (f"the halt file of engagement {engagement} ({path}) cannot be looked at ({exc.strerror}), so close does "
                f"not count it as a halt; put its folder right by hand, run: knight halt {engagement}, then close it once "
                "nothing runs")
    if stat.S_ISREG(mode):
        why = _unread(path)
        if why is None:
            return None
        return (f"the halt file of engagement {engagement} ({path}) cannot be read ({why}), so close does not count it "
                f"as a halt; run: knight halt {engagement}, which writes the file again by rename, then close it once "
                "nothing runs")
    if stat.S_ISDIR(mode):
        return (f"the halt file of engagement {engagement} ({path}) is a folder, so close does not count it as a halt; "
                f"remove the folder and what it holds by hand, run: knight halt {engagement}, then close it once "
                "nothing runs")
    return (f"the halt file of engagement {engagement} ({path}) is a link or another file knight halt never writes, so "
            f"close does not count it as a halt; run: knight halt {engagement}, which writes the file again by rename, "
            "then close it once nothing runs")


def _plant_refusal(engagement: str, entries: list[dict[str, Any]], keep: Iterable[str]) -> str | None:
    """Why a canary plant stops the close, or None: a kept call id that names no plant left planted, or a plant that
    started and no remove finished (report.plants, section 9's reading of the chain) that the operator does not keep."""
    # Imported here, as the queue rows row imports knightd, so only a close loads the reporter.
    from knight import report

    found = {p.call_id: p for p in report.plants(entries)}
    for named in keep:
        plant = found.get(named)
        if plant is None:
            return (f"the kept list names {named!r}, which is not a canary plant that started in engagement {engagement}; "
                    "a plant is kept by its plant call's id")
        if plant.removed is not None:
            return (f"the kept list names canary plant {named}, which the remove at audit chain entry {plant.removed['seq']} "
                    "removed; only a plant not removed can be kept")
    for plant in found.values():
        if plant.removed is None and plant.call_id not in keep:
            return (f"canary plant {plant.call_id}, started at audit chain entry {plant.start['seq']} (endpoint {plant.endpoint}, "
                    f"document {plant.document}, {plant.word}), is {report.NOT_REMOVED}; remove it before the halt, or after a "
                    f"resume (knight resume {engagement}), with its canary-plant remove, then halt and close; or sign that it "
                    f"stays with --keep-planted {plant.call_id}")
    return None


def _refusal(engagement: str, entries: list[dict[str, Any]], public_key: Path, verified_scope: dict[str, Any], keep: Iterable[str] = ()) -> str | None:
    """Why the engagement may not be closed now, or None. `entries` must come from a verified read; `keep` holds the
    plant call ids the operator's statement keeps planted."""
    halt = _not_halted(engagement)
    if halt:
        return halt
    if records.unmigrated(entries, engagement):
        return records.migrate_refusal(engagement)
    starts = audit.open_starts(entries)
    if starts:
        return (f"the call started at audit chain entry {starts[0]['seq']} is still open; run knight reconcile {engagement}, "
                "or halt again to reach its daemon, then close")
    live = _live_call(engagement)
    if live is not None:
        return (f"call {live} of engagement {engagement} still runs in a live process, which holds its lease; wait for it "
                f"to return, or, once that process has ended, run knight reconcile {engagement}, then close")
    claims = decision.open_claims(entries)
    if claims:
        return (f"the claim at audit chain entry {claims[0]['seq']} is still open; run knight reconcile {engagement}, or "
                "halt again to reach its daemon, then close")
    planted = _plant_refusal(engagement, entries, tuple(keep))
    if planted is not None:
        return planted
    # After the plant check, so a plant a halt closed is still refused in the words that say how to remove it.
    unsettled = _closed_with_no_outcome(entries)
    if unsettled:
        return (f"the call started at audit chain entry {unsettled[0]['seq']} has no outcome, though a halt closed its start; "
                f"run knight reconcile {engagement}, which writes its abandoned outcome, then close")
    hold = audit.legal_hold(entries, public_key, verified_scope=verified_scope)
    if hold is not None:
        return (f"a legal hold stands on engagement {engagement}, set at audit chain entry {hold.get('seq')} "
                f"({hold.get('kind')}); close is refused until knight engagement hold release lifts it")
    kind = _custody_kind(entries)
    if kind is not None and (kind not in CUSTODIES or not CUSTODIES[kind].can_destroy):
        return f"the evidence key of {engagement} is kept under {kind!r} custody, which cannot destroy it, so close cannot shred it"
    return None


def _mark(engagement: str) -> None:
    path = audit.closed_path(engagement)
    paths.private_dir(path.parent)
    paths.replace_private(path, json.dumps({"engagement": engagement, "closed": True}).encode("utf-8"))


def _purge(engagement: str, out: Outcome) -> Outcome:
    # Imported here as the queue rows row imports knightd, so only a close loads it.
    from knight.knightd import KnightdError

    for name, purge in PURGES:
        try:
            step = purge(engagement)
        except (OSError, audit.AuditError, keystore.KeystoreError, records.RecordError, KnightdError) as exc:
            out.failed.append((name, str(exc)))
            continue
        out.purged.append(name)
        if isinstance(step, list):
            out.manual += step
        elif step:
            out.manual.append(step)
    # Nothing this process unwrapped or was handed for the engagement outlives its key.
    records.forget()
    reports = records.report_dir(engagement)
    out.reports = reports if reports.exists() else None
    # Plans an older Knight wrote hold the graph a plan read, in plaintext: named as kept, never claimed shredded. A plan
    # sealed since lies in the engagement's folder, which _store removes whole.
    plans = records.plaintext_plans(engagement)
    out.plans = plans if plans.exists() else None
    return out


def close(
    engagement: str,
    operator: str,
    private_key: Path,
    public_key: Path,
    *,
    verified_scope: dict[str, Any],
    passkey_signer: Callable[[bytes, list[dict[str, Any]], str], Any] | None = None,
    keep_planted: Iterable[str] = (),
) -> Outcome:
    """Close the engagement as the module says; return what was done. Refused with AuditError, before any change.

    `keep_planted` names, by their plant call ids, the canary plants the operator signs as left on the target; the
    statement lists them as `keeps_planted`, and a statement that keeps none holds no such key.

    On an engagement already closed it signs nothing, writes the marker again and runs every purge row again.
    """
    from knight import passkey

    if not isinstance(engagement, str) or not paths.safe_id(engagement):
        raise audit.AuditError(f"engagement id {engagement!r} cannot name a folder")
    if verified_scope.get("engagement") != engagement:
        raise audit.AuditError(f"the scope is for {verified_scope.get('engagement')!r}, not {engagement!r}")
    try:
        chain = audit.entries(engagement)
    except audit.LockTimeout:
        raise
    except audit.AuditError as exc:
        raise audit.AuditError(f"the audit chain of {engagement!r} does not verify ({exc}); close needs a chain that "
                               "verifies, so the recovery is knight audit repair when only the last line is torn") from exc
    done = audit.closed_entry(chain)
    if done is not None:
        _mark(engagement)
        return _purge(engagement, Outcome(done, again=True))
    kept = sorted({str(k) for k in keep_planted})
    why = _refusal(engagement, chain, public_key, verified_scope, kept)
    if why:
        raise audit.AuditError(why)
    seen = _head(chain)
    time = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    statement = json.dumps({"engagement": engagement, "close": True, "operator": operator, "head": seen, "time": time,
                            **({"keeps_planted": kept} if kept else {})}, sort_keys=True).encode()
    # The pair's format 2 document, both halves checked against the public pair before a passkey is asked.
    document, _ = audit.sign_statement("close", statement, private_key, public_key, chain=chain)
    listed = passkey.approvers(verified_scope)
    doc: dict[str, Any] = {"signature": document}
    try:
        if listed and passkey_signer is not None:
            doc["passkey"] = passkey_signer(statement, listed, f"close engagement {engagement} and shred its evidence, as {operator}")
        signer = passkey.check_document(doc, statement, verified_scope, what="to close an engagement")
        # The settings in force, recorded again when they changed since the last record, as at an approval spend.
        passkey.record_policy(engagement, passkey.settings(), force=signer.get("kind") == passkey.WEBAUTHN)
    except passkey.PasskeyError as exc:
        raise audit.AuditError(str(exc)) from exc
    warning = passkey.note_counter(signer)
    if warning:
        signer["counter_warning"] = warning
    data: dict[str, Any] = {"operator": operator, "head": seen, "shred": _shred(chain), "custody": _custody_kind(chain),
                            "purges": [name for name, _purge_row in PURGES], "unreached": list(UNREACHED),
                            "statement": statement.decode(), "signature": document, "signer": signer}

    lead: list[tuple[str, dict[str, Any]]] = []

    def still(locked: list[dict[str, Any]]) -> str | None:
        # Under the chain's write lock: what was checked before the signature holds still, or nothing is written.
        shut = audit.closed_entry(locked)
        if shut is not None:
            return f"engagement {engagement} was closed at audit chain entry {shut.get('seq')} while this close was signed"
        refused = _refusal(engagement, locked, public_key, verified_scope, kept)
        if refused:
            return refused
        # The signed statement names the head read before signing; an entry that landed since, even one that refuses
        # nothing, leaves that head stale, so the close is signed again over the head that stands.
        head = _head(locked)
        if head != seen:
            return (f"the audit chain of {engagement} moved while this close was signed: its head is now entry "
                    f"{head['seq'] if head else None}, and the statement names entry {seen['seq'] if seen else None}; "
                    "run the close again")
        data["shred"] = _shred(locked)
        # The close is decided. Every notebook slot goes now, while the card and the root it is sealed under still stand,
        # and `notebook_closed` says how many went, chained just ahead of the entry in the same write. A slot that cannot
        # be removed refuses the close as the checks above do, with nothing written.
        try:
            slots = records.remove_notes(engagement)
        except records.RecordError as exc:
            return f"{exc}; close wrote nothing: put that folder right by hand, then run the close again"
        lead.append((audit.NOTEBOOK_CLOSED, {"slots": slots}))
        return None

    # The chain's signer_pair entry goes ahead of the close when the chain holds none, after `still` holds, and the
    # notebook_closed entry `still` puts in `lead` goes after it, just ahead of the close.
    entry = audit.append_signed(engagement, audit.CLOSED, data, operator, private_key, public_key, check=still, lead=lead)
    _mark(engagement)
    return _purge(engagement, Outcome(entry))
