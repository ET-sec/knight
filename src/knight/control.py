"""knightd's control socket and the pause flags: what holds an engagement, and what lets it go.

A pause is a flag file, `$KNIGHT_HOME/pause/<engagement>.json` (`pause_path`), so it holds whether knightd runs or not.
The engagement id is checked as a chain's is (`paths.safe_id` and `audit.chain_path`'s case rule), and against the
flags already there, so two ids that differ only by case never share one flag on a volume that ignores case. A flag
is written whole through `paths.replace_private` (`write_pause`), owner-only, holding `{"reason", "client", "pid",
"time", "nonce"}`: a reason code, the kind of client that asked, its process id, when, and 32 random hexadecimal
digits that name this pause alone. The client is a token's kind, or `knightd` for the pause a restart writes
(knightd.py).

knightd holds an engagement in memory (`Holds`) while a flag names it. `Control.poll`, which knightd runs at start and
every `knightd.POLL_SECONDS` after, reads the pause folder: each flag holds its engagement, and each flag's pause is
recorded once, by its nonce, as one `sched` `{"op": "pause", "client", "reason", "nonce"}` entry through the commit
service. A nonce this knightd already handled, or one the engagement's chain already holds, is not recorded again, so
a flag written with knightd down is recorded when knightd next starts, and only then. A pause whose entry could not
be written, its chain not verifying or the commit service failing, is tried again at the next poll. A flag that
cannot be read still holds its engagement; it is recorded by nobody, and continue clears it as any other. A flag taken
away by hand lets nothing go: only continue releases a hold.

`run/control.sock` is served by `Control`, on its own threads (`knightd-control`), with its own connection slots, so a
client the intake is still reading never delays it. A request is read as the intake reads one (intake.py): the peer
first, then the frame, then the token, the verb and presence (`Tokens.check`). Then:

- `status`, for every kind of client: knightd's pid, its epoch and the engagements it holds, each with its reason.
- `pause`, for the operator: keep the readable flag already there or write one, hold the engagement, answer, and only
  then hand the entry to the commit service, so the answer never waits on the chain, the commit service or the
  intake. When the flag cannot be written, the engagement is still held, in memory only, the pause is refused
  `flag_unwritten`, and a line in run/knightd.log names the hold, since knight status reads only the flags.
- The lanes a decoy stopped (`LaneHolds`): the pump holds a lane when a batch reaches a decoy in it, before the
  sweep and the `lane_stopped` entry, in memory and in `$KNIGHT_HOME/lanestop/<engagement>.json` (`lane_path`),
  `{"lanes": {lane: why}}`, written as a pause flag is. A knightd reads an engagement's held lanes from that flag and
  from its chain, each `lane_stopped` entry with no operator continue after it that names its lane (`chain_lanes`),
  at start for every engagement with unfinished rows or a lane flag, and before any batch of it runs. Only continue
  reopens them. `knight status` names each held lane with reason `decoy_stop`.
- `continue`, for the operator present at the terminal: refused while the engagement is halted (a halt is lifted by
  `knight resume` alone) or while its chain does not verify (`knight audit repair` mends it). An engagement whose
  restart could not settle what the last knightd left (`chain_broken`, `reconcile_failed`, knightd.py) has that
  restart run again first, and the continue is refused with its reason while it still fails. When the chain's
  newest `sched` crash entry (a restart that settled calls the dead knightd had taken, knightd.py) has no later
  signed continue that answers it (`unanswered_crash`), the terminal is not enough: the continue is refused
  `passkey_required`, the answer naming the entry (`crash_entry`, `{"seq", "hash"}`) and this knightd's `epoch`.
  A signed continue answers a crash only when the statement and the signer pair's document its entry keeps verify
  as a continue with the operator's public pair and name that crash's engagement, seq and hash; the pair is read
  from the request's `pub` only once the request's `scope` verifies read only with it and names the engagement
  (`operator_scope`, as the signed path holds them), each an absolute path as text, which a continue of either
  presence may carry, and without both no continue answers a crash. An entry written before the entry kept them
  answers none. A continue with presence `signed` then carries `statement`, `signature`, an optional `passkey`
  assertion and the absolute `scope` and `pub`. The scope verifies read only and names the engagement, the statement
  is `continue_statement`'s canonical JSON naming that entry, this epoch and the scope's operator, the signature is
  the signer pair's format 2 document signed as a continue and checks, both halves, with the public pair before
  anything else, and `passkey.check_document` holds it to the scope's signer policy, as knight resume's
  statement is held (`check_signed`); a scope with no approver takes the key file alone. Anything else is refused
  `signature_refused`, naming why. knightd writes no policy record and no counter for it; knight continue does.
  Otherwise the continue is recorded first, `sched` `{"op": "continue", "client", "presence"}`, a signed one with
  `signer`, `signer_name` for a passkey, `crash_seq`, `signature_sha256`, the `statement` as it was signed and the
  pair's `signature` document (no passkey assertion), and `lanes`, the held lanes it reopens joined by commas, the
  empty string when it reopens none, then the flag is cleared, the lanes reopened and the hold released,
  so no call starts because of a continue the chain does not hold. An engagement with a held lane and no pause can
  be continued too. A continue lifts only the hold that stood when it began: a pause that lands after that, or a hold
  the pump places, keeps the engagement paused, and the continue is refused `paused_again`. It clears no flag and
  reopens no lane then, unless the pump's hold lands while it is clearing them. A lane held after the continue read the
  lanes stays held.
- `purge`, for the operator, with no presence, since it only takes work away: refused `not_closed` unless the
  engagement's chain holds `engagement_closed`, `chain_broken` when the chain does not verify, and `purge_failed`
  when the commit service could not remove the rows, every row left in place. Otherwise the commit service removes the engagement's queued and finished rows, and the leased and started ones of an older
  epoch, which a knightd that is gone took (`CommitService.purge_closed`), and writes no entry, and the answer names
  how many went (`purged`) and the call ids of this knightd's leased and started rows, which stay
  (`kept`). The engagement stays held. knight close asks it through `knightd.purge_closed_engagement`.
- `submit` is refused `wrong_socket`, since it belongs to the intake. A loop or a viewer can neither pause, continue
  nor purge, and `escalate`, `dlq_retry` and `cancel` are only answered: `Tokens.check` refuses them before anything
  here runs.

Every answer carries `refused`, a list of `{"index", "reason_code", "reason"}`, empty when the request was done. The
control threads take only this module's own lock and the holds' lock; they hand every `sched` entry to the commit
service and never write queue.db themselves. The one chain writer they run outside the service is knight reconcile:
a continue that settles what a dead knightd left runs it through `knightd.recover_engagement`, and it appends its
entries under the chain's lock, as `knight reconcile` does.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import socket
import stat
import sys
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path, PurePath
from typing import Any

from knight import admission, anchor, audit, commitsvc, intake, loot, osint, passkey, paths, queuestore, scope, signer, tokens
from knight.output import terminal as t

PAUSE_FOLDER = "pause"
SUFFIX = ".json"
THREAD = "knightd-control"
# Who may write a flag: a token's kind, or knightd itself when it starts again after it died.
FLAG_CLIENTS = (*tokens.KINDS, commitsvc.KNIGHTD)
# The reason a pause carries when its client names none.
DEFAULT_REASON = "operator"
# The reason a hold carries when its flag cannot be read.
UNREADABLE = "flag_unreadable"
FLAG_KEYS = {"reason", "client", "pid", "time", "nonce"}
FLAG_MAX = 64 * 1024
NONCE = re.compile(r"[0-9a-f]{32}")
# The lanes a decoy stopped under knightd, one flag per engagement (`lane_path`), held until knight continue.
LANE_FOLDER = "lanestop"
# The reason a held lane carries. Slice 2.5 raises an alert of the same code for it: reserved here, raised by nothing
# yet.
DECOY_STOP = "decoy_stop"
# A lane name a lane flag and a continue entry hold: a catalog folder name.
LANE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
# The sched op a restart writes when the dead knightd died holding calls (commitsvc.CommitService.crashed), and what
# a continue past it signs (`continue_statement`): canonical JSON holding exactly STATEMENT_KEYS, at most
# STATEMENT_MAX bytes, and checked as knight resume's statement is, against the scope's signer policy.
CRASH = "crash"
AFTER_CRASH = "after_crash"
STATEMENT_KEYS = frozenset({"engagement", "continue", "operator", "crash_entry", "epoch", "time"})
STATEMENT_MAX = 4096


class ControlError(Exception):
    pass


def refusal(code: str, reason: str, verb: str | None = None) -> dict[str, Any]:
    return {"verb": verb, "refused": [{"index": None, "reason_code": code, "reason": reason}]}


def _canonical(body: Any) -> bytes:
    """Canonical JSON, sorted keys and no spaces, as approval.canonical_bytes writes a signed document."""
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def continue_statement(engagement: str, operator: Any, crash_entry: dict[str, Any], epoch: int, time: str) -> bytes:
    """What a continue after a crash signs, as knight resume signs its statement: canonical JSON naming the engagement,
    the scope's operator, the crash entry it answers (`{"seq", "hash"}`) and the epoch of the knightd that asked, so
    it answers that crash alone, on that knightd alone."""
    return _canonical({"engagement": engagement, "continue": AFTER_CRASH, "operator": operator,
                       "crash_entry": crash_entry, "epoch": epoch, "time": time})


def _answers(entry: dict[str, Any], crash: dict[str, Any], named: dict[str, Any], pair: Any, place: int) -> bool:
    """Whether the `sched` entry `entry` is a signed continue that answers `crash`, named `{"seq", "hash"}` in `named`:
    its `crash_seq` is the crash's seq, and its statement verifies as a continue with the operator's `pair` and names
    the crash's engagement, a continue after a crash and that crash, seq and hash, exactly."""
    data = entry["data"]
    if not (entry["seq"] > crash["seq"] and data.get("op") == "continue" and data.get("presence") == tokens.SIGNED
            and type(data.get("crash_seq")) is int and data["crash_seq"] == crash["seq"]):
        return False
    if not audit.statement_signed("continue", entry, pair, place):
        return False
    try:
        said = signer.loads(data["statement"])
    except signer.SignerError:
        return False
    return (isinstance(said, dict) and said.get("engagement") == crash.get("engagement") and said.get("continue") == AFTER_CRASH
            and _canonical(said.get("crash_entry")) == _canonical(named))


def unanswered_crash(entries: list[dict[str, Any]], public_key: Path | None) -> dict[str, Any] | None:
    """The newest `sched` crash entry of a verified chain, as `{"seq", "hash"}`, unless a later `sched` continue
    answered it (`_answers`): one with presence `signed` whose statement and the signer pair's document it keeps
    verify with the operator's pair in `public_key` and name that crash. None when no crash waits for an answer.

    Without the key (None, a file that cannot be read, or a chain whose signer_pair entry does not hold) nothing
    answers a crash, as in audit.paused, and neither does a continue entry written before the entry kept its
    statement, so the next continue after it needs a statement signed anew."""
    sched = [e for e in entries if e.get("kind") == commitsvc.SCHED and isinstance(e.get("data"), dict)]
    crashes = [e for e in sched if e["data"].get("op") == CRASH]
    if not crashes:
        return None
    crash = crashes[-1]
    named = {"seq": crash["seq"], "hash": crash["hash"]}
    place = audit.place_for(entries, public_key)
    if public_key is None or place is None:
        return named
    try:
        pair = scope.public_pair(public_key)
    except Exception:  # noqa: BLE001 - loading the key, as in audit.paused: without the operator's pair no continue answers
        return named
    if any(_answers(e, crash, named, pair, place) for e in sched):
        return None
    return named


def unkept_continue(entries: list[dict[str, Any]], crash: dict[str, Any]) -> int | None:
    """The seq of the newest `sched` continue after the crash named `{"seq", "hash"}` in `crash` that says presence
    `signed`, names that crash in `crash_seq` and holds no `statement`, as knightd wrote a signed continue before the
    chain kept its statement; None when there is none. Such an entry answers nothing (`_answers`), and the
    refusal that asks for a signed continue names it, so the operator reads why that crash still waits."""
    seqs = [e["seq"] for e in entries
            if e.get("kind") == commitsvc.SCHED and isinstance(e.get("data"), dict) and type(e.get("seq")) is int
            and e["seq"] > crash["seq"] and e["data"].get("op") == "continue"
            and e["data"].get("presence") == tokens.SIGNED and type(e["data"].get("crash_seq")) is int
            and e["data"]["crash_seq"] == crash["seq"] and "statement" not in e["data"]]
    return max(seqs) if seqs else None


def operator_scope(request: dict[str, Any], engagement: str) -> tuple[dict[str, Any], Path]:
    """The scope a continue names, verified read only with the public key it names, and that key's path: the request's
    `scope` and `pub`, each the absolute path of its file as text, files knightd will read (`admission.files_problem`),
    and a scope that verifies with the key and names `engagement`. Else ControlError naming why. The signed path
    (`Control.check_signed`) and the crash reader (`Control.proceed`) hold the operator's pair through it alike, so a
    public key that no signed scope of this engagement verifies with never answers a crash."""
    named: list[Path] = []
    for key in ("scope", "pub"):
        value = request.get(key)
        if not (isinstance(value, str) and value and PurePath(value).is_absolute()):
            raise ControlError(f"{key} is the absolute path of the file, as a string")
        named.append(Path(value))
    scope_path, pub_path = named
    problem = admission.files_problem(scope_path, pub_path, None)
    if problem is not None:
        raise ControlError(problem)
    try:
        verified = scope.verify(scope_path, pub_path, read_only=True)
    except (scope.ScopeError, anchor.AnchorError, OSError, ValueError) as exc:
        raise ControlError(f"the scope does not verify: {exc}") from None
    if verified.get("engagement") != engagement:
        raise ControlError(f"the scope is for {verified.get('engagement')!r}, not {engagement!r}")
    return verified, pub_path


def pause_folder() -> Path:
    return paths.home() / PAUSE_FOLDER


def pause_path(engagement: object) -> Path:
    """The pause flag of `engagement`; raise ControlError when the id cannot name one, or differs only by case from an
    engagement that has a chain, a halt file or a flag."""
    if not (isinstance(engagement, str) and paths.safe_id(engagement)):
        raise ControlError(f"engagement {engagement!r} cannot name a pause flag")
    try:
        audit.chain_path(engagement)
    except audit.AuditError as exc:
        raise ControlError(str(exc)) from None
    folder = pause_folder()
    if folder.is_dir():
        for entry in folder.iterdir():
            stem = entry.name[: -len(SUFFIX)] if entry.name.endswith(SUFFIX) else None
            if stem is not None and stem != engagement and stem.casefold() == engagement.casefold():
                raise ControlError(f"engagement id {engagement!r} differs only by case from the paused {stem!r}; use the "
                                   "existing id or a different one")
    return folder / f"{engagement}{SUFFIX}"


def check_reason(reason: object) -> str:
    if not (isinstance(reason, str) and commitsvc.REASON.fullmatch(reason)):
        raise ControlError("a pause's reason is a reason code: a lowercase letter, then up to 63 lowercase letters, "
                           "digits or underscores")
    return reason


def check_flag(doc: object) -> dict[str, Any]:
    """`doc` when it is a whole pause flag; else ControlError."""
    if not (isinstance(doc, dict) and set(doc) == FLAG_KEYS and isinstance(doc["reason"], str)
            and commitsvc.REASON.fullmatch(doc["reason"]) and doc["client"] in FLAG_CLIENTS and type(doc["pid"]) is int
            and isinstance(doc["time"], str) and isinstance(doc["nonce"], str) and NONCE.fullmatch(doc["nonce"])):
        raise ControlError(f"a pause flag holds {', '.join(sorted(FLAG_KEYS))}, each of its kind, and this one does not")
    return doc


def write_pause(engagement: str, reason: str, client: str, pid: int) -> dict[str, Any]:
    """Write `engagement`'s pause flag whole, owner-only, in place of any flag there; return what it holds."""
    path = pause_path(engagement)
    if client not in FLAG_CLIENTS or type(pid) is not int:
        raise ControlError(f"a pause's client is one of {', '.join(FLAG_CLIENTS)} with a whole-number pid")
    doc = {"reason": check_reason(reason), "client": client, "pid": pid, "time": datetime.now(UTC).isoformat(),
           "nonce": secrets.token_hex(16)}
    paths.private_dir(path.parent)
    paths.replace_private(path, json.dumps(doc, sort_keys=True).encode("utf-8"))
    return doc


def _flag_bytes(path: Path) -> bytes | None:
    """The flag's bytes as they are, None when there is no flag. It is opened as admission opens a file it checks
    (admission.OPEN_FLAGS: never through a link, never waiting on a first-in, first-out pipe (FIFO)), and read only
    when it is a regular file of this user; anything else raises OSError, which its readers take as `flag_unreadable`."""
    try:
        fd = os.open(path, admission.OPEN_FLAGS)
    except FileNotFoundError:
        return None
    try:
        found = os.fstat(fd)
        if not stat.S_ISREG(found.st_mode):
            raise OSError(f"{path} is not a regular file")
        if found.st_uid != os.geteuid():
            raise OSError(f"{path} is owned by user {found.st_uid}, and knightd reads only flags of user {os.geteuid()}")
        return os.read(fd, FLAG_MAX + 1)
    finally:
        os.close(fd)


def read_pause(engagement: str) -> dict[str, Any] | None:
    """`engagement`'s pause flag, None when there is none; ControlError when one is there and cannot be read."""
    path = pause_path(engagement)
    try:
        raw = _flag_bytes(path)
    except OSError as exc:
        raise ControlError(f"the pause flag {path} cannot be read: {exc}") from None
    if raw is None:
        return None
    try:
        if len(raw) > FLAG_MAX:
            raise ValueError(f"it is over {FLAG_MAX} bytes")
        return check_flag(json.loads(raw))
    except (ValueError, RecursionError, ControlError) as exc:
        raise ControlError(f"the pause flag {path} cannot be read: {exc}") from None


def paused(engagement: str) -> bool:
    """Whether a pause flag names `engagement`, readable or not."""
    return os.path.lexists(pause_path(engagement))


def clear_pause(engagement: str) -> bool:
    """Take `engagement`'s pause flag away and flush its folder; False when there was none."""
    path = pause_path(engagement)
    try:
        path.unlink()
    except FileNotFoundError:
        return False
    paths.fsync_dir(path.parent)
    return True


def lane_path(engagement: object) -> Path:
    """The lane flag of `engagement`, checked as its pause flag is (`pause_path`)."""
    pause_path(engagement)
    return paths.home() / LANE_FOLDER / f"{engagement}{SUFFIX}"


def read_lanes(engagement: str) -> dict[str, str]:
    """The lanes `engagement`'s lane flag holds, each with why; empty when there is no flag. ControlError when one is
    there and cannot be read, which holds every lane of the engagement until knight continue clears it."""
    path = lane_path(engagement)
    try:
        raw = _flag_bytes(path)
    except OSError as exc:
        raise ControlError(f"the lane flag {path} cannot be read: {exc}") from None
    if raw is None:
        return {}
    try:
        if len(raw) > FLAG_MAX:
            raise ValueError(f"it is over {FLAG_MAX} bytes")
        doc = json.loads(raw)
        lanes = doc.get("lanes") if isinstance(doc, dict) and set(doc) == {"lanes"} else None
        if not (isinstance(lanes, dict) and all(isinstance(k, str) and LANE.fullmatch(k) and isinstance(v, str)
                                                 for k, v in lanes.items())):
            raise ValueError("a lane flag holds lanes, each a lane name with why it is held")
        return dict(lanes)
    except (ValueError, RecursionError) as exc:
        raise ControlError(f"the lane flag {path} cannot be read: {exc}") from None


def write_lanes(engagement: str, lanes: dict[str, str]) -> None:
    """Write `engagement`'s lane flag whole, owner-only; take it away when no lane is held."""
    path = lane_path(engagement)
    if not lanes:
        try:
            path.unlink()
        except FileNotFoundError:
            return
        paths.fsync_dir(path.parent)
        return
    paths.private_dir(path.parent)
    paths.replace_private(path, json.dumps({"lanes": lanes}, sort_keys=True).encode("utf-8"))


def chain_lanes(entries: list[dict[str, Any]]) -> dict[str, str]:
    """The lanes the chain holds stopped: each with a `lane_stopped` entry, or with a call or lookup outcome that
    records a reached decoy, after the last operator continue that reopened it. The outcome is written once the lane's
    containers were killed, so where the chain takes it, it holds the lane when neither the lane flag nor the
    lane_stopped entry was written.

    An operator continue whose entry holds `lanes` reopens only the lanes it names, joined by commas as `proceed`
    writes them, so the empty string `proceed` writes when it reopens none reopens none; a `lanes` that is not text
    reopens none either. Only an entry with no `lanes` field, as a continue written before every continue named its
    lanes was, reopens them all."""
    held: dict[str, str] = {}
    for e in entries:
        data = e.get("data")
        if not isinstance(data, dict):
            continue
        kind = e.get("kind")
        # A lookup's outcome names no lane, since osint.py runs only in its own.
        lane = osint.LANE if kind == osint.QUERY else data.get("lane")
        reached = kind == "lane_stopped" or (kind in ("call", osint.QUERY) and data.get("decoy") is True)
        if (kind == commitsvc.SCHED and data.get("op") == "continue" and isinstance(data.get("client"), dict)
                and data["client"].get("kind") == "operator"):
            if "lanes" not in data:
                held.clear()
            elif isinstance(data["lanes"], str):
                for name in data["lanes"].split(","):
                    held.pop(name, None)
        elif reached and isinstance(lane, str) and LANE.fullmatch(lane):
            # An older chain names the target whole, and every later call of the lane is refused in this sentence.
            target = loot.entry_text({"target": data.get("target", data.get("subject"))}, "target")
            if any(word in held.get(lane, "") for word in (loot.TYPED, loot.UNSEARCHED)):
                continue  # A second decoy's plain address beside a withheld one: the lane's flag may still say the first (LaneHolds.ensure).
            held[lane] = (f"lane {lane} stopped: a decoy was reached ({target}); it stays held ({DECOY_STOP}) until "
                          "knight continue")
    return held


class LaneHolds:
    """The lanes a decoy stopped, by engagement, each with why, held until the operator's knight continue. Each hold
    is kept in memory and in the engagement's lane flag, and a knightd rebuilds an engagement's holds from its flag and
    its chain (`chain_lanes`) before any batch of it runs (`ensure`), so a restart or a crash reopens no lane."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._held: dict[str, dict[str, str]] = {}
        self._loaded: set[str] = set()
        # Taken while a lane flag is read and written, so two writes never cross.
        self._writing = threading.Lock()

    def hold(self, engagement: str, lane: str, why: str) -> Exception | None:
        """Hold `lane` of `engagement`, in memory first, then in its flag; return what stopped the flag being
        written, or None. The hold in memory stands either way, and the chain rebuilds it from the decoy call's
        outcome entry or the lane_stopped entry (`chain_lanes`)."""
        with self._lock:
            self._held.setdefault(engagement, {})[lane] = why
        try:
            if not LANE.fullmatch(lane):
                raise ControlError(f"lane {lane!r} cannot be named in a lane flag")
            with self._writing:
                on_disk = read_lanes(engagement)
                if lane not in on_disk:
                    write_lanes(engagement, {**on_disk, lane: why})
        except (ControlError, OSError) as exc:
            return exc
        return None

    def ensure(self, engagement: str) -> None:
        """Hold every lane `engagement`'s flag or chain holds, once per knightd. Raises ControlError for a flag that
        cannot be read, and audit.AuditError or ValueError for a chain that does not verify; neither marks it read."""
        with self._lock:
            if engagement in self._loaded:
                return
        found, flagged = chain_lanes(audit.entries(engagement)), read_lanes(engagement)
        # The flag's own sentence stands, but where the chain withholds the target: an older flag says it whole, so it is
        # written anew below.
        found.update({lane: why for lane, why in flagged.items() if not any(word in found.get(lane, "") for word in (loot.TYPED, loot.UNSEARCHED))})
        with self._lock:
            mine = self._held.setdefault(engagement, {})
            for lane, why in found.items():
                mine.setdefault(lane, why)
            self._loaded.add(engagement)
            if not mine:
                del self._held[engagement]
            wanted = dict(mine)
        if wanted:
            with self._writing:
                try:
                    write_lanes(engagement, {**read_lanes(engagement), **wanted})
                except (ControlError, OSError):
                    # The holds stand in memory, and the chain gives them again.
                    pass

    def held(self, engagement: str, lane: str) -> str | None:
        """Why `lane` of `engagement` is held, or None."""
        with self._lock:
            return self._held.get(engagement, {}).get(lane)

    def lanes(self, engagement: str) -> dict[str, str]:
        with self._lock:
            return dict(self._held.get(engagement, {}))

    def snapshot(self) -> dict[str, dict[str, str]]:
        with self._lock:
            return {e: dict(lanes) for e, lanes in self._held.items()}

    def release(self, engagement: str, lanes: set[str]) -> None:
        """Reopen `lanes` of `engagement`: its flag first, then memory. A flag that cannot be read is taken away
        whole, and a lane held after the continue read the holds stays held. Raises OSError when the flag cannot be
        written or taken away, with every hold as it was."""
        with self._writing:
            try:
                left = {k: v for k, v in read_lanes(engagement).items() if k not in lanes}
            except ControlError:
                left = {}
            with self._lock:
                left.update({k: v for k, v in self._held.get(engagement, {}).items() if k not in lanes})
            write_lanes(engagement, left)
            with self._lock:
                mine = self._held.get(engagement, {})
                for lane in lanes:
                    mine.pop(lane, None)
                if not mine:
                    self._held.pop(engagement, None)


class Holds:
    """The engagements knightd holds in memory, each with the reason it is held.

    Each new hold takes the next number, so a continue can tell a hold placed after it began from the one it lifts. A
    second hold for the same reason is new too. Only the hold `Control.poll` sets from a pause flag on each pass is a
    repeat, even the first time, since a continue compares the flag itself."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._held: dict[str, str] = {}
        self._count = 0
        # The number and the reason of each held engagement's newest new hold.
        self._newest: dict[str, tuple[int, str]] = {}

    def hold(self, engagement: str, reason: str, repeat: bool = False) -> None:
        with self._lock:
            self._held[engagement] = reason
            if not repeat:
                self._count += 1
                self._newest[engagement] = (self._count, reason)

    def count(self) -> int:
        """The number of the newest hold of any engagement; a hold placed from now on has a higher one."""
        with self._lock:
            return self._count

    def _since(self, engagement: str, count: int) -> str | None:
        number, reason = self._newest.get(engagement, (0, ""))
        return reason if number > count else None

    def since(self, engagement: str, count: int) -> str | None:
        """The reason of `engagement`'s newest hold when it was placed after `count` was read, else None."""
        with self._lock:
            return self._since(engagement, count)

    def release(self, engagement: str, count: int | None = None) -> str | None:
        """Let `engagement` go and return None. With `count`, a hold placed after it was read stays, and its reason is
        returned; both are done under one lock, since the pump places a hold under no other lock of this module."""
        with self._lock:
            newer = None if count is None else self._since(engagement, count)
            if newer is None:
                self._held.pop(engagement, None)
                self._newest.pop(engagement, None)
            return newer

    def held(self, engagement: str) -> bool:
        with self._lock:
            return engagement in self._held

    def reason(self, engagement: str) -> str | None:
        with self._lock:
            return self._held.get(engagement)

    def snapshot(self) -> dict[str, str]:
        with self._lock:
            return dict(self._held)


class Control(intake.Intake):
    """The control socket's server. It reads requests as the intake does and answers status, pause, continue and
    purge."""

    thread_name = THREAD

    def __init__(self, listener: socket.socket, path: Path, held: tokens.Tokens, commit: commitsvc.CommitService,
                 holds: Holds, recover: Callable[[str], str | None] | None = None,
                 unrecovered: set[str] | None = None, lanes: LaneHolds | None = None) -> None:
        super().__init__(listener, path, held, commit)
        self.holds = holds
        self.lanes = lanes if lanes is not None else LaneHolds()
        # The restart of one engagement (knightd.recover_engagement, held and not paused again): None once settled,
        # else the reason it is not. Run by continue for each engagement in `unrecovered`, one at a time.
        self._recover = recover
        self.unrecovered = set(unrecovered or ())
        self._recovering = threading.Lock()
        # This module's own lock: the flag files, the holds' changes and the nonces handled. Never held while the
        # chain is read or the commit service is asked.
        self._flags = threading.Lock()
        self._handled: set[str] = set()
        # The warnings already printed, under their own lock, since a warning can come while _flags is held.
        self._warned: set[str] = set()
        self._warning = threading.Lock()

    def _warn(self, why: str) -> None:
        with self._warning:
            if why in self._warned:
                return
            self._warned.add(why)
        print(f"knightd: warning: {t(why)}", file=sys.stderr)

    # The flags.

    def flags(self) -> list[tuple[str, dict[str, Any] | None]]:
        """Each engagement a flag in the pause folder names, with its flag, or None when the flag cannot be read."""
        folder = pause_folder()
        try:
            names = sorted(entry.name for entry in folder.iterdir()) if folder.is_dir() else []
        except OSError as exc:
            self._warn(f"the pause folder {folder} cannot be read: {exc}")
            return []
        found: list[tuple[str, dict[str, Any] | None]] = []
        for name in names:
            # A temp file replace_private leaves while it writes starts with a dot.
            if name.startswith(".") or not name.endswith(SUFFIX):
                continue
            engagement = name[: -len(SUFFIX)]
            if not paths.safe_id(engagement):
                self._warn(f"{folder / name} names no engagement knightd can hold")
                continue
            try:
                found.append((engagement, read_pause(engagement)))
            except ControlError as exc:
                self._warn(f"{exc}; engagement {engagement} stays paused until knight continue")
                found.append((engagement, None))
        return found

    def poll(self) -> None:
        """Hold every engagement a flag names, then record each flag's pause not yet recorded."""
        recordable: list[tuple[str, dict[str, Any]]] = []
        with self._flags:
            for engagement, flag in self.flags():
                self.holds.hold(engagement, flag["reason"] if flag is not None else UNREADABLE, repeat=True)
                if flag is not None:
                    recordable.append((engagement, flag))
        for engagement, flag in recordable:
            self.record_pause(engagement, flag)

    def record_pause(self, engagement: str, flag: dict[str, Any]) -> None:
        """Write the flag's sched pause entry through the commit service, once for its nonce."""
        nonce = flag["nonce"]
        with self._flags:
            if nonce in self._handled:
                return
            self._handled.add(nonce)
        data = {"op": "pause", "client": {"kind": flag["client"], "pid": flag["pid"]}, "reason": flag["reason"],
                "nonce": nonce}
        # A closed engagement stays held and its chain takes nothing more: its marker alone tells it, as its entry does.
        if audit.marker_there(engagement):
            return
        try:
            entries = audit.entries(engagement)
            if audit.closed_entry(entries) is not None or any(
                    e.get("kind") == commitsvc.SCHED and isinstance(e.get("data"), dict) and e["data"].get("op") == "pause"
                    and e["data"].get("nonce") == nonce for e in entries):
                return
            self.commit.record(engagement, data)
        except (audit.AuditError, ValueError) as exc:
            # A chain that does not verify, a byte in it that is not UTF-8 included, is chain_broken, as at restart.
            self._warn(f"the pause of {engagement} (nonce {nonce}) could not be recorded: its audit chain does not "
                       f"verify ({exc}); mend it with knight audit repair {engagement}")
            self._unhandle(nonce)
        except (commitsvc.CommitError, queuestore.QueueError, OSError) as exc:
            # The engagement stays held; the next poll tries the entry again.
            self._warn(f"the pause of {engagement} (nonce {nonce}) could not be recorded: {exc}")
            self._unhandle(nonce)

    def _unhandle(self, nonce: str) -> None:
        """Take `nonce` out of the nonces handled, so the next poll tries its pause entry again."""
        with self._flags:
            self._handled.discard(nonce)

    # The requests.

    def respond(self, conn: socket.socket) -> tuple[dict[str, Any], Callable[[], None] | None]:
        """The answer to the one request on `conn`, as the client's kind reads it (intake.for_client), and what to do
        once it is sent."""
        try:
            kind, pid, request = self.read_request(conn)
        except tokens.Refused as exc:
            return refusal(exc.code, exc.reason), None
        answer, then = self.serve_verb(kind, pid, request)
        return intake.for_client(answer, kind, pid), then

    def serve_verb(self, kind: str, pid: int,
                   request: dict[str, Any]) -> tuple[dict[str, Any], Callable[[], None] | None]:
        """The answer to a verb whose client is known, before intake.for_client fits it to the client's kind."""
        verb = request["verb"]
        client = {"kind": kind, "pid": pid}
        if verb == "status":
            return {"verb": verb, "pid": os.getpid(), "epoch": self.tokens.epoch, "paused": self.holds.snapshot(),
                    "refused": []}, None
        if verb == "submit":
            return refusal("wrong_socket", f"submit is asked on {intake.INTAKE_SOCKET}; {intake.CONTROL_SOCKET} takes "
                           "status, pause, continue and purge", verb), None
        # Tokens.check already holds these to the operator; asked again here, so no other kind writes or clears a flag.
        if kind != "operator":
            return refusal("verb_not_allowed", f"a {kind} client may not {verb}", verb), None
        if verb == "pause":
            return self.pause(request, client)
        if verb == "continue":
            presence = request.get("presence")
            if not (isinstance(presence, str) and presence in tokens.PRESENCES):
                return refusal("presence_required", f"continue needs the operator at the terminal (presence "
                               f"{tokens.TERMINAL!r}, or {tokens.SIGNED!r} with a signed statement)", verb), None
            return self.proceed(request, client), None
        if verb == "purge":
            return self.purge(request), None
        return refusal("not_built", f"{verb} is not built yet", verb), None

    def purge(self, request: dict[str, Any]) -> dict[str, Any]:
        """Purge: a closed engagement's queued and finished rows go through the commit service, which writes no entry;
        its hold stays. Refused `not_closed`, `chain_broken`, or `purge_failed` when the commit service could not
        remove them, and a refusal writes nothing."""
        engagement = request.get("engagement")
        try:
            pause_path(engagement)
        except ControlError as exc:
            return refusal("bad_request", str(exc), "purge")
        assert isinstance(engagement, str)
        try:
            entries = audit.entries(engagement)
        except (audit.AuditError, ValueError) as exc:
            # A byte in the chain that is not UTF-8 raises a ValueError; that chain does not verify either.
            return refusal("chain_broken", f"the audit chain of {engagement} does not verify ({exc}), so its queue "
                           f"rows are not purged; mend it with knight audit repair {engagement}", "purge")
        if audit.closed_entry(entries) is None:
            return refusal(commitsvc.NotClosed.code, f"{engagement} is not closed: its audit chain holds no "
                           f"{audit.CLOSED} entry, so its queue rows are not purged", "purge")
        try:
            purged, kept = self.commit.purge_closed(engagement)
        except commitsvc.NotClosed as exc:
            return refusal(exc.code, str(exc), "purge")
        except (commitsvc.CommitError, audit.AuditError, queuestore.QueueError, OSError) as exc:
            return refusal("purge_failed", f"the queue rows of {engagement} could not be purged: {exc}", "purge")
        return {"verb": "purge", "engagement": engagement, "purged": purged, "kept": kept, "refused": []}

    def pause(self, request: dict[str, Any], client: dict[str, Any]) -> tuple[dict[str, Any], Callable[[], None] | None]:
        engagement = request.get("engagement")
        try:
            pause_path(engagement)
            reason = check_reason(request.get("reason", DEFAULT_REASON))
        except ControlError as exc:
            return refusal("bad_request", str(exc), "pause"), None
        assert isinstance(engagement, str)
        with self._flags:
            try:
                flag = read_pause(engagement)
            except ControlError:
                # A flag that cannot be read is written over with one that can, and stays a pause either way.
                flag = None
            if flag is None:
                try:
                    flag = write_pause(engagement, reason, client["kind"], client["pid"])
                except (ControlError, OSError) as exc:
                    self.holds.hold(engagement, reason)
                    # knight status reads only files, so this hold, with no flag, is seen in knightd's log alone.
                    self._warn(f"the pause flag of {engagement} could not be written ({exc}); it is held ({reason}) in "
                               "memory until knight continue or until knightd stops")
                    return refusal("flag_unwritten", f"the pause flag of {engagement} could not be written ({exc}); "
                                   "this knightd holds the engagement until knight continue or until it stops", "pause"), None
            self.holds.hold(engagement, flag["reason"])
        kept: dict[str, Any] = flag
        answer = {"verb": "pause", "engagement": engagement, "paused": True, "reason": kept["reason"], "refused": []}
        return answer, lambda: self.record_pause(engagement, kept)

    def proceed(self, request: dict[str, Any], client: dict[str, Any]) -> dict[str, Any]:
        """Continue: the checks, then the entry, then the flag and the hold, each only once the one before held. Only
        the hold that stood at the start is lifted; a newer one stays, and the continue is refused `paused_again`."""
        # Read before anything slow, so a hold placed while the continue works is told from the one it lifts.
        count = self.holds.count()
        engagement = request.get("engagement")
        try:
            path = pause_path(engagement)
        except ControlError as exc:
            return refusal("bad_request", str(exc), "continue")
        assert isinstance(engagement, str)
        try:
            before = _flag_bytes(path)
        except OSError as exc:
            return refusal("flag_unreadable", f"the pause flag {path} cannot be read: {exc}", "continue")
        try:
            self.lanes.ensure(engagement)
        except (ControlError, audit.AuditError, ValueError, OSError):
            # A chain that does not verify is refused below; a lane flag that cannot be read is taken away below.
            pass
        lanes = set(self.lanes.lanes(engagement))
        lane_flag = os.path.lexists(lane_path(engagement))
        if before is None and not self.holds.held(engagement) and not lanes and not lane_flag:
            return refusal("not_paused", f"engagement {engagement} is not paused", "continue")
        try:
            if audit.halted(engagement):
                return refusal("halted", f"engagement {engagement} is halted; continue never lifts a halt, and knight "
                               "resume does", "continue")
            audit.entries(engagement)
        except (audit.AuditError, ValueError) as exc:
            # A byte in the chain that is not UTF-8 raises a ValueError; that chain does not verify either.
            return refusal("chain_broken", f"the audit chain of {engagement} does not verify ({exc}); mend it with knight "
                           "audit repair, then continue", "continue")
        unsettled = self.settle(engagement)
        if unsettled is not None:
            return unsettled
        # The operator's public key, used only once the signed scope the request names verifies with it and names this
        # engagement, as check_signed holds them (`operator_scope`): without both no signed continue answers a crash,
        # so a continue after an answered one names them. A pub alone is any pair's, and on a chain with no
        # signer_pair entry nothing else would hold it to the operator.
        key: Path | None
        try:
            _, key = operator_scope(request, engagement)
        except ControlError:
            key = None
        try:
            chain = audit.entries(engagement)
            crash = unanswered_crash(chain, key)
        except (audit.AuditError, ValueError) as exc:
            return refusal("chain_broken", f"the audit chain of {engagement} does not verify ({exc}); mend it with knight "
                           "audit repair, then continue", "continue")
        data: dict[str, Any] = {"op": "continue", "client": client, "presence": tokens.TERMINAL}
        if request.get("presence") == tokens.SIGNED:
            if crash is None:
                return refusal("signature_refused", f"engagement {engagement} has no crash a signed statement could "
                               f"answer; continue it at the terminal with knight continue {engagement} --scope <the "
                               "engagement's signed scope> --pub <the operator's public key file>", "continue")
            try:
                signer = self.check_signed(request, engagement, crash)
            except ControlError as exc:
                return refusal("signature_refused", f"the signed continue of {engagement} is refused, so it stays "
                               f"paused: {exc}", "continue")
            # The statement and the pair's document, as check_signed verified them, so the chain holds what answers the
            # crash and a reader verifies it again. A passkey assertion is not kept.
            data.update({"presence": tokens.SIGNED, "signer": signer.get("kind"), "crash_seq": crash["seq"],
                         "signature_sha256": signer.get("signature_sha256"), "statement": request["statement"],
                         "signature": request["signature"]})
            if isinstance(signer.get("name"), str):
                data["signer_name"] = signer["name"]
        elif crash is not None:
            # A signed continue of this crash written before the chain kept its statement answers nothing; the refusal
            # says so in fixed words.
            unkept = unkept_continue(chain, crash)
            older = ("" if unkept is None else f"; the signed continue at audit chain entry {unkept} was written before "
                     "Knight kept a signed continue's statement in the chain, so it answers nothing, and a new signed "
                     "continue is needed")
            asked = refusal("passkey_required", f"the restart of {engagement} settled calls the last knightd had taken "
                            f"(sched crash entry {crash['seq']}), so continue needs a statement naming that entry and "
                            f"epoch {self.tokens.epoch}, signed with the operator's key, and with a passkey when the "
                            f"scope lists approvers, as knight resume signs one: run knight continue {engagement} with "
                            "--scope, --pub and --key. A crash a signed continue already answered counts as answered "
                            "only for a continue that names the operator's signed scope and public key with --scope "
                            f"and --pub{older}", "continue")
            asked.update({"crash_entry": crash, "epoch": self.tokens.epoch})
            return asked
        # The lanes this continue reopens, by name, and the empty string when it reopens none, so the chain's rebuild
        # (`chain_lanes`) never reopens a lane the continue did not name; a sched field holds no list.
        data["lanes"] = ",".join(sorted(lanes))
        try:
            self.commit.record(engagement, data)
        except (commitsvc.CommitError, audit.AuditError, queuestore.QueueError, OSError) as exc:
            return refusal("chain_unwritten", f"the continue could not be recorded, so {engagement} stays paused: {exc}",
                           "continue")
        with self._flags:
            try:
                if _flag_bytes(path) != before:
                    return refusal("paused_again", f"a pause of {engagement} landed while the continue was recorded, so "
                                   "it stays paused", "continue")
                newer = self.holds.since(engagement, count)
                if newer is None:
                    clear_pause(engagement)
                    if lanes or lane_flag:
                        self.lanes.release(engagement, lanes)
            except (ControlError, OSError) as exc:
                return refusal("flag_uncleared", f"the pause flag or the lane flag of {engagement} could not be "
                               f"cleared, so it stays paused: {exc}", "continue")
            if newer is None:
                # The pump does not take _flags, so its hold can still land while the flag is cleared.
                newer = self.holds.release(engagement, count)
        if newer is not None:
            return refusal("paused_again", f"a new hold of {engagement} ({newer}) landed while the continue was at work, "
                           "so it stays paused", "continue")
        answer: dict[str, Any] = {"verb": "continue", "engagement": engagement, "paused": False, "refused": []}
        if lanes:
            answer["lanes"] = sorted(lanes)
        return answer

    def check_signed(self, request: dict[str, Any], engagement: str, crash: dict[str, Any]) -> dict[str, Any]:
        """The signer of a signed continue, once its statement answers `crash` on this knightd and its signatures hold
        to the scope's signer policy, as `audit.resume` checks a resume; else ControlError naming why. The scope is
        verified read only, and nothing is written: knight continue records the passkey settings and the counter."""
        statement, signature = request.get("statement"), request.get("signature")
        if not isinstance(statement, str) or not statement:
            raise ControlError("a signed continue carries its statement, as text")
        try:
            raw = statement.encode("utf-8")
        except UnicodeEncodeError:
            raise ControlError("the statement is not UTF-8 text") from None
        if len(raw) > STATEMENT_MAX:
            raise ControlError(f"the statement takes {len(raw)} bytes, and one takes at most {STATEMENT_MAX}")
        if signature is None:
            raise ControlError("a signed continue carries the operator's signature document")
        verified, pub_path = operator_scope(request, engagement)
        try:
            # signer.loads, as every signed statement is read. What refuses a name twice in one object here
            # is the canonical bytes check below: the canonical text of what was read holds each name once, so it is
            # never the raw bytes.
            body = signer.loads(raw)
        except signer.SignerError:
            raise ControlError("the statement is not JSON") from None
        if not isinstance(body, dict) or set(body) != STATEMENT_KEYS:
            raise ControlError(f"the statement holds exactly {', '.join(sorted(STATEMENT_KEYS))}")
        if _canonical(body) != raw:
            raise ControlError("the statement is not canonical JSON (sorted keys, no spaces)")
        wanted = {"engagement": engagement, "continue": AFTER_CRASH, "operator": verified.get("operator"),
                  "crash_entry": crash, "epoch": self.tokens.epoch}
        for key, value in wanted.items():
            # Compared as the canonical bytes, so true is never taken for 1.
            if _canonical(body[key]) != _canonical(value):
                raise ControlError(f"the statement's {key} is {body[key]!r}, and this continue needs {value!r}")
        if not isinstance(body["time"], str) or not body["time"]:
            raise ControlError("the statement's time is the time it was signed, as text")
        try:
            pair = scope.public_pair(pub_path)
        except (scope.ScopeError, anchor.AnchorError, OSError) as exc:
            raise ControlError(str(exc)) from None
        try:
            # Format 2 alone, both halves, signed as a continue: the pair check runs before the signer policy is read.
            signer.verify("continue", raw, signature, pair)
        except signer.SignerError as exc:
            raise ControlError(f"the signature does not check with the operator's signer pair: {exc}") from None
        doc: dict[str, Any] = {"signature": signature}
        if request.get("passkey") is not None:
            doc["passkey"] = request["passkey"]
        try:
            return passkey.check_document(doc, raw, verified, what="to continue after a crash")
        except (passkey.PasskeyError, anchor.AnchorError) as exc:
            raise ControlError(str(exc)) from None

    def settle(self, engagement: str) -> dict[str, Any] | None:
        """Run the restart again for an engagement knightd could not settle when it started; None once it is settled
        (or never needed it), else the refusal of the continue, with the engagement still held."""
        with self._recovering:
            if engagement not in self.unrecovered or self._recover is None:
                return None
            try:
                reason = self._recover(engagement)
            except (commitsvc.CommitError, audit.AuditError, queuestore.QueueError, OSError) as exc:
                return refusal("chain_unwritten", f"what the last knightd left of {engagement} could not be settled, so "
                               f"it stays paused: {exc}", "continue")
            if reason is not None:
                return refusal(reason, f"what the last knightd left of {engagement} still cannot be settled "
                               f"({reason}; run/knightd.log names why), so it stays paused", "continue")
            self.unrecovered.discard(engagement)
        return None
