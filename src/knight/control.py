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
a flag written with knightd down is recorded when knightd next starts, and only then. A flag that cannot be read
still holds its engagement; it is recorded by nobody, and continue clears it as any other. A flag taken away by hand
lets nothing go: only continue releases a hold.

`run/control.sock` is served by `Control`, on its own threads (`knightd-control`), with its own connection slots, so a
client the intake is still reading never delays it. A request is read as the intake reads one (intake.py): the peer
first, then the frame, then the token, the verb and presence (`Tokens.check`). Then:

- `status`, for every kind of client: knightd's pid, its epoch and the engagements it holds, each with its reason.
- `pause`, for the operator: keep the readable flag already there or write one, hold the engagement, answer, and only
  then hand the entry to the commit service, so the answer never waits on the chain, the commit service or the
  intake. When the flag cannot be written, the engagement is still held, in memory only, the pause is refused
  `flag_unwritten`, and a line in run/knightd.log names the hold, since knight status reads only the flags.
- `continue`, for the operator present at the terminal: refused while the engagement is halted (a halt is lifted by
  `knight resume` alone) or while its chain does not verify (`knight audit repair` mends it). An engagement whose
  restart could not settle what the last knightd left (`chain_broken`, `reconcile_failed`, knightd.py) has that
  restart run again first, and the continue is refused with its reason while it still fails. Otherwise the
  continue is recorded first, `sched` `{"op": "continue", "client", "presence"}`, then the flag is cleared and the
  hold released, so no call starts because of a continue the chain does not hold. A pause that lands while the
  continue is being recorded keeps the engagement paused.
- `submit` is refused `wrong_socket`, since it belongs to the intake. A loop or a viewer can neither pause nor
  continue, and `escalate`, `dlq_retry` and `cancel` are only answered: `Tokens.check` refuses them before anything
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
from pathlib import Path
from typing import Any

from knight import admission, audit, commitsvc, intake, paths, queuestore, tokens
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


class ControlError(Exception):
    pass


def refusal(code: str, reason: str, verb: str | None = None) -> dict[str, Any]:
    return {"verb": verb, "refused": [{"index": None, "reason_code": code, "reason": reason}]}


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


class Holds:
    """The engagements knightd holds in memory, each with the reason it is held."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._held: dict[str, str] = {}

    def hold(self, engagement: str, reason: str) -> None:
        with self._lock:
            self._held[engagement] = reason

    def release(self, engagement: str) -> None:
        with self._lock:
            self._held.pop(engagement, None)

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
    """The control socket's server. It reads requests as the intake does and answers status, pause and continue."""

    thread_name = THREAD

    def __init__(self, listener: socket.socket, path: Path, held: tokens.Tokens, commit: commitsvc.CommitService,
                 holds: Holds, recover: Callable[[str], str | None] | None = None,
                 unrecovered: set[str] | None = None) -> None:
        super().__init__(listener, path, held, commit)
        self.holds = holds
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
                self.holds.hold(engagement, flag["reason"] if flag is not None else UNREADABLE)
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
        if audit.closed_path(engagement).exists():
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
        except (commitsvc.CommitError, queuestore.QueueError, OSError) as exc:
            # The engagement stays held; the flag is recorded by the next knightd that can.
            self._warn(f"the pause of {engagement} (nonce {nonce}) could not be recorded: {exc}")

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
                           "status, pause and continue", verb), None
        # Tokens.check already holds these to the operator; asked again here, so no other kind writes or clears a flag.
        if kind != "operator":
            return refusal("verb_not_allowed", f"a {kind} client may not {verb}", verb), None
        if verb == "pause":
            return self.pause(request, client)
        if verb == "continue":
            if request.get("presence") != tokens.TERMINAL:
                return refusal("presence_required", f"continue needs the operator at the terminal (presence "
                               f"{tokens.TERMINAL!r})", verb), None
            return self.proceed(request, client), None
        return refusal("not_built", f"{verb} is not built yet", verb), None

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
        """Continue: the checks, then the entry, then the flag and the hold, each only once the one before held."""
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
        if before is None and not self.holds.held(engagement):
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
        try:
            self.commit.record(engagement, {"op": "continue", "client": client, "presence": tokens.TERMINAL})
        except (commitsvc.CommitError, audit.AuditError, queuestore.QueueError, OSError) as exc:
            return refusal("chain_unwritten", f"the continue could not be recorded, so {engagement} stays paused: {exc}",
                           "continue")
        with self._flags:
            try:
                if _flag_bytes(path) != before:
                    return refusal("paused_again", f"a pause of {engagement} landed while the continue was recorded, so "
                                   "it stays paused", "continue")
                clear_pause(engagement)
            except (ControlError, OSError) as exc:
                return refusal("flag_uncleared", f"the pause flag of {engagement} could not be cleared, so it stays "
                               f"paused: {exc}", "continue")
            self.holds.release(engagement)
        return {"verb": "continue", "engagement": engagement, "paused": False, "refused": []}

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
