"""knightd's admission: a submission of calls is admitted whole or refused whole, before any call of it runs.

`submit` checks a submission in this order and stops at the first check it fails:

1. The request: one that is not a JSON object, or whose calls are not a list, is `bad_request`; more than
   `MAX_CALLS` calls is `request_too_many`, before any call is looked at. The scope, its public key and any batch are
   absolute paths (`path_not_absolute`, or `bad_request` when one is not a string): knightd cannot know the folder the
   client ran in. Then `allow_rootful` is `rootful_not_allowed`, and any other fault in the request's own fields is
   `bad_request`. The files are checked and the scope verified here, once the paths are good (`_verify`), and their
   refusals wait for steps 5 and 6. `interactive` and `background` are true or false, never both true
   (`bad_request`), and `interactive` from a client that is not the operator is `class_not_allowed`: raising a class
   adds work, which needs the operator, and lowering one to `background` needs nothing (design rule 5).
2. Each call's shape (`shape`, naming the call by its index): a JSON object with `run.REQUIRED` as non-empty strings,
   or `osint.CALL_FIELDS` for a lookup, an engagement and a run id that can name a file, and one engagement for the
   whole submission. The fields only the harness sets are dropped as run.py drops them, a call's `subject_kind` among
   them unless it is a lookup, which types its own subject, and so is any `call_id`, so a
   caller never chooses the id its call runs under. The call's own `approval` stays: the dispatcher hands it to
   `run.execute` as the call's approval, as `knight run --calls` does.
3. A call whose profile replays a finding, maps an origin's scripts or pages, or reads an artifact or a stored recording
   (`needs_reader`): what it reads (the finding, the crawl records its list comes from, the artifact or the recording) is in
   the engagement's sealed evidence, and knightd holds no passphrase.
4. The engagement: closed (`closed`) or halted (`halted`), then the signed window (`window_closed`), read from the
   scope once it verified.
5. The files (`file_refused`): before anything reads the scope, its signature and passkey files, the public key or
   the batch approval, each must be a regular file owned by this user, opened without following a symlink and without
   waiting, and no larger than its cap (`file_problem`), in folders no other user can swap it in: no folder above it
   may be another user's or writable by its group or others, unless it has the sticky bit and what it holds there is
   this user's (`folders_problem`). A first in, first out special file (FIFO), a device, a symlink or another user's
   file is never read, so one there at the check cannot hang the intake or the pump. The batch approval is checked here though only
   the pump reads it. A swap between the check and the read, and the pump's renewal recheck, which verifies the scope
   with no file check, are left to the user who owns the files (docs/engineering/known-gaps.md).
6. The scope: `scope.verify` on the paths sent, read only, and the scope names the calls' engagement
   (`scope_invalid`). A scope that verifies and still needs its passkey pin, its fresh engagement note or its
   passkey settings written is `scope_unrecorded`: knightd writes none of them, and the refusal names the
   foreground command that does, `knight scope verify <scope> --pub <key>`.
7. `knight.toml` `[queue]`, which must be a table knightd can use (`config_invalid`, below).
8. The engagement's queue cap (`queue_cap`): its unfinished calls and these past `queue_cap()`. The commit service
   checks it again inside the transaction that inserts the rows, so two submissions cannot pass it together.
9. The engagement's evidence key (`no_evidence_key`): the writer card is read once (records.queue_card), matched to
   the `evidence_key` entry of the verified chain, and nothing is unwrapped. An engagement with none is refused,
   naming `knight run --detach` under file custody and `knight evidence migrate` under passphrase custody: knightd
   never makes a key. A chain that cannot be read for the match is no missing key: its lock held past the wait is
   `transient`, to submit again, and a chain that does not verify is `chain_broken`, naming `knight audit repair`
   (records.ChainUnread). Each call document is then sealed for its call id under the payload key the card derives
   (records.seal_payload), and its row carries the keyed name of the dispatcher's slot key as its target alias
   (`dispatch._key`, records.queue_alias) and the keyed name of `dedup_identity` as its dedup key
   (records.queue_dedup), so queue.db holds no call document, target or subject in plaintext. The submission
   carries the count of ranks admission ignored (`ranks_ignored`), which the commit service cannot read from a
   sealed document.
10. The approvals' expiries (`approval_infeasible`). A call's expiry is its own approval's `expires`; else, when the
    submission names a batch approval and the call names that batch's plan and a rank it lists (`decision.plan_ref`,
    `batch.load`), the batch's `expires`; else it has none. One that is not written as `approval.STAMP` writes a time
    is refused, naming the call. When any call has an expiry, `latest_starts` bounds when each call may start, behind
    every unfinished row (`CommitService.unfinished_costs`) and over `[scheduler] slots` (`sched.configured_slots`), and
    a call fits when its latest start plus `APPROVAL_MARGIN_SECONDS` is no later than its expiry. A submission with a
    call that does not fit is refused whole, naming that expiry, the first call in the scheduler's order that misses
    and the wave that fits: the longest run of fitting calls from the first approved one, by rank for a batch and by
    index for calls with their own approvals. Each row keeps its call's expiry (`approval_expires`). The commit
    service asks the same bound again inside the request that inserts the rows (`CommitService.admit`), with the
    unfinished rows of that moment, so a submission admitted between the two reads is counted, as the cap is.

The cap is `QUEUE_CAP`, which `knight.toml` `[queue] cap` sets to a whole number from 1 to `QUEUE_CAP_MAX`; an unknown
key or a value out of range refuses every submission (`config_invalid`), naming the file, as `daemons.context_name`
refuses an unknown docker setting.

Each admitted call gets a priority class and its expected seconds, which the queue keeps and nothing after admission
changes (`priority_class`, `call_cost`). A call is P4 when its lane is the OSINT lane or the submission says
`background`, P2 when the submission says `interactive` and the operator sent it, and P3 otherwise; admission never
sets P1. No target text, other call field, model output or loop token chooses a class. The cost is the timeout of the
call's tool profile, read as `estimate.py` reads it, or `profile.DEFAULT_TIMEOUT_SECONDS` when the profile does not
load; a lookup in the OSINT lane costs `OSINT_SECONDS`.

Admission never asks the gate, spends a nonce, takes a claim or looks a name up: `run.execute` and `osint.execute`
keep every check of their own for when the call runs. Of an approval it reads three things: the expiry the document
states; the nonce of a call's own approval, for the call's dedup key; and a batch approval's plan hash
(`plan_sha256`) and the ranks it lists, to match calls to it. It verifies none of them, and it never expands a batch
or opens the nonce ledger. It writes nothing itself. An admitted submission's rows and its
`sched` admit entry go through the commit service, and so does the one `sched` refuse entry of a refused submission.
A refusal is recorded only in a chain the submission's scope verified for, and never in a closed engagement's: a
request whose scope does not verify could name any engagement. The answer is
`{"admitted": [call_id, ...], "sub_id": ..., "refused": [{"index", "reason_code", "reason"}, ...]}`, with every call
in `admitted` or none.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import stat
import tomllib
from dataclasses import dataclass
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePath
from typing import Any

from knight import (approval, audit, batch, decision, dispatch, gate, keystore, osint, paths, profile, queuestore, records,
                    run, sched, scope)
from knight.commitsvc import Bound, CommitService
from knight.queuestore import Row, Submission

QUEUE_CAP = 1000
QUEUE_CAP_MAX = 10000
QUEUE_KEYS = ("cap",)
MAX_CALLS = 10000
# A shape refusal names at most this many calls, so a bad batch of thousands gets an answer of readable size.
MAX_NAMED = 50
# What run.py `_execute` drops from a call before anything reads it, beside `approval`, which the dispatcher reads
# first; and `call_id`, which only knightd mints.
HARNESS_FIELDS = (*run.HARNESS_ONLY, *gate.EMBEDDED_FIELDS, *run.EXEC_FIELDS)
DROPPED = (*HARNESS_FIELDS, "call_id")
REQUEST_KEYS = {"scope", "pub", "batch", "workers", "per_target", "allow_rootful", "calls", "interactive", "background"}
# The expected seconds of a lookup in the OSINT lane, which runs no container.
OSINT_SECONDS = 30
CLASS_NOT_ALLOWED = "class_not_allowed"
FILE_REFUSED = "file_refused"
NO_EVIDENCE_KEY = "no_evidence_key"
# Why the writer card could not be matched when the chain could not be read (records.ChainUnread): its lock was held
# past the wait, or it does not verify.
TRANSIENT = "transient"
CHAIN_BROKEN = "chain_broken"
APPROVAL_INFEASIBLE = "approval_infeasible"
# The least time a call's approval must still have left when the call starts at the latest admission bounds.
APPROVAL_MARGIN_SECONDS = 60
# What a call's content hash leaves out, so the same work in the same run has one dedup key whatever its rank.
NOT_CONTENT = ("rank", "approval", "run_id")
# The most knightd reads of a scope, its signature, its passkey signature or a public key: 256 KiB (kibibytes). The
# largest real scope, examples/scope/lab.yaml, is 1,730 bytes, so a scope a hundred times its size still fits.
SCOPE_FILE_MAX = 256 * 1024
# The most knightd reads of a batch approval: 16 MiB (mebibytes), the intake's largest request. A batch approval for
# MAX_CALLS calls, at about 340 bytes a call, is about 3.4 MB, under a quarter of it.
BATCH_FILE_MAX = 16 * 1024 * 1024
# How knightd opens a file to check it: never through a symlink, never waiting on a FIFO, never taking a terminal.
OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC


class AdmissionError(Exception):
    pass


@dataclass(frozen=True)
class Refusal:
    reason_code: str
    reason: str
    index: int | None = None

    def answer(self) -> dict[str, Any]:
        return {"index": self.index, "reason_code": self.reason_code, "reason": self.reason}


def config_path() -> Path:
    return paths.home() / "knight.toml"


def queue_cap(path: Path | None = None) -> int:
    """The engagement queue cap: `[queue] cap` in knight.toml, else QUEUE_CAP. Raise AdmissionError naming the file
    for an unknown key or a value that is not a whole number from 1 to QUEUE_CAP_MAX."""
    path = path or config_path()
    if not path.exists():
        return QUEUE_CAP
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise AdmissionError(f"cannot read {path}: {exc}") from exc
    if "queue" not in doc:
        return QUEUE_CAP
    table = doc["queue"]
    if not isinstance(table, dict):
        raise AdmissionError(f"{path} [queue] must be a table holding cap, not {table!r}")
    unknown = sorted(set(table) - set(QUEUE_KEYS))
    if unknown:
        raise AdmissionError(f"{path} [queue] holds unknown keys {unknown}; it takes {list(QUEUE_KEYS)}")
    if "cap" not in table:
        return QUEUE_CAP
    value = table["cap"]
    if type(value) is not int or not 1 <= value <= QUEUE_CAP_MAX:
        raise AdmissionError(f"{path} [queue] cap must be a whole number from 1 to {QUEUE_CAP_MAX}, not {value!r}")
    return value


def payload_sha256(calls: list[Any]) -> str:
    """The digest of the calls as sent, which the sched entry keeps in place of the calls."""
    return hashlib.sha256(json.dumps(calls, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def check_call(n: int, call: Any) -> tuple[dict[str, Any] | None, str | None]:
    """Call `n` as the queue keeps it, or why its shape is refused."""
    if not isinstance(call, dict):
        return None, f"call {n} is {type(call).__name__}, and a call is a JSON object"
    lookup = call.get("lane") == osint.LANE
    dropped = (*DROPPED, *profile.dropped_fields(call.get("lane")))
    kept = {k: v for k, v in call.items() if k not in dropped and (lookup or k != "subject_kind")}
    needed = sorted(osint.CALL_FIELDS) if lookup else list(run.required(kept))
    # A cloud-audit call names its subject and no target: the harness sets the subject's host (run.cloud_target).
    if kept.get("lane") == "cloud-audit":
        needed = [f for f in needed if f != "target"]
    missing = [f for f in needed if not isinstance(kept.get(f), str) or not kept[f]]
    if missing:
        return None, f"call {n} is missing {', '.join(missing)}"
    if (wrong := run.subject_problem(kept)) is not None:
        return None, f"call {n}: {wrong}"
    for key in ("engagement", "run_id"):
        if not paths.safe_id(kept[key]):
            return None, f"call {n}: {key} {kept[key]!r} must be letters, digits, dot, dash or underscore"
    return kept, None


def needs_reader(call: dict[str, Any], seen: dict[tuple[Any, Any, Any], bool]) -> bool:
    """Whether the call's profile replays a finding, maps an origin's scripts or pages, or reads a stored capture or an artifact,
    so it needs a reader of sealed evidence, read as run.replay_reader reads it (run.reads_sealed). A profile that does not load is left to run.execute,
    which refuses it."""
    key = (call.get("lane"), call.get("tool"), call.get("profile") or None)
    if key not in seen:
        try:
            prof = profile.load(call["lane"], call["tool"], catalog_profile=call.get("profile") or None)
            seen[key] = run.reads_sealed(prof) or run.maps_origin(prof) or prof.artifact_input is not None
        except (KeyError, TypeError, profile.ProfileError):
            seen[key] = False
    return seen[key]


def _swappable(folder: Path, found: os.stat_result, inside: os.stat_result, what: str) -> str | None:
    """Why another user could swap what `folder` holds, or None. `found` is the folder as lstat saw it, `inside` the
    next part of the path. A folder owned by another user but root, or one its group or others can write, lets them;
    a folder of this user or root with the sticky bit, whose next part is this user's, does not."""
    me = os.geteuid()
    if found.st_uid not in (me, 0):
        return f"{folder}, above {what}, is owned by user {found.st_uid}, who can swap what it holds"
    if found.st_mode & 0o022 and not (found.st_mode & stat.S_ISVTX and inside.st_uid == me):
        return (f"{folder}, above {what}, can be written by users other than {me}, who can swap what "
                f"it holds")
    return None


def folders_problem(path: Path, what: str = "a file knightd reads") -> str | None:
    """Why a folder above `path`, called `what`, lets another user swap it after Knight checks it, or None. Each folder from the
    root down is looked at twice: along the path as given, without following links, and along the path with its links
    resolved, so a link in a safe folder that leads into an unsafe one is refused too. A part that is not there is
    left to `file_problem`, which refuses nothing that is not there."""
    absolute = Path(os.path.abspath(path))
    for walk in (absolute, Path(os.path.realpath(absolute.parent)) / absolute.name):
        parts = walk.parts
        try:
            folder = os.lstat(parts[0])
            for n in range(1, len(parts)):
                inside = os.lstat(Path(*parts[: n + 1]))
                # A link along the path as given is not a folder: the walk along the resolved path looks at where it
                # leads.
                why = _swappable(Path(*parts[:n]), folder, inside, what) if stat.S_ISDIR(folder.st_mode) else None
                if why is not None:
                    return why
                folder = inside
        except FileNotFoundError:
            return None
        except OSError as exc:
            return f"a folder above {path} cannot be looked at: {exc.strerror}"
    return None


def file_problem(path: Path, cap: int) -> str | None:
    """Why knightd will not read `path`, or None when it is a regular file of this user no larger than `cap` bytes, in
    folders no other user can swap it in (`folders_problem`), or is not there (whatever reads it then refuses it by
    name). The path is looked at without following its last part, then opened with OPEN_FLAGS and looked at again, so
    a file swapped between the two is refused too. A swap after this check and before the read is left to the user who
    owns the file and its folders."""
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"{path} cannot be looked at: {exc.strerror}"
    above = folders_problem(path)
    if above is not None:
        return above
    if not stat.S_ISREG(before.st_mode):
        return f"{path} is not a regular file, and knightd reads only regular files"
    try:
        fd = os.open(path, OPEN_FLAGS)
    except OSError as exc:
        return f"{path} cannot be opened without following a link or waiting: {exc.strerror}"
    try:
        found = os.fstat(fd)
    finally:
        os.close(fd)
    if (found.st_dev, found.st_ino) != (before.st_dev, before.st_ino) or not stat.S_ISREG(found.st_mode):
        return f"{path} changed while knightd looked at it"
    if found.st_uid != os.geteuid():
        return f"{path} is owned by user {found.st_uid}, and knightd reads only files of user {os.geteuid()}"
    if found.st_size > cap:
        return f"{path} holds {found.st_size} bytes, and knightd reads at most {cap}"
    return None


def files_problem(scope_path: Path, pub_path: Path, batch_path: Path | None) -> str | None:
    """The first of the files a submission names that knightd will not read, and why; None when it may read them all."""
    named: list[tuple[Path, int]] = [(scope_path, SCOPE_FILE_MAX), (scope.signature_path(scope_path), SCOPE_FILE_MAX),
                                     (scope.passkey_path(scope_path), SCOPE_FILE_MAX), (pub_path, SCOPE_FILE_MAX)]
    if batch_path is not None:
        named.append((batch_path, BATCH_FILE_MAX))
    for path, cap in named:
        why = file_problem(path, cap)
        if why is not None:
            return why
    return None


def _stamp(value: object) -> datetime:
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def window_refusal(verified: dict[str, Any], now: datetime) -> str | None:
    found = verified.get("window")
    window: dict[str, Any] = found if isinstance(found, dict) else {}
    try:
        start, end = _stamp(window["start"]), _stamp(window["end"])
    except (KeyError, TypeError, ValueError):
        return "the scope has no engagement window knightd can read"
    if not start <= now <= end:
        return f"the engagement window runs from {window['start']} to {window['end']}, and it is {now.isoformat()}"
    return None


class Check:
    """One submission on its way through the checks."""

    def __init__(self, request: Any, client: dict[str, Any], commit: CommitService, now: datetime) -> None:
        self.request = request
        self.client = client
        self.commit = commit
        self.now = now
        self.calls: list[Any] = []
        self.engagement: str | None = None
        self.verified: dict[str, Any] | None = None
        self.scope_error: str | None = None
        self.unrecorded: str | None = None
        self.file_error: str | None = None
        self.sha = payload_sha256([])

    def answer(self, refusals: list[Refusal]) -> dict[str, Any]:
        """The answer to a refused submission, after its one sched refuse entry where one may be written."""
        first = refusals[0]
        if self.recordable() and self.engagement is not None:
            try:
                self.commit.refuse(self.engagement, first.reason_code, len(self.calls), self.sha, self.client)
            except Exception:  # noqa: BLE001 - the submission is refused whether or not its entry could be written
                pass
        return {"admitted": [], "sub_id": None, "refused": [r.answer() for r in refusals]}

    def recordable(self) -> bool:
        """Whether a refusal may go in the engagement's chain: the scope verified and names it, and it is not closed."""
        if self.engagement is None or self.verified is None or self.verified.get("engagement") != self.engagement:
            return False
        try:
            return not audit.marker_there(self.engagement)
        except audit.AuditError:
            return False

    def request_refusal(self) -> Refusal | None:
        req = self.request
        if not isinstance(req, dict):
            return Refusal("bad_request", "a submission is a JSON object")
        calls = req.get("calls")
        if not isinstance(calls, list):
            return Refusal("bad_request", "a submission holds its calls as a list under calls")
        if len(calls) > MAX_CALLS:
            return Refusal("request_too_many", f"a submission holds at most {MAX_CALLS} calls, and this one holds {len(calls)}")
        self.calls = calls
        self.sha = payload_sha256(calls)
        self.engagement = self._one_engagement(calls)
        located = self._paths(req)
        if isinstance(located, Refusal):
            return located
        self._verify(*located, Path(req["batch"]) if req.get("batch") is not None else None)
        unknown = sorted(set(req) - REQUEST_KEYS)
        if req.get("allow_rootful") not in (None, False):
            return Refusal("rootful_not_allowed", "knightd runs no call with --allow-rootful; run it in the foreground "
                           "with knight run")
        if unknown:
            return Refusal("bad_request", f"a submission takes {', '.join(sorted(REQUEST_KEYS))}, and not {', '.join(unknown)}")
        found = self._class_refusal(req)
        if found is not None:
            return found
        if not calls:
            return Refusal("bad_request", "the submission holds no call")
        workers, per_target = req.get("workers", dispatch.DEFAULT_WORKERS), req.get("per_target", dispatch.DEFAULT_PER_TARGET)
        if type(workers) is not int or not 1 <= workers <= dispatch.MAX_WORKERS:
            return Refusal("bad_request", f"workers is a whole number from 1 to {dispatch.MAX_WORKERS}")
        if type(per_target) is not int or not 1 <= per_target <= workers:
            return Refusal("bad_request", "per_target is a whole number from 1 to workers")
        return None

    def _class_refusal(self, req: dict[str, Any]) -> Refusal | None:
        for key in ("interactive", "background"):
            if key in req and type(req[key]) is not bool:
                return Refusal("bad_request", f"{key} is true or false")
        if req.get("interactive") and req.get("background"):
            return Refusal("bad_request", "a submission is interactive or background, not both")
        if req.get("interactive") and self.client.get("kind") != "operator":
            return Refusal(CLASS_NOT_ALLOWED, "only the operator submits interactive calls; a submission may say "
                           "background without one")
        return None

    @staticmethod
    def _one_engagement(calls: list[Any]) -> str | None:
        """The one engagement every call names, when they all name the same one that can name a file."""
        named = {c.get("engagement") if isinstance(c, dict) else None for c in calls}
        if len(named) != 1:
            return None
        (only,) = named
        return only if isinstance(only, str) and paths.safe_id(only) else None

    def _paths(self, req: dict[str, Any]) -> tuple[Path, Path] | Refusal:
        for key in ("scope", "pub", "batch"):
            value = req.get(key)
            if value is None and key == "batch":
                continue
            if not isinstance(value, str) or not value:
                return Refusal("bad_request", f"{key} is a path, as a string")
            if not PurePath(value).is_absolute():
                return Refusal("path_not_absolute", f"{key} {value!r} is relative, and knightd cannot know the folder "
                               "it is relative to; send absolute paths")
        return Path(req["scope"]), Path(req["pub"])

    def _verify(self, scope_path: Path, pub_path: Path, batch_path: Path | None) -> None:
        """Verify the scope read only, once closed is known not to stop it and every file it names may be read. A closed
        engagement takes no entry, so its scope is not read; a halted one is refused `halted` whatever its scope says,
        and its scope is still verified, read only, so that refusal may go in the chain it verified for."""
        if self.engagement is not None and self._closed(self.engagement):
            return
        self.file_error = files_problem(scope_path, pub_path, batch_path)
        if self.file_error is not None:
            return
        try:
            self.verified = scope.verify(scope_path, pub_path, read_only=True)
        except scope.Unrecorded as exc:
            self.unrecorded = str(exc)
        except (scope.ScopeError, OSError, ValueError) as exc:
            self.scope_error = str(exc)

    @staticmethod
    def _closed(engagement: str) -> bool:
        try:
            return audit.marker_there(engagement)
        except audit.AuditError:
            # The engagement check refuses it by name.
            return True

    def call_refusals(self) -> tuple[list[dict[str, Any]], list[Refusal]]:
        kept: list[dict[str, Any]] = []
        refusals: list[Refusal] = []
        engagement: str | None = None
        for n, call in enumerate(self.calls):
            doc, why = check_call(n, call)
            if doc is not None and engagement is not None and doc["engagement"] != engagement:
                why = f"call {n} is for engagement {doc['engagement']}, and the submission for {engagement}"
                doc = None
            if doc is None:
                if len(refusals) < MAX_NAMED:
                    refusals.append(Refusal("shape", why or f"call {n} is refused", n))
                continue
            engagement = engagement or doc["engagement"]
            kept.append(doc)
        return kept, refusals

    def engagement_refusal(self, engagement: str) -> Refusal | None:
        try:
            if audit.marker_there(engagement):
                return Refusal("closed", f"engagement {engagement} is closed and takes no call")
            if audit.halt_there(engagement):
                return Refusal("halted", f"engagement {engagement} is halted; knight resume lifts a halt")
        except audit.AuditError as exc:
            return Refusal("shape", str(exc))
        if self.verified is not None:
            why = window_refusal(self.verified, self.now)
            if why:
                return Refusal("window_closed", why)
        return None

    def scope_refusal(self, engagement: str) -> Refusal | None:
        if self.file_error is not None:
            return Refusal(FILE_REFUSED, self.file_error)
        if self.unrecorded is not None:
            return Refusal("scope_unrecorded", f"{self.unrecorded}; knightd verifies scopes read only, so submit again "
                           "once it is recorded")
        if self.verified is None:
            return Refusal("scope_invalid", f"the scope does not verify: {self.scope_error}")
        named = self.verified.get("engagement")
        if named != engagement:
            return Refusal("scope_invalid", f"the scope is for engagement {named}, and the calls are for {engagement}")
        return None


def submit(request: Any, client: dict[str, Any], commit: CommitService, now: datetime | None = None) -> dict[str, Any]:
    """Admit `request` whole through `commit`, or refuse it whole; return the answer for the client."""
    check = Check(request, client, commit, now or datetime.now(UTC))
    first = check.request_refusal()
    if first is not None:
        return check.answer([first])
    kept, shapes = check.call_refusals()
    if shapes:
        return check.answer(shapes)
    seen: dict[tuple[Any, Any, Any], bool] = {}
    readers = [Refusal("needs_reader", f"call {n} {'reads an artifact' if call.get('lane') == profile.ARTIFACT_LANE else 'replays a finding or maps an origin'} "
                       "from the engagement's sealed evidence, and knightd holds no passphrase to read it; run it in the foreground "
                       "with knight run", n)
               for n, call in enumerate(kept) if needs_reader(call, seen)]
    if readers:
        return check.answer(readers[:MAX_NAMED])
    engagement = kept[0]["engagement"]
    for step in (check.engagement_refusal, check.scope_refusal):
        found = step(engagement)
        if found is not None:
            return check.answer([found])
    try:
        cap = queue_cap()
    except AdmissionError as exc:
        return check.answer([Refusal("config_invalid", str(exc))])
    unfinished = sum(n for state, n in commit.counts(engagement).items() if state in queuestore.UNFINISHED)
    if unfinished + len(kept) > cap:
        return check.answer([Refusal("queue_cap", f"engagement {engagement} has {unfinished} unfinished calls, and these "
                                     f"{len(kept)} would pass its queue cap of {cap}")])
    try:
        card = records.queue_card(engagement)
    except records.ChainUnread as exc:
        return check.answer([chain_refusal(engagement, exc)])
    except records.RecordError as exc:
        return check.answer([Refusal(NO_EVIDENCE_KEY, no_key_reason(engagement, exc))])
    # A cloud-audit call keeps the target the scope gives its subject (run.cloud_target) from here, so its queue row's
    # per-host slot, its dedup key and the document the scheduler keys by all name that host, never the target its
    # caller sent.
    kept = [run.cloud_target(call, check.verified if check.verified is not None else {}) for call in kept]
    feasible = feasibility(check, kept, engagement, card)
    if isinstance(feasible, Refusal):
        return check.answer([feasible])
    expiries, bound = feasible
    return admit(check, kept, engagement, cap, card, expiries, bound)


@dataclass(frozen=True)
class Expiry:
    """When a call's approval ends: `stamp` as the approval writes it, `at` as a time, and the rank a batch approval
    gives the call, or None for the call's own approval."""
    stamp: str
    at: datetime
    rank: int | None = None


def expiry_time(value: Any) -> datetime | None:
    """`value` as a time when it is a real time written as approval.STAMP writes one, else None."""
    if not isinstance(value, str) or not queuestore.EXPIRY.fullmatch(value):
        return None
    try:
        return datetime.strptime(value, approval.STAMP).replace(tzinfo=UTC)
    except ValueError:
        return None


def unreadable(n: int, what: str, value: Any) -> Refusal:
    return Refusal(APPROVAL_INFEASIBLE, f"call {n}: {what} expires at {value!r}, which is not a time admission can "
                   "read; an approval's expiry is written YYYY-MM-DDTHH:MM:SSZ, in UTC", n)


def call_expiries(kept: list[dict[str, Any]], batch_path: str | None) -> list[Expiry | None] | Refusal:
    """Each call's expiry (module docstring, step 10), or the refusal of the first call whose expiry cannot be read. A
    batch approval that does not load gives no call an expiry: the pump refuses it when it reads it."""
    loaded: dict[str, Any] | None = None
    if batch_path is not None:
        try:
            loaded = batch.load(Path(batch_path))
        except batch.BatchError:
            loaded = None
    items = loaded.get("items") if loaded is not None else None
    listed = {i["rank"] for i in items if isinstance(i, dict) and type(i.get("rank")) is int} \
        if isinstance(items, list) else set()
    found: list[Expiry | None] = []
    for n, call in enumerate(kept):
        own = call.get("approval")
        if own is not None:
            # A call carrying its own approval runs under it alone: the run refuses one that also has a batch.
            if not isinstance(own, dict) or "expires" not in own:
                found.append(None)
                continue
            at = expiry_time(own["expires"])
            if at is None:
                return unreadable(n, "its approval", own["expires"])
            found.append(Expiry(own["expires"], at))
            continue
        try:
            ref = decision.plan_ref(call)
        except decision.DecisionError:
            ref = None
        if loaded is None or ref is None or ref["sha256"] != loaded.get("plan_sha256") or ref["rank"] not in listed:
            found.append(None)
            continue
        at = expiry_time(loaded.get("expires"))
        if at is None:
            return unreadable(n, f"the batch approval {batch_path}, which approves its rank {ref['rank']},",
                              loaded.get("expires"))
        found.append(Expiry(loaded["expires"], at, ref["rank"]))
    return found


def latest_starts(now: datetime, calls: Sequence[tuple[str | None, int]], queued: Sequence[tuple[str, str | None, int]],
                  engagement: str, workers: int, slots: int, per_target: int) -> list[datetime]:
    """The latest each of `calls`, each its target alias and cost in the scheduler's order, may start: `now`, plus the
    cost of every row in `queued` and of the calls before it shared over `min(workers, slots)`, plus the cost of the
    engagement's rows and earlier calls on its alias shared over `per_target`. Nothing but the arguments is read."""
    width = min(workers, slots)
    ahead = sum(cost for _, _, cost in queued)
    same: dict[str, int] = {}
    for named, alias, cost in queued:
        if named == engagement and alias is not None:
            same[alias] = same.get(alias, 0) + cost
    earlier = 0
    found = []
    for alias, cost in calls:
        on_target = same.get(alias, 0) if alias is not None else 0
        found.append(now + timedelta(seconds=(ahead + earlier) / width + on_target / per_target))
        earlier += cost
        if alias is not None:
            same[alias] = on_target + cost
    return found


def feasibility(check: Check, kept: list[dict[str, Any]], engagement: str,
                card: keystore.WriterCard) -> tuple[list[str | None], Bound | None] | Refusal:
    """Each call's expiry as its row keeps it and the approval bound the commit service asks again inside the insert
    (None when no call has an expiry), or the refusal of a submission whose approved calls cannot all start before
    their approvals expire (module docstring, step 10)."""
    req: dict[str, Any] = check.request
    found = call_expiries(kept, req.get("batch"))
    if isinstance(found, Refusal):
        return found
    if all(e is None for e in found):
        return [None] * len(kept), None
    try:
        slots = sched.configured_slots()
    except sched.SchedError as exc:
        return Refusal("config_invalid", str(exc))
    operator = check.client.get("kind") == "operator"
    # The scheduler's order: by rank for the operator, then by index.
    order = sorted(range(len(kept)), key=lambda n: (dispatch._rank(kept[n]) if operator else dispatch.UNRANKED, n))
    costs: dict[tuple[Any, Any, Any], profile.Profile | None] = {}
    calls = [(records.queue_alias(card, dispatch._key(kept[n])), call_cost(kept[n], costs)) for n in order]
    workers = req.get("workers", dispatch.DEFAULT_WORKERS)
    per_target = req.get("per_target", dispatch.DEFAULT_PER_TARGET)
    margin = timedelta(seconds=APPROVAL_MARGIN_SECONDS)
    expiries = found

    def missing(queued: list[tuple[str, str | None, int]]) -> Refusal | None:
        starts = latest_starts(check.now, calls, queued, engagement, workers, slots, per_target)
        latest = dict(zip(order, starts, strict=True))
        fits = [e is None or latest[n] + margin <= e.at for n, e in enumerate(expiries)]
        for n in order:
            missed = expiries[n]
            if missed is not None and not fits[n]:
                return Refusal(APPROVAL_INFEASIBLE, infeasible_reason(n, missed, expiries, latest[n], fits), n)
        return None

    def bound(queued: list[tuple[str, str | None, int]]) -> tuple[str, str, int | None] | None:
        refusal = missing(queued)
        return None if refusal is None else (refusal.reason_code, refusal.reason, refusal.index)

    first = missing(check.commit.unfinished_costs())
    if first is not None:
        return first
    return [e.stamp if e is not None else None for e in found], bound


def infeasible_reason(n: int, missed: Expiry, found: list[Expiry | None], latest: datetime, fits: list[bool]) -> str:
    """Why call `n`, whose approval ends at `missed`, cannot start in time, and the wave that can: the fitting calls
    from the first approved one, by rank for a batch and by index for calls with their own approvals, up to the first
    that does not fit."""
    named = f"call {n}" if missed.rank is None else f"call {n} (rank {missed.rank})"
    head = (f"{named} may start as late as {latest.strftime(approval.STAMP)}, and its approval expires at "
            f"{missed.stamp}, without the {APPROVAL_MARGIN_SECONDS} seconds admission keeps between the two; ")
    if missed.rank is not None:
        by_rank = sorted((e.rank, m) for m, e in enumerate(found) if e is not None and e.rank is not None)
        ranks: list[int] = []
        for rank, m in by_rank:
            if not fits[m]:
                break
            if rank not in ranks:
                ranks.append(rank)
        if not ranks:
            return head + ("no rank the batch approves can start in time; sign the plan again with knight approve "
                           "--plan once the work ahead has gone down")
        span = f"rank {ranks[0]}" if len(ranks) == 1 else f"ranks {ranks[0]} to {ranks[-1]}"
        return head + (f"sign {span} now with knight approve --plan and --ranks {','.join(map(str, ranks))}, and the "
                       "rest later")
    indexes: list[int] = []
    for m, e in enumerate(found):
        if e is None or e.rank is not None:
            continue
        if not fits[m]:
            break
        indexes.append(m)
    if not indexes:
        return head + ("no call with its own approval can start in time; sign their approvals again once the work "
                       "ahead has gone down")
    span = f"call {indexes[0]}" if len(indexes) == 1 else f"calls {indexes[0]} to {indexes[-1]}"
    return head + f"submit {span} now, and the rest once their approvals are signed again later"


def chain_refusal(engagement: str, exc: records.ChainUnread) -> Refusal:
    """The refusal of a submission whose writer card could not be matched because the chain could not be read: its
    lock held past the wait is `transient`, and a chain that does not verify is `chain_broken`. Neither says the
    engagement has no key."""
    if exc.transient:
        return Refusal(TRANSIENT, f"the audit chain of {engagement} was held by another writer past the wait "
                       f"({exc.cause}), so its evidence key could not be read; submit again")
    return Refusal(CHAIN_BROKEN, f"the audit chain of {engagement} does not verify ({exc.cause}), so its evidence key "
                   f"cannot be matched; mend it with knight audit repair {engagement}")


def no_key_reason(engagement: str, exc: Exception) -> str:
    """Why a submission for an engagement with no evidence key here is refused, naming what makes the key under the
    custody kind knight.toml names: `knight run --detach` under file custody, `knight evidence migrate` under
    passphrase custody, and both when the kind cannot be read. knightd never makes a key itself."""
    migrate = records.migrate_command(engagement)
    try:
        kind: str | None = keystore.configured().kind
    except keystore.KeystoreError:
        kind = None
    if kind == keystore.FileCustody.kind:
        how = "under file custody, submit with knight run --detach, which makes it first as a run in the foreground does"
    elif kind == keystore.PassphraseCustody.kind:
        how = f"under passphrase custody, make it with the operator there: {migrate}"
    else:
        how = f"under file custody, submit with knight run --detach; under passphrase custody, run {migrate}"
    return (f"engagement {engagement} has no evidence key its call documents can be sealed under, and knightd never "
            f"makes one ({exc}); {how}")


def dedup_identity(call: dict[str, Any]) -> dict[str, Any]:
    """What makes two submissions the same call (design section 5.1): the plan and rank of a call
    `decision.plan_ref` names; else the nonce of the call's own approval; else its run id and the hash of its
    document without `NOT_CONTENT`, in canonical JSON. A plan reference of the wrong shape is no plan reference here:
    the run refuses it."""
    try:
        ref = decision.plan_ref(call)
    except decision.DecisionError:
        ref = None
    if ref is not None:
        return {"plan": ref["sha256"], "rank": ref["rank"]}
    approval = call.get("approval")
    if isinstance(approval, dict) and isinstance(approval.get("nonce"), str) and approval["nonce"]:
        return {"nonce": approval["nonce"]}
    content = {k: v for k, v in call.items() if k not in NOT_CONTENT}
    canonical = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return {"run_id": call["run_id"], "content_sha256": hashlib.sha256(canonical).hexdigest()}


def admit(check: Check, kept: list[dict[str, Any]], engagement: str, cap: int,
          card: keystore.WriterCard, expiries: list[str | None], bound: Bound | None = None) -> dict[str, Any]:
    """Seal each call document under `card` and hand the rows to the commit service, which checks the cap and asks
    `bound`, the approval bound, again inside the insert. Each row keeps its call's approval expiry from `expiries`."""
    req: dict[str, Any] = check.request
    sub_id = secrets.token_hex(16)
    profiles: dict[tuple[Any, Any, Any], profile.Profile | None] = {}
    # Only the operator orders calls. A rank another client sends is treated as absent: its row holds none, the
    # scheduler reads none from its document (sched.py), and the admit entry counts the ranks so ignored. The document
    # keeps the rank, which a batch approval matches on.
    operator = check.client.get("kind") == "operator"
    ignored = 0 if operator else sum(1 for call in kept if _rank(call) is not None)
    rows = []
    for n, call in enumerate(kept):
        call_id = secrets.token_hex(16)
        rows.append(Row(
            call_id=call_id, sub_id=sub_id, idx=n, engagement=engagement, run_id=call["run_id"], lane=call["lane"],
            tool=call["tool"], rank=_rank(call) if operator else None,
            # The document as JSON with sorted keys, sealed for this call: queue.db never holds it in plaintext.
            payload=records.seal_payload(card, call_id, json.dumps(call, sort_keys=True).encode("utf-8")),
            # Every new row waits until the pump takes its submission up and hands it to the scheduler.
            wait_reason=queuestore.BEHIND_SUBMISSION,
            priority_class=priority_class(call, req, check.client), cost=call_cost(call, profiles),
            target_alias=records.queue_alias(card, dispatch._key(call)),
            dedup_key=records.queue_dedup(card, dedup_identity(call)), approval_expires=expiries[n]))
    sub = Submission(sub_id=sub_id, engagement=engagement, run_ids=tuple(sorted({r.run_id for r in rows})),
                     scope_path=req["scope"], pub_path=req["pub"], batch_path=req.get("batch"),
                     workers=req.get("workers", dispatch.DEFAULT_WORKERS),
                     per_target=req.get("per_target", dispatch.DEFAULT_PER_TARGET), client_kind=check.client["kind"],
                     payload_sha256=check.sha, admitted_at="", ranks_ignored=ignored)
    answer = check.commit.admit(sub, rows, cap, check.client, ranks_ignored=ignored, bound=bound)
    if not answer.admitted:
        # The commit service wrote the refusal's entry, when it could; nothing more is written here.
        refusal = Refusal(answer.reason_code or "refused", answer.reason or "the commit service refused the submission",
                          answer.index)
        return {"admitted": [], "sub_id": None, "refused": [refusal.answer()]}
    return {"admitted": [r.call_id for r in rows], "sub_id": sub_id, "refused": []}


def priority_class(call: dict[str, Any], req: dict[str, Any], client: dict[str, Any]) -> str:
    """The class of a call admission takes: P4 for a lookup in the OSINT lane or a background submission, P2 for an
    interactive submission the operator sent, P3 otherwise. Only the call's lane is read from the call."""
    if call.get("lane") == osint.LANE or req.get("background") is True:
        return "P4"
    if req.get("interactive") is True and client.get("kind") == "operator":
        return "P2"
    return "P3"


def call_cost(call: dict[str, Any], seen: dict[tuple[Any, Any, Any], profile.Profile | None]) -> int:
    """The seconds a call is expected to hold a slot: its tool profile's time limit for its mode at the default
    rate, read through `profile.load` as `estimate.py` reads it; `profile.DEFAULT_TIMEOUT_SECONDS` when the profile does not load; `OSINT_SECONDS` for a
    lookup."""
    if call.get("lane") == osint.LANE:
        return OSINT_SECONDS
    key = (call.get("lane"), call.get("tool"), call.get("profile") or None)
    unread = (KeyError, TypeError, ValueError, profile.ProfileError)
    if key not in seen:
        try:
            seen[key] = profile.load(call["lane"], call["tool"], catalog_profile=call.get("profile") or None)
        except unread:
            seen[key] = None
    prof = seen[key]
    if prof is None:
        return profile.DEFAULT_TIMEOUT_SECONDS
    try:
        # At the default rate, since the queue holds no scope. A mode that names no attempts costs the profile's timeout.
        return prof.time_limit(call.get("inputs") or {}, profile.DEFAULT_RATE)
    except unread:
        return profile.DEFAULT_TIMEOUT_SECONDS


def _rank(call: dict[str, Any]) -> int | None:
    rank = call.get("rank")
    return rank if type(rank) is int and 1 <= rank <= dispatch.MAX_RANK else None

