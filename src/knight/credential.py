"""Run credentials: a batch's authority to keep starting calls, minutes at a time.

A batch gets a credential that lives 15 minutes. Every minute the harness
renews it, and only after it checks, each time: the scope file still
verifies, the clock is inside the engagement window, the engagement is not
halted, and the run has made no refused call since the last renewal. A
refused osint lookup counts as a refused call. A refusal at a flagged decoy
only stops its lane, as dispatch.py says, so it is not counted, and neither
is a refusal that only follows a stopped lane, a stopped run, a lost plan
claim or a source that answered 403 or 429, nor a lab name Knight would not
look up on a Docker Engine too old for a guarded lookup, nor a target
refused as untested in a family it cannot connect over (a family 4 call's
name with only IPv6 addresses, or a family 6 call with no IPv6 path or no
family 6 arguments in its profile), nor a call on knight-net that Knight
itself keeps in the lab (run.NET_OFF_LAB_OWN): the marks in
UNCOUNTED. A name off the lab refused at its lookup or its screen is
counted, unless a decoy among its answers stopped the lane. A refusal also
carries its failure class, and one Knight's own
infrastructure caused, a Docker daemon that does not answer, a gate that
cannot answer or an owner's proof Knight could not check, is never counted
(failure.counted, decision 0039).

The refusals are counted from the verified audit chain, by sequence number:
the `credential_renew` entry is written with a check that reads the whole
chain under its write lock and counts every refusal of the run after the
entry that issued the credential in use, so no refusal can land between the
count and the renewal, and the clock plays no part. A chain that does not
verify revokes the credential, as any failed check does, and workers start
no further calls. Every issue, renewal and revocation goes into the audit
chain; a revocation the chain cannot take still holds in memory. A halt
revokes at once, because a credential checks the halt file every time it is
used, and so does the end of the window, which it checks against the last
scope that verified. A revocation also pauses the run's ids in every
process until the operator acknowledges it (audit.paused). An owner's proof
that held and could not be checked again within decision 0014's bound
revokes with `kills` and the cause `proof_stale` (authorize.py): the
engagement's running containers are killed, and a call whose tool that kill
ended asks `killed` once and is recorded halted with the cause.

A renewal that fails on Knight's own infrastructure, a chain write or a scope
read that raised OSError or a chain lock that stayed held (audit.LockTimeout),
is recorded as `credential_renew_failed` and tried again after 1, 5 and 15
seconds (RENEW_RETRY_SECONDS); a failure after the last pause revokes with its
reason. Every other failed check revokes at once.

A tool's timeout is cut to the seconds left before the window ends
(container.capped, measured once the tool's guard is up), so no tool runs past
the window, a tool whose guard comes up after the end never starts, and a tool killed there is
recorded halted with the cause `window_closed`.

Lanes never renew their own credentials; only this harness does.
"""

from __future__ import annotations

import contextlib
import functools
import secrets
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from knight import audit, doh, failure
from knight import scope as scope_file

LIFETIME = timedelta(minutes=15)
RENEW_EVERY = timedelta(minutes=1)
# The cause on a call whose tool ran into the window end and was killed there (container.RunError window_cut).
WINDOW_CLOSED = "window_closed"
# Refusals no target caused here, left uncounted at renewal: a plan's bookkeeping refused it, a decoy stopped its lane,
# it only follows a stopped lane, run or source (a 403 or 429 from the source itself), Knight would not look its lab
# name up, Knight does not connect over its address family yet, or Knight keeps the call in the lab. Each mark's failure
# class is in failure.MARKS.
UNCOUNTED = tuple(failure.MARKS)
# The pauses before each retry of a renewal that failed on Knight's own infrastructure (TRANSIENT). The failure after
# the last pause revokes the credential with its reason.
RENEW_RETRY_SECONDS = (1, 5, 15)
# What a call is refused with when the operator signed another scope while it got ready (RunCredential.moved).
SCOPE_MOVED = "the scope was signed again while this call got ready, so it was not started; run it again"
# How often a call that waits for another reader of the scope looks whether the run was stopped meanwhile.
TURN_LOOK_SECONDS = 0.1
# How long the end of a run waits for a renewal under way.
RENEWER_END_SECONDS = 5
# How long the end of a run waits for a kill still under way, a lane's or a proof's stop with its entries.
# Each part of those has a limit of its own, and the longest stop they allow comes to about 545 seconds, so only one
# that broke its own limits is cut off here.
STOP_END_SECONDS = 600
# What a renewal retries: OSError from a chain write or a scope read, and a chain lock that stayed held. The owner's
# proof needs no entry here: Prover.check turns authorize.ProofUnknown into an unknown answer, which Prover.recheck
# asks again itself within decision 0014's bound, so it never reaches renew.
TRANSIENT = (OSError, audit.LockTimeout)


# Each run credential this process made, as "run <ids> of engagement <id>". A process that made one runs the run loop,
# and supply.consent never takes --accept-lock from it: the flag consents only from an operator command (owner answers
# of 2026-11-03, third set). It is never emptied, so a revoked, ended or expired credential still counts.
_ISSUED: list[str] = []


def issued_here() -> list[str]:
    """Each run credential this process made or tried to make, revoked, ended and expired ones too."""
    return list(_ISSUED)


class CredentialError(Exception):
    """The run credential has expired or been revoked."""


class CredentialExpired(CredentialError):
    """The run credential ran out, and nothing revoked it."""


class _Transient(Exception):
    """One renewal attempt failed on Knight's own infrastructure; renew records it and tries again."""

    def __init__(self, reason: str, failure_class: str) -> None:
        super().__init__(reason)
        self.reason = reason
        self.failure_class = failure_class


def _transient(what: str, exc: BaseException) -> _Transient:
    # Every reason here reaches the audit chain. A scope check reaches the owner's proof and the libraries under it,
    # whose exceptions Knight did not write, so each is named by its type, its number and its hash (doh._failure), never
    # its text. A chain lock that stayed held is Knight's own error and keeps its words (_verified_again, _renew_once).
    return _Transient(f"{what}: {doh._failure(exc)}", failure.of_error(exc, failure.INFRA_TRANSIENT))


def _now() -> datetime:
    return datetime.now(UTC)


def _stamp(value: object) -> datetime:
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def _in_window(scope: dict[str, Any], now: datetime) -> bool:
    try:
        start = _stamp(scope["window"]["start"])
        end = _stamp(scope["window"]["end"])
    except (KeyError, TypeError, ValueError):
        return False
    return start <= now <= end


def in_window(scope: dict[str, Any]) -> bool:
    """Whether now is inside the scope's signed window; False for one Knight cannot read."""
    return _in_window(scope, _now())


def window_end(scope: dict[str, Any]) -> datetime | None:
    """When the scope's engagement window ends, or None when it has no end Knight can read."""
    try:
        return _stamp(scope["window"]["end"])
    except (KeyError, TypeError, ValueError):
        return None


class RunCredential:
    def __init__(self, engagement: str, run_ids: set[str], recheck: Callable[[], dict[str, Any]], scope: dict[str, Any] | None = None) -> None:
        """`recheck` re-verifies the scope file from disk and returns it, or raises. `scope`, the verified scope, sets the window."""
        self.engagement = engagement
        self.run_ids = set(run_ids)
        self.run_id = ",".join(sorted(self.run_ids))
        self._recheck = recheck
        # One reader of the scope file at a time: the renewal and each call read it through the same checks (_read).
        self._reading = threading.Lock()
        # Held by the one worker that renews a credential a sleep let run out (may_start).
        self._late = threading.Lock()
        self.scope = scope
        # Held through a renewal, its wait for the chain's lock included.
        self._lock = threading.Lock()
        # Held only to read or set the scope and the two below, never while anything is written, so a revocation waits for nothing.
        self._state = threading.Lock()
        # Held through the write of the revocation's entry, so the renewal and the run's end never both write it.
        self._writing = threading.Lock()
        self.revoked_reason: str | None = None
        # (cause, reason) when a revocation also killed the run's running containers (revoke kills=True); see killed.
        self._killed: tuple[str, str] | None = None
        # What the revocation's entry says besides its token, the token it was last written for, and whether the chain
        # still owes the entry (write_owed).
        self._revocation: dict[str, Any] = {}
        self._revoked_token: str | None = None
        self.owes = False
        # Asks the owner's side about a scope behind a revocation of this engagement's run, and may kill what runs; it never
        # raises. The dispatcher points it at the run's prover (authorize.Prover.ask_behind).
        self.owners_side: Callable[[dict[str, Any], str], None] | None = None
        # Set when the run ends (end); it wakes a renewal waiting to ask about an owner's proof again (wait, ended).
        self._ended = threading.Event()
        self.token = ""
        self.expires = _now()
        self.renewed_at = _now()
        # The seq of the chain entry that issued the credential in use; the next renewal counts refusals after it.
        self.issued_seq = -1
        _ISSUED.append(f"run {self.run_id} of engagement {engagement}")
        # A closed engagement takes no run: refused under the chain's lock before the issue entry, so a run on it writes
        # nothing, where it once wrote this entry and then the revocation, a new pause and hold on a closed chain.
        self._issue("issue", audit.not_closed(engagement))

    def _issue(self, kind: str, check: Callable[[list[dict[str, Any]]], str | None] | None = None) -> None:
        """Write the issue or renewal entry, then take its token, its times and its seq; nothing changes if the chain refuses it."""
        token = secrets.token_urlsafe(24)
        renewed = _now()
        expires = renewed + LIFETIME
        entry = audit.append(
            self.engagement,
            f"credential_{kind}",
            {"run_id": self.run_id, "token_id": token[:8], "replaces": self.token[:8] or None, "expires": expires.isoformat()},
            check,
        )
        self.token, self.renewed_at, self.expires, self.issued_seq = token, renewed, expires, entry["seq"]

    def revoke(self, reason: str, kills: bool = False, cause: str | None = None, after: Callable[[], None] | None = None) -> None:
        """Revoke for good. Never raises: the revocation holds in memory even when the chain cannot take its entry.

        `after`, when given, is called once the revocation holds in memory and before its entry is written, for a kill
        that must wait for no lock (authorize.Prover._stop). It is called for a credential revoked before as well.

        `kills` says the revocation also kills the run's running containers, for `cause` (`proof_stale` when an
        owner's proof could not be checked within decision 0014's bound), so a call whose tool that kill ended is
        recorded halted with the cause (killed), never as a tool that failed.
        """
        with self._state:
            if kills and self._killed is None:
                self._killed = (cause or "credential_revoke", reason)
            first = self.revoked_reason is None
            if first:
                self.revoked_reason = reason
                self._revocation = {"reason": reason, **({"kills": True, "cause": cause} if kills else {})}
                self.owes = True
        if after is not None:
            after()
        if not first:
            return
        try:
            self.write_owed()
        except Exception:  # noqa: BLE001, S110 - a chain that cannot take the entry must not keep the credential alive
            pass

    def write_owed(self) -> None:
        """Write the revocation's entry when the chain has not taken it yet: as the credential is revoked, and once more
        as the run ends (authorize.Prover.finish). Raises what the chain raises; the entry is then still owed."""
        # A write that keeps to its own limit is over by then. One that hangs must not hold the end of the run.
        if not self._writing.acquire(timeout=audit.LOCK_SECONDS + RENEWER_END_SECONDS):
            raise audit.LockTimeout("another thread is still writing the run credential's revocation")
        try:
            with self._state:
                if not self.owes:
                    return
                token = self.token[:8]
            audit.append(self.engagement, "credential_revoke", {"run_id": self.run_id, "token_id": token, **self._revocation})
            with self._state:
                self.owes, self._revoked_token = False, token
        finally:
            self._writing.release()

    def killed(self) -> tuple[str, str] | None:
        """The cause and the reason when a revocation killed the run's running work, else None: the dispatcher's run_killed."""
        with self._state:
            return self._killed

    def wait(self, seconds: float) -> bool:
        """Wait up to `seconds`; True when the run ended meanwhile (authorize.Prover.wait)."""
        return self._ended.wait(seconds)

    def ended(self) -> bool:
        """Whether the run is over, so no verdict on an owner's proof may revoke or kill for it (authorize.Prover.ended)."""
        return self._ended.is_set()

    def end(self) -> None:
        """The run is over: a renewal waiting to ask about an owner's proof again stops waiting and gives no verdict."""
        self._ended.set()

    def check(self) -> None:
        """Raise unless the credential may start a call right now."""
        if self.revoked_reason is not None:
            raise CredentialError(f"run credential revoked: {self.revoked_reason}")
        if audit.halted(self.engagement):
            self.revoke("engagement halted")
            raise CredentialError("run credential revoked: engagement halted")
        # Every verified scope has a window (the schema requires it); renewal refuses one it cannot read.
        if self.scope is not None and "window" in self.scope and not _in_window(self.scope, _now()):
            self.revoke("outside the engagement window")
            raise CredentialError("run credential revoked: outside the engagement window")
        if _now() > self.expires:
            raise CredentialExpired("run credential expired")

    def may_start(self) -> None:
        """check() for a call a worker is about to start, with one renewal first when the credential only ran out.

        The renewer waits on the monotonic clock, which stands still while the machine sleeps, and the credential's life is counted by
        the wall clock. So for up to RENEW_EVERY after a long sleep the credential is out though nothing is wrong, and every call left
        in the queue was refused within that time. The renewal here is the renewer's own and asks everything that one asks. check() is
        asked again after it, so no call starts on a credential that was not renewed, and one that was revoked is never renewed."""
        try:
            self.check()
        except CredentialExpired:
            # One worker renews and the others find it renewed.
            with self._late:
                with contextlib.suppress(CredentialExpired):
                    return self.check()
                self.renew()
                self.check()

    def stopped(self) -> str | None:
        """Why no call may start now, or None; for checks that must not raise."""
        try:
            self.check()
        except CredentialError as exc:
            return str(exc)
        return None

    def _refused_since_renewal(self) -> int:
        """The count the next renewal would make now, from a verified read of the chain (the renewal itself counts under the write lock)."""
        return refused_since(audit.entries(self.engagement), self.run_ids, self.issued_seq)

    def renew(self) -> bool:
        """Run every check; issue a fresh credential if they pass, revoke if any fails.

        A check that fails on Knight's own infrastructure (TRANSIENT) is recorded as `credential_renew_failed`, best
        effort, and the renewal is tried again after each pause in RENEW_RETRY_SECONDS. The pauses hold no lock and
        are the credential's own wait, so end() cuts one short, and an ended run is neither retried nor revoked. A
        failure after the last pause revokes with its reason. A halt, a closed window, a scope that no longer
        verifies, a counted refusal and a chain that does not verify revoke at once.
        """
        for attempt, pause in enumerate((*RENEW_RETRY_SECONDS, None), start=1):
            try:
                return self._renew_once()
            except _Transient as exc:
                if self.revoked_reason is not None:
                    # The check stopped the run, and what failed is an entry of that stop, which the run's end tries again.
                    return False
                self._renew_failed(attempt, exc)
                if pause is None:
                    self.revoke(f"the run credential could not be renewed after {attempt} tries: {exc.reason}", after=self._asks())
                    return False
                if self.wait(pause):
                    return False
        return False

    def _renew_failed(self, attempt: int, exc: _Transient) -> None:
        """Record one failed attempt. Best effort: a chain that cannot take the entry delays no retry and no revocation."""
        try:
            audit.append(self.engagement, "credential_renew_failed", {"run_id": self.run_id, "token_id": self.token[:8], "attempt": attempt, "reason": exc.reason, "failure_class": exc.failure_class})
        except Exception:  # noqa: BLE001, S110 - the retry and the revocation never depend on this entry
            pass

    def in_force(self) -> dict[str, Any]:
        """The signed scope as its file says now, for a call about to start, through every check a renewal makes of it (_read).

        A scope signed again while the run goes on, one that takes a host out among them, reaches the next call this way and
        not only the credential's window. Raises CredentialError when the read revoked the credential or
        the run is over. A read that fails on Knight's own infrastructure is tried again as a renewal's is."""
        for attempt, pause in enumerate((*RENEW_RETRY_SECONDS, None), start=1):
            try:
                scope = self._read()
            except _Transient as exc:
                if self.revoked_reason is not None:
                    # As in renew: the check stopped the run, and what failed is an entry of that stop.
                    break
                self._renew_failed(attempt, exc)
                if pause is None:
                    self.revoke(f"the scope could not be read for a call after {attempt} tries: {exc.reason}", after=self._asks())
                elif self.wait(pause):
                    raise CredentialError("the run is over, so no call starts") from exc
                continue
            if scope is not None:
                return scope
            break
        raise CredentialError(f"run credential revoked: {self.revoked_reason}")

    def moved(self, judged: dict[str, Any]) -> tuple[str, bool] | None:
        """Why a call judged under the scope `judged` must not start, asked once more when what it needs is ready, since an image can
        take half an hour to build: its words, and whether the run itself is over. None when the scope file still says the same. A
        scope signed anew with the same content is the same one. It reads the file as in_force does, so it can write a proof's entry
        and is never asked under the chain's lock."""
        try:
            now = self.in_force()
        except CredentialError as exc:
            return str(exc), True
        return None if scope_file.canonical_bytes(now) == scope_file.canonical_bytes(judged) else (SCOPE_MOVED, False)

    def _read(self) -> dict[str, Any] | None:
        """The scope file verified again, for this engagement, inside its window and not halted; None when it is not and the
        credential is revoked for it, or was before; raises _Transient for a failure of Knight's own. The scope it returns is
        kept as the credential's own before another reader starts, so an older read never takes the place of a newer one."""
        if not self._turn():
            return None
        try:
            if self.revoked_reason is not None:
                return None
            scope = self._verified_again()
            if scope is None:
                return None
            reason = None
            if scope.get("engagement", self.engagement) != self.engagement:
                reason = "the scope file is now for another engagement than this run's"
            elif not _in_window(scope, _now()):
                reason = "outside the engagement window"
            elif audit.halted(self.engagement) or scope.get("halted") is not False:
                reason = "engagement halted"
            if reason:
                self.revoke(reason)
                return None
            with self._state:
                if self.revoked_reason is not None:
                    return None
                self.scope = scope
            return scope
        finally:
            self._reading.release()

    def _turn(self) -> bool:
        """Wait for the reader before this one and take its place; False, with nothing taken, once the credential is revoked. A
        read that stops the run holds its place while it kills, up to STOP_END_SECONDS, and a call waiting here is refused
        at once meanwhile, never given up on as one still running."""
        while not self._reading.acquire(timeout=TURN_LOOK_SECONDS):
            if self.revoked_reason is not None:
                return False
        return True

    def _verified_again(self) -> dict[str, Any] | None:
        """What the caller's recheck returns, or None once a scope that does not verify revoked the credential."""
        try:
            return self._recheck()
        except audit.LockTimeout as exc:
            # The audit chain's own words: which writer held the lock, and for how long.
            raise _Transient(f"the scope could not be checked again: {exc}", exc.failure_class) from exc
        except TRANSIENT as exc:
            raise _transient("the scope could not be checked again", exc) from exc
        except (scope_file.ScopeError, audit.AuditError) as exc:
            # Knight's own words about the operator's scope file, its signatures and the chain, which no target writes.
            # Another scope than the run was held to verifies all the same, and says itself what it is.
            self.revoke(str(exc) if isinstance(exc, scope_file.AnotherScope) else f"scope no longer verifies: {exc}", after=self._asks(exc))
            return None
        except Exception as exc:  # noqa: BLE001 - any other failure to re-verify is a failed check
            self.revoke(f"scope no longer verifies: the check raised {doh._failure(exc)}", after=self._asks(exc))
            return None

    def _asks(self, exc: Exception | None = None) -> Callable[[], None] | None:
        """What a revocation for the scope file asks behind itself and before its entry (revoke's `after`), or None: the owner's
        side, since no later check of this run will, and a call still runs that a withdrawn callback or a proof that is gone must
        kill (decision 0030, point 20). It is asked about the scope on disk when that verifies whole and is another
        (scope.AnotherScope.read), else about the last one that verified, which the running calls stand on. A file that is gone, half
        written or edited and not signed yet is asked about nothing itself, so nobody without the key says a word here. Whatever
        kept the file from being read is no reason to leave it unasked, a chain that does not verify apart, in which no withdrawal
        can be read. A run a stop has revoked already was asked just before."""
        if self.owners_side is None or self.revoked_reason is not None or isinstance(exc, audit.AuditError):
            return None
        held = exc.read if isinstance(exc, scope_file.AnotherScope) and exc.read is not None else self.scope
        return None if held is None else functools.partial(self.owners_side, held, self.engagement)

    def _renew_once(self) -> bool:
        """One renewal attempt: True when renewed, False when revoked; raises _Transient for a failure renew retries."""
        if self._read() is None:
            return False
        counted: list[str] = []

        def unrefused(entries: list[dict[str, Any]]) -> str | None:
            # A revocation waits for no renewal (`_state`), so one that landed while this waited for the chain's lock is
            # read here, and nothing is renewed after it.
            if self.revoked_reason is not None:
                counted.append(self.revoked_reason)
                return counted[0]
            # Read under the chain's write lock: a close that landed since the check above refuses the renewal in its own
            # words, and no refusal lands between this count and the renewal entry.
            shut = audit.closed_entry(entries)
            if shut is not None:
                counted.append(audit.closed_refusal(self.engagement, shut))
                return counted[0]
            refused = refused_since(entries, self.run_ids, self.issued_seq)
            if refused:
                counted.append(f"{refused} refused calls since the last renewal")
                return counted[0]
            return None

        try:
            with self._lock:
                if self.revoked_reason is not None:
                    return False
                self._issue("renew", unrefused)
            with self._state:
                # A revocation that landed between the renewal's entry and its token names the token before it, and the
                # chain would then show the new one alive: it is written for the new one too.
                late = self.revoked_reason is not None
                if late and self._revoked_token not in (None, self.token[:8]):
                    self.owes = True
            if late:
                with contextlib.suppress(Exception):
                    self.write_owed()
                return False
        except audit.LockTimeout as exc:
            raise _Transient(f"the renewal could not be written to the audit chain: {exc}", exc.failure_class) from exc
        except TRANSIENT as exc:
            raise _transient("the renewal could not be written to the audit chain", exc) from exc
        except audit.AuditError as exc:
            self.revoke(counted[0] if counted else f"the audit chain does not verify, so the run credential cannot be renewed: {exc}")
            return False
        return True

def refused_since(entries: list[dict[str, Any]], run_ids: set[str], seq: int) -> int:
    """The refused calls and lookups of these run ids after chain entry `seq` that failure.counted counts.

    That leaves out the marks in UNCOUNTED and every class but target_caused and policy. `entries` must come from a
    verified read of the chain. A lookup runs under the run credential too (dispatch.py), and its refusal is an
    `osint_query` entry.
    """
    return sum(
        1
        for e in entries
        if e["seq"] > seq
        and e["kind"] in ("call", "osint_query")
        and isinstance(e.get("data"), dict)
        and e["data"].get("run_id") in run_ids
        and failure.counted(e["data"])
    )


class Renewer:
    """Renews a credential on a timer until stopped or a renewal fails."""

    def __init__(self, credential: RunCredential, every: timedelta = RENEW_EVERY, monotonic: Callable[[], float] = time.monotonic) -> None:
        self.credential = credential
        self.every = every
        self._monotonic = monotonic
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def _loop(self) -> None:
        # Renewals keep a fixed rate on the monotonic clock: a slow renewal does not push the next one later, since a
        # proof's first due check must come within one renewal of its due time (decision 0014). One that ran past the
        # next tick is followed at once.
        every = self.every.total_seconds()
        due = self._monotonic() + every
        while not self._stop.wait(max(0.0, due - self._monotonic())):
            due += every
            try:
                renewed = self.credential.renew()
            except Exception as exc:  # noqa: BLE001 - renew retries what it can; nothing may end renewal in silence
                self.credential.revoke(f"the renewal failed: it raised {doh._failure(exc)}")
                return
            if not renewed:
                return

    def __enter__(self) -> Renewer:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
        # A renewal waiting between retries of an owner's proof wakes here, so nothing outlives the run.
        self.credential.end()
        # A stop this renewal is still at is waited for after this, however long it takes (authorize.Prover.finish).
        self._thread.join(timeout=RENEWER_END_SECONDS)
