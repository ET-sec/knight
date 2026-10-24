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
refused as untested in a family Knight does not connect over yet (an IPv6
address, or a name with only IPv6 addresses, until slice 3.7). A name off
the lab refused at its lookup or its screen is counted, unless a decoy
among its answers stopped the lane. Any failed check revokes it, and
workers start no further calls. Every issue, renewal and revocation goes
into the audit chain. A halt revokes at once, because a credential checks
the halt file every time it is used, and so does the end of the window,
which it checks against the last scope that verified.

Lanes never renew their own credentials; only this harness does.
"""

from __future__ import annotations

import secrets
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from knight import audit

LIFETIME = timedelta(minutes=15)
RENEW_EVERY = timedelta(minutes=1)


class CredentialError(Exception):
    """The run credential has expired or been revoked."""


def _now() -> datetime:
    return datetime.now(UTC)


def _in_window(scope: dict[str, Any], now: datetime) -> bool:
    try:
        start = datetime.fromisoformat(str(scope["window"]["start"]).replace("Z", "+00:00"))
        end = datetime.fromisoformat(str(scope["window"]["end"]).replace("Z", "+00:00"))
    except (KeyError, TypeError, ValueError):
        return False
    return start <= now <= end


class RunCredential:
    def __init__(self, engagement: str, run_ids: set[str], recheck: Callable[[], dict[str, Any]], scope: dict[str, Any] | None = None) -> None:
        """`recheck` re-verifies the scope file from disk and returns it, or raises. `scope`, the verified scope, sets the window."""
        self.engagement = engagement
        self.run_ids = set(run_ids)
        self.run_id = ",".join(sorted(self.run_ids))
        self._recheck = recheck
        self.scope = scope
        self._lock = threading.Lock()
        self.revoked_reason: str | None = None
        self.token = ""
        self.expires = _now()
        self.renewed_at = _now()
        self._issue("issue")

    def _issue(self, kind: str) -> None:
        old = self.token
        self.token = secrets.token_urlsafe(24)
        self.renewed_at = _now()
        self.expires = self.renewed_at + LIFETIME
        audit.append(
            self.engagement,
            f"credential_{kind}",
            {"run_id": self.run_id, "token_id": self.token[:8], "replaces": old[:8] or None, "expires": self.expires.isoformat()},
        )

    def revoke(self, reason: str) -> None:
        with self._lock:
            if self.revoked_reason is None:
                self.revoked_reason = reason
                audit.append(self.engagement, "credential_revoke", {"run_id": self.run_id, "token_id": self.token[:8], "reason": reason})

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
            raise CredentialError("run credential expired")

    def stopped(self) -> str | None:
        """Why no call may start now, or None; for checks that must not raise."""
        try:
            self.check()
        except CredentialError as exc:
            return str(exc)
        return None

    def _refused_since_renewal(self) -> int:
        since = self.renewed_at.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        return sum(
            1
            for e in audit.read(self.engagement)
            # A lookup runs under the run credential too (dispatch.py), and its refusal is an osint_query entry.
            if e["kind"] in ("call", "osint_query")
            and e["data"].get("run_id") in self.run_ids
            and e["data"].get("status") == "refused"
            # A plan's bookkeeping refused it, a decoy stopped its lane, it only follows a stopped lane, run or source (a
            # 403 or 429 from the source itself), Knight would not look its lab name up, or Knight does not connect over
            # its address family yet: no target caused it here.
            and not any(e["data"].get(k) for k in ("claim_refused", "decoy", "lane_stopped", "run_stopped", "source_stopped", "lookup_refused", "family_untested"))
            and e["time"] >= since
        )

    def renew(self) -> bool:
        """Run every check; issue a fresh credential if they pass, revoke if any fails."""
        with self._lock:
            if self.revoked_reason is not None:
                return False
        try:
            scope = self._recheck()
        except Exception as exc:  # noqa: BLE001 - any failure to re-verify is a failed check
            self.revoke(f"scope no longer verifies: {exc}")
            return False
        now = _now()
        reason = None
        if not _in_window(scope, now):
            reason = "outside the engagement window"
        elif audit.halted(self.engagement) or scope.get("halted") is not False:
            reason = "engagement halted"
        elif (refused := self._refused_since_renewal()) > 0:
            reason = f"{refused} refused calls since the last renewal"
        if reason:
            self.revoke(reason)
            return False
        with self._lock:
            self.scope = scope
            self._issue("renew")
        return True


class Renewer:
    """Renews a credential on a timer until stopped or a renewal fails."""

    def __init__(self, credential: RunCredential, every: timedelta = RENEW_EVERY) -> None:
        self.credential = credential
        self.every = every
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def _loop(self) -> None:
        while not self._stop.wait(self.every.total_seconds()):
            if not self.credential.renew():
                return

    def __enter__(self) -> Renewer:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
        self._thread.join(timeout=5)
