"""Running many calls at once without hammering any one target.

The scheduler is a queue with a pool of workers. Each call still goes through
the whole run loop on its own: its approval, the gate by name and by address,
the halt check and its own container. On top of that the scheduler holds a
limit per target, so ten workers do not open ten scans against the same host
at once. A halt stops every worker's next call, and `knight halt` kills what
is already running.

This is the solo form of the team mode design, where runners on many
machines pull jobs from one Postgres queue (architecture.md, scaling).
"""

from __future__ import annotations

import threading
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from collections.abc import Callable
from typing import Any

from knight import credential, run

MAX_WORKERS = 32


def _key(call: dict[str, Any]) -> str:
    return str(call.get("target", "")).lower().rstrip(".")


def execute_many(
    calls: list[dict[str, Any]],
    verified_scope: dict[str, Any],
    public_key: Path,
    workers: int = 4,
    per_target: int = 1,
    ledger_path: Path | None = None,
    allow_rootful: bool = False,
    recheck: Callable[[], dict[str, Any]] | None = None,
) -> list[run.Result]:
    """Run every call; results come back in the order the calls were given."""
    if not 1 <= workers <= MAX_WORKERS:
        raise run.RunError(f"workers must be 1 to {MAX_WORKERS}")
    if not 1 <= per_target <= workers:
        raise run.RunError("per_target must be at least 1 and no more than workers")
    limits: dict[str, threading.Semaphore] = defaultdict(lambda: threading.Semaphore(per_target))
    guard = threading.Lock()
    engagement = str(verified_scope.get("engagement", ""))
    run_ids = {str(c.get("run_id")) for c in calls}
    cred = credential.RunCredential(engagement, run_ids, recheck or (lambda: verified_scope)) if calls and engagement else None

    def one(call: dict[str, Any]) -> run.Result:
        with guard:
            slot = limits[_key(call)]
        approval_doc = call.get("approval")
        with slot:
            if cred is not None:
                try:
                    cred.check()
                except credential.CredentialError as exc:
                    return run.Result("refused", dict(call), reasons=[str(exc)])
            try:
                return run.execute(
                    call,
                    verified_scope,
                    public_key,
                    approval_doc=approval_doc if isinstance(approval_doc, dict) else None,
                    ledger_path=ledger_path,
                    allow_rootful=allow_rootful,
                )
            except Exception as exc:  # noqa: BLE001 - one bad call must not stop the batch
                return run.Result("refused", dict(call), reasons=[f"{type(exc).__name__}: {exc}"])

    if cred is None:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            return list(pool.map(one, calls))
    with credential.Renewer(cred), ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(one, calls))
