"""A call's own approval that expires while the call waits in knightd's queue.

Admission reads no approval's expiry: approval feasibility at admission (design section 7, checks 5 and 6,
`approval_infeasible` and `window_too_short`) is slice 2.3 pull request 2. So a signed call admitted with a valid
approval can wait past its expiry, under a pause or behind other work (the head of P4 waits up to its cost over P4's
share plus one full turn of the busy slots), and `run.execute` refuses it when it runs, through `approval.verify`. This
test pins what that refusal is today: its failure class, and whether a run credential counts it (`failure.counted`).
LIMITATIONS.md states both.

The call runs through the real `run.execute`. The gate is answered allow, as tests/test_run.py does for an approved
call, and the refusal comes before the gate is asked and before any container, so no Docker is reached. The clock that
moves is `approval._now`, the one `approval.verify` reads; nothing sleeps for the expiry.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import pytest

import knightd_fixtures as kf
from knight import approval, audit, failure, run, scope
from knightd_fixtures import short_home  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test", "short_home")

ENG = kf.ENGAGEMENT
CALL = {"engagement": ENG, "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test",
        "inputs": {"port_profile": "top100"}}


def wait_for(done: Callable[[], bool], seconds: float = 30, what: str = "the condition") -> None:
    deadline = time.monotonic() + seconds
    while not done():
        assert time.monotonic() < deadline, f"waited {seconds} seconds for {what}"
        time.sleep(0.01)


def operator(verb: str, **more: Any) -> dict[str, Any]:
    return kf.ask({"verb": verb, "token": kf.operator_token(), "engagement": ENG, **more}, kf.control_path())


def test_a_call_whose_approval_expires_while_it_waits_in_the_queue_is_refused_policy_and_counted(monkeypatch, tmp_path):
    path, public = kf.signed_scope(tmp_path)
    verified = scope.verify(path, public)
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    dry = run.execute(dict(CALL), verified, public, dry_run=True)
    signed = approval.sign(dict(dry.call), verified["operator"], tmp_path / "op.key", ttl_minutes=5)
    with kf.running() as daemon:
        assert operator("pause")["refused"] == []
        found = kf.ask(kf.submit((path, public), [dict(CALL, approval=signed)], kf.operator_token(), workers=1),
                       timeout=300)
        assert found["refused"] == [] and len(found["admitted"]) == 1, found
        call_id = found["admitted"][0]
        assert daemon.commit.counts(ENG)["queued"] == 1
        # The call waits past its approval's expiry, then the engagement goes on.
        later = approval._now() + timedelta(minutes=6)
        monkeypatch.setattr(approval, "_now", lambda: later)
        assert operator("continue", presence="terminal")["refused"] == []
        wait_for(lambda: daemon.commit.counts(ENG)["refused"] == 1, what="the call to be refused")
    refusals = [e["data"] for e in audit.entries(ENG) if e["kind"] == "call" and e["data"].get("status") == "refused"]
    assert len(refusals) == 1
    data = refusals[0]
    assert data["call_id"] == call_id
    assert any(f"approval expired at {signed['expires']}" in reason for reason in data["reasons"])
    # As it is today: an expired approval is a policy refusal (decision 0039), and a run credential counts it.
    assert data["failure_class"] == failure.POLICY
    assert failure.of(data) == failure.POLICY
    assert failure.counted(data) is True
    assert audit.CALL_STARTED not in [e["kind"] for e in audit.entries(ENG)]
