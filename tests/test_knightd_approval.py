"""A call's own approval that lapses while the call waits in knightd's queue.

Admission refuses a submission whose approved calls cannot start before their approvals expire
(`approval_infeasible`), but a call admitted in time can still wait past its expiry, under a pause or behind other
work. The pump withdraws such a call before any worker takes it: one `sched` withdraw entry, the row `refused`
waiting `approval_expired`, and no `call` entry, so `run.execute` never sees it and no run credential counts it at
renewal (`credential.refused_since`). This test pins that; it replaces the one that pinned the refusal of class
`policy` that `run.execute` wrote, and counted, before this commit. docs/engineering/known-gaps.md states what is left.

knightd runs with the real `run.execute` behind a recorder, and the gate is answered allow, as tests/test_run.py does
for an approved call, so the call would reach no Docker even if it ran. The clock that moves is `approval._now`, the
one `approval.verify` reads and the pump reads too; nothing sleeps for the expiry.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import pytest

import knightd_fixtures as kf
from knight import approval, audit, credential, pump, run, scope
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


def test_a_call_whose_approval_lapses_in_the_queue_is_withdrawn_and_never_counted(monkeypatch, tmp_path):
    path, public = kf.signed_scope(tmp_path)
    verified = scope.verify(path, public)
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    dry = run.execute(dict(CALL), verified, public, dry_run=True)
    signed = approval.sign(dict(dry.call), verified["operator"], tmp_path / "op.key", ttl_minutes=5)
    executed: list[Any] = []
    real = run.execute

    def execute(*args: Any, **kwargs: Any) -> Any:
        executed.append(kwargs.get("call_id"))
        return real(*args, **kwargs)

    monkeypatch.setattr(run, "execute", execute)
    monkeypatch.setattr(credential, "_ISSUED", [])
    # A run credential of the call's run, issued before the call lapses, as a batch of that run would hold one.
    cred = credential.RunCredential(ENG, {"r1"}, lambda: scope.verify(path, public, read_only=True), verified)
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
        wait_for(lambda: daemon.commit.counts(ENG)["refused"] == 1, what="the call to be withdrawn")
        (row,) = daemon.commit.rows(ENG)
    # No worker took it: run.execute never saw it, and the chain holds no call entry for it.
    assert executed == []
    entries = audit.entries(ENG)
    assert [e for e in entries if e["kind"] == "call"] == []
    assert (row.call_id, row.state, row.wait_reason, row.payload) == (call_id, "refused", "approval_expired", None)
    withdraws = [e for e in entries if e["kind"] == "sched" and e["data"].get("op") == "withdraw"]
    assert [(e["data"]["reason"], e["data"]["count"]) for e in withdraws] == [("approval_expired", 1)]
    assert not [e for e in entries if isinstance(e.get("data"), dict) and e["data"].get("call_id") == call_id
                and e["kind"] != "sched"]
    assert audit.CALL_STARTED not in [e["kind"] for e in entries]
    # So the run credential counts nothing at its next renewal, and renews.
    assert credential.refused_since(entries, {"r1"}, cred.issued_seq) == 0
    assert cred.renew() is True
    renewals = [e for e in audit.entries(ENG) if e["kind"] == "credential_renew"]
    assert len(renewals) == 1 and renewals[0]["seq"] > withdraws[0]["seq"]
    cred.end()
    assert pump.APPROVAL_EXPIRED == "approval_expired"
