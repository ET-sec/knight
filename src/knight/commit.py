"""The commit point: one checked chain entry that holds a call's claim, its approval spend and its start.

Until slice 1.7 a call wrote three entries at three times, all before its
first container: a `plan_claim` for a planned call, a `call_started`, and
an `approval_spent` for an approved one. A call refused or killed in
between had spent its plan rank or its approval on work that never ran.
Now the run loop writes one `call_started` entry, its commit, once the
tool's egress guard is up and the stop check has been asked again, just
before the tool starts (run.py, container.Docker.run). Nothing a call
spends is written before it.

`check` reads the verified chain under the chain's write lock (audit.append
with `check=`) and says why the commit must not be written, in this order:
a halt file; a halt the chain records that landed after the call began,
lifted or not (the call's stop generation: the count of `halt` entries the
pause check read at its start, `halts`); an engagement window that has
ended; an approval whose `expires` has passed; an approval nonce the chain
already names in either shape (approval.spends); then the plan claim
(decision.claim_check). The caller reads the halt file and the clocks under
the same lock and hands them in, so `check` itself stays a function of what
it is given. It never appends to the chain and never calls anything that
does: the check runs under the chain's own lock, so an append from inside
it would wait on that lock for ever. That is why the stop check, which can
revoke the run credential and write that, is asked before the commit and
never inside it, and asked once more after it, just before the tool
(container.Docker.run), so a stop that lands while the commit is written
still keeps the tool from starting. Lane stops are only in the process
that runs the call, so they stay with that stop check.

`entry_data` builds the entry: the fields a start always held (`run_id`,
`lane`, `tool`, `plan`, `daemon`), the call's `target` and the `address`
its guard opened, a `claim` for a planned call and a `spend` for an
approved one. Every reader reads both shapes for ever (decision.claims,
approval.spends), so an older chain keeps its meaning.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from knight import approval, credential, decision


@dataclass
class Verdict:
    """What `check` found: why the commit is refused, or None, and the claim it holds for a planned call.

    `claim_refused` is True when the plan claim refused it, so the call's record carries that mark.
    """

    reason: str | None = None
    claim: dict[str, Any] | None = None
    claim_refused: bool = False


def already_spent(nonce: str, seq: int) -> str:
    """Why a call is refused when the audit chain records its approval's nonce as spent."""
    return f"approval nonce {nonce} was already used: spent at audit chain entry {seq}"


def halts(entries: list[dict[str, Any]]) -> int:
    """The stop generation of a verified chain: how many `halt` entries it holds. A halt and its resume both leave one."""
    return sum(1 for e in entries if e.get("kind") == "halt")


def last_moment(
    entries: list[dict[str, Any]],
    call: dict[str, Any],
    *,
    verified_scope: dict[str, Any],
    halted: bool,
    halts_seen: int | None,
    window_now: datetime | None,
    approval_now: datetime | None,
) -> str | None:
    """Why a call that passed its checks while it prepared must not commit now, or None.

    `halted` says a halt file stands; `halts_seen` is the count of `halt` entries (`halts`) the call read when it began,
    or None to skip that test; `window_now` and `approval_now` are the clocks the window and the approval are read
    by (credential._now and approval._now), or None to skip each. Only a window that has ended refuses here: one that
    ends while the tool runs cuts the tool's timeout instead (container.capped).
    """
    if halted:
        return "engagement halted by kill switch before the call's commit"
    if halts_seen is not None:
        landed = [e for e in entries if e.get("kind") == "halt"][halts_seen:]
        if landed:
            return f"a halt landed at audit chain entry {landed[0]['seq']} after this call began, so it does not start; run it again"
    if window_now is not None:
        end = credential.window_end(verified_scope)
        if end is not None and window_now >= end:
            return f"the engagement window ended at {verified_scope['window']['end']} before the call's commit"
    signed = call.get("approval")
    if approval_now is not None and isinstance(signed, dict):
        try:
            expires = datetime.strptime(str(signed.get("expires")), approval.STAMP).replace(tzinfo=UTC)
        except ValueError:
            return "approval expiry is not a UTC timestamp"
        if approval_now > expires:
            return f"approval expired at {signed['expires']} before the call's commit; its nonce is unspent"
    return None


def check(
    entries: list[dict[str, Any]],
    call: dict[str, Any],
    *,
    nonce: str | None,
    ref: dict[str, Any] | None,
    verified_scope: dict[str, Any],
    expect_entry: int | None,
    halted: bool = False,
    halts_seen: int | None = None,
    window_now: datetime | None = None,
    approval_now: datetime | None = None,
) -> Verdict:
    """Whether a call may commit in this verified chain. Pure: it reads `entries` and what it is given, and writes nothing.

    `nonce` is the approval the call spends, or None; `ref` the plan and rank it claims, or None; `expect_entry`
    the plan record a batch approval was signed against, or None. `halted`, `halts_seen`, `window_now` and
    `approval_now` are read by the caller under the chain's lock (`last_moment`); left out, as the read-only check
    before the call's first container leaves them, they refuse nothing.
    """
    late = last_moment(entries, call, verified_scope=verified_scope, halted=halted, halts_seen=halts_seen, window_now=window_now, approval_now=approval_now)
    if late is not None:
        return Verdict(late)
    if nonce is not None:
        spent = approval.spent_at(entries, nonce)
        if spent is not None:
            return Verdict(already_spent(nonce, spent))
    if ref is None:
        return Verdict()
    reason, claim = decision.claim_check(entries, call, ref, verified_scope, expect_entry)
    if reason is not None:
        return Verdict(reason, claim_refused=True)
    return Verdict(claim=claim)


def entry_data(
    call: dict[str, Any],
    *,
    daemon: dict[str, Any],
    plan: dict[str, Any] | None,
    address: str,
    claim: dict[str, Any] | None = None,
    spend: dict[str, Any] | None = None,
    call_id: str | None = None,
) -> dict[str, Any]:
    """The commit's `call_started` data. `claim` and `spend` are present only for a planned and an approved call.

    `plan` is the plan reference with the plan record's entry, filled under the lock, or None for a call off any
    plan; `spend` is the approval's `nonce`, its `batch` nonce or None, and the `signer`. `call_id` is the id
    run.execute minted for this attempt, which its `call` entry, its run record and its containers' names carry too.
    """
    data: dict[str, Any] = {
        "call_id": call_id,
        "run_id": call["run_id"],
        "lane": call["lane"],
        "tool": call["tool"],
        "plan": plan,
        "daemon": daemon,
        "target": call["target"],
        "address": address,
    }
    if claim is not None:
        data["claim"] = claim
    if spend is not None:
        data["spend"] = spend
    return data
