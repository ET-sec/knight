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
an approval nonce the chain already names in either shape (approval.spends),
then the plan claim (decision.claim_check). It never appends to the chain
and never calls anything that does: the check runs under the chain's own
lock, so an append from inside it would wait on that lock for ever. That is
why the stop check, which can revoke the run credential and write that,
is asked before the commit and never inside it.

`entry_data` builds the entry: the fields a start always held (`run_id`,
`lane`, `tool`, `plan`, `daemon`), the call's `target` and the `address`
its guard opened, a `claim` for a planned call and a `spend` for an
approved one. Every reader reads both shapes for ever (decision.claims,
approval.spends), so an older chain keeps its meaning.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from knight import approval, decision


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


def check(
    entries: list[dict[str, Any]],
    call: dict[str, Any],
    *,
    nonce: str | None,
    ref: dict[str, Any] | None,
    verified_scope: dict[str, Any],
    expect_entry: int | None,
) -> Verdict:
    """Whether a call may commit in this verified chain. Pure: it reads `entries` and writes nothing.

    `nonce` is the approval the call spends, or None; `ref` the plan and rank it claims, or None; `expect_entry`
    the plan record a batch approval was signed against, or None.
    """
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
