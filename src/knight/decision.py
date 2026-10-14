"""Decision records: plans in the audit chain, and each planned job claimed once.

`knight plan` writes the plan file and then records the decision in the
audit chain as a `plan` entry: the plan hash, the chain entry it was built up
to, the scope hash, the policy that approved it, every candidate with its rank,
priority and factors' inputs, and what was skipped and why. The entry is only
written if nothing landed in the chain after the plan's head, so a decision
recorded there was made from the chain as it stands.

A call written by `knight plan --calls-out` names its plan and rank. Before
such a call runs, the harness claims it with a `plan_claim` entry, under the
chain's write lock, and the claim is refused when:

- the plan is not recorded in this engagement's chain;
- the call differs from the plan's candidate at that rank in lane, tool,
  target or inputs;
- the scope the call runs under is not the scope the plan was made from;
- the plan is stale: an entry other than a plan record, or one written by
  this same run, landed after the plan's head (another run, a halt, a resume);
- that rank of that plan was already claimed, by any run.

A refused claim is recorded like any refused call, so the attempt log shows
it. Each planned job runs at most once per plan; to try again, plan again.
A call with no plan runs as before and is recorded as off-plan.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from knight import audit, scope

PLAN = "plan"
CLAIM = "plan_claim"
SHA256 = re.compile(r"[0-9a-f]{64}")
MAX_RANK = 1_000_000
CANDIDATE_FIELDS = ("rank", "key", "lane", "tool", "target", "inputs", "priority", "cost", "origin", "rule")


class DecisionError(Exception):
    """A plan could not be recorded, or a planned call could not be claimed."""


def scope_sha256(verified_scope: dict[str, Any]) -> str:
    """The hash a plan records for its scope, from the signed fields only."""
    return hashlib.sha256(scope.canonical_bytes(verified_scope)).hexdigest()


def _head_seq(head: Any) -> int:
    if head is None:
        return -1
    if not isinstance(head, dict) or type(head.get("seq")) is not int:
        raise DecisionError("the plan's chain head is not a sequence number and hash")
    return head["seq"]


def _moved(entries: list[dict[str, Any]], head: Any, run_id: str | None = None) -> list[dict[str, Any]]:
    """Entries after the plan's head that change what the plan was made from."""
    start = _head_seq(head) + 1
    if start > len(entries) or (start > 0 and {"seq": entries[start - 1]["seq"], "hash": entries[start - 1]["hash"]} != head):
        raise DecisionError("the plan's chain head is not in this audit chain")
    moved = []
    for e in entries[start:]:
        data = e.get("data") if isinstance(e.get("data"), dict) else {}
        if e.get("kind") == PLAN:
            continue
        if run_id is not None and data.get("run_id") == run_id:
            continue
        moved.append(e)
    return moved


def plan_entry(entries: list[dict[str, Any]], sha256: str) -> dict[str, Any] | None:
    """The first `plan` entry recording this plan hash."""
    for e in entries:
        if e.get("kind") == PLAN and isinstance(e.get("data"), dict) and e["data"].get("sha256") == sha256:
            return e
    return None


def record_plan(doc: dict[str, Any], file_name: str) -> dict[str, Any]:
    """Write the plan's decision record into the audit chain. Refused if the chain moved since the plan was made."""
    recorded = doc["recorded"]
    head = recorded["chain_head"]
    data = {
        "sha256": doc["sha256"],
        "file": file_name,
        "format": doc["format"],
        "rules": doc["rules"],
        "advisor": doc["advisor"],
        "chain_head": head,
        "scope_sha256": doc["inputs"]["scope_sha256"],
        "inputs": doc["inputs"],
        "policy_sha256": (recorded.get("gate_preflight") or {}).get("policy_sha256"),
        "selected": doc["selected"],
        "candidates": [{k: c[k] for k in CANDIDATE_FIELDS} | {"factors": c["factors"]} for c in doc["candidates"]],
        "skipped": doc["skipped"],
    }

    def unchanged(entries: list[dict[str, Any]]) -> str | None:
        try:
            moved = _moved(entries, head)
        except DecisionError as exc:
            return str(exc)
        if moved:
            return f"the audit chain moved while planning (entry {moved[0]['seq']}: {moved[0].get('kind')}); plan again"
        return None

    try:
        return audit.append(doc["engagement"], PLAN, data, check=unchanged)
    except audit.AuditError as exc:
        raise DecisionError(f"the plan was not recorded: {exc}") from exc


def plan_ref(call: dict[str, Any]) -> dict[str, Any] | None:
    """The plan reference a call carries, checked for shape, or None for an off-plan call."""
    sha, rank = call.get("plan_sha256"), call.get("rank")
    if sha is None:
        return None
    if not isinstance(sha, str) or not SHA256.fullmatch(sha):
        raise DecisionError("plan_sha256 must be 64 lower-case hex digits")
    if type(rank) is not int or not 1 <= rank <= MAX_RANK:
        raise DecisionError(f"a call naming a plan needs its rank, a whole number from 1 to {MAX_RANK}")
    return {"sha256": sha, "rank": rank}


def claim(call: dict[str, Any], ref: dict[str, Any], verified_scope: dict[str, Any]) -> dict[str, Any]:
    """Claim one planned job for this run, atomically. Raises DecisionError with the reason when refused."""
    engagement, run_id = call["engagement"], call["run_id"]
    sha, rank = ref["sha256"], ref["rank"]
    current_scope = scope_sha256(verified_scope)

    def allowed(entries: list[dict[str, Any]]) -> str | None:
        entry = plan_entry(entries, sha)
        if entry is None:
            return f"plan {sha[:12]} is not recorded in the audit chain of {engagement!r}"
        data = entry["data"]
        if data.get("scope_sha256") != current_scope:
            return f"plan {sha[:12]} was made from another scope; plan again under this one"
        candidate = next((c for c in data.get("candidates") or [] if isinstance(c, dict) and c.get("rank") == rank), None)
        if candidate is None:
            return f"plan {sha[:12]} has no candidate at rank {rank}"
        differs = [f for f in ("lane", "tool", "target", "inputs") if candidate.get(f) != (call.get(f) or ({} if f == "inputs" else None))]
        if differs:
            return f"the call differs from plan {sha[:12]} rank {rank} in {', '.join(differs)}"
        for e in entries:
            d = e.get("data") if isinstance(e.get("data"), dict) else {}
            if e.get("kind") == CLAIM and d.get("plan_sha256") == sha and d.get("rank") == rank:
                return f"plan {sha[:12]} rank {rank} was already claimed at entry {e['seq']} by run {d.get('run_id')}; plan again to retry"
        try:
            moved = _moved(entries, data.get("chain_head"), run_id)
        except DecisionError as exc:
            return str(exc)
        if moved:
            first = moved[0]
            return f"plan {sha[:12]} is stale: entry {first['seq']} ({first.get('kind')}) landed after it was made; plan again"
        return None

    try:
        return audit.append(engagement, CLAIM, {"plan_sha256": sha, "rank": rank, "key": f"{call['lane']}/{call['tool']}", "target": call["target"], "run_id": run_id}, check=allowed)
    except audit.AuditError as exc:
        raise DecisionError(str(exc)) from exc
