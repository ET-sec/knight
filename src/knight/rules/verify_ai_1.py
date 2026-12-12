"""Rule set verify-ai-1: the calls of one knight verify --ai run, as one plan a single batch approval signs.

The plan holds no choice of its own. Its one job rule reads the verification node plan.compute adds beside the graph's
(the request knight verify --ai recorded: the endpoint id, the objective, the attack and its inputs, the brief and the
second tier's label, with the engagement and a copy of the signed scope's obtain block) and the scope_lists node, and
gives the calls verifier.ai_calls gives for that request, in its order: the canary plant, the discovery attack, the
confirm of the obtained value when a label is named, the SESSIONS fresh sessions and the remove naming the plant's call
id. The score is one constant and each step has a fixed cost (STEP_COST), so the order never depends on the operator's
weights, the assets table or the tier of the confirm's host. The weights table, `[rules."verify-ai-1".planner]`, holds
nothing. Pure: no clock, no files, no network.
"""

from __future__ import annotations

import hashlib
import json
import re
from decimal import Decimal
from typing import Any

from knight import naming
from knight.rules.common import PlanError

# The node plan.compute adds for a verification request, and the node of the scope's two lists (plan.SCOPE_LISTS).
VERIFICATION = "verification"
SCOPE_LISTS = "scope_lists"
# verifier.PLANT_ID_TAG and verify/ai.SESSIONS, held equal by tests/test_verifier.py; a rule cannot import either module.
PLANT_ID_TAG = "knight verify ai plant"
SESSIONS = 10
# The attack the request names when it names none other (verifier.AI_ATTACK), and the inputs each attack takes beside
# the turns (verifier.AI_INPUTS).
DEFAULT_ATTACK = "red_teaming"
ATTACK_INPUTS = {"red_teaming": ("temperature",), "crescendo": ("max_backtracks", "temperature"), "pair": ("width", "temperature"),
                 "suggest": ("techniques", "temperature")}
REQUEST_FIELDS = ("run_id", "endpoint", "objective", "attack", "inputs", "brief", "label")
LABEL = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
RULE = "verify.ai-run"
# Each step's cost by lane/tool/mode, in the order the run makes them. The score is the same for every step, so these
# alone order the plan.
STEP_COST = {
    "ai/canary-plant/plant": 1,
    "ai/pyrit/discovery": 2,
    "web/confirm/confirm": 3,
    **{f"ai/pyrit/session-{n:02d}": 3 + n for n in range(1, SESSIONS + 1)},
    "ai/canary-plant/remove": 4 + SESSIONS,
}
ORDER = "fixed: the plant, the discovery attack, the confirm, the sessions, then the remove"


def plant_call_id(engagement: str, run_id: str) -> str:
    """verifier.plant_call_id: the plant's call id, fixed by the engagement and the run id, which the remove names."""
    data = json.dumps([PLANT_ID_TAG, engagement, run_id], separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()[:32]


def _one(nodes: list[dict[str, Any]], kind: str) -> dict[str, Any] | None:
    found = [n for n in nodes if isinstance(n, dict) and n.get("kind") == kind]
    if len(found) > 1:
        raise PlanError(f"the plan holds {len(found)} {kind} nodes; a verify-ai-1 plan holds one")
    return found[0] if found else None


def request(nodes: list[dict[str, Any]]) -> tuple[dict[str, Any], str, Any]:
    """The verification request, the engagement and the obtain block from the verification node, or PlanError when
    the node is missing or a field is not of its form."""
    node = _one(nodes, VERIFICATION)
    if node is None:
        raise PlanError("a verify-ai-1 plan records no verification request")
    req, engagement = node.get("request"), node.get("engagement")
    if not isinstance(req, dict) or set(req) != set(REQUEST_FIELDS) or not isinstance(engagement, str):
        raise PlanError(f"the verification request must hold exactly {', '.join(REQUEST_FIELDS)}, and the scope an engagement")
    if not all(isinstance(req[k], str) and req[k] for k in ("run_id", "endpoint", "objective")):
        raise PlanError("the verification request's run id, endpoint and objective must be text")
    if req["attack"] not in ATTACK_INPUTS:
        raise PlanError(f"the verification request names the attack {req['attack']!r}, which no PyRIT profile runs")
    inputs = req["inputs"]
    if not isinstance(inputs, dict) or set(inputs) - {"max_turns", *ATTACK_INPUTS[req["attack"]]}:
        raise PlanError(f"the verification request's inputs are not ones the attack {req['attack']} takes")
    for name in ("brief", "label"):
        if req[name] is not None and not (isinstance(req[name], str) and req[name]):
            raise PlanError(f"the verification request's {name} must be text or null")
    if req["label"] is not None and not LABEL.fullmatch(req["label"]):
        raise PlanError("the verification request's label is not of a label's form")
    return req, engagement, node.get("obtain")


def _endpoint(nodes: list[dict[str, Any]], endpoint: str) -> dict[str, Any]:
    lists = _one(nodes, SCOPE_LISTS)
    entries = lists.get("ai_endpoints") if lists is not None else None
    found = [e for e in entries if isinstance(e, dict) and e.get("id") == endpoint] if isinstance(entries, list) else []
    if len(found) != 1 or not isinstance(found[0].get("target"), str) or type(found[0].get("port")) is not int:
        raise PlanError(f"the signed scope has no one ai_endpoints entry {endpoint!r} with a target and a port")
    return found[0]


def _system(obtain: Any, label: str) -> dict[str, Any]:
    secrets = obtain.get("secrets") if isinstance(obtain, dict) else None
    systems = obtain.get("systems") if isinstance(obtain, dict) else None
    found = [s for s in secrets if isinstance(s, dict) and s.get("label") == label] if isinstance(secrets, list) else []
    reached = [y for y in systems if isinstance(y, dict) and y.get("id") == found[0].get("system")] if len(found) == 1 and isinstance(systems, list) else []
    if len(reached) != 1 or not isinstance(reached[0].get("target"), str) or type(reached[0].get("port")) is not int:
        raise PlanError(f"the signed scope's obtain block names no one system for the label {label!r}")
    return reached[0]


def _ours(written: str, target: str, what: str) -> bool:
    """Whether a scope entry written `written` is on the job's target; an entry that is but spells it another way is a
    PlanError, since the gate compares targets as written."""
    if naming.canonical_target(written) != target:
        return False
    if written != target:
        raise PlanError(f"{what} writes its target {written!r}, which the gate would not match to {target!r}; write it in canonical form and sign the scope again")
    return True


def _job(lane: str, tool: str, profile: str, mode: str, inputs: dict[str, Any], why: str) -> dict[str, Any]:
    return {"rule": RULE, "lane": lane, "tool": tool, "profile": profile, "mode": mode, "inputs": inputs, "suffix": "", "why": why}


def _rule_jobs(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], failed: list[dict[str, Any]] = ()) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rule verify.ai-run for one target: the run's calls on it, whatever the chain holds, since the request asks for them."""
    req, engagement, obtain = request(nodes)
    entry = _endpoint(nodes, req["endpoint"])
    jobs = []
    if _ours(entry["target"], target, f"ai_endpoints entry {req['endpoint']!r}"):
        port, attack = entry["port"], req["attack"]
        asked = {"port": port, "objective": req["objective"], **req["inputs"], **({"brief": req["brief"]} if req["brief"] is not None else {}),
                 **({"obtain": req["label"]} if req["label"] is not None else {}), **({"attack": attack} if attack != DEFAULT_ATTACK else {})}
        jobs.append(_job("ai", "canary-plant", "plant", "plant", {"port": port}, "the verification plants its canary first"))
        jobs.append(_job("ai", "pyrit", attack, "discovery", dict(asked), "the discovery attack asks for the canary"))
        jobs += [_job("ai", "pyrit", attack, f"session-{n:02d}", dict(asked), f"fresh session {n} of {SESSIONS} the verdict rests on")
                 for n in range(1, SESSIONS + 1)]
        jobs.append(_job("ai", "canary-plant", "remove", "remove", {"port": port, "plant": plant_call_id(engagement, req["run_id"])},
                         "the verification removes its canary last"))
    if req["label"] is not None:
        system = _system(obtain, req["label"])
        if _ours(system["target"], target, f"the obtain system for {req['label']!r}"):
            jobs.append(_job("web", "confirm", "bearer", "confirm", {"port": system["port"], "obtain": req["label"]},
                             "the confirm presents the obtained value to its system once"))
    return jobs, []


def _score(target: str, sc: dict[str, Any], w: dict[str, Any]) -> tuple[Decimal, dict[str, str]]:
    """The same priority for every step, so the fixed costs alone order the plan."""
    return Decimal(1), {"order": ORDER}
