"""re-1's entry in the registry: every field of the set but its frozen table, its weights schema and its advisor filter.

The entry lives here, in the module re-1 declares first, so the plan's rules_sha256 covers it. The job rule, the score
and the ranking are rules/re_1.py's. Its weights table, `[rules."re-1".planner]`, holds the cost of each job and no
other weight, since every artifact has the same priority. No advisor round runs under this set (plan.make refuses one),
so the advisor filter passes the ranking as it is. The set applies its failure cap in its own job rule, as web-1 does
its crawl cap, so it names none here. rules/__init__.py registers the set with the frozen table.
"""

from __future__ import annotations

from typing import Any

from knight.rules import re_1
from knight.rules.common import COST_KEY, PlanError, _whole

TABLE = '[rules."re-1".planner]'


def weights(planner: Any) -> dict[str, Any]:
    """re-1's schema: a cost table and nothing else, its keys lane/tool/profile and its values whole numbers."""
    if not isinstance(planner, dict):
        raise PlanError(f"weights have no {TABLE} table")
    if set(planner) != {"cost"}:
        raise PlanError(f"{TABLE} must hold exactly ['cost'], found {sorted(planner)}")
    cost = planner["cost"]
    if not isinstance(cost, dict) or not all(isinstance(k, str) and COST_KEY.fullmatch(k) for k in cost):
        raise PlanError('[rules."re-1".planner.cost] keys must read lane/tool/profile')
    return {"cost": {k: _whole(cost[k], f"cost.{k}", 1_000_000) for k in sorted(cost)}}


def advisor_filter(ranked: dict[str, Any], failed: list[dict[str, Any]]) -> dict[str, Any]:
    """re-1's advisor filter: no advisor round runs under it, so the ranking passes as it is."""
    return ranked


# re-1's RuleSet fields, its frozen table aside. Its own module comes first in `modules`.
SET: dict[str, Any] = {
    "id": "re-1",
    "modules": ("knight.rules.re_1_set", "knight.rules.re_1", "knight.rules.common", "knight.naming", "knight.addresses"),
    "jobs": re_1._rule_jobs,
    "score": re_1._score,
    "advisor_filter": advisor_filter,
    "weight_keys": frozenset({"cost"}),
    "weights": weights,
    "failure_cap": None,
    "cap_key": None,
    "rank": re_1._rank,
}
