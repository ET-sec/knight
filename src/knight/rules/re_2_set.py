"""re-2's entry in the registry: every field of the set but its frozen table, and its weights schema.

The entry lives here, in the module re-2 declares first, so the plan's rules_sha256 covers it. re-2 is re-1 with rule
re.export and the ranked places after it (rules/re_2.py), so it keeps re-1's score and advisor filter and calls re-1's
job rule and ranking whole. Its weights table, `[rules."re-2".planner]`, holds the cost of each of its two jobs and no
other weight. plan.make refuses an advisor round under this set. rules/__init__.py registers the set with the frozen
table, whose modules include re-1's at re-1's own hashes.
"""

from __future__ import annotations

from typing import Any

from knight.rules import re_1, re_1_set, re_2
from knight.rules.common import COST_KEY, PlanError, _whole

TABLE = '[rules."re-2".planner]'


def weights(planner: Any) -> dict[str, Any]:
    """re-2's schema: a cost table and nothing else, its keys lane/tool/profile and its values whole numbers."""
    if not isinstance(planner, dict):
        raise PlanError(f"weights have no {TABLE} table")
    if set(planner) != {"cost"}:
        raise PlanError(f"{TABLE} must hold exactly ['cost'], found {sorted(planner)}")
    cost = planner["cost"]
    if not isinstance(cost, dict) or not all(isinstance(k, str) and COST_KEY.fullmatch(k) for k in cost):
        raise PlanError('[rules."re-2".planner.cost] keys must read lane/tool/profile')
    return {"cost": {k: _whole(cost[k], f"cost.{k}", 1_000_000) for k in sorted(cost)}}


# re-2's RuleSet fields, its frozen table aside. Its own module comes first in `modules`, then re-1's in re-1's order.
SET: dict[str, Any] = {
    "id": "re-2",
    "modules": ("knight.rules.re_2_set", "knight.rules.re_2", "knight.rules.re_1_set", "knight.rules.re_1", "knight.rules.common", "knight.naming", "knight.addresses"),
    "jobs": re_2._rule_jobs,
    "score": re_1._score,
    "advisor_filter": re_1_set.advisor_filter,
    "weight_keys": frozenset({"cost"}),
    "weights": weights,
    "failure_cap": None,
    "cap_key": None,
    "rank": re_2._rank,
}
