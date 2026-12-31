"""emulate-1's entry in the registry: every field of the set but its frozen table, its weights schema and its advisor
filter.

The entry lives here, in the module emulate-1 declares first, so the plan's rules_sha256 covers it. The job rule, the
score and the account rule are rules/emulate_1.py's. The weights schema takes an empty `[rules."emulate-1".planner]`
table, or the canonical form a plan records, and gives the one fixed cost: no weight the operator sets can move the
order. No advisor round runs under this set (plan.make refuses one), so the advisor filter passes the ranking as it is.
The set sets no failure cap. rules/__init__.py registers the set with the frozen table.
"""

from __future__ import annotations

from typing import Any

from knight.rules import emulate_1
from knight.rules.common import PlanError

TABLE = '[rules."emulate-1".planner]'


def weights(planner: Any) -> dict[str, Any]:
    """emulate-1's schema: an empty table, or the canonical form a plan records, gives the one fixed cost; any other
    table is refused, so a weight never reaches the order."""
    if not isinstance(planner, dict):
        raise PlanError(f"weights have no {TABLE} table")
    fixed = {"cost": dict(emulate_1.COST)}
    if planner not in ({}, fixed):
        raise PlanError(f"{TABLE} must be empty: emulate-1 orders the actor's steps by one fixed cost, found {sorted(planner)}")
    return fixed


def advisor_filter(ranked: dict[str, Any], failed: list[dict[str, Any]]) -> dict[str, Any]:
    """emulate-1's advisor filter: no advisor round runs under it, so the ranking passes as it is."""
    return ranked


# emulate-1's RuleSet fields, its frozen table aside. Its own module comes first in `modules`.
SET: dict[str, Any] = {
    "id": "emulate-1",
    "modules": ("knight.rules.emulate_1_set", "knight.rules.emulate_1", "knight.rules.common", "knight.naming", "knight.addresses"),
    "jobs": emulate_1._rule_jobs,
    "score": emulate_1._score,
    "advisor_filter": advisor_filter,
    "weight_keys": frozenset(),
    "weights": weights,
    "failure_cap": None,
    "cap_key": None,
    "account": emulate_1.account,
}
