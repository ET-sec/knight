"""actor-1's entry in the registry: every field of the set but its frozen table, its weights schema and its advisor
filter.

The entry lives here, in the module actor-1 declares first, so the plan's rules_sha256 covers it. The job rule, the score
and the account rule are rules/actor_1.py's, which calls emulate-1's frozen helpers, so the set declares that module too and
holds its hash. As emulate-1's, the weights table `[rules."actor-1".planner]` stays empty, no advisor round runs under the
set and it sets no failure cap. rules/__init__.py registers the set with the frozen table.
"""

from __future__ import annotations

from typing import Any

from knight.rules import actor_1
from knight.rules.common import PlanError

TABLE = '[rules."actor-1".planner]'


def weights(planner: Any) -> dict[str, Any]:
    """actor-1's schema: an empty table, or the canonical form a plan records, gives each row's fixed cost; any other table is
    refused, so a weight never reaches the order."""
    if not isinstance(planner, dict):
        raise PlanError(f"weights have no {TABLE} table")
    fixed = {"cost": dict(actor_1.COST)}
    if planner not in ({}, fixed):
        raise PlanError(f"{TABLE} must be empty: actor-1 orders the actor's steps by fixed costs, found {sorted(planner)}")
    return fixed


def advisor_filter(ranked: dict[str, Any], failed: list[dict[str, Any]]) -> dict[str, Any]:
    """actor-1's advisor filter: no advisor round runs under it, so the ranking passes as it is."""
    return ranked


# actor-1's RuleSet fields, its frozen table aside. Its own module comes first in `modules`.
SET: dict[str, Any] = {
    "id": "actor-1",
    "modules": ("knight.rules.actor_1_set", "knight.rules.actor_1", "knight.rules.emulate_1", "knight.rules.common", "knight.naming",
                "knight.addresses"),
    "jobs": actor_1._rule_jobs,
    "score": actor_1._score,
    "advisor_filter": advisor_filter,
    "weight_keys": frozenset(),
    "weights": weights,
    "failure_cap": None,
    "cap_key": None,
    "account": actor_1.account,
    "unasked": actor_1.unasked,
}
