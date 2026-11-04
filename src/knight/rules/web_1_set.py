"""web-1's entry in the registry: every field of the set but its frozen table, and its weights schema.

The entry lives here, in a module web-1 declares first, so each piece that can change a plan is hashed into the plan's
rules_sha256: the job rule and score (rules/web_1.py), the schema below, and this entry, which names them and says
web-1 sets no failure cap. rules/__init__.py registers the set with the frozen table, which cannot hash itself.
This module imports nothing from the registry, so its own hash never covers the table.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any

from knight.rules import web_1
from knight.rules.common import COST_KEY, TIERS, PlanError, _decimal, _whole


def weights(planner: Any) -> dict[str, Any]:
    """web-1's schema: [planner] holds exactly web_1.WEIGHT_KEYS, its tiers exactly common.TIERS, and its cost keys
    read lane/tool/profile, each value inside the bounds `_decimal` and `_whole` hold it to."""
    if not isinstance(planner, dict):
        raise PlanError("weights have no [planner] table")
    if set(planner) != web_1.WEIGHT_KEYS:
        raise PlanError(f"[planner] must hold exactly {sorted(web_1.WEIGHT_KEYS)}, found {sorted(planner)}")
    tiers, cost = planner["tiers"], planner["cost"]
    if not isinstance(tiers, dict) or set(tiers) != set(TIERS):
        raise PlanError(f"[planner.tiers] must hold exactly {list(TIERS)}")
    if not isinstance(cost, dict) or not all(isinstance(k, str) and COST_KEY.fullmatch(k) for k in cost):
        raise PlanError("[planner.cost] keys must read lane/tool/profile")
    one = Decimal(1)
    return {
        "exploration_weight": _decimal(planner["exploration_weight"], "exploration_weight", Decimal(0), one),
        "unreached_hops": _whole(planner["unreached_hops"], "unreached_hops", 100),
        "recon_likelihood": _decimal(planner["recon_likelihood"], "recon_likelihood", Decimal(0), one),
        "recon_confidence": _decimal(planner["recon_confidence"], "recon_confidence", Decimal(0), one),
        "tiers": {t: _decimal(tiers[t], f"tiers.{t}", Decimal(0), web_1.TIER_MAX) for t in TIERS},
        "cost": {k: _whole(cost[k], f"cost.{k}", 1_000_000) for k in sorted(cost)},
    }


# web-1's RuleSet fields, its frozen table aside. Its own module comes first in `modules`.
SET: dict[str, Any] = {
    "id": "web-1",
    "modules": ("knight.rules.web_1_set", "knight.rules.web_1", "knight.rules.common", "knight.naming", "knight.addresses"),
    "jobs": web_1._rule_jobs,
    "score": web_1._score,
    "weight_keys": frozenset(web_1.WEIGHT_KEYS),
    "weights": weights,
    "failure_cap": None,
    "cap_key": None,
}
