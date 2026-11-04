"""web-1's entry in the registry: every field of the set but its frozen table, its weights schema and its advisor filter.

The entry lives here, in a module web-1 declares first, so each piece that can change a plan is hashed into the plan's
rules_sha256: the job rule and score (rules/web_1.py), the schema and the advisor filter below, and this entry, which
names them and says web-1 sets no failure cap. The advisor filter holds the advisor's crawls to web-1's crawl cap.
rules/__init__.py registers the set with the frozen table, which cannot hash itself. This module imports nothing from
the registry, so its own hash never covers the table.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any

from knight import naming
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


def advisor_filter(ranked: dict[str, Any], failed: list[dict[str, Any]]) -> dict[str, Any]:
    """web-1's advisor filter: web-1 sets no failure cap, and holds the advisor's crawls to rule web.first-crawl's cap.

    An advisor crawl of an origin whose crawls on its target failed web_1.CRAWL_MAX_FAILURES times, counted per
    origin over every page budget as the rule counts them, is refused, never planned around: the plan cannot hold it.
    Proposals are read in their recorded order, so the first one past the cap is named. Otherwise the ranking passes
    as it is.
    """
    for c in sorted((c for c in ranked["candidates"] if c["origin"] == "advisor"), key=lambda c: c["proposal"]):
        where = naming.origin(c["inputs"]) if (c["lane"], c["tool"]) == ("web", "scrapling") else None
        failures = web_1._crawl_failures(c["target"], failed).get(where, 0) if where else 0
        if where and failures >= web_1.CRAWL_MAX_FAILURES:
            raise PlanError(f"advisor proposal {c['proposal']} crawls {where[0]} port {where[1]}, an origin whose crawl failed {failures} times: past the crawl cap, so no plan holds it; plan again")
    return ranked


# web-1's RuleSet fields, its frozen table aside. Its own module comes first in `modules`.
SET: dict[str, Any] = {
    "id": "web-1",
    "modules": ("knight.rules.web_1_set", "knight.rules.web_1", "knight.rules.common", "knight.naming", "knight.addresses"),
    "jobs": web_1._rule_jobs,
    "score": web_1._score,
    "advisor_filter": advisor_filter,
    "weight_keys": frozenset(web_1.WEIGHT_KEYS),
    "weights": weights,
    "failure_cap": None,
    "cap_key": None,
}
