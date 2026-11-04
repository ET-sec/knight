"""The rule sets a plan can name, by id. This version holds web-1 alone, and plans with it unless told otherwise.

A rule set is the job rule that proposes jobs for one target, the score that ranks them, the planner weights the
score reads and the schema that holds a weights table to them, the modules its rules read, and the SHA-256 each of
those modules is frozen at (rules/hashing.py reads them). Each set reads its own weights table in config/knight.toml:
web-1 the `[planner]` table, as before sets had tables of their own, and any other set `[rules."<id>".planner]`, so
a key one set adds never reaches another set's schema. plan.compute picks a set with `get`; an id no set holds is a RuleSetError, never a fallback to another set.
`register` refuses an id already held, so no set can be replaced under a name a recorded plan names. A set is never
edited once it is frozen: a change to any module it declares fails tests/test_rules_hashing.py naming the module, and
belongs in a new set with a new id.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Callable

from knight.rules import caps, web_1
from knight.rules.caps import CapKey
from knight.rules.common import COST_KEY, TIERS, JobRule, PlanError, Score, _decimal, _whole

# A rule set's weights schema: the planner table the set reads, in canonical form, or PlanError. Unknown keys are
# refused, never ignored.
Weights = Callable[[Any], dict[str, Any]]


class RuleSetError(Exception):
    """No rule set is registered under an id, or one already is."""


@dataclass(frozen=True)
class RuleSet:
    id: str
    # The modules the set's rules read, its own first; none of them imports plan, graph, records or run.
    modules: tuple[str, ...]
    jobs: JobRule
    score: Score
    weight_keys: frozenset[str]
    weights: Weights
    # Each declared module's SHA-256 when the set was frozen, by module name.
    frozen: dict[str, str]
    # How many times a job may fail, for a cause the target produced, before the set stops proposing it, and which
    # failed jobs count together (rules/caps.py). Both or neither; web-1 sets neither, its crawl cap is its own code.
    failure_cap: int | None = None
    cap_key: CapKey | None = None

    def job_rule(self) -> JobRule:
        """The set's job rule, with its failure cap applied when it declares one."""
        if self.failure_cap is None or self.cap_key is None:
            return self.jobs
        return caps.capping(self.jobs, self.failure_cap, self.cap_key)


RULE_SETS: dict[str, RuleSet] = {}
DEFAULT = "web-1"
# The one set whose weights are the top-level [planner] table of config/knight.toml; every other set reads
# [rules."<id>".planner], with its own .tiers and .cost.
PLANNER_TABLE_SET = "web-1"


def register(rule_set: RuleSet) -> None:
    """Hold a rule set under its id, or RuleSetError when a set already holds that id or declares a failure cap without a key or below 1."""
    if rule_set.id in RULE_SETS:
        raise RuleSetError(f"rule set {rule_set.id!r} is already registered")
    cap = rule_set.failure_cap
    if (cap is None) != (rule_set.cap_key is None) or (cap is not None and (type(cap) is not int or cap < 1)):
        raise RuleSetError(f"rule set {rule_set.id!r} needs both a failure cap of at least 1 and a cap key, or neither")
    RULE_SETS[rule_set.id] = rule_set


def get(id: str) -> RuleSet:
    """The rule set registered under this id, or RuleSetError naming the ids this version holds."""
    found = RULE_SETS.get(id)
    if found is None:
        raise RuleSetError(f"no rule set {id!r} is registered; this version holds {', '.join(sorted(RULE_SETS))}")
    return found


def weights_table(id: str) -> tuple[str, ...]:
    """Where the set registered under this id reads its weights in config/knight.toml, as a path of table names."""
    return ("planner",) if id == PLANNER_TABLE_SET else ("rules", id, "planner")


def weights_table_name(id: str) -> str:
    """That table as config/knight.toml spells its header, for a message."""
    return "[planner]" if id == PLANNER_TABLE_SET else f'[rules."{id}".planner]'


def _web_1_weights(planner: Any) -> dict[str, Any]:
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


register(
    RuleSet(
        id="web-1",
        modules=("knight.rules.web_1", "knight.rules.common", "knight.naming", "knight.addresses"),
        jobs=web_1._rule_jobs,
        score=web_1._score,
        weight_keys=frozenset(web_1.WEIGHT_KEYS),
        weights=_web_1_weights,
        frozen={
            "knight.addresses": "a2f7992fae1dfef6e6d36bbcb00a26588e5d05fe963ee99bb2254f4be0011759",
            "knight.naming": "b1d63e4129fd0ef7c36c86e857dfcc711c8d598b2a46371bf39b94de656205c9",
            "knight.rules.common": "67b72cd8aec695796d10af444d38f72920745b62fab689af2e273541c8644994",
            "knight.rules.web_1": "17f557c208e541a7a9a9b68f3cb474d71f810dede5adc37443e1ac79ad4f26ce",
        },
    )
)
