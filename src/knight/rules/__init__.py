"""The rule sets a plan can name, by id. This version holds web-1 alone, and plans with it unless told otherwise.

A rule set is the job rule that proposes jobs for one target, the score that ranks them, the planner weights the
score reads, the modules its rules read, and the SHA-256 each of those modules is frozen at (rules/hashing.py reads
them). plan.compute picks a set with `get`; an id no set holds is a RuleSetError, never a fallback to another set.
`register` refuses an id already held, so no set can be replaced under a name a recorded plan names. A set is never
edited once it is frozen: a change to any module it declares fails tests/test_rules_hashing.py naming the module, and
belongs in a new set with a new id.
"""

from __future__ import annotations

from dataclasses import dataclass

from knight.rules import web_1
from knight.rules.common import JobRule, Score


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
    # Each declared module's SHA-256 when the set was frozen, by module name.
    frozen: dict[str, str]


RULE_SETS: dict[str, RuleSet] = {}
DEFAULT = "web-1"


def register(rule_set: RuleSet) -> None:
    """Hold a rule set under its id, or RuleSetError when a set already holds that id."""
    if rule_set.id in RULE_SETS:
        raise RuleSetError(f"rule set {rule_set.id!r} is already registered")
    RULE_SETS[rule_set.id] = rule_set


def get(id: str) -> RuleSet:
    """The rule set registered under this id, or RuleSetError naming the ids this version holds."""
    found = RULE_SETS.get(id)
    if found is None:
        raise RuleSetError(f"no rule set {id!r} is registered; this version holds {', '.join(sorted(RULE_SETS))}")
    return found


register(
    RuleSet(
        id="web-1",
        modules=("knight.rules.web_1", "knight.rules.common", "knight.naming", "knight.addresses"),
        jobs=web_1._rule_jobs,
        score=web_1._score,
        weight_keys=frozenset(web_1.WEIGHT_KEYS),
        frozen={
            "knight.addresses": "a2f7992fae1dfef6e6d36bbcb00a26588e5d05fe963ee99bb2254f4be0011759",
            "knight.naming": "b1d63e4129fd0ef7c36c86e857dfcc711c8d598b2a46371bf39b94de656205c9",
            "knight.rules.common": "67b72cd8aec695796d10af444d38f72920745b62fab689af2e273541c8644994",
            "knight.rules.web_1": "17f557c208e541a7a9a9b68f3cb474d71f810dede5adc37443e1ac79ad4f26ce",
        },
    )
)
