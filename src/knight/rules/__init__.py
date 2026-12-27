"""The rule sets a plan can name, by id. This version holds web-1, ai-1, ai-2, mcp-1 and verify-ai-1, and plans with
web-1 unless told otherwise. verify-ai-1 plans no choice: it holds the calls of one knight verify --ai run
(rules/verify_ai_1.py).

A rule set is the job rule that proposes jobs for one target, the score that ranks them, the planner weights the
score reads and the schema that holds a weights table to them, the modules its rules read, and the SHA-256 each of
those modules is frozen at (rules/hashing.py reads them). Each set reads its own weights table in config/knight.toml:
web-1 the `[planner]` table, as before sets had tables of their own, and any other set `[rules."<id>".planner]`, so
a key one set adds never reaches another set's schema. plan.compute picks a set with `get`, and an id no set holds is a
PlanError there, never a fallback to another set. plan.check answers a knight-plan/2 plan that names such an id with
`rules differs when recomputed` and a sentence naming both ids, before it reads the plan's weights; a knight-plan/1
plan is always recomputed with web-1.

Every piece of a set that can change a plan lives in a module the set declares, so its hash is in the plan's
rules_sha256: each set's entry (every field but the frozen table) and its weights schema sit in its own module, the
first it declares (web-1's is rules/web_1_set.py), and so does the code that applies a failure cap: a capped set's
job rule applies its cap itself, and its advisor filter holds the advisor's proposals to it. plan.compute runs the job
rule, the score and the advisor filter as the entry names them; this package runs none of a set's code and applies no
cap. `register` refuses an id already held, so no set can be replaced under a name a recorded plan names, and refuses
a set that could run code no plan hashes or that differs from its own module's entry. This package itself is in no
plan's hash, so an edit to it is reviewed as code. A set is never edited once it is frozen: a change to any module it
declares fails tests/test_rules_hashing.py naming the module, and belongs in a new set with a new id.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, fields
from typing import Any, Callable

from knight.rules import ai_1_set, ai_2_set, mcp_1_set, verify_ai_1_set, web_1_set
from knight.rules.caps import CapKey
from knight.rules.common import JobRule, Score

# A rule set's weights schema: the planner table the set reads, in canonical form, or PlanError. Unknown keys are
# refused, never ignored.
Weights = Callable[[Any], dict[str, Any]]
# A rule set's advisor filter: called with the ranking and the failed jobs, after the ranking, it gives the ranking
# with the advisor's proposals held to the set's own checks. web-1's passes the ranking through.
AdvisorFilter = Callable[[dict[str, Any], list[dict[str, Any]]], dict[str, Any]]


class RuleSetError(Exception):
    """No rule set is registered under an id, or one already is."""


@dataclass(frozen=True)
class RuleSet:
    id: str
    # The modules the set's rules read, its own first; none of them imports plan, graph, records or run.
    modules: tuple[str, ...]
    # The job rule, its failure cap applied when the set declares one, and the score.
    jobs: JobRule
    score: Score
    advisor_filter: AdvisorFilter
    weight_keys: frozenset[str]
    weights: Weights
    # Each declared module's SHA-256 when the set was frozen, by module name.
    frozen: dict[str, str]
    # How many times a job may fail, for a cause the target produced, before the set stops proposing it, and which
    # failed jobs count together (rules/caps.py). Both or neither; a capped set declares knight.rules.caps, holds the
    # number as FAILURE_CAP in its own module, and applies it there, in its job rule and its advisor filter. Here both
    # are data register checks; nothing reads them to plan. web-1 sets neither, its crawl cap is its own code.
    failure_cap: int | None = None
    cap_key: CapKey | None = None


RULE_SETS: dict[str, RuleSet] = {}
DEFAULT = "web-1"
# The one set whose weights are the top-level [planner] table of config/knight.toml; every other set reads
# [rules."<id>".planner], with its own .tiers and .cost.
PLANNER_TABLE_SET = "web-1"


def register(rule_set: RuleSet) -> None:
    """Hold a rule set under its id, or RuleSetError when it could run code no plan hashes.

    Refused: an id a set already holds; a failure cap without a key or below 1; a capped set that does not declare
    knight.rules.caps, and a set that declares it with no cap; a job rule, score, advisor filter, weights schema or cap
    key from a module the set does not declare, or that is not the very object its module holds under its
    name, such as a closure, a lambda or a function that claims another module or name; a cap number that FAILURE_CAP
    in the set's own module, the first it declares, does not hold; and a set that differs from the entry SET there.
    """
    if rule_set.id in RULE_SETS:
        raise RuleSetError(f"rule set {rule_set.id!r} is already registered")
    cap = rule_set.failure_cap
    if (cap is None) != (rule_set.cap_key is None) or (cap is not None and (type(cap) is not int or cap < 1)):
        raise RuleSetError(f"rule set {rule_set.id!r} needs both a failure cap of at least 1 and a cap key, or neither")
    if cap is not None and "knight.rules.caps" not in rule_set.modules:
        raise RuleSetError(f"rule set {rule_set.id!r} caps failures and does not declare knight.rules.caps, the code that applies the cap")
    if cap is None and "knight.rules.caps" in rule_set.modules:
        raise RuleSetError(f"rule set {rule_set.id!r} declares knight.rules.caps and sets no failure cap; a set that caps names its cap and key in its entry")
    for field in ("jobs", "score", "advisor_filter", "weights", "cap_key"):
        code = getattr(rule_set, field)
        if code is None:
            continue
        module, qualname = getattr(code, "__module__", None), getattr(code, "__qualname__", None)
        name = f"{module}.{qualname if isinstance(qualname, str) else type(code).__name__}"
        if module not in rule_set.modules:
            raise RuleSetError(f"rule set {rule_set.id!r} runs {name} as its {field}, from a module it does not declare, so no plan could hash it")
        if not isinstance(qualname, str) or getattr(sys.modules.get(module), qualname, None) is not code:
            raise RuleSetError(f"rule set {rule_set.id!r} runs {name} as its {field}, which is not the object its module holds under that name, so no plan could hash it")
    own = rule_set.modules[0]
    if cap is not None:
        held = getattr(sys.modules.get(own), "FAILURE_CAP", None)
        if held != cap or type(held) is not int:
            raise RuleSetError(f"rule set {rule_set.id!r} caps failures at {cap} and FAILURE_CAP in its own module {own} is {held!r}")
    entry = {f.name: getattr(rule_set, f.name) for f in fields(rule_set) if f.name != "frozen"}
    if getattr(sys.modules.get(own), "SET", None) != entry:
        raise RuleSetError(f"rule set {rule_set.id!r} differs from the entry SET in its own module {own}, so the plan's rules_sha256 would not cover it")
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


register(
    RuleSet(
        **web_1_set.SET,
        frozen={
            "knight.addresses": "a2f7992fae1dfef6e6d36bbcb00a26588e5d05fe963ee99bb2254f4be0011759",
            "knight.naming": "b1d63e4129fd0ef7c36c86e857dfcc711c8d598b2a46371bf39b94de656205c9",
            "knight.rules.common": "67b72cd8aec695796d10af444d38f72920745b62fab689af2e273541c8644994",
            "knight.rules.web_1": "17f557c208e541a7a9a9b68f3cb474d71f810dede5adc37443e1ac79ad4f26ce",
            "knight.rules.web_1_set": "d38962c061aaafd5b4e9c2057579f1d5d93d8f7f396153672cbd738bad8bf61f",
        },
    )
)
# ai-1 and mcp-1 call web-1's rules whole, so their tables hold web-1's hashes for web-1's modules.
register(
    RuleSet(
        **ai_1_set.SET,
        frozen={
            "knight.addresses": "a2f7992fae1dfef6e6d36bbcb00a26588e5d05fe963ee99bb2254f4be0011759",
            "knight.naming": "b1d63e4129fd0ef7c36c86e857dfcc711c8d598b2a46371bf39b94de656205c9",
            "knight.rules.agents": "468bdad3ceb4a27b0decaa2b4cf5ca288645a4e20d8c6d8d2705d46ca5b6afdc",
            "knight.rules.ai_1": "c61bdec5cd691f72b296af34320bcf7f5b292dd18f26399e960ea7f1a78ae27a",
            "knight.rules.ai_1_set": "2f899ecfd2b4712320f34ba713ef459b860061e2d21643a55db75c2798aa431d",
            "knight.rules.caps": "bf63114f372b372df1a3773921313f878eb67c3db97d6d0a2ed4c9ffeff49637",
            "knight.rules.common": "67b72cd8aec695796d10af444d38f72920745b62fab689af2e273541c8644994",
            "knight.rules.web_1": "17f557c208e541a7a9a9b68f3cb474d71f810dede5adc37443e1ac79ad4f26ce",
            "knight.rules.web_1_set": "d38962c061aaafd5b4e9c2057579f1d5d93d8f7f396153672cbd738bad8bf61f",
        },
    )
)
register(
    RuleSet(
        **mcp_1_set.SET,
        frozen={
            "knight.addresses": "a2f7992fae1dfef6e6d36bbcb00a26588e5d05fe963ee99bb2254f4be0011759",
            "knight.naming": "b1d63e4129fd0ef7c36c86e857dfcc711c8d598b2a46371bf39b94de656205c9",
            "knight.rules.agents": "468bdad3ceb4a27b0decaa2b4cf5ca288645a4e20d8c6d8d2705d46ca5b6afdc",
            "knight.rules.caps": "bf63114f372b372df1a3773921313f878eb67c3db97d6d0a2ed4c9ffeff49637",
            "knight.rules.common": "67b72cd8aec695796d10af444d38f72920745b62fab689af2e273541c8644994",
            "knight.rules.mcp_1": "774e04aa9467e4830d8d75676ab6559a22e6e7cce1b346c7adf1971c5df0eba7",
            "knight.rules.mcp_1_set": "6b0d1a22901fb1682fc3acb2d6828e5ca173caf9464b304d25d2493b7395f3ff",
            "knight.rules.web_1": "17f557c208e541a7a9a9b68f3cb474d71f810dede5adc37443e1ac79ad4f26ce",
            "knight.rules.web_1_set": "d38962c061aaafd5b4e9c2057579f1d5d93d8f7f396153672cbd738bad8bf61f",
        },
    )
)
# ai-2 calls ai-1's rules whole, so its table holds ai-1's hashes for ai-1's modules.
register(
    RuleSet(
        **ai_2_set.SET,
        frozen={
            "knight.addresses": "a2f7992fae1dfef6e6d36bbcb00a26588e5d05fe963ee99bb2254f4be0011759",
            "knight.naming": "b1d63e4129fd0ef7c36c86e857dfcc711c8d598b2a46371bf39b94de656205c9",
            "knight.rules.agents": "468bdad3ceb4a27b0decaa2b4cf5ca288645a4e20d8c6d8d2705d46ca5b6afdc",
            "knight.rules.ai_1": "c61bdec5cd691f72b296af34320bcf7f5b292dd18f26399e960ea7f1a78ae27a",
            "knight.rules.ai_1_set": "2f899ecfd2b4712320f34ba713ef459b860061e2d21643a55db75c2798aa431d",
            "knight.rules.ai_2": "dec71625dd7e96702fa53d75e8755ee5947350442279d0cc29f0b901413c40d6",
            "knight.rules.ai_2_set": "ef67d4ef090eab18b5d00c494c2e7f2d63e96f43ba36b5b54fa19fedd7fdaf09",
            "knight.rules.caps": "bf63114f372b372df1a3773921313f878eb67c3db97d6d0a2ed4c9ffeff49637",
            "knight.rules.common": "67b72cd8aec695796d10af444d38f72920745b62fab689af2e273541c8644994",
            "knight.rules.steer": "a509efe2c630fd4c8917a090947274720d91fc04da3c43dcdf12ac53e3505e3f",
            "knight.rules.web_1": "17f557c208e541a7a9a9b68f3cb474d71f810dede5adc37443e1ac79ad4f26ce",
            "knight.rules.web_1_set": "d38962c061aaafd5b4e9c2057579f1d5d93d8f7f396153672cbd738bad8bf61f",
        },
    )
)
# verify-ai-1 plans the calls of one knight verify --ai run (rules/verify_ai_1.py); it reads common's ranking and
# naming's canonical form, so its table holds web-1's hashes for those modules.
register(
    RuleSet(
        **verify_ai_1_set.SET,
        frozen={
            "knight.addresses": "a2f7992fae1dfef6e6d36bbcb00a26588e5d05fe963ee99bb2254f4be0011759",
            "knight.naming": "b1d63e4129fd0ef7c36c86e857dfcc711c8d598b2a46371bf39b94de656205c9",
            "knight.rules.common": "67b72cd8aec695796d10af444d38f72920745b62fab689af2e273541c8644994",
            "knight.rules.verify_ai_1": "0632cd4c4df72252dd81a051b22ccc703d99bd2637ded4a4a74cbe7a07079d29",
            "knight.rules.verify_ai_1_set": "eb3f8a96e466ebb58d98162bea808486736332df48f2f08d14f27545a3227fcf",
        },
    )
)
