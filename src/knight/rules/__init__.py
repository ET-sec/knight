"""The rule sets a plan can name, by id. This version holds web-1, ai-1, ai-2, mcp-1, verify-ai-1, web-2, web-3, re-1, re-2
and all-1, emulate-1,
actor-1, infra-1 and infra-2, and plans with web-1 unless told otherwise. all-1 is one set for the whole engagement (rules/all_1.py). verify-ai-1 plans no choice: it holds the calls of one knight verify --ai run
(rules/verify_ai_1.py). re-1 and re-2 plan for the scope's artifacts and never for a target (rules/re_1.py,
rules/re_2.py). emulate-1 plans an adversary profile's steps (rules/emulate_1.py), and actor-1 plans each in its
own lane and reads a profile's newer format (rules/actor_1.py). infra-1 plans web-1's jobs and
nuclei's reviewed template sets on each HTTP origin (rules/infra_1.py), and infra-2 the same with file-read in
kev-verify's place (rules/infra_2.py).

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
a set that could run code no plan hashes or that differs from its own module's entry. A set may name a ranking of its
own (`rank`), from a module it declares, which plan.compute calls in place of knight.rules.common._rank; a set that
names none ranks with common, as every set before the field did. An entry that leaves a field out holds that field to
its default, so the frozen sets' entries, written before such a field existed, stay what they were, and a set that
gives a left-out field anything else is refused. This package itself is in no
plan's hash, so an edit to it is reviewed as code. A set is never edited once it is frozen: a change to any module it
declares fails tests/test_rules_hashing.py naming the module, and belongs in a new set with a new id.
"""

from __future__ import annotations

import sys
from dataclasses import MISSING, dataclass, fields
from typing import Any, Callable

from knight.rules import actor_1_set, ai_1_set, ai_2_set, emulate_1_set, infra_1_set, infra_2_set, all_1_set, mcp_1_set, re_1_set, re_2_set, verify_ai_1_set, web_1_set, web_2_set, web_3_set
from knight.rules.caps import CapKey
from knight.rules.common import JobRule, Score

# A rule set's weights schema: the planner table the set reads, in canonical form, or PlanError. Unknown keys are
# refused, never ignored.
Weights = Callable[[Any], dict[str, Any]]
# A rule set's advisor filter: called with the ranking and the failed jobs, after the ranking, it gives the ranking
# with the advisor's proposals held to the set's own checks. web-1's passes the ranking through.
AdvisorFilter = Callable[[dict[str, Any], list[dict[str, Any]]], dict[str, Any]]
# A rule set's own ranking: called as common._rank is, with the recorded scope, done jobs, weights, nodes, advisor
# proposals, failed jobs and hashes, and the set's job rule and score by keyword, it gives the ranked candidates.
Rank = Callable[..., dict[str, Any]]
# A rule set's account rule: called with one ranked candidate and the job rule's nodes, it gives the test account the
# candidate's call names, or None for none (emulate-1 and actor-1 declare one).
AccountRule = Callable[[dict[str, Any], list[dict[str, Any]]], "str | None"]
# A rule set's unasked rule: called with the ranking, the scope's targets and the job rule's nodes, it gives the skips that
# say why the job rule was asked about no host it answers for (actor-1 alone declares one).
UnaskedRule = Callable[[dict[str, Any], list[Any], list[dict[str, Any]]], "list[dict[str, str]]"]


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
    # The set's own ranking, in place of common._rank, when it needs rows common does not build (web-2's accounts).
    # None ranks with common._rank. No frozen set's entry names it, so each of those holds it at None.
    rank: Rank | None = None
    # The test account each candidate's call names, from the signed scope alone (plan.compute applies it after the
    # ranking). A set with none names no account and keeps its entry as it was: the field is left out of the entry
    # register compares with the set's SET when it is None, so no frozen set moves.
    account: AccountRule | None = None
    # The skips a plan holds when the job rule was never asked. None leaves the field out of the entry, as with `account`.
    unasked: UnaskedRule | None = None
    # True for a set whose rules read the jobs a call tried and never finished (graph.unfinished): its plans record that list
    # as an input of their own, and no other set's plan holds it.
    unfinished: bool | None = None


RULE_SETS: dict[str, RuleSet] = {}
DEFAULT = "web-1"
# The one set whose weights are the top-level [planner] table of config/knight.toml; every other set reads
# [rules."<id>".planner], with its own .tiers and .cost.
PLANNER_TABLE_SET = "web-1"


def register(rule_set: RuleSet) -> None:
    """Hold a rule set under its id, or RuleSetError when it could run code no plan hashes.

    Refused: an id a set already holds; a failure cap without a key or below 1; a capped set that does not declare
    knight.rules.caps, and a set that declares it with no cap; a job rule, score, advisor filter, weights schema, cap
    key, account rule or unasked rule from a module the set does not declare, or that is not the very object its module holds under its
    name, such as a closure, a lambda or a function that claims another module or name; a cap number that FAILURE_CAP
    in the set's own module, the first it declares, does not hold; and a set that differs from the entry SET there.
    A ranking is code like the job rule, held to the same checks. The entry is held by `_entry_holds`.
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
    for field in ("jobs", "score", "advisor_filter", "weights", "cap_key", "rank", "account", "unasked"):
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
    if not _entry_holds(rule_set, getattr(sys.modules.get(own), "SET", None)):
        raise RuleSetError(f"rule set {rule_set.id!r} differs from the entry SET in its own module {own}, so the plan's rules_sha256 would not cover it")
    RULE_SETS[rule_set.id] = rule_set


def _entry_holds(rule_set: RuleSet, entry: Any) -> bool:
    """Whether an entry SET holds this set: a dict naming only the set's fields but the frozen table, equal to the set
    in each field it names, and each field it leaves out one with a default that the set holds as that very object.

    Every field added since the five frozen entries were written defaults to None, so an entry that leaves one out still
    says it, and its module's hash covers that; a set that gives such a field anything else differs from its entry."""
    if not isinstance(entry, dict):
        return False
    named = [f for f in fields(rule_set) if f.name != "frozen"]
    if not set(entry) <= {f.name for f in named}:
        return False
    for f in named:
        if f.name in entry:
            if entry[f.name] != getattr(rule_set, f.name):
                return False
        elif f.default is MISSING or getattr(rule_set, f.name) is not f.default:
            return False
    return True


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
# web-2 plans web-1's jobs and a two-account read for each object of the signed scope's access_control list
# (rules/web_2.py); it ranks with its own ranking, web_2._rank, through common_v2, so its table holds web-1's hashes
# for web-1's modules.
register(
    RuleSet(
        **web_2_set.SET,
        frozen={
            "knight.addresses": "a2f7992fae1dfef6e6d36bbcb00a26588e5d05fe963ee99bb2254f4be0011759",
            "knight.naming": "b1d63e4129fd0ef7c36c86e857dfcc711c8d598b2a46371bf39b94de656205c9",
            "knight.rules.common": "67b72cd8aec695796d10af444d38f72920745b62fab689af2e273541c8644994",
            "knight.rules.common_v2": "d73b201ece673ae00143ef9ca37280b3817e8f5b5bf63538f08f76d88680bda8",
            "knight.rules.web_1": "17f557c208e541a7a9a9b68f3cb474d71f810dede5adc37443e1ac79ad4f26ce",
            "knight.rules.web_1_set": "d38962c061aaafd5b4e9c2057579f1d5d93d8f7f396153672cbd738bad8bf61f",
            "knight.rules.web_2": "adafca647620d29085b3fc06483893c911f89c98029085371644484aad1b6db2",
            "knight.rules.web_2_set": "433ca46e1107affaa2a5337a75f9c357bf89ee96385e465ea0543f7d83a83d42",
        },
    )
)
# web-3 plans the variant run of a signed-in flow a map walked to its end (rules/web_3.py); it ranks with
# common_v2 and scores with web-1, so its table holds web-1's hashes for web-1's modules.
register(
    RuleSet(
        **web_3_set.SET,
        frozen={
            "knight.addresses": "a2f7992fae1dfef6e6d36bbcb00a26588e5d05fe963ee99bb2254f4be0011759",
            "knight.naming": "b1d63e4129fd0ef7c36c86e857dfcc711c8d598b2a46371bf39b94de656205c9",
            "knight.rules.common": "67b72cd8aec695796d10af444d38f72920745b62fab689af2e273541c8644994",
            "knight.rules.common_v2": "d73b201ece673ae00143ef9ca37280b3817e8f5b5bf63538f08f76d88680bda8",
            "knight.rules.web_1": "17f557c208e541a7a9a9b68f3cb474d71f810dede5adc37443e1ac79ad4f26ce",
            "knight.rules.web_1_set": "d38962c061aaafd5b4e9c2057579f1d5d93d8f7f396153672cbd738bad8bf61f",
            "knight.rules.web_3": "90f89dce8b40270ab4679bad14d0d47f59a65927ccee75383a70e893be51e112",
            "knight.rules.web_3_set": "f8bec112f0cd01b510934891403ed071ebcdaf2487fce95fac3ed219f3130073",
        },
    )
)
# re-1 plans identify on each artifact the signed scope lists (rules/re_1.py), with its own ranking, re_1._rank, since
# common's ranks jobs for targets; it reads common's scope checks, so its table holds web-1's hashes for those modules.
register(
    RuleSet(
        **re_1_set.SET,
        frozen={
            "knight.addresses": "a2f7992fae1dfef6e6d36bbcb00a26588e5d05fe963ee99bb2254f4be0011759",
            "knight.naming": "b1d63e4129fd0ef7c36c86e857dfcc711c8d598b2a46371bf39b94de656205c9",
            "knight.rules.common": "67b72cd8aec695796d10af444d38f72920745b62fab689af2e273541c8644994",
            "knight.rules.re_1": "d86953416f069388b7e69c17fc540a966c3e9781d10f77db25bcd508b73da716",
            "knight.rules.re_1_set": "04526df0bf850d08bcb185bafba5800275b3b2bdca8b1409c68a902aa0ce1349",
        },
    )
)
# re-2 calls re-1's rules and ranking whole and adds the export and the ranked places (rules/re_2.py), so its table holds
# re-1's hashes for re-1's modules.
register(
    RuleSet(
        **re_2_set.SET,
        frozen={
            "knight.addresses": "a2f7992fae1dfef6e6d36bbcb00a26588e5d05fe963ee99bb2254f4be0011759",
            "knight.naming": "b1d63e4129fd0ef7c36c86e857dfcc711c8d598b2a46371bf39b94de656205c9",
            "knight.rules.common": "67b72cd8aec695796d10af444d38f72920745b62fab689af2e273541c8644994",
            "knight.rules.re_1": "d86953416f069388b7e69c17fc540a966c3e9781d10f77db25bcd508b73da716",
            "knight.rules.re_1_set": "04526df0bf850d08bcb185bafba5800275b3b2bdca8b1409c68a902aa0ce1349",
            "knight.rules.re_2": "3af9011c20344f56dc7dc5c702c416cc0329bf4e89efe7ef7db201acca6cc1f7",
            "knight.rules.re_2_set": "0b5a6f9af904641509e98bc96bfacd32d506407105b879f2b1a3a57333f3b319",
        },
    )
)
# emulate-1 plans an adversary profile's steps (rules/emulate_1.py); it reads common's
# ranking and naming's canonical form, so its table holds web-1's hashes for those modules.
register(
    RuleSet(
        **emulate_1_set.SET,
        frozen={
            "knight.addresses": "a2f7992fae1dfef6e6d36bbcb00a26588e5d05fe963ee99bb2254f4be0011759",
            "knight.naming": "b1d63e4129fd0ef7c36c86e857dfcc711c8d598b2a46371bf39b94de656205c9",
            "knight.rules.common": "67b72cd8aec695796d10af444d38f72920745b62fab689af2e273541c8644994",
            "knight.rules.emulate_1": "e62c678d29d1d66dff49d58b6e67fa0c3c64eec6e4136452536fc3d166678c01",
            "knight.rules.emulate_1_set": "a3f2d0264c1054cefc26549b5a3c30215f4ec29c6ee8077eb5d658b10f8a3438",
        },
    )
)
# actor-1 plans an adversary profile's steps in their own lanes (rules/actor_1.py). It calls
# emulate-1's helpers, so its table holds emulate-1's hash for that module.
register(
    RuleSet(
        **actor_1_set.SET,
        frozen={
            "knight.addresses": "a2f7992fae1dfef6e6d36bbcb00a26588e5d05fe963ee99bb2254f4be0011759",
            "knight.naming": "b1d63e4129fd0ef7c36c86e857dfcc711c8d598b2a46371bf39b94de656205c9",
            "knight.rules.actor_1": "886371c1efc60f6373c5fef39e743814aef961d42062ac1f7cda527df4a863e2",
            "knight.rules.actor_1_set": "e4a11f7eeee8f5c156020c90445375fe35c7bb447ec23926c9dd54111d60cffe",
            "knight.rules.common": "67b72cd8aec695796d10af444d38f72920745b62fab689af2e273541c8644994",
            "knight.rules.emulate_1": "e62c678d29d1d66dff49d58b6e67fa0c3c64eec6e4136452536fc3d166678c01",
        },
    )
)
# infra-1 plans web-1's jobs and then nuclei's reviewed template sets on each HTTP origin (rules/infra_1.py). It calls web-1's rules whole, so its table holds web-1's hashes for those modules.
register(
    RuleSet(
        **infra_1_set.SET,
        frozen={
            "knight.addresses": "a2f7992fae1dfef6e6d36bbcb00a26588e5d05fe963ee99bb2254f4be0011759",
            "knight.naming": "b1d63e4129fd0ef7c36c86e857dfcc711c8d598b2a46371bf39b94de656205c9",
            "knight.rules.caps": "bf63114f372b372df1a3773921313f878eb67c3db97d6d0a2ed4c9ffeff49637",
            "knight.rules.common": "67b72cd8aec695796d10af444d38f72920745b62fab689af2e273541c8644994",
            "knight.rules.infra_1": "66b05d2a70638e14e7a12140f8d786beb268496c55857f9705c1743b649cf787",
            "knight.rules.infra_1_set": "302789f5360ce8335815d1c72350066fa28cd455676c1ff0cdac3f63b7363d58",
            "knight.rules.web_1": "17f557c208e541a7a9a9b68f3cb474d71f810dede5adc37443e1ac79ad4f26ce",
            "knight.rules.web_1_set": "d38962c061aaafd5b4e9c2057579f1d5d93d8f7f396153672cbd738bad8bf61f",
        },
    )
)
# infra-2 plans web-1's jobs and then nuclei's detect, default-logins and file-read, whole, on each HTTP origin, and its services set at each
# other open port it has checks for (rules/infra_2.py). It calls web-1's rules whole, as infra-1 does.
register(
    RuleSet(
        **infra_2_set.SET,
        frozen={
            "knight.addresses": "a2f7992fae1dfef6e6d36bbcb00a26588e5d05fe963ee99bb2254f4be0011759",
            "knight.naming": "b1d63e4129fd0ef7c36c86e857dfcc711c8d598b2a46371bf39b94de656205c9",
            "knight.rules.caps": "bf63114f372b372df1a3773921313f878eb67c3db97d6d0a2ed4c9ffeff49637",
            "knight.rules.common": "67b72cd8aec695796d10af444d38f72920745b62fab689af2e273541c8644994",
            "knight.rules.infra_2": "7ce896136d34a2c460218d65a5fd81a7631a529fe2f48cf67c97930ec50ed3cd",
            "knight.rules.infra_2_set": "7bfabd085d562200a62f28b0ec5a61a01cbf648e111c2f1e4f6ec0b3af532f74",
            "knight.rules.web_1": "17f557c208e541a7a9a9b68f3cb474d71f810dede5adc37443e1ac79ad4f26ce",
            "knight.rules.web_1_set": "d38962c061aaafd5b4e9c2057579f1d5d93d8f7f396153672cbd738bad8bf61f",
        },
    )
)
# all-1 plans every job the older sets plan, from their own code, and the tools none of them names (rules/all_1.py); it ranks
# with web_2's ranking, handed the signed lists, and scores with web-1, so its table holds each older module at the hash its own set froze.
register(
    RuleSet(
        **all_1_set.SET,
        frozen={
            "knight.addresses": "a2f7992fae1dfef6e6d36bbcb00a26588e5d05fe963ee99bb2254f4be0011759",
            "knight.naming": "b1d63e4129fd0ef7c36c86e857dfcc711c8d598b2a46371bf39b94de656205c9",
            "knight.rules.agents": "468bdad3ceb4a27b0decaa2b4cf5ca288645a4e20d8c6d8d2705d46ca5b6afdc",
            "knight.rules.ai_1": "c61bdec5cd691f72b296af34320bcf7f5b292dd18f26399e960ea7f1a78ae27a",
            "knight.rules.all_1": "f2db649a1802191f30f7382388f0de835c23e57ff8d55da7c63ea95a49b6a51b",
            "knight.rules.all_1_set": "7a2238221dd8f77eba03f08b1a41f6443864e3eafd103c8b97633eaefff580a6",
            "knight.rules.caps": "bf63114f372b372df1a3773921313f878eb67c3db97d6d0a2ed4c9ffeff49637",
            "knight.rules.common": "67b72cd8aec695796d10af444d38f72920745b62fab689af2e273541c8644994",
            "knight.rules.common_v2": "d73b201ece673ae00143ef9ca37280b3817e8f5b5bf63538f08f76d88680bda8",
            "knight.rules.listed": "5f0216883b8c2bcb6fbca634e0d955c88ed61ceebb2dbfa671101cd4162cb845",
            "knight.rules.mcp_1": "774e04aa9467e4830d8d75676ab6559a22e6e7cce1b346c7adf1971c5df0eba7",
            "knight.rules.ports": "a9437a1f2c2e82c66fa6b2386d8e85d06cfb97fd419a6c1eb97d1facfc3b3138",
            "knight.rules.steer": "a509efe2c630fd4c8917a090947274720d91fc04da3c43dcdf12ac53e3505e3f",
            "knight.rules.web_1": "17f557c208e541a7a9a9b68f3cb474d71f810dede5adc37443e1ac79ad4f26ce",
            "knight.rules.web_1_set": "d38962c061aaafd5b4e9c2057579f1d5d93d8f7f396153672cbd738bad8bf61f",
            "knight.rules.web_2": "adafca647620d29085b3fc06483893c911f89c98029085371644484aad1b6db2",
            "knight.rules.web_3": "90f89dce8b40270ab4679bad14d0d47f59a65927ccee75383a70e893be51e112",
        },
    )
)
