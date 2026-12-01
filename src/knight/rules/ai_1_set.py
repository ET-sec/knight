"""ai-1's entry in the registry: every field of the set but its frozen table, its failure cap and its advisor filter.

The entry lives here, in the module ai-1 declares first, so the plan's rules_sha256 covers it. The score and the
weights schema are web-1's (web_1._score, web_1_set.weights), read from ai-1's own table, `[rules."ai-1".planner]`.
The advisor filter holds any advisor proposal to the failure cap (caps.capped_advisor) and then puts a hypothesis on
each candidate of a rule agents.HYPOTHESES names. plan.make refuses an advisor round under this set, so in this
version the cap never meets a proposal. rules/__init__.py registers the set with the frozen table.
"""

from __future__ import annotations

from typing import Any

from knight.rules import agents, ai_1, caps, web_1, web_1_set

FAILURE_CAP = agents.FAILURE_CAP


def advisor_filter(ranked: dict[str, Any], failed: list[dict[str, Any]]) -> dict[str, Any]:
    """ai-1's advisor filter: the failure cap on advisor proposals, then a hypothesis on each new rule's candidate."""
    return agents.hypotheses(caps.capped_advisor(ranked, failed, FAILURE_CAP, agents.cap_key))


# ai-1's RuleSet fields, its frozen table aside. Its own module comes first in `modules`.
SET: dict[str, Any] = {
    "id": "ai-1",
    "modules": (
        "knight.rules.ai_1_set",
        "knight.rules.ai_1",
        "knight.rules.agents",
        "knight.rules.caps",
        "knight.rules.web_1_set",
        "knight.rules.web_1",
        "knight.rules.common",
        "knight.naming",
        "knight.addresses",
    ),
    "jobs": ai_1._rule_jobs,
    "score": web_1._score,
    "advisor_filter": advisor_filter,
    "weight_keys": frozenset(web_1.WEIGHT_KEYS),
    "weights": web_1_set.weights,
    "failure_cap": FAILURE_CAP,
    "cap_key": agents.cap_key,
}
