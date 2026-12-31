"""all-1's entry in the registry: every field of the set but its frozen table, its failure cap and its advisor filter.

The entry lives here, in the module all-1 declares first, so the plan's rules_sha256 covers it. The score and the weights
schema are web-1's (web_1._score, web_1_set.weights), read from all-1's own table, `[rules."all-1".planner]`, which prices
every job the set can plan. Its ranking is all_1._rank: web_2._rank, which hands web-2's rule the scope's access_control list and
carries each job's test accounts onto its candidate, with the signed lists rules/listed.py reads and the slow jobs held back
until the quick ones are done. Its plans record the jobs a call tried and never finished (`unfinished`), which that ranking reads. The advisor filter holds a proposal to web-1's crawl cap and to the failure cap,
then puts a hypothesis on each candidate of a rule agents.HYPOTHESES names. plan.make refuses an advisor round under this
set, as under every set but web-1. rules/__init__.py registers the set with the frozen table.
"""

from __future__ import annotations

from typing import Any

from knight.rules import agents, all_1, caps, web_1, web_1_set

FAILURE_CAP = all_1.FAILURE_CAP


def advisor_filter(ranked: dict[str, Any], failed: list[dict[str, Any]]) -> dict[str, Any]:
    """all-1's advisor filter: web-1's crawl cap, the failure cap on advisor proposals, then the hypotheses."""
    return agents.hypotheses(caps.capped_advisor(web_1_set.advisor_filter(ranked, failed), failed, FAILURE_CAP, all_1.cap_key))


# all-1's RuleSet fields, its frozen table aside. Its own module comes first in `modules`.
SET: dict[str, Any] = {
    "id": "all-1",
    "modules": (
        "knight.rules.all_1_set",
        "knight.rules.all_1",
        "knight.rules.listed",
        "knight.rules.ports",
        "knight.rules.web_3",
        "knight.rules.web_2",
        "knight.rules.common_v2",
        "knight.rules.steer",
        "knight.rules.ai_1",
        "knight.rules.mcp_1",
        "knight.rules.agents",
        "knight.rules.caps",
        "knight.rules.web_1_set",
        "knight.rules.web_1",
        "knight.rules.common",
        "knight.naming",
        "knight.addresses",
    ),
    "jobs": all_1._rule_jobs,
    "score": web_1._score,
    "advisor_filter": advisor_filter,
    "weight_keys": frozenset(web_1.WEIGHT_KEYS),
    "weights": web_1_set.weights,
    "failure_cap": FAILURE_CAP,
    "cap_key": all_1.cap_key,
    "rank": all_1._rank,
    "unfinished": True,
}
