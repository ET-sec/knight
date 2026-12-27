"""web-3's entry in the registry: every field of the set but its frozen table.

The entry lives here, in the module web-3 declares first, so the plan's rules_sha256 covers it. The score, the weights
schema and the advisor filter are web-1's (web_1._score, web_1_set.weights, web_1_set.advisor_filter), read from web-3's
own table, `[rules."web-3".planner]`; plan.make refuses an advisor round under any set but web-1. Its ranking is
common_v2._rank (RuleSet.rank), which carries each job's account onto its candidate: web-3's rule reads the graph alone,
so it needs no node of its own, as web-2's does. rules/__init__.py registers the set with the frozen table.
"""

from __future__ import annotations

from typing import Any

from knight.rules import common_v2, web_1, web_1_set, web_3

# web-3's RuleSet fields, its frozen table aside. Its own module comes first in `modules`.
SET: dict[str, Any] = {
    "id": "web-3",
    "modules": (
        "knight.rules.web_3_set",
        "knight.rules.web_3",
        "knight.rules.common_v2",
        "knight.rules.web_1_set",
        "knight.rules.web_1",
        "knight.rules.common",
        "knight.naming",
        "knight.addresses",
    ),
    "jobs": web_3._rule_jobs,
    "score": web_1._score,
    "advisor_filter": web_1_set.advisor_filter,
    "weight_keys": frozenset(web_1.WEIGHT_KEYS),
    "weights": web_1_set.weights,
    "failure_cap": None,
    "cap_key": None,
    "rank": common_v2._rank,
}
