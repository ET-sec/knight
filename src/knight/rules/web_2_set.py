"""web-2's entry in the registry: every field of the set but its frozen table.

The entry lives here, in the module web-2 declares first, so the plan's rules_sha256 covers it. The score, the weights
schema and the advisor filter are web-1's (web_1._score, web_1_set.weights, web_1_set.advisor_filter), read from
web-2's own table, `[rules."web-2".planner]`; plan.make refuses an advisor round under any set but web-1. Its ranking
is web_2._rank (RuleSet.rank), which carries each swap's accounts onto its candidate. rules/__init__.py registers the
set with the frozen table.
"""

from __future__ import annotations

from typing import Any

from knight.rules import web_1, web_1_set, web_2

# web-2's RuleSet fields, its frozen table aside. Its own module comes first in `modules`.
SET: dict[str, Any] = {
    "id": "web-2",
    "modules": (
        "knight.rules.web_2_set",
        "knight.rules.web_2",
        "knight.rules.common_v2",
        "knight.rules.web_1_set",
        "knight.rules.web_1",
        "knight.rules.common",
        "knight.naming",
        "knight.addresses",
    ),
    "jobs": web_2._rule_jobs,
    "score": web_1._score,
    "advisor_filter": web_1_set.advisor_filter,
    "weight_keys": frozenset(web_1.WEIGHT_KEYS),
    "weights": web_1_set.weights,
    "failure_cap": None,
    "cap_key": None,
    "rank": web_2._rank,
}
