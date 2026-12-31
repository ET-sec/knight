"""infra-2's entry in the registry: every field of the set but its frozen table, its failure cap and its advisor filter.

The entry lives here, in the module infra-2 declares first, so the plan's rules_sha256 covers it. The score and the
weights schema are web-1's (web_1._score, web_1_set.weights), read from infra-2's own table, `[rules."infra-2".planner]`.
The advisor filter holds any advisor proposal to the failure cap (caps.capped_advisor). rules/__init__.py registers the
set with the frozen table.
"""

from __future__ import annotations

from typing import Any

from knight.rules import caps, infra_2, web_1, web_1_set

FAILURE_CAP = infra_2.FAILURE_CAP


def advisor_filter(ranked: dict[str, Any], failed: list[dict[str, Any]]) -> dict[str, Any]:
    """infra-2's advisor filter: the failure cap on advisor proposals."""
    return caps.capped_advisor(ranked, failed, FAILURE_CAP, infra_2.cap_key)


# infra-2's RuleSet fields, its frozen table aside. Its own module comes first in `modules`.
SET: dict[str, Any] = {
    "id": "infra-2",
    "modules": (
        "knight.rules.infra_2_set",
        "knight.rules.infra_2",
        "knight.rules.caps",
        "knight.rules.web_1_set",
        "knight.rules.web_1",
        "knight.rules.common",
        "knight.naming",
        "knight.addresses",
    ),
    "jobs": infra_2._rule_jobs,
    "score": web_1._score,
    "advisor_filter": advisor_filter,
    "weight_keys": frozenset(web_1.WEIGHT_KEYS),
    "weights": web_1_set.weights,
    "failure_cap": FAILURE_CAP,
    "cap_key": infra_2.cap_key,
}
