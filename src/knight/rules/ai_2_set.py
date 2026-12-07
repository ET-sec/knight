"""ai-2's entry in the registry: every field of the set but its frozen table.

The entry lives here, in the module ai-2 declares first, so the plan's rules_sha256 covers it. ai-2 is ai-1 with rule
ai.pyrit-steer after it, so it keeps ai-1's score, weights schema, advisor filter, failure cap and cap key, and reads
its own weights table, `[rules."ai-2".planner]`, which is ai-1's with the cost of the plant, the PyRIT run and the
remove added. plan.make refuses an advisor round under this set, as under ai-1. rules/__init__.py registers the set
with the frozen table, whose modules include ai-1's at ai-1's own hashes.
"""

from __future__ import annotations

from typing import Any

from knight.rules import agents, ai_1_set, ai_2, web_1, web_1_set

FAILURE_CAP = ai_1_set.FAILURE_CAP


# ai-2's RuleSet fields, its frozen table aside. Its own module comes first in `modules`, then the steer rule's, then
# ai-1's modules in ai-1's order.
SET: dict[str, Any] = {
    "id": "ai-2",
    "modules": (
        "knight.rules.ai_2_set",
        "knight.rules.ai_2",
        "knight.rules.steer",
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
    "jobs": ai_2._rule_jobs,
    "score": web_1._score,
    "advisor_filter": ai_1_set.advisor_filter,
    "weight_keys": frozenset(web_1.WEIGHT_KEYS),
    "weights": web_1_set.weights,
    "failure_cap": FAILURE_CAP,
    "cap_key": agents.cap_key,
}
