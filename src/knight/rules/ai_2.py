"""Rule set ai-2: ai-1's rules whole, then rule ai.pyrit-steer, the loop's choice of the next PyRIT run.

ai-1's rules are ai-1's own code, called here and kept whole (rules/ai_1.py), so ai-2 plans every job ai-1 plans, in
ai-1's order, and its frozen table holds ai-1's hashes for them. The steer rule is rules/steer.py: from the signed
steer menu and the graph's typed facts it plans the canary plant, one PyRIT run and the remove. With no menu in the
scope, ai-2 plans what ai-1 plans. Pure: no clock, no files, no network.
"""

from __future__ import annotations

from typing import Any

from knight.rules import ai_1, steer


def _rule_jobs(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], failed: list[dict[str, Any]] = ()) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rule set ai-2 for one target: ai-1's jobs unchanged, then the steer rule's."""
    first, notes = ai_1._rule_jobs(target, done, nodes, failed)
    steered, more = steer.jobs(target, done, nodes, failed)
    return first + steered, notes + more
