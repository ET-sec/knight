"""A rule set's cap on how often a failed job is proposed again.

A set that declares `failure_cap` and `cap_key` (rules/__init__.py) has its job rule wrapped by `capping`: a job whose
failed jobs on the same target, grouped by the set's key, failed `failure_cap` times or more is dropped, with a
skipped note naming the count, the causes and the cap. plan.compute holds the advisor's recorded proposals to the same
cap with `capped_advisor`, after the ranking, with a note that names the proposal. Only the causes the target
produced count: the tool's own exit and output the parser refused, the two the graph counts (graph.COUNTED_FAILURES).
A failed job that names any other cause, or none, counts for nothing, so Docker's exits, Knight's output cap, a kill
at Knight's timeout and a harness error never stop a job. web-1 declares no cap here: its crawl cap of two by origin is its own code (rules/web_1.py).

Pure, like the rules it wraps: no clock, no files, no network.
"""

from __future__ import annotations

from collections.abc import Hashable
from typing import Any, Callable

from knight.rules.common import JobRule

# The failure causes that count against a job; graph.COUNTED_FAILURES lists only these, and a test holds the two equal.
COUNTED = ("tool_exit", "parser")

# Which failed jobs count together: called with a failed job from the graph and with a proposed job plus its target.
CapKey = Callable[[dict[str, Any]], Hashable]


def note(job: dict[str, Any], n: int, causes: list[str], cap: int) -> str:
    """The skipped note for a job at its cap: the job, how often it failed, the causes, and the cap."""
    return f"{job['lane']}/{job['tool']}/{job['mode']} failed {n} times ({', '.join(causes)}), at the cap of {cap} this rule set sets, so no rule plans it again; run it by hand to retry"


def counts(target: str, failed: list[dict[str, Any]], cap_key: CapKey) -> dict[Hashable, tuple[int, list[str]]]:
    """How many times the failed jobs on this target failed, by cap key, and their causes, counting counted causes only."""
    out: dict[Hashable, tuple[int, list[str]]] = {}
    for j in failed:
        if not isinstance(j, dict) or j.get("target") != target or type(j.get("failures")) is not int or j["failures"] < 1:
            continue
        causes = j.get("causes")
        if not isinstance(causes, list) or not causes or not all(c in COUNTED for c in causes):
            continue
        if not all(isinstance(j.get(f), str) for f in ("lane", "tool")) or not isinstance(j.get("inputs"), dict):
            continue
        key = cap_key(j)
        n, seen = out.get(key, (0, []))
        out[key] = (n + j["failures"], sorted({*seen, *causes}))
    return out


def capped(jobs: list[dict[str, Any]], target: str, failed: list[dict[str, Any]], cap: int, cap_key: CapKey, say: Callable[[dict[str, Any], int, list[str], int], str] = note) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """The jobs still proposed for this target, and a skipped note for each job its failures put at or past the cap."""
    failures = counts(target, failed, cap_key)
    kept, notes = [], []
    for job in jobs:
        n, causes = failures.get(cap_key({**job, "target": target}), (0, []))
        if n >= cap:
            notes.append({"entry": target, "why": say(job, n, causes, cap)})
        else:
            kept.append(job)
    return kept, notes


def capped_advisor(ranked: dict[str, Any], failed: list[dict[str, Any]], cap: int, cap_key: CapKey) -> dict[str, Any]:
    """The ranking with each advisor candidate at or past the cap dropped, a skipped note naming the proposal for each,
    the ranks numbered again from 1 and the selected key the first candidate's. Rule candidates were capped already."""
    candidates, notes = [], []
    for c in ranked["candidates"]:
        if c["origin"] == "advisor":
            # The candidate's key starts with its cost key, lane/tool/profile, which names the job's mode.
            job = {"lane": c["lane"], "tool": c["tool"], "mode": c["key"].split("/")[2], "profile": c.get("profile"), "inputs": c["inputs"]}
            kept, more = capped([job], c["target"], failed, cap, cap_key, say=lambda j, n, causes, cap, p=c["proposal"]: f"advisor proposal {p}: {note(j, n, causes, cap)}")
            notes += more
            if not kept:
                continue
        candidates.append(c)
    renumbered = [{**c, "rank": n} for n, c in enumerate(candidates, start=1)]
    skipped = sorted([*ranked["skipped"], *notes], key=lambda s: (s["entry"], s["why"]))
    return {**ranked, "candidates": renumbered, "skipped": skipped, "selected": renumbered[0]["key"] if renumbered else None}


def capping(rule: JobRule, cap: int, cap_key: CapKey) -> JobRule:
    """The job rule with the cap applied after it: its jobs past the cap dropped, their notes after its own."""

    def capped_rule(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], failed: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
        jobs, notes = rule(target, done, nodes, failed)
        kept, more = capped(jobs, target, failed, cap, cap_key)
        return kept, [*notes, *more]

    return capped_rule
