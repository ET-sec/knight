"""Rule set re-1: one identify call for each artifact the signed scope lists and `knight artifact add` brought in.

Rule re.identify plans the identify tool, `re-identify` with its `identify` profile, on an artifact when:

- the graph holds a node for it, so its bytes are sealed in the engagement's evidence store and the audit chain proves
  how it came in; one the scope lists and nobody added yet is a note that names the command;
- the scope lets it be analyzed: a `classes_allowed` that leaves out analyze is a note, and a missing one allows it;
- no model wrote it, by its scope entry or its node: the gate refuses a planned call on such an artifact, and one
  refused candidate stops the whole plan, so it is a note;
- when it was made from another artifact, the same holds for every artifact back to the one that was added: each is in
  the engagement, none was written by a model, each the scope lists allows analyze, and the scope lists the first. The
  gate judges the whole line (policy/gate.rego artifact_lineage), so a note names the artifact that stops it;
- identify has not finished on it, and has not failed on it MAX_FAILURES times for a cause the artifact produced.

The candidate names its artifact by SHA-256 in place of a target, with subject_kind artifact, and hands the tool the
same hash as its one input. common._rank ranks jobs for targets and is frozen, so this set has a ranking of its own
(RuleSet.rank): it reads the scope's artifacts block and gives rows in common's shape less the target. Every job has
the same priority, so the order is the artifacts' own, by hash. No advisor runs under this set, and a scope with
targets as well gets no job for them here: plan those with web-1. Pure: no clock, no files, no network.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any

from knight.rules.common import JobRule, PlanError, Score, _gate_refuses_scope, _text

RULE = "re.identify"
LANE, TOOL, PROFILE = "re", "re-identify", "identify"
CLASS = "analyze"
# What a call on an artifact says its subject is (profile.ARTIFACT_SUBJECT, policy/gate.rego artifact_checks).
SUBJECT_KIND = "artifact"
# The kind of the graph's node for an artifact the audit chain names (graph.py), and of the node _rank adds for the
# scope's entry, which only this rule reads.
GRAPH_NODE, SCOPE_NODE = "artifact", "scope_artifact"
MODEL = "model"
# An identify call that failed this many times on one artifact is not proposed again: web-1's crawl cap.
MAX_FAILURES = 2
CAUSES = {"tool_exit": "the tool exited with an error", "parser": "the parser refused its output", "knight_timeout": "Knight ended it at its time limit",
          "output_cap": "its output was over the cap", "output_manifest": "what it wrote is not what its profile declares"}
ORDER = "by SHA-256: no artifact is ranked above another"


def _same(job: Any, sha256: str) -> bool:
    """Whether a job done or failed is identify on this artifact, whoever ran it."""
    return isinstance(job, dict) and (job.get("lane"), job.get("tool"), job.get("profile"), job.get("artifact")) == (LANE, TOOL, PROFILE, sha256)


def _line(sha256: str, held: dict[str, dict[str, Any]]) -> tuple[list[str], str | None]:
    """The artifacts `sha256` was made from, its parent first and the added root last, and why the line does not reach
    one, or None. `held` is the graph's artifact nodes by SHA-256; each names one parent at most, so it is one line."""
    line: list[str] = []
    at = held[sha256]
    while at.get("entered") != "added":
        parent = at.get("parent")
        if not isinstance(parent, str):
            return line, "its entries name no one artifact it was made from"
        if parent == sha256 or parent in line:
            return line, "it was made from itself, by its entries"
        if parent not in held:
            return line, f"it was made from artifact {parent}, which is not in the engagement"
        line.append(parent)
        at = held[parent]
    return line, None


def _rule_jobs(sha256: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], failed: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rule re.identify for one artifact of the signed scope: its one job, or the note that says why there is none."""
    def note(why: str) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
        return [], [{"entry": sha256, "why": why}]

    listed: dict[str, list[dict[str, Any]]] = {}
    held: dict[str, dict[str, Any]] = {}
    for n in nodes:
        if isinstance(n, dict) and isinstance(n.get("sha256"), str):
            if n.get("kind") == SCOPE_NODE:
                listed.setdefault(n["sha256"], []).append(n)
            elif n.get("kind") == GRAPH_NODE:
                held[n["sha256"]] = n

    def stops(h: str) -> str | None:
        """What the scope's row and the node of one artifact of the line say against an identify call, or None."""
        rows = listed.get(h, [])
        if len(rows) > 1 or (h == sha256 and not rows):
            raise PlanError(f"the signed scope lists artifact {h} {len(rows)} times, so its classes and author cannot be told; list it once")
        for row in rows:
            classes = row.get("classes_allowed", [CLASS])
            if not isinstance(classes, list) or CLASS not in classes:
                return f"its classes_allowed leaves out {CLASS}, the class of every identify call"
        if h not in held:
            return "the scope lists it and it is not in the engagement yet; run knight artifact add on its file, then plan again"
        if MODEL in (held[h].get("author"), *(row.get("author") for row in rows)):
            return "a model wrote it, so a call on it needs a signature that no approval can give yet"
        return None

    why = stops(sha256)
    if why is not None:
        return note(why)
    line, gap = _line(sha256, held)
    for h in line:
        why = stops(h)
        if why is not None:
            return note(f"it was made from artifact {h}, and of that one: {why}")
    if gap is not None:
        return note(gap)
    if line and line[-1] not in listed:
        return note(f"it was made from artifact {line[-1]}, which the scope does not list, so nothing says what may be done with it")
    if any(_same(j, sha256) for j in done):
        return note("identify has finished on it, so no rule plans it again")
    counted = [j for j in failed if _same(j, sha256) and type(j.get("failures")) is int]
    n = sum(j["failures"] for j in counted)
    if n >= MAX_FAILURES:
        said = ", or ".join(CAUSES.get(c, c) for c in sorted({c for j in counted for c in j.get("causes") or [] if isinstance(c, str)}))
        return note(f"identify failed on it {n} times ({said}), so no rule plans it again; run it by hand to retry")
    return [{"rule": RULE, "lane": LANE, "tool": TOOL, "profile": PROFILE, "mode": PROFILE, "inputs": {SUBJECT_KIND: sha256}, "suffix": "",
             "why": "the signed scope lists this artifact, its bytes are in the engagement, and identify has not finished on it"}], []


def _score(sha256: str, sc: dict[str, Any], w: dict[str, Any]) -> tuple[Decimal, dict[str, str]]:
    """The same priority for every artifact, so the ranking's tie-break, the job key, alone orders them."""
    return Decimal(1), {"order": ORDER}


def _rank(sc: dict[str, Any], done: list[dict[str, Any]], w: dict[str, Any], nodes: list[dict[str, Any]], proposals: Any = (), failed: list[dict[str, Any]] = (), hashes: dict[str, Any] | None = None, *, jobs: JobRule, score: Score) -> dict[str, Any]:
    """The ranked candidates, the skipped notes and the selected key, for the scope's artifacts, in common._rank's shape."""
    refused = _gate_refuses_scope(sc)
    if refused:
        raise PlanError(f"the gate refuses every call against this scope: {refused}")
    if proposals:
        raise PlanError("rule set re-1 takes no advisor proposal: an advisor's job names a target, and this set plans none")
    block = sc.get("artifacts")
    listed = [dict(row) for row in (block if isinstance(block, list) else []) if isinstance(row, dict) and isinstance(row.get("sha256"), str)]
    if any(isinstance(n, dict) and n.get("kind") == SCOPE_NODE for n in nodes):
        raise PlanError(f"the graph holds a {SCOPE_NODE} node, and only this ranking adds one")
    seen = [*nodes, *({**row, "kind": SCOPE_NODE} for row in listed)]
    rows: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    if not listed:
        skipped.append({"entry": "artifacts", "why": "the signed scope lists no artifact, and this rule set plans nothing else"})
    for sha256 in sorted({row["sha256"] for row in listed}):
        planned, notes = jobs(sha256, done, seen, failed)
        skipped += notes
        for job in planned:
            cost_key = f"{job['lane']}/{job['tool']}/{job['mode']}"
            if cost_key not in w["cost"]:
                raise PlanError(f"no cost for {cost_key} in the weights; a job is never given a guessed cost")
            priority, factors = score(sha256, sc, w)
            key = f"{cost_key}/{sha256}{job['suffix']}"
            rows.append({"key": key, "lane": job["lane"], "tool": job["tool"], "inputs": job["inputs"], "subject_kind": SUBJECT_KIND, "artifact": sha256,
                         "origin": "rule", "rule": job["rule"], "why": job["why"], "factors": factors, "priority": _text(priority),
                         "cost": w["cost"][cost_key], "profile": job["profile"], "exec_sha256": (hashes or {}).get(key)})
    rows.sort(key=lambda r: (-Decimal(r["priority"]), r["cost"], r["key"]))
    candidates = [{"rank": n, **r} for n, r in enumerate(rows, start=1)]
    return {"candidates": candidates, "skipped": sorted(skipped, key=lambda s: (s["entry"], s["why"])), "selected": candidates[0]["key"] if candidates else None}
