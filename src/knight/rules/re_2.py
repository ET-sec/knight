"""Rule set re-2: re-1's rules whole, then one export call for each artifact identify has finished on, and the ranked
places of each binary an export was read for.

re-1's rules are re-1's own code, called here and kept whole (rules/re_1.py), so its frozen table holds for them, and
re-1 alone judges whether an artifact may be read: rule re.export asks it as though identify had not run yet, and plans
only where re-1 would. Rule re.export then plans the export tool, `ghidra` with its `export` profile, when identify has
finished on the artifact, the export has not, and it has not failed on it MAX_FAILURES times.

The places are the graph's `sink_candidate` nodes: functions of the binary that call an import some entry of the
knowledge base (KB) lists. A place proposes no call; it is a record a person reads, listed in the plan under `places`
with its rank. This module ranks them itself, by how many KB ids a place matches, then by its call sites, then by its
address, segment first, and reads six fields of a node and no other: the kind, the artifact, the segment, the address,
the KB ids and the call sites. The order still rests on the binary: which listed imports a
function calls and how often is the file's own doing, so a hostile file can order its own list and fill it with decoys. It
cannot leave its list: a place of one binary moves no place of another and no job. None is text a binary or a KB entry chose: a title, a function's name and an import's name are in no node, and a
KB id counts only in its exact form. A place with no KB id is refused, listed under `skipped` in fixed words. A node off
its form is an error and never a place left out in silence, since graph.py alone makes them.

No word of a plan calls a binary clean or looked at whole. The export counts what it left out past its caps, and a plan
says so; and it can miss a function without counting it, as in a program whose symbols are gone, so every binary with an
export carries that sentence too (INCOMPLETE), whatever the counts say. Where Ghidra's own record says that it analysed the
binary in part, the plan says that as well.

Pure: no clock, no files, no network. It does not read the KB: the graph is built from the KB rows the plan records
(plan.make), so a plan is checked against the rows it was made from.
"""

from __future__ import annotations

import re
from typing import Any

from knight.rules import re_1
from knight.rules.common import JobRule, PlanError, Score

RULE = "re.export"
LANE, TOOL, PROFILE = "re", "ghidra", "export"
# The kinds of the graph's nodes this set reads: one a place, and one for each binary an export was read for, which says
# how many places the graph kept and how many it left out past its cap.
PLACE, STAGE = "sink_candidate", "sink_stage"
MAX_FAILURES = 2
NO_KB_ID = "no KB id"
INCOMPLETE = "the places are what the export showed and the knowledge base lists: Ghidra can miss a function and count nothing, so this list never says that the binary was looked at whole"
# How far Ghidra came, in the record's own two words (parse.GHIDRA_ANALYSIS).
FINISHED, IN_PART = "finished", "in_part"
KB_ID = re.compile(r"kb-cwe-[0-9]{1,5}")
ADDRESS = re.compile(r"0x[0-9a-f]{1,16}")
SHA256 = re.compile(r"[0-9a-f]{64}")


def _same(job: Any, sha256: str) -> bool:
    """Whether a job done or failed is the export of this artifact, whoever ran it."""
    return isinstance(job, dict) and (job.get("lane"), job.get("tool"), job.get("profile"), job.get("artifact")) == (LANE, TOOL, PROFILE, sha256)


def _rule_jobs(sha256: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], failed: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rule set re-2 for one artifact of the signed scope: re-1's job or note, and once identify has finished on an
    artifact re-1 would still read, rule re.export's job or the note that says why there is none."""
    first, notes = re_1._rule_jobs(sha256, done, nodes, failed)
    if not any(re_1._same(j, sha256) for j in done):
        return first, notes
    fit, why_not = re_1._rule_jobs(sha256, [j for j in done if not re_1._same(j, sha256)], nodes, [])
    if not fit:
        return [], why_not
    if any(_same(j, sha256) for j in done):
        return [], [*notes, {"entry": sha256, "why": "the export has finished on it, so no rule plans it again"}]
    counted = [j for j in failed if _same(j, sha256) and type(j.get("failures")) is int]
    n = sum(j["failures"] for j in counted)
    if n >= MAX_FAILURES:
        said = ", or ".join(re_1.CAUSES.get(c, c) for c in sorted({c for j in counted for c in j.get("causes") or [] if isinstance(c, str)}))
        return [], [*notes, {"entry": sha256, "why": f"the export failed on it {n} times ({said}), so no rule plans it again; run it by hand to retry"}]
    return [{"rule": RULE, "lane": LANE, "tool": TOOL, "profile": PROFILE, "mode": PROFILE, "inputs": {re_1.SUBJECT_KIND: sha256}, "suffix": "",
             "why": "identify has finished on this artifact and its functions have not been exported"}], notes


def _count(value: Any, least: int) -> bool:
    return type(value) is int and value >= least


def _at(segment: int, address: str) -> str:
    """Where a place is, as a line says it: its address, and before it the segment when it is not the first."""
    return f"{segment:x}:{address}" if segment else address


def _place(node: dict[str, Any]) -> tuple[str, int, str, list[str], int]:
    """A place's artifact, segment, address, KB ids and call sites, or PlanError when the node is off the form graph.py gives."""
    artifact, segment, address, ids, calls = (node.get(k) for k in ("artifact", "segment", "address", "kb_ids", "calls"))
    if not isinstance(artifact, str) or SHA256.fullmatch(artifact) is None or not isinstance(address, str) or ADDRESS.fullmatch(address) is None or type(segment) is not int or segment < 0:
        raise PlanError(f"a {PLACE} node of the graph names no artifact, segment and address in the form the graph gives them")
    where = f"the {PLACE} node at {_at(segment, address)} of artifact {artifact}"
    if not _count(calls, 1):
        raise PlanError(f"{where} holds no whole number of call sites")
    if ids is not None and (not isinstance(ids, list) or any(not isinstance(i, str) or KB_ID.fullmatch(i) is None for i in ids) or len(set(ids)) != len(ids)):
        raise PlanError(f"{where} names a KB id that is none, or one twice")
    return artifact, segment, address, sorted(ids or []), calls


def _places(nodes: list[dict[str, Any]], listed: set[str], exported: set[str]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """The places of every artifact in `listed`, ranked within its artifact, and the notes: a place refused for having no
    KB id, what the graph and the export left out, that no list is the whole binary, the places of an artifact the
    scope does not list, and an artifact in `exported`, whose export has finished, that the graph says nothing of. Two segments may hold one address, so a place is known by both."""
    held: dict[str, dict[tuple[int, str], tuple[list[str], int]]] = {}
    stages: dict[str, tuple[int, ...]] = {}
    in_part: set[str] = set()
    for n in nodes:
        kind = n.get("kind") if isinstance(n, dict) else None
        if kind == PLACE:
            artifact, segment, address, ids, calls = _place(n)
            if (segment, address) in held.setdefault(artifact, {}):
                raise PlanError(f"the graph holds two {PLACE} nodes at {_at(segment, address)} of artifact {artifact}")
            held[artifact][segment, address] = (ids, calls)
        elif kind == STAGE:
            artifact, counts = n.get("artifact"), tuple(n.get(k) for k in ("kept", "capped", "functions_dropped", "names_dropped", "functions", "callers_dropped", "error_marks"))
            if not isinstance(artifact, str) or SHA256.fullmatch(artifact) is None or not all(_count(c, 0) for c in counts) or artifact in stages or n.get("analysis") not in (FINISHED, IN_PART):
                raise PlanError(f"a {STAGE} node of the graph is off the form the graph gives it, or one artifact has two")
            stages[artifact] = counts
            if n["analysis"] == IN_PART:
                in_part.add(artifact)
    for artifact in sorted({*held, *stages}):
        if artifact not in stages or stages[artifact][0] != len(held.get(artifact, {})):
            raise PlanError(f"the graph says it kept {stages[artifact][0] if artifact in stages else 'no'} places of artifact {artifact} and holds {len(held.get(artifact, {}))}")
    places: list[dict[str, Any]] = []
    notes = [{"entry": artifact, "why": "its export has finished and the graph holds no word on its places, so they could not be read"} for artifact in sorted((exported & listed) - set(stages))]
    for artifact, (kept, capped, functions, names, _, _, marks) in sorted(stages.items()):  # callers left out cost an edge, and no place rests on one
        if artifact not in listed:
            notes.append({"entry": artifact, "why": f"the signed scope does not list it, so its {kept} places are not ranked"})
            continue
        notes.append({"entry": artifact, "why": INCOMPLETE})
        if artifact in in_part:
            notes.append({"entry": artifact, "why": f"Ghidra analysed the binary in part, so the export does not hold every function and places can be missing; it marked {marks} places it could not read"})
        if not kept:
            notes.append({"entry": artifact, "why": "no function the export shows calls an import the knowledge base lists, so there is no place to rank; that is no word on a weakness the knowledge base does not list, nor on a function Ghidra did not find"})
        if capped:
            notes.append({"entry": artifact, "why": f"{capped} more places call an import the knowledge base lists and are not listed: the graph keeps the first {kept}"})
        if functions or names:
            notes.append({"entry": artifact, "why": f"the list is incomplete: the export left out {functions} functions and {names} import names, so places can be missing"})
        found = held.get(artifact, {})
        notes += [{"entry": f"{artifact}@{_at(*where)}", "why": NO_KB_ID} for where, (ids, _) in found.items() if not ids]
        ranked = sorted((row for row in found.items() if row[1][0]), key=lambda row: (-len(row[1][0]), -row[1][1], row[0][0], int(row[0][1], 16)))
        places += [{"artifact": artifact, "rank": rank, "segment": segment, "address": address, "kb_ids": ids, "calls": calls} for rank, ((segment, address), (ids, calls)) in enumerate(ranked, start=1)]
    return places, notes


def _rank(sc: dict[str, Any], done: list[dict[str, Any]], w: dict[str, Any], nodes: list[dict[str, Any]], proposals: Any = (), failed: list[dict[str, Any]] = (), hashes: dict[str, Any] | None = None, *, jobs: JobRule, score: Score) -> dict[str, Any]:
    """re-1's ranking whole, over this set's jobs, and beside it the ranked places under `places`."""
    if proposals:
        raise PlanError("rule set re-2 takes no advisor proposal: an advisor's job names a target, and this set plans none")
    ranked = re_1._rank(sc, done, w, nodes, proposals, failed, hashes, jobs=jobs, score=score)
    block = sc.get("artifacts")
    listed = {row["sha256"] for row in (block if isinstance(block, list) else []) if isinstance(row, dict) and isinstance(row.get("sha256"), str)}
    places, notes = _places(nodes, listed, {sha256 for sha256 in listed if any(_same(j, sha256) for j in done)})
    return {**ranked, "skipped": sorted([*ranked["skipped"], *notes], key=lambda s: (s["entry"], s["why"])), "places": places}
