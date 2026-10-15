"""Skeptic and Defender notes: fixed checks written into the decision record before exploit or capture work.

Decision 0017 (point 8) starts the decision review as rules in code, so the
notes are reproducible, testable and present with the advisor off. For every
candidate whose catalog class is exploit or capture, the Skeptic lists what
argues for caution and the Defender lists what argues for going ahead.

They go into the plan's decision record in the audit chain, beside the
candidates and outside the plan hash, because they read the catalog and the
profiles, which the plan does not record. They never block a step, and never
change the gate, the formula or the ranking. If a note cannot be worked out,
that is written down in its place and planning goes on.

Skeptic checks: a crown jewel is touched; the profile declares no cleanup;
the step carries a never-auto effect; what is known of the host beyond open
ports is only inferred; it is the first contact with the host. Defender
checks: the step is ranked first; a standing approval in the signed scope
names it; it is reversible (its profile declares a cleanup and it carries no
data change or persistence effect). Two checks in the decision wait for data
Knight does not record yet: signs of distress from the target, and whether
the step was verified in the lab.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from knight import graph, plan, profile
from knight.gate import repo_root

GATED = ("exploit", "capture")
# Effects that leave something changed on the target, so a cleanup alone cannot make the step reversible.
LASTING = ("data_change", "persistence")


def for_plan(doc: dict[str, Any], root: Path | None = None) -> dict[str, Any]:
    """Notes for every exploit or capture candidate, keyed by rank as text; `unavailable` says why when there are none."""
    root = root or repo_root()
    try:
        catalog = yaml.safe_load((root / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]
        if not isinstance(catalog, dict):
            raise TypeError("the catalog holds no mapping of tools")
    except (OSError, UnicodeDecodeError, yaml.YAMLError, KeyError, TypeError) as exc:
        return {"unavailable": f"cannot read the tool catalog: {exc}"}
    recorded = doc["recorded"]
    out: dict[str, Any] = {}
    for c in doc["candidates"]:
        tool = catalog.get(c["tool"]) if isinstance(catalog.get(c["tool"]), dict) else {}
        cls = _class(tool, c.get("profile"))
        if cls not in GATED:
            continue
        try:
            out[str(c["rank"])] = _notes(c, tool, recorded, root)
        except (TypeError, AttributeError, ValueError) as exc:
            # A catalog edited by hand can hold any shape; the record says so and planning goes on.
            out[str(c["rank"])] = {"unavailable": f"{type(exc).__name__}: {exc}"}
    return out


def _class(tool: dict[str, Any], name: str | None) -> Any:
    """The risk class as the gate reads it: from the named profile when the tool has profiles."""
    profiles = tool.get("profiles")
    if profiles:
        return profiles.get(name) if isinstance(profiles, dict) else None
    return tool.get("class") if not name else None


def _notes(c: dict[str, Any], tool: dict[str, Any], recorded: dict[str, Any], root: Path) -> dict[str, list[dict[str, str]]]:
    name = c.get("profile")
    effects = sorted({*(tool.get("never_auto") or []), *((tool.get("profile_never_auto") or {}).get(name or "") or [])})
    try:
        cleanup = profile.load(c["lane"], c["tool"], root, name).data.get("cleanup")
        no_profile = False
    except profile.ProfileError:
        cleanup, no_profile = None, True
    skeptic: list[dict[str, str]] = []
    defender: list[dict[str, str]] = []
    if (c.get("factors") or {}).get("tier") == "crown_jewel":
        skeptic.append({"check": "crown_jewel", "says": "it touches an asset the scope marks as a crown jewel"})
    if no_profile:
        skeptic.append({"check": "no_rollback", "says": "it has no profile file here, so no cleanup is declared"})
    elif not cleanup:
        skeptic.append({"check": "no_rollback", "says": "its profile declares no rollback or cleanup"})
    if effects:
        skeptic.append({"check": "never_auto", "says": f"it carries never-auto effects: {', '.join(effects)}"})
    services = [n for n in recorded["graph"]["nodes"] if n.get("kind") == "service" and n.get("host") == f"host:{c['target']}"]
    if services and not any((s.get("basis") or {}).get("service") in ("observed", "derived") for s in services):
        skeptic.append({"check": "inferred_only", "says": "what is known of this host beyond open ports is inferred: no service was confirmed by a probe"})
    if not any(j.get("target") == c["target"] for j in recorded["done"]):
        skeptic.append({"check": "first_contact", "says": "it is the first contact with this host: no finished call has reached it"})
    if c["rank"] == 1:
        defender.append({"check": "ranked_first", "says": "it is planned and ranked first"})
    if any(_standing(s, c) for s in recorded["scope"].get("standing_approvals") or []):
        defender.append({"check": "named_in_scope", "says": "a standing approval in the signed scope names this lane, tool, profile and target"})
    if cleanup and not set(effects) & set(LASTING):
        defender.append({"check": "reversible", "says": f"its profile declares a cleanup: {cleanup}"})
    return {"skeptic": skeptic, "defender": defender}


def _standing(s: Any, c: dict[str, Any]) -> bool:
    if not isinstance(s, dict) or (s.get("lane"), s.get("tool"), s.get("profile", "")) != (c["lane"], c["tool"], c.get("profile") or ""):
        return False
    target = s.get("target")
    if not isinstance(target, str) or not target.isascii():
        return False
    try:
        # The gate's `matches`: by spelling or by a range holding the address.
        return plan._matches(c["target"], [target])
    except graph.GraphError:
        return False


def lines(notes: dict[str, Any], rank: Any) -> list[str]:
    """The notes for one rank as text, for the plan and the decision record printouts."""
    n = notes.get(str(rank)) if isinstance(notes, dict) else None
    if not isinstance(n, dict):
        return []
    if "unavailable" in n:
        return [f"notes unavailable: {n['unavailable']}"]
    return [f"skeptic: {x.get('says')}" for x in n.get("skeptic") or []] + [f"defender: {x.get('says')}" for x in n.get("defender") or []]
