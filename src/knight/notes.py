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

from knight import estimate, profile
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
        try:
            # The class, effects and standing match as the gate reads them, from one shared reading (estimate.py).
            approval = estimate._approval(c, recorded["scope"], catalog)
        except Exception as exc:  # noqa: BLE001 - a note that cannot be worked out is written down, never a reason to stop
            out[str(c["rank"])] = {"unavailable": f"its class cannot be worked out, so whether it needs notes is unknown: {type(exc).__name__}: {exc}"}
            continue
        if approval["class"] not in GATED:
            continue
        try:
            out[str(c["rank"])] = _notes(c, approval, recorded, root)
        except Exception as exc:  # noqa: BLE001 - as above
            out[str(c["rank"])] = {"unavailable": f"{type(exc).__name__}: {exc}"}
    return out


def _notes(c: dict[str, Any], approval: dict[str, Any], recorded: dict[str, Any], root: Path) -> dict[str, list[dict[str, str]]]:
    effects = approval["never_auto"]
    try:
        cleanup = profile.load(c["lane"], c["tool"], root, c.get("profile")).data.get("cleanup")
        no_profile = None
    except profile.ProfileError as exc:
        # A file that is there but fails its checks is named as such, never as missing.
        name = f"{c['tool']}.{c['profile']}.yaml" if c.get("profile") else f"{c['tool']}.yaml"
        there = isinstance(c["lane"], str) and (root / "profiles" / c["lane"] / name).is_file()
        cleanup = None
        no_profile = f"its profile cannot be read ({exc}), so no cleanup is declared" if there else "it has no profile file here, so no cleanup is declared"
    skeptic: list[dict[str, str]] = []
    defender: list[dict[str, str]] = []
    if (c.get("factors") or {}).get("tier") == "crown_jewel":
        skeptic.append({"check": "crown_jewel", "says": "it touches an asset the scope marks as a crown jewel"})
    if no_profile:
        skeptic.append({"check": "no_rollback", "says": no_profile})
    elif not cleanup:
        skeptic.append({"check": "no_rollback", "says": "its profile declares no rollback or cleanup"})
    if effects:
        skeptic.append({"check": "never_auto", "says": f"it carries never-auto effects: {', '.join(effects)}"})
    services = [n for n in recorded["graph"]["nodes"] if n.get("kind") == "service" and n.get("host") == f"host:{c['target']}"]
    guesses = []
    if services and not any((s.get("basis") or {}).get("service") in ("observed", "derived") for s in services):
        guesses.append("no service was confirmed by a probe")
    if any(s.get("version") and (s.get("basis") or {}).get("version") == "inferred" for s in services):
        guesses.append("its versions were read from banners")
    if guesses:
        skeptic.append({"check": "inferred_only", "says": f"what is known of this host rests on inferred facts: {'; '.join(guesses)}"})
    if not any(j.get("target") == c["target"] for j in recorded["done"]):
        skeptic.append({"check": "first_contact", "says": "it is the first contact with this host: no finished call has reached it"})
    if c["rank"] == 1:
        defender.append({"check": "ranked_first", "says": "it is planned and ranked first"})
    # Named by the scope only where the gate would honour it: the right level and no never-auto effect left over.
    if approval["basis"] == "standing":
        defender.append({"check": "named_in_scope", "says": "a standing approval in the signed scope names this lane, tool, profile and target"})
    if cleanup and not set(effects) & set(LASTING):
        defender.append({"check": "reversible", "says": f"its profile declares a cleanup: {cleanup}"})
    return {"skeptic": skeptic, "defender": defender}


def lines(notes: dict[str, Any], rank: Any) -> list[str]:
    """The notes for one rank as text, for the plan and the decision record printouts."""
    n = notes.get(str(rank)) if isinstance(notes, dict) else None
    if not isinstance(n, dict):
        return []
    if "unavailable" in n:
        return [f"notes unavailable: {n['unavailable']}"]
    # A record edited by hand can hold anything; only well-formed notes are printed.
    said = [(side, x) for side in ("skeptic", "defender") for x in (n.get(side) if isinstance(n.get(side), list) else []) if isinstance(x, dict)]
    return [f"{side}: {x.get('says')}" for side, x in said]
