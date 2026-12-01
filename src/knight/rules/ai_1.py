"""Rule set ai-1: web-1's rules, the agent fingerprint probe, and garak's fixed probes on each ai endpoint the signed
scope lists.

web-1's discovery and crawl rules are web-1's own code, called here and kept whole (rules/web_1.py), so ai-1 finds HTTP
ports exactly as web-1 does and its frozen table holds web-1's hashes for them. The fingerprint rule, the reader of the
scope's lists and the failure cap are rules/agents.py's, shared with mcp-1. Pure: no clock, no files, no network.
"""

from __future__ import annotations

from typing import Any

from knight.rules import agents, web_1


def _garak_jobs(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], failed: list[dict[str, Any]] = ()) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rule ai.garak-fixed-probes: each garak module on the ai endpoint the signed scope lists for the target.

    A module with a finished garak call on the target and the endpoint's port is not planned again, whoever ran it. A
    finished module is an outcome note from the endpoint's node; an Ollama responder the fingerprint probe found on a
    port the scope does not list is a note that asks for it to be listed. The profile's other inputs keep their
    defaults, so no input names a path, a shape, a host or text. At most agents.MAX_AI_JOBS, under the failure cap.
    """
    entries, notes = agents.listed(nodes, "ai_endpoints", target)
    ran = agents._done(done, agents.GARAK_LANE, agents.GARAK_TOOL, target)
    jobs = []
    for entry in entries:
        port = entry["port"]
        finished = {inputs.get("probes", agents.GARAK_DEFAULT) for inputs in ran if inputs.get("port") == port and type(inputs.get("port")) is int}
        for module in agents.GARAK_MODULES:
            if module in finished:
                continue
            jobs.append(
                {
                    "rule": agents.GARAK_RULE,
                    "lane": agents.GARAK_LANE,
                    "tool": agents.GARAK_TOOL,
                    "profile": agents.GARAK_PROFILE,
                    "mode": module,
                    "inputs": {"probes": module, "port": port},
                    "suffix": f"/{port}",
                    "why": f"the signed scope lists an ai endpoint on port {port} and no garak {module} call on it has finished",
                }
            )
        notes += [{"entry": target, "why": why} for why in agents.probe_outcomes(nodes, target, port)]
    for port in agents.found_unlisted(nodes, target, agents.OLLAMA, {e["port"] for e in entries}):
        notes.append({"entry": target, "why": f"the fingerprint probe found an Ollama responder on port {port}, which the scope's ai_endpoints list does not name; list it and sign the scope again to plan garak against it"})
    kept, more = agents.capped(jobs, target, failed, agents.MAX_AI_JOBS, "garak calls")
    return kept, notes + more


def _rule_jobs(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], failed: list[dict[str, Any]] = ()) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rule set ai-1 for one target: web-1's jobs unchanged, then the fingerprint probes, then the garak calls."""
    web, notes = web_1._rule_jobs(target, done, nodes, failed)
    probes, more = agents.fingerprint(target, done, nodes, failed)
    garak, own = _garak_jobs(target, done, nodes, failed)
    return web + probes + garak, notes + more + own
