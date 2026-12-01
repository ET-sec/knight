"""Rule set mcp-1: web-1's rules, the agent fingerprint probe, and mcp-scan's inspect on each MCP server the signed
scope lists.

web-1's discovery and crawl rules are web-1's own code, called here and kept whole (rules/web_1.py). The fingerprint
rule, the reader of the scope's lists and the failure cap are rules/agents.py's, shared with ai-1. An MCP endpoint the
fingerprint probe found and the scope does not list is a skipped note, never a candidate: the gate refuses a lane mcp
call to a server the scope does not list, and one refused rule candidate stops the whole plan. Pure: no clock, no
files, no network.
"""

from __future__ import annotations

from typing import Any

from knight.rules import agents, web_1


def _inspect_jobs(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], failed: list[dict[str, Any]] = ()) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rule mcp.inspect: one inspect call of each MCP server the signed scope lists for the target.

    A server with a finished mcp-scan call on the target and its port is not planned again, whoever ran it, and gets
    an outcome note from its node instead. At most agents.MAX_MCP_JOBS, lowest port first, under the failure cap.
    """
    entries, notes = agents.listed(nodes, "mcp_servers", target)
    ran = {inputs.get("port") for inputs in agents._done(done, agents.INSPECT_LANE, agents.INSPECT_TOOL, target) if type(inputs.get("port")) is int}
    jobs = []
    for entry in entries:
        port = entry["port"]
        if port in ran:
            notes += [{"entry": target, "why": why} for why in agents.inspect_outcomes(nodes, target, port)]
            continue
        jobs.append(
            {
                "rule": agents.INSPECT_RULE,
                "lane": agents.INSPECT_LANE,
                "tool": agents.INSPECT_TOOL,
                "profile": agents.INSPECT_PROFILE,
                "mode": agents.INSPECT_MODE,
                "inputs": {"port_profile": agents.INSPECT_MODE, "port": port},
                "suffix": f"/{port}",
                "why": f"the signed scope lists an MCP server on port {port} and no inspect call of it has finished",
            }
        )
    for port in agents.found_unlisted(nodes, target, agents.MCP_ENDPOINT, {e["port"] for e in entries}):
        notes.append({"entry": target, "why": f"the fingerprint probe found an MCP endpoint on port {port}, which the scope's mcp_servers list does not name; list it and sign the scope again to plan an inspect call"})
    kept, more = agents.capped(jobs, target, failed, agents.MAX_MCP_JOBS, "inspect calls")
    return kept, notes + more


def _rule_jobs(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], failed: list[dict[str, Any]] = ()) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rule set mcp-1 for one target: web-1's jobs unchanged, then the fingerprint probes, then the inspect calls."""
    web, notes = web_1._rule_jobs(target, done, nodes, failed)
    probes, more = agents.fingerprint(target, done, nodes, failed)
    inspect, own = _inspect_jobs(target, done, nodes, failed)
    return web + probes + inspect, notes + more + own
