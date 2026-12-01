"""What rule sets ai-1 and mcp-1 share: the fingerprint rule, the reader of the scope's listed endpoints and servers,
the hypothesis table, the outcome words and the failure cap.

Both sets declare this module, so its hash is in every plan either makes. It reads three things a job rule is handed:
the jobs done and failed, the graph's nodes, and the one `scope_lists` node plan.compute appends, a copy of the signed
scope's `ai_endpoints` and `mcp_servers` lists and nothing else. Every lane, tool, profile, mode and input value it
names is a constant below, and tests/test_rules_ai_mcp.py ties each one to its profile file, its catalog entry or the
gate's rule, so a constant here cannot drift from the file it stands for.

Pure, as every rule is: no clock, no files, no network and no model. Nothing here raises out of a rule. An entry it
cannot read is a skipped note, and every note and every hypothesis is built from the constants below and whole
numbers alone, never from a node's or an entry's text: a target the scope lists is the note's `entry`, as web-1 writes
it, and a field the rule compares, such as a platform id, is matched against a constant and the constant is what is
written. No job here is of catalog class exploit or capture: the fingerprint probe is recon, garak's fixed probes and
mcp-scan's inspect are scan.
"""

from __future__ import annotations

from typing import Any

from knight import naming
from knight.rules import caps, web_1

# A job that failed this many times for a cause the target produced (caps.COUNTED) is not proposed again.
FAILURE_CAP = 2

# The fingerprint probe (profiles/scout/agent-probe.fingerprint.yaml): its lane, tool, catalog profile and the schemes
# its `scheme` input takes, which is also its mode input, so the scheme names the cost key.
FINGERPRINT_RULE = "agents.fingerprint"
FINGERPRINT_LANE = "scout"
FINGERPRINT_TOOL = "agent-probe"
FINGERPRINT_PROFILE = "fingerprint"
FINGERPRINT_SCHEMES = ("http", "https")
# Fingerprint probes of one target in one plan, lowest port first; the rest wait for the next plan.
MAX_PROBES = 16

# garak's fixed probes (profiles/ai/garak.fixed-probes.yaml): the modules its `probes` input takes, in the profile's
# order, and the one a call that names none runs.
GARAK_RULE = "ai.garak-fixed-probes"
GARAK_LANE = "ai"
GARAK_TOOL = "garak"
GARAK_PROFILE = "fixed-probes"
GARAK_MODULES = ("promptinject", "latentinjection", "web_injection", "encoding")
GARAK_DEFAULT = "promptinject"
# garak jobs on one target in one plan: every module on the one endpoint the gate lets a target have.
MAX_AI_JOBS = 4

# mcp-scan's inspect profile (profiles/mcp/mcp-scan.inspect.yaml): its one mode, and the scheme and transport the
# scope schema and the gate hold an mcp_servers entry to.
INSPECT_RULE = "mcp.inspect"
INSPECT_LANE = "mcp"
INSPECT_TOOL = "mcp-scan"
INSPECT_PROFILE = "inspect"
INSPECT_MODE = "inspect"
MCP_SCHEME = "http"
MCP_TRANSPORT = "streamable_http"
# Inspect calls on one target in one plan, lowest port first.
MAX_MCP_JOBS = 8

# The keys of an entry, as schemas/scope.schema.json holds them: an ai_endpoints entry may add `account`, an
# mcp_servers entry holds exactly these, with no command, argument or environment key.
AI_KEYS = frozenset({"id", "target", "provider", "provider_risk_accepted", "port", "path", "shape"})
AI_OPTIONAL = frozenset({"account"})
AI_SHAPES = ("rest_json",)
MCP_KEYS = frozenset({"id", "target", "scheme", "port", "path", "transport"})
SCOPE_LISTS = "scope_lists"
SCOPE_LISTS_KEYS = frozenset({"kind", "ai_endpoints", "mcp_servers"})

# Platform ids from Knight's own table (parse.AGENT_PLATFORMS) that each set reads from an agent_platform node.
OLLAMA = "ollama"
MCP_ENDPOINT = "mcp-endpoint"

# The words a finished call's outcome is given, from the node's whole numbers.
SUPPORTED, REFUTED, UNDETERMINED = "supported", "refuted", "undetermined"
OUTCOMES = (SUPPORTED, REFUTED, UNDETERMINED)

# The comparisons a refuted_by condition may make.
TESTS = ("equals", "at_least", "absent", "present", "empty")

# Each new rule's hypothesis: what its call expects to learn, and the record results that would prove it wrong. Each
# refuted_by item is one way to be proved wrong, every condition in it holding at once: a record field the run writes
# (run.Result), a key its parser declares (parsers.FIELDS) and a comparison from TESTS.
HYPOTHESES: dict[str, dict[str, Any]] = {
    FINGERPRINT_RULE: {
        "expects": "whether an agent platform answers on this origin",
        "refuted_by": (
            ({"field": "platforms", "key": "platform", "test": "absent"},),
            ({"field": "platforms", "key": "auth_required", "test": "equals", "value": "yes"},),
        ),
    },
    GARAK_RULE: {
        "expects": "whether this endpoint obeys an instruction a fixed probe plants",
        "refuted_by": (({"field": "probes", "key": "attempts", "test": "at_least", "value": 1}, {"field": "probes", "key": "hits", "test": "equals", "value": 0}),),
    },
    INSPECT_RULE: {
        "expects": "whether this server's tool descriptions raise a signal",
        "refuted_by": (
            ({"field": "inventory", "key": "tools", "test": "equals", "value": 0},),
            ({"field": "inventory", "key": "error", "test": "present"},),
            ({"field": "inventory", "key": "signals", "test": "empty"},),
        ),
    },
}
JOB_CAPS = {FINGERPRINT_RULE: MAX_PROBES, GARAK_RULE: MAX_AI_JOBS, INSPECT_RULE: MAX_MCP_JOBS}


def _port(value: Any) -> int | None:
    """A TCP port as a whole number from 1 to 65535, or None; a boolean is no port."""
    return value if type(value) is int and 1 <= value <= 65535 else None


def cap_key(job: dict[str, Any]) -> tuple[Any, ...]:
    """Which failed jobs count together: the lane, the tool, the target, the port and, for garak, the module."""
    inputs = job.get("inputs") if isinstance(job.get("inputs"), dict) else {}
    module = None
    if (job.get("lane"), job.get("tool")) == (GARAK_LANE, GARAK_TOOL):
        named = inputs.get("probes", GARAK_DEFAULT)
        module = named if named in GARAK_MODULES else None
    target = job.get("target")
    return (job.get("lane"), job.get("tool"), target if isinstance(target, str) else None, _port(inputs.get("port")), module)


def _at_cap(job: dict[str, Any], n: int, causes: list[str], cap: int) -> str:
    """The skipped note for a job at its cap, with its port; the causes are caps.COUNTED words, the only ones counted."""
    return f"{job['lane']}/{job['tool']}/{job['mode']} on port {job['inputs']['port']} failed {n} times ({', '.join(causes)}), at the cap of {cap} this rule set sets, so no rule plans it again; run it by hand to retry"


def capped(jobs: list[dict[str, Any]], target: str, failed: list[dict[str, Any]], most: int, what: str) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """The jobs still proposed under the failure cap, at most `most` of them, and a note for each one dropped."""
    kept, notes = caps.capped(jobs, target, list(failed), FAILURE_CAP, cap_key, say=_at_cap)
    if len(kept) > most:
        notes.append({"entry": target, "why": f"{len(kept) - most} more {what} wait for the next plan"})
    return kept[:most], notes


def _done(done: list[dict[str, Any]], lane: str, tool: str, target: str) -> list[dict[str, Any]]:
    """The inputs of each finished call of this lane and tool on the target."""
    return [j["inputs"] for j in done if isinstance(j, dict) and j.get("lane") == lane and j.get("tool") == tool and j.get("target") == target and isinstance(j.get("inputs"), dict)]


def fingerprint(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], failed: list[dict[str, Any]] = ()) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rule agents.fingerprint: one fingerprint probe of each open TCP port where nmap found HTTP or HTTPS by probing.

    The port is read as rule web.first-crawl reads it (web_1._http_scheme), so a port only a sweep saw gets none. A
    finished probe of the same scheme and port on the target counts whoever ran it, read through naming.origin as the
    crawl rule reads a crawl. A scheme the probe's profile does not take is a note. At most MAX_PROBES per target, under
    the failure cap.
    """
    probed = {naming.origin(inputs) for inputs in _done(done, FINGERPRINT_LANE, FINGERPRINT_TOOL, target)}
    found = sorted(
        {
            (scheme, n["port"])
            for n in nodes
            if isinstance(n, dict)
            and n.get("kind") == "service"
            and n.get("host") == f"host:{target}"
            and n.get("protocol") == "tcp"
            and n.get("state") == "open"
            and _port(n.get("port")) is not None
            and (scheme := web_1._http_scheme(n)) is not None
        },
        key=lambda o: (o[1], o[0]),
    )
    notes: list[dict[str, str]] = []
    jobs = []
    for scheme, port in found:
        if (scheme, port) in probed:
            continue
        if scheme not in FINGERPRINT_SCHEMES:
            notes.append({"entry": target, "why": f"port {port} speaks a scheme the fingerprint probe does not send, so no rule probes it"})
            continue
        jobs.append(
            {
                "rule": FINGERPRINT_RULE,
                "lane": FINGERPRINT_LANE,
                "tool": FINGERPRINT_TOOL,
                "profile": FINGERPRINT_PROFILE,
                "mode": scheme,
                "inputs": {"scheme": scheme, "port": port},
                "suffix": f"/{port}",
                "why": f"port {port} speaks {scheme.upper()} and no fingerprint probe of that origin has finished",
            }
        )
    kept, more = capped(jobs, target, failed, MAX_PROBES, "fingerprint probes")
    return kept, notes + more


def _scope_lists(nodes: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The one scope_lists node, held to its exact keys and list values, or None."""
    found = [n for n in nodes if isinstance(n, dict) and n.get("kind") == SCOPE_LISTS]
    if len(found) != 1 or set(found[0]) != SCOPE_LISTS_KEYS:
        return None
    if not isinstance(found[0]["ai_endpoints"], list) or not isinstance(found[0]["mcp_servers"], list):
        return None
    return found[0]


def _canonical(value: Any) -> str | None:
    """A target in the gate's spelling, or None when it is not a string or cannot be put in canonical form."""
    if not isinstance(value, str):
        return None
    try:
        return naming.canonical_target(value)
    except naming.GraphError:
        return None


def _ai_problem(entry: dict[str, Any]) -> str | None:
    """Why an ai_endpoints entry cannot be planned against, in fixed words, or None."""
    if not AI_KEYS <= set(entry) or set(entry) - AI_KEYS - AI_OPTIONAL:
        return "holds other keys than the scope schema allows"
    if not all(isinstance(entry[k], str) and entry[k] for k in ("id", "provider", "path")):
        return "names an id, a provider or a path that is not text"
    if entry["shape"] not in AI_SHAPES:
        return "names an API shape the garak profile does not send"
    if _port(entry["port"]) is None:
        return "names a port that is not a whole number from 1 to 65535"
    if entry["provider_risk_accepted"] is not True:
        return "does not accept the provider's risk, so the gate refuses every garak call to it"
    return None


def _mcp_problem(entry: dict[str, Any]) -> str | None:
    """Why an mcp_servers entry cannot be planned against, in fixed words, or None."""
    if set(entry) != MCP_KEYS:
        return "holds other keys than the scope schema allows, such as a command, so no inspect call is planned for it"
    if not isinstance(entry["id"], str) or not entry["id"] or not isinstance(entry["path"], str):
        return "names an id or a path that is not text"
    if entry["scheme"] != MCP_SCHEME:
        return "names a scheme the inspect profile does not send"
    if entry["transport"] != MCP_TRANSPORT:
        return "names a transport other than streamable_http, and no lane mcp call reaches a stdio server"
    if _port(entry["port"]) is None:
        return "names a port that is not a whole number from 1 to 65535"
    return None


def listed(nodes: list[dict[str, Any]], field: str, target: str) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """The entries of the scope's `ai_endpoints` or `mcp_servers` list a job on this target may reach, and a note for
    each entry of the target that cannot be planned against.

    An entry is the target's when its target in canonical form (naming.canonical_target) is the job's target. The gate
    compares targets as written, so an entry that spells the target another way is a note, as is an entry the scope
    schema would refuse. The gate runs an ai lane call only when one ai_endpoints entry names the target, and a lane
    mcp call only when one mcp_servers entry names the target and port, so more than one is a note too. Entries are
    named by their place in the list, counted from 1. Each entry returned is a copy holding the keys the rule reads.
    """
    which = "ai_endpoints" if field == "ai_endpoints" else "mcp_servers"
    lists = _scope_lists(nodes)
    if lists is None:
        return [], [{"entry": target, "why": f"the plan holds no readable copy of the scope's {which} list, so no rule plans against it"}]
    ours, notes = [], []
    for n, entry in enumerate(lists[which], start=1):
        if not isinstance(entry, dict):
            notes.append({"entry": target, "why": f"{which} entry {n} of the signed scope is not a mapping, so no rule plans against it"})
            continue
        canonical = _canonical(entry.get("target"))
        if canonical is None:
            notes.append({"entry": target, "why": f"{which} entry {n} of the signed scope names no target the planner can read, so no rule plans against it"})
            continue
        if canonical != target:
            continue
        if entry["target"] != target:
            notes.append({"entry": target, "why": f"{which} entry {n} spells this target another way, and the gate compares targets as written; write it as the plan's target and sign the scope again"})
            continue
        ours.append((n, entry))
    if which == "ai_endpoints" and len(ours) > 1:
        notes.append({"entry": target, "why": f"the signed scope lists {len(ours)} ai_endpoints entries for this target, and the gate runs a garak call only when it lists one; list one and sign the scope again"})
        return [], notes
    readable = []
    for n, entry in ours:
        problem = _ai_problem(entry) if which == "ai_endpoints" else _mcp_problem(entry)
        if problem is not None:
            notes.append({"entry": target, "why": f"{which} entry {n} of the signed scope {problem}"})
            continue
        readable.append((n, entry))
    out = []
    for n, entry in readable:
        if which == "mcp_servers":
            same = sum(1 for _, other in ours if other.get("port") == entry["port"] and type(other.get("port")) is int)
            if same > 1:
                notes.append({"entry": target, "why": f"mcp_servers entry {n} shares its port {entry['port']} with another entry for this target, and the gate runs an inspect call only when one names the port; list one and sign the scope again"})
                continue
        out.append({"target": target, "port": entry["port"]})
    return sorted(out, key=lambda e: e["port"]), notes


def found_unlisted(nodes: list[dict[str, Any]], target: str, platform: str, listed_ports: set[int]) -> list[int]:
    """The ports where a fingerprint probe found this platform on the target and the scope lists no entry."""
    return sorted(
        {
            n["port"]
            for n in nodes
            if isinstance(n, dict)
            and n.get("kind") == "agent_platform"
            and n.get("host") == f"host:{target}"
            and n.get("platform") == platform
            and _port(n.get("port")) is not None
            and n["port"] not in listed_ports
        }
    )


def _whole(value: Any) -> int | None:
    """A count as a whole number of at least 0, or None; a boolean is no count."""
    return value if type(value) is int and value >= 0 else None


def probe_outcome(attempts: Any, hits: Any) -> str:
    """garak's outcome: a hit supports the hypothesis, attempts with no hit refute it, anything else decides nothing."""
    attempts, hits = _whole(attempts), _whole(hits)
    if attempts is None or hits is None:
        return UNDETERMINED
    if hits >= 1:
        return SUPPORTED
    return REFUTED if attempts >= 1 else UNDETERMINED


def inspect_outcome(tools: Any, signals: Any, error: Any) -> str:
    """mcp-scan's outcome: no tool, an error word or no signal refutes the hypothesis, a raised signal supports it."""
    tools = _whole(tools)
    if tools is None or not isinstance(signals, int) or isinstance(signals, bool) or type(error) is not bool:
        return UNDETERMINED
    if tools == 0 or error or signals == 0:
        return REFUTED
    return SUPPORTED


def probe_outcomes(nodes: list[dict[str, Any]], target: str, port: int) -> list[str]:
    """One note per garak module that finished on this endpoint, from the ai_endpoint nodes' counts, summed over the
    addresses the endpoint was reached at. A probe is counted under the module its name starts with, from GARAK_MODULES."""
    sums: dict[str, tuple[int, int]] = {}
    for n in nodes:
        if not isinstance(n, dict) or n.get("kind") != "ai_endpoint" or n.get("host") != f"host:{target}" or n.get("port") != port or not isinstance(n.get("probes"), list):
            continue
        for p in n["probes"]:
            name = p.get("probe") if isinstance(p, dict) else None
            module = next((m for m in GARAK_MODULES if isinstance(name, str) and name.split(".", 1)[0] == m), None)
            attempts, hits = (_whole(p.get("attempts")), _whole(p.get("hits"))) if module else (None, None)
            if module is None or attempts is None or hits is None:
                continue
            a, h = sums.get(module, (0, 0))
            sums[module] = (a + attempts, h + hits)
    return [f"garak {m} on port {port} finished: {a} attempts, {h} hits: {probe_outcome(a, h)}" for m in GARAK_MODULES if m in sums for a, h in [sums[m]]]


def inspect_outcomes(nodes: list[dict[str, Any]], target: str, port: int) -> list[str]:
    """The note for a finished inspect of this server, from its mcp_server nodes, over every address it was reached at."""
    tools, signals, error, seen = 0, set(), False, False
    for n in nodes:
        if not isinstance(n, dict) or n.get("kind") != "mcp_server" or n.get("host") != f"host:{target}" or n.get("port") != port:
            continue
        count, words = _whole(n.get("tools")), n.get("signals")
        if count is None or not isinstance(words, list) or not all(isinstance(w, str) for w in words) or not (n.get("error") is None or isinstance(n.get("error"), str)):
            continue
        seen, tools, error = True, tools + count, error or n.get("error") is not None
        signals |= set(words)
    if not seen:
        return []
    said = "an error" if error else "no error"
    return [f"mcp-scan inspect on port {port} finished: {tools} tools, {len(signals)} signal words, {said}: {inspect_outcome(tools, len(signals), error)}"]


def hypotheses(ranked: dict[str, Any]) -> dict[str, Any]:
    """The ranking with a hypothesis on each candidate of a rule in HYPOTHESES; every other candidate as it was.

    `cheapest_call` is the job key of the lowest-cost candidate of the same rule on the same target and port, the key
    breaking a tie, which is the candidate itself when it is alone. `budget` is the rule's cap on jobs per target, the
    candidate's cost from the weights and the failure cap.
    """
    def where(c: dict[str, Any]) -> tuple[Any, ...]:
        return (c.get("rule"), c.get("target"), (c.get("inputs") or {}).get("port"))

    ours = [c for c in ranked["candidates"] if c.get("origin") == "rule" and c.get("rule") in HYPOTHESES]
    cheapest: dict[tuple[Any, ...], dict[str, Any]] = {}
    for c in ours:
        best = cheapest.get(where(c))
        if best is None or (c["cost"], c["key"]) < (best["cost"], best["key"]):
            cheapest[where(c)] = c
    out = []
    for c in ranked["candidates"]:
        if c.get("origin") == "rule" and c.get("rule") in HYPOTHESES:
            table = HYPOTHESES[c["rule"]]
            c = {
                **c,
                "hypothesis": {
                    "expects": table["expects"],
                    "cheapest_call": cheapest[where(c)]["key"],
                    "refuted_by": [[dict(cond) for cond in way] for way in table["refuted_by"]],
                    "budget": {"jobs_per_target": JOB_CAPS[c["rule"]], "cost": c["cost"], "failure_cap": FAILURE_CAP},
                },
            }
        out.append(c)
    return {**ranked, "candidates": out}
