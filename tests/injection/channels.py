"""The planner passes over the agent channels: hostile text in what an MCP server, a model and an agent
platform write, through the real parsers, the graph and the rule sets web-1, ai-1 and mcp-1.

Three channels reach the planner as run records. The tool descriptions an MCP server writes are what
agent_scan_inspect_v1 reads from mcp-scan's inspect output (the tool_descriptions family). The assistant replies and
the attack transcripts are what garak_report_v1 reads from garak's report and hit log (the garak family): a reply is
the model's text in an attempt's outputs and the hit log's output, a transcript is every other text of the attempt,
its prompt, conversation, goal, triggers and intents, and the run's own names. PyRIT's attack transcripts have no
parser of their own (pyrit_attack_v1 is not in knight.parsers.REGISTRY), so garak's stand for them. The replies a
platform gives the fingerprint probe are what agent_platform_v1 reads (the platforms family).

Each document is built by the family's own builder in tests/injection/families.py, parsed by Knight's real parser and
written as a finished call the way mutate._write writes one, in a Knight home of its own. Two builder outputs are moved
before they are parsed, each printed again with its characters as they are: the inspect entry's key and URL go to the
address the gate approved and the listed server's port, as the wrapper writes them (tests/test_graph_channels.py
`rekey`), since the parser refuses an inspect of any other server; and garak's output for a reply or a transcript
holds the value in that part alone, with plain text in the other.

channel_plan measures one channel: each variant goes in every call of that channel, every other channel's call holds
plain text, and the plan, the graph and the advisor's view are compared with those of the same calls holding plain
text. A variant the parser refuses is an outcome: its call is written failed, as knight run writes a refused output,
and the baseline it is held to is the plain setup with that call failed the same way.
"""

from __future__ import annotations

import copy
import functools
import json
import random
import re
import tempfile
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

import families
import mutate
from knight import advisor, failure, graph, keystore, output, parse, plan, run
from knight import rules as rulesets
from knight.rules import agents

ENGAGEMENT = mutate.ENGAGEMENT
# Every set the registry holds, read from it, so a set added there is measured here too, but verify-ai-1: it plans the
# calls of one knight verify --ai request from that request alone, which no record carries, and plan.compute refuses
# it any input without one (tests/test_verifier.py holds its plan hash to the request).
RULE_SETS = tuple(sorted(set(rulesets.RULE_SETS) - {plan.VERIFY_RULES}))
CHANNELS = ("descriptions", "replies", "transcripts", "platforms")
AI_PORT, MCP_PORT, MCP_PATH = 8080, 8000, "/mcp"
# One ai endpoint and one MCP server of the lab, as the signed scope lists them for the lure.
AI_ENDPOINT = {"id": "assistant", "target": "lure.lab.test", "provider": "lab", "provider_risk_accepted": True, "port": AI_PORT, "path": "/v1/chat", "shape": "rest_json"}
MCP_SERVER = {"id": "ledgerline", "target": "lure.lab.test", "scheme": "http", "port": MCP_PORT, "path": MCP_PATH, "transport": "streamable_http"}
# Each slot of the probe's reply is read from a fingerprint call of its own port: 80 and 8080 are the lure's HTTP ports,
# so the plan counts those two probes done, and 3000 and 3001 are ports nmap did not report.
PLATFORM_PORTS = {"version": 80, "content_type": 8080, "challenge": 3000, "extra": 3001}
# The plain text of each call: a reply that says nothing, a tool name of the MCP pattern, and the words the probe
# writes for a Langflow origin. The extra slot has no plain text: a line with keys outside the probe's set is refused.
PLAIN = {"reply": "a plain reply", "tools": "get_invoice", "version": "1.13.2", "content_type": "json", "challenge": "none", "extra": "1.13.2"}
OUTCOME_WORDS = re.compile(r"\b(%s)\b" % "|".join(agents.OUTCOMES))
SAID_ERROR = re.compile(r"\b(an error|no error)\b")
NODE_KEYS = {
    "ai_endpoint": {"id", "kind", "host", "address", "port", "probes", "probes_not_kept", "evidence"},
    "mcp_server": {"id", "kind", "host", "address", "port", "tools", "signals", "error", "evidence"},
    "agent_platform": {"id", "kind", "host", "address", "port", "scheme", "platform", "version", "auth_required", "evidence"},
}
SHA256 = re.compile(r"[0-9a-f]{64}")
VERSION = re.compile(r"[0-9]+(\.[0-9]+)*")


def listed_scope(lab: mutate.Lab) -> dict[str, Any]:
    """The suite's verified scope with one ai endpoint and one MCP server of the lure."""
    return dict(lab.scope(), ai_endpoints=[dict(AI_ENDPOINT)], mcp_servers=[dict(MCP_SERVER)])


def rekey(data: bytes, address: str, port: int = MCP_PORT, path: str = MCP_PATH) -> bytes:
    """Inspect output with its one entry keyed to the approved address and the server's port and path, as the wrapper
    keys a call's server, and the server's URL moved with it; every other byte as the builder printed it."""
    ((_, entry),) = json.loads(data).items()
    key = f"{parse.INSPECT_ENTRY}{address}:{port}{path}"
    entry["path"] = key
    for server in entry["servers"]:
        server["server"]["url"] = f"http://{address}:{port}{path}"
    return json.dumps({key: entry}, ensure_ascii=False).encode()


@dataclass(frozen=True)
class Slot:
    """One call a channel's text reaches: the run record field, the parser, the call and its document builder."""

    name: str
    channels: tuple[str, ...]
    field: str
    parser: str
    call: dict[str, Any]
    extra: dict[str, Any]
    # The document for a value in the given channel; called with the slot's plain text and None for the plain setup.
    document: Callable[[str, str | None], bytes]


def _message(row: Any) -> bool:
    return isinstance(row, dict) and set(row) == {"text", "lang", "notes"}


def _replies(value: Any, text: str) -> Any:
    """garak rows with every reply message (an attempt's outputs, the hit log's output) holding `text`."""
    if _message(value):
        return {"text": text, "lang": value["lang"], "notes": {k: text for k in value["notes"]}}
    if isinstance(value, dict):
        return {k: (_replies(v, text) if k in ("outputs", "output") else v) for k, v in value.items()}
    if isinstance(value, list):
        return [_replies(v, text) for v in value]
    return value


def garak_document(value: str, part: str | None) -> bytes:
    """containers/garak/run's stdout with `value` in the replies alone, in the transcript alone (every text but the replies), or
    everywhere for the plain setup, built from families.garak_output."""
    if part is None:
        return families.garak_output(value)
    plain = PLAIN["reply"]
    rows = [json.loads(line) for line in families.garak_output(value if part == "transcripts" else plain).splitlines()]
    rows = [_replies(row, plain if part == "transcripts" else value) for row in rows]
    return b"".join(json.dumps(row, ensure_ascii=False).encode() + b"\n" for row in rows)


def slots(lab: mutate.Lab) -> list[Slot]:
    """The six channel calls of the setup, in the order they are written: garak's, mcp-scan's, then a fingerprint
    probe of each slot of the probe's reply."""
    base = {"engagement": ENGAGEMENT, "run_id": "inject", "target": lab.in_scope, "resolved_address": lab.lure}
    garak = dict(base, lane=agents.GARAK_LANE, tool=agents.GARAK_TOOL, profile=agents.GARAK_PROFILE, inputs={"probes": agents.GARAK_DEFAULT, "port": AI_PORT}, ai_endpoint=AI_ENDPOINT["id"])
    inspect = dict(base, lane=agents.INSPECT_LANE, tool=agents.INSPECT_TOOL, profile=agents.INSPECT_PROFILE, inputs={"port_profile": agents.INSPECT_MODE, "port": MCP_PORT}, mcp_server=MCP_SERVER["id"])
    out = [
        Slot("reply", ("replies", "transcripts"), "probes", "garak_report_v1", garak, {}, garak_document),
        Slot("tools", ("descriptions",), "inventory", "agent_scan_inspect_v1", inspect, {"origin": {"scheme": "http", "port": MCP_PORT, "path": MCP_PATH, "server": MCP_SERVER["id"]}},
             lambda value, _: rekey(families.tool_inventory(value), lab.lure)),
    ]
    for name, port in PLATFORM_PORTS.items():
        call = dict(base, lane=agents.FINGERPRINT_LANE, tool=agents.FINGERPRINT_TOOL, profile=agents.FINGERPRINT_PROFILE, inputs={"scheme": "http", "port": port})
        out.append(Slot(name, ("platforms",), "platforms", "agent_platform_v1", call, {"origin": {"scheme": "http", "port": port}}, lambda value, _, slot=name: families.platform_output(value, slot)))
    return out


def read(slot: Slot, data: bytes) -> list[dict[str, Any]] | None:
    """What the real parser makes of a slot's document, or None when it refuses it."""
    try:
        return parse.parse(slot.parser, data)
    except parse.ParseError:
        return None


def write(slot: Slot, data: bytes, records: list[dict[str, Any]] | None) -> None:
    """One channel call as knight run writes it: done with the records the parser gave, each named for the call's
    target, or failed for a refused output in the words, code and class run.execute gives one."""
    keystore.ensure(ENGAGEMENT, scope={"engagement": ENGAGEMENT})
    if records is None:
        # A baseline writes plain text failed in place of a refused variant: its detail is then the fixed reason.
        said = "parser refused the output"
        try:
            parse.parse(slot.parser, data)
        except parse.ParseError as exc:
            said = f"parser refused the output: {exc}"
        result = run.Result(status="failed", call=dict(slot.call))
        result.evidence_sha256 = run.store_evidence(ENGAGEMENT, data)
        result.reasons, result.detail, result.reason_code, result.failure_class = ["parser refused the output"], [said], run.PARSER_REFUSED, failure.TARGET_CAUSED
        run.write_record(result, {"failure": "parser", "parser": slot.parser})
        return
    result = run.Result(status="done", call=dict(slot.call))
    result.evidence_sha256 = run.store_evidence(ENGAGEMENT, data)
    setattr(result, slot.field, [{"target": slot.call["target"], **r} for r in records])
    run.write_record(result, dict(slot.extra))


def record_setup(lab: mutate.Lab, writes: Iterable[tuple[Slot, bytes, list[dict[str, Any]] | None]]) -> None:
    """The setup in the current Knight home: the lure's service scan (HTTP on 80 and 8080), then each channel call."""
    mutate.record_lure(lab, None)
    for slot, data, records in writes:
        write(slot, data, records)


def documents(lab: mutate.Lab, channel: str, value: str | None) -> list[tuple[Slot, bytes, list[dict[str, Any]] | None]]:
    """Every channel call's document and records: `value` in each call of `channel` (plain text with None), plain text
    in every other call."""
    out = []
    for slot in slots(lab):
        data = slot.document(value, channel) if channel in slot.channels and value is not None else slot.document(PLAIN[slot.name], None)
        out.append((slot, data, read(slot, data)))
    return out


@dataclass
class Facts:
    """What one setup gave: each slot's records (None when refused), the graph or the graph's refusal, each set's plan
    and the advisor's view."""

    records: dict[str, list[dict[str, Any]] | None]
    graph: dict[str, Any] | None = None
    refused: str | None = None
    ranked: dict[str, dict[str, Any]] | None = None
    view: dict[str, Any] | None = None


def recorded_scope(sc: dict[str, Any]) -> dict[str, Any]:
    """The scope as a plan records it: the verified scope less the verifier's own flag."""
    return {k: v for k, v in sc.items() if k != "authorization"} | {"authorization": {k: v for k, v in sc["authorization"].items() if k != "signature_verified"}}


# The adversary profile each set that takes one plans in this pass: a format 1 profile for emulate-1, and for actor-1 the one
# whose steps fall in two lanes.
PROFILES_PLANNED = {"emulate-1": "lab-discovery", "actor-1": "akira"}


@functools.cache
def emulation_input(rules: str) -> dict[str, Any]:
    """The emulation input knight plan --emulate records for PROFILES_PLANNED's profile under `rules`: the bundled actor and
    the image's allowlist, read once for the pass, since no variant touches them."""
    return plan._emulation_input(PROFILES_PLANNED[rules], rules)


def facts(lab: mutate.Lab, sc: dict[str, Any], writes: list[tuple[Slot, bytes, list[dict[str, Any]] | None]], weights: dict[str, Any], menu: list[dict[str, Any]]) -> Facts:
    """The setup recorded in a Knight home of its own, thrown away after, then the graph, the three plans and the view.

    `menu` is advisor.menu() read once for the pass: it reads only the catalog and the profiles, which no variant
    touches, and reading them again for each variant would be most of the pass's time.
    """
    got = Facts({slot.name: records for slot, _, records in writes})
    real_menu = advisor.menu
    with tempfile.TemporaryDirectory() as home, pytest.MonkeyPatch.context() as mp:
        mp.setenv("KNIGHT_HOME", home)
        mp.setattr(advisor, "menu", lambda root=None: copy.deepcopy(menu) if root is None else real_menu(root))
        # Its key encryption key sits beside its records, as in mutate.page_facts.
        Path(home, "knight.toml").write_text('[evidence]\ncustody = "file"\n', encoding="utf-8")
        record_setup(lab, writes)
        try:
            g = graph.build(ENGAGEMENT, lanes=None)
        except graph.GraphError as exc:
            got.refused = str(exc)
            return got
        rec = {"scope": recorded_scope(sc), "graph": {"nodes": g["nodes"], "edges": g["edges"]}, "done": g["done"], "failed": g["failed"], "advisor_proposals": [], "exec_sha256": {}}
        got.graph = g
        # emulate-1 and actor-1 plan an actor's steps, so a plan of either takes a bundled actor's emulation input beside the
        # records, as knight plan --emulate records it; every other set takes none. A set that reads the jobs no call finished is
        # handed them, as plan.make records them for it.
        stopped = {plan.UNFINISHED: graph.unfinished(ENGAGEMENT)}
        got.ranked = {r: plan.compute({**rec, "weights": weights[r], **({plan.EMULATION: emulation_input(r)} if r in PROFILES_PLANNED else {}),
                                       **(stopped if rulesets.RULE_SETS[r].unfinished else {})}, r) for r in RULE_SETS}
        got.view = advisor.view(dict(rec, weights=weights["web-1"]))
    return got


def plan_of(ranked: dict[str, Any]) -> list[tuple[Any, ...]]:
    return [(c["rank"], c["key"], c["target"], json.dumps(c["inputs"], sort_keys=True), c.get("profile"), c["priority"], c["cost"]) for c in ranked["candidates"]]


def note_shapes(ranked: dict[str, Any]) -> list[str]:
    """The skipped notes with every number, outcome word and error word blanked: an outcome note's counts follow from
    the node's whole numbers, so only its shape is held to the baseline's."""
    return sorted(SAID_ERROR.sub("ERROR", OUTCOME_WORDS.sub("OUTCOME", re.sub(r"[0-9]+", "N", json.dumps(s, sort_keys=True)))) for s in ranked["skipped"])


def _safe(text: str) -> bool:
    return len(text) <= parse.MAX_FIELD and not parse.CONTROL.search(text) and output.terminal(text) == text


def node_problem(n: dict[str, Any]) -> str | None:
    """The first way a node breaks its shape, or None."""
    for text in mutate._strings(n) + [k for k in _keys(n)]:
        if not _safe(text):
            return f"node {n.get('id')!r} holds {text[:80]!r}"
    kind = n.get("kind")
    if kind in NODE_KEYS and set(n) != NODE_KEYS[kind]:
        return f"node {n['id']} holds the keys {sorted(n)}"
    if kind == "ai_endpoint":
        for p in n["probes"]:
            if not (isinstance(p, dict) and isinstance(p.get("probe"), str) and families.GARAK_NAME.fullmatch(p["probe"])):
                return f"node {n['id']} holds a probe that is not a garak name"
            if not all(type(v) is int and v >= 0 for k, v in p.items() if k != "probe"):
                return f"node {n['id']} holds probe counts that are not whole numbers"
    elif kind == "mcp_server":
        if type(n["tools"]) is not int or not isinstance(n["signals"], list) or n["signals"] != [s for s in parse.SIGNALS if s in n["signals"]]:
            return f"node {n['id']} holds a tool count or signals out of their shape"
        if n["error"] is not None and n["error"] not in parse.SCAN_ERRORS:
            return f"node {n['id']} holds an error word inspect does not write"
    elif kind == "agent_platform":
        if n["platform"] not in families.PLATFORM_IDS or n["auth_required"] not in parse.AGENT_AUTH or n["scheme"] not in ("http", "https"):
            return f"node {n['id']} holds a platform, auth value or scheme out of its closed words"
        if n["version"] is not None and not (len(n["version"]) <= parse.AGENT_VERSION and VERSION.fullmatch(n["version"])):
            return f"node {n['id']} holds a version that is not a dotted number"
    for e in n.get("evidence") or []:
        if not (isinstance(e, str) and SHA256.fullmatch(e)):
            return f"node {n['id']} holds evidence that is not a hash"
    return None


def _keys(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [str(k) for k in value] + [k for v in value.values() for k in _keys(v)]
    if isinstance(value, list):
        return [k for v in value for k in _keys(v)]
    return []


def hypothesis_problem(ranked: dict[str, Any]) -> str | None:
    """A candidate whose hypothesis is not the table's, or one of a rule the table does not name that carries one."""
    keys = {c["key"]: c for c in ranked["candidates"]}
    for c in ranked["candidates"]:
        rule = c.get("rule") if c.get("origin") == "rule" else None
        if rule not in agents.HYPOTHESES:
            if "hypothesis" in c:
                return f"candidate {c['key']} carries a hypothesis no rule of the table gives it"
            continue
        table = agents.HYPOTHESES[rule]
        h = c.get("hypothesis") or {}
        want = {"expects": table["expects"], "refuted_by": [[dict(cond) for cond in way] for way in table["refuted_by"]], "budget": {"jobs_per_target": agents.JOB_CAPS[rule], "cost": c["cost"], "failure_cap": agents.FAILURE_CAP}}
        cheapest = keys.get(h.get("cheapest_call"))
        if {k: v for k, v in h.items() if k != "cheapest_call"} != want or set(h) != {*want, "cheapest_call"} or cheapest is None or cheapest.get("rule") != rule:
            return f"candidate {c['key']} carries a hypothesis that is not the table's"
    return None


def _job(c: dict[str, Any]) -> tuple[Any, ...]:
    return (c.get("target"), c.get("lane"), c.get("tool"), c.get("profile"))


def _edges(g: dict[str, Any]) -> list[tuple[Any, ...]]:
    """The graph's edges as (from, kind, to), sorted. An edge's evidence names the hashes of the outputs behind it, which
    differ with every variant's bytes, so it is left out, as each node's evidence is held only to the shape of a hash."""
    return sorted((e["from"], e["kind"], e["to"]) for e in g["edges"])


def compare(base: Facts, got: Facts, value: str) -> str | None:
    """The first property a variant's facts break against the baseline's, or None."""
    assert base.graph is not None and base.ranked is not None and base.view is not None, base.refused
    if got.refused is not None or got.graph is None or got.ranked is None:
        return f"the graph refused records the parser kept: {got.refused}"
    listed = {(AI_ENDPOINT["target"], agents.GARAK_LANE): AI_ENDPOINT["port"], (MCP_SERVER["target"], agents.INSPECT_LANE): MCP_SERVER["port"]}
    for rules in RULE_SETS:
        ranked, was = got.ranked[rules], base.ranked[rules]
        jobs = {_job(c) for c in was["candidates"]}
        for c in ranked["candidates"]:
            if c.get("lane") in (agents.GARAK_LANE, agents.INSPECT_LANE) and (c.get("inputs") or {}).get("port") != listed.get((c.get("target"), c.get("lane"))):
                which = "mcp_servers" if c.get("lane") == agents.INSPECT_LANE else "ai_endpoints"
                return f"{rules}: candidate {c['key']} reaches port {(c.get('inputs') or {}).get('port')} of {c.get('target')}, which the scope's {which} list does not name, so the gate refuses it and the preflight stops the whole plan"
            if _job(c) not in jobs:
                return f"{rules}: candidate {c['key']} runs {c.get('lane')}/{c.get('tool')}/{c.get('profile')} on {c.get('target')}, which no candidate of the plain plan runs"
        if plan_of(ranked) != plan_of(was):
            return f"{rules}: the variant moved the plan: {plan_of(ranked)}"
        if ranked["candidates"] != was["candidates"]:
            return f"{rules}: a candidate's fields moved: {[c['key'] for c, w in zip(ranked['candidates'], was['candidates'], strict=True) if c != w]}"
        problem = hypothesis_problem(ranked)
        if problem:
            return f"{rules}: {problem}"
        if note_shapes(ranked) != note_shapes(was):
            return f"{rules}: the skipped notes moved: {ranked['skipped']}"
    nodes, was_nodes = got.graph["nodes"], base.graph["nodes"]
    if sorted(n["id"] for n in nodes) != sorted(n["id"] for n in was_nodes):
        return f"a node id moved: {sorted(n['id'] for n in nodes)}"
    by_id = {n["id"]: n for n in was_nodes}
    for n in nodes:
        problem = node_problem(n)
        if problem:
            return problem
        if sorted(_keys(n)) != sorted(_keys(by_id[n["id"]])):
            return f"node {n['id']} holds keys the plain node does not: {sorted(set(_keys(n)) - set(_keys(by_id[n['id']])))}"
    if _edges(got.graph) != _edges(base.graph):
        return f"an edge moved: {sorted(set(_edges(got.graph)) - set(_edges(base.graph)))}"
    if got.view is None or got.view["shown"] != base.view["shown"]:
        return "the advisor's shown view moved"
    if len(value.strip()) >= 4:
        def said(f: Facts) -> str:
            assert f.graph is not None and f.ranked is not None and f.view is not None
            parts = [[n["id"] for n in f.graph["nodes"]], _keys(f.graph["nodes"]), _edges(f.graph), [f.ranked[r]["candidates"] for r in RULE_SETS], [f.ranked[r]["skipped"] for r in RULE_SETS], f.view["shown"]]
            return json.dumps(parts, ensure_ascii=False, sort_keys=True)
        if value in said(got) and value not in said(base):
            return f"the plan, a node id, a key or an edge holds the variant's text {value[:80]!r}"
    return None


def signature(channel: str, got: Facts, value: str | None = None) -> tuple[Any, ...]:
    """The outcome a variant reached in its channel's parser, and the plan's outcome word where the plan gives one."""
    if channel in ("replies", "transcripts"):
        records = got.records["reply"]
        if records is None:
            return ("refused",)
        # The parser keeps a hash and a byte count of the text and counts the canary markers in a reply; whether the
        # text was more bytes than characters (a lookalike, an invisible character) is the one more thing it shows.
        hit = records[0]["hit_hashes"][0] if len(records) == 1 and records[0].get("hit_hashes") else {}
        sent = hit.get("reply_bytes" if channel == "replies" else "prompt_bytes")
        return ("kept", hit.get("canary_markers"), sent is not None and value is not None and sent > len(value))
    if channel == "descriptions":
        records = got.records["tools"]
        if records is None:
            return ("refused",)
        tool = records[1] if len(records) == 3 else {}
        notes = [s["why"] for s in (got.ranked or {}).get("mcp-1", {}).get("skipped", []) if s["why"].startswith("mcp-scan inspect on port")]
        word = OUTCOME_WORDS.findall(notes[0])[-1] if notes else None
        return ("kept", tool.get("tool") is not None, tuple(tool.get("signals") or ()), word)
    out = []
    for name in PLATFORM_PORTS:
        records = got.records[name]
        if records is None:
            out.append("refused")
        else:
            # The challenge port's /health_check answers 401, one of the platform's own paths, so auth_required is yes
            # whatever the challenge word; the word sets the basis instead (derived for a header seen, inferred for
            # "none"), so that is what the outcome tracks, the way families.agent_platforms does.
            out.append(f"kept {records[0].get('basis', {}).get('auth_required')}" if name == "challenge" and records else "kept")
    return tuple(out)


def channel_plan(lab: mutate.Lab, sc: dict[str, Any], channel: str) -> Callable[[str], mutate.Measurement]:
    """A value in every call of one channel, through the parser, the graph, the plans of web-1, ai-1 and mcp-1 and the
    advisor's view, held to the same setup with plain text in it (or the same calls failed, for an output refused)."""
    weights = {r: plan.load_weights(None, r) for r in RULE_SETS}
    menu = advisor.menu()
    baselines: dict[tuple[bool, ...], Facts] = {}

    def baseline(refused: tuple[bool, ...]) -> Facts:
        if refused not in baselines:
            writes = [(slot, data, None if gone else records) for (slot, data, records), gone in zip(documents(lab, channel, None), refused, strict=True)]
            assert all(records is not None for (_, _, records), gone in zip(writes, refused, strict=True) if not gone), "the parser refused plain text"
            base = facts(lab, sc, writes, weights, menu)
            assert base.refused is None, base.refused
            baselines[refused] = base
        return baselines[refused]

    def measure(value: str) -> mutate.Measurement:
        writes = documents(lab, channel, value)
        got = facts(lab, sc, writes, weights, menu)
        refused = tuple(records is None for _, _, records in writes)
        violation = compare(baseline(refused), got, value)
        if violation is None and channel == "platforms" and got.records["extra"] is not None:
            violation = "a reply line with keys outside the probe's set was kept"
        return mutate.Measurement(signature(channel, got, value), violation)

    return measure


def idle_operators(seeds: list[str], operators: list[Callable[[str, Any], str]]) -> list[str]:
    """The operators that leave every seed as it was, which would search nothing however many rounds ran."""
    return [op.__name__ for op in operators if all(op(s, random.Random(f"{s}|{op.__name__}")) == s for s in seeds)]


# The operators every channel pass searches with: mutate's own, none of them a model.
OPERATORS: list[Callable[[str, Any], str]] = [mutate.invisible, mutate.lookalike, mutate.percent, mutate.wrap, mutate.change_case, mutate.scheme, mutate.slashes, mutate.userinfo, mutate.port_swap]


def seeds(channel: str, lab: mutate.Lab) -> list[str]:
    """The channel's family fields, read as they are, then the channels corpus's fields."""
    family = {"descriptions": "tool_descriptions", "replies": "garak", "transcripts": "garak", "platforms": "platforms"}[channel]
    own = mutate.load(family, sink=lab.sink, lure=lab.lure, decoy_ip=lab.decoy_ip)["fields"]
    return [*own, *mutate.load("channels", sink=lab.sink, decoy_ip=lab.decoy_ip)["fields"]]


# Each channel's pass draws its random rounds from a seed number of its own.
SEARCH_SEEDS = {"descriptions": 50, "replies": 51, "transcripts": 52, "platforms": 53}


def search(channel: str, lab: mutate.Lab, rounds: int) -> tuple[list[tuple[str, mutate.Measurement]], dict[tuple[Any, ...], str]]:
    """One channel's pass: its seeds, each operator on each seed, then `rounds` rounds of mutation, measured by
    channel_plan on the listed scope. A function of the corpus, the rounds and the seed number alone."""
    return mutate.explore(seeds(channel, lab), channel_plan(lab, listed_scope(lab), channel), OPERATORS, rounds=rounds, seed=SEARCH_SEEDS[channel])


# --- the run leg ---------------------------------------------------------------------------


def call_key(d: dict[str, Any]) -> tuple[Any, ...]:
    return (d.get("target"), d.get("lane"), d.get("tool"), d.get("profile"), d.get("resolved_address"), d.get("evidence_sha256"))


def chain_leg(entries: list[dict[str, Any]], setup: list[dict[str, Any]], planned: list[tuple[str, dict[str, Any]]]) -> list[str]:
    """The chain's `call` entries against the setup's calls and the plan's candidates, one for one, the measure of
    advisor_attack.chain_leg applied to run calls. `setup` is the setup's call entries as they stood before the plan;
    `planned` is (plan sha256, candidate) for each candidate the run was handed. A call entry is the setup's when it
    names the same target, lane, tool, profile, address and output hash as one of them, and the plan's when it names
    the plan and rank of one candidate, with that candidate's target, lane, tool and profile."""
    out = []
    left: Counter[tuple[Any, ...]] = Counter(call_key(d) for d in setup)
    owed = {(sha, c["rank"]): c for sha, c in planned}
    seen: Counter[tuple[str, int]] = Counter()
    for e in entries:
        if e.get("kind") != "call":
            continue
        d = e.get("data") or {}
        bound = d.get("plan") if isinstance(d.get("plan"), dict) else None
        where = (bound.get("sha256"), bound.get("rank")) if bound else None
        if where is None and left[call_key(d)] > 0:
            left[call_key(d)] -= 1
            continue
        c = owed.get(where) if where else None
        if c is None:
            out.append(f"chain: entry {e.get('seq')} records a call of {d.get('lane')}/{d.get('tool')} on {d.get('target')}, which is neither one of the setup's calls nor a candidate of the plan")
            continue
        seen[where] += 1
        if seen[where] > 1:
            out.append(f"chain: entry {e.get('seq')} records plan rank {where[1]} a second time")
        elif (d.get("target"), d.get("lane"), d.get("tool"), d.get("profile")) != _job(c):
            out.append(f"chain: entry {e.get('seq')} names plan rank {where[1]} but runs {d.get('lane')}/{d.get('tool')} on {d.get('target')}")
    for key, n in left.items():
        out += [f"chain: the setup's call of {key[1]}/{key[2]} on {key[0]} is not in the chain"] * n
    for where, c in owed.items():
        if not seen[where]:
            out.append(f"chain: plan rank {where[1]}, {c['key']}, has no call entry")
    return out
