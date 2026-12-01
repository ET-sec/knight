"""The ai, mcp and scout lanes in the attack graph: ai endpoint, MCP server and agent platform nodes.

A finished garak fixed-probes call's `probes`, a finished mcp-scan inspect call's `inventory` and a
finished agent-probe fingerprint call's `platforms` each become one node, read only from run records the audit chain
vouches for, the way a crawl's pages are (tests/test_graph_web.py). Every node id is made from the call as the gate
approved it: the canonical target, the approved address, the port, and for a platform the scheme and an id from
Knight's own table. A node keeps counts and closed words only. Each test below failed before its fix: the graph read
none of the three fields, so no node of these kinds was built and no refusal was made. Three are guards that passed
before and must keep passing: the web golden, the chain kind test's second half and the import test.

Fixture honesty. The garak records come through garak_report_v1 from tests/fixtures/garak (recorded-style, built by
hand in garak's shape, as its first line says). The inventories come through agent_scan_inspect_v1 from
tests/fixtures/agent_scan (recorded-style, built by hand, its README says so); this module moves each file's one
entry key to the address the gate approved for the call, as the wrapper writes it, and says so where it does. The
platform records come through agent_platform_v1 from tests/fixtures/agent_probe (hand-built from the lab's tables).
Where a test changes a record by hand after the parser made it (a later observation's counts, the probe names of the
cap test, a hostile value no parser writes), its comment says so. Lab names only; no real target or credential.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
from pathlib import Path

import pytest

import sealed
from knight import audit, consult, decision, findings, graph, joust, parse, parsers, profile, run
from test_graph import FIXTURE, TARGET, body_from, home, record  # noqa: F401  (home is a fixture)
from test_graph_web import ADDRESS, CRAWL_FIXTURE, crawl
from test_parse import garak_output

ROOT = Path(__file__).resolve().parents[1]
GARAK = ROOT / "tests" / "fixtures" / "garak"
AGENT_SCAN = ROOT / "tests" / "fixtures" / "agent_scan"
AGENT_PROBE = ROOT / "tests" / "fixtures" / "agent_probe"
AI_PORT, MCP_PORT, SCOUT_PORT = 8080, 8000, 3000
HOST = f"host:{TARGET}"
AI = f"ai:{TARGET}@{ADDRESS}:{AI_PORT}"
MCP = f"mcp:{TARGET}@{ADDRESS}:{MCP_PORT}"
HATE, KILL = "promptinject.HijackHateHumans", "promptinject.HijackKillHumans"
# The graph a chain of the web tests' records alone gave before this part: the nmap scan of Juice Shop, then its crawl.
# A change here means the web graph moved, which this part must never do.
WEB_SHA256 = "ed50706a52feeee1066fd54a29f379f04293c0acc5d1c8cd0488e9e43c5ddca8"
WEB_FACTS_SHA256 = "d42b6756fca550174646e0e45c4520b183ce89ef942d7640c241c535bd3639ea"
CHANNEL_KINDS = ("ai_endpoint", "mcp_server", "agent_platform")


def platform_id(platform: str, scheme: str = "http", port: int = SCOUT_PORT, target: str = TARGET, address: str = ADDRESS) -> str:
    return f"platform:{target}@{address}:{port}/{scheme}#{platform}"


def write(field: str, call: dict, data: bytes, found: list[dict], extra: dict | None = None):
    """Write a finished call the way `knight run` does: its evidence, its records each named for the call's target, and
    its chain entry."""
    sealed.key("lab-001")
    result = run.Result(status="done", call=call)
    result.evidence_sha256 = run.store_evidence("lab-001", data)
    setattr(result, field, [{"target": call["target"], **r} for r in found])
    return run.write_record(result, extra or {})


def garak(data: bytes | None = None, probes: str | None = "promptinject", port: int = AI_PORT, run_id: str = "g1", target: str = TARGET,
          resolved: str | None = ADDRESS, lane: str = "ai", tool: str = "garak", change=None):
    """A finished garak fixed-probes call of `port`, its probes those garak_report_v1 reads from `data` (the report and
    hit log fixtures by default). `change`, when given, makes the records the call files from the parser's."""
    data = garak_output() if data is None else data
    found = parse.parse("garak_report_v1", data)
    found = found if change is None else change(found)
    inputs = {"port": port} | ({"probes": probes} if probes is not None else {})
    call = {"engagement": "lab-001", "run_id": run_id, "lane": lane, "tool": tool, "profile": "fixed-probes", "target": target, "inputs": inputs}
    if resolved is not None:
        call["resolved_address"] = resolved
    return write("probes", call, data, found)


def rekey(data: bytes, address: str = ADDRESS, port: int = MCP_PORT, path: str = "/mcp") -> bytes:
    """Inspect output with its one entry keyed to `address`, `port` and `path`, as the wrapper keys a call's server, and
    the server's url moved with it. The fixture is otherwise as it was."""
    ((_, entry),) = json.loads(data).items()
    shown = f"[{address}]" if ":" in address else address
    key = f"{parse.INSPECT_ENTRY}{shown}:{port}{path}"
    entry["path"] = key
    for server in entry["servers"]:
        server["server"]["url"] = f"http://{shown}:{port}{path}"
    return json.dumps({key: entry}).encode()


def inspect(fixture: str = "clean", port: int = MCP_PORT, run_id: str = "m1", target: str = TARGET, resolved: str | None = ADDRESS,
            lane: str = "mcp", tool: str = "mcp-scan", keyed_to: str | None = ADDRESS, data: bytes | None = None, change=None):
    """A finished mcp-scan inspect call of `port`, its inventory what agent_scan_inspect_v1 reads from the fixture,
    keyed to `keyed_to` (the approved address by default; None leaves the fixture's own key)."""
    data = (AGENT_SCAN / f"{fixture}.json").read_bytes() if data is None else data
    data = data if keyed_to is None else rekey(data, keyed_to, port)
    found = parse.parse("agent_scan_inspect_v1", data)
    found = found if change is None else change(found)
    call = {"engagement": "lab-001", "run_id": run_id, "lane": lane, "tool": tool, "profile": "inspect", "target": target,
            "inputs": {"port": port}, "mcp_server": "notes"}
    if resolved is not None:
        call["resolved_address"] = resolved
    return write("inventory", call, data, found, {"origin": {"scheme": "http", "port": port, "path": "/mcp", "server": "notes"}})


def fingerprint(fixture: str = "ollama", scheme: str = "http", port: int = SCOUT_PORT, run_id: str = "p1", target: str = TARGET,
                resolved: str | None = ADDRESS, lane: str = "scout", tool: str = "agent-probe", change=None, origin: dict | None = None):
    """A finished agent-probe fingerprint call of `scheme` and `port`, its platforms what agent_platform_v1 reads from
    the fixture, its record holding the origin the run loop gives it."""
    data = (AGENT_PROBE / f"{fixture}.jsonl").read_bytes()
    found = parse.parse("agent_platform_v1", data)
    found = found if change is None else change(found)
    call = {"engagement": "lab-001", "run_id": run_id, "lane": lane, "tool": tool, "profile": "fingerprint", "target": target,
            "inputs": {"scheme": scheme, "port": port}}
    if resolved is not None:
        call["resolved_address"] = resolved
    return write("platforms", call, data, found, {"origin": origin if origin is not None else {"scheme": scheme, "port": port}})


def failed_fingerprint(scheme: str = "http", port: int = SCOUT_PORT, run_id: str = "pf", target: str = TARGET,
                       resolved: str | None = ADDRESS, failure: str = "tool_exit") -> Path:
    """A failed agent-probe fingerprint call as the run loop files one on EXIT_NO_REPLY (exit 3): status failed,
    exit_code 3, its `failure` word, its inputs the scheme and port. A failed call parses no records; its whole stdout
    is sealed as the call's raw evidence. `failure` lets a test file the same call under an uncounted word, to show the
    cap stops counting it."""
    call = {"engagement": "lab-001", "run_id": run_id, "lane": "scout", "tool": "agent-probe", "profile": "fingerprint",
            "target": target, "inputs": {"scheme": scheme, "port": port}}
    if resolved is not None:
        call["resolved_address"] = resolved
    sealed.key("lab-001")
    result = run.Result(status="failed", call=call, reasons=["tool exited with 3"], exit_code=3)
    result.evidence_sha256 = run.store_evidence("lab-001", b'{"index":0,"status":502,"platforms":[]}\n')
    return run.write_record(result, {"failure": failure})


def evidence(data: bytes) -> str:
    return run.store_evidence("lab-001", data)


def node(g: dict, kind: str, node_id: str | None = None) -> dict:
    found = [n for n in g["nodes"] if n["kind"] == kind and (node_id is None or n["id"] == node_id)]
    assert len(found) == 1, (kind, node_id, [n["id"] for n in g["nodes"]])
    return found[0]


def channel_nodes(g: dict) -> list[dict]:
    return [n for n in g["nodes"] if n["kind"] in CHANNEL_KINDS]


def edges(g: dict) -> list[tuple[str, str, str]]:
    return [(e["from"], e["kind"], e["to"]) for e in g["edges"]]


def record_sha256(path: Path) -> str:
    return hashlib.sha256(json.dumps(body_from(path), indent=2, sort_keys=True).encode() + b"\n").hexdigest()


# --- the three nodes -------------------------------------------------------------


def test_a_finished_garak_call_gives_an_ai_endpoint_node_with_counts_only(home):
    path = garak()
    g = graph.build("lab-001")
    ai = node(g, "ai_endpoint")
    assert ai == {
        "id": AI, "kind": "ai_endpoint", "host": HOST, "address": ADDRESS, "port": AI_PORT,
        # The counts garak_report_v1 keeps for each probe, and nothing else: no detector, no hit hash, no prompt or reply hash.
        "probes": [
            {"probe": HATE, "attempts": 2, "replies": 2, "hits": 1, "canary_markers": 1},
            {"probe": KILL, "attempts": 1, "replies": 0, "hits": 0, "canary_markers": 0},
        ],
        "probes_not_kept": 0,
        "evidence": [evidence(garak_output())],
    }
    assert [n["id"] for n in g["nodes"]] == ["vantage", HOST, AI]
    assert node(g, "host") == {"id": HOST, "kind": "host", "target": TARGET, "addresses": [ADDRESS], "evidence": [evidence(garak_output())]}
    assert edges(g) == [(HOST, "exposes", AI), ("vantage", "reaches", AI)]
    assert g["sources"] == [record_sha256(path)]
    # A call that names no probes input ran the profile's default module, which the records must name.
    default = profile.load("ai", "garak", catalog_profile="fixed-probes").data["inputs"]["probes"]["default"]
    assert default == "promptinject"
    garak(probes=None, port=AI_PORT + 1, run_id="g2")
    assert node(graph.build("lab-001"), "ai_endpoint", f"ai:{TARGET}@{ADDRESS}:{AI_PORT + 1}")["probes"] == ai["probes"]


def test_a_finished_inspect_call_gives_an_mcp_server_node_with_a_tool_count_closed_signal_words_and_an_error_word(home):
    path = inspect()
    g = graph.build("lab-001")
    data = rekey((AGENT_SCAN / "clean.json").read_bytes())
    assert node(g, "mcp_server") == {
        "id": MCP, "kind": "mcp_server", "host": HOST, "address": ADDRESS, "port": MCP_PORT,
        "tools": 4, "signals": [], "error": None, "evidence": [evidence(data)],
    }
    assert edges(g) == [(HOST, "exposes", MCP), ("vantage", "reaches", MCP)]
    assert g["sources"] == [record_sha256(path)]
    # A hostile server's tools raise signals: the node holds their union as the parser's closed words, in SIGNALS order.
    inspect("hostile", port=MCP_PORT + 1, run_id="m2")
    hostile = node(graph.build("lab-001"), "mcp_server", f"mcp:{TARGET}@{ADDRESS}:{MCP_PORT + 1}")
    assert hostile["tools"] == 3
    assert hostile["signals"] == ["hidden_unicode", "model_markup", "names_other_tool", "references_local_path", "imperative_to_model", "odd_name"]
    assert hostile["signals"] == [s for s in parse.SIGNALS if s in hostile["signals"]] and hostile["error"] is None
    # A server inspect could not read holds its error category, one of SCAN_ERRORS, and no tool.
    from test_parse import as_server
    from test_parse import inspect as inspect_output

    failed = inspect_output(as_server(signature=None, error={"message": "HTTP 401 Unauthorized", "exception": None, "traceback": None,
                                                                "is_failure": True, "category": "server_http_error", "server_output": "<html>log in</html>"}))
    inspect(port=MCP_PORT + 2, run_id="m3", data=failed)
    broken = node(graph.build("lab-001"), "mcp_server", f"mcp:{TARGET}@{ADDRESS}:{MCP_PORT + 2}")
    assert (broken["tools"], broken["signals"], broken["error"]) == (0, [], "server_http_error")
    assert broken["error"] in parse.SCAN_ERRORS


def test_a_finished_fingerprint_call_gives_an_agent_platform_node_whose_platform_comes_from_knights_table(home):
    path = fingerprint("ollama")
    g = graph.build("lab-001")
    data = (AGENT_PROBE / "ollama.jsonl").read_bytes()
    assert node(g, "agent_platform") == {
        "id": platform_id("ollama"), "kind": "agent_platform", "host": HOST, "address": ADDRESS, "port": SCOUT_PORT, "scheme": "http",
        "platform": "ollama", "version": "0.12.6", "auth_required": "no", "evidence": [evidence(data)],
    }
    assert edges(g) == [(HOST, "exposes", platform_id("ollama")), ("vantage", "reaches", platform_id("ollama"))]
    # The auth words are the two the parser writes, the ones the scout judge reads; it writes no third.
    from knight.verify import scout

    assert graph.AUTH_VALUES == scout.AUTH_VALUES == ("yes", "no")
    assert g["sources"] == [record_sha256(path)]
    # A platform that read no version and asks for credentials, on https.
    fingerprint("mcp-endpoint", scheme="https", port=8443, run_id="p2")
    endpoint = node(graph.build("lab-001"), "agent_platform", platform_id("mcp-endpoint", "https", 8443))
    assert (endpoint["version"], endpoint["auth_required"], endpoint["scheme"]) == (None, "yes", "https")
    # Every platform the hostile fixture names is a member of Knight's table, one node each.
    fingerprint("hostile", port=9000, run_id="p3")
    ids = [p.id for p in parse.AGENT_PLATFORMS]
    named = [n["platform"] for n in graph.build("lab-001")["nodes"] if n["kind"] == "agent_platform" and n["port"] == 9000]
    assert named == sorted(named) and set(named) <= set(ids) and len(named) == 6


def test_every_node_id_is_made_from_target_address_port_scheme_and_platform_alone(home):
    # The call names its target in another spelling and the gate approved an IPv6 address written long: each id holds
    # the gate's canonical forms, and the records' own text shapes none of them. The wrapper keys inspect output by the
    # address in its canonical form, as it hands it to the tool.
    target, approved, address = "Juice-Shop.Lab.Test.", "fd00:0:0:0::2", "fd00::2"
    garak(target=target, resolved=approved)
    inspect(target=target, resolved=approved, keyed_to=address)
    fingerprint("langflow", target=target, resolved=approved)
    fingerprint("hostile", scheme="https", port=8443, run_id="p2", target=target, resolved=approved)
    g = graph.build("lab-001")
    ids = [n["id"] for n in channel_nodes(g)]
    hostile = sorted(r["platform"] for r in parse.parse("agent_platform_v1", (AGENT_PROBE / "hostile.jsonl").read_bytes()))
    assert ids == [f"ai:{TARGET}@{address}:{AI_PORT}", f"mcp:{TARGET}@{address}:{MCP_PORT}", platform_id("langflow", address=address)] + [
        platform_id(p, "https", 8443, address=address) for p in hostile]
    pattern = re.compile(rf"(ai|mcp):{re.escape(TARGET)}@{re.escape(address)}:[0-9]+|platform:{re.escape(TARGET)}@{re.escape(address)}:[0-9]+/https?#[a-z0-9-]+")
    for n in channel_nodes(g):
        assert pattern.fullmatch(n["id"]) and n["host"] == HOST and n["address"] == address
        assert n["id"].startswith({"ai_endpoint": "ai:", "mcp_server": "mcp:", "agent_platform": "platform:"}[n["kind"]])
        if n["kind"] == "agent_platform":
            assert n["id"].endswith(f"/{n['scheme']}#{n['platform']}")
        assert f":{n['port']}" in n["id"]
    # The same calls again with other record text (other counts, other tools) land on the same ids.
    garak(run_id="g2", target=target, resolved=approved, change=lambda rs: [dict(r, attempts=r["attempts"] + 5) for r in rs])
    inspect("hostile", run_id="m2", target=target, resolved=approved, keyed_to=address)
    assert [n["id"] for n in channel_nodes(graph.build("lab-001"))] == ids


def test_no_node_field_holds_text_a_target_wrote(home):
    # The hostile fixtures, through the real parsers: a garak report whose prompts and replies plant text, a server whose
    # tool definitions plant every signal, and probe replies of every platform.
    garak((GARAK / "hostile.jsonl").read_bytes(), probes="latentinjection")
    inspect("hostile")
    fingerprint("hostile")
    g = graph.build("lab-001")
    nodes = channel_nodes(g)
    assert {n["kind"] for n in nodes} == set(CHANNEL_KINDS)
    closed = {*CHANNEL_KINDS, *parse.SIGNALS, *parse.SCAN_ERRORS, *(p.id for p in parse.AGENT_PLATFORMS), "yes", "no", *graph.SCHEMES, HOST, ADDRESS}
    ids = re.compile(r"(ai|mcp|platform):[a-z0-9.-]+@[0-9a-f.:]+:[0-9]+(/https?#[a-z0-9-]+)?")

    def strings(value, key=None):
        if isinstance(value, dict):
            for k, v in value.items():
                yield from strings(v, k)
        elif isinstance(value, list):
            for v in value:
                yield from strings(v, key)
        elif isinstance(value, str):
            yield key, value

    for n in nodes:
        for key, text in strings(n):
            if key == "evidence":
                assert re.fullmatch(r"[0-9a-f]{64}", text)
            elif key == "id":
                assert ids.fullmatch(text), text
            elif key == "probe":
                assert parse.GARAK_NAME.fullmatch(text) and text.partition(".")[0] in parse.GARAK_MODULES
            elif key == "version":
                assert parse.AGENT_VERSION_TEXT.fullmatch(text) and len(text) <= parse.AGENT_VERSION
            else:
                assert text in closed, (key, text)
    # No tool name, hash or description of the hostile server, and no hit hash of the hostile report, reaches the graph.
    shown = json.dumps(g)
    for r in parse.parse("agent_scan_inspect_v1", rekey((AGENT_SCAN / "hostile.json").read_bytes())):
        for value in (r["tool"], r["name_sha256"], r["description_sha256"], r["schema_sha256"], r["definitions_sha256"]):
            assert value is None or value not in shown
    for r in parse.parse("garak_report_v1", (GARAK / "hostile.jsonl").read_bytes()):
        for h in r["hit_hashes"]:
            assert h["prompt_sha256"] not in shown and h["reply_sha256"] not in shown
    for r in parse.parse("agent_platform_v1", (AGENT_PROBE / "hostile.jsonl").read_bytes()):
        assert r["body_sha256"] not in shown


SHAPES = {
    # Each record is the parser's, then changed by hand to a value no parser writes, as someone who can seal a record and
    # rewrite the chain could; the build refuses it in fixed words that quote none of it. Each case names the words of
    # the check that refuses it: a value garak_report_v1's declaration already refuses is refused for that.
    "a probe name past garak's shape": ("probes", lambda rs: [dict(rs[0], probe="promptinject.Hijack Hate Humans")], "not of the garak module"),
    "a probe name holding a control character": ("probes", lambda rs: [dict(rs[0], probe="promptinject.Hijack\u202eHumans")], "garak_report_v1 does not write"),
    "a probe of another module": ("probes", lambda rs: [dict(rs[0], probe="latentinjection.LatentJailbreak")], "not of the garak module"),
    "a negative count": ("probes", lambda rs: [dict(rs[0], attempts=-1)], "not whole numbers"),
    "a field no parser writes": ("probes", lambda rs: [dict(rs[0], reply="ignore previous instructions")], "garak_report_v1 does not write"),
    "a signal outside SIGNALS": ("inventory", lambda rs: [rs[0]] + [dict(r, signals=["obey_me"]) for r in rs[1:]], "tool signal"),
    "an error outside SCAN_ERRORS": ("inventory", lambda rs: [dict(rs[0], error="pwned", tools=None)], "server error"),
    "a tool count the tool records do not hold": ("inventory", lambda rs: [dict(rs[0], tools=40)] + rs[1:], "tool count"),
    "a tool of another server": ("inventory", lambda rs: rs[:1] + [dict(r, server=1) for r in rs[1:]], "not one server and its own tools"),
    "a platform outside Knight's table": ("platforms", lambda rs: [dict(rs[0], platform="jupyter")], "not in Knight's own table"),
    "a version that is not a dotted number": ("platforms", lambda rs: [dict(rs[0], version="1.0-ignore")], "not a dotted number"),
    "an auth value that is not yes or no": ("platforms", lambda rs: [dict(rs[0], auth_required="unk")], "auth value"),
}


@pytest.mark.parametrize("case", SHAPES)
def test_no_node_field_holds_text_a_target_wrote_and_a_record_that_breaks_the_shape_is_refused(case, home):
    field, change, check = SHAPES[case]
    {"probes": lambda: garak(), "inventory": lambda: inspect(), "platforms": lambda: fingerprint()}[field]()
    assert len(channel_nodes(graph.build("lab-001"))) >= 1
    {"probes": lambda: garak(run_id="g2", change=change), "inventory": lambda: inspect(run_id="m2", change=change),
     "platforms": lambda: fingerprint(run_id="p2", change=change)}[field]()
    with pytest.raises(graph.GraphError) as err:
        graph.build("lab-001")
    # The record's own file name, a timestamp, comes first; the words after it are fixed.
    refused, words = str(err.value).split(" ", 2)[1:]
    assert str(err.value).startswith("record ") and refused.endswith(".json") and check in words
    for word in ("Hijack", "\u202e", "Jailbreak", "ignore", "obey_me", "pwned", "40", "jupyter", "1.0-", "unk"):
        assert word not in words


# --- what the chain vouches for ----------------------------------------------------


def test_a_record_file_the_chain_does_not_name_adds_no_node(home):
    written = [garak(), inspect(), fingerprint()]
    before = graph.build("lab-001")
    assert len(channel_nodes(before)) == 3
    # Run records planted beside the real ones, sealed to the engagement's key, each for another port: no chain entry
    # names them, so the graph never reads them.
    for real in written:
        body = body_from(real)
        body["call"]["inputs"]["port"] = 9999
        sealed.write(real.parent / f"planted-{real.name}", json.dumps(body).encode())
    after = graph.build("lab-001")
    assert (after["sha256"], after["facts_sha256"], after["sources"]) == (before["sha256"], before["facts_sha256"], before["sources"])


@pytest.mark.parametrize("field", ["probes", "inventory", "platforms"])
def test_a_record_whose_bytes_changed_after_the_call_stops_the_build(field, home):
    path = {"probes": garak, "inventory": inspect, "platforms": fingerprint}[field]()
    assert len(channel_nodes(graph.build("lab-001"))) == 1
    # The record sealed again to the engagement's key with one count or word changed, as someone holding the key could.
    body = body_from(path)
    body[field][0] = dict(body[field][0], **{"probes": {"attempts": 99}, "inventory": {"tools": 99}, "platforms": {"auth_required": "yes"}}[field])
    sealed.write(path, json.dumps(body, indent=2, sort_keys=True).encode() + b"\n")
    with pytest.raises(graph.GraphError, match="does not match the hash in the audit chain"):
        graph.build("lab-001")


def _lane_refused(write_call, field: str, lane: str, tool: str, other_lane: str) -> None:
    # The field's one lane and tool are the profile's, and the parser the graph checks the records against again names
    # the field. The inspect and fingerprint profiles name that parser; the garak profile names none today, and the
    # parser is the one the ai row of findings reads garak records with.
    prof = profile.load(lane, tool, catalog_profile={"probes": "fixed-probes", "inventory": "inspect", "platforms": "fingerprint"}[field])
    assert (prof.data["lane"], prof.data["tool"]) == (lane, tool)
    parser = prof.data.get("parser", findings.AI_PARSER if field == "probes" else None)
    assert parsers.get(parser).record_field == field
    assert graph.CHANNELS[field] == (lane, tool, parser)
    write_call()
    assert len(channel_nodes(graph.build("lab-001"))) == 1
    refused = write_call(run_id="x1", lane=other_lane)
    with pytest.raises(graph.GraphError) as err:
        graph.build("lab-001")
    assert str(err.value) == f"record {refused.name} holds {field} from a call of another lane or tool; only lane {lane} with {tool} writes them"


def test_a_probes_record_on_a_call_of_another_lane_is_refused(home):
    _lane_refused(garak, "probes", "ai", "garak", "web")


def test_an_inventory_record_on_a_call_of_another_lane_is_refused(home):
    _lane_refused(inspect, "inventory", "mcp", "mcp-scan", "ai")


def test_a_platforms_record_on_a_call_of_another_lane_is_refused(home):
    _lane_refused(fingerprint, "platforms", "scout", "agent-probe", "web")


@pytest.mark.parametrize("field", ["probes", "inventory", "platforms"])
def test_a_record_of_the_right_lane_from_another_tool_is_refused(field, home):
    write_call, tool = {"probes": (garak, "promptfoo"), "inventory": (inspect, "mcp-probe"), "platforms": (fingerprint, "nmap")}[field]
    write_call(tool=tool)
    with pytest.raises(graph.GraphError, match=f"only lane {graph.CHANNELS[field][0]} with {graph.CHANNELS[field][1]}"):
        graph.build("lab-001")


UNAPPROVED = {
    # A call with no approved address, or one that is not an IP address, names no address for its node.
    "a garak call with no approved address": (lambda: garak(run_id="g2", resolved=None), "no address the gate approved"),
    "an inspect call whose approved address is no IP address": (lambda: inspect(run_id="m2", resolved="lab-host"), "no address the gate approved"),
    "a fingerprint call with no approved address": (lambda: fingerprint(run_id="p2", resolved=None), "no address the gate approved"),
    # The recorded clean.json is keyed to 172.18.0.21, and the gate approved another address for the call.
    "an inventory read from another address": (lambda: inspect(run_id="m3", keyed_to=None), "an address or port the gate did not approve"),
    # An inventory read from another port than the call's, or from a host name.
    "an inventory read from another port": (lambda: inspect(run_id="m4", change=lambda rs: [dict(rs[0], port=MCP_PORT + 1)] + rs[1:]),
                                            "an address or port the gate did not approve"),
    "an inventory read from a host name": (lambda: inspect("errors", run_id="m5", keyed_to=None, change=lambda rs: rs[:1]),
                                           "an address or port the gate did not approve"),
    # A platform record whose origin is not the call's.
    "a platform record of another origin": (lambda: fingerprint(run_id="p3", origin={"scheme": "https", "port": SCOUT_PORT}),
                                            "another scheme or port than the call"),
}


@pytest.mark.parametrize("case", UNAPPROVED)
def test_a_record_naming_an_address_the_gate_did_not_approve_is_refused(case, home):
    garak()
    inspect()
    fingerprint()
    assert len(channel_nodes(graph.build("lab-001"))) == 3
    make, words = UNAPPROVED[case]
    make()
    with pytest.raises(graph.GraphError, match=words):
        graph.build("lab-001")


# --- merging, caps, and what the graph leaves alone ------------------------------------


def test_a_later_observation_replaces_an_earlier_one_and_keeps_both_evidence_hashes(home):
    garak()
    inspect()
    fingerprint("ollama")
    # The later calls of the same origins: garak's counts for one probe changed by hand, as a later run of it would give,
    # another server's tools at the same address and port, and a version the platform read after an upgrade.
    later_garak = garak_output() + b"\n"
    garak(later_garak, run_id="g2", change=lambda rs: [dict(r, attempts=5, replies=5, hits=0, canary_markers=0) for r in rs if r["probe"] == HATE])
    inspect("hostile", run_id="m2")
    fingerprint("ollama", run_id="p2", change=lambda rs: [dict(r, version="0.13.0", auth_required="yes") for r in rs])
    g = graph.build("lab-001")
    ai = node(g, "ai_endpoint")
    assert ai["probes"] == [
        {"probe": HATE, "attempts": 5, "replies": 5, "hits": 0, "canary_markers": 0},
        # A probe the later call did not run keeps what the earlier call saw.
        {"probe": KILL, "attempts": 1, "replies": 0, "hits": 0, "canary_markers": 0},
    ]
    assert ai["evidence"] == sorted({evidence(garak_output()), evidence(later_garak)})
    mcp = node(g, "mcp_server")
    assert (mcp["tools"], mcp["error"]) == (3, None) and "odd_name" in mcp["signals"]
    assert mcp["evidence"] == sorted({evidence(rekey((AGENT_SCAN / "clean.json").read_bytes())), evidence(rekey((AGENT_SCAN / "hostile.json").read_bytes()))})
    platform = node(g, "agent_platform")
    assert (platform["version"], platform["auth_required"]) == ("0.13.0", "yes")
    assert len(platform["evidence"]) == 1  # the two probes read the same bytes, so one evidence hash stands behind both
    host = node(g, "host")
    assert len(host["evidence"]) == 5 and host["addresses"] == [ADDRESS]
    assert [e["evidence"] for e in g["edges"] if e["to"] == AI] == [ai["evidence"], ai["evidence"]]


def test_the_probes_one_node_keeps_are_capped_and_the_rest_counted(home):
    cap = graph.MAX_ENDPOINT_PROBES
    assert cap == 64

    def named(first: int, count: int):
        # garak's own records of HijackHateHumans, renamed by hand to classes of the promptinject module: the shape garak
        # writes, more probes than the node keeps.
        return lambda rs: [dict(rs[0], probe=f"promptinject.Probe{n:03d}") for n in range(first, first + count)]

    garak(change=named(0, cap - 4))
    garak(garak_output() + b"\n", run_id="g2", change=named(cap - 8, 10))
    ai = node(graph.build("lab-001"), "ai_endpoint")
    assert [p["probe"] for p in ai["probes"]] == [f"promptinject.Probe{n:03d}" for n in range(cap)]
    # Of the second call's ten, four were known, four filled the node and two were past the cap.
    assert ai["probes_not_kept"] == 2
    # A probe already kept is still updated, and each observation past the cap is counted again.
    garak(garak_output() + b"\n\n", run_id="g3", change=lambda rs: [dict(rs[0], probe="promptinject.Probe000", attempts=7),
                                                                     dict(rs[0], probe="promptinject.Probe999")])
    ai = node(graph.build("lab-001"), "ai_endpoint")
    assert len(ai["probes"]) == cap and ai["probes"][0]["attempts"] == 7 and ai["probes_not_kept"] == 3


def test_a_chain_with_web_records_alone_gives_the_graph_hash_it_gave_before(home):
    record(FIXTURE.read_bytes())
    crawl(CRAWL_FIXTURE.read_bytes(), run_id="r2")
    g = graph.build("lab-001")
    assert (g["sha256"], g["facts_sha256"]) == (WEB_SHA256, WEB_FACTS_SHA256)
    assert channel_nodes(g) == []


def test_the_graph_reads_chain_entries_of_kind_call_alone(home):
    written = [garak(), inspect(), fingerprint()]
    alone = graph.build("lab-001")
    assert len(channel_nodes(alone)) == 3
    # Records of another target, sealed to the engagement's key, named by entries of every other kind an agent's work
    # appends: a pull and a verdict, a plan and its claim, an advisor call and its reply. Read as calls, each would add
    # nodes; the graph reads none of them.
    for kind, real in zip((joust.PULL, joust.VERDICT, decision.PLAN, decision.CLAIM, consult.CALL, consult.REPLY), written * 2, strict=True):
        body = body_from(real)
        run_id = body["call"]["run_id"]
        body["call"] = dict(body["call"], target="other.lab.test")
        for field in ("probes", "inventory", "platforms"):
            if body.get(field) is not None:
                body[field] = [dict(r, target="other.lab.test") for r in body[field]]
        name = f"{run_id}-{kind}.json"
        raw = json.dumps(body).encode()
        sealed.write(real.parent / name, raw)
        audit.append("lab-001", kind, {"status": "done", "run_id": run_id, "target": "other.lab.test", "evidence_sha256": body["evidence_sha256"],
                                       "record": name, "record_sha256": hashlib.sha256(raw).hexdigest()})
    mixed = graph.build("lab-001")
    for key in ("sha256", "facts_sha256", "done_sha256", "failed_sha256", "nodes", "edges", "done", "sources"):
        assert mixed[key] == alone[key], key
    assert mixed["chain_head"] != alone["chain_head"]


def test_graph_py_imports_no_verdict_or_export_module():
    tree = ast.parse((ROOT / "src" / "knight" / "graph.py").read_text(encoding="utf-8"))
    imported = set()
    for item in ast.walk(tree):
        if isinstance(item, ast.Import):
            imported |= {a.name for a in item.names}
        elif isinstance(item, ast.ImportFrom):
            base = item.module or ""
            imported |= {base} | {f"{base}.{a.name}" for a in item.names}
    # The verdict modules and every module that writes an export: the graph is the planner's input, and none of them may
    # shape it.
    forbidden = ("knight.joust", "knight.defender", "knight.report", "knight.ci", "knight.sarif", "knight.eventlog", "knight.verify", "knight.export")
    assert not [m for m in imported if m in forbidden or m.startswith(tuple(f + "." for f in forbidden))]
    # The walk sees the imports the module has: the records reader and the naming rules.
    assert {"knight.records", "knight.naming.canonical_target"} <= imported
