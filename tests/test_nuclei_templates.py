"""Knight's own nuclei template set: one GET-only template per platform of the agent probe's
table, each request tied to one row of src/knight/parse.py AGENT_PLATFORMS that names its platform or reads its
version. These tests read the files and nothing
else: nuclei is never run here. The set ran once in the nuclei image(docs/engineering/known-gaps.md)."""

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from knight import parse

ROOT = Path(__file__).resolve().parents[1]
# The image bakes one template set per nuclei profile from nuclei/templates/<set>/, and
# Knight's own set joins the detect profile's, so it moved to containers/nuclei/templates/detect/knight/ unchanged.
TEMPLATES = ROOT / "containers/nuclei" / "templates" / "detect" / "knight"

# The allow-list: every key a template may hold, at each level. Anything else is refused, the protocol keys of every
# other nuclei protocol, flows and variables among them.
TOP = ("id", "info", "http")
INFO = ("name", "author", "severity", "tags")
REQUEST = ("method", "path", "redirects", "matchers-condition", "matchers", "extractors")
MATCHER = ("type", "name", "part", "words", "regex", "status")
EXTRACTOR = ("type", "name", "part", "json")
MATCHER_TYPES = ("status", "word", "regex")
EXTRACTOR_TYPES = ("json",)
# The rows of the table a template sends: those that name a platform and those that read its version. Its supports and
# token rows only count toward the probe's paths_marked and token_marker, and nuclei prints every match under its
# template's id, so a template that sent one would name its platform from a reply of that shape, a bare
# {"status": "ok"} or pong among them (its
# own product's signature or nothing). The probe sends every row.
REPORTING = ("decides", "version")
# The keys the plan names as never allowed, looked for at any depth as well as kept out by the allow-list.
FORBIDDEN = ("payloads", "raw", "fuzzing", "fuzz", "workflows", "attack", "code", "javascript", "headless", "network",
             "tcp", "dns", "file", "ssl", "websocket", "whois", "flow", "variables", "body", "headers", "unsafe",
             "pipeline", "race", "host-redirects", "max-redirects", "self-contained", "cookie-reuse", "req-condition")
BASE = "{{RootURL}}"
# A JSON key or value a key marker names, put in a regex as it is, so it holds no regex syntax.
PLAIN = re.compile(r"[A-Za-z0-9_ ]+")
VERSION_PATH = re.compile(r"(?:\.[A-Za-z_][A-Za-z0-9_]*){1,2}")


def _templates() -> dict[str, dict[str, Any]]:
    return {p.stem: yaml.safe_load(p.read_text(encoding="utf-8")) for p in sorted(TEMPLATES.glob("*.yaml"))}


def _keys(node: Any) -> list[str]:
    """Every mapping key in `node`, at any depth."""
    if isinstance(node, dict):
        return [str(k) for k in node] + [k for v in node.values() for k in _keys(v)]
    if isinstance(node, list):
        return [k for v in node for k in _keys(v)]
    return []


def template_problems(doc: Any) -> list[str]:
    """Why `doc` is not a template of Knight's set: a key outside the allow-list at its level, a method other than GET,
    redirects not set off, a path other than one root URL path, a matcher or extractor of another type or part, or a
    status outside 2xx."""
    if not isinstance(doc, dict):
        return ["the template is not a mapping"]
    found = [f"top-level key {k!r} is not in the allow-list" for k in doc if k not in TOP]
    found += [f"top-level key {k!r} is missing" for k in TOP if k not in doc]
    found += [f"key {k!r} is never allowed" for k in _keys(doc) if k in FORBIDDEN]
    info = doc.get("info")
    if not isinstance(info, dict) or info.get("severity") != "info":
        found.append("info is not a mapping with severity info")
    else:
        found += [f"info key {k!r} is not in the allow-list" for k in info if k not in INFO]
    requests = doc.get("http")
    if not isinstance(requests, list) or not requests:
        return found + ["http is not a list of requests"]
    for n, req in enumerate(requests):
        at = f"http[{n}]"
        if not isinstance(req, dict):
            found.append(f"{at} is not a mapping")
            continue
        found += [f"{at} key {k!r} is not in the allow-list" for k in req if k not in REQUEST]
        if req.get("method") != "GET":
            found.append(f"{at} method is {req.get('method')!r}, not GET")
        if req.get("redirects") is not False:
            found.append(f"{at} redirects is not false")
        paths = req.get("path")
        if not (isinstance(paths, list) and len(paths) == 1 and isinstance(paths[0], str)
                and paths[0].startswith(BASE + "/") and "{{" not in paths[0][len(BASE):]):
            found.append(f"{at} path is not one {BASE} path")
        # nuclei's own default is or, so a request with matchers says and itself.
        if req.get("matchers-condition") != "and" and ("matchers-condition" in req or req.get("matchers")):
            found.append(f"{at} matchers-condition is not and")
        for m in req.get("matchers") or []:
            if not isinstance(m, dict):
                found.append(f"{at} matcher is not a mapping")
                continue
            found += [f"{at} matcher key {k!r} is not in the allow-list" for k in m if k not in MATCHER]
            if m.get("type") not in MATCHER_TYPES:
                found.append(f"{at} matcher type {m.get('type')!r} is not one of {MATCHER_TYPES}")
            if m.get("type") in ("word", "regex") and m.get("part") != "body":
                found.append(f"{at} matcher part is not body")
            if m.get("type") == "status" and not all(type(s) is int and 200 <= s <= 299 for s in m.get("status") or [None]):
                found.append(f"{at} status matcher is not 2xx")
        for e in req.get("extractors") or []:
            if not isinstance(e, dict):
                found.append(f"{at} extractor is not a mapping")
                continue
            found += [f"{at} extractor key {k!r} is not in the allow-list" for k in e if k not in EXTRACTOR]
            if e.get("type") not in EXTRACTOR_TYPES or e.get("part") != "body":
                found.append(f"{at} extractor is not a json extractor of the body")
            found += _extractor_problems(at, req, e)
    return found


def _version_regex(json_path: str) -> str:
    """The regex a request that reads `json_path` matches: the path's last key holding a string of one character or more.
    It finds that key anywhere in the body, not at the path the extractor reads, since a regex cannot follow JSON whose
    keys come in any order and nest: a reply of its own product that held the key non-empty elsewhere and nothing at the
    path would report an empty version (docs/engineering/known-gaps.md)."""
    return f'"{json_path.rsplit(".", 1)[-1]}"\\s*:\\s*"[^"]+"'


def _extractor_problems(at: str, req: dict[str, Any], extractor: dict[str, Any]) -> list[str]:
    """The safe side: nuclei reports a request whose extractor reads any value, an absent key read as
    an empty string, so a request that extracts reports only where, under matchers-condition and, it also matches a 2xx
    status, a body signature of its own product, and the key it reads holding a non-empty string. 3.7's probe saw
    Knight's own flowise and ollama templates name a real Grafana from its 401 JSON otherwise."""
    matchers = [m for m in req.get("matchers") or [] if isinstance(m, dict)]
    if not matchers:
        return [f"{at} extracts with no matcher, so it reports any reply its extractor can read"]
    found = []
    if not any(m.get("type") == "status" for m in matchers):
        found.append(f"{at} extracts with no status matcher")
    paths = extractor.get("json") if isinstance(extractor.get("json"), list) else []
    wanted = {_version_regex(p) for p in paths if isinstance(p, str)}
    regexes = {r for m in matchers if m.get("type") == "regex" for r in m.get("regex") or []}
    if not wanted or not wanted <= regexes:
        found.append(f"{at} extracts without matching the key it reads as a non-empty string")
    signature = [m for m in matchers if m.get("type") == "word" or (m.get("type") == "regex" and set(m.get("regex") or []) - wanted)]
    if not signature:
        found.append(f"{at} extracts without matching its own product's signature in the body")
    return found


def test_every_template_is_http_get_only_with_redirects_off_and_no_payload_raw_fuzz_or_workflow_key():
    docs = _templates()
    assert docs, "no templates"
    for name, doc in docs.items():
        assert set(doc) == set(TOP), name
        assert not set(_keys(doc)) & set(FORBIDDEN), name
        for req in doc["http"]:
            assert req["method"] == "GET" and req["redirects"] is False, name
        assert template_problems(doc) == [], name
    # Only YAML templates are in the folder, and nothing nests below it.
    assert sorted(p.name for p in TEMPLATES.iterdir()) == sorted(f"{name}.yaml" for name in docs)


def _stand_in() -> dict[str, Any]:
    return copy.deepcopy(_templates()["n8n"])


def _post(doc):
    doc["http"][0]["method"] = "POST"


def _raw(doc):
    doc["http"][0]["raw"] = ["GET / HTTP/1.1\r\nHost: {{Hostname}}\r\n\r\n"]


def _payload(doc):
    doc["http"][0]["payloads"] = {"word": ["admin"]}


def _code(doc):
    doc["code"] = [{"engine": ["sh"], "source": "id"}]


def _redirects(doc):
    doc["http"][0]["redirects"] = True


def _no_redirects_key(doc):
    del doc["http"][0]["redirects"]


def _headers(doc):
    doc["http"][0]["headers"] = {"Authorization": "Bearer x"}


def _body(doc):
    doc["http"][0]["body"] = "x"


def _dns(doc):
    doc["dns"] = [{"name": "{{FQDN}}", "type": "A"}]


def _flow(doc):
    doc["flow"] = "http(1)"


def _dsl_matcher(doc):
    doc["http"][0]["matchers"].append({"type": "dsl", "dsl": ["true"]})


def _fuzzing(doc):
    doc["http"][0]["fuzzing"] = [{"part": "query", "type": "postfix"}]


def _workflow(doc):
    doc["workflows"] = [{"template": "x.yaml"}]


def _second_path(doc):
    doc["http"][0]["path"].append(BASE + "/healthz")


def _or_condition(doc):
    doc["http"][0]["matchers-condition"] = "or"


def _condition_absent(doc):
    # nuclei's default is or: failed before, since an absent key read as and.
    del doc["http"][0]["matchers-condition"]


def _info_reference(doc):
    doc["info"]["reference"] = ["https://example.invalid/"]


def _version_request(doc) -> dict[str, Any]:
    (req,) = [r for r in doc["http"] if r.get("extractors")]
    return req


def _extractor_alone(doc):
    # The shape 3.7's probe caught: a version request with no matcher, which named a real Grafana n8n's.
    req = _version_request(doc)
    req.pop("matchers", None)
    req.pop("matchers-condition", None)


def _version_unchecked(doc):
    req = _version_request(doc)
    req["matchers"] = [m for m in req.get("matchers", []) if not (m["type"] == "regex" and m["name"] == "version")]


def _no_signature(doc):
    req = _version_request(doc)
    req["matchers"] = [m for m in req.get("matchers", []) if m["type"] != "word"]


STAND_INS = {f.__name__.lstrip("_"): f for f in (
    _post, _raw, _payload, _code, _redirects, _no_redirects_key, _headers, _body, _dns, _flow, _dsl_matcher, _fuzzing,
    _workflow, _second_path, _or_condition, _condition_absent, _info_reference, _extractor_alone, _version_unchecked,
    _no_signature)}


def test_every_template_key_is_in_the_allow_list():
    for name, doc in _templates().items():
        assert set(_keys(doc)) <= set(TOP + INFO + REQUEST + MATCHER + EXTRACTOR), name
        assert template_problems(doc) == [], name
    assert template_problems(_stand_in()) == []


@pytest.mark.parametrize("what", sorted(STAND_INS))
def test_a_stand_in_template_with_another_method_protocol_or_key_is_refused(what):
    # The four the plan names first (a POST, a raw block, a payload and a code key), then each other way out.
    doc = _stand_in()
    STAND_INS[what](doc)
    assert template_problems(doc), what


def _marker_matcher(role: str, marker: parse.AgentMarker) -> dict[str, Any]:
    """The matcher a table marker becomes: a substring is a word of the body, and a top-level JSON key, with its exact
    string value when the row gives one, a regex of the body."""
    if marker.kind == "substring":
        return {"type": "word", "name": role, "part": "body", "words": [marker.text]}
    assert marker.kind == "key" and PLAIN.fullmatch(marker.text), marker
    rx = f'"{marker.text}"\\s*:'
    if marker.value is not None:
        assert PLAIN.fullmatch(marker.value), marker
        rx += f'\\s*"{marker.value}"'
    return {"type": "regex", "name": role, "part": "body", "regex": [rx]}


# The word of its own product a platform's version row's reply must hold for the row to report (the
# safe side): each is a word of the platform's own deciding marker, and a reply without it, such as a bare
# {"version": ...}, makes the row report nothing.
PRODUCT_WORDS = {"n8n": "n8n", "flowise": "Flowise", "ollama": "Ollama"}


def _row_request(platform: parse.AgentPlatform, row: parse.AgentPath) -> dict[str, Any]:
    """The one request a row of the table becomes. A row with markers matches a 200 holding every one of them; a
    version row matches a 200 holding its product's own word (PRODUCT_WORDS). A row that reads a version also matches
    that key holding a non-empty string, so it reports nothing where the key is absent or empty."""
    req: dict[str, Any] = {"method": "GET", "path": [BASE + row.path], "redirects": False, "matchers-condition": "and"}
    if row.markers:
        assert row.role == "decides", row
        req["matchers"] = [{"type": "status", "name": row.role, "status": [200]}]
        req["matchers"] += [_marker_matcher(row.role, m) for m in row.markers]
    else:
        assert row.role == "version" and row.version_key, row
        req["matchers"] = [{"type": "status", "name": "version", "status": [200]},
                           {"type": "word", "name": "version", "part": "body", "words": [PRODUCT_WORDS[platform.id]]}]
    if row.version_key:
        assert len(row.version_key) <= 2 and all(PLAIN.fullmatch(k) and " " not in k for k in row.version_key), row
        path = "".join("." + k for k in row.version_key)
        req["matchers"].append({"type": "regex", "name": "version", "part": "body", "regex": [_version_regex(path)]})
        req["extractors"] = [{"type": "json", "name": "version", "part": "body", "json": [path]}]
    return req


def test_each_product_word_is_a_word_of_its_platforms_own_deciding_marker():
    platforms = {p.id: p for p in parse.AGENT_PLATFORMS}
    versioned = {p.id for p in parse.AGENT_PLATFORMS for row in p.paths if row.role == "version"}
    assert set(PRODUCT_WORDS) == versioned == {"n8n", "flowise", "ollama"}
    for platform_id, word in PRODUCT_WORDS.items():
        deciding = [m.text for row in platforms[platform_id].paths if row.role == "decides" for m in row.markers]
        assert any(word in text for text in deciding), platform_id


# The negative cases: Grafana 8.2.6's and 8.2.7's replies at each path of the agent probe's list, every
# path the set requests among them, recorded from the infra lab's two Grafanas as the infra profile runs them
# (tests/fixtures/nuclei/README.md). 3.7's probe saw the detect set name each of them Flowise and Ollama before the
# version rows matched anything.
GRAFANA_REPLIES = ROOT / "tests" / "fixtures" / "nuclei" / "grafana-replies.json"


def _reports(req: dict[str, Any], reply: dict[str, Any]) -> bool:
    """Whether nuclei reports `req` on a reply of {status, body}, for the matcher and extractor kinds Knight's templates
    hold: with matchers, every one under matchers-condition and and any one otherwise (nuclei's default), a status by
    its list, a word by any of its words in the body, a regex by any of its patterns; with none, any JSON object body,
    since its extractor then reads a value or an absent key as an empty string and nuclei reports either (3.7's probe:
    extracted-results [''] on Grafana)."""
    status, body = reply["status"], reply["body"]

    def matched(m: dict[str, Any]) -> bool:
        if m["type"] == "status":
            return status in m["status"]
        if m["type"] == "word":
            return any(w in body for w in m["words"])
        assert m["type"] == "regex", m
        return any(re.search(r, body) for r in m["regex"])

    if req.get("matchers"):
        combine = all if req.get("matchers-condition") == "and" else any
        return combine(matched(m) for m in req["matchers"])
    if not req.get("extractors"):
        return False
    try:
        return isinstance(json.loads(body), dict)
    except ValueError:
        return False


def _extracted(req: dict[str, Any], body: str) -> str:
    """What a request's json extractor reads from a body: the string at its path, or "" where nuclei finds none."""
    ((path,),) = [e["json"] for e in req["extractors"]]
    node: Any = json.loads(body)
    for key in path.lstrip(".").split("."):
        node = node.get(key) if isinstance(node, dict) else None
    return node if isinstance(node, str) else ""


def test_no_knight_template_reports_on_grafana_8_2_6_or_8_2_7():
    replies = json.loads(GRAFANA_REPLIES.read_text(encoding="utf-8"))
    assert sorted(replies) == ["8.2.6", "8.2.7"]
    for version, by_path in replies.items():
        assert sorted(by_path) == sorted(parse.AGENT_PATHS), version
        for name, doc in _templates().items():
            reported = [req["path"][0][len(BASE):] for req in doc["http"] if _reports(req, by_path[req["path"][0][len(BASE):]])]
            assert reported == [], (version, name, reported)
    # The control: a version row reports a reply of its own product that names its version, and reads that version, so
    # the case above is no template that can report nothing at all.
    ollama = _version_request(_templates()["ollama"])
    assert _reports(ollama, {"status": 200, "body": '{"version": "0.5.7", "server": "Ollama"}'})
    assert _extracted(ollama, '{"version": "0.5.7", "server": "Ollama"}') == "0.5.7"
    assert not _reports(ollama, {"status": 200, "body": '{"version": "0.5.7"}'})
    assert not _reports(ollama, {"status": 200, "body": '{"version": "", "server": "Ollama"}'})
    # The limit docs/engineering/known-gaps.md names: the regex finds the key anywhere, so a reply of the
    # product's own that holds it elsewhere reports with nothing read at the path the extractor reads.
    n8n = _version_request(_templates()["n8n"])
    elsewhere = '{"versionCli": "1.70.0", "data": {}, "name": "n8n"}'
    assert _reports(n8n, {"status": 200, "body": elsewhere}) and _extracted(n8n, elsewhere) == ""
    # And the shape 3.7's probe caught, on the recorded reply itself: flowise's version request with no matcher reports
    # Grafana's 401 JSON at /api/v1/version with an empty version, as nuclei did.
    probe_shape = copy.deepcopy(_templates()["flowise"])
    _extractor_alone(probe_shape)
    caught = replies["8.2.6"]["/api/v1/version"]
    assert caught["status"] == 401 and _reports(_version_request(probe_shape), caught)
    assert _extracted(_version_request(probe_shape), caught["body"]) == ""


# Replies of the shapes the table's supports rows read, which a service other than the platform may send: a bare
# {"status": "ok"}, pong, a health check's three keys and the MCP-UI proxy's page.
SUPPORTS_REPLIES = {
    "/healthz": {"status": 200, "body": '{"status": "ok"}'},
    "/api/v1/ping": {"status": 200, "body": "pong"},
    "/health_check": {"status": 200, "body": '{"status": "ok", "chat": "ok", "db": "ok"}'},
    "/sandbox": {"status": 200, "body": "<html><head><title>MCP-UI Proxy</title></head></html>"},
}


def test_no_knight_template_reports_on_a_reply_of_a_supports_rows_shape():
    # Failed before: n8n's and MCP Inspector's /healthz rows, flowise's ping row, langflow's health check row and MCP
    # Inspector's sandbox row each named its platform from such a reply, since nuclei prints a match under the template's
    # id whatever row it came from.
    assert set(SUPPORTS_REPLIES) == {row.path for p in parse.AGENT_PLATFORMS for row in p.paths if row.role == "supports"}
    for name, doc in _templates().items():
        sent = [(req["path"][0][len(BASE):], req) for req in doc["http"]]
        reported = [path for path, req in sent if path in SUPPORTS_REPLIES and _reports(req, SUPPORTS_REPLIES[path])]
        assert reported == [], (name, reported)


def test_every_template_path_and_marker_equals_one_row_of_the_table_and_every_table_row_has_a_template():
    docs = _templates()
    # One template per platform, named for it, and no template for anything else.
    assert sorted(docs) == sorted(p.id for p in parse.AGENT_PLATFORMS)
    assert len(docs) == len(parse.AGENT_PLATFORMS) == 6
    rows = 0
    for platform in parse.AGENT_PLATFORMS:
        doc = docs[platform.id]
        assert doc["id"] == f"knight-agent-{platform.id}"
        # Each request equals exactly one row of its platform that names it or reads its version (REPORTING), in the
        # table's order, and each such row has its request; no supports or token row has one.
        want = [_row_request(platform, row) for row in platform.paths if row.role in REPORTING]
        assert doc["http"] == want, platform.id
        for req in doc["http"]:
            assert sum(1 for w in want if w == req) == 1, (platform.id, req)
            assert req["path"][0][len(BASE):] in parse.AGENT_PATHS
        rows += len(want)
    # Twelve of the table's eighteen rows: five supports rows and one token row stay the probe's alone.
    assert rows == sum(len(doc["http"]) for doc in docs.values()) == 12
    assert sum(len(p.paths) for p in parse.AGENT_PLATFORMS) == 18
    # Every path a reporting row names is sent by some template, and no template sends any other.
    sent = {req["path"][0][len(BASE):] for doc in docs.values() for req in doc["http"]}
    assert sent == {row.path for p in parse.AGENT_PLATFORMS for row in p.paths if row.role in REPORTING}
    assert sent < set(parse.AGENT_PATHS)


# What would name a host, an address or an out-of-band server in a template: a URL, an IPv4 or IPv6 address, a dotted
# host name, a nuclei variable other than the root URL, or the out-of-band (interactsh) names.
HOSTLIKE = (
    re.compile(r"://"),
    re.compile(r"@"),
    re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"),
    re.compile(r"(?i)\b[0-9a-f]{0,4}:[0-9a-f]{0,4}:[0-9a-f:]*\b"),
    re.compile(r"(?i)\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b"),
    re.compile(r"(?i)interact|oast|\bdnslog\b|burpcollaborator"),
    re.compile(r"\{\{(?!RootURL\}\})"),
)


def _strings(node: Any) -> list[str]:
    if isinstance(node, dict):
        return [s for k, v in node.items() for s in [str(k), *_strings(v)]]
    if isinstance(node, list):
        return [s for v in node for s in _strings(v)]
    return [node] if isinstance(node, str) else []


def host_problems(doc: dict[str, Any]) -> list[str]:
    """Each string of `doc` that names a host, an address or an out-of-band server. A matcher's words and regex and an
    extractor's key path are read for variables and out-of-band names only: the table holds them as they are (the n8n
    title has a dotted name in it), and the tie test holds each to its row."""
    tied = {s for req in doc.get("http") or [] for part in ("matchers", "extractors")
            for item in req.get(part) or [] for key in ("words", "regex", "json") for s in item.get(key) or []}
    found = []
    for s in _strings(doc):
        checks = HOSTLIKE[-2:] if s in tied else HOSTLIKE
        if s.startswith(BASE):
            s = s[len(BASE):]
        found += [f"{s!r} matches {check.pattern}" for check in checks if check.search(s)]
    return found


def test_no_template_names_a_host_an_address_or_an_out_of_band_server():
    docs = _templates()
    assert len(docs) == len(parse.AGENT_PLATFORMS), "the set is not one template per platform"
    for name, doc in docs.items():
        assert host_problems(doc) == [], name
        text = (TEMPLATES / f"{name}.yaml").read_text(encoding="utf-8")
        assert set(re.findall(r"\{\{([^}]*)\}\}", text)) == {"RootURL"}, name
        assert not re.search(r"(?i)interactsh|oast", text), name


@pytest.mark.parametrize("where, value", [
    ("path", "https://example.invalid/"),
    ("path", "{{RootURL}}/@example.invalid/"),
    ("path", "{{Hostname}}/"),
    ("path", "{{RootURL}}/10.0.0.1"),
    ("name", "fingerprint of example.invalid"),
    ("name", "fingerprint of [fd00::1]"),
    ("word", "{{interactsh-url}}"),
    ("word", "x.oast.fun"),
])
def test_a_stand_in_template_naming_a_host_an_address_or_an_out_of_band_server_is_refused(where, value):
    doc = _stand_in()
    if where == "path":
        doc["http"][0]["path"] = [value]
    elif where == "name":
        doc["info"]["name"] = value
    else:
        doc["http"][0]["matchers"][1]["words"] = [value]
    assert host_problems(doc), (where, value)
