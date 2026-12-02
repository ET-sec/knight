"""The attack graph: what Knight knows about an engagement, built only from parsed tool output.

The engagement's audit chain is the index. The chain is read once and
verified, and every finished call in it names its run record and that
record's SHA-256. The graph reads exactly the records the chain vouches for:
a record the chain does not name is never read, and a record whose bytes no
longer match its hash, whose shape is wrong, or whose evidence file no longer
matches its hash stops the build. Editing or planting a run record alone
therefore cannot add, change or hide a fact. Someone who can also rewrite or
truncate the chain can, until the chain head is anchored outside the machine
(docs/threat-model.md 4.7, Gap).

Node IDs are made only from the call's target as the gate approved it, in the
gate's canonical form (ASCII only), a canonical IP address (no IPv6 zone), the
port number and a protocol from a fixed set, never from free text a target
supplied, so no target can shape an ID. The advisor's view (advisor.py) names
hosts and services only as `target#N` and `service#N` references, mapped back
to targets by code the model never sees. Product, version and other
tool-reported strings are attributes: already cleaned and capped by the
parser, never parsed again here.

Facts merge in chain order, so a later observation of the same service on the
same address replaces the earlier one, and every host, service and edge keeps
the evidence hash of every observation behind it. Two hashes come out:
`sha256` covers the facts and their evidence hashes, and is what the
selector records as one of its inputs; `facts_sha256` leaves the evidence
hashes out, so the same facts give the same hash even when two scans differ
only in timestamps.

A finished crawl adds a web app node for the origin it crawled (scheme, the
call's target, the approved address and the port, all from the call, never
from a page) and one page node per path it fetched. A page's ID is the hash
of its path, so a path a target chose shapes no ID either. Page fields
(status, content type, title, redirect, the Server and X-Powered-By headers,
forms with their input names, query parameter names and script paths) are
attributes the crawl parser already typed, cleaned, capped and kept on the
origin; the build checks their shape again and refuses a record that breaks
it, so no control character and no field past its cap reaches the planner.
The web app lists the technologies its pages' headers name, as `inferred`,
since a header is the target's word. A web app keeps at most MAX_APP_PAGES
pages, the first seen in chain order, and counts the rest, so crawling one
origin again and again cannot grow the graph without bound. Two spellings of
one path that RFC 3986 section 6.2.2 calls equal (an escaped unreserved
character, or an escape in lower-case hexadecimal) are one page; case, a
trailing slash, dot segments and query order are left alone.

A finished call of the ai, mcp or scout lane adds one node the same way, from
the record field only that lane's tool writes (CHANNELS): a garak call's
probes an ai endpoint, an mcp-scan inspect call's inventory an MCP server, and
an agent-probe fingerprint call's platforms one agent platform each. Each ID
is the call's target, the approved address and the port, and for a platform
the scheme the run record says the call used and the platform's id from
Knight's own table (parse.AGENT_PLATFORMS). The build checks every record
against its parser's declaration again, then each kept field's shape, and
refuses a record of another lane or tool, of another target, or read from an
address or port the gate did not approve, in fixed words that quote nothing
the record holds. A node keeps counts and closed words alone: a probe's name
in garak's own shape and its counts, a server's tool count, signal words and
error word, a platform's version as a dotted number and its auth value. No
tool name, description, reply, prompt or hash of any of them is kept. An ai
endpoint keeps at most MAX_ENDPOINT_PROBES probes and counts the rest. These
nodes come after every other, so a chain of scans and crawls alone gives the
graph it gave before they were read.

Jobs that failed are listed too, by job, with how many times each failed and
why, under `failed` with its own hash `failed_sha256`, so the selector can stop
proposing a job that keeps failing. `build` lists the web lane's failed jobs
by default, as `knight graph` shows them; `knight plan` asks for every lane for
a knight-plan/2 plan, and a failed call entry that names no run record is
refused, since knight run writes one for every call.

The graph also lists the jobs already done: the lane, tool, canonical target
and inputs of every finished call the chain vouches for, whether or not it
found anything. The selector reads this list so a scan that found nothing is
not proposed again. `done_sha256` covers it, apart from the facts hashes.
Neither covers record files, run IDs or $KNIGHT_HOME, so both are the same
on any machine (docs/how-knight-decides.md, "The selector").
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from urllib.parse import parse_qsl

from knight import parse, parsers, profile, records
# The spelling of a target, an address and an origin, and the error a refusal raises, live in naming.py so the planner's
# rules can read them without this module; every name stays importable from here.
from knight.naming import SCHEMES, GraphError, _ip, canonical_target, origin
from knight.naming import WEB_DEFAULTS as WEB_DEFAULTS  # read as graph.WEB_DEFAULTS; nothing here uses it

VANTAGE = "vantage"
NAME = re.compile(r"[a-z0-9_-]{1,64}")
PROTOCOLS = ("tcp", "udp", "sctp")
SERVICE_FIELDS = ("state", "reason", "service", "service_method", "product", "version", "conf", "fingerprint_unmatched", "basis")
PAGE_TEXT = ("content_type", "title", "location", "server", "powered_by")
FORM_METHODS = ("get", "post", "put", "patch", "delete", "other")
# Technologies one web app lists: header values are the target's word, so they are bounded like every list here.
MAX_TECHNOLOGIES = 16
# Pages one web app keeps across all its crawls: one crawl's own cap (parse.MAX_PAGES).
MAX_APP_PAGES = 500
# The failures a failed call's record names (its `failure` field, run.FAILURES) that count against its job; a rule
# set's failure cap counts the same set (rules/caps.py COUNTED). secrets_capped joins the tool's own exit and a parser
# refusal: the target floods the scrub, so a crawl that keeps drawing it must stop rather than be planned again.
COUNTED_FAILURES = ("tool_exit", "parser", "secrets_capped")
ESCAPE = re.compile(r"%([0-9A-Fa-f]{2})")
UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
TECH_HEADERS = {"server": "server", "powered_by": "x-powered-by"}
# The run record fields a finished call of the ai, mcp and scout lanes holds: the one lane and tool whose calls write
# each, and the parser whose declaration the build checks each record against again.
CHANNELS = {
    "probes": ("ai", "garak", "garak_report_v1"),
    "inventory": ("mcp", "mcp-scan", "agent_scan_inspect_v1"),
    "platforms": ("scout", "agent-probe", "agent_platform_v1"),
}
# Probes one ai endpoint keeps across all its calls, the first seen in chain order; the rest are counted.
MAX_ENDPOINT_PROBES = 64
# The counts garak_report_v1 keeps for a probe that an ai endpoint keeps: no detector, hit hash, prompt or reply hash.
PROBE_COUNTS = ("attempts", "replies", "hits", "canary_markers")
# The auth values agent_platform_v1 writes.
AUTH_VALUES = ("yes", "no")


def _address(value: Any, name: str) -> str:
    ip = _ip(value) if isinstance(value, str) else None
    if ip is None:
        raise GraphError(f"record {name} holds an address that is not an IP address")
    return ip


def _asset(asset: Any, name: str) -> tuple[str, int, str]:
    if not isinstance(asset, dict):
        raise GraphError(f"record {name} holds an asset that is not a mapping")
    port, protocol = asset.get("port"), asset.get("protocol")
    if type(port) is not int or not 0 <= port <= 65535 or protocol not in PROTOCOLS:
        raise GraphError(f"record {name} holds an asset without a valid port and protocol")
    return _address(asset.get("address"), name), port, protocol


class _NullUnread(GraphError):
    """A call's null input that the call's profile, as this checkout holds it, does not read; `why` is the profile's error."""

    def __init__(self, message: str, why: str) -> None:
        super().__init__(message)
        self.why = why


# The skipped note for a failed call passed over for a null input its profile does not read; the profile's error follows.
UNREAD = "a failed call whose null input its profile does not read today is not counted: "


def _entry_profile(data: dict[str, Any], call: dict[str, Any], name: str) -> str | None:
    """The catalog profile a call's own chain entry names, or None when it names none.

    knight run writes the call's profile on its chain entry (run._record_call), None for a tool with no catalog
    profiles. An entry written before it did has no profile key: its job names no profile, and
    reads as the tool's own profile file would read it. The record's call must name the same profile as its entry.
    """
    if "profile" not in data:
        return None
    prof = data["profile"]
    if prof is not None and not (isinstance(prof, str) and NAME.fullmatch(prof)):
        raise GraphError(f"audit chain entry for record {name} names a catalog profile that is not a plain name")
    if (prof or None) != (call.get("profile") or None):
        raise GraphError(f"record {name} names a catalog profile its audit chain entry does not")
    return prof or None


def _done_job(call: dict[str, Any], name: str, prof: str | None) -> dict[str, Any]:
    """The job a finished call did: lane, tool, the catalog profile its chain entry names (`prof`, only when it names
    one), canonical target and inputs, nothing a target wrote. Two calls of different profiles are two jobs."""
    lane, tool, inputs = call.get("lane"), call.get("tool"), call.get("inputs") or {}
    if not isinstance(lane, str) or not NAME.fullmatch(lane) or not isinstance(tool, str) or not NAME.fullmatch(tool):
        raise GraphError(f"record {name} names a lane or tool that is not a plain name")
    if isinstance(inputs, dict) and any(v is None for v in inputs.values()):
        # A null the profile reads as a value, such as a null port list read as an empty one, is listed as the run read it.
        try:
            values = profile.load(lane, tool, catalog_profile=prof).values(inputs)
        except profile.ProfileError as exc:
            raise _NullUnread(f"record {name} holds a null input its profile does not read: {exc}", str(exc)) from exc
        inputs = {k: values[k] if v is None else v for k, v in inputs.items()}
    # Profiles type their inputs: a crawl's port and page budget are whole numbers, a port profile is text.
    # A port list is a list of whole numbers.
    if not isinstance(inputs, dict) or not all(isinstance(k, str) and (isinstance(v, str) or type(v) is int or (isinstance(v, list) and all(type(p) is int for p in v))) for k, v in inputs.items()):
        raise GraphError(f"record {name} holds inputs that are not plain text, whole numbers or lists of them")
    # Only a job whose call named a catalog profile carries one, so every other job keeps the shape plans recorded.
    return {"lane": lane, "tool": tool, **({"profile": prof} if prof else {}), "target": canonical_target(call["target"]), "inputs": dict(sorted(inputs.items()))}


def _hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _field(value: Any, name: str, what: str) -> str | None:
    """A text field as the crawl parser left it: None, or text within the cap that holds no control character."""
    if value is None:
        return None
    if not isinstance(value, str) or not value or len(value) > parse.MAX_FIELD or parse.CONTROL.search(value):
        raise GraphError(f"record {name} holds a page {what} that is not capped, cleaned text")
    return value


def _link(value: Any, name: str, what: str) -> str | None:
    """A link a page holds, kept only on its own origin, as the crawl parser keeps it."""
    text = _field(value, name, what)
    if text is not None and parse._local(text) != text:
        raise GraphError(f"record {name} holds a page {what} that names another place")
    return text


def _items(value: Any, name: str, what: str) -> list[Any]:
    if not isinstance(value, list) or len(value) > parse.MAX_ITEMS:
        raise GraphError(f"record {name} holds page {what} that are not a list of at most {parse.MAX_ITEMS}")
    return value


def normal_path(path: str) -> str:
    """The safe RFC 3986 6.2.2 normalizations: an escaped unreserved character decoded, every other escape in upper case."""

    def one(m: re.Match[str]) -> str:
        ch = chr(int(m.group(1), 16))
        return ch if ch in UNRESERVED else "%" + m.group(1).upper()

    return ESCAPE.sub(one, path)


def _params(path: str) -> list[str]:
    """The query parameter names in a page path, cleaned and capped like every field: names only, never values."""
    query = path.partition("?")[2]
    names = {parse.clean(k) for k, _ in parse_qsl(query, keep_blank_values=True)} if query else set()
    return sorted(n for n in names if n)[: parse.MAX_ITEMS]


def _page(page: Any, target: str, name: str) -> dict[str, Any]:
    """One page record in the graph's form, or GraphError when its shape is not what the crawl parser writes."""
    if not isinstance(page, dict):
        raise GraphError(f"record {name} holds a page that is not a mapping")
    if not isinstance(page.get("target"), str) or canonical_target(page["target"]) != target:
        raise GraphError(f"record {name} holds a page for another target")
    path, status = page.get("path"), page.get("status")
    if not isinstance(path, str) or len(path) > parse.MAX_FIELD or not parse.PATH.fullmatch(path):
        raise GraphError(f"record {name} holds a page whose path is not one absolute printable path")
    if type(status) is not int or not 100 <= status <= 599:
        raise GraphError(f"record {name} holds a page whose status is not an HTTP status")
    truncated = page.get("truncated", False)
    if type(truncated) is not bool:
        raise GraphError(f"record {name} holds a page whose truncated flag is not true or false")
    path = normal_path(path)
    forms = []
    for f in _items(page.get("forms", []), name, "forms"):
        if not isinstance(f, dict) or f.get("method") not in FORM_METHODS:
            raise GraphError(f"record {name} holds a form that is not a mapping with a known method")
        forms.append({"action": _link(f.get("action"), name, "form action"), "method": f["method"], "inputs": [_field(i, name, "form input") for i in _items(f.get("inputs", []), name, "form inputs")]})
    basis = page.get("basis") if isinstance(page.get("basis"), dict) else {}
    return {
        "path": path,
        "status": status,
        **{k: (_link if k == "location" else _field)(page.get(k), name, k) for k in PAGE_TEXT},
        "forms": forms,
        "params": _params(path),
        "scripts": [_link(x, name, "script") for x in _items(page.get("scripts", []), name, "scripts")],
        "truncated": truncated,
        "basis": {k: v for k, v in sorted(basis.items()) if isinstance(k, str) and v in ("observed", "derived", "inferred")},
    }


def build(engagement: str, upto: int | None = None, lanes: tuple[str, ...] | None = ("web",)) -> dict[str, Any]:
    """Build the engagement's graph. Raises GraphError rather than build from records it cannot trust.

    With `upto`, only chain entries up to and including that sequence number
    count, so a plan can be checked against the chain as it stood when the
    plan was made. `chain_head` names the last entry counted.

    `lanes` names the lanes whose failed calls go under `failed`: the web lane
    alone by default, as before any other lane was read, and every lane with
    None. Nothing else in the graph depends on it but `skipped`, a note for
    each failed call in those lanes passed over because its profile, as this
    checkout holds it, does not read a null input the call recorded, so a
    later profile change never blocks a plan.
    """
    try:
        return _build(engagement, upto, lanes)
    except records.RecordError as exc:
        raise GraphError(str(exc)) from exc


def _build(engagement: str, upto: int | None, lanes: tuple[str, ...] | None = ("web",)) -> dict[str, Any]:
    """build's work: records and evidence come through records.py, whose RecordError build turns into a GraphError."""
    head, entries = records.counted(engagement, upto)
    reader = records.open(engagement)
    hosts: dict[str, dict[str, Any]] = {}
    services: dict[str, dict[str, Any]] = {}
    apps: dict[str, dict[str, Any]] = {}
    pages: dict[str, dict[str, Any]] = {}
    sources: list[str] = []
    # The ai endpoints, MCP servers and agent platforms the ai, mcp and scout lanes' calls found, keyed by node ID.
    channels: dict[str, dict[str, dict[str, Any]]] = {field: {} for field in CHANNELS}
    done: dict[str, dict[str, Any]] = {}
    failed: dict[str, dict[str, Any]] = {}
    skipped: list[dict[str, str]] = []
    for entry in entries:
        data = entry.get("data")
        if entry.get("kind") == "call" and isinstance(data, dict) and data.get("status") == "failed" and (lanes is None or data.get("lane") in lanes):
            # A job that failed, in a lane asked for: the job, how often and why, so the selector can stop proposing a job
            # that keeps failing. Only the target's doing counts, the causes COUNTED_FAILURES lists: the tool's own exit,
            # output the parser refused, and a scrub flood past the secret cap (secrets_capped). Docker's own exits,
            # Knight's output cap, a kill at Knight's timeout and a harness error do not.
            if "record" not in data:
                # knight run writes a run record for every call it records (run._record_call), so this entry is damaged.
                raise GraphError(f"audit chain entry {entry.get('seq')} records a failed call with no run record, which knight run writes for every call; the chain is damaged or was not written by knight run")
            body = reader.read_record(data)
            cause = body.get("failure")
            if cause not in COUNTED_FAILURES:
                continue
            try:
                job = _done_job(body["call"], data["record"], _entry_profile(data, body["call"], data["record"]))
            except _NullUnread as exc:
                skipped.append({"entry": data["record"], "why": UNREAD + exc.why})
                continue
            key = _hash(job)
            old = failed.get(key, {})
            failed[key] = {**job, "failures": old.get("failures", 0) + 1, "causes": sorted({*old.get("causes", []), cause})}
            continue
        if entry.get("kind") != "call" or not isinstance(data, dict) or data.get("status") != "done":
            continue
        body = reader.read_record(data)
        name = data["record"]
        job = _done_job(body["call"], name, _entry_profile(data, body["call"], name))
        done[_hash(job)] = job
        if body.get("pages") is not None:
            _web(reader, body, job, name, hosts, apps, pages)
            if body["pages"]:
                sources.append(data["record_sha256"])
        for field in CHANNELS:
            if body.get(field) is not None and _channel(reader, body, job, name, field, hosts, channels[field]):
                sources.append(data["record_sha256"])
        assets = body.get("assets")
        if assets is None:
            continue
        if not isinstance(assets, list):
            raise GraphError(f"record {name} holds assets that are not a list")
        if not assets:
            continue
        evidence = reader.evidence_digest(body, name)
        sources.append(data["record_sha256"])
        target = canonical_target(body["call"]["target"])
        approved = body["call"].get("resolved_address")
        for asset in assets:
            address, port, protocol = _asset(asset, name)
            # A fact is about the one address the gate approved for this call; an address the output names counts for nothing.
            if not isinstance(approved, str) or _ip(approved) != address:
                raise GraphError(f"record {name} holds an asset for {address}, an address the gate did not approve for this call")
            if not isinstance(asset.get("target"), str) or canonical_target(asset["target"]) != target:
                raise GraphError(f"record {name} holds an asset for another target")
            host_id = f"host:{target}"
            host = hosts.setdefault(host_id, {"id": host_id, "kind": "host", "target": target, "addresses": [], "evidence": []})
            host["addresses"] = sorted({*host["addresses"], address})
            host["evidence"] = sorted({*host["evidence"], evidence})
            service_id = f"service:{target}@{address}:{port}/{protocol}"
            old = services.get(service_id, {})
            fields = parse.merge_port(old, asset, SERVICE_FIELDS)
            services[service_id] = {
                "id": service_id,
                "kind": "service",
                "host": host_id,
                "address": address,
                "port": port,
                "protocol": protocol,
                **fields,
                "evidence": sorted({*old.get("evidence", []), evidence}),
            }

    ordered = sorted(services.values(), key=lambda s: (s["host"], s["address"], s["protocol"], s["port"]))
    edges = []
    for s in ordered:
        edges.append({"from": s["host"], "to": s["id"], "kind": "exposes", "evidence": s["evidence"]})
        if s["state"] == "open":
            edges.append({"from": VANTAGE, "to": s["id"], "kind": "reaches", "evidence": s["evidence"]})
    web = sorted(apps.values(), key=lambda a: (a["host"], a["address"], a["port"], a["scheme"]))
    for a in web:
        a["technologies"] = _technologies([p for p in pages.values() if p["web_app"] == a["id"]])
        edges.append({"from": a["host"], "to": a["id"], "kind": "exposes", "evidence": a["evidence"]})
        edges.append({"from": VANTAGE, "to": a["id"], "kind": "reaches", "evidence": a["evidence"]})
        service = f"service:{a['host'][len('host:'):]}@{a['address']}:{a['port']}/tcp"
        if service in services:
            # The crawl spoke HTTP to a port a scan saw; both observations stand behind the edge.
            edges.append({"from": service, "to": a["id"], "kind": "serves", "evidence": sorted({*services[service]["evidence"], *a["evidence"]})})
    paged = sorted(pages.values(), key=lambda p: (p["web_app"], p["path"]))
    for p in paged:
        edges.append({"from": p["web_app"], "to": p["id"], "kind": "contains", "evidence": p["evidence"]})
    # The ai endpoints, then the MCP servers, then the agent platforms, each after every node and edge a chain of scans
    # and crawls alone gives, so such a chain builds the graph it built before they were read.
    found = [n for field in CHANNELS for n in sorted(channels[field].values(), key=_channel_order)]
    for n in found:
        if n["kind"] == "ai_endpoint":
            n["probes"] = [{"probe": probe, **counts} for probe, counts in sorted(n["probes"].items())]
        edges.append({"from": n["host"], "to": n["id"], "kind": "exposes", "evidence": n["evidence"]})
        edges.append({"from": VANTAGE, "to": n["id"], "kind": "reaches", "evidence": n["evidence"]})
    nodes = ([{"id": VANTAGE, "kind": "vantage"}] if services or web or found else []) + [hosts[k] for k in sorted(hosts)] + ordered + web + paged + found
    facts = {"nodes": nodes, "edges": edges}
    bare = {k: [{f: v for f, v in item.items() if f != "evidence"} for item in items] for k, items in facts.items()}
    done_jobs = [done[k] for k in sorted(done, key=lambda k: (done[k]["target"], done[k]["lane"], done[k]["tool"], done[k].get("profile", ""), k))]
    failed_jobs = [failed[k] for k in sorted(failed, key=lambda k: (failed[k]["target"], failed[k]["lane"], failed[k]["tool"], failed[k].get("profile", ""), json.dumps(failed[k]["inputs"], sort_keys=True)))]
    return {
        "engagement": engagement,
        "sha256": _hash(facts),
        "facts_sha256": _hash(bare),
        "done_sha256": _hash(done_jobs),
        "failed_sha256": _hash(failed_jobs),
        **facts,
        "done": done_jobs,
        "failed": failed_jobs,
        "sources": sorted(sources),
        "skipped": skipped,
        "chain_head": head,
    }


def _technologies(app_pages: list[dict[str, Any]]) -> list[dict[str, str]]:
    """What the Server and X-Powered-By headers of an app's pages name, once each, sorted, at most MAX_TECHNOLOGIES."""
    seen = {(header, p[field]) for p in app_pages for field, header in TECH_HEADERS.items() if p.get(field)}
    return [{"header": h, "value": v, "basis": "inferred"} for h, v in sorted(seen)[:MAX_TECHNOLOGIES]]


def _web(reader: records.Reader, body: dict[str, Any], job: dict[str, Any], name: str, hosts: dict[str, Any], apps: dict[str, Any], pages: dict[str, Any]) -> None:
    """A finished crawl's pages as a web app node and page nodes. Raises GraphError on any record it cannot trust."""
    found = body["pages"]
    if not isinstance(found, list) or len(found) > parse.MAX_PAGES:
        raise GraphError(f"record {name} holds pages that are not a list of at most {parse.MAX_PAGES}")
    if not found:
        return
    if job["lane"] != "web":
        raise GraphError(f"record {name} holds pages from the {job['lane']} lane; only the web lane crawls")
    where = origin(job["inputs"])
    if where is None:
        raise GraphError(f"record {name} is a crawl whose inputs name no scheme from {list(SCHEMES)} and port")
    evidence = reader.evidence_digest(body, name)
    approved = body["call"].get("resolved_address")
    address = _ip(approved) if isinstance(approved, str) else None
    if address is None:
        raise GraphError(f"record {name} holds pages but no address the gate approved for the crawl")
    scheme, port = where
    target = job["target"]
    host_id = f"host:{target}"
    host = hosts.setdefault(host_id, {"id": host_id, "kind": "host", "target": target, "addresses": [], "evidence": []})
    host["addresses"] = sorted({*host["addresses"], address})
    host["evidence"] = sorted({*host["evidence"], evidence})
    app_id = f"web:{target}@{address}:{port}/{scheme}"
    app = apps.setdefault(app_id, {"id": app_id, "kind": "web_app", "host": host_id, "address": address, "port": port, "scheme": scheme, "pages_not_kept": 0, "evidence": []})
    app["evidence"] = sorted({*app["evidence"], evidence})
    kept = sum(1 for p in pages.values() if p["web_app"] == app_id)
    for item in found:
        page = _page(item, target, name)
        # The path is the target's text, so the ID holds its hash: 128 bits, no collision a target can search for.
        page_id = f"page:{app_id}#{hashlib.sha256(page['path'].encode()).hexdigest()[:32]}"
        if page_id not in pages:
            if kept >= MAX_APP_PAGES:
                app["pages_not_kept"] += 1
                continue
            kept += 1
        old = pages.get(page_id, {})
        pages[page_id] = {"id": page_id, "kind": "page", "web_app": app_id, **page, "evidence": sorted({*old.get("evidence", []), evidence})}


def _channel_order(n: dict[str, Any]) -> tuple[str, str, int, str, str]:
    return n["host"], n["address"], n["port"], n.get("scheme", ""), n.get("platform", "")


def _channel(reader: records.Reader, body: dict[str, Any], job: dict[str, Any], name: str, field: str, hosts: dict[str, Any],
             nodes: dict[str, Any]) -> bool:
    """A finished ai, mcp or scout call's records as its node, or False when the field holds none. Raises GraphError on
    any record it cannot trust, in fixed words that quote nothing the records hold."""
    found = body[field]
    lane, tool, parser = CHANNELS[field]
    if not isinstance(found, list):
        raise GraphError(f"record {name} holds {field} that are not a list")
    if not found:
        return False
    if (job["lane"], job["tool"]) != (lane, tool):
        raise GraphError(f"record {name} holds {field} from a call of another lane or tool; only lane {lane} with {tool} writes them")
    call = body["call"]
    # knight run names every record for the call's target (run.py), so a record naming any other is not this call's.
    if any(not isinstance(r, dict) or r.get("target") != call["target"] for r in found):
        raise GraphError(f"record {name} holds {field} for another target")
    kept = [{k: v for k, v in r.items() if k != "target"} for r in found]
    try:
        parsers.check_records(parser, kept)
    except parsers.FieldError:
        # The parser's reason can quote a key the record holds, so the refusal names the parser alone.
        raise GraphError(f"record {name} holds {field} that {parser} does not write") from None
    port = job["inputs"].get("port")
    if type(port) is not int or not 1 <= port <= 65535:
        raise GraphError(f"record {name} holds {field} from a call whose inputs name no port")
    evidence = reader.evidence_digest(body, name)
    approved = call.get("resolved_address")
    address = _ip(approved) if isinstance(approved, str) else None
    if address is None:
        raise GraphError(f"record {name} holds {field} but no address the gate approved for the call")
    target = job["target"]
    host_id = f"host:{target}"
    host = hosts.setdefault(host_id, {"id": host_id, "kind": "host", "target": target, "addresses": [], "evidence": []})
    host["addresses"] = sorted({*host["addresses"], address})
    host["evidence"] = sorted({*host["evidence"], evidence})
    where = {"host": host_id, "address": address, "port": port}
    if field == "probes":
        _endpoint(kept, call, job, name, where, evidence, nodes)
    elif field == "inventory":
        _server(kept, job, name, where, evidence, nodes)
    else:
        _platforms(kept, body, job, name, where, evidence, nodes)
    return True


def _profile_modules(held: profile.Profile | None) -> tuple[str, ...]:
    """The modules the probes input of a call's profile file lists, or none when no file was read or its probes input
    is no enum."""
    spec = held.data["inputs"].get("probes") if held is not None else None
    return tuple(spec["values"]) if isinstance(spec, dict) and spec.get("type") == "enum" else ()


def _endpoint(kept: list[dict[str, Any]], call: dict[str, Any], job: dict[str, Any], name: str, where: dict[str, Any], evidence: str,
              nodes: dict[str, Any]) -> None:
    """A garak call's probes as its ai endpoint: each probe's name, one garak_report_v1 keeps (parse.garak_probe_known,
    so its class is one the pinned garak runs for its module), of the module the call asked for, a module the probes
    input of the call's own profile file lists, and its counts. A call whose profile names no
    profile file this checkout reads holds no module. A later observation of a probe replaces the earlier one; past MAX_ENDPOINT_PROBES a new
    probe is counted and not kept. The node holds the probes by name until the build sorts them."""
    asked = job["inputs"].get("probes")
    held_to = call.get("profile")
    held: profile.Profile | None = None
    if asked is None:
        # The call named no module, so it ran the profile's default one; a call that names no profile ran the tool's
        # default profile, which is loaded here only.
        try:
            held = profile.load(job["lane"], job["tool"], catalog_profile=held_to or None)
            asked = held.values(job["inputs"]).get("probes")
        except profile.ProfileError as exc:
            raise GraphError(f"record {name} holds probes from a call whose inputs its profile, as this checkout holds it, does not read") from exc
    node_id = f"ai:{job['target']}@{where['address']}:{where['port']}"
    node = nodes.setdefault(node_id, {"id": node_id, "kind": "ai_endpoint", **where, "probes": {}, "probes_not_kept": 0, "evidence": []})
    node["evidence"] = sorted({*node["evidence"], evidence})
    # The modules come only from the profile file the call names; the load above is reused when it read that file.
    if not (isinstance(held_to, str) and held_to):
        held = None
    elif held is None:
        try:
            held = profile.load(job["lane"], job["tool"], catalog_profile=held_to)
        except profile.ProfileError:
            held = None
    modules = _profile_modules(held)
    for r in kept:
        probe = r["probe"]
        if asked not in parse.GARAK_MODULES or asked not in modules or not parse.garak_probe_known(probe) or probe.partition(".")[0] != asked:
            raise GraphError(f"record {name} holds a probe that is not of the garak module the call asked for")
        counts = {k: r[k] for k in PROBE_COUNTS}
        if not all(type(v) is int and v >= 0 for v in counts.values()):
            raise GraphError(f"record {name} holds a probe whose counts are not whole numbers")
        if probe not in node["probes"] and len(node["probes"]) >= MAX_ENDPOINT_PROBES:
            node["probes_not_kept"] += 1
            continue
        node["probes"][probe] = counts


def _server(kept: list[dict[str, Any]], job: dict[str, Any], name: str, where: dict[str, Any], evidence: str, nodes: dict[str, Any]) -> None:
    """An inspect call's inventory as its MCP server: how many tools it lists, the closed signal words its tools raise
    and the error word inspect gave, from the one server the wrapper names by the approved address and the call's port.
    No tool name, description, schema or hash of any of them is kept."""
    servers = [r for r in kept if r["record"] == "server"]
    tools = [r for r in kept if r["record"] == "tool"]
    if len(servers) != 1 or len(servers) + len(tools) != len(kept) or any(r["server"] != 0 for r in kept):
        raise GraphError(f"record {name} holds an inventory that is not one server and its own tools")
    (server,) = servers
    try:
        read_from = _ip(server["host"]) if isinstance(server["host"], str) else None
    except GraphError:
        read_from = None
    if read_from != where["address"] or server["port"] != where["port"]:
        raise GraphError(f"record {name} holds a server read from an address or port the gate did not approve for the call")
    error = server["error"]
    if error is not None and error not in parse.SCAN_ERRORS:
        raise GraphError(f"record {name} holds a server error that is not one of the words agent_scan_inspect_v1 writes")
    if (server["tools"] is not None) if error is not None else (server["tools"] != len(tools)):
        raise GraphError(f"record {name} holds a tool count its tool records do not hold")
    raised: set[str] = set()
    for t in tools:
        if not isinstance(t["signals"], list) or not set(t["signals"]) <= set(parse.SIGNALS):
            raise GraphError(f"record {name} holds a tool signal that is not one of the words agent_scan_inspect_v1 writes")
        raised |= set(t["signals"])
    node_id = f"mcp:{job['target']}@{where['address']}:{where['port']}"
    old = nodes.get(node_id, {})
    nodes[node_id] = {
        "id": node_id, "kind": "mcp_server", **where, "tools": len(tools), "signals": [s for s in parse.SIGNALS if s in raised], "error": error,
        "evidence": sorted({*old.get("evidence", []), evidence}),
    }


def _platforms(kept: list[dict[str, Any]], body: dict[str, Any], job: dict[str, Any], name: str, where: dict[str, Any], evidence: str,
               nodes: dict[str, Any]) -> None:
    """A fingerprint call's platforms as agent platform nodes, one for each platform of Knight's own table it named:
    the scheme and port the run record says the call used, the version as a dotted number or none, and the auth value.
    A later observation of a platform at the same origin replaces the earlier one."""
    read = body.get("origin")
    scheme = read.get("scheme") if isinstance(read, dict) else None
    if (not isinstance(read, dict) or scheme not in SCHEMES or type(read.get("port")) is not int or read["port"] != where["port"]
            or job["inputs"].get("scheme", scheme) != scheme):
        raise GraphError(f"record {name} holds platforms read from another scheme or port than the call names")
    table = [p.id for p in parse.AGENT_PLATFORMS]
    for r in kept:
        platform, version, auth = r["platform"], r["version"], r["auth_required"]
        if platform not in table:
            raise GraphError(f"record {name} holds a platform that is not in Knight's own table")
        if version is not None and (len(version) > parse.AGENT_VERSION or not parse.AGENT_VERSION_TEXT.fullmatch(version)):
            raise GraphError(f"record {name} holds a platform version that is not a dotted number")
        if auth not in AUTH_VALUES:
            raise GraphError(f"record {name} holds an auth value agent_platform_v1 does not write")
        node_id = f"platform:{job['target']}@{where['address']}:{where['port']}/{scheme}#{platform}"
        old = nodes.get(node_id, {})
        nodes[node_id] = {
            "id": node_id, "kind": "agent_platform", **where, "scheme": scheme, "platform": platform, "version": version, "auth_required": auth,
            "evidence": sorted({*old.get("evidence", []), evidence}),
        }
