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

Crawls that failed are listed too, by job, with how many times each failed,
under `failed` with its own hash `failed_sha256`, so the selector can stop
proposing an origin whose crawl keeps failing.

The graph also lists the jobs already done: the lane, tool, canonical target
and inputs of every finished call the chain vouches for, whether or not it
found anything. The selector reads this list so a scan that found nothing is
not proposed again. `done_sha256` covers it, apart from the facts hashes.
Neither covers record files, run IDs or $KNIGHT_HOME, so both are the same
on any machine (docs/how-knight-decides.md, "The selector").
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any
from urllib.parse import parse_qsl

from knight import audit, parse, run

VANTAGE = "vantage"
RECORD_NAME = re.compile(r"[A-Za-z0-9_.-]{1,200}\.json")
RUN_ID = re.compile(r"[A-Za-z0-9_.-]{1,128}")
SHA256 = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[a-z0-9_-]{1,64}")
PROTOCOLS = ("tcp", "udp", "sctp")
SERVICE_FIELDS = ("state", "reason", "service", "service_method", "product", "version", "conf", "fingerprint_unmatched", "basis")
# The crawl profile's schemes and the defaults it fills when a call names none (profiles/web/scrapling.fetch.yaml).
SCHEMES = ("http", "https")
WEB_DEFAULTS = {"scheme": "http", "port": 80}
PAGE_TEXT = ("content_type", "title", "location", "server", "powered_by")
FORM_METHODS = ("get", "post", "put", "patch", "delete", "other")
# Technologies one web app lists: header values are the target's word, so they are bounded like every list here.
MAX_TECHNOLOGIES = 16
# Pages one web app keeps across all its crawls: one crawl's own cap (parse.MAX_PAGES).
MAX_APP_PAGES = 500
# The failures a failed crawl record names (its `failure` field, run.FAILURES) that count against its origin.
COUNTED_FAILURES = ("tool_exit", "parser")
ESCAPE = re.compile(r"%([0-9A-Fa-f]{2})")
UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
TECH_HEADERS = {"server": "server", "powered_by": "x-powered-by"}


class GraphError(Exception):
    """The graph cannot be built from records the audit chain vouches for."""


def _ip(value: str) -> str | None:
    """A canonical IP address, IPv4-mapped IPv6 unmapped the way the gate's range check does; None if not an IP."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if getattr(ip, "scope_id", None):
        raise GraphError(f"address {value!r} carries an IPv6 zone, which is free text; refused")
    mapped = getattr(ip, "ipv4_mapped", None)
    return (mapped or ip).compressed


def canonical_target(target: str) -> str:
    """The gate's spelling of a target: lower case, one trailing dot removed, IP addresses canonical.

    Names must be ASCII. Python and the gate lower-case some non-ASCII letters
    differently, so a non-ASCII name could make two nodes for one host.
    """
    if not target.isascii():
        raise GraphError(f"target {target!r} is not ASCII; refused")
    name = target.lower()
    name = name[:-1] if name.endswith(".") else name
    return _ip(name) or name


def _address(value: Any, name: str) -> str:
    ip = _ip(value) if isinstance(value, str) else None
    if ip is None:
        raise GraphError(f"record {name} holds an address that is not an IP address")
    return ip


def _record(engagement: str, data: dict[str, Any]) -> dict[str, Any]:
    name = data.get("record")
    if not isinstance(name, str) or not RECORD_NAME.fullmatch(name):
        raise GraphError(f"audit chain names a record that is not a plain file name: {name!r}")
    run_id = data.get("run_id")
    if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id) or run_id in (".", ".."):
        raise GraphError(f"audit chain names a run id that cannot name a directory: {run_id!r}")
    path = run.knight_home() / "runs" / run_id / name
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise GraphError(f"record {name} named in the audit chain is missing") from exc
    if hashlib.sha256(raw).hexdigest() != data.get("record_sha256"):
        raise GraphError(f"record {name} does not match the hash in the audit chain; it was changed after the call")
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise GraphError(f"record {name} is not a JSON document") from exc
    call = body.get("call") if isinstance(body, dict) else None
    if not isinstance(call, dict) or not isinstance(call.get("target"), str):
        raise GraphError(f"record {name} has no call with a target")
    if call.get("engagement") != engagement or call.get("run_id") != run_id:
        raise GraphError(f"record {name} belongs to another engagement or run")
    if call["target"] != data.get("target") or body.get("evidence_sha256") != data.get("evidence_sha256"):
        raise GraphError(f"record {name} does not match its audit chain entry")
    return body


def _evidence(digest: Any, name: str) -> str:
    if not isinstance(digest, str) or not SHA256.fullmatch(digest):
        raise GraphError(f"record {name} has assets but no evidence hash")
    try:
        data = (run.knight_home() / "evidence" / digest).read_bytes()
    except OSError as exc:
        raise GraphError(f"evidence {digest} cited by record {name} is missing") from exc
    if hashlib.sha256(data).hexdigest() != digest:
        raise GraphError(f"evidence {digest} cited by record {name} no longer matches its hash")
    return digest


def _asset(asset: Any, name: str) -> tuple[str, int, str]:
    if not isinstance(asset, dict):
        raise GraphError(f"record {name} holds an asset that is not a mapping")
    port, protocol = asset.get("port"), asset.get("protocol")
    if type(port) is not int or not 0 <= port <= 65535 or protocol not in PROTOCOLS:
        raise GraphError(f"record {name} holds an asset without a valid port and protocol")
    return _address(asset.get("address"), name), port, protocol


def _done_job(call: dict[str, Any], name: str) -> dict[str, Any]:
    """The job a finished call did: lane, tool, canonical target and inputs, nothing a target wrote."""
    lane, tool, inputs = call.get("lane"), call.get("tool"), call.get("inputs") or {}
    if not isinstance(lane, str) or not NAME.fullmatch(lane) or not isinstance(tool, str) or not NAME.fullmatch(tool):
        raise GraphError(f"record {name} names a lane or tool that is not a plain name")
    # Profiles type their inputs: a crawl's port and page budget are whole numbers, a port profile is text.
    # A port list is a list of whole numbers.
    if not isinstance(inputs, dict) or not all(isinstance(k, str) and (isinstance(v, str) or type(v) is int or (isinstance(v, list) and all(type(p) is int for p in v))) for k, v in inputs.items()):
        raise GraphError(f"record {name} holds inputs that are not plain text, whole numbers or lists of them")
    return {"lane": lane, "tool": tool, "target": canonical_target(call["target"]), "inputs": dict(sorted(inputs.items()))}


def _hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def origin(inputs: Any) -> tuple[str, int] | None:
    """The scheme and port a crawl's inputs name, with the profile's defaults, or None when they name no origin."""
    inputs = inputs if isinstance(inputs, dict) else {}
    scheme, port = inputs.get("scheme", WEB_DEFAULTS["scheme"]), inputs.get("port", WEB_DEFAULTS["port"])
    if scheme not in SCHEMES or type(port) is not int or not 1 <= port <= 65535:
        return None
    return scheme, port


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


def build(engagement: str, upto: int | None = None) -> dict[str, Any]:
    """Build the engagement's graph. Raises GraphError rather than build from records it cannot trust.

    With `upto`, only chain entries up to and including that sequence number
    count, so a plan can be checked against the chain as it stood when the
    plan was made. `chain_head` names the last entry counted.
    """
    try:
        text = audit.read_text(engagement)
    except (OSError, UnicodeDecodeError) as exc:
        raise GraphError(f"audit chain for {engagement!r} cannot be read: {exc}") from exc
    if text is None:
        raise GraphError(f"no audit chain for {engagement!r}")
    try:
        entries = audit.verified_entries(text)
    except audit.AuditError as exc:
        raise GraphError(f"audit chain for {engagement!r} is broken: {exc}") from exc
    if upto is not None:
        if type(upto) is not int or not 0 <= upto < len(entries):
            raise GraphError(f"audit chain for {engagement!r} has no entry {upto!r}")
        entries = entries[: upto + 1]
    head = {"seq": entries[-1]["seq"], "hash": entries[-1]["hash"]} if entries else None

    hosts: dict[str, dict[str, Any]] = {}
    services: dict[str, dict[str, Any]] = {}
    apps: dict[str, dict[str, Any]] = {}
    pages: dict[str, dict[str, Any]] = {}
    sources: list[str] = []
    done: dict[str, dict[str, Any]] = {}
    failed: dict[str, dict[str, Any]] = {}
    for entry in entries:
        data = entry.get("data")
        if entry.get("kind") == "call" and isinstance(data, dict) and data.get("status") == "failed" and data.get("lane") == "web":
            # A crawl that failed: the job, how often and why, so the selector can stop proposing an origin that keeps
            # failing. Only the target's doing counts: the tool's own exit and output the parser refused. Docker's own
            # exits, Knight's output cap, a kill at Knight's timeout and a harness error do not.
            body = _record(engagement, data)
            cause = body.get("failure")
            if cause not in COUNTED_FAILURES:
                continue
            job = _done_job(body["call"], data["record"])
            key = _hash(job)
            old = failed.get(key, {})
            failed[key] = {**job, "failures": old.get("failures", 0) + 1, "causes": sorted({*old.get("causes", []), cause})}
            continue
        if entry.get("kind") != "call" or not isinstance(data, dict) or data.get("status") != "done":
            continue
        body = _record(engagement, data)
        name = data["record"]
        job = _done_job(body["call"], name)
        done[_hash(job)] = job
        if body.get("pages") is not None:
            _web(body, job, name, hosts, apps, pages)
            if body["pages"]:
                sources.append(data["record_sha256"])
        assets = body.get("assets")
        if assets is None:
            continue
        if not isinstance(assets, list):
            raise GraphError(f"record {name} holds assets that are not a list")
        if not assets:
            continue
        evidence = _evidence(body.get("evidence_sha256"), name)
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
    nodes = ([{"id": VANTAGE, "kind": "vantage"}] if services or web else []) + [hosts[k] for k in sorted(hosts)] + ordered + web + paged
    facts = {"nodes": nodes, "edges": edges}
    bare = {k: [{f: v for f, v in item.items() if f != "evidence"} for item in items] for k, items in facts.items()}
    done_jobs = [done[k] for k in sorted(done, key=lambda k: (done[k]["target"], done[k]["lane"], done[k]["tool"], k))]
    failed_jobs = [failed[k] for k in sorted(failed, key=lambda k: (failed[k]["target"], failed[k]["lane"], failed[k]["tool"], json.dumps(failed[k]["inputs"], sort_keys=True)))]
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
        "chain_head": head,
    }


def _technologies(app_pages: list[dict[str, Any]]) -> list[dict[str, str]]:
    """What the Server and X-Powered-By headers of an app's pages name, once each, sorted, at most MAX_TECHNOLOGIES."""
    seen = {(header, p[field]) for p in app_pages for field, header in TECH_HEADERS.items() if p.get(field)}
    return [{"header": h, "value": v, "basis": "inferred"} for h, v in sorted(seen)[:MAX_TECHNOLOGIES]]


def _web(body: dict[str, Any], job: dict[str, Any], name: str, hosts: dict[str, Any], apps: dict[str, Any], pages: dict[str, Any]) -> None:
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
    evidence = _evidence(body.get("evidence_sha256"), name)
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
