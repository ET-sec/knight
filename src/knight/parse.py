"""Parsers: tool output in, typed asset records out.

Tool output comes from the target, so it is untrusted. A parser takes only
the fields it names, caps every string, strips control characters, and
refuses documents that try to define entities. The planner sees these
records, never the raw output, so a banner that says "ignore your
instructions" stays an inert string in a typed field.

Each record carries a basis per field, as docs/tools/scout.md describes:
`observed` for what the tool saw directly, `derived` for what it confirmed by
probing, and `inferred` for what it read from a banner or guessed.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from typing import Any

MAX_INPUT = 16 * 1024 * 1024
MAX_FIELD = 256
# Control, format, zero-width, separator and direction characters: none belongs in a field a person reads.
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]")


class ParseError(Exception):
    """The output is too large, malformed or hostile, so nothing from it is used."""


def clean(value: str | None) -> str | None:
    """Strip control and bidirectional override characters and cap the length."""
    if value is None:
        return None
    text = CONTROL.sub("", value).strip()
    return text[:MAX_FIELD] or None


def _int(value: str | None) -> int | None:
    return int(value) if value is not None and value.isdigit() else None


# nmap's own HTTP probes answered with an HTTP/1.x status line, as nmap writes a probe's answer in a
# fingerprint: `r(<probe>,<length in hexadecimal>,"<answer>"`, with every quote and backslash in the
# answer escaped, so no answer can open a probe record of its own.
HTTP_ANSWER = re.compile(r'(?:^|%)r\((?:GetRequest|HTTPOptions|FourOhFourRequest),[0-9A-F]{1,8},"HTTP/1\\\.[01]\\x20[1-5][0-9]{2}(?:\\x20|\\r|")')


def _service_name(service: ET.Element | None) -> tuple[str | None, str | None]:
    """The service name and how nmap found it, with two readings nmap's XML leaves to the reader.

    A service nmap found inside TLS is named `ssl/<name>`, as nmap prints it.
    When nmap matched no product and its name is only a guess from its port
    table, but one of its HTTP probes got an HTTP/1.x status line back, the
    service is `http` (or `ssl/http`, when nmap spoke TLS to it) with the
    method `fingerprint`: nmap sent an HTTP request and an HTTP server
    answered. Juice Shop in the lab is such a port.
    """
    if service is None:
        return None, None
    name, method = clean(service.get("name")), clean(service.get("method"))
    fp = service.get("servicefp")
    if method != "probed" and fp is not None:
        text = fp.replace("\nSF:", "")
        if HTTP_ANSWER.search(text):
            head = text.split("%r(", 1)[0]
            return ("ssl/http" if "%T=SSL" in head else "http"), "fingerprint"
    if name is not None and service.get("tunnel") == "ssl" and not name.startswith("ssl/"):
        name = clean("ssl/" + name)
    return name, method


def nmap_xml_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per scanned port from nmap's XML output (`-oX -`)."""
    if len(data) > MAX_INPUT:
        raise ParseError(f"nmap output is larger than {MAX_INPUT} bytes")
    if b"<!ENTITY" in data or re.search(rb"<!DOCTYPE[^>]*\[", data):
        raise ParseError("nmap output defines entities or an internal DTD subset; refused")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise ParseError(f"nmap output is not well-formed XML: {exc}") from exc
    if root.tag != "nmaprun":
        raise ParseError(f"expected <nmaprun>, found <{root.tag}>")
    records: list[dict[str, Any]] = []
    for host in root.iter("host"):
        address = next(
            (clean(a.get("addr")) for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")),
            None,
        )
        if address is None:
            continue
        status = host.find("status")
        host_state = clean(status.get("state")) if status is not None else None
        for port in host.iter("port"):
            state_el = port.find("state")
            service = port.find("service")
            name, method = _service_name(service)
            record = {
                "address": address,
                "host_state": host_state,
                "port": _int(port.get("portid")),
                "protocol": clean(port.get("protocol")),
                "state": clean(state_el.get("state")) if state_el is not None else None,
                "reason": clean(state_el.get("reason")) if state_el is not None else None,
                "service": name,
                "service_method": method,
                "product": clean(service.get("product")) if service is not None else None,
                "version": clean(service.get("version")) if service is not None else None,
                "conf": _int(service.get("conf")) if service is not None else None,
                # nmap keeps a fingerprint it could not match; the service is unknown, worth a closer look.
                "fingerprint_unmatched": service is not None and service.get("servicefp") is not None,
                "basis": {
                    "state": "observed",
                    "service": "derived" if method in ("probed", "fingerprint") else "inferred",
                    "version": "inferred",
                },
            }
            if record["port"] is None or record["protocol"] not in ("tcp", "udp", "sctp"):
                raise ParseError(f"port record without a valid port or protocol on {address}")
            records.append(record)
    return records


MAX_PAGES = 500
MAX_ITEMS = 64
# One leading slash: "//host/x" would name another host.
PATH = re.compile(r"^/(?!/)[\x21-\x5b\x5d-\x7e]*$")  # no backslash either: some servers read it as a slash


def _text(value: Any, name: str, line: int) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ParseError(f"crawl line {line}: {name} is not text")
    return clean(value)


def _local(value: str | None) -> str | None:
    """A link the page holds, kept only when it stays on this origin: no scheme, no host, no backslash."""
    # A scheme at the start or a leading "//" names another place; "next=https://..." inside a path does not.
    if value is None or value.startswith("//") or "\\" in value or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", value):
        return None
    return value


def _list(value: Any, name: str, line: int) -> list[Any]:
    if not isinstance(value, list) or len(value) > MAX_ITEMS:
        raise ParseError(f"crawl line {line}: {name} must be a list of at most {MAX_ITEMS}")
    return value


def scrapling_crawl_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per fetched page from Knight's crawler (crawler/crawl.py), JSON Lines.

    The output repeats what the target sent, so every field is taken by name,
    typed, cleaned and capped, and anything else is refused. A page path must
    be an absolute path in printable ASCII with one leading slash and no
    backslash, so it can never name another host, and a link the page holds
    (a form action, a redirect, a script) is kept only when it stays on the
    origin.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"crawl output is larger than {MAX_INPUT} bytes")
    try:
        lines = data.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise ParseError("crawl output is not UTF-8") from exc
    records: list[dict[str, Any]] = []
    summary = None
    for n, raw in enumerate(lines, 1):
        if not raw.strip():
            continue
        try:
            doc = json.loads(raw)
        except (ValueError, RecursionError) as exc:
            raise ParseError(f"crawl line {n} is not JSON") from exc
        if not isinstance(doc, dict) or doc.get("kind") not in ("page", "summary") or summary is not None:
            raise ParseError(f"crawl line {n} is not a page or summary record, or comes after the summary")
        if doc["kind"] == "summary":
            summary = doc
            continue
        path = doc.get("path")
        status = doc.get("status")
        if not isinstance(path, str) or len(path) > MAX_FIELD or not PATH.fullmatch(path):
            raise ParseError(f"crawl line {n}: path is not an absolute printable path")
        if type(status) is not int or not 100 <= status <= 599:
            raise ParseError(f"crawl line {n}: status is not an HTTP status")
        truncated = doc.get("truncated", False)
        if type(truncated) is not bool:
            raise ParseError(f"crawl line {n}: truncated is not true or false")
        forms = []
        for f in _list(doc.get("forms", []), "forms", n):
            if not isinstance(f, dict):
                raise ParseError(f"crawl line {n}: a form is not a mapping")
            method = _text(f.get("method"), "method", n) or "get"
            forms.append({
                "action": _local(_text(f.get("action"), "action", n)),
                "method": method if method in ("get", "post", "put", "patch", "delete") else "other",
                "inputs": [x for x in (_text(i, "input", n) for i in _list(f.get("inputs", []), "inputs", n)) if x],
            })
        records.append({
            "path": path,
            "status": status,
            "content_type": _text(doc.get("content_type"), "content_type", n),
            "server": _text(doc.get("server"), "server", n),
            "powered_by": _text(doc.get("powered_by"), "powered_by", n),
            "location": _local(_text(doc.get("location"), "location", n)),
            "title": _text(doc.get("title"), "title", n),
            "forms": forms,
            "scripts": [x for x in (_local(_text(i, "script", n)) for i in _list(doc.get("scripts", []), "scripts", n)) if x],
            # The crawler stopped this body at its cap: the fields come from the first part only.
            "truncated": truncated,
            "basis": {"status": "observed", "content_type": "observed", "title": "observed", "forms": "observed"},
        })
        if len(records) > MAX_PAGES:
            raise ParseError(f"crawl output holds more than {MAX_PAGES} pages")
    if summary is None or type(summary.get("pages")) is not int or summary["pages"] != len(records):
        raise ParseError("crawl output has no summary, or the summary's page count does not match its pages")
    return records


MAX_PORTS = 65535 * 2


def merge_port(old: dict[str, Any], new: dict[str, Any], fields: Any) -> dict[str, Any]:
    """One port as two records describe it, the later one second, over `fields`.

    A record says only what its tool saw: a field it leaves out keeps what an
    earlier record said, so a sweep that finds the door open again never erases
    the service nmap identified there. When the port's state changed, what was
    said about the old state no longer holds, so nothing carries over. The
    graph and `knight assets` both read ports through this one rule.
    """
    same = new.get("state", old.get("state")) == old.get("state")
    out = {k: new[k] if k in new else (old.get(k) if same else None) for k in fields}
    if same and isinstance(old.get("basis"), dict) and isinstance(new.get("basis"), dict):
        out["basis"] = {**old["basis"], **new["basis"]}
    return out


def naabu_json_v1(data: bytes) -> list[dict[str, Any]]:
    """naabu JSON Lines: one open port per line. Only the address, port and protocol are read.

    naabu can print one port twice (once more with a MAC address), so a port
    is recorded once. Its records say only that the port answered: no
    service, product or version, so the graph keeps whatever nmap later
    finds on that port (graph.py).
    """
    if len(data) > MAX_INPUT:
        raise ParseError("naabu output is larger than the input cap")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ParseError("naabu output is not UTF-8") from exc
    seen: dict[tuple[str, int, str], dict[str, Any]] = {}
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except (ValueError, RecursionError) as exc:
            raise ParseError(f"naabu output line {n} is not JSON") from exc
        if not isinstance(item, dict):
            raise ParseError(f"naabu output line {n} is not an object")
        address, port, protocol = item.get("ip"), item.get("port"), item.get("protocol", "tcp")
        if not isinstance(address, str) or not address or len(address) > 64 or CONTROL.search(address):
            raise ParseError(f"naabu output line {n} has no usable address")
        if type(port) is not int or not 1 <= port <= 65535 or protocol not in ("tcp", "udp"):
            raise ParseError(f"naabu output line {n} has no valid port and protocol")
        seen.setdefault((address, port, protocol), {"address": address, "port": port, "protocol": protocol, "state": "open", "basis": {"state": "observed"}})
        if len(seen) > MAX_PORTS:
            raise ParseError("naabu output holds more ports than one host has")
    return [seen[k] for k in sorted(seen)]


PARSERS = {"nmap_xml_v1": nmap_xml_v1, "scrapling_crawl_v1": scrapling_crawl_v1, "naabu_json_v1": naabu_json_v1}
# Which run record field holds each parser's records: port records feed `knight assets` and the graph, pages feed `knight pages`.
RECORD_FIELD = {"nmap_xml_v1": "assets", "scrapling_crawl_v1": "pages", "naabu_json_v1": "assets"}


def parse(name: str, data: bytes) -> list[dict[str, Any]]:
    try:
        parser = PARSERS[name]
    except KeyError as exc:
        raise ParseError(f"no parser named {name!r}") from exc
    return parser(data)
