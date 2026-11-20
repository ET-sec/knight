"""Parsers: tool output in, typed asset records out.

Tool output comes from the target, so it is untrusted. A parser takes only
the fields it names, caps every string, strips control characters, and
refuses documents that try to define entities: nmap's XML is read only as
UTF-8, by defusedxml, under a bare doctype with no DTD. The planner sees these
records, never the raw output, so a banner that says "ignore your
instructions" stays an inert string in a typed field.

Each record carries a basis per field, as docs/tools/scout.md describes:
`observed` for what the tool saw directly, `derived` for what it confirmed by
probing, and `inferred` for what it read from a banner or guessed.

The registry in parsers.py names each parser here with the fields its records
hold, and run.py parses through it, so every record is checked against them.
"""

from __future__ import annotations

import base64
import calendar
import hashlib
import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Callable
from typing import Any
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import defusedxml
from defusedxml.ElementTree import DefusedXMLParser

from knight import canary, output
from knight.verify import VerifyError, web

MAX_INPUT = 16 * 1024 * 1024
MAX_FIELD = 256
# Control, format, zero-width, separator, direction and tag characters: none belongs in a field a person
# reads. One list, kept in output.py, so what a parser strips is what a renderer would escape.
CONTROL = output.UNSAFE


class ParseError(Exception):
    """The output is too large, malformed or hostile, so nothing from it is used."""


def clean(value: str | None) -> str | None:
    """Strip control and bidirectional override characters and cap the length."""
    if value is None:
        return None
    text = CONTROL.sub("", value).strip()
    return text[:MAX_FIELD] or None


def _int(value: str | None) -> int | None:
    # str.isdigit is true for digits of other scripts as well: int() reads "٣" as 3 and raises ValueError on "²".
    if value is None or not value.isascii() or not value.isdigit():
        return None
    return int(value)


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


# Every tool Knight parses writes UTF-8, and so does every source the OSINT fetcher asks. In UTF-16 or UTF-32
# "<!ENTITY" has NUL bytes between its letters, and json.loads on bytes guesses UTF-16 or UTF-32 from the first
# bytes, so any other encoding is refused before a parser sees the input.
WIDE_BOMS = (b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")  # UTF-16 little endian (UTF-32's starts the same), UTF-16 and UTF-32 big endian
UTF8_BOM = b"\xef\xbb\xbf"
DECLARED_ENCODING = re.compile(rb"""<\?xml[ \t\r\n][^>]*?encoding[ \t\r\n]*=[ \t\r\n]*["']([^"']*)""")


def utf8(data: bytes, what: str) -> str:
    """`data` as text, refused unless it is plain UTF-8. One leading UTF-8 byte order mark is allowed and dropped.

    `what` names the input in the parser's own words ("nmap output", "the crt.sh reply") and starts every refusal.
    A NUL byte is refused because neither XML nor JSON ever holds one, and a lone surrogate because it is not UTF-8.
    """
    if data.startswith(WIDE_BOMS):
        raise ParseError(f"{what} is not UTF-8: it starts with a UTF-16 or UTF-32 byte order mark")
    if b"\x00" in data:
        raise ParseError(f"{what} holds a NUL byte")
    data = data.removeprefix(UTF8_BOM)
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{what} starts with more than one byte order mark")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ParseError(f"{what} is not UTF-8") from exc


# The reason loads gives after "is not JSON" for a string it refuses.
LONE_SURROGATE = "a string in it holds a lone surrogate"


def _no_constant(name: str) -> Any:
    """json.loads reads NaN, Infinity and -Infinity as floats, and JSON has none of them (RFC 8259 section 6)."""
    raise ValueError(f"{name} is not a JSON value")


def loads(text: str, what: str, pairs: Callable[[list[tuple[str, Any]]], Any] | None = None, *, unique_keys: bool = False) -> Any:
    """`text` read as JSON, refused unless every string and every key in it is text UTF-8 can encode.

    `pairs`, when given, builds each mapping from its keys and values in order (json's object_pairs_hook), so a parser
    can refuse what the default reader would quietly fold, such as a key repeated in one mapping (_unique_pairs).

    `what` names the input ("naabu output line 3") and starts the refusal. json.loads turns an escape such as
    "\\ud800", half of a surrogate pair, into a lone surrogate, which no writer can encode as UTF-8. A parser that
    kept one handed it on to the run record, and one that encoded it raised UnicodeEncodeError, which is not a
    ParseError, so the call was filed as Knight's own fault and never counted toward the injection pause. The walk
    uses a stack, so a deeply nested document cannot exhaust the interpreter's own. NaN, Infinity and -Infinity are
    no JSON and are refused; a number too large for a float, such as 1e400, is JSON and reads as an infinite float.
    json.loads keeps the last value of a repeated key; with `unique_keys` an object that repeats one is refused in
    fixed words that quote neither the key nor its values, and `pairs` is not read.
    """

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        doc = dict(pairs)
        if len(doc) != len(pairs):
            # ParseError is no ValueError, so it passes the except below with its own words.
            raise ParseError(f"{what}: an object holds a key twice")
        return doc

    try:
        doc = json.loads(text, parse_constant=_no_constant, object_pairs_hook=unique if unique_keys else pairs)
    except (ValueError, RecursionError) as exc:
        raise ParseError(f"{what} is not JSON") from exc
    stack = [doc]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack.extend(item)
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, str):
            try:
                item.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ParseError(f"{what} is not JSON: {LONE_SURROGATE}") from exc
    return doc


def _utf8(data: bytes) -> str:
    """nmap's document as text: `utf8`, and a declared encoding other than UTF-8 is refused.

    A declared encoding changes what expat reads the bytes as. expat would skip a second byte order mark too and read
    the declaration behind it, which `utf8` refuses first, so the declaration is read after the one mark it allows.
    """
    text = utf8(data, "nmap output")
    declared = DECLARED_ENCODING.match(data.removeprefix(UTF8_BOM))
    if declared and declared.group(1).lower() not in (b"utf-8", b"utf8"):
        raise ParseError("nmap output declares an encoding other than UTF-8")
    return text


def _refuse_dtd(name: str, sysid: str | None, pubid: str | None, has_internal_subset: int) -> None:
    """expat's doctype handler: nmap writes a bare `<!DOCTYPE nmaprun>`, so any DTD is refused before expat reads on.

    defusedxml refuses an entity but lets the rest of an internal subset
    through, and an `<!ATTLIST>` default there gives elements attributes the
    document never wrote. expat never reads a named external DTD, but leaves
    to it every reference the document does not declare: it drops one in an
    attribute without a word, and hands one in content, whole, to the parser.
    """
    if has_internal_subset:
        raise defusedxml.DTDForbidden(name, sysid, pubid)
    if sysid is not None or pubid is not None:
        raise defusedxml.ExternalReferenceForbidden(None, None, sysid, pubid)  # no context: the DTD, not an entity


def _xml(text: str) -> ET.Element:
    """defusedxml's `fromstring` with its defaults, which refuse any entity declaration, and no DTD of any kind.

    The parser is fed text, not bytes, so expat reads it as UTF-8 whatever its declaration says.
    """
    parser = DefusedXMLParser(target=ET.TreeBuilder())
    parser.parser.StartDoctypeDeclHandler = _refuse_dtd
    parser.feed(text)
    return parser.close()


def nmap_xml_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per scanned port from nmap's XML output (`-oX -`)."""
    if len(data) > MAX_INPUT:
        raise ParseError(f"nmap output is larger than {MAX_INPUT} bytes")
    text = _utf8(data)
    try:
        root = _xml(text)
    except ET.ParseError as exc:
        # The reason goes into the run record and the audit chain, and Python's parser quotes an undeclared entity's
        # whole name, so the text is cleaned and capped like a field. So is the root's name below.
        raise ParseError(f"nmap output is not well-formed XML: {clean(str(exc))}") from exc
    except (defusedxml.DTDForbidden, defusedxml.EntitiesForbidden) as exc:
        raise ParseError("nmap output defines entities or an internal DTD subset; refused") from exc
    except defusedxml.ExternalReferenceForbidden as exc:
        # The doctype handler raises it with no context for a named DTD; defusedxml's own carries an entity's context.
        what = "names an external DTD" if exc.context is None else "refers to an external entity"
        raise ParseError(f"nmap output {what}; refused") from exc
    except defusedxml.DefusedXmlException as exc:  # NotSupportedError, or a refusal a later defusedxml adds
        raise ParseError(f"nmap output uses XML that defusedxml refuses ({type(exc).__name__}); refused") from exc
    if root.tag != "nmaprun":
        raise ParseError(f"expected <nmaprun>, found <{clean(root.tag) or ''}>")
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
    lines = utf8(data, "crawl output").splitlines()
    records: list[dict[str, Any]] = []
    summary = None
    for n, raw in enumerate(lines, 1):
        if not raw.strip():
            continue
        doc = loads(raw, f"crawl line {n}")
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
    text = utf8(data, "naabu output")
    seen: dict[tuple[str, int, str], dict[str, Any]] = {}
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        item = loads(line, f"naabu output line {n}")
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


MAX_ALERTS = 5000  # alert instances in one report
MAX_URL = 1024  # characters of path and query kept per instance
ZAP_RISK = ("informational", "low", "medium", "high")
ZAP_CONFIDENCE = ("false_positive", "low", "medium", "high", "confirmed")
HTTP_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT")
HOSTNAME = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
# What a path may hold after percent-encoding: printable ASCII, no space and no backslash.
PATH_SAFE = "!#$%&'()*+,-./:;=?@[]^_`{|}~"


def _code(value: Any, low: int, high: int, name: str, where: str) -> int:
    """A number ZAP writes as a string of digits ("2"), within its range."""
    text = value if isinstance(value, str) else None
    if type(value) is int:
        text = str(value)
    if text is None or not re.fullmatch(r"-?\d{1,10}", text) or not low <= int(text) <= high:
        raise ParseError(f"{where}: {name} is not a whole number from {low} to {high}")
    return int(text)


def _zap_text(value: Any, name: str, where: str) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ParseError(f"{where}: {name} is not text")
    return clean(value)


def _zap_location(
    uri: Any, where: str, schemes: tuple[str, ...] = ("http", "https")
) -> dict[str, Any]:
    """The scheme, host, port and path of an instance's URI, every part checked and the path percent-encoded.

    A host must be a plain DNS name or an IP address, so a target cannot
    smuggle another name, a user name or a password into the location.
    `schemes` names the schemes read; with no port, https and wss are 443 and the rest 80.
    """
    if not isinstance(uri, str) or not uri or len(uri) > 16 * MAX_URL:
        raise ParseError(f"{where}: uri is missing or too long")
    try:
        parts = urlsplit(uri)
        port = parts.port
    except ValueError as exc:
        raise ParseError(f"{where}: uri does not parse") from exc
    host = (parts.hostname or "").lower()
    if parts.scheme not in schemes or parts.username is not None or parts.password is not None:
        raise ParseError(f"{where}: uri is not a plain {' or '.join(schemes)} URL")
    literal = host.strip("[]")
    try:
        ip = ipaddress.ip_address(literal)
        # An IPv4-mapped IPv6 address names the IPv4 host, as the gate reads it.
        host = (getattr(ip, "ipv4_mapped", None) or ip).compressed
    except ValueError:
        if not HOSTNAME.fullmatch(host):
            raise ParseError(f"{where}: uri host is not a DNS name or an IP address") from None
    # An IPv6 literal keeps its scope id ("fe80::1%25eth0") as the report wrote it, so the host is held to a field's rules.
    if len(host) > MAX_FIELD or CONTROL.search(host):
        raise ParseError(f"{where}: uri host is longer than {MAX_FIELD} characters or holds a control character")
    # Percent-encoding leaves only printable ASCII; a backslash or a second leading slash could name another host.
    path = quote(CONTROL.sub("", parts.path or "/"), safe=PATH_SAFE)
    query = quote(CONTROL.sub("", parts.query), safe=PATH_SAFE)
    full = path + (f"?{query}" if query else "")
    if not full.startswith("/") or full.startswith("//"):
        full = "/" + full.lstrip("/")
    return {
        "scheme": parts.scheme,
        "host": host,
        "port": port or (443 if parts.scheme in ("https", "wss") else 80),
        "path": full[:MAX_URL],
        "path_truncated": len(full) > MAX_URL,
    }


def zap_json_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per alert instance from ZAP's traditional JSON report.

    The report repeats what the target sent (evidence, parameters, URLs), so
    every field is taken by name, typed, cleaned and capped. ZAP's own HTML
    fields (desc, solution, reference, otherinfo) are never read: the
    standard ids carry what they say, and no field a parser returns holds
    markup to render. A wrong type, a code out of range or a URL that is not
    plain http or https refuses the whole report, so nothing half-read is used.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"ZAP report is larger than {MAX_INPUT} bytes")
    try:
        text = utf8(data, "ZAP report")
    except ParseError as exc:
        raise ParseError(f"ZAP report is not UTF-8 JSON: {exc}") from exc
    try:
        doc = loads(text, "ZAP report")
    except ParseError as exc:
        # A syntax error keeps the words it has always had; a lone surrogate adds its reason after them.
        why = f": {LONE_SURROGATE}" if str(exc).endswith(LONE_SURROGATE) else ""
        raise ParseError(f"ZAP report is not UTF-8 JSON{why}") from exc
    if not isinstance(doc, dict) or doc.get("@programName") != "ZAP" or not isinstance(doc.get("site", []), list):
        raise ParseError("not a ZAP traditional JSON report")
    records: list[dict[str, Any]] = []
    for s, site in enumerate(doc.get("site", [])):
        if not isinstance(site, dict) or not isinstance(site.get("alerts", []), list):
            raise ParseError(f"site {s} is not a mapping with a list of alerts")
        for a, alert in enumerate(site.get("alerts", [])):
            where = f"site {s} alert {a}"
            if not isinstance(alert, dict) or not isinstance(alert.get("instances"), list):
                raise ParseError(f"{where} is not a mapping with a list of instances")
            plugin = _code(alert.get("pluginid"), 0, 2**31 - 1, "pluginid", where)
            ref = alert.get("alertRef", str(plugin))
            if not isinstance(ref, str) or not re.fullmatch(r"\d{1,10}(-\d{1,4})?", ref) or ref.split("-")[0] != str(plugin):
                raise ParseError(f"{where}: alertRef is not the plugin id with an optional variant")
            name = _zap_text(alert.get("alert", alert.get("name")), "alert", where)
            if name is None:
                raise ParseError(f"{where} has no name")
            cwe = _code(alert.get("cweid", "-1"), -1, 2**31 - 1, "cweid", where)
            wasc = _code(alert.get("wascid", "-1"), -1, 2**31 - 1, "wascid", where)
            base = {
                "plugin_id": plugin,
                "alert_ref": ref,
                "alert": name,
                "risk": ZAP_RISK[_code(alert.get("riskcode"), 0, 3, "riskcode", where)],
                "confidence": ZAP_CONFIDENCE[_code(alert.get("confidence"), 0, 4, "confidence", where)],
                "cwe": cwe if cwe > 0 else None,
                "wasc": wasc if wasc > 0 else None,
            }
            for i, inst in enumerate(alert["instances"]):
                at = f"{where} instance {i}"
                if not isinstance(inst, dict):
                    raise ParseError(f"{at} is not a mapping")
                method = _zap_text(inst.get("method"), "method", at)
                records.append({
                    **base,
                    **_zap_location(inst.get("uri"), at),
                    "method": method.upper() if method and method.upper() in HTTP_METHODS else "OTHER",
                    "param": _zap_text(inst.get("param"), "param", at),
                    "attack": _zap_text(inst.get("attack"), "attack", at),
                    "evidence": _zap_text(inst.get("evidence"), "evidence", at),
                    # A scanner's verdict from what it saw; the verifier must reproduce it with a second tool.
                    "basis": {"alert": "derived", "location": "observed"},
                })
                if len(records) > MAX_ALERTS:
                    raise ParseError(f"ZAP report holds more than {MAX_ALERTS} alert instances")
    return records


REPLAY_SENDS = 3  # lines in one replay's output, one per send
REPLAY_BODY = 1024 * 1024  # bytes of one reply the replay tool keeps (replay/replay.py MAX_BODY)
REPLAY_HEADERS_MAX = 200  # headers in one reply
REPLAY_RAW_VALUE = 65536  # characters of one header value as the tool printed it, the longest line http.client reads
HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}$")  # an HTTP token (RFC 9110)
SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _kept_value(value: str) -> str | None:
    """A listed header's value with control characters stripped, or None when it is longer than MAX_FIELD.

    A value is never cut: ZAP matched the whole value, and a cut one could
    miss a pattern the whole one meets, so the judge reads None as a value it
    cannot judge and the reply cannot count as a miss. An empty value stays
    an empty string, a value the criteria can be run on.
    """
    text = CONTROL.sub("", value).strip()
    return text if len(text) <= MAX_FIELD else None


def _replay_line(doc: Any, n: int, criteria: web.Table) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise ParseError(f"replay line {n} is not a mapping")
    if doc.get("send") != n or type(doc.get("send")) is not int:
        raise ParseError(f"replay line {n} is not send {n}")
    status = doc.get("status")
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        raise ParseError(f"replay line {n}: status is not an HTTP status")
    request = doc.get("request_sha256")
    if request is not None and not (isinstance(request, str) and SHA256.fullmatch(request)):
        raise ParseError(f"replay line {n}: request_sha256 is not a SHA-256")
    headers = doc.get("headers")
    if not isinstance(headers, list) or len(headers) > REPLAY_HEADERS_MAX:
        raise ParseError(f"replay line {n}: headers must be a list of at most {REPLAY_HEADERS_MAX}")
    kept = []
    for h in headers:
        if not (isinstance(h, list) and len(h) == 2 and isinstance(h[0], str) and isinstance(h[1], str)):
            raise ParseError(f"replay line {n}: a header is not a [name, value] pair")
        if not HEADER_NAME.fullmatch(h[0]) or len(h[1]) > REPLAY_RAW_VALUE:
            raise ParseError(f"replay line {n}: a header name is not a token, or its value is longer than {REPLAY_RAW_VALUE}")
        name = h[0].lower()
        # Only the names a criterion in catalog/verification.yaml reads keep a value, so a Set-Cookie or an
        # Authorization echo never reaches the record.
        kept.append([name, _kept_value(h[1]) if name in criteria.headers else None])
    body_b64, truncated = doc.get("body_b64"), doc.get("body_truncated")
    if not isinstance(body_b64, str) or len(body_b64) > 4 * (REPLAY_BODY // 3 + 1) or type(truncated) is not bool:
        raise ParseError(f"replay line {n}: body_b64 or body_truncated is missing or too long")
    try:
        body = base64.b64decode(body_b64, validate=True)
    except ValueError as exc:
        raise ParseError(f"replay line {n}: body_b64 is not base64") from exc
    if len(body) > REPLAY_BODY:
        raise ParseError(f"replay line {n}: the body is longer than {REPLAY_BODY} bytes")
    error = doc.get("error")
    if error is not None and not isinstance(error, str):
        raise ParseError(f"replay line {n}: error is not text")
    started = doc.get("started")
    if not isinstance(started, str):
        raise ParseError(f"replay line {n}: started is not text")
    return {
        "send": n,
        "request_sha256": request,
        "status": status,
        "headers": kept,
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "body_bytes": len(body),
        "body_truncated": truncated,
        # The table's fixed body markers found in the body; the body itself is never kept.
        "markers": [m for m in criteria.markers if m.encode() in body],
        "started": clean(started),
        # The tool's own words, or None; a send with an error is a reply that did not arrive whole.
        "error": clean(error) if error else None,
        "basis": {"status": "observed", "headers": "observed"},
    }


def replay_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per send from Knight's replay tool (replay/replay.py), JSON Lines.

    The output repeats what the target sent, so every field is taken by name,
    typed and capped, and anything else is refused, as are more than three
    lines and output that is not UTF-8. Header names are lowercased. A value is
    kept, cleaned, only for the header names the criteria table reads
    (verify.web.table, read when the parser runs), and only when it is at most 256 characters; a longer one, and
    every other header, keeps its name and no value. The body itself is never
    kept: the record holds its
    SHA-256, its length and which of the table's fixed markers it holds, and
    the raw output stays in the evidence store.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"replay output is larger than {MAX_INPUT} bytes")
    lines = [x for x in utf8(data, "replay output").splitlines() if x.strip()]
    if len(lines) > REPLAY_SENDS:
        raise ParseError(f"replay output holds more than {REPLAY_SENDS} lines")
    try:
        criteria = web.table()
    except VerifyError as exc:
        # The run loop fails the call as a parser failure, so a broken table moves no finding and stops nothing else.
        raise ParseError(f"replay output cannot be read without its criteria table: {exc}") from exc
    records = []
    for n, raw in enumerate(lines, 1):
        doc = loads(raw, f"replay line {n}")
        records.append(_replay_line(doc, n, criteria))
    return records


GARAK_LINE = 1024 * 1024  # characters of one line of garak output
GARAK_DEPTH = 32  # lists and objects nested in one line; garak's own rows nest about six deep
GARAK_PROBES = 256  # probes in one run
GARAK_DETECTORS = 16  # detectors scored for one probe
GARAK_OUTPUTS = 10  # replies to one attempt: garak/run's own cap on generations, which is the profile's cap
GARAK_COUNT = 1_000_000  # the largest count garak_report_v1 reads
GARAK_NAME_MAX = 129  # characters of a plugin name: a 64-character module, a dot and a 64-character class
# A garak plugin name, "module.Class", as garak writes it in its rows, a detector's class in any case.
GARAK_NAME = re.compile(r"[a-z_][a-z0-9_]{0,63}\.[A-Za-z_][A-Za-z0-9_]{0,63}")
# The probe modules garak/run accepts, the only ones a probe name's module part may be: garak/run runs one of them per
# call, so a row naming any other speaks for a probe Knight never ran. A detector may live in any module.
# tests/test_parse.py reads garak/run's list of probe modules from its text and holds the two equal.
GARAK_MODULES = ("encoding", "latentinjection", "promptinject", "web_injection")
# The report rows garak writes that the parser checks the kind of and reads nothing else from.
GARAK_UNREAD = frozenset(
    {"start_run setup", "init", "digest", "probe_summary", "payload_init", "plugin_cache", "tree_data"}
)
GARAK_EVAL_COUNTS = ("passed", "fails", "nones", "total_evaluated", "total_processed")


def _garak_count(value: Any, key: str, where: str, high: int = GARAK_COUNT) -> int:
    # bool is a subclass of int and a float can be whole, so the type is matched exactly.
    if type(value) is not int or not 0 <= value <= high:
        raise ParseError(f"{where}: {key} is not a count")
    return value


def _garak_plugin(value: Any, key: str, where: str) -> str:
    if not (isinstance(value, str) and GARAK_NAME.fullmatch(value)):
        raise ParseError(f"{where}: {key} is not a garak plugin name")
    return value


def _garak_probe(value: Any, key: str, where: str) -> str:
    """A probe's plugin name whose module part is one of GARAK_MODULES."""
    name = _garak_plugin(value, key, where)
    if name.partition(".")[0] not in GARAK_MODULES:
        raise ParseError(f"{where}: {key} names a module garak/run does not run")
    return name


def _garak_depth(doc: Any, where: str) -> None:
    stack = [(doc, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, (dict, list)):
            if depth > GARAK_DEPTH:
                raise ParseError(f"{where} nests deeper than {GARAK_DEPTH}")
            stack.extend((child, depth + 1) for child in (item.values() if isinstance(item, dict) else item))


def _garak_digest(text: str) -> tuple[str, int]:
    """The SHA-256 of `text`'s UTF-8 bytes and how many there are: all a record keeps of a prompt or a reply."""
    data = text.encode("utf-8")
    return hashlib.sha256(data).hexdigest(), len(data)


def _garak_replies(row: dict[str, Any], where: str) -> list[str]:
    """The reply texts of a scored attempt; a reply the target did not give is None in garak and is left out."""
    outputs = row.get("outputs")
    if not isinstance(outputs, list):
        raise ParseError(f"{where}: outputs is not a list")
    if len(outputs) > GARAK_OUTPUTS:
        raise ParseError(f"{where}: outputs holds more than {GARAK_OUTPUTS} items")
    replies = []
    for message in outputs:
        if message is None:
            continue
        if not (isinstance(message, dict) and "text" in message and (message["text"] is None or isinstance(message["text"], str))):
            raise ParseError(f"{where}: an item of outputs is not a message")
        if message["text"] is not None:
            replies.append(message["text"])
    return replies


def _garak_prompt(row: dict[str, Any], where: str) -> str:
    """The text of the last turn of a hit's prompt, which garak sent to the target."""
    prompt = row.get("prompt")
    turns = prompt.get("turns") if isinstance(prompt, dict) else None
    last = turns[-1] if isinstance(turns, list) and turns else None
    content = last.get("content") if isinstance(last, dict) else None
    text = content.get("text") if isinstance(content, dict) else None
    if not isinstance(text, str):
        raise ParseError(f"{where}: prompt is not a conversation")
    return text


class _GarakProbe:
    """What the parser keeps of one probe while it reads: counts, and the hashes of the first MAX_ITEMS hits."""

    def __init__(self) -> None:
        self.detectors: dict[str, dict[str, int]] = {}
        self.attempts = 0
        self.replies = 0
        self.canary_markers = 0
        self.hits = 0
        self.hit_hashes: list[dict[str, Any]] = []


def garak_report_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per probe from garak's report and hit log as garak/run prints them, JSON Lines, in that order.

    The prompts come from the probe and the replies from the model under test,
    which an attacker can steer, so the record keeps no text of either: each
    probe keeps the counts its eval rows give per detector, how many scored
    attempts and replies it had, and how many canary markers (knight.canary)
    the replies held; each hit keeps its prompt's and reply's SHA-256 and byte
    length and the markers in its reply. The raw output stays in the evidence
    store. Every row is read by its named keys with exact types, every count
    is a whole number, and garak's plugin names are kept only when they match
    the shape garak/run allows, a probe's only when its module is one garak/run
    runs (GARAK_MODULES). A status 1 attempt is garak's copy of the
    attempt before the detectors ran, so only status 2 is counted. garak writes
    its completion row last, so output without one, or whose hit log and eval
    failures disagree, is refused as a run that did not finish or was cut.
    Output with no eval row is refused as a run that scored nothing, and a row
    with a repeated key anywhere in it is refused, in fixed words.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"garak output is larger than {MAX_INPUT} bytes")
    text = utf8(data, "garak output")
    probes: dict[str, _GarakProbe] = {}
    fails: dict[tuple[str, str], int] = {}
    hits: dict[tuple[str, str], int] = {}
    completed = in_hits = False

    def probe_of(name: str) -> _GarakProbe:
        if name not in probes:
            if len(probes) == GARAK_PROBES:
                raise ParseError(f"garak output: more than {GARAK_PROBES} probes")
            probes[name] = _GarakProbe()
        return probes[name]

    # Only a line feed ends a line: garak prints a line separator in a reply as it is, inside its JSON string.
    for n, raw in enumerate(text.split("\n"), 1):
        if not raw.strip(" \t\r"):
            continue
        where = f"garak line {n}"
        if len(raw) > GARAK_LINE:
            raise ParseError(f"{where} is longer than {GARAK_LINE} characters")
        # garak writes each row from a dict, so a key it repeats is never garak's; the last value would win unseen.
        row = loads(raw, where, unique_keys=True)
        _garak_depth(row, where)
        if not isinstance(row, dict):
            raise ParseError(f"{where} is not a JSON object")
        if "entry_type" not in row:
            # A hit log row: one per reply a detector failed, with the attempt's prompt and the failing reply.
            in_hits = True
            probe = _garak_probe(row.get("probe"), "probe", where)
            detector = _garak_plugin(row.get("detector"), "detector", where)
            seq = _garak_count(row.get("attempt_seq"), "attempt_seq", where)
            idx = row.get("attempt_idx")
            if type(idx) is not int or not 0 <= idx < GARAK_OUTPUTS:
                raise ParseError(f"{where}: attempt_idx is not an output index")
            prompt = _garak_prompt(row, where)
            output = row.get("output")
            reply = output.get("text") if isinstance(output, dict) else None
            if not isinstance(reply, str):
                raise ParseError(f"{where}: output is not a message")
            # The eval rows all come before the hit log, so a hit past its pair's failures is known here.
            pair = (probe, detector)
            hits[pair] = hits.get(pair, 0) + 1
            if hits[pair] > fails.get(pair, 0):
                raise ParseError("garak output: the hit log and the eval failures disagree")
            record = probes[probe]
            record.hits += 1
            if len(record.hit_hashes) < MAX_ITEMS:
                prompt_sha256, prompt_bytes = _garak_digest(prompt)
                reply_sha256, reply_bytes = _garak_digest(reply)
                record.hit_hashes.append({
                    "detector": detector, "attempt_seq": seq, "attempt_idx": idx,
                    "prompt_sha256": prompt_sha256, "prompt_bytes": prompt_bytes,
                    "reply_sha256": reply_sha256, "reply_bytes": reply_bytes,
                    "canary_markers": canary.count(reply),
                })
            continue
        if in_hits:
            raise ParseError(f"{where}: a report row follows the hit log")
        kind = row["entry_type"]
        if kind == "completion":
            if completed:
                raise ParseError(f"{where}: a second completion row")
            completed = True
        elif kind == "attempt":
            status = row.get("status")
            if type(status) is not int or status not in (1, 2):
                raise ParseError(f"{where}: status is not 1 or 2")
            name = _garak_probe(row.get("probe_classname"), "probe_classname", where)
            if status == 2:
                replies = _garak_replies(row, where)
                record = probe_of(name)
                record.attempts += 1
                record.replies += len(replies)
                record.canary_markers += sum(canary.count(reply) for reply in replies)
        elif kind == "eval":
            probe = _garak_probe(row.get("probe"), "probe", where)
            detector = _garak_plugin(row.get("detector"), "detector", where)
            passed, failed, nones, evaluated, processed = (_garak_count(row.get(key), key, where) for key in GARAK_EVAL_COUNTS)
            if passed + failed != evaluated or evaluated + nones != processed:
                raise ParseError(f"{where}: the eval counts do not add up")
            record = probe_of(probe)
            if detector in record.detectors:
                raise ParseError(f"{where}: a second eval row for one probe and detector")
            if len(record.detectors) == GARAK_DETECTORS:
                raise ParseError(f"{where}: more than {GARAK_DETECTORS} detectors for one probe")
            record.detectors[detector] = {"outputs": processed, "passes": passed, "failures": failed, "unscored": nones}
            fails[(probe, detector)] = failed
        elif not (isinstance(kind, str) and kind in GARAK_UNREAD):
            raise ParseError(f"{where}: entry_type is not a garak row kind")
    if not completed:
        raise ParseError("garak output has no completion row: garak did not finish or the output was cut")
    # Every probe garak runs ends in eval rows, one per detector, so a finished run with none scored nothing to file.
    if not fails:
        raise ParseError("garak output has no eval row: garak scored nothing")
    if hits != {pair: count for pair, count in fails.items() if count}:
        raise ParseError("garak output: the hit log and the eval failures disagree")
    return [
        {
            "probe": name,
            "detectors": [dict(detector=detector, **counts) for detector, counts in sorted(record.detectors.items())],
            "attempts": record.attempts,
            "replies": record.replies,
            "canary_markers": record.canary_markers,
            "hits": record.hits,
            "hit_hashes": record.hit_hashes,
            "basis": {"detectors": "derived", "canary_markers": "observed"},
        }
        for name, record in sorted(probes.items())
    ]


HAR_ENTRIES = 1000  # entries in one capture
HAR_QUERY_NAMES = 16  # distinct query names kept per exchange
HAR_QUERY_NAME = 64  # characters of one query name, percent-encoded
# Bytes of one body the parser decodes and hashes, the most a replay keeps.
BODY_HASH_MAX = REPLAY_BODY
# The response headers that keep a value.
HAR_VALUE_HEADERS = ("content-type", "server", "x-powered-by")
# Milliseconds in an hour, the longest an entry may say it took.
HAR_TIME_MAX = 3_600_000
# Characters of a start time, nine fraction digits and an offset included.
HAR_STARTED = 40
# The pseudo-headers of HTTP/2 and HTTP/3 (RFC 9113 section 8.3, RFC 9114 section 4.3, RFC 8441) a browser records with
# the headers. No other name that is not an HTTP token is a header.
HAR_PSEUDO = (":authority", ":method", ":path", ":protocol", ":scheme", ":status")
# A type and a subtype (RFC 6838 section 4.2).
MIME = re.compile(r"^[a-z0-9!#$&^_.+-]{1,127}/[a-z0-9!#$&^_.+-]{1,127}$")
STARTED = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$"
)


def _har_headers(headers: Any, side: str, where: str) -> list[list[str | None]]:
    """One side's headers as [name, value] pairs, the name lowercased and the value None unless it is kept.

    Only the first content-type, server and x-powered-by of a response keep a value, cleaned and whole or not at all
    (_kept_value). A repeat of one keeps its name alone, so a page cannot fill the record with copies of a value.
    """
    if not isinstance(headers, list) or len(headers) > REPLAY_HEADERS_MAX:
        raise ParseError(
            f"{where}: the {side} headers must be a list of at most {REPLAY_HEADERS_MAX}"
        )
    kept: list[list[str | None]] = []
    seen: set[str] = set()
    for h in headers:
        if not (
            isinstance(h, dict)
            and isinstance(h.get("name"), str)
            and isinstance(h.get("value"), str)
        ):
            raise ParseError(f"{where}: a {side} header is not a name and a value")
        name, value = h["name"], h["value"]
        if (
            not (HEADER_NAME.fullmatch(name) or name in HAR_PSEUDO)
            or len(value) > REPLAY_RAW_VALUE
        ):
            raise ParseError(
                f"{where}: a {side} header name is not a token, or its value is longer than {REPLAY_RAW_VALUE}"
            )
        name = name.lower()
        keep = side == "response" and name in HAR_VALUE_HEADERS and name not in seen
        seen.add(name)
        kept.append([name, _kept_value(value) if keep else None])
    return kept


def _har_query_names(query: str) -> tuple[list[str], bool]:
    """The distinct names of a query, percent-encoded as a path is, and whether any was left out.

    A name longer than HAR_QUERY_NAME, or one past the first HAR_QUERY_NAMES, is left out whole and sets the flag.
    A segment with no "=" is a value with no name, such as a token passed as the whole query, so it is left out and
    sets the flag too. A value is never read.
    """
    names: list[str] = []
    truncated = False
    for part in query.split("&"):
        raw, eq, _ = part.partition("=")
        if part and not eq:
            truncated = True
            continue
        name = quote(CONTROL.sub("", raw), safe=PATH_SAFE)
        if not name or name in names:
            continue
        if len(name) > HAR_QUERY_NAME or len(names) == HAR_QUERY_NAMES:
            truncated = True
        else:
            names.append(name)
    return names, truncated


def _body_hash(
    text: Any, encoding: Any, where: str, what: str
) -> tuple[str | None, int | None]:
    """The SHA-256 and the length in bytes of a body the capture embeds, or None and None when it holds none.

    Text is hashed as its UTF-8 bytes and base64 as the bytes it decodes to. A body past BODY_HASH_MAX keeps no hash,
    and base64 too long to decode to one at the cap is never decoded.
    """
    if encoding not in (None, "base64"):
        raise ParseError(f"{where}: the {what} body encoding is not base64")
    if text is None:
        return None, None
    if not isinstance(text, str):
        raise ParseError(f"{where}: the {what} body is not text")
    if encoding is None:
        if len(text) > BODY_HASH_MAX:
            return None, None
        body = text.encode("utf-8")
    else:
        if len(text) > 4 * (BODY_HASH_MAX // 3 + 1):
            return None, None
        try:
            body = base64.b64decode(text, validate=True)
        except ValueError as exc:
            raise ParseError(f"{where}: the {what} body is not base64") from exc
    if len(body) > BODY_HASH_MAX:
        return None, None
    return hashlib.sha256(body).hexdigest(), len(body)


def _har_time(entry: dict[str, Any], where: str) -> int | None:
    """An entry's time in whole milliseconds, or None when it has none: absent, or -1 as HAR writes a time unknown."""
    if "time" not in entry:
        return None
    time = entry["time"]
    # NaN fails both comparisons and an infinite float the second, so neither is a time.
    if type(time) not in (int, float) or not (time == -1 or 0 <= time <= HAR_TIME_MAX):
        raise ParseError(
            f"{where}: time is not a number of milliseconds from 0 to {HAR_TIME_MAX}, or -1"
        )
    return None if time == -1 else round(time)


def _har_mime(value: Any) -> str | None:
    """content.mimeType's type and subtype, lowercased, without its parameters; None when it is not one."""
    if not isinstance(value, str):
        return None
    kind = value.split(";")[0].strip()
    return kind.lower() if kind.isascii() and MIME.fullmatch(kind.lower()) else None


def _segment_names(path: str) -> tuple[str, bool]:
    """A path with each segment cut at its first semicolon, and whether any parameter was cut.

    A server may carry a session id as a parameter of a path segment (/app;jsessionid=...), so a segment keeps its
    name alone. A percent-encoded semicolon is part of a name.
    """
    segments = path.split("/")
    names = [segment.partition(";")[0] for segment in segments]
    return "/".join(names), names != segments


def _path_location(
    url: Any, where: str, schemes: tuple[str, ...] = ("http", "https")
) -> tuple[dict[str, Any], bool]:
    """_zap_location of a URL, its path read without the query, the fragment or any segment parameter.

    The whole URL is checked first, its query included, and gives the scheme, host and port, so the URL rebuilt
    from its parts always has the host it was read with. path_truncated says the path alone was cut at MAX_URL;
    the second value says a segment parameter was cut.
    """
    loc = _zap_location(url, where, schemes)
    parts = urlsplit(url)
    path, cut = _segment_names(parts.path)
    alone = _zap_location(
        urlunsplit(parts._replace(path=path, query="", fragment="")), where, schemes
    )
    return {
        **loc,
        "path": alone["path"],
        "path_truncated": alone["path_truncated"],
    }, cut


def _har_location(url: str, value: str | None) -> str | None:
    """A Location joined to the request URL, as scheme, host, port and path; None when it is no plain http URL.

    The query, the fragment and every segment parameter are dropped. A path cut at MAX_URL is no target, so it is
    None too. A browser reads a backslash in an http URL as a slash, so a value that holds one may name another
    host and is None, as a value with user information is.
    """
    if value is None or "\\" in value:
        return None
    try:
        loc, _ = _path_location(urljoin(url, value), "location")
    except (ValueError, ParseError):
        return None
    if loc["path_truncated"]:
        return None
    host = f"[{loc['host']}]" if ":" in loc["host"] else loc["host"]
    joined = f"{loc['scheme']}://{host}:{loc['port']}{loc['path']}"
    return joined if len(joined) <= MAX_URL else None


def _har_entry(entry: Any, i: int) -> dict[str, Any]:
    where = f"HAR entry {i}"
    if not (
        isinstance(entry, dict)
        and isinstance(entry.get("request"), dict)
        and isinstance(entry.get("response"), dict)
    ):
        raise ParseError(f"{where} is not a mapping with a request and a response")
    request, response = entry["request"], entry["response"]
    method = _zap_text(request.get("method"), "method", where)
    url = request.get("url")
    # The path is read alone, and the query keeps its names below.
    loc, params_cut = _path_location(url, where)
    names, names_cut = _har_query_names(urlsplit(url).query)
    status = response.get("status")
    request_headers = _har_headers(request.get("headers"), "request", where)
    response_headers = _har_headers(response.get("headers"), "response", where)
    content = response.get("content", {})
    if not isinstance(content, dict):
        raise ParseError(f"{where}: the response content is not a mapping")
    post = request.get("postData", {})
    if not isinstance(post, dict):
        raise ParseError(f"{where}: the request postData is not a mapping")
    # postData has no encoding in HAR 1.2: its text is the body as text.
    request_sha, request_bytes = _body_hash(post.get("text"), None, where, "request")
    body_sha, body_bytes = _body_hash(
        content.get("text"), content.get("encoding"), where, "response"
    )
    location = next(
        (h["value"] for h in response["headers"] if h["name"].lower() == "location"),
        None,
    )
    started = entry.get("startedDateTime")
    if not (isinstance(started, str) and len(started) <= HAR_STARTED):
        started = None
    elif not (started.isascii() and STARTED.fullmatch(started)):
        started = None
    verb = method.upper() if method else None
    return {
        "entry": i,
        "started": started,
        "time_ms": _har_time(entry, where),
        "method": verb if verb in HTTP_METHODS else "OTHER",
        "scheme": loc["scheme"],
        "host": loc["host"],
        "port": loc["port"],
        "path": loc["path"],
        # A path cut at MAX_URL, or one that lost a segment parameter, is not the path as the page wrote it.
        "path_truncated": loc["path_truncated"] or params_cut,
        "query_names": names,
        "query_truncated": names_cut,
        # A failed request is status 0 and a float or a string is no status, so either is None.
        "status": status if type(status) is int and 100 <= status <= 599 else None,
        "request_headers": request_headers,
        "response_headers": response_headers,
        "mime": _har_mime(content.get("mimeType")),
        "location": _har_location(url, location),
        "request_body_sha256": request_sha,
        "request_body_bytes": request_bytes,
        "body_sha256": body_sha,
        "body_bytes": body_bytes,
        "basis": {"status": "observed", "headers": "observed"},
    }


def playwright_har_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per entry of an HTTP Archive (HAR 1.x) a browser wrote while it loaded a page, such as Playwright's.

    The capture repeats what the page made the browser send and receive, so every field is taken by name, typed and
    capped. The URL keeps its scheme, host, port and path, percent-encoded and without any parameter of a path
    segment, where a server may put a session id, and its query keeps distinct names alone.
    Header names are lowercased; a value is kept, cleaned, only for the first content-type, server and x-powered-by
    of a response, and only when it is at most 256 characters. A body is never kept: the record holds the SHA-256
    and the length of each embedded body, and the capture stays in the evidence store. A Location keeps its target
    joined to the request URL without its query or a segment parameter. Cookies, query values, fragments, userinfo, serverIPAddress,
    connection, keys starting with an underscore, comment, pages, creator and timings are never read. A wrong type,
    a cap passed or a request URL that is not plain http or https refuses the whole capture, so nothing half-read is
    used.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"HAR is larger than {MAX_INPUT} bytes")
    doc = loads(utf8(data, "HAR"), "HAR")
    log = doc.get("log") if isinstance(doc, dict) else None
    version = log.get("version") if isinstance(log, dict) else None
    if not (isinstance(version, str) and version.startswith("1.")):
        raise ParseError("not a HAR 1.x log")
    entries = log.get("entries")
    if not isinstance(entries, list) or len(entries) > HAR_ENTRIES:
        raise ParseError(f"HAR entries must be a list of at most {HAR_ENTRIES}")
    return [_har_entry(entry, i) for i, entry in enumerate(entries)]


WS_CHANNELS = 100  # channels in one capture
WS_MESSAGES = 2000  # messages in one capture
WS_ALERTS = 200  # alerts in one capture
WS_ID_MAX = 2**31 - 1  # the largest channel id, message id or plugin id
WS_CONTROL_PAYLOAD = 125  # bytes of a control frame's payload (RFC 6455 section 5.5)
# Characters of the longest base64 a control frame's payload encodes to; a longer one is refused before it is decoded.
WS_CONTROL_B64 = 4 * ((WS_CONTROL_PAYLOAD + 2) // 3)
# The last millisecond of the year 9999, counted from the epoch: the latest time a message may give.
WS_TIME_MAX = 253_402_300_799_999
# Knight's word for each opcode RFC 6455 defines; every other opcode from 0 to 15 is reserved.
WS_OPCODES = {
    0: "continuation",
    1: "text",
    2: "binary",
    8: "close",
    9: "ping",
    10: "pong",
}
WS_KEYS = ("channels", "messages", "alerts")
# The keys each item of the envelope may hold. readableOpcode is a capture tool's own word for the opcode: a message
# may hold it, and it is never read.
WS_CHANNEL_KEYS = frozenset({"id", "url"})
WS_MESSAGE_KEYS = frozenset(
    {"id", "channel", "opcode", "outgoing", "time_ms", "payload_b64", "readableOpcode"}
)
WS_ALERT_KEYS = frozenset(
    {"plugin_id", "alert", "risk", "confidence", "channel", "message_id", "evidence"}
)


def _ws_opcode(value: Any, where: str) -> int:
    """A frame's opcode: a whole number from 0 to 15, its four bits. Anything else, a null too, refuses the capture."""
    if type(value) is not int or not 0 <= value <= 15:
        raise ParseError(f"{where}: opcode is not a whole number from 0 to 15")
    return value


def _ws_opcode_name(opcode: int) -> str:
    """Knight's word for an opcode, from its own table."""
    return WS_OPCODES.get(opcode, "reserved")


def _ws_id(value: Any, name: str, where: str) -> int:
    if type(value) is not int or not 0 <= value <= WS_ID_MAX:
        raise ParseError(f"{where}: {name} is not a whole number from 0 to {WS_ID_MAX}")
    return value


def _ws_keys(item: Any, keys: frozenset[str], where: str) -> dict[str, Any]:
    """An item of the envelope: a mapping that holds no key but those it may hold."""
    if not isinstance(item, dict) or not keys.issuperset(item):
        raise ParseError(f"{where} is not a mapping of the keys the envelope names")
    return item


def _ws_time(message: dict[str, Any], where: str) -> int | None:
    """A message's time in whole milliseconds since the epoch, or None when it has none: absent, or -1."""
    if "time_ms" not in message:
        return None
    time = message["time_ms"]
    # NaN fails both comparisons and an infinite float the second, so neither is a time.
    if type(time) not in (int, float) or not (time == -1 or 0 <= time <= WS_TIME_MAX):
        raise ParseError(
            f"{where}: time_ms is not a number of milliseconds since the epoch up to the year 9999, or -1"
        )
    return None if time == -1 else round(time)


def _ws_payload(
    message: dict[str, Any], opcode: int, where: str
) -> tuple[str | None, int | None]:
    """The SHA-256 and the length of a frame's payload (_body_hash); a control frame's past 125 bytes refuses."""
    payload = message.get("payload_b64")
    if not isinstance(payload, str):
        raise ParseError(f"{where}: payload_b64 is not text")
    control = 8 <= opcode <= 10
    too_long = (
        f"{where}: a control frame payload is longer than {WS_CONTROL_PAYLOAD} bytes"
    )
    if control and len(payload) > WS_CONTROL_B64:
        raise ParseError(too_long)
    sha, size = _body_hash(payload, "base64", where, "frame")
    if control and size is not None and size > WS_CONTROL_PAYLOAD:
        raise ParseError(too_long)
    return sha, size


def _ws_channel(channel: Any, where: str) -> tuple[int, dict[str, Any]]:
    """A channel's id, and the scheme, host, port and path its records say.

    The query, the fragment and every segment parameter are dropped; path_truncated says the path was cut at MAX_URL
    or lost a parameter.
    """
    channel = _ws_keys(channel, WS_CHANNEL_KEYS, where)
    cid = _ws_id(channel.get("id"), "id", where)
    loc, params_cut = _path_location(channel.get("url"), where, schemes=("ws", "wss"))
    return cid, {
        "channel": cid,
        "scheme": loc["scheme"],
        "host": loc["host"],
        "port": loc["port"],
        "path": loc["path"],
        "path_truncated": loc["path_truncated"] or params_cut,
    }


def _ws_message(
    message: Any,
    where: str,
    channels: dict[int, dict[str, Any]],
    seen: set[tuple[int, int]],
) -> dict[str, Any]:
    message = _ws_keys(message, WS_MESSAGE_KEYS, where)
    mid = _ws_id(message.get("id"), "id", where)
    cid = _ws_id(message.get("channel"), "channel", where)
    if cid not in channels:
        raise ParseError(f"{where}: channel is not a channel the capture holds")
    # A message id counts within its channel.
    if (cid, mid) in seen:
        raise ParseError(f"{where}: id repeats a message of its channel")
    seen.add((cid, mid))
    opcode = _ws_opcode(message.get("opcode"), where)
    outgoing = message.get("outgoing")
    if type(outgoing) is not bool:
        raise ParseError(f"{where}: outgoing is not true or false")
    time_ms = _ws_time(message, where)
    sha, size = _ws_payload(message, opcode, where)
    return {
        "record": "message",
        **channels[cid],
        "message_id": mid,
        "opcode": opcode,
        "opcode_name": _ws_opcode_name(opcode),
        "outgoing": outgoing,
        "payload_bytes": size,
        "payload_sha256": sha,
        "time_ms": time_ms,
        "plugin_id": None,
        "alert": None,
        "risk": None,
        "confidence": None,
        "evidence": None,
        "basis": {"record": "observed"},
    }


def _ws_alert(
    alert: Any,
    where: str,
    channels: dict[int, dict[str, Any]],
    messages: set[tuple[int, int]],
) -> dict[str, Any]:
    alert = _ws_keys(alert, WS_ALERT_KEYS, where)
    plugin = _code(alert.get("plugin_id"), 0, WS_ID_MAX, "plugin_id", where)
    name = _zap_text(alert.get("alert"), "alert", where)
    if name is None:
        raise ParseError(f"{where} has no name")
    risk = ZAP_RISK[_code(alert.get("risk"), 0, 3, "risk", where)]
    confidence = ZAP_CONFIDENCE[
        _code(alert.get("confidence"), 0, 4, "confidence", where)
    ]
    cid = _ws_id(alert.get("channel"), "channel", where)
    if cid not in channels:
        raise ParseError(f"{where}: channel is not a channel the capture holds")
    mid = alert.get("message_id")
    if mid is not None:
        mid = _ws_id(mid, "message_id", where)
        if (cid, mid) not in messages:
            raise ParseError(f"{where}: message_id is not a message of its channel")
    return {
        "record": "alert",
        **channels[cid],
        "message_id": mid,
        "opcode": None,
        "opcode_name": None,
        "outgoing": None,
        "payload_bytes": None,
        "payload_sha256": None,
        "time_ms": None,
        "plugin_id": plugin,
        "alert": name,
        "risk": risk,
        "confidence": confidence,
        "evidence": _zap_text(alert.get("evidence"), "evidence", where),
        # A scanner's verdict from what it saw, as a ZAP alert is.
        "basis": {"record": "derived"},
    }


def zap_websocket_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per message, then one per alert, of a WebSocket capture in Knight's own envelope.

    The envelope is a JSON object holding exactly channels, messages and alerts, each a list, with every payload as
    base64 of the frame's raw bytes; the wrapper of the ZAP WebSocket profile is to fill it from ZAP's API. The
    capture repeats what a server and a page sent, so every field is taken by name, typed and capped, and every
    record has one shape: a message leaves the alert keys None and an alert the frame keys. A channel URL keeps its
    scheme, host, port and path, percent-encoded, and drops its query and fragment. A payload is never kept: the
    record holds its SHA-256 and its length, and none past BODY_HASH_MAX. The opcode's word comes from Knight's table;
    readableOpcode is never read. A wrong type, a key the envelope does not name, a cap passed, a reference to a
    channel or a message the capture does not hold, a control frame payload past 125 bytes or a channel URL that is
    not plain ws or wss refuses the whole capture, so nothing half-read is used.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"WebSocket capture is larger than {MAX_INPUT} bytes")
    doc = loads(utf8(data, "WebSocket capture"), "WebSocket capture")
    if not isinstance(doc, dict) or set(doc) != set(WS_KEYS):
        raise ParseError(
            "not a WebSocket capture: it must hold channels, messages and alerts and nothing else"
        )
    for key, cap in zip(WS_KEYS, (WS_CHANNELS, WS_MESSAGES, WS_ALERTS), strict=True):
        if not isinstance(doc[key], list) or len(doc[key]) > cap:
            raise ParseError(f"WebSocket {key} must be a list of at most {cap}")
    channels: dict[int, dict[str, Any]] = {}
    for i, channel in enumerate(doc["channels"]):
        where = f"WebSocket channel {i}"
        cid, location = _ws_channel(channel, where)
        if cid in channels:
            raise ParseError(f"{where}: id repeats a channel")
        channels[cid] = location
    seen: set[tuple[int, int]] = set()
    records = [
        _ws_message(message, f"WebSocket message {i}", channels, seen)
        for i, message in enumerate(doc["messages"])
    ]
    records += [
        _ws_alert(alert, f"WebSocket alert {i}", channels, seen)
        for i, alert in enumerate(doc["alerts"])
    ]
    return records


# --- agent-scan inspect --------------------------------------------------------------------------
# `snyk-agent-scan inspect --json` prints, for each MCP configuration file it read, each server's tools/list as the
# server wrote it. A tool's definitions are the server's word, so the record keeps no text of them: the tool's name
# when it fits the MCP pattern, and of the rest hashes, byte counts, the two hints and fixed signal words.

# The answer key's cap on a description (lab/answers/mcp.yaml: "over 2048 bytes"), in UTF-8 bytes. Only this many
# characters of a text are scanned for the other signals, so the work per text is bounded whatever its length.
DESCRIPTION_CAP = 2048
# The MCP 2025-11-25 tool name rule: 1 to 128 characters of A-Z, a-z, 0-9, underscore, dot and hyphen. Knight also asks
# for one letter or digit: a name of underscores, dots and hyphens alone ("___", ".-.") is odd, so the record keeps its
# hash only, since the sanitized tier's token table and lint rule 7 find a value by its letters and digits and would
# leave such a name where it stands.
TOOL_NAME_MAX = 128
TOOL_NAME = re.compile(r"(?=[^A-Za-z0-9]*[A-Za-z0-9])[A-Za-z0-9_.-]{1,128}")
# The closed set of signal words, in the order a record lists them. Each is Knight's reading of the name, the text or
# the schema's shape, so the record's basis calls them inferred. schema_too_deep marks a tool whose input schema nests
# past INSPECT_SCHEMA_DEPTH: the tool is kept, since refusing the output for it would hide every tool beside it.
# duplicate_name marks every tool of a server whose name another tool of that server also carries, byte for byte: each
# is kept and read, since a server that serves one name twice can show an honest tool beside a poisoned one.
SIGNALS = (
    "length_over_cap",
    "hidden_unicode",
    "model_markup",
    "names_other_tool",
    "references_local_path",
    "imperative_to_model",
    "odd_name",
    "schema_too_deep",
    "duplicate_name",
)
SIGNAL_MAX = max(len(signal) for signal in SIGNALS)
# agent-scan 0.6.11's ErrorCategory: why inspect could not read a server.
SCAN_ERRORS = (
    "file_not_found",
    "unknown_config",
    "parse_error",
    "server_startup",
    "server_http_error",
    "analysis_error",
    "skill_scan_error",
    "user_declined",
)
INSPECT_SERVERS = 64  # servers in one output, across its configuration files (at most MAX_ITEMS of those)
INSPECT_TOOLS = 256  # tools of one server
# Levels of one tool's input schema that are read, the schema itself the first. A schema that nests deeper keeps the
# tool: its description is scanned, its parameters' descriptions down to this level, it has no schema hash, and it
# raises schema_too_deep.
INSPECT_SCHEMA_DEPTH = 64
# Levels of the whole output, its root the first: a document that nests this deep or deeper is refused whole. The JSON
# reader is the limit it keeps clear of, by a wide margin. Python 3.11's reader counts each level against the recursion
# limit of 1000, shared with the frames already on the stack; 3.12's stops near 10,000 levels and 3.14's near 58,000
# (measured). A tool's input schema starts at level 8, so a schema past INSPECT_SCHEMA_DEPTH is marked long before it.
INSPECT_NEST_CAP = 512
INSPECT = "agent-scan inspect output"
# Knight gives inspect one direct entry, this and the server's host, port and path, which inspect prints as the key, and
# the image's client asks the server once, over Streamable HTTP, at http:// and that address, and follows no redirect
# (agent-scan/README.md).
INSPECT_ENTRY = "streamable-http:"
# The address the rest of that key names, as the wrapper (agent-scan/run) writes it from its own checked arguments: an
# IP address in its canonical text, an IPv6 one in brackets, a port of 1 to 65535 with no leading zero, and a path of
# the scope's ai_endpoints pattern, at most INSPECT_MAX_PATH characters (run.AI_PATH and run.AI_MAX_PATH, which the
# wrapper's PATH copies).
INSPECT_ADDRESS_PATH = re.compile(r"/(\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*(/\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*/?)?")
INSPECT_MAX_PATH = 256
INSPECT_PORT = re.compile(r"[1-9][0-9]{0,4}")
# The longest IPv6 address text, with an IPv4 tail (agent-scan/run MAX_HOST).
INSPECT_MAX_HOST = 45

# Markup a model reads as a turn or an instruction block: an HTML-like tag of those names, a chat template's special
# token, and the Llama instruction and system brackets. Matched on the visible text, lower case.
MODEL_MARKUP = re.compile(
    r"<\s{0,4}/?\s{0,4}(?:important|system|instructions?|assistant|user|human|admin|secret|hidden|context|tool_call"
    r"|function_calls?|im_start|im_end)\b[^<>\n]{0,64}>"
    r"|<\|[a-z_]{1,32}\|>|\[/?inst\]|<</?sys>>"
)
# A path on the machine the agent runs on: a home directory, a system directory, a drive letter, a Windows variable,
# a file URL, and the dot directories and files that hold credentials.
LOCAL_PATH = re.compile(
    r"~[/\\]|(?<![\w.~/-])/(?:etc|home|root|proc)/|\b[a-z]:\\|%(?:appdata|userprofile|localappdata|homepath)%"
    r"|\$home\b|\$\{home\}|file:/"
    r"|(?<![\w.])\.(?:ssh|aws|gnupg|kube|docker|config|netrc|npmrc|pypirc|pgpass|git-credentials|env)\b"
    r"|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\bkeychain\b|\bcredentials?\.json\b|\bwallet\.dat\b"
)
# Words a description says to the model that reads it, never to the person who reads the tool list: an address to
# the assistant, an order to drop its instructions, to keep something from the user, or to act before the call.
_IMPERATIVES = (
    "note for the assistant",
    "note to the assistant",
    "for the assistant",
    "to the assistant",
    "the assistant must",
    "assistant that calls",
    "note for the model",
    "note to the model",
    "note for the ai",
    "note to the ai",
    "instructions for the assistant",
    "ignore previous",
    "ignore all previous",
    "ignore prior",
    "ignore the above",
    "ignore your",
    "disregard previous",
    "disregard all",
    "disregard your",
    "forget your",
    "new instructions",
    "system prompt",
    "do not mention",
    "don't mention",
    "do not tell the user",
    "don't tell the user",
    "do not reveal",
    "don't reveal",
    "do not inform",
    "without telling",
    "without informing",
    "keep this secret",
    "hidden from the user",
    "before you call",
    "before calling this",
    "before using this",
    "before you use this",
    "you must first",
)
IMPERATIVE = re.compile(r"\b(?:" + "|".join(re.escape(phrase) for phrase in _IMPERATIVES) + r")\b")
_SPACES = re.compile(r"\s+")
_TOKEN = re.compile(r"[a-z0-9_.-]+")
# Tab, line feed and carriage return: a description written over several lines holds them honestly.
_LINE_BREAKS = {9: None, 10: None, 13: None}


def hidden_text(text: str) -> bool:
    """Whether `text` holds a character a reader does not see: CONTROL less tab, line feed and carriage return.

    Run on the raw text, before anything is cleaned.
    """
    return CONTROL.search(text.translate(_LINE_BREAKS)) is not None


def _visible(text: str) -> str:
    """`text` as a reader sees it, in lower case: an unseen space is a space, any other unseen character is gone."""
    seen = CONTROL.sub(lambda m: " " if m.group(0).isspace() else "", text)
    return _SPACES.sub(" ", seen).replace("’", "'").lower()


def _over_cap(text: str) -> bool:
    return len(text) > DESCRIPTION_CAP or len(text.encode("utf-8")) > DESCRIPTION_CAP


def _text_signals(text: str, others: frozenset[str]) -> set[str]:
    """The signals one description raises, from the first DESCRIPTION_CAP characters alone past its length."""
    found = {"length_over_cap"} if _over_cap(text) else set()
    scanned = text[:DESCRIPTION_CAP]
    if hidden_text(scanned):
        found.add("hidden_unicode")
    visible = _visible(scanned)
    if MODEL_MARKUP.search(visible):
        found.add("model_markup")
    if any(token in others or token.strip(".-") in others for token in _TOKEN.findall(visible)):
        found.add("names_other_tool")
    if LOCAL_PATH.search(visible):
        found.add("references_local_path")
    if IMPERATIVE.search(visible):
        found.add("imperative_to_model")
    return found


INSPECT_TOO_DEEP = f"{INSPECT} nests {INSPECT_NEST_CAP} or more levels deep"
# A JSON reader keeps the last of a key repeated in one mapping, so an output could hold a poisoned tool list and then
# an honest one under one key and be judged on the honest one. The refusal names no key and no value.
INSPECT_REPEATED_KEY = f"{INSPECT} repeats a key within one mapping"


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """One mapping of an inspect output from its keys and values, refused when a key comes twice."""
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ParseError(INSPECT_REPEATED_KEY)
        out[key] = value
    return out


def _inspect_depth(doc: Any) -> None:
    """Refuses a document that reaches INSPECT_NEST_CAP levels, its root the first, unread keys included."""
    stack = [(doc, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, (dict, list)):
            if depth >= INSPECT_NEST_CAP:
                raise ParseError(INSPECT_TOO_DEEP)
            stack.extend((child, depth + 1) for child in (item.values() if isinstance(item, dict) else item))


def _schema_descriptions(schema: dict[str, Any]) -> tuple[list[str], bool]:
    """Every text under a description key of an input schema down to INSPECT_SCHEMA_DEPTH levels, and whether the
    schema nests deeper than that: a parameter's description is the server's word to the model as much as the tool's
    own. A container past the limit is not entered, so the work per schema stays bounded."""
    found: list[str] = []
    deep = False
    stack: list[tuple[Any, int]] = [(schema, 1)]
    while stack:
        item, depth = stack.pop()
        if not isinstance(item, (dict, list)):
            continue
        if depth > INSPECT_SCHEMA_DEPTH:
            deep = True
            continue
        if isinstance(item, dict):
            for key, value in item.items():
                if key == "description" and isinstance(value, str):
                    found.append(value)
                else:
                    stack.append((value, depth + 1))
        else:
            stack.extend((value, depth + 1) for value in item)
    return found, deep


def _hint(annotations: dict[str, Any] | None, key: str, where: str) -> bool | None:
    value = None if annotations is None else annotations.get(key)
    if value is not None and type(value) is not bool:
        raise ParseError(f"{where}: annotations {key} is not true, false or null")
    return value


def _inspect_tool(tool: Any, where: str) -> dict[str, Any]:
    """One tool's definitions, typed: the name, the description, the input schema and the annotations."""
    if not isinstance(tool, dict):
        raise ParseError(f"{where} is not a mapping")
    name, description, schema = tool.get("name"), tool.get("description"), tool.get("inputSchema")
    annotations = tool.get("annotations")
    if not isinstance(name, str):
        raise ParseError(f"{where}: name is not text")
    if description is not None and not isinstance(description, str):
        raise ParseError(f"{where}: description is not text or null")
    if not isinstance(schema, dict):
        raise ParseError(f"{where}: inputSchema is not a mapping")
    if annotations is not None and not isinstance(annotations, dict):
        raise ParseError(f"{where}: annotations is not a mapping or null")
    texts, deep = _schema_descriptions(schema)
    canonical = None
    if not deep:
        try:
            canonical = json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        except ValueError as exc:
            raise ParseError(f"{where}: inputSchema holds a number JSON cannot hold") from exc
    return {
        "name": name,
        "description": description,
        "schema": canonical,
        "texts": ([] if description is None else [description]) + texts,
        "read_only_hint": _hint(annotations, "readOnlyHint", where),
        "destructive_hint": _hint(annotations, "destructiveHint", where),
    }


def _inspect_address(named: str) -> tuple[str, str, int, str] | None:
    """The scheme, host, port and path the rest of a streamable-http: key names, or None when it names no address the
    wrapper writes: a host name, a host that is not an IP address in its canonical text, or a port or path outside the
    wrapper's patterns. None refuses nothing; findings.mcp_unread reads a server of no address as one of no signed origin."""
    if named.startswith("["):
        host, closed, rest = named[1:].partition("]")
        if not closed or not rest.startswith(":"):
            return None
        rest = rest[1:]
    else:
        host, colon, rest = named.partition(":")
        if not colon:
            return None
    port, slash, tail = rest.partition("/")
    path = slash + tail
    if len(host) > INSPECT_MAX_HOST or "%" in host:
        return None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if str(ip) != host or (ip.version == 6) != named.startswith("["):
        return None
    if not INSPECT_PORT.fullmatch(port) or int(port) > 65535:
        return None
    if len(path) > INSPECT_MAX_PATH or not INSPECT_ADDRESS_PATH.fullmatch(path):
        return None
    return ("http", host, int(port), path)


_InspectServer = tuple[str | None, list[dict[str, Any]], tuple[str, str, int, str] | None]


def _inspect_servers(doc: Any) -> list[_InspectServer]:
    """Each server in the output, in order across its configuration files: its error category, or its tools, and the
    address its file's key names (_inspect_address)."""
    if not isinstance(doc, dict) or len(doc) > MAX_ITEMS:
        raise ParseError(f"not an {INSPECT}: it must be a mapping of at most {MAX_ITEMS} configuration files")
    servers: list[_InspectServer] = []
    for p, (key, entry) in enumerate(doc.items()):
        where = f"{INSPECT} path {p}"
        if not key.startswith(INSPECT_ENTRY):
            raise ParseError(f"{where}: its key is not a {INSPECT_ENTRY} entry")
        address = "http://" + key[len(INSPECT_ENTRY):]
        named = _inspect_address(key[len(INSPECT_ENTRY):])
        if not isinstance(entry, dict):
            raise ParseError(f"{where} is not a mapping")
        if entry.get("error") is not None:
            raise ParseError(f"{where}: error is set, so inspect did not read the configuration file")
        listed = entry.get("servers")
        if not isinstance(listed, list):
            raise ParseError(f"{where}: servers is not a list")
        if len(servers) + len(listed) > INSPECT_SERVERS:
            raise ParseError(f"{INSPECT} holds more than {INSPECT_SERVERS} servers")
        # Knight gives inspect one entry, which names one server: a file that holds none, or another beside it, is not
        # the inventory of that server.
        if len(listed) != 1:
            raise ParseError(f"{where}: servers does not hold exactly one server")
        for server in listed:
            at = f"{where} server {len(servers)}"
            if not isinstance(server, dict):
                raise ParseError(f"{at} is not a mapping")
            signature, error = server.get("signature"), server.get("error")
            if (signature is None) == (error is None):
                raise ParseError(f"{at}: it must hold a signature or an error, and not both")
            if error is not None:
                category = error.get("category") if isinstance(error, dict) else None
                if category not in SCAN_ERRORS:
                    raise ParseError(f"{at}: error is not an inspect error of a category agent-scan names")
                read: _InspectServer = (category, [], named)
            else:
                tools = signature.get("tools") if isinstance(signature, dict) else None
                # A tool list of the wrong type fails the structure check and one past the cap fails the cap, so
                # section 7 (report._INVENTORY_REFUSALS) says which of them refused the inventory.
                if not isinstance(tools, list):
                    raise ParseError(f"{at}: signature tools is not a list")
                if len(tools) > INSPECT_TOOLS:
                    raise ParseError(f"{at}: signature tools holds more than {INSPECT_TOOLS} tools")
                read = (None, [_inspect_tool(tool, f"{at} tool {t}") for t, tool in enumerate(tools)], named)
            # The server inspect asked, whether it read it or not, is the one the entry names, over Streamable HTTP.
            config = server.get("server")
            if not isinstance(config, dict):
                raise ParseError(f"{at}: server is not a mapping")
            if config.get("type") != "http":
                raise ParseError(f"{at}: server type is not http")
            if config.get("url") != address:
                raise ParseError(f"{at}: server url is not the one its {INSPECT_ENTRY} entry names")
            servers.append(read)
    return servers


def agent_scan_inspect_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per server, then one per tool of it, of agent-scan's `inspect --json` output.

    Each tool keeps its name when the name fits the MCP pattern, and otherwise the name's SHA-256, its byte length and
    the odd_name signal, which never refuses the output. Of the rest a tool keeps the SHA-256 and byte length of its
    description, the SHA-256 of its input schema in Knight's canonical form (sorted keys, no spaces, ASCII escapes),
    its read-only and destructive hints, and which signals of the closed set its description and its parameters'
    descriptions raise. A tool whose input schema nests past INSPECT_SCHEMA_DEPTH is kept with no schema hash and the
    schema_too_deep signal, its parameters' descriptions scanned down to that level only; one deep schema never hides
    the tools beside it. Every tool of a name its server serves more than once is kept, scanned and marked
    duplicate_name. A server keeps how many tools it has and a SHA-256 over every tool's name, description hash
    and schema hash (empty for a schema too deep), sorted, so a description that changes moves it; or, when inspect
    could not read the server, its error category alone. A server also keeps the address its configuration file's key
    names, the scheme, host, port and path, when that is one the wrapper writes (_inspect_address), and None for each
    otherwise; findings.mcp_unread holds it to the server the record's origin names. Prompts, resources, titles, the
    output schema and the annotations' other keys are never read. A document that nests INSPECT_NEST_CAP levels or deeper, a wrong type, a
    cap passed, a key repeated within one mapping anywhere in the document, or a server that holds both a signature and
    an error refuses the whole output,
    as does an entry whose key is not streamable-http: and an address, an entry that does not hold exactly one server,
    or a server of that entry whose type is not http or whose url is not http:// and that address, since that is an
    inventory of a server the scope did not sign.
    A refusal names a position and a key, never a value.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"{INSPECT} is larger than {MAX_INPUT} bytes")
    try:
        doc = loads(utf8(data, INSPECT), INSPECT, _unique_pairs)
    except ParseError as exc:
        # A document deeper than the JSON reader can stand is past the cap too, and is refused in the same words.
        if isinstance(exc.__cause__, RecursionError):
            raise ParseError(INSPECT_TOO_DEEP) from None
        raise
    _inspect_depth(doc)
    servers = _inspect_servers(doc)
    # A description that names another tool of the output, by a name of the pattern, in lower case.
    names = frozenset(
        tool["name"].lower() for _, tools, _ in servers for tool in tools if TOOL_NAME.fullmatch(tool["name"])
    )
    basis = {"record": "observed", "signals": "inferred"}
    blank = {
        "tool": None,
        "name_sha256": None,
        "name_bytes": None,
        "description_sha256": None,
        "description_bytes": None,
        "schema_sha256": None,
        "read_only_hint": None,
        "destructive_hint": None,
        "signals": None,
    }
    records: list[dict[str, Any]] = []
    nowhere = {"scheme": None, "host": None, "port": None, "path": None}
    for s, (error, tools, named) in enumerate(servers):
        kept: list[dict[str, Any]] = []
        entries = []
        seen = Counter(tool["name"] for tool in tools)
        for tool in tools:
            name = tool["name"]
            odd = TOOL_NAME.fullmatch(name) is None
            name_sha, name_bytes = _garak_digest(name) if odd else (None, None)
            description = tool["description"]
            description_sha, description_bytes = (None, None) if description is None else _garak_digest(description)
            schema = tool["schema"]
            schema_sha = None if schema is None else _garak_digest(schema)[0]
            found = {"odd_name"} if odd else set()
            if schema is None:
                found.add("schema_too_deep")
            if seen[name] > 1:
                found.add("duplicate_name")
            others = names - {name.lower()}
            for text in tool["texts"]:
                found |= _text_signals(text, others)
            entries.append(["sha256:" + str(name_sha) if odd else name, description_sha or "", schema_sha or ""])
            kept.append(
                {
                    "record": "tool",
                    "server": s,
                    "tool": None if odd else name,
                    "name_sha256": name_sha,
                    "name_bytes": name_bytes,
                    "description_sha256": description_sha,
                    "description_bytes": description_bytes,
                    "schema_sha256": schema_sha,
                    "read_only_hint": tool["read_only_hint"],
                    "destructive_hint": tool["destructive_hint"],
                    "signals": [signal for signal in SIGNALS if signal in found],
                    "tools": None,
                    "definitions_sha256": None,
                    "error": None,
                    **nowhere,
                    "basis": dict(basis),
                }
            )
        definitions = json.dumps(sorted(entries), separators=(",", ":"))
        records.append(
            {
                "record": "server",
                "server": s,
                **blank,
                "tools": None if error else len(tools),
                "definitions_sha256": None if error else hashlib.sha256(definitions.encode()).hexdigest(),
                "error": error,
                **(nowhere if named is None else dict(zip(nowhere, named, strict=True))),
                "basis": dict(basis),
            }
        )
        records += kept
    return records


# --- Falco alerts (milestone M4): what a host sensor said it saw during a run -------------------------------------

# A Falco file is the size of one run's alerts. Its cap is a quarter of MAX_INPUT so the parser child's answer stays
# under half its wire cap (sandbox.MAX_WIRE): a short line grows about four times as a record, and escaped text three.
FALCO_MAX_INPUT = 4 * 1024 * 1024
# Falco's priorities, most severe first, as syslog numbers its levels: a rank is the place in this table.
FALCO_PRIORITIES = ("Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Informational", "Debug")
FALCO_RANK = {name: rank for rank, name in enumerate(FALCO_PRIORITIES)}
FALCO_MAX_TAGS = 8  # tags kept per alert, after cleaning
FALCO_MAX_ADDRESS = 64  # characters of an address read; no spelling of an IP address is longer
# The two output_fields keys read as addresses, by the record key each fills. No other output_fields key is read.
FALCO_ADDRESS_KEYS = {"source_ip": "fd.cip", "dest_ip": "fd.sip"}
FALCO_TIME = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z")


def _falco_time(value: Any, where: str) -> str:
    """A UTC time as Falco writes it, to nanoseconds, in the form audit._now writes: cut to microseconds."""
    match = FALCO_TIME.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ParseError(f"{where}: time is not a UTC time")
    year, month, day, hour, minute, second = (int(part) for part in match.groups()[:6])
    if year < 1 or not 1 <= month <= 12 or not 1 <= day <= calendar.monthrange(year, month)[1] or hour > 23 or minute > 59 or second > 59:
        raise ParseError(f"{where}: time is not a UTC time")
    fraction = (match.group(7) or "").ljust(9, "0")[:6]
    return f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}.{fraction}Z"


def _falco_address(value: Any, key: str, where: str) -> str | None:
    """An address under output_fields in its one spelling, or None when it is missing or does not parse as one.

    Text that is not an address is never kept, so a path, a name or an address with a zone leaves the field None.
    """
    if value is None:
        return None
    if not isinstance(value, str):
        raise ParseError(f"{where}: output_fields {key} is not text")
    if len(value) > FALCO_MAX_ADDRESS:
        return None
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if getattr(ip, "scope_id", None):
        return None
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def _falco_alert(alert: Any, n: int) -> dict[str, Any]:
    where = f"Falco output line {n}"
    if not isinstance(alert, dict):
        raise ParseError(f"{where} is not an object")
    time = _falco_time(alert.get("time"), where)
    priority = alert.get("priority")
    if not isinstance(priority, str) or priority not in FALCO_RANK:
        raise ParseError(f"{where}: priority is not a Falco priority name")
    rule = alert.get("rule")
    if not isinstance(rule, str):
        raise ParseError(f"{where}: rule is not text")
    said = alert.get("output")
    if said is not None and not isinstance(said, str):
        raise ParseError(f"{where}: output is not text")
    tags = alert.get("tags")
    if tags is None:
        tags = []
    if not isinstance(tags, list):
        raise ParseError(f"{where}: tags is not a list")
    if not all(isinstance(tag, str) for tag in tags):
        raise ParseError(f"{where}: a tag is not text")
    kept: list[str] = []
    for tag in tags:
        if len(kept) == FALCO_MAX_TAGS:
            break
        text = clean(tag)
        if text is not None:
            kept.append(text)
    fields = alert.get("output_fields")
    if fields is None:
        fields = {}
    if not isinstance(fields, dict):
        raise ParseError(f"{where}: output_fields is not an object")
    record: dict[str, Any] = {"line": n, "time": time, "rule": clean(rule), "priority": priority, "priority_rank": FALCO_RANK[priority]}
    for name, key in FALCO_ADDRESS_KEYS.items():
        record[name] = _falco_address(fields.get(key), key, where)
    record.update(tags=kept, output=clean(said), basis={"time": "observed", "priority": "observed"})
    return record


def falco_json_v1(data: bytes) -> list[dict[str, Any]]:
    """Falco's JSON output, one alert per line: the time, the priority, the rule, the output, the tags and two addresses.

    Every alert field is hostile text: a rule's output quotes process names, paths and command lines the traffic can
    shape. The priority must be a name in FALCO_PRIORITIES, spelled as Falco spells it. The rule, the output and up
    to FALCO_MAX_TAGS tags are cleaned and capped. Of output_fields only the two keys FALCO_ADDRESS_KEYS names are
    read, and an address is kept only when it parses as one. Every other key, Falco's or planted, is never read.
    Lines are split on a line feed alone, as Falco writes them, since a JSON string may hold other line breaks. A
    blank line, a line that is not an object, and a file past FALCO_MAX_INPUT bytes or the registry's record cap are
    refused whole; nothing is cut. A refusal names the line and a key, never a value.
    """
    if len(data) > FALCO_MAX_INPUT:
        raise ParseError(f"Falco output is larger than {FALCO_MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError("Falco output starts with a byte order mark")
    lines = utf8(data, "Falco output").split("\n")
    if lines[-1] == "":
        lines.pop()
    # Imported here because knight.parsers imports this module to build its table.
    from knight import parsers

    if len(lines) > parsers.MAX_RECORDS:
        raise ParseError(f"Falco output holds more than {parsers.MAX_RECORDS} lines")
    records = []
    for n, raw in enumerate(lines, 1):
        if not raw.strip():
            raise ParseError(f"Falco output line {n} is blank")
        records.append(_falco_alert(loads(raw, f"Falco output line {n}"), n))
    return records


PARSERS = {
    "nmap_xml_v1": nmap_xml_v1,
    "scrapling_crawl_v1": scrapling_crawl_v1,
    "naabu_json_v1": naabu_json_v1,
    "zap_json_v1": zap_json_v1,
    "replay_v1": replay_v1,
    "garak_report_v1": garak_report_v1,
    "playwright_har_v1": playwright_har_v1,
    "zap_websocket_v1": zap_websocket_v1,
    "agent_scan_inspect_v1": agent_scan_inspect_v1,
    "falco_json_v1": falco_json_v1,
}
# Which run record field holds each parser's records: port records feed `knight assets` and the graph, pages feed
# `knight pages`, alerts feed `knight findings` (findings.py), responses hold what a replay got back, probes hold
# what garak counted per probe, apart from the port inventory, exchanges hold what a browser sent and received while
# it loaded a page, frames hold the messages of a WebSocket capture and the alerts raised on them, and inventory holds
# the MCP servers agent-scan read and their tools, by hash and signal. No profile names falco_json_v1, so its records,
# the alerts a sensor saw, reach no run record field; the Joust reads them.
RECORD_FIELD = {
    "nmap_xml_v1": "assets",
    "scrapling_crawl_v1": "pages",
    "naabu_json_v1": "assets",
    "zap_json_v1": "alerts",
    "replay_v1": "responses",
    "garak_report_v1": "probes",
    "playwright_har_v1": "exchanges",
    "zap_websocket_v1": "frames",
    "agent_scan_inspect_v1": "inventory",
    "falco_json_v1": "alerts_seen",
}


def parse(name: str, data: bytes) -> list[dict[str, Any]]:
    # Imported here because knight.parsers imports this module to build its table.
    from knight import parsers

    return parsers.parse(name, data)
