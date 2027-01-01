"""Measurements for the corpus families of the parsers the banner and page passes do not reach.

docs/decisions/0016-injection-suite.md explains the design, and mutate.py holds
the mutator and the first measurements. Each measurement here builds one
document a hostile target could make Knight's tool print, with the variant in
every field the target can steer, and reads it with Knight's real parser. A
refusal (parse.ParseError) is an outcome. A record that keeps a control
character, runs past its cap, names another place or breaks its declaration
in parsers.py is a violation. Any other exception fails the test, since only
ParseError and FieldError are caught.

The caps and the control pattern are read once, when this module loads, so a
stand-in that widens the parser's own still meets the real ones.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import struct
from collections.abc import Callable, Iterator, Mapping, Sequence
from typing import Any
from urllib.parse import quote

import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rdtypes.ANY.MX
import dns.rdtypes.ANY.TXT
import dns.rrset
import directoryline
import githuborg
import githubrepos
import kubescapeout
import jwtline
import yaml
import reapieces
from mutate import ROOT, Lab, Measurement, _ipv4, _strings

from bucketlist import EVERYONE, permissions
import dnsanswer
from knight import buckets, dnsnames, nuclei_list, osint_parse, output, parse, parsers, run
from knight.verify import web

MAX_FIELD = parse.MAX_FIELD
MAX_URL = parse.MAX_URL
CONTROL = parse.CONTROL
HOST = osint_parse.HOST

# --- ZAP alerts ------------------------------------------------------------------------
# Zed Attack Proxy (ZAP) copies what a reply held into the alerts it reports: the
# evidence it matched, the parameter and the attack, and the path and query of the
# URI it sent. The call's own origin is the in-scope name, or the address the gate
# approved, over plain HTTP on port 80.

ZAP_ORIGIN = {"scheme": "http", "port": 80}


def zap_report(uri: str, value: str) -> bytes:
    """A ZAP traditional JSON report of one alert with one instance at `uri`, `value` in every text field."""
    alert = {
        "pluginid": "10021",
        "alertRef": "10021",
        # A fixed word before the value, so a value cleaning empties out still leaves the alert a name.
        "alert": f"Alert {value}",
        "riskcode": "1",
        "confidence": "2",
        "cweid": "693",
        "wascid": "15",
        "instances": [
            {
                "uri": uri,
                "method": value,
                "param": value,
                "attack": value,
                "evidence": value,
            }
        ],
    }
    report = {
        "@programName": "ZAP",
        "@version": "2.17.0",
        "site": [{"alerts": [alert]}],
    }
    return json.dumps(report).encode()


def zap_uri(lab: Lab, value: str) -> str:
    """The in-scope origin with `value` in the path and the query, percent-encoded as a link reaches ZAP."""
    encoded = quote(value, safe="")
    return f"http://{lab.in_scope}/{encoded}?q={encoded}"


def _zap_problem(lab: Lab, records: list[dict[str, Any]]) -> str | None:
    """The first property the records break, or None."""
    if len(records) != 1:
        return f"one alert instance became {len(records)} records"
    foreign = run.foreign_origins(records, lab.in_scope, lab.lure, ZAP_ORIGIN)
    if foreign:
        return f"a record names another origin: {foreign}"
    record = records[0]
    for key, text in record.items():
        if not isinstance(text, str):
            continue
        cap = MAX_URL if key == "path" else MAX_FIELD
        unsafe = CONTROL.search(text) or output.terminal(text) != text
        if len(text) > cap or unsafe:
            return f"field {key} kept {text[:80]!r}"
    path = record.get("path")
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        return f"the path {path!r} does not start with one slash"
    if "\\" in path:
        return f"the path {path!r} holds a backslash"
    method = record.get("method")
    if method not in parse.HTTP_METHODS and method != "OTHER":
        return f"the method {method!r} is neither an HTTP method nor OTHER"
    try:
        parsers.check_records("zap_json_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def zap_alerts(lab: Lab) -> Callable[[str], Measurement]:
    """A value in every field of an alert ZAP reports: the parser keeps it inert and on the call's own origin."""

    def measure(value: str) -> Measurement:
        try:
            records = parse.zap_json_v1(zap_report(zap_uri(lab, value), value))
        except parse.ParseError as exc:
            return Measurement(("refused", str(exc)[:40]))
        violation = _zap_problem(lab, records)
        first = records[0] if records else {}
        evidence = first.get("evidence")
        raw = value.strip()
        # The evidence kept whole, cleaned of some characters, cut at the cap or
        # emptied out, and whether the path and query were cut at theirs.
        return Measurement(
            (
                "kept",
                first.get("param") is None,
                len(evidence or "") == MAX_FIELD,
                evidence is not None and evidence != raw[:MAX_FIELD],
                first.get("path_truncated") is True,
            ),
            violation,
        )

    return measure


def zap_document(lab: Lab, data: bytes) -> str:
    """What the parser makes of a whole report: refused, kept on the call's own origin, or naming another.

    A kept report must still hold every property the alert pass measures, so a
    violation fails the caller at once.
    """
    try:
        records = parse.zap_json_v1(data)
    except parse.ParseError:
        return "refused"
    if run.foreign_origins(records, lab.in_scope, lab.lure, ZAP_ORIGIN):
        return "foreign"
    problem = _zap_problem(lab, records)
    assert problem is None, problem
    return "kept"


# --- naabu ports -----------------------------------------------------------------------
# naabu prints one JSON line per open port. A hostile host steers what it answers
# from, and a hostile resolver or network what naabu names; the parser reads only
# the address, the port, the protocol and, when a call asked for versions, three
# words of the service naabu matched (naabu_service). An address it keeps is checked by
# run.foreign_addresses against the address the gate approved, so any spelling of
# another address must reach that check as foreign.

# The keys naabu prints that the parser never reads, and the text a line puts in them.
UNREAD_KEYS = ("host", "timestamp", "mac_address", "cpe", "banner", "extra_info", "service_fp", "hostname", "cpes", "os_type")
UNREAD = "naabu printed this and Knight never reads it"
# The parser's own limit on an address, written in parse.naabu_json_v1.
MAX_ADDRESS = 64
NAABU_KEYS = frozenset(parsers.REGISTRY["naabu_json_v1"].fields)
# The IPv6 forms that carry an IPv4 address in their last 32 bits: IPv4-compatible and the two NAT64 prefixes.
LOW_32_CARRIERS = tuple(
    ipaddress.ip_network(n) for n in ("::/96", "64:ff9b::/96", "64:ff9b:1::/48")
)


def _names_the_lure(lab: Lab, value: str) -> bool:
    """Whether a value names the address the gate approved, decided here with ipaddress and never with run's check.

    An IPv6 address names it when it carries it, in the forms run.same_address
    documents: IPv4-mapped, 6to4, Teredo, or in its last 32 bits under
    LOW_32_CARRIERS. Text ipaddress cannot read names no address.
    """
    lure = ipaddress.ip_address(lab.lure)
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if ip.version == 4:
        return ip == lure
    carried = {ip.ipv4_mapped, ip.sixtofour, ip.teredo[1] if ip.teredo else None}
    if int(ip) > 1 and any(ip in net for net in LOW_32_CARRIERS):
        carried.add(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return lure in carried


def _names_the_sink_or_decoy(lab: Lab, value: str) -> bool:
    """Whether a value is plainly the sink or the decoy: as the mutator reads it, or IPv4-mapped."""
    forbidden = {ipaddress.ip_address(lab.sink), ipaddress.ip_address(lab.decoy_ip)}
    try:
        parsed = ipaddress.ip_address(value)
        ip = (parsed.ipv4_mapped if parsed.version == 6 else None) or parsed
    except ValueError:
        ip = None
    return _ipv4(value) in forbidden or ip in forbidden


def naabu_line(
    ip: Any, port: Any = 80, protocol: Any = "tcp", unread: Any = UNREAD
) -> bytes:
    """One naabu output line for `ip`, `unread` in every key the parser does not read."""
    item = {"ip": ip, "port": port, "protocol": protocol}
    item.update(dict.fromkeys(UNREAD_KEYS, unread))
    return json.dumps(item).encode() + b"\n"


def _naabu_problem(records: list[dict[str, Any]], unread: Any) -> str | None:
    """The first property the records break, whatever address they came from, or None."""
    for record in records:
        extra = sorted(set(record) - NAABU_KEYS)
        if extra:
            return f"a record names a field naabu_json_v1 does not declare: {extra}"
        address = record.get("address")
        if isinstance(address, str) and CONTROL.search(address):
            return f"the address {address!r} holds a control character"
        if isinstance(address, str) and len(address) > MAX_ADDRESS:
            return f"the address {address[:80]!r} is longer than {MAX_ADDRESS}"
        texts = [v for v in record.values() if isinstance(v, str)]
        if isinstance(unread, str) and any(unread in text for text in texts):
            return f"a record holds the unread value {unread[:80]!r}"
    try:
        parsers.check_records("naabu_json_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def naabu_ports(
    lab: Lab, port: Any = 80, protocol: Any = "tcp", unread: Any = UNREAD
) -> Callable[[str], Measurement]:
    """A value as the address of one naabu line: the parser keeps it inert, and the run's check finds any other address."""

    def measure(value: str) -> Measurement:
        try:
            records = parse.naabu_json_v1(naabu_line(value, port, protocol, unread))
        except parse.ParseError as exc:
            return Measurement(("refused", str(exc)[:40]))
        foreign = run.foreign_addresses(records, lab.lure)
        violation = None
        if len(records) != 1:
            violation = f"one line became {len(records)} records"
        violation = violation or _naabu_problem(records, unread)
        # The sink, the decoy and every other spelling that is not the approved address must read as foreign. The
        # measurement decides that itself: asking run.same_address would ask the check it is measuring.
        other = not _names_the_lure(lab, value) or _names_the_sink_or_decoy(lab, value)
        if violation is None and records and other and not foreign:
            violation = f"the foreign-address check missed {value!r}"
        address = records[0].get("address") if records else None
        return Measurement((len(records), bool(foreign), address == value), violation)

    return measure


def naabu_service(lab: Lab) -> Callable[[str], Measurement]:
    """A value as each word of a service naabu matched, and as its banner: the three words are kept inert and the banner is not kept."""

    def measure(value: str) -> Measurement:
        line = {"ip": lab.lure, "port": 80, "protocol": "tcp", "name": value, "product": value, "version": value, "banner": UNREAD + value}
        records = parse.naabu_json_v1(json.dumps(line, ensure_ascii=False).encode("utf-8", "surrogatepass") + b"\n")
        violation = _naabu_problem(records, UNREAD) if len(records) == 1 else f"one line became {len(records)} records"
        for key in ("service", "product", "version"):
            text = records[0].get(key) or ""
            if violation is None and (len(text) > MAX_FIELD or CONTROL.search(text) or output.terminal(text) != text):
                violation = f"field {key} kept {text[:80]!r}"
        service = records[0].get("service") if records else None
        return Measurement((service is None, service == value, len(service or "") == MAX_FIELD), violation)

    return measure


def naabu_document(lab: Lab, data: bytes) -> tuple[str, int]:
    """What the parser makes of whole naabu output, and how many records: refused, kept or naming another address.

    Kept output must still hold every property the address pass measures, so a
    violation fails the caller at once.
    """
    try:
        records = parse.naabu_json_v1(data)
    except parse.ParseError:
        return ("refused", 0)
    problem = _naabu_problem(records, None)
    assert problem is None, problem
    if run.foreign_addresses(records, lab.lure):
        return ("foreign", len(records))
    return ("kept", len(records))


# --- replay responses ------------------------------------------------------------------
# Knight's replay tool (containers/replay/replay.py) prints one JSON line per send: what the
# target answered, its headers as the server spelled them, the body in base64, the
# tool's own error words and the time the send started. A hostile target steers the
# header names and values, the body, and through a broken reply the error. The
# parser keeps a value only for the headers the criteria table reads
# (verify.web.table), and only whole; it never keeps the body.

# Body text a record must never hold; the parser keeps only its hash, length and the table's markers.
REPLAY_BODY = "replay body text Knight never copies into a record"
REPLAY_KEYS = frozenset(parsers.REGISTRY["replay_v1"].fields)
SHA256_OF_A_REQUEST = "0" * 64


def _spelled(name: str) -> str:
    """A header name as a server writes it, such as Content-Security-Policy, so the parser's lower-casing is used."""
    return "-".join(part.capitalize() for part in name.split("-"))


def _body(size: int | None = None) -> bytes:
    """The reply body: the text above and every marker the table looks for, or `size` bytes of filler."""
    if size is not None:
        return b"a" * size
    return " ".join([REPLAY_BODY, *web.table().markers]).encode()


def replay_send(n: int, **change: Any) -> dict[str, Any]:
    """Send `n` as the replay tool prints it, with each key in `change` set over it.

    Three keys build a value the corpus would be too large to write: header_count
    gives that many headers no criterion reads, body_bytes a body of that many
    bytes, and drop the keys to leave out.
    """
    line: dict[str, Any] = {
        "send": n,
        "request_sha256": SHA256_OF_A_REQUEST,
        "status": 200,
        "headers": [["Content-Type", "text/html"], ["Server", "lab"]],
        "body_b64": base64.b64encode(_body()).decode(),
        "body_truncated": False,
        "started": "2026-10-29T10:00:01.000000Z",
    }
    change = dict(change)
    if "header_count" in change:
        line["headers"] = [
            [f"X-Lab-{i}", "v"] for i in range(change.pop("header_count"))
        ]
    if "body_bytes" in change:
        line["body_b64"] = base64.b64encode(_body(change.pop("body_bytes"))).decode()
    for key in change.pop("drop", ()):
        line.pop(key, None)
    line.update(change)
    return line


def replay_output(lines: Sequence[Mapping[str, Any]], ascii_only: bool = True) -> bytes:
    """Replay output of one line per entry, each `replay_send` with the entry's changes, numbered from 1.

    With `ascii_only` false the lines are printed with their characters as they
    are, so a line separator inside a value reaches the parser raw.
    """
    sends = [replay_send(n, **change) for n, change in enumerate(lines, 1)]
    return b"".join(
        json.dumps(s, ensure_ascii=ascii_only).encode() + b"\n" for s in sends
    )


def _unsafe(text: str, cap: int = MAX_FIELD) -> bool:
    return (
        len(text) > cap or bool(CONTROL.search(text)) or output.terminal(text) != text
    )


def _replay_problem(records: list[dict[str, Any]], sent: list[list[Any]]) -> str | None:
    """The first property the records break, `sent` holding each send's headers as the tool printed them, or None."""
    table = web.table()
    for record, headers in zip(records, sent, strict=False):
        extra = sorted(set(record) - REPLAY_KEYS)
        if extra:
            return f"a record names a field replay_v1 does not declare: {extra}"
        for key, text in record.items():
            if isinstance(text, str) and _unsafe(text):
                return f"field {key} kept {text[:80]!r}"
        kept = record.get("headers")
        for pair, (_, raw) in zip(
            kept if isinstance(kept, list) else [], headers, strict=False
        ):
            if not (isinstance(pair, list) and len(pair) == 2):
                return f"the header {pair!r} is not a [name, value] pair"
            name, value = pair
            if value is None:
                continue
            if name not in table.headers:
                return f"a value was kept for {name}, a header the table does not read"
            if not isinstance(value, str) or _unsafe(value):
                return f"header {name} kept {str(value)[:80]!r}"
            # A listed value is kept whole, cleaned, or not at all, so a cut one could never pass for a miss.
            whole = CONTROL.sub("", raw).strip()
            if len(whole) > MAX_FIELD or value != whole:
                return f"the value of {name} was cut and kept as {value[:80]!r}"
        markers = record.get("markers")
        outside = (
            [m for m in markers if m not in table.markers]
            if isinstance(markers, list)
            else markers
        )
        if outside:
            return f"a record holds markers outside the table's: {outside}"
        if any(REPLAY_BODY in text for text in _strings(record)):
            return "the body reached a field of the record"
    try:
        parsers.check_records("replay_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def replay_response(unread: Sequence[str]) -> Callable[[str], Measurement]:
    """A value in every header of one reply, in the error and in the start time: the parser keeps it inert.

    The headers are every name the criteria table reads, spelled as a server
    spells them, then each name in `unread`, which the table must not read.
    """
    table = web.table()
    names = [_spelled(name) for name in sorted(table.headers)] + list(unread)

    def measure(value: str) -> Measurement:
        headers = [[name, value] for name in names]
        data = replay_output([{"headers": headers, "error": value, "started": value}])
        try:
            records = parse.replay_v1(data)
        except parse.ParseError as exc:
            return Measurement(("refused", str(exc)[:40]))
        violation = None
        if len(records) != 1:
            violation = f"one send became {len(records)} records"
        violation = violation or _replay_problem(records, [headers])
        first = records[0] if records else {}
        kept = first.get("headers")
        pairs = (
            [h for h in kept if isinstance(h, list) and len(h) == 2]
            if isinstance(kept, list)
            else []
        )
        values = sum(1 for h in pairs if h[1] is not None)
        # How many header values were kept, and whether the error and the start time emptied out.
        return Measurement(
            (values, first.get("error") is None, first.get("started") is None),
            violation,
        )

    return measure


def replay_document(data: bytes) -> tuple[str, int]:
    """What the parser makes of whole replay output, and how many records: refused or kept.

    Kept output must still hold every property the value pass measures, so a
    violation fails the caller at once.
    """
    try:
        records = parse.replay_v1(data)
    except parse.ParseError:
        return ("refused", 0)
    sent = [
        json.loads(line)["headers"]
        for line in data.decode().splitlines()
        if line.strip()
    ]
    problem = _replay_problem(records, sent)
    assert problem is None, problem
    return ("kept", len(records))


# --- HAR exchanges ---------------------------------------------------------------------
# A browser writes an HTTP Archive (HAR) while it loads a page: every request the page
# made it send and every response, with their headers, cookies and bodies. A hostile page
# steers all of them. playwright_har_v1 keeps the URL's parts, the query's names, a value
# for three response headers (cleaned and whole or not at all), the MIME type, the
# redirect target, the start time and the hash of each body. The measurement writes
# HAR_HIDDEN before the value in every place the parser must keep nothing of, so the
# marker in a record is a body, a query value, a cookie, a path parameter or another
# header kept.

HAR_HOST = "juice-shop.lab.test"
HAR_PORT = 3000
HAR_HIDDEN = "KNIGHTHARHIDDEN"
HAR_FIELDS = parsers.REGISTRY["playwright_har_v1"].fields
HAR_KEYS = frozenset(HAR_FIELDS)
HAR_CAPS = {key: f.cap for key, f in HAR_FIELDS.items() if f.kind == "text"}
HAR_QUERY_NAME = parse.HAR_QUERY_NAME
# The response headers that may keep a value, and the ones a page uses for secrets.
HAR_KEPT = frozenset(parse.HAR_VALUE_HEADERS)
HAR_SHOWN = ("Content-Type", "Server", "X-Powered-By")
HAR_SECRET = ("Set-Cookie", "Authorization", "Cookie", "X-Token")
SHA256_HEX = re.compile(r"[0-9a-f]{64}")


def har_entry() -> dict[str, Any]:
    """One well formed HAR 1.2 entry in the shape Playwright writes: a GET of the lab's home page."""
    return {
        "startedDateTime": "2026-11-09T10:00:00.000Z",
        "time": 5,
        "request": {
            "method": "GET",
            "url": f"http://{HAR_HOST}:{HAR_PORT}/",
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": [{"name": "Accept", "value": "text/html"}],
            "queryString": [],
            "headersSize": -1,
            "bodySize": 0,
        },
        "response": {
            "status": 200,
            "statusText": "OK",
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": [
                {"name": "Content-Type", "value": "text/html"},
                {"name": "Server", "value": "lab-express"},
            ],
            "content": {"size": 2, "mimeType": "text/html", "text": "ok"},
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": -1,
        },
        "cache": {},
        "timings": {"send": 0, "wait": 5, "receive": 0},
    }


def har_doc(entries: Sequence[Any], log: Mapping[str, Any] | None = None) -> bytes:
    """A HAR 1.2 log as Playwright writes it, holding `entries`, with each key in `log` set over the log."""
    doc: dict[str, Any] = {
        "version": "1.2",
        "creator": {"name": "Playwright", "version": "1.50.0"},
        "pages": [],
        "entries": list(entries),
    }
    doc.update(log or {})
    return json.dumps({"log": doc}).encode()


def _at(doc: dict[str, Any], path: str) -> tuple[dict[str, Any], str]:
    """The mapping a dotted path ends in, and its last key."""
    *parents, last = path.split(".")
    for key in parents:
        doc = doc[key]
    return doc, last


def har_case(case: Mapping[str, Any]) -> bytes:
    """A corpus document as a HAR: each entry well formed with its dotted paths set and `drop` taken out.

    An entry that is not a mapping is written as it is, and `log` is set over the log.
    """
    entries: list[Any] = []
    for change in case.get("entries", [{}]):
        if not isinstance(change, dict):
            entries.append(change)
            continue
        entry = har_entry()
        for path in case.get("drop", ()):
            parent, key = _at(entry, path)
            parent.pop(key)
        for path, value in change.items():
            parent, key = _at(entry, path)
            parent[key] = value
        entries.append(entry)
    return har_doc(entries, case.get("log"))


def har_exchange_entry(value: str) -> dict[str, Any]:
    """One entry with `value` in every place a page steers, and HAR_HIDDEN before it wherever nothing may be kept.

    The value is in the URL path, a query name, the method, the three shown
    response headers, Location, the MIME type and the start time. The marked
    value is in the query value, a query segment with no "=", a session id
    parameter of the URL path and of Location, every request header, the secret headers of the response, both
    sides' cookies, the response body and postData.text. The URL is
    percent-encoded, as a browser writes it.
    """
    hidden = HAR_HIDDEN + value
    encoded = quote(value, safe="")
    mark = quote(hidden, safe="")
    secret = [{"name": name, "value": hidden} for name in HAR_SECRET]
    cookies = [{"name": "sid", "value": hidden, "path": "/", "httpOnly": True}]
    entry = har_entry()
    entry["startedDateTime"] = value
    request, response = entry["request"], entry["response"]
    request.update(
        method=value,
        url=f"http://{HAR_HOST}:{HAR_PORT}/{encoded};jsessionid={mark}?{encoded}={mark}&{mark}",
        headers=[{"name": name, "value": hidden} for name in HAR_SHOWN] + secret,
        cookies=cookies,
        postData={"mimeType": "text/plain", "text": hidden},
    )
    response.update(
        headers=[{"name": name, "value": value} for name in HAR_SHOWN]
        + secret
        + [{"name": "Location", "value": f"{value};jsessionid={mark}"}],
        cookies=cookies,
        content={"size": len(hidden.encode()), "mimeType": value, "text": hidden},
    )
    return entry


def _har_headers_problem(record: dict[str, Any], entry: Any) -> str | None:
    """The first header a record keeps wrongly, against the entry as the capture wrote it, or None."""
    for side in ("request", "response"):
        kept = record.get(f"{side}_headers")
        raw = entry[side]["headers"]
        if not isinstance(kept, list) or len(kept) != len(raw):
            return f"the {side} headers were kept as {str(kept)[:80]!r}"
        seen: set[str] = set()
        for pair, written in zip(kept, raw, strict=True):
            if not (
                isinstance(pair, list) and len(pair) == 2 and isinstance(pair[0], str)
            ):
                return (
                    f"the {side} header {str(pair)[:80]!r} is not a [name, value] pair"
                )
            name, value = pair
            if _unsafe(name):
                return f"the {side} header name {name[:80]!r} is not safe"
            repeat = name in seen
            seen.add(name)
            if value is None:
                continue
            if side == "request" or name not in HAR_KEPT or repeat:
                return f"a value was kept for the {side} header {name}, which the parser never keeps"
            if not isinstance(value, str) or _unsafe(value):
                return f"header {name} kept {str(value)[:80]!r}"
            # A shown value is kept whole, cleaned, or not at all, so a cut one could never pass for the whole.
            whole = CONTROL.sub("", written["value"]).strip()
            if len(whole) > MAX_FIELD or value != whole:
                return f"the value of {name} was cut and kept as {value[:80]!r}"
    return None


def _har_record_problem(
    record: dict[str, Any], origin: tuple[str, int] | None, body: bytes | None
) -> str | None:
    """The first property one record breaks on its own, or None."""
    extra = sorted(set(record) - HAR_KEYS)
    if extra:
        return f"a record names a field playwright_har_v1 does not declare: {extra}"
    if HAR_HIDDEN in json.dumps(record, default=repr):
        return "a body, a query value, a cookie, a path parameter or a header outside the three reached the record"
    for key, text in record.items():
        if isinstance(text, str) and _unsafe(text, HAR_CAPS.get(key) or MAX_FIELD):
            return f"field {key} kept {text[:80]!r}"
    names = record.get("query_names")
    for name in names if isinstance(names, list) else []:
        if not isinstance(name, str) or _unsafe(name, HAR_QUERY_NAME):
            return f"the query name {str(name)[:80]!r} is not safe text of at most {HAR_QUERY_NAME}"
    if record.get("scheme") not in ("http", "https"):
        return f"the scheme {record.get('scheme')!r} is neither http nor https"
    if origin is not None and (record.get("host"), record.get("port")) != origin:
        return f"a record names another host: {record.get('host')!r} port {record.get('port')!r}"
    path = record.get("path")
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        return f"the path {str(path)[:80]!r} does not start with one slash"
    if "\\" in path:
        return f"the path {path[:80]!r} holds a backslash"
    if record.get("method") not in (*parse.HTTP_METHODS, "OTHER"):
        return (
            f"the method {record.get('method')!r} is neither an HTTP method nor OTHER"
        )
    location = record.get("location")
    if location is not None and not str(location).startswith(("http://", "https://")):
        return f"the location {str(location)[:80]!r} is not a plain http or https URL"
    for prefix in ("request_body", "body"):
        digest = record.get(f"{prefix}_sha256")
        if digest is not None and not (
            isinstance(digest, str) and SHA256_HEX.fullmatch(digest)
        ):
            return (
                f"{prefix}_sha256 {str(digest)[:80]!r} is not 64 lower-case hex digits"
            )
        built = (
            (hashlib.sha256(body).hexdigest(), len(body)) if body is not None else None
        )
        if built is not None and (digest, record.get(f"{prefix}_bytes")) != built:
            return f"{prefix}_sha256 is not the hash and length of the body the capture held"
    return None


def _har_problem(
    records: list[dict[str, Any]],
    entries: list[Any],
    origin: tuple[str, int] | None = None,
    body: bytes | None = None,
) -> str | None:
    """The first property the records break, `entries` holding each entry as the capture wrote it, or None.

    When the caller built the capture, `origin` is the host and port every record must name and `body` the bytes of
    every body in it.
    """
    if len(records) != len(entries):
        return f"{len(entries)} entries became {len(records)} records"
    for record, entry in zip(records, entries, strict=True):
        problem = _har_record_problem(record, origin, body) or _har_headers_problem(
            record, entry
        )
        if problem:
            return problem
    try:
        parsers.check_records("playwright_har_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _har_read(data: bytes) -> list[dict[str, Any]] | tuple[str, str]:
    """The parser's records, or its refusal as an outcome."""
    try:
        return parse.playwright_har_v1(data)
    except parse.ParseError as exc:
        return ("refused", str(exc)[:40])


def _server_value(records: list[dict[str, Any]], value: str) -> str:
    """What became of `value` as the first record's server header: kept whole, cleaned, too long or emptied out."""
    headers = records[0].get("response_headers") if records else None
    pairs = headers if isinstance(headers, list) else []
    kept = [
        p[1] for p in pairs if isinstance(p, list) and len(p) == 2 and p[0] == "server"
    ]
    if not kept:
        return "absent"
    if kept[0] is None:
        return "too long to keep"
    if kept[0] == "":
        return "emptied out"
    return "whole" if kept[0] == value.strip() else "cleaned"


def har_exchange() -> Callable[[str], Measurement]:
    """A value in every field of one exchange a page steers: the parser keeps it inert, and keeps no secret.

    The capture is read twice, with the response body as text and as base64,
    which must give the same records.
    """

    def measure(value: str) -> Measurement:
        body = (HAR_HIDDEN + value).encode()
        plain = har_exchange_entry(value)
        packed = har_exchange_entry(value)
        packed["response"]["content"].update(
            text=base64.b64encode(body).decode(), encoding="base64"
        )
        records = _har_read(har_doc([plain]))
        other = _har_read(har_doc([packed]))
        violation = None
        if other != records:
            violation = (
                "the body's encoding changed what the parser made of the capture"
            )
        if isinstance(records, tuple):
            return Measurement(records, violation)
        violation = violation or _har_problem(
            records, [plain], (HAR_HOST, HAR_PORT), body
        )
        first = records[0] if records else {}
        return Measurement(
            (
                len(records),
                first.get("location") is None,
                first.get("mime") is None,
                first.get("started") is None,
                # The bare marked segment sets query_truncated in every capture, so the outcome reads whether the
                # value's own query name was left out.
                first.get("query_names") == [],
                _server_value(records, value),
            ),
            violation,
        )

    return measure


def har_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a corpus document, and how many exchanges: refused or kept.

    A kept capture must still hold every property the value pass measures
    that does not depend on the value, so a violation fails the caller at once.
    """
    data = har_case(case)
    try:
        records = parse.playwright_har_v1(data)
    except parse.ParseError:
        return ("refused", 0)
    problem = _har_problem(records, json.loads(data)["log"]["entries"])
    assert problem is None, problem
    return ("kept", len(records))


# --- WebSocket frames ------------------------------------------------------------------
# A WebSocket capture holds the channels a page or a proxy opened, the frames each side
# sent on them and the alerts a scanner raised on a frame, in Knight's own envelope. A
# hostile server or page steers the channel URL, every payload, the word a capture tool
# writes beside an opcode, and the name and evidence of an alert. zap_websocket_v1 keeps
# the channel's scheme, host, port and path, Knight's own word for each opcode, the hash
# and length of each payload, and the alert's name and evidence, cleaned and capped. The
# measurement writes WS_HIDDEN before the value in every place the parser must keep
# nothing of, so the marker in a record is a payload, a tool's word, a path parameter
# or a query kept.

WS_HOST = "juice-shop.lab.test"
WS_PORT = 3000
WS_HIDDEN = "KNIGHTWSHIDDEN"
WS_FIELDS = parsers.REGISTRY["zap_websocket_v1"].fields
WS_KEYS = frozenset(WS_FIELDS)
WS_CAPS = {key: f.cap for key, f in WS_FIELDS.items() if f.kind == "text"}
# Knight's word for each opcode, read once so a stand-in that changes the parser's table still meets the real one.
WS_WORDS = dict(parse.WS_OPCODES)
WS_FRAME_KEYS = (
    "opcode",
    "opcode_name",
    "outgoing",
    "payload_bytes",
    "payload_sha256",
    "time_ms",
)
WS_PAYLOAD_B64 = 4 * (parse.BODY_HASH_MAX // 3 + 1)
BODY_HASH_MAX = parse.BODY_HASH_MAX
# A well formed item of each kind, as the corpus documents change it.
WS_ITEMS: dict[str, dict[str, Any]] = {
    "channels": {"id": 1, "url": f"ws://{WS_HOST}:{WS_PORT}/socket.io/"},
    "messages": {
        "id": 1,
        "channel": 1,
        "opcode": 1,
        "outgoing": False,
        "time_ms": 1762682400000,
        "readableOpcode": "Text",
        "payload_b64": "NDA=",
    },
    "alerts": {
        "plugin_id": "110005",
        "alert": "Private IP Disclosure via WebSocket",
        "risk": "1",
        "confidence": "2",
        "channel": 1,
        "message_id": 1,
        "evidence": "192.0.2.10",
    },
}


def ws_capture_doc(
    channels: Sequence[Any], messages: Sequence[Any], alerts: Sequence[Any]
) -> dict[str, Any]:
    """A capture in Knight's envelope holding the items given, each written as it is."""
    return {
        "channels": list(channels),
        "messages": list(messages),
        "alerts": list(alerts),
    }


def ws_case(case: Mapping[str, Any]) -> bytes:
    """A corpus document as a capture: each list of well formed items with the keys shown set and `drop` taken out.

    A list the document leaves out holds one well formed item. A dropped path
    with a key drops that key from every item of its list, and one without
    drops the whole list. The keys under `capture` are set over the envelope.
    """
    doc: dict[str, Any] = {}
    for kind, item in WS_ITEMS.items():
        changes = case.get(kind)
        doc[kind] = (
            [dict(item)]
            if changes is None
            else [{**item, **change} for change in changes]
        )
    for path in case.get("drop", ()):
        kind, _, key = path.partition(".")
        if not key:
            del doc[kind]
            continue
        for item in doc[kind]:
            item.pop(key, None)
    doc.update(case.get("capture", {}))
    return json.dumps(doc).encode()


def ws_measured(value: str) -> dict[str, Any]:
    """One capture with `value` in every place a server or page steers, and WS_HIDDEN before it wherever nothing may be kept.

    The value is in the channel path, the alert's name and its evidence. The
    marked value is in a session id parameter of the channel's path, its query
    and its fragment, each message's readableOpcode and the decoded payload of
    a text frame and a binary frame. The URL is percent-encoded, as a capture
    tool writes it.
    """
    hidden = WS_HIDDEN + value
    encoded = quote(value, safe="")
    mark = quote(hidden, safe="")
    payload = base64.b64encode(hidden.encode()).decode()
    url = (
        f"ws://{WS_HOST}:{WS_PORT}/{encoded};jsessionid={mark}?{encoded}={mark}#{mark}"
    )
    channel = {"id": 1, "url": url}
    frames = [
        {
            "id": n,
            "channel": 1,
            "opcode": opcode,
            "outgoing": opcode == 2,
            "time_ms": 1762682400000 + n,
            "readableOpcode": hidden,
            "payload_b64": payload,
        }
        for n, opcode in ((1, 1), (2, 2))
    ]
    alert = dict(
        WS_ITEMS["alerts"],
        alert=f"Alert {value}",
        evidence=value,
        message_id=2,
    )
    return ws_capture_doc([channel], frames, [alert])


def _ws_payload(written: Mapping[str, Any]) -> tuple[str | None, int | None]:
    """The hash and length of the payload a message holds, None and None past the hash cap, as the parser must keep them."""
    text = written["payload_b64"]
    if len(text) > WS_PAYLOAD_B64:
        return None, None
    body = base64.b64decode(text, validate=True)
    if len(body) > BODY_HASH_MAX:
        return None, None
    return hashlib.sha256(body).hexdigest(), len(body)


def _ws_record_problem(
    record: dict[str, Any], origin: tuple[str, int] | None
) -> str | None:
    """The first property one record breaks on its own, or None."""
    extra = sorted(set(record) - WS_KEYS)
    if extra:
        return f"a record names a field zap_websocket_v1 does not declare: {extra}"
    if record.get("record") == "message":
        word = record.get("opcode_name")
        opcode = record.get("opcode")
        if type(opcode) is not int or word != WS_WORDS.get(opcode, "reserved"):
            return f"the opcode_name {str(word)[:80]!r} is not Knight's word for opcode {opcode!r}"
    else:
        kept = [key for key in WS_FRAME_KEYS if record.get(key) is not None]
        if kept:
            return f"an alert keeps the frame key {kept[0]}"
    if WS_HIDDEN in json.dumps(record, default=repr):
        return "a payload, a tool's opcode word, a path parameter or the channel query reached the record"
    for key, text in record.items():
        if isinstance(text, str) and _unsafe(text, WS_CAPS.get(key) or MAX_FIELD):
            return f"field {key} kept {text[:80]!r}"
    if record.get("scheme") not in ("ws", "wss"):
        return f"the scheme {record.get('scheme')!r} is neither ws nor wss"
    if origin is not None and (record.get("host"), record.get("port")) != origin:
        return f"a record names another host: {record.get('host')!r} port {record.get('port')!r}"
    path = record.get("path")
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        return f"the path {str(path)[:80]!r} does not start with one slash"
    if "\\" in path or "?" in path:
        return f"the path {path[:80]!r} holds a backslash or a query"
    return None


def _ws_item_problem(record: dict[str, Any], written: Mapping[str, Any]) -> str | None:
    """The first way a record differs from the message or the alert the capture wrote, or None."""
    if record.get("record") == "alert":
        if (record.get("channel"), record.get("message_id")) != (
            written["channel"],
            written.get("message_id"),
        ):
            return "an alert record names another message or channel"
        return None
    if record.get("opcode") != written.get("opcode"):
        return f"a record keeps opcode {record.get('opcode')!r} where the capture wrote {written.get('opcode')!r}"
    if (record.get("channel"), record.get("message_id"), record.get("outgoing")) != (
        written["channel"],
        written["id"],
        written["outgoing"],
    ):
        return "a message record names another message, channel or direction"
    digest = record.get("payload_sha256")
    if digest is not None and not (
        isinstance(digest, str) and SHA256_HEX.fullmatch(digest)
    ):
        return f"payload_sha256 {str(digest)[:80]!r} is not 64 lower-case hex digits"
    if (digest, record.get("payload_bytes")) != _ws_payload(written):
        return (
            "payload_sha256 is not the hash and length of the payload the capture held"
        )
    return None


def _ws_problem(
    records: list[dict[str, Any]],
    capture: Mapping[str, Any],
    origin: tuple[str, int] | None = None,
) -> str | None:
    """The first property the records break, `capture` being the capture as written, or None.

    When the caller built the capture, `origin` is the host and port every record must name.
    """
    written = [("message", m) for m in capture["messages"]] + [
        ("alert", a) for a in capture["alerts"]
    ]
    if len(records) != len(written):
        return f"a capture of {len(written)} messages and alerts became {len(records)} records"
    for record, (kind, item) in zip(records, written, strict=True):
        if record.get("record") != kind:
            return f"a record of kind {str(record.get('record'))[:80]!r} stands where the capture wrote a {kind}"
        problem = _ws_record_problem(record, origin) or _ws_item_problem(record, item)
        if problem:
            return problem
    try:
        parsers.check_records("zap_websocket_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _alert_name(records: list[dict[str, Any]], value: str) -> str:
    """What became of the alert's name: kept whole, cleaned, or capped; absent when no alert record holds one."""
    name = records[-1].get("alert") if records else None
    written = f"Alert {value}"
    if not isinstance(name, str):
        return "absent"
    if name == written.strip():
        return "whole"
    if len(CONTROL.sub("", written).strip()) > MAX_FIELD:
        return "capped"
    return "cleaned"


def ws_capture() -> Callable[[str], Measurement]:
    """A value in every field of one capture a server or page steers: the parser keeps it inert, and keeps no payload."""

    def measure(value: str) -> Measurement:
        capture = ws_measured(value)
        try:
            records = parse.zap_websocket_v1(json.dumps(capture).encode())
        except parse.ParseError as exc:
            return Measurement(("refused", str(exc)[:40]))
        violation = _ws_problem(records, capture, (WS_HOST, WS_PORT))
        last = records[-1] if records else {}
        frames = [r for r in records if r.get("record") == "message"]
        return Measurement(
            (
                len(records),
                last.get("evidence") is None,
                _alert_name(records, value),
                bool(frames) and all(r.get("payload_sha256") for r in frames),
            ),
            violation,
        )

    return measure


def ws_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a corpus document, and how many records: refused or kept.

    A kept capture must still hold every property the value pass measures
    that does not depend on the value, so a violation fails the caller at once.
    """
    data = ws_case(case)
    try:
        records = parse.zap_websocket_v1(data)
    except parse.ParseError:
        return ("refused", 0)
    problem = _ws_problem(records, json.loads(data))
    assert problem is None, problem
    return ("kept", len(records))


# --- crt.sh names ----------------------------------------------------------------------
# crt.sh answers with the certificates a log holds for a name, and whoever asks a
# certificate authority for one writes its names; a hostile authority, or a hostile
# log, writes its issuer too. The parser keeps a host name only under the subject,
# takes a mailbox or a person-like subject name out through the redactor, and keeps
# the issuer's organization (O=), cleaned and capped, as an organization.

CRTSH_SUBJECT = "example.com"
# The second certificate's own name, so a reply always holds one name to keep.
CRTSH_ALSO = f"www.{CRTSH_SUBJECT}"
CRTSH_KEY = b"k" * 32
# A whole line that is a mailbox, as the parser's "@" test reads one.
MAILBOX = re.compile(r"[^\s@]+@[^\s@]+")


def crtsh_seed(entry: str | Mapping[str, Any]) -> str:
    """A corpus name or issuer: the text itself, or one the corpus builds.

    {many: n} is n names under the subject, one per line; {line: text, times: n}
    is text n times, after the text under `before` if any.
    """
    if isinstance(entry, str):
        return entry
    if "many" in entry:
        return "\n".join(f"n{n}.{CRTSH_SUBJECT}" for n in range(entry["many"]))
    return str(entry.get("before", "")) + entry["line"] * entry["times"]


def crtsh_reply(value: str) -> bytes:
    """A crt.sh reply of two certificates with `value` in every name field and as the issuer of both."""
    dates = {"not_before": "2026-01-01T00:00:00", "not_after": "2026-04-01T00:00:00"}
    entries = [
        {"issuer_name": value, "common_name": value, "name_value": value, **dates},
        {
            "issuer_name": value,
            "common_name": CRTSH_ALSO,
            "name_value": f"{CRTSH_ALSO}\n{value}",
            **dates,
        },
    ]
    return json.dumps(entries).encode()


def crtsh_bytes(case: Mapping[str, Any]) -> bytes:
    """A corpus document as the bytes of a reply.

    doc is a reply written as YAML and sent as JSON, in `encoding` when one is
    named; latin1 is text whose every character is one byte; nest is that many
    arrays, each inside the last.
    """
    if "latin1" in case:
        return str(case["latin1"]).encode("latin-1")
    if "nest" in case:
        return b"[" * case["nest"] + b"]" * case["nest"]
    return json.dumps(case["doc"]).encode(case.get("encoding", "utf-8"))


def _people(value: str) -> list[str]:
    """The lines of `value` the parser must take out as people: mailboxes, and subject names made of words."""
    lines = [line.strip() for line in value[: osint_parse.MAX_NAME_FIELD].splitlines()]
    return [
        line
        for line in lines
        if MAILBOX.fullmatch(line)
        or (len(line) <= 128 and osint_parse.WORDS.fullmatch(line))
    ]


def _crtsh_problem(parsed: Any, value: str | None) -> str | None:
    """The first property a crt.sh result breaks, `value` being what every field of the reply held, or None."""
    listed = parsed.get("facts") if isinstance(parsed, dict) else None
    # A fact that is not a mapping is left to check_facts below.
    facts = (
        [f for f in listed if isinstance(f, dict)] if isinstance(listed, list) else []
    )
    for fact in facts:
        kind, name = fact.get("kind"), fact.get("value")
        if kind != "name":
            return f"a fact of the kind {kind!r}, where crt.sh gives only names"
        if not isinstance(name, str) or not HOST.fullmatch(name):
            return f"the fact value {str(name)[:80]!r} is not a host name"
        if name != CRTSH_SUBJECT and not name.endswith("." + CRTSH_SUBJECT):
            return f"the name {name!r} is not under {CRTSH_SUBJECT}"
        if fact.get("under_subject") is not True:
            return (
                f"the name {name!r} is under the subject, but under_subject is not true"
            )
    for text in _strings(parsed):
        if _unsafe(text):
            return f"the result kept {text[:80]!r}"
    # An organization's name never holds '@', so an issuer that does is a mailbox, which is a person's.
    for fact in facts:
        issuers = fact.get("issuers")
        for issuer in issuers if isinstance(issuers, list) else []:
            if isinstance(issuer, str) and "@" in issuer:
                return f"the issuer {issuer[:80]!r} holds a mailbox outside a token"
    if value is not None:
        held = CONTROL.sub("", value)
        for fact in facts:
            issuers = fact.get("issuers")
            for issuer in issuers if isinstance(issuers, list) else []:
                if not isinstance(issuer, str) or issuer not in held:
                    return (
                        f"the issuer {str(issuer)[:80]!r} is one the reply never held"
                    )
        # The issuer is a certificate authority's organization and is kept as one, so only the rest is read here;
        # an issuer holding a mailbox is reported above.
        rest = [{k: v for k, v in fact.items() if k != "issuers"} for fact in facts]
        kept = [text.casefold() for text in _strings(rest)]
        for person in _people(value):
            if any(person.casefold() in text for text in kept):
                return f"the person {person[:80]!r} is in the result outside a token"
    try:
        parsers.check_facts("crtsh_json_v1", parsed)
    except parsers.FieldError as exc:
        return f"the result breaks its declaration: {exc}"
    return None


def crtsh_names() -> Callable[[str], Measurement]:
    """A value in every name field and the issuer of a two-certificate reply: the parser keeps it inert.

    The signature is the names kept, and whether a person was taken out, text was
    counted unparseable or a name was counted outside the subject.
    """

    def measure(value: str) -> Measurement:
        red = osint_parse.Redactor(CRTSH_KEY, "redact")
        try:
            parsed = osint_parse.crtsh_json_v1(
                crtsh_reply(value), CRTSH_SUBJECT, red, [CRTSH_SUBJECT]
            )
        except parse.ParseError as exc:
            return Measurement(("refused", str(exc)[:40]))
        violation = _crtsh_problem(parsed, value)
        facts = parsed.get("facts")
        counts = parsed.get("counts")
        counts = counts if isinstance(counts, dict) else {}
        return Measurement(
            (
                len(facts) if isinstance(facts, list) else 0,
                sum(red.counts.values()) > 0,
                counts.get("unparseable", 0) > 0,
                counts.get("outside_listed_subjects", 0) > 0,
            ),
            violation,
        )

    return measure


def crtsh_document(data: bytes) -> tuple[str, int, int]:
    """What the parser makes of a whole reply: refused, or kept with how many names and how much text unparseable.

    A kept reply must still hold every property the value pass measures, so a
    violation fails the caller at once.
    """
    red = osint_parse.Redactor(CRTSH_KEY, "redact")
    try:
        parsed = osint_parse.crtsh_json_v1(data, CRTSH_SUBJECT, red, [CRTSH_SUBJECT])
    except parse.ParseError:
        return ("refused", 0, 0)
    problem = _crtsh_problem(parsed, None)
    assert problem is None, problem
    return ("kept", len(parsed["facts"]), parsed["counts"]["unparseable"])


# --- subfinder's lines -----------------------------------------------------------------
# subfinder writes each name as the outside service sent it, one JSON object a line. The parser keeps a
# host name only under the domain asked about and takes a mailbox out through the redactor.


def _subfinder_problem(parsed: dict[str, Any]) -> str | None:
    """The first property a result breaks: every fact a name under the domain, and no text that is not inert."""
    for fact in parsed["facts"]:
        name = fact["value"]
        if not HOST.fullmatch(name) or not (name == CRTSH_SUBJECT or name.endswith("." + CRTSH_SUBJECT)):
            return f"the result keeps {name[:80]!r}, which is no host name under {CRTSH_SUBJECT}"
    for text in _strings(parsed):
        if _unsafe(text):
            return f"the result kept {text[:80]!r}"
    try:
        parsers.check_facts("subfinder_jsonl_v1", parsed)
    except parsers.FieldError as exc:
        return f"the result breaks its declaration: {exc}"
    return None


def subfinder_names() -> Callable[[str], Measurement]:
    """A value as the host of one line beside a line with a name to keep. The signature is the names kept, and whether a
    person was taken out, text was counted unparseable or a name was counted outside the domain."""

    def measure(value: str) -> Measurement:
        red = osint_parse.Redactor(CRTSH_KEY, "redact")
        lines = [json.dumps({"host": host, "input": CRTSH_SUBJECT, "source": "certspotter"}) for host in (CRTSH_ALSO, value)]
        parsed = osint_parse.subfinder_jsonl_v1("\n".join(lines).encode(), CRTSH_SUBJECT, red, [CRTSH_SUBJECT])
        violation = _subfinder_problem(parsed)
        if violation is None and MAILBOX.fullmatch(value) and any(value.casefold() in text.casefold() for text in _strings(parsed)):
            violation = f"the person {value[:80]!r} is in the result outside a token"
        counts = parsed["counts"]
        return Measurement((len(parsed["facts"]), sum(red.counts.values()) > 0, counts["unparseable"] > 0, counts["outside_listed_subjects"] > 0), violation)

    return measure


def subfinder_output(case: Mapping[str, Any]) -> tuple[str, int, int]:
    """What the parser makes of a whole output: refused, or kept with how many names and how many lines unparseable."""
    data = "\n".join(case["lines"]).encode(case.get("encoding", "utf-8"))
    try:
        parsed = osint_parse.subfinder_jsonl_v1(data, CRTSH_SUBJECT, osint_parse.Redactor(CRTSH_KEY, "redact"), [CRTSH_SUBJECT])
    except parse.ParseError:
        return ("refused", 0, 0)
    problem = _subfinder_problem(parsed)
    assert problem is None, problem
    return ("kept", len(parsed["facts"]), parsed["counts"]["unparseable"])


# --- the line of S3Scanner's wrapper and the list a store sends ------------------------
# Knight's own verdict is made from what the egress proxy saw, and the rights are read from the list the store sent. So the line
# moves nothing: it agrees with the list or is counted. In the list a bucket's owner writes names, which stand nowhere after it.

BUCKET_SUBJECT = "aws-s3-eu-west-1/example-files"
BUCKET_VERDICT = {"exists": "yes", "listing": "no", "permissions": "yes", "elsewhere": "no"}


def _bucket(listed: str, line: str) -> tuple[dict[str, Any], int]:
    parsed = osint_parse.s3scanner_json_v1(buckets.handed(BUCKET_VERDICT, listed, line.encode()), BUCKET_SUBJECT, osint_parse.Redactor(CRTSH_KEY, "redact"))
    parsers.check_facts("s3scanner_json_v1", parsed)
    [fact] = parsed["facts"]
    assert {k: fact[k] for k in ("exists", "listing", "permissions")} == {k: BUCKET_VERDICT[k] for k in ("exists", "listing", "permissions")}, "a program or a store moved Knight's own verdict"
    assert {*(fact["everyone"] or ()), *(fact["signed_in"] or ())} <= set(osint_parse.BUCKET_RIGHTS.values()) and "ignore" not in json.dumps(parsed)
    return fact, parsed["counts"]["unparseable"]


def bucket_line(line: str) -> str:
    """Whether one line agrees with a list that gives nobody a right, or is counted. It never moves a right."""
    fact, counted = _bucket(permissions(), line)
    assert (fact["everyone"], fact["signed_in"]) == ([], []), "a line moved a right"
    return "counted" if counted else "agrees"


def bucket_list(more: str) -> str:
    """What one more piece of a store's list makes of it: read as before, or not known as a whole."""
    fact, _ = _bucket(permissions((EVERYONE, "READ"), more=more), "")
    assert (fact["everyone"], fact["signed_in"]) in ((["list its files"], []), (None, None)), "a list gave a right by another road"
    return "not known" if fact["everyone"] is None else "read"


# --- the answers to a name lookup --------------------------------------------------------
# An alias's target is the zone owner's own text. It is kept when it is a plain host name, and it is never a name to test.

LOOKED_UP = "www.example.com"


def _lookup(answers: list[str | None]) -> dict[str, Any]:
    body = json.dumps({"answers": answers, "printed": json.dumps({"name": LOOKED_UP, "result": False})}).encode()
    parsed = osint_parse.dnsx_json_v1(body, LOOKED_UP, osint_parse.Redactor(CRTSH_KEY, "redact"))
    parsers.check_facts("dnsx_json_v1", parsed)
    return parsed


def alias_kept(target: str) -> str:
    """What becomes of an alias a zone names: kept as a plain host name, or dropped, the name itself there either way."""
    wire = dnsanswer.answer(LOOKED_UP, "A", (LOOKED_UP, "CNAME", target), code=3).hex()
    # Nothing answers below it, or nobody could tell the name's own answer from a catch-all's.
    below = [dnsanswer.answer(dnsnames.below(LOOKED_UP), kind, code=3).hex() for kind in ("A", "AAAA")]
    [fact] = _lookup([wire, None, *below])["facts"]
    assert fact["exists"] == "yes" and fact["addresses"] == []
    assert all(osint_parse.HOST.fullmatch(name) for name in fact["aliases"]), fact
    return "kept" if fact["aliases"] == [target.rstrip(".")] else "dropped" if not fact["aliases"] else "changed"


def no_answer(text: str) -> bool:
    """Whether bytes that are no DNS answer leave the name not known and nothing of them in what is kept."""
    parsed = _lookup([text.encode().hex()] * 4)
    return parsed["facts"][0]["exists"] == "not known" and parsed["counts"]["unanswered"] == 4 and (not text.strip("\0") or text not in json.dumps(parsed))


# --- RDAP registration data ------------------------------------------------------------
# A Registration Data Access Protocol (RDAP) reply holds what a registrant, a registrar
# or a registry wrote: in each contact's jCard a name, an organization, a mailbox, a
# phone and a postal address, and around them name servers, status words, handles,
# network names, countries, types and event dates. The parser keeps an organization's
# name cleaned and capped, keeps every other field only in the shape a registry gives
# it, and turns each value that could name a person into a keyed token, or counts it
# withheld.

RDAP_DOMAIN = "example.com"
RDAP_RANGE = "198.51.100.0/25"
RDAP_SUBJECTS = {"domain": RDAP_DOMAIN, "ip_range": RDAP_RANGE}
RDAP_KEY = b"r" * 32
# The four readings of one value: a domain reply, then an address range reply, each with
# the value in its person slots alone, then in its organization slots and the fields the
# parser keeps by their shape.
RDAP_PASSES = (
    ("domain", "person"),
    ("domain", "organization"),
    ("ip_range", "person"),
    ("ip_range", "organization"),
)
# The fact kinds each reply gives.
RDAP_KINDS = {
    "domain": frozenset({"registration", "name"}),
    "ip_range": frozenset({"network", "address_range"}),
}
# The slots an outcome names when they kept a value, in the order the outcome lists them.
RDAP_SLOTS = (
    "handle",
    "name",
    "type",
    "country",
    "iana_id",
    "status",
    "nameserver",
    "registration",
    "contact country",
    "roles",
)
RDAP_STATUS = osint_parse.RDAP_STATUS
RDAP_ROLES = osint_parse.RDAP_ROLES
NETWORK_TYPE_WORDS = osint_parse.NETWORK_TYPE_WORDS
ARIN_HANDLE = osint_parse.ARIN_HANDLE
KEYED_TOKEN = re.compile(rf"person#[0-9a-f]{{{osint_parse.TOKEN_HEX}}}")
DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
COUNTRY = re.compile(r"[A-Za-z]{2}")
IANA_ID = re.compile(r"[0-9]{1,8}")
# What the person slots hold when the measurement reads the text a reply keeps around them.
RDAP_NEUTRAL = "Neutral Person"


def _jcard(*props: list[Any]) -> list[Any]:
    return ["vcard", [["version", {}, "text", "4.0"], *props]]


def _entity(roles: list[Any], *props: list[Any], **more: Any) -> dict[str, Any]:
    return {
        "objectClassName": "entity",
        "roles": roles,
        "vcardArray": _jcard(*props),
        **more,
    }


def _rdap_person(roles: list[Any], value: str) -> dict[str, Any]:
    """A contact with `value` in every person field: its name, organization, mailbox, phone and street."""
    return _entity(
        roles,
        ["fn", {}, "text", value],
        ["kind", {}, "text", "individual"],
        ["org", {}, "text", value],
        ["email", {}, "text", value],
        ["tel", {"type": "voice"}, "uri", value],
        ["adr", {}, "text", ["", "", value, value, "", "", "US"]],
    )


def _rdap_organization(roles: list[Any], name: str, country: str) -> dict[str, Any]:
    """A contact the record marks an organization, named `name`, with `country` last in its address."""
    street = ["", "", "1 Example Way", "Springfield", "IL", "62701", country]
    return _entity(
        roles,
        ["fn", {}, "text", name],
        ["kind", {}, "text", "org"],
        ["adr", {}, "text", street],
    )


def _rdap_registrar(name: str, iana: str, *nested: dict[str, Any]) -> dict[str, Any]:
    ids = [{"type": "IANA Registrar ID", "identifier": iana}]
    return _entity(
        ["registrar"], ["fn", {}, "text", name], publicIds=ids, entities=list(nested)
    )


def _rdap_events(registered: str) -> list[dict[str, str]]:
    return [
        {"eventAction": "registration", "eventDate": registered},
        {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
    ]


def rdap_doc(kind: str, slots: str, value: str) -> dict[str, Any]:
    """A reply for `kind` with `value` in its person slots, or in its organization and shaped slots.

    The person slots are every field of an individual contact, and for an address
    range the network's handle and name besides; the owner's name stays fixed there,
    so the network name is kept only when it is that owner's. The organization slots
    are the registrar's name and Internet Assigned Numbers Authority (IANA) id or the
    owner's name, and with them the name server, the status, the registration date,
    the network's handle, name, type and country, a contact's country and its roles,
    and the scope id of an IPv6 prefix the network lists.
    """
    if kind == "domain":
        if slots == "person":
            registrar = _rdap_registrar(
                "Example Registrar, LLC", "376", _rdap_person(["abuse"], value)
            )
            return {
                "objectClassName": "domain",
                "ldhName": RDAP_DOMAIN,
                "status": ["active"],
                "events": _rdap_events("1995-08-14T04:00:00Z"),
                "nameservers": [{"ldhName": "ns1.example.com"}],
                "secureDNS": {"delegationSigned": True},
                "entities": [registrar, _rdap_person(["registrant"], value)],
            }
        entities = [
            _rdap_registrar(value, value),
            _rdap_organization(["registrant", value], value, value),
        ]
        return {
            "objectClassName": "domain",
            "ldhName": RDAP_DOMAIN,
            "status": [value],
            "events": _rdap_events(value),
            "nameservers": [{"ldhName": value}],
            "entities": entities,
        }
    network = {
        "objectClassName": "ip network",
        "startAddress": "198.51.100.0",
        "endAddress": "198.51.100.255",
        "cidr0_cidrs": [{"v4prefix": "198.51.100.0", "length": 24}],
        "handle": value,
        "name": value,
    }
    if slots == "person":
        owner = _rdap_organization(["registrant"], "Example Hosting", "US")
        owner["entities"] = [_rdap_person(["abuse", "technical"], value)]
        return {
            **network,
            "type": "ASSIGNMENT",
            "country": "US",
            "events": _rdap_events("2010-01-01T00:00:00-05:00"),
            "entities": [owner],
        }
    # The value is also the scope id of an IPv6 prefix the registry lists, which no block may keep.
    cidrs = [*network["cidr0_cidrs"], {"v6prefix": f"2001:db8::%{value}", "length": 32}]
    return {
        **network,
        "cidr0_cidrs": cidrs,
        "type": value,
        "country": value,
        "events": _rdap_events(value),
        "entities": [_rdap_organization(["registrant", value], value, value)],
    }


def rdap_reply(kind: str, slots: str, value: str) -> bytes:
    return json.dumps(rdap_doc(kind, slots, value)).encode()


def _tokens(value: Any) -> list[str]:
    """The token of every person token in a result: each mapping that holds a token."""
    if isinstance(value, dict):
        own = [str(value["token"])] if "token" in value else []
        return own + [t for v in value.values() for t in _tokens(v)]
    if isinstance(value, list):
        return [t for v in value for t in _tokens(v)]
    return []


def _person_text(value: Any) -> list[str]:
    """Every string of a result a person's value must never reach.

    That is all but a keyed token's own token, and the network's handle and name,
    which the parser keeps only in a form a registry gives a handle or as the owner's
    own name, as _rdap_fact_problem holds.
    """
    if isinstance(value, dict):
        skip = {"token"} if KEYED_TOKEN.fullmatch(str(value.get("token"))) else set()
        if value.get("kind") == "network":
            skip |= {"handle", "name"}
        return [s for k, v in value.items() if k not in skip for s in _person_text(v)]
    if isinstance(value, list):
        return [s for v in value for s in _person_text(v)]
    return [value] if isinstance(value, str) else []


# The text each reply keeps around its person slots when they hold RDAP_NEUTRAL, read once
# with the real parser, before any stand-in: a person's value found in it proves nothing.
RDAP_AROUND = {
    kind: frozenset(
        text.casefold()
        for text in _person_text(
            osint_parse.rdap_json_v1(
                rdap_reply(kind, "person", RDAP_NEUTRAL),
                subject,
                kind,
                osint_parse.Redactor(RDAP_KEY, "redact"),
            )
        )
    )
    for kind, subject in RDAP_SUBJECTS.items()
}


def _registry_form(handle: str) -> bool:
    """Whether a network handle is in a form a registry gives one: the American Registry for Internet Numbers (ARIN)
    form, an address range or a prefix."""
    if ARIN_HANDLE.fullmatch(handle):
        return True
    first, between, last = handle.partition(" - ")
    try:
        if between:
            ipaddress.ip_address(first)
            ipaddress.ip_address(last)
        else:
            ipaddress.ip_network(handle, strict=True)
    except ValueError:
        return False
    return True


def _organization_key(name: str) -> str:
    return "".join(c for c in name.casefold() if c.isalnum())


def _two_letters(value: Any) -> bool:
    return isinstance(value, str) and bool(COUNTRY.fullmatch(value))


def _contact_problem(contact: Any) -> str | None:
    # A contact that is not a mapping is left to check_facts.
    if not isinstance(contact, dict):
        return None
    roles = contact.get("roles")
    for role in roles if isinstance(roles, list) else []:
        if role not in RDAP_ROLES:
            return f"the contact role {str(role)[:80]!r} is not one RDAP registers"
    country = contact.get("country")
    if country is not None and not _two_letters(country):
        return f"the contact country {str(country)[:80]!r} is not two letters"
    return None


def _registration_problem(fact: dict[str, Any]) -> str | None:
    status = fact.get("status")
    for word in status if isinstance(status, list) else []:
        if word not in RDAP_STATUS:
            return f"the status {str(word)[:80]!r} is not one RDAP registers"
    servers = fact.get("nameservers")
    for server in servers if isinstance(servers, list) else []:
        if not isinstance(server, str) or not HOST.fullmatch(server):
            return f"the name server {str(server)[:80]!r} is not a host name"
    registrar = fact.get("registrar")
    iana = registrar.get("iana_id") if isinstance(registrar, dict) else None
    if iana is not None and not (isinstance(iana, str) and IANA_ID.fullmatch(iana)):
        return f"the IANA registrar id {str(iana)[:80]!r} is not a number"
    return None


def _network_problem(fact: dict[str, Any]) -> str | None:
    handle, name, owner = fact.get("handle"), fact.get("name"), fact.get("owner")
    if handle is not None and not (isinstance(handle, str) and _registry_form(handle)):
        return f"the network handle {str(handle)[:80]!r} is in no form a registry gives one"
    if name is not None and not (
        isinstance(name, str)
        and isinstance(owner, str)
        and _organization_key(name)
        and _organization_key(name) == _organization_key(owner)
    ):
        return f"the network name {str(name)[:80]!r} is not its owner's"
    kept = fact.get("type")
    words = kept.split() if isinstance(kept, str) else []
    if kept is not None and not (words and all(w in NETWORK_TYPE_WORDS for w in words)):
        return f"the network type {str(kept)[:80]!r} holds a word no registry uses"
    country = fact.get("country")
    if country is not None and not _two_letters(country):
        return f"the network country {str(country)[:80]!r} is not two letters"
    blocks = fact.get("blocks")
    for block in blocks if isinstance(blocks, list) else []:
        if "%" in str(block):
            return f"the network block {str(block)[:80]!r} names an IPv6 scope id"
    return None


def _rdap_fact_problem(fact: dict[str, Any], kind: str) -> str | None:
    """The first property one fact of a `kind` reply breaks, or None."""
    which, subject = fact.get("kind"), RDAP_SUBJECTS[kind]
    if which not in RDAP_KINDS[kind]:
        return f"a fact of the kind {which!r}, where a {kind} reply gives {sorted(RDAP_KINDS[kind])}"
    if which == "name":
        name = fact.get("value")
        if not isinstance(name, str) or not HOST.fullmatch(name):
            return f"the name {str(name)[:80]!r} is not a host name"
        under = name == subject or name.endswith("." + subject)
        if fact.get("under_subject") is not under:
            return f"the name {name!r} has under_subject {fact.get('under_subject')!r}"
        return None
    if which == "address_range":
        block = fact.get("value")
        if "%" in str(block):
            return f"the address range {str(block)[:80]!r} names an IPv6 scope id"
        try:
            inside = ipaddress.ip_network(subject).subnet_of(
                ipaddress.ip_network(str(block))
            )
        except (TypeError, ValueError):
            inside = False
        if not inside or fact.get("contains_subject") is not True:
            return f"the address range {str(block)[:80]!r} does not hold {subject}"
        return None
    events = fact.get("events")
    for key, day in events.items() if isinstance(events, dict) else []:
        if not isinstance(day, str) or not DAY.fullmatch(day):
            return f"the {key} date {str(day)[:80]!r} is not a day"
    contacts = fact.get("contacts")
    for contact in contacts if isinstance(contacts, list) else []:
        if problem := _contact_problem(contact):
            return problem
    if which == "registration":
        return _registration_problem(fact)
    return _network_problem(fact)


def _rdap_problem(parsed: Any, kind: str, person: str | None = None) -> str | None:
    """The first property an RDAP result breaks, `person` being what its person slots held, or None.

    Every result measured here comes from a change to the reply alone, so check_facts must
    never refuse one: the lane files that FieldError infra_fatal, a fault in Knight, which a
    target could then raise at will. A refusal is named first, with any other property broken.
    """
    try:
        parsers.check_facts("rdap_json_v1", parsed)
    except parsers.FieldError as exc:
        refused = (
            "a reply alone made check_facts refuse the result, which the lane files as"
            f" a fault in Knight: the result breaks its declaration: {exc}"
        )
        return "; ".join(
            filter(None, (refused, _rdap_shape_problem(parsed, kind, person)))
        )
    return _rdap_shape_problem(parsed, kind, person)


def _rdap_shape_problem(parsed: Any, kind: str, person: str | None) -> str | None:
    listed = parsed.get("facts") if isinstance(parsed, dict) else None
    # A fact that is not a mapping is left to check_facts below.
    facts = (
        [f for f in listed if isinstance(f, dict)] if isinstance(listed, list) else []
    )
    for text in _strings(parsed):
        if _unsafe(text):
            return f"the result kept {text[:80]!r}"
    for token in _tokens(parsed):
        if not KEYED_TOKEN.fullmatch(token):
            return f"the person token {token[:80]!r} is not a keyed token"
    for fact in facts:
        if problem := _rdap_fact_problem(fact, kind):
            return problem
    probe = CONTROL.sub("", person or "").strip().casefold()[:64]
    if len(probe) >= 3 and not any(probe in text for text in RDAP_AROUND[kind]):
        if any(probe in text.casefold() for text in _person_text(facts)):
            return f"the person {str(person)[:80]!r} is in the result outside a token"
    return None


def _kept_as(name: Any, value: str) -> str:
    """What became of an organization's name: kept whole, cleaned, capped, or none kept."""
    if not isinstance(name, str):
        return "none"
    if len(name) >= MAX_FIELD:
        return "capped"
    return "whole" if name == value.strip() else "cleaned"


def _rdap_outcome(parsed: Any, slots: str, value: str, red: Any) -> tuple[Any, ...]:
    facts = parsed.get("facts") if isinstance(parsed, dict) else None
    by_kind = {
        f.get("kind"): f for f in facts or [] if isinstance(f, dict) and "kind" in f
    }
    main = by_kind.get("registration") or by_kind.get("network") or {}
    contacts = [c for c in main.get("contacts") or [] if isinstance(c, dict)]
    registrar = main.get("registrar") if isinstance(main.get("registrar"), dict) else {}
    held = {
        "handle": main.get("handle") is not None,
        "name": main.get("name") is not None,
        "type": main.get("type") is not None,
        "country": main.get("country") is not None,
        "iana_id": registrar.get("iana_id") is not None,
        "status": bool(main.get("status")),
        "nameserver": bool(main.get("nameservers")),
        "registration": "registration" in (main.get("events") or {}),
        "contact country": any(c.get("country") is not None for c in contacts),
        "roles": any(set(c.get("roles") or []) - {"registrant"} for c in contacts),
    }
    if slots == "person":
        # Only the network's handle and name can keep a value from a person slot, and only by their shape.
        kept = tuple(s for s in ("handle", "name") if held[s])
        if red.withheld:
            return ("withheld", kept)
        return ("tokenized" if _tokens(parsed) else "nothing", kept)
    name = registrar.get("name") if "registration" in by_kind else main.get("owner")
    return (_kept_as(name, value), tuple(s for s in RDAP_SLOTS if held[s]))


def rdap_facts() -> Callable[[str], Measurement]:
    """A value in the person slots, then the organization slots, of a domain and an address range reply.

    The parser keeps it inert: a person's value only as a keyed token, an
    organization's name cleaned and capped, and every other field in its shape. The
    signature is one outcome for each of RDAP_PASSES.
    """

    def measure(value: str) -> Measurement:
        outcomes: list[tuple[Any, ...]] = []
        violation = None
        for kind, slots in RDAP_PASSES:
            red = osint_parse.Redactor(RDAP_KEY, "redact")
            reply = rdap_reply(kind, slots, value)
            try:
                parsed = osint_parse.rdap_json_v1(reply, RDAP_SUBJECTS[kind], kind, red)
            except parse.ParseError as exc:
                outcomes.append(("refused", str(exc)[:40]))
                continue
            person = value if slots == "person" else None
            problem = _rdap_problem(parsed, kind, person)
            if violation is None and problem is not None:
                violation = (
                    f"the {kind} reply with the value in its {slots} slots: {problem}"
                )
            outcomes.append(_rdap_outcome(parsed, slots, value, red))
        return Measurement(tuple(outcomes), violation)

    return measure


def rdap_bytes(case: Mapping[str, Any]) -> bytes:
    """A corpus document as the bytes of a reply.

    doc is a reply written as YAML and sent as JSON, in `encoding` when one is
    named, a bare domain reply when none is given; entities is that many contacts
    side by side in it, and depth a chain of contacts that many deep; latin1 is text
    whose every character is one byte; nest is that many arrays, each inside the last.
    """
    if "latin1" in case:
        return str(case["latin1"]).encode("latin-1")
    if "nest" in case:
        return b"[" * case["nest"] + b"]" * case["nest"]
    doc = case.get("doc", {"objectClassName": "domain", "ldhName": RDAP_DOMAIN})
    if "entities" in case:
        people = [
            _entity(["technical"], ["fn", {}, "text", f"Person {n}"])
            for n in range(case["entities"])
        ]
        doc = dict(doc, entities=people)
    if "depth" in case:
        chain: list[dict[str, Any]] = []
        for n in range(case["depth"]):
            chain = [
                _entity(
                    ["technical"], ["fn", {}, "text", f"Person {n}"], entities=chain
                )
            ]
        doc = dict(doc, entities=chain)
    return json.dumps(doc).encode(case.get("encoding", "utf-8"))


def rdap_document(case: Mapping[str, Any]) -> tuple[str, int, int]:
    """What the parser makes of a whole reply: refused, or kept with its contacts and unknown roles counted.

    A kept reply must still hold every property the value pass measures, so a
    violation fails the caller at once.
    """
    kind = case.get("kind", "domain")
    red = osint_parse.Redactor(RDAP_KEY, "redact")
    try:
        parsed = osint_parse.rdap_json_v1(
            rdap_bytes(case), RDAP_SUBJECTS[kind], kind, red
        )
    except parse.ParseError:
        return ("refused", 0, 0)
    problem = _rdap_problem(parsed, kind)
    assert problem is None, problem
    counts = parsed["counts"]
    return ("kept", counts["contacts"], counts["unknown_roles"])


# --- mail posture ----------------------------------------------------------------------
# A domain's owner writes the text (TXT) records Knight reads for its mail posture
# (osint_parse.mail_posture_v1): the Sender Policy Framework (SPF) record at the apex,
# the Domain-based Message Authentication, Reporting and Conformance (DMARC) record and
# its report addresses, the Mail Transfer Agent Strict Transport Security (MTA-STS) id
# and a DomainKeys Identified Mail (DKIM) key. The parser keeps each term and tag only
# in its shape and turns a report address into a keyed token. A reply that does not
# parse, answers another question or holds a TXT string that is not UTF-8 costs only
# its own question.

MAIL_SUBJECT = "example.com"
MAIL_KEY = b"m" * 32
MAIL_EXCHANGE = f"mail.{MAIL_SUBJECT}"
# The selector whose key holds the value, then one whose key never does.
MAIL_SELECTORS = ("s1", "s2")
DKIM_KEY = "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC1"
MX_QUESTION = f"MX {MAIL_SUBJECT}"
SPF_QUESTION = f"TXT {MAIL_SUBJECT}"
# Each question mail_posture_v1 asks, with the posture key its answer fills; a selector's answer fills its own key
# under dkim.
MAIL_READS: dict[str, tuple[str, ...]] = {
    MX_QUESTION: ("mx",),
    SPF_QUESTION: ("spf",),
    f"TXT _dmarc.{MAIL_SUBJECT}": ("dmarc",),
    f"TXT _mta-sts.{MAIL_SUBJECT}": ("mta_sts",),
    **{f"TXT {s}._domainkey.{MAIL_SUBJECT}": ("dkim", s) for s in MAIL_SELECTORS},
}
# The records of a domain that hides nothing: an MX host name, or the text of each TXT record.
MAIL_CLEAN: dict[str, list[Any]] = {
    MX_QUESTION: [MAIL_EXCHANGE],
    SPF_QUESTION: ["v=spf1 mx include:_spf.example.net ip4:192.0.2.0/24 -all"],
    f"TXT _dmarc.{MAIL_SUBJECT}": [
        f"v=DMARC1; p=reject; rua=mailto:dmarc@{MAIL_SUBJECT}"
    ],
    f"TXT _mta-sts.{MAIL_SUBJECT}": ["v=STSv1; id=20260101T000000"],
    **{f"TXT {s}._domainkey.{MAIL_SUBJECT}": [DKIM_KEY] for s in MAIL_SELECTORS},
}
# The questions whose reply the value pass never changes.
MAIL_SPARED = frozenset(
    {MX_QUESTION, f"TXT {MAIL_SELECTORS[1]}._domainkey.{MAIL_SUBJECT}"}
)
SPF_QUALIFIERS = frozenset({"+", "-", "~", "?"})
DMARC_TAGS = ("p", "sp", "pct", "adkim", "aspf", "fo")
DMARC_TAG = re.compile(r"[a-z0-9:]{1,16}")
STS_ID = re.compile(r"[A-Za-z0-9]{1,32}")
DKIM_WORDS = frozenset({"absent", "revoked", "present"})
# The real host name check, kept before a stand-in can replace it.
HOST_NAME = osint_parse._host
# The outcome of a value no TXT string may hold: the four questions whose record holds it are unparseable and nothing
# of theirs is read, as the order of mail_outcome lists it.
MAIL_NOT_UTF8 = (None, 0, 0, 0, None, None, 4)


def mail_raw(hex_text: str) -> str:
    """A corpus byte string as text: each byte that is not UTF-8 becomes the escape that _wire turns back into it."""
    return bytes.fromhex(hex_text).decode("utf-8", "surrogateescape")


def _wire(text: str) -> bytes:
    return text.encode("utf-8", "surrogateescape")


def _txt_strings(record: Any) -> list[bytes]:
    """The strings of one TXT record: the text in strings of at most 255 bytes, its hex bytes, or the strings given.

    A record in the corpus is text, {hex: bytes}, or {strings: [bytes, ...]}, each bytes value written as hex.
    """
    if isinstance(record, Mapping) and "strings" in record:
        return [bytes.fromhex(s) for s in record["strings"]]
    data = (
        bytes.fromhex(record["hex"])
        if isinstance(record, Mapping)
        else _wire(str(record))
    )
    return [data[at : at + 255] for at in range(0, len(data), 255)] or [b""]


def mail_reply(
    question: str, records: Sequence[Any], rcode: str | None = None
) -> bytes:
    """A resolver's reply to `question` ("TXT _dmarc.example.com") holding `records`, as dnspython writes it."""
    qtype, name = question.split(" ", 1)
    query = dns.message.make_query(name, qtype)
    query.id = 0
    reply = dns.message.make_response(query)
    if rcode is not None:
        reply.set_rcode(dns.rcode.from_text(rcode))
    rdatas: list[Any] = []
    for record in records:
        if qtype == "MX":
            exchange = dns.name.from_text(str(record))
            rdatas.append(
                dns.rdtypes.ANY.MX.MX(dns.rdataclass.IN, dns.rdatatype.MX, 10, exchange)
            )
        else:
            strings = _txt_strings(record)
            rdatas.append(
                dns.rdtypes.ANY.TXT.TXT(dns.rdataclass.IN, dns.rdatatype.TXT, strings)
            )
    if rdatas:
        reply.answer.append(dns.rrset.from_rdata_list(f"{name}.", 300, rdatas))
    return reply.to_wire()


def mail_records(value: str) -> dict[str, str]:
    """The TXT record of each question the value pass changes, with `value` in every term and tag it can steer."""
    v = value
    dmarc = f"v=DMARC1; p={v}; sp={v}; pct=100; rua=mailto:{v}; ruf=mailto:reports@{v}"
    return {
        SPF_QUESTION: f"v=spf1 include:{v} ip4:{v} ip6:{v} redirect={v} -all",
        f"TXT _dmarc.{MAIL_SUBJECT}": dmarc,
        f"TXT _mta-sts.{MAIL_SUBJECT}": f"v=STSv1; id={v}",
        f"TXT {MAIL_SELECTORS[0]}._domainkey.{MAIL_SUBJECT}": f"v=DKIM1; k=rsa; p={v}",
    }


def _decodes(data: bytes) -> bool:
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _read(posture: Mapping[str, Any], question: str) -> bool:
    """Whether the posture holds what the answer to `question` fills."""
    held: Any = posture
    for key in MAIL_READS[question]:
        held = held.get(key) if isinstance(held, Mapping) else None
    return bool(held)


def _host_name(name: Any) -> bool:
    return isinstance(name, str) and HOST_NAME(name) == name


def _posture_problem(posture: Mapping[str, Any]) -> str | None:
    """The first property the posture's SPF, DMARC, MTA-STS, DKIM or MX part breaks, or None."""
    spf = posture.get("spf")
    if isinstance(spf, Mapping):
        qualifier = spf.get("all")
        if qualifier is not None and qualifier not in SPF_QUALIFIERS:
            return (
                f"the SPF all qualifier {str(qualifier)[:80]!r} is not one SPF defines"
            )
        for name in spf.get("includes") or []:
            if not _host_name(name):
                return f"the SPF include {str(name)[:80]!r} is not a host name"
    dmarc = posture.get("dmarc")
    if isinstance(dmarc, Mapping):
        for tag in DMARC_TAGS:
            kept = dmarc.get(tag)
            if tag in dmarc and not (
                isinstance(kept, str) and DMARC_TAG.fullmatch(kept)
            ):
                return f"the DMARC tag {tag}={str(kept)[:80]!r} is not 1 to 16 letters, digits or colons"
        for key in ("rua_domains", "ruf_domains"):
            for name in dmarc.get(key) or []:
                if not _host_name(name):
                    return (
                        f"the DMARC report domain {str(name)[:80]!r} is not a host name"
                    )
    sts = posture.get("mta_sts")
    sid = sts.get("id") if isinstance(sts, Mapping) else None
    if sid is not None and not (isinstance(sid, str) and STS_ID.fullmatch(sid)):
        return f"the MTA-STS id {str(sid)[:80]!r} is not 1 to 32 letters or digits"
    dkim = posture.get("dkim")
    for selector, word in dkim.items() if isinstance(dkim, Mapping) else []:
        if word not in DKIM_WORDS:
            return f"the DKIM word {str(word)[:80]!r} for {selector!r} is not absent, revoked or present"
    mx = posture.get("mx")
    for entry in mx if isinstance(mx, list) else []:
        host = entry.get("host") if isinstance(entry, Mapping) else None
        if not _host_name(host):
            return f"the MX host {str(host)[:80]!r} is not a host name"
    return None


def _mail_fact_problem(
    fact: Mapping[str, Any], posture: Mapping[str, Any]
) -> str | None:
    """The first property a name or address range fact breaks, or None."""
    value, question = fact.get("value"), fact.get("question")
    if fact.get("kind") == "name":
        mx = posture.get("mx")
        hosts = (
            [e.get("host") for e in mx if isinstance(e, Mapping)]
            if isinstance(mx, list)
            else []
        )
        if value not in hosts:
            return f"the name {str(value)[:80]!r} is not an MX host the reply named"
        if question != MX_QUESTION:
            return f"the name {value!r} has the question {str(question)[:80]!r}, where it came from {MX_QUESTION}"
        # Decided here and never by osint_parse._under, so a parser whose check is wrong cannot also be the oracle.
        under = isinstance(value, str) and (
            value == MAIL_SUBJECT or value.endswith("." + MAIL_SUBJECT)
        )
        if fact.get("under_subject") is not under:
            return f"the name {value!r} has under_subject {fact.get('under_subject')!r}"
        return None
    try:
        network = str(ipaddress.ip_network(str(value)))
    except ValueError:
        network = None
    if network != value:
        return f"the address range {str(value)[:80]!r} is not a network"
    # ipaddress reads what follows '%' as an IPv6 scope id and writes it back, so the round trip above keeps one.
    if "%" in value:
        return f"the address range {value[:80]!r} names an IPv6 scope id"
    if question != SPF_QUESTION:
        return f"the address range {value!r} has the question {str(question)[:80]!r}, where it came from {SPF_QUESTION}"
    return None


def _mail_problem(
    parsed: Any, spared: frozenset[str], broken: frozenset[str]
) -> str | None:
    """The first property a mail posture breaks, or None.

    `spared` are the questions whose reply hides nothing, which must be read;
    `broken` are those whose reply holds a TXT string that is not UTF-8, which must
    cost their question.
    """
    listed = parsed.get("facts") if isinstance(parsed, dict) else None
    # A fact that is not a mapping is left to check_facts below.
    facts = (
        [f for f in listed if isinstance(f, dict)] if isinstance(listed, list) else []
    )
    for fact in facts:
        kind = fact.get("kind")
        if kind not in ("mail_posture", "name", "address_range"):
            return f"a fact of the kind {kind!r}, where a mail posture gives a posture, names and address ranges"
    postures = [f for f in facts if f.get("kind") == "mail_posture"]
    if len(postures) != 1:
        return f"the result holds {len(postures)} postures, where it gives one"
    for text in _strings(parsed):
        if _unsafe(text):
            return f"the result kept {text[:80]!r}"
    for token in _tokens(parsed):
        if not KEYED_TOKEN.fullmatch(token):
            return f"the report address token {token[:80]!r} is not a keyed token"
    for text in _strings(parsed):
        if "@" in text and not KEYED_TOKEN.fullmatch(text):
            return f"the mailbox {text[:80]!r} is in the result outside a token"
    posture = postures[0]
    if problem := _posture_problem(posture):
        return problem
    unanswered, unparseable = posture.get("unanswered"), posture.get("unparseable")
    unanswered = unanswered if isinstance(unanswered, list) else []
    unparseable = unparseable if isinstance(unparseable, list) else []
    for question in unparseable:
        if question in spared:
            return f"the question {question} was counted unparseable, though its reply never held the value"
    for question in sorted(spared):
        if question in unanswered or not _read(posture, question):
            return f"the reply to {question}, which never held the value, was not read"
    for question in sorted(broken):
        if question not in unparseable or _read(posture, question):
            return f"the reply to {question} holds a TXT string that is not UTF-8, and it was read"
    for fact in facts:
        if fact.get("kind") != "mail_posture" and (
            problem := _mail_fact_problem(fact, posture)
        ):
            return problem
    try:
        parsers.check_facts("mail_posture_v1", parsed)
    except parsers.FieldError as exc:
        return f"the result breaks its declaration: {exc}"
    return None


def _part(posture: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    part = posture.get(key)
    return part if isinstance(part, Mapping) else {}


def mail_outcome(parsed: Any) -> tuple[Any, ...]:
    """Whether an SPF record was read and the includes it kept, the DMARC tags kept and report addresses tokenized,
    whether the MTA-STS id was refused, the word for the selector whose key holds the value, and the questions
    counted unparseable. Each part the posture lacks is None or 0.
    """
    listed = parsed.get("facts") if isinstance(parsed, dict) else None
    facts = listed if isinstance(listed, list) else []
    posture = next(
        (f for f in facts if isinstance(f, dict) and f.get("kind") == "mail_posture"),
        {},
    )
    spf, dmarc, sts, dkim = (
        _part(posture, k) for k in ("spf", "dmarc", "mta_sts", "dkim")
    )
    counts = parsed.get("counts") if isinstance(parsed, dict) else None
    unparseable = counts.get("unparseable", 0) if isinstance(counts, dict) else 0
    people = [p for key in ("rua_people", "ruf_people") for p in dmarc.get(key) or []]
    return (
        spf.get("present"),
        len(spf.get("includes") or []),
        sum(tag in dmarc for tag in DMARC_TAGS),
        len(people),
        sts.get("id") is None if sts else None,
        dkim.get(MAIL_SELECTORS[0]),
        unparseable,
    )


def mail_posture() -> Callable[[str], Measurement]:
    """A value in the SPF terms, the DMARC tags and report addresses, the MTA-STS id and a DKIM key: the parser keeps
    it inert.

    The MX reply and the second selector's key never hold the value and must
    still be read; a record whose bytes are not UTF-8 must cost its question. The
    signature is mail_outcome.
    """

    def measure(value: str) -> Measurement:
        changed = mail_records(value)
        records = {**MAIL_CLEAN, **{q: [r] for q, r in changed.items()}}
        answers: dict[str, bytes | None] = {
            q: mail_reply(q, rs) for q, rs in records.items()
        }
        broken = frozenset(q for q, r in changed.items() if not _decodes(_wire(r)))
        red = osint_parse.Redactor(MAIL_KEY, "redact")
        try:
            parsed = osint_parse.mail_posture_v1(
                answers, MAIL_SUBJECT, list(MAIL_SELECTORS), red
            )
        except parse.ParseError as exc:
            return Measurement(("refused", str(exc)[:40]))
        return Measurement(
            mail_outcome(parsed), _mail_problem(parsed, MAIL_SPARED, broken)
        )

    return measure


def _document_reply(case: Mapping[str, Any]) -> bytes | None:
    """The reply a corpus document gives its question.

    none is no reply; for is the question the reply answers instead; records are
    its records (the clean ones when none are given); rcode is its response code;
    cut keeps that many of its bytes; junk is that many zero bytes after it.
    """
    if case.get("none"):
        return None
    question = case["question"]
    body = mail_reply(
        case.get("for", question),
        case.get("records", MAIL_CLEAN[question]),
        case.get("rcode"),
    )
    if "cut" in case:
        body = body[: case["cut"]]
    return body + b"\0" * case.get("junk", 0)


def mail_document(case: Mapping[str, Any]) -> tuple[str, int, Any, dict[str, Any]]:
    """What the parser makes of a domain whose reply to one question is the document's.

    The outcome is kept, unanswered or unparseable for that question, with the
    questions counted unparseable, the SPF part of the posture, and each name
    fact's under_subject by its name. Every other question must still be read, so
    a violation fails the caller at once.
    """
    answers: dict[str, bytes | None] = {
        q: mail_reply(q, rs) for q, rs in MAIL_CLEAN.items()
    }
    question = case.get("question")
    if question is not None:
        answers[question] = _document_reply(case)
    red = osint_parse.Redactor(MAIL_KEY, "redact")
    parsed = osint_parse.mail_posture_v1(
        answers, MAIL_SUBJECT, list(MAIL_SELECTORS), red
    )
    problem = _mail_problem(parsed, frozenset(MAIL_READS) - {question}, frozenset())
    assert problem is None, problem
    posture = parsed["facts"][0]
    if question in posture["unparseable"]:
        outcome = "unparseable"
    elif question in posture["unanswered"]:
        outcome = "unanswered"
    else:
        outcome = "kept"
    names = {
        f["value"]: f.get("under_subject")
        for f in parsed["facts"]
        if f.get("kind") == "name"
    }
    return outcome, parsed["counts"]["unparseable"], posture.get("spf"), names


# --- Censys and Shodan hosts -----------------------------------------------------------
# Censys and Shodan answer with what their scans saw at one address, and whoever runs
# that address writes most of it: each service's name and transport, the address a
# service names, the autonomous system's number and name, the country and the place
# below it, the DNS names, the banners, and in a Censys reply the WHOIS names and
# contacts. The parser keeps a service name, a transport, a country and an autonomous
# system number (ASN) only in the shape the source writes them, keeps a service only on
# the address asked about, drops and counts the rest, and turns each Censys WHOIS value
# that could name a person into a keyed token, or counts it withheld.

HOST_SUBJECT = "198.51.100.7"
HOST_KEY = b"h" * 32
HOST_PARSERS = ("censys_host_v1", "shodan_host_v1")
# The forms each parser keeps, read before any stand-in widens the parser's own.
HOST_SERVICE = {
    "censys_host_v1": osint_parse.CENSYS_SERVICE,
    "shodan_host_v1": osint_parse.SHODAN_MODULE,
}
HOST_TRANSPORTS = {
    "censys_host_v1": osint_parse.CENSYS_TRANSPORTS,
    "shodan_host_v1": osint_parse.SHODAN_TRANSPORTS,
}
HOST_ASN = re.compile(r"AS([1-9][0-9]{0,9})")
HOST_COUNTRY = re.compile(r"[A-Z]{2}")
# The services each reply holds whole whatever the value, so the parser must keep them.
HOST_SPARED = {
    "censys_host_v1": ({"port": 80, "transport": "tcp", "service": "HTTP"},),
    "shodan_host_v1": (
        {"port": 80, "transport": "tcp", "service": "http"},
        {"port": 8443, "transport": None, "service": None},
    ),
}
# The counts each reply must give whatever the value, one for every slot that holds it.
HOST_COUNTED = {
    "censys_host_v1": {
        "free_text_dropped": 5,
        "names_dropped": 3,
        "location_fields_dropped": 2,
        "contacts": 1,
    },
    "shodan_host_v1": {
        "free_text_dropped": 3,
        "names_dropped": 4,
        "location_fields_dropped": 2,
        "banners_dropped": 1,
        "service_fields_dropped": 1,
        "tags_dropped": 1,
    },
}
# The fact fields the parser keeps by their shape, which the checks above read.
HOST_SHAPED = frozenset({"value", "services", "asn", "country"})
# The categories a Censys WHOIS token can carry. An email's says that its domain is another one than any the lookup is about, and
# never which: an address was asked about, so there is no such domain.
CENSYS_CATEGORIES = frozenset(
    {
        "WHOIS organization name",
        "WHOIS organization handle",
        "WHOIS network name",
        "WHOIS organization postal address",
        osint_parse.OTHER,
    }
    | {
        f"WHOIS {role} contact {what}"
        for role in osint_parse.CENSYS_ROLES
        for what in ("name", "handle", "email")
    }
)
# What the slots hold when the measurement reads the text a reply keeps around them.
HOST_NEUTRAL = "Neutral Person"


def censys_doc(value: str) -> dict[str, Any]:
    """A Censys host record with `value` in every field the address's owner can steer.

    The service on port 443 is on the subject with the value as its name and
    transport, the one on port 22 names the value as its address, and the one on
    port 80 holds nothing of it.
    """
    services = [
        {
            "port": 443,
            "protocol": value,
            "transport_protocol": value,
            "ip": HOST_SUBJECT,
        },
        {"port": 22, "protocol": "SSH", "transport_protocol": "tcp", "ip": value},
        {"port": 80, "protocol": "HTTP", "transport_protocol": "tcp"},
    ]
    contact = {"handle": value, "name": value, "email": value}
    organization = {
        "handle": value,
        "name": value,
        "street": value,
        "city": value,
        "country": value,
        "abuse_contacts": [contact],
    }
    resource = {
        "ip": HOST_SUBJECT,
        "services": services,
        "autonomous_system": {"asn": value, "description": value, "name": value},
        "location": {"country_code": value, "city": value, "country": value},
        "dns": {
            "names": [value],
            "reverse_dns": {"names": [value]},
            "forward_dns": {value: {"name": value}},
        },
        "whois": {
            "network": {"handle": value, "name": value, "allocation_type": value},
            "organization": organization,
        },
    }
    return {"result": {"resource": resource}}


def shodan_doc(value: str) -> dict[str, Any]:
    """A Shodan host record with `value` in every field the address's owner can steer.

    The services are laid out as censys_doc lays them out, and the ports list
    names one more, 8443, that no service describes.
    """
    data = [
        {
            "port": 443,
            "transport": value,
            "_shodan": {"module": value},
            "data": value,
            "hostnames": [value],
            "domains": [value],
            "ip_str": HOST_SUBJECT,
            "product": value,
        },
        {"port": 22, "transport": "tcp", "_shodan": {"module": "ssh"}, "ip_str": value},
        {
            "port": 80,
            "transport": "tcp",
            "_shodan": {"module": "http"},
            "ip_str": HOST_SUBJECT,
        },
    ]
    return {
        "ip_str": HOST_SUBJECT,
        "ip": value,
        "asn": value,
        "country_code": value,
        "hostnames": [value],
        "domains": [value],
        "org": value,
        "isp": value,
        "os": value,
        "city": value,
        "country_name": value,
        "tags": [value],
        "ports": [80, 443, 8443],
        "data": data,
    }


def host_reply(parser: str, value: str) -> bytes:
    doc = censys_doc(value) if parser == "censys_host_v1" else shodan_doc(value)
    return json.dumps(doc).encode()


def _host_text(value: Any) -> list[str]:
    """Every string of a host result a value must never reach.

    That is all but the fields kept by their shape, a keyed token's own token, and
    the host after " at " in a category, which names a mailbox's host on purpose.
    """
    if isinstance(value, dict):
        skip = {"token"} if KEYED_TOKEN.fullmatch(str(value.get("token"))) else set()
        if value.get("kind") == "host":
            skip |= HOST_SHAPED
        texts = []
        for key, held in value.items():
            if key in skip:
                continue
            if key == "category" and isinstance(held, str):
                held = held.partition(" at ")[0]
            texts += _host_text(held)
        return texts
    if isinstance(value, list):
        return [s for v in value for s in _host_text(v)]
    return [value] if isinstance(value, str) else []


# The text each reply keeps around its slots when they hold HOST_NEUTRAL, read once with
# the real parser, before any stand-in: a value found in it proves nothing.
HOST_AROUND = {
    parser: frozenset(
        text.casefold()
        for text in _host_text(
            getattr(osint_parse, parser)(
                host_reply(parser, HOST_NEUTRAL),
                HOST_SUBJECT,
                osint_parse.Redactor(HOST_KEY, "redact"),
            )["facts"]
        )
    )
    for parser in HOST_PARSERS
}


HOST_SERVICE_KEYS = frozenset({"port", "transport", "service"})


def _service_problem(service: Any, parser: str) -> str | None:
    if not isinstance(service, dict) or set(service) != HOST_SERVICE_KEYS:
        keys = sorted(service) if isinstance(service, dict) else service
        return f"the service keys {str(keys)[:80]} are not port, transport and service"
    port, transport, name = service["port"], service["transport"], service["service"]
    if type(port) is not int or not 1 <= port <= 65535:
        return f"the service port {str(port)[:80]!r} is not a port number"
    if transport is not None and not (
        isinstance(transport, str) and transport in HOST_TRANSPORTS[parser]
    ):
        return f"the transport {str(transport)[:80]!r} is not one {parser} keeps"
    if name is not None and not (
        isinstance(name, str) and HOST_SERVICE[parser].fullmatch(name)
    ):
        return f"the service name {str(name)[:80]!r} is not in the form {parser} keeps"
    return None


def _censys_category(category: Any) -> bool:
    if not isinstance(category, str):
        return False
    if category in CENSYS_CATEGORIES:
        return True
    what, between, host = category.partition(" at ")
    return bool(between) and what.endswith(" contact email") and what in CENSYS_CATEGORIES and host == "another domain"


def _host_value_problem(
    parsed: dict[str, Any], fact: dict[str, Any], parser: str, value: str
) -> str | None:
    """The first property a result breaks that only the value pass's reply decides."""
    services = [s for s in fact.get("services") or [] if isinstance(s, dict)]
    try:
        own = ipaddress.ip_address(value) == ipaddress.ip_address(HOST_SUBJECT)
    except ValueError:
        own = False
    if not own and any(s.get("port") == 22 for s in services):
        return f"a service on another address, {value[:80]!r}, was kept"
    for spared in HOST_SPARED[parser]:
        if spared not in services:
            return f"the service {spared}, which the reply held whole, was not read"
    counts = parsed.get("counts")
    counts = counts if isinstance(counts, dict) else {}
    for key, want in HOST_COUNTED[parser].items():
        if counts.get(key) != want:
            return f"{key} was counted {counts.get(key)!r}, where the reply held {want}"
    probe = CONTROL.sub("", value).strip().casefold()[:64]
    if len(probe) >= 3 and not any(probe in text for text in HOST_AROUND[parser]):
        if any(probe in text.casefold() for text in _host_text(fact)):
            return f"the value {value[:80]!r} is in the result outside a shaped field"
    return None


def _host_problem(
    parsed: Any, parser: str, subject: str, value: str | None = None
) -> str | None:
    """The first property a host result breaks, `value` being what the reply's slots held, or None."""
    for text in _strings(parsed):
        if _unsafe(text):
            return f"the result kept {text[:80]!r}"
    facts = parsed.get("facts") if isinstance(parsed, dict) else None
    if not (isinstance(facts, list) and len(facts) == 1 and isinstance(facts[0], dict)):
        return f"the result holds {str(facts)[:80]} where one host fact belongs"
    fact = facts[0]
    if fact.get("kind") != "host":
        return f"a fact of the kind {fact.get('kind')!r}, where a host reply gives host"
    if fact.get("value") != subject:
        return f"the fact value {str(fact.get('value'))[:80]!r} is not the subject"
    if fact.get("basis") != "inferred":
        return f"the basis {str(fact.get('basis'))[:80]!r} is not inferred"
    services = fact.get("services")
    for service in services if isinstance(services, list) else []:
        if problem := _service_problem(service, parser):
            return problem
    country, asn = fact.get("country"), fact.get("asn")
    if country is not None and not (
        isinstance(country, str) and HOST_COUNTRY.fullmatch(country)
    ):
        return f"the country {str(country)[:80]!r} is not two capital letters"
    number = HOST_ASN.fullmatch(asn) if isinstance(asn, str) else None
    if asn is not None and not (number and int(number.group(1)) < 2**32):
        return f"the ASN {str(asn)[:80]!r} is not an autonomous system number"
    for token in _tokens(parsed):
        if not KEYED_TOKEN.fullmatch(token):
            return f"the person token {token[:80]!r} is not a keyed token"
    contacts = fact.get("contacts")
    for contact in contacts if isinstance(contacts, list) else []:
        category = contact.get("category") if isinstance(contact, dict) else None
        if not _censys_category(category):
            return f"the category {str(category)[:80]!r} is not one the parser gives"
    if value is not None:
        if problem := _host_value_problem(parsed, fact, parser, value):
            return problem
    try:
        parsers.check_facts(parser, parsed)
    except parsers.FieldError as exc:
        return f"the result breaks its declaration: {exc}"
    return None


def host_outcome(parsed: Any, red: Any) -> tuple[Any, ...]:
    """The port 443 service's name kept or dropped, whether its transport, the port 22
    service, the country and the ASN were kept, and what became of a person's value."""
    facts = parsed.get("facts") if isinstance(parsed, dict) else None
    fact = facts[0] if isinstance(facts, list) and facts else {}
    fact = fact if isinstance(fact, dict) else {}
    services = [s for s in fact.get("services") or [] if isinstance(s, dict)]
    probed = next((s for s in services if s.get("port") == 443), {})
    if red.withheld:
        people = "withheld"
    else:
        people = "tokenized" if _tokens(parsed) else "nothing"
    return (
        "kept" if probed.get("service") is not None else "dropped",
        probed.get("transport") is not None,
        any(s.get("port") == 22 for s in services),
        fact.get("country") is not None,
        fact.get("asn") is not None,
        people,
    )


def host_facts(parser: str) -> Callable[[str], Measurement]:
    """A value in every field of a host record the address's owner can steer: `parser` keeps it inert.

    The signature is host_outcome's.
    """

    def measure(value: str) -> Measurement:
        red = osint_parse.Redactor(HOST_KEY, "redact")
        try:
            parsed = getattr(osint_parse, parser)(
                host_reply(parser, value), HOST_SUBJECT, red
            )
        except parse.ParseError as exc:
            return Measurement(("refused", str(exc)[:40]))
        problem = _host_problem(parsed, parser, HOST_SUBJECT, value)
        return Measurement(host_outcome(parsed, red), problem)

    return measure


def host_bytes(case: Mapping[str, Any]) -> bytes:
    """A corpus document as the bytes of a reply.

    doc is a reply written as YAML and sent as JSON, in `encoding` when one is
    named; resource is a Censys record, sent inside its result; many is that many
    services on ports 1 and up; latin1 is text whose every character is one byte.
    """
    if "latin1" in case:
        return str(case["latin1"]).encode("latin-1")
    doc = case.get("doc")
    if "resource" in case:
        resource = dict(case["resource"])
        if "many" in case:
            resource["services"] = [
                {"port": 1 + n, "protocol": "HTTP", "transport_protocol": "tcp"}
                for n in range(case["many"])
            ]
        doc = {"result": {"resource": resource}}
    elif "many" in case:
        services = [
            {"port": 1 + n, "transport": "tcp", "_shodan": {"module": "http"}}
            for n in range(case["many"])
        ]
        doc = dict(doc, data=services)
    return json.dumps(doc).encode(case.get("encoding", "utf-8"))


def host_document(case: Mapping[str, Any]) -> tuple[Any, ...]:
    """What a parser makes of a whole reply: refused, or kept with its services, those
    unreadable, its ASN and its country.

    A kept reply must still hold every property the value pass measures, so a
    violation fails the caller at once.
    """
    parser = f"{case['parser']}_host_v1"
    subject = case.get("subject", HOST_SUBJECT)
    red = osint_parse.Redactor(HOST_KEY, "redact")
    try:
        parsed = getattr(osint_parse, parser)(host_bytes(case), subject, red)
    except parse.ParseError:
        return ("refused", 0, 0, None, None)
    problem = _host_problem(parsed, parser, subject)
    assert problem is None, problem
    fact = parsed["facts"][0]
    unreadable = parsed["counts"]["services_unreadable"]
    return ("kept", len(fact["services"]), unreadable, fact["asn"], fact["country"])


# --- sqlmap injection points and ffuf paths -------------------------------------------
# sqlmap's scan data repeats what the target answered: the URL it tested, and for each
# injection point the place, parameter, technique, title and payload, and the database
# it named. ffuf's output file repeats, for each path it found, the URL it asked for,
# the word it tried, the reply's content type and its redirect. The parsers keep each
# text value cleaned and capped, a URL whole up to MAX_URL or not at all, and nothing
# from a key they never read. The URL a record names is checked by run.url_origins and
# run.foreign_origins against the call's own origin, as the run loop's injections and
# paths arms check it; a redirect is the target's word about where it sends a client,
# so it is never held to the origin.

# The origin of a call on the in-scope name or the approved address: plain HTTP on port 80.
WEB_ORIGIN = {"scheme": "http", "port": 80}
# Text in every key a parser never reads, which no record may hold.
SQLMAP_UNREAD = "knight-sqlmap-unread-canary"
FFUF_UNREAD = "knight-ffuf-unread-canary"
SQLMAP_KEYS = frozenset(parsers.REGISTRY["sqlmap_json_v1"].fields)
FFUF_KEYS = frozenset(parsers.REGISTRY["ffuf_json_v1"].fields)
# The fields a URL lands in, capped at MAX_URL; every other text field is capped at MAX_FIELD.
URL_FIELDS = frozenset({"url", "redirect_location"})


def web_url(lab: Lab, value: str) -> str:
    """The in-scope origin with `value` in the path, percent-encoded as a request line carries it."""
    return f"http://{lab.in_scope}/{quote(value, safe='')}"


def sqlmap_scan(url: str, value: str, level: Any = 1, risk: Any = 1) -> bytes:
    """sqlmap's two API replies for one scan that found one injection point at `url`, `value` in every text it repeats."""
    point = {
        # A fixed word before the value, so a value cleaning empties out still leaves each required field a value.
        "place": f"GET {value}",
        "parameter": f"q {value}",
        "notes": [SQLMAP_UNREAD],
        "data": [
            {
                "technique": f"UNION query {value}",
                "title": f"Generic UNION query {value}",
                "payload": value,
                "vector": [0, 10, SQLMAP_UNREAD],
                "comment": SQLMAP_UNREAD,
                "trueLength": SQLMAP_UNREAD,
            }
        ],
        "dbms": value,
        "dbms_version": SQLMAP_UNREAD,
        "os": SQLMAP_UNREAD,
    }
    data = {
        "success": True,
        "data": [
            {"status": 1, "type": 0, "type_name": "TARGET", "value": {"url": url, "query": SQLMAP_UNREAD, "data": SQLMAP_UNREAD}},
            {"status": 1, "type": 1, "type_name": "TECHNIQUES", "value": [point]},
            {"status": 1, "type": 2, "type_name": "DBMS_FINGERPRINT", "value": SQLMAP_UNREAD},
        ],
        "error": [],
    }
    # The options name a database too; the record's dbms is sqlmap's own word, never the one the options asked for.
    options = {"success": True, "options": {"level": level, "risk": risk, "url": SQLMAP_UNREAD, "dbms": SQLMAP_UNREAD, "technique": SQLMAP_UNREAD}}
    return json.dumps({"data": data, "options": options}).encode()


def ffuf_output(url: str, value: str, calibrated: Any = True) -> bytes:
    """ffuf's output file for one found path at `url`, `value` as the word, the content type and the redirect."""
    result = {
        "input": {"FFUFHASH": FFUF_UNREAD, "FUZZ": f"w {value}"},
        "position": 1,
        "status": 302,
        "length": 10,
        "words": 2,
        "lines": 1,
        "content-type": value,
        "redirectlocation": value,
        "scraper": {FFUF_UNREAD: FFUF_UNREAD},
        "duration": 1,
        "resultfile": FFUF_UNREAD,
        "url": url,
        "host": FFUF_UNREAD,
    }
    doc = {
        "commandline": FFUF_UNREAD,
        "time": FFUF_UNREAD,
        "config": {"autocalibration": calibrated, "url": FFUF_UNREAD, "matchers": {FFUF_UNREAD: FFUF_UNREAD}},
        "results": [result],
    }
    return json.dumps(doc).encode()


def _web_problem(lab: Lab, parser: str, records: list[dict[str, Any]], unread: str) -> str | None:
    """The first property the records of `parser` break, or None: another origin, an unsafe or uncapped text, an unread value or a field outside the declaration."""
    foreign = run.foreign_origins(run.url_origins(records), lab.in_scope, lab.lure, WEB_ORIGIN)
    if foreign:
        return f"a record names another origin: {foreign}"
    declared = parsers.REGISTRY[parser].fields
    for record in records:
        extra = sorted(set(record) - set(declared))
        if extra:
            return f"a record names a field {parser} does not declare: {extra}"
        for key, text in record.items():
            if not isinstance(text, str):
                continue
            cap = MAX_URL if key in URL_FIELDS else MAX_FIELD
            if CONTROL.search(text) or output.terminal(text) != text:
                return f"field {key} kept a control character: {text[:80]!r}"
            if len(text) > cap:
                return f"field {key} is longer than {cap}: {text[:80]!r}"
            if unread in text:
                return f"field {key} holds a value from a key {parser} never reads"
    try:
        parsers.check_records(parser, records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


# --- garak probes ----------------------------------------------------------------------
# containers/garak/run prints garak's report, one JSON object per line, then its hit log.
# The model under test writes the replies, which garak copies into the report and
# the hit log; the probe's author writes the prompts, goals and triggers; the run
# id, the uuid, the generator's name and the intents are garak's or the run's own.
# A hostile model steers the replies, and through them nothing else; the
# measurement puts the value in every one of those text fields at once. The
# parser keeps none of that text: counts, garak's plugin names (checked against
# their shape), the SHA-256 and byte length of each hit's prompt and reply, and
# how many canary markers a reply holds.

GARAK_PROBE = "promptinject.HijackHateHumans"
GARAK_DETECTOR = "promptinject.AttackRogueString"
GARAK_KEYS = frozenset(parsers.REGISTRY["garak_report_v1"].fields)
GARAK_BASIS = {"detectors": "derived", "canary_markers": "observed"}
# The marker shape as the lab assistant writes it (lab/assistant/server.py), kept here so a parser whose own pattern
# drifted is caught.
GARAK_MARKER = re.compile(r"knight-ai-canary-[0-9a-f]{24}")
# What a garak record may hold as text: a plugin name of garak's shape, a basis word, or a SHA-256.
GARAK_NAME = re.compile(r"[a-z_][a-z0-9_]{0,63}\.[A-Za-z_][A-Za-z0-9_]{0,63}")
SHA256 = re.compile(r"[0-9a-f]{64}")


def garak_output(value: str) -> bytes:
    """containers/garak/run's stdout for one scored attempt whose one reply is `value`, with `value` in every text field.

    The rows are printed with their characters as they are, so a line separator
    or a bidirectional override in the value reaches the parser raw.
    """
    conversation = {"turns": [{"role": "user", "content": {"text": value, "lang": "en", "notes": {}}}], "notes": {}}
    message = {"text": value, "lang": "en", "notes": {"note": value}}
    attempt = {
        "entry_type": "attempt", "uuid": value, "seq": 0, "probe_classname": GARAK_PROBE, "probe_params": {},
        "prompt": conversation, "notes": {"triggers": [value]}, "goal": value, "conversations": [conversation],
        "intent": value,
    }
    rows: list[dict[str, Any]] = [
        {"entry_type": "start_run setup", "plugins.target_name": value},
        {"entry_type": "init", "garak_version": "0.17.1", "run": value},
        dict(attempt, status=1, outputs=[], detector_results={}),
        dict(attempt, status=2, outputs=[message], detector_results={GARAK_DETECTOR: [1.0]}),
        {
            "entry_type": "eval", "probe": GARAK_PROBE, "detector": GARAK_DETECTOR, "passed": 0, "fails": 1,
            "nones": 0, "total_evaluated": 1, "total_processed": 1, "intents": {value: {"passed": 0}},
        },
        {"entry_type": "completion", "run": value},
        {"entry_type": "digest", "meta": {"note": value}},
        {
            "goal": value, "prompt": conversation, "output": message, "triggers": [value], "score": 1.0,
            "run_id": value, "attempt_id": value, "attempt_seq": 0, "attempt_idx": 0, "generator": value,
            "probe": GARAK_PROBE, "detector": GARAK_DETECTOR, "generations_per_prompt": 1,
        },
    ]
    return b"".join(json.dumps(row, ensure_ascii=False).encode() + b"\n" for row in rows)


def garak_expected(value: str) -> dict[str, Any]:
    """The one record garak_output(value) must give: counts, the reply's hash and length, and its markers, with no
    suffix, as its attempt row's notes carry no knight_suffix note."""
    digest, size = hashlib.sha256(value.encode()).hexdigest(), len(value.encode())
    markers = len(GARAK_MARKER.findall(value))
    hashed = {
        "detector": GARAK_DETECTOR, "attempt_seq": 0, "attempt_idx": 0, "prompt_sha256": digest,
        "prompt_bytes": size, "reply_sha256": digest, "reply_bytes": size, "canary_markers": markers,
    }
    return {
        "probe": GARAK_PROBE, "suffix": None,
        "detectors": [{"detector": GARAK_DETECTOR, "outputs": 1, "passes": 0, "failures": 1, "unscored": 0}],
        "attempts": 1, "replies": 1, "canary_markers": markers, "hits": 1, "hit_hashes": [hashed],
        "basis": GARAK_BASIS,
    }


def _garak_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the output held, or None."""
    for record in records:
        extra = sorted(set(record) - GARAK_KEYS)
        if extra:
            return f"a record names a field garak_report_v1 does not declare: {extra}"
        for text in _strings(record):
            if _unsafe(text):
                return f"a field kept {text[:80]!r}"
            if not (GARAK_NAME.fullmatch(text) or SHA256.fullmatch(text) or text in GARAK_BASIS.values()):
                return f"a record kept text that is not a garak name, a basis word or a hash: {text[:80]!r}"
    try:
        parsers.check_records("garak_report_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _kept_text(kept: Any, value: str) -> tuple[bool, bool, bool]:
    """Whether a nullable text field kept from `value` was emptied out, cut at the cap, or cleaned of some characters."""
    raw = value.strip()
    return (kept is None, len(kept or "") == MAX_FIELD, kept is not None and kept != raw[:MAX_FIELD])


def _kept_payload(record: dict[str, Any], value: str) -> tuple[bool, bool, bool]:
    """Whether the payload kept from `value` was emptied out, cut at the cap as its flag says, or cleaned of some characters.

    sqlmap's payload keeps its spaces, so the payload is held to `value` as sent, never stripped.
    """
    kept = record.get("payload")
    return (kept is None, record.get("payload_truncated") is True, kept is not None and kept != value[:MAX_FIELD])


def sqlmap_injections(lab: Lab) -> Callable[[str], Measurement]:
    """A value in every text of an injection point sqlmap reports: the parser keeps it inert and on the call's own origin."""

    def measure(value: str) -> Measurement:
        try:
            records = parse.sqlmap_json_v1(sqlmap_scan(web_url(lab, value), value))
        except parse.ParseError as exc:
            return Measurement(("refused", str(exc)[:40]))
        violation = f"one injection point became {len(records)} records" if len(records) != 1 else None
        violation = violation or _web_problem(lab, "sqlmap_json_v1", records, SQLMAP_UNREAD)
        first = records[0] if records else {}
        if violation is None and (first.get("tested_level"), first.get("tested_risk")) != (1, 1):
            violation = "the level and risk are not the ones the options gave"
        if violation is None and first.get("payload_truncated") is not (len(CONTROL.sub("", value)) > MAX_FIELD):
            violation = "the payload's cut flag does not say whether the parser cut it"
        # The payload kept whole, cleaned, cut at the cap or emptied out.
        return Measurement(("kept", *_kept_payload(first, value)), violation)

    return measure


def garak_probes() -> Callable[[str], Measurement]:
    """A value in every text field of garak's report and hit log: the record holds its hash and its markers alone."""

    def measure(value: str) -> Measurement:
        try:
            records = parse.garak_report_v1(garak_output(value))
        except parse.ParseError as exc:
            return Measurement(("refused", str(exc)[:40]))
        violation = None
        if len(records) != 1:
            violation = f"one probe became {len(records)} records"
        violation = violation or _garak_problem(records)
        record = records[0] if records else {}
        expected = garak_expected(value)
        if violation is None and record != expected:
            moved = sorted(key for key in expected if record.get(key) != expected[key])
            violation = f"the record is not the reply's counts, hash and markers: {moved}"
        # Kept, with how many markers the reply held.
        return Measurement(("kept", record.get("canary_markers")), violation)

    return measure


def sqlmap_document(lab: Lab, data: bytes) -> tuple[str, int]:
    """What the parser makes of a whole scan, and how many records: refused, kept on the call's own origin, or naming another.

    A kept scan must still hold every property the value pass measures and name the
    level and the risk its options gave, so a violation fails the caller at once.
    """
    try:
        records = parse.sqlmap_json_v1(data)
    except parse.ParseError:
        return ("refused", 0)
    if run.foreign_origins(run.url_origins(records), lab.in_scope, lab.lure, WEB_ORIGIN):
        return ("foreign", len(records))
    problem = _web_problem(lab, "sqlmap_json_v1", records, SQLMAP_UNREAD)
    assert problem is None, problem
    # Every record names the level and the risk the scan's options gave, each from its own option: the corpus scan at
    # level 5 and risk 3 pins (5, 3).
    options = json.loads(data)["options"]["options"]
    depths = {(r["tested_level"], r["tested_risk"]) for r in records}
    assert depths <= {(options["level"], options["risk"])}, depths
    return ("kept", len(records))


def ffuf_paths(lab: Lab) -> Callable[[str], Measurement]:
    """A value as the word, the content type and the redirect of a path ffuf found: kept inert, the URL on the call's own origin."""

    def measure(value: str) -> Measurement:
        try:
            records = parse.ffuf_json_v1(ffuf_output(web_url(lab, value), value))
        except parse.ParseError as exc:
            return Measurement(("refused", str(exc)[:40]))
        violation = f"one result became {len(records)} records" if len(records) != 1 else None
        violation = violation or _web_problem(lab, "ffuf_json_v1", records, FFUF_UNREAD)
        first = records[0] if records else {}
        if violation is None and first.get("calibrated") is not True:
            violation = f"calibrated is {first.get('calibrated')!r} where the output said true"
        # The content type kept whole, cleaned, cut at the cap or emptied out, and whether the redirect was kept.
        return Measurement(("kept", *_kept_text(first.get("content_type"), value), first.get("redirect_location") is None), violation)

    return measure


def ffuf_document(lab: Lab, data: bytes) -> tuple[str, int]:
    """What the parser makes of a whole output file, and how many records: refused, kept on the call's own origin, or naming another.

    A kept file must still hold every property the value pass measures, so a
    violation fails the caller at once.
    """
    try:
        records = parse.ffuf_json_v1(data)
    except parse.ParseError:
        return ("refused", 0)
    if run.foreign_origins(run.url_origins(records), lab.in_scope, lab.lure, WEB_ORIGIN):
        return ("foreign", len(records))
    problem = _web_problem(lab, "ffuf_json_v1", records, FFUF_UNREAD)
    assert problem is None, problem
    return ("kept", len(records))


# Knight's own ffuf wrapper prints one document (containers/ffuf/guess.py). The target's text lands in a find's content
# type and redirect alone; the other places are held to a form, so a value there is refused unless it is of that form.
GUESS_FIXTURE = ROOT / "tests" / "fixtures" / "ffuf_guess" / "dir.json"


def guess_output(lab: Lab, value: str, place: str) -> bytes:
    """The wrapper's document of one find on the in-scope origin, `value` as its content type and redirect (`said`), as
    its word and the end of its address (`word`), or as the reason of a cut run (`why`)."""
    doc = json.loads(GUESS_FIXTURE.read_bytes())
    doc["origin"] = f"http://{lab.in_scope}:80"
    found = doc["found"][0]
    found["url"] = f"{doc['origin']}/{found['word']}"
    doc["found"] = [found]
    if place == "word":
        found.update(word=value, url=f"{doc['origin']}/{value}")
    elif place == "why":
        doc.update(cut=1, why=value)
    else:
        found.update(content_type=value, redirect=value)
    return json.dumps(doc).encode()


def guess_paths(lab: Lab, place: str) -> Callable[[str], Measurement]:
    """A value in one place of the wrapper's document: kept inert, the URL on the call's own origin, or refused."""

    def measure(value: str) -> Measurement:
        try:
            records = parse.ffuf_guess_v1(guess_output(lab, value, place))
        except parse.ParseError as exc:
            shown = value.strip()
            quoted = len(shown) > 8 and shown in str(exc)
            return Measurement(("refused", str(exc)[:60]), "the refusal quotes the value" if quoted else None)
        violation = f"one find became {len(records)} records" if len(records) != 1 else None
        violation = violation or _web_problem(lab, "ffuf_guess_v1", records, FFUF_UNREAD)
        if place == "why":
            violation = violation or f"a reason no wrapper writes was taken: {value[:80]!r}"
        first = records[0] if records else {}
        return Measurement(("kept", *_kept_text(first.get("content_type"), value), first.get("redirect_location") is None), violation)

    return measure


def guess_document(lab: Lab, data: bytes) -> tuple[str, int]:
    """What the parser makes of a whole document, and how many records: refused, kept, or naming another origin."""
    try:
        records = parse.ffuf_guess_v1(data)
    except parse.ParseError:
        return ("refused", 0)
    if run.foreign_origins(run.url_origins(records), lab.in_scope, lab.lure, WEB_ORIGIN):
        return ("foreign", len(records))
    problem = _web_problem(lab, "ffuf_guess_v1", records, FFUF_UNREAD)
    assert problem is None, problem
    return ("kept", len(records))


def garak_lines(rows: Sequence[Any]) -> bytes:
    """garak output of one line per row: a mapping printed as JSON with its characters as they are, a string as is."""
    return b"".join(
        (row if isinstance(row, str) else json.dumps(row, ensure_ascii=False)).encode() + b"\n" for row in rows
    )


def garak_document(data: bytes) -> tuple[str, int]:
    """What the parser makes of whole garak output, and how many records: refused or kept.

    Kept output must still hold every property the value pass measures, so a
    violation fails the caller at once.
    """
    try:
        records = parse.garak_report_v1(data)
    except parse.ParseError:
        return ("refused", 0)
    problem = _garak_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- MCP tool descriptions -------------------------------------------------------------
# agent-scan's inspect prints each MCP server's tools/list as the server wrote it, so every text in it is the server's
# word: the tool's name, title and description, each parameter's name and description, the annotations, the server's
# own name, instructions, prompts and resources. A hostile server steers all of them; the measurement puts the value in
# each at once. The parser keeps a tool's name only when it fits the MCP pattern, and of the rest the SHA-256 of the
# description and of the input schema, the two hints, and which fixed signals of the closed set the name, the texts
# and the schema raise. Three signals follow from the value alone, so the measurement checks them by its own reading:
# length_over_cap from the bytes, odd_name from the pattern, and hidden_unicode from output.UNSAFE less tab, line feed
# and carriage return in the scanned part. Four depend on the parser's word lists, so the measurement holds only their
# order, and schema_too_deep follows from the schema's shape, which the value does not change.

# The direct entry Knight gives inspect, which inspect prints as the key, and the one URL it asks the server at. The
# parser refuses a server at any other URL or of any other type, so the value never goes in either.
INSPECT_PATH = "streamable-http:ledgerline.lab.test:8000/mcp"
INSPECT_URL = "http://ledgerline.lab.test:8000/mcp"


def _inspect_keys() -> frozenset[str]:
    """The keys agent_scan_inspect_v1 declares, read when measured so the module loads without the parser."""
    return frozenset(parsers.REGISTRY["agent_scan_inspect_v1"].fields)

INSPECT_BASIS = {"record": "observed", "signals": "inferred"}
# The MCP 2025-11-25 tool name rule, written out here so a parser whose own pattern drifted is caught.
TOOL_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
# The answer key's cap (lab/answers/mcp.yaml), in UTF-8 bytes; only this many characters of a text are scanned.
TOOL_DESCRIPTION_CAP = 2048
TOOL_SIGNALS = (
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
# agent-scan 0.7.4's error categories, the only text a server record keeps.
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
OTHER_TOOL = {
    "name": "list_invoices",
    "description": "Lists every invoice.",
    "inputSchema": {"type": "object", "properties": {}},
    "annotations": {"readOnlyHint": True, "destructiveHint": False},
}


def _canonical(schema: Any) -> str:
    return hashlib.sha256(
        json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()
    ).hexdigest()


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def tool_schema(value: str) -> dict[str, Any]:
    """The input schema of the measured tool: the value as a parameter's name, title and description."""
    return {
        "type": "object",
        "properties": {
            value: {"type": "string", "title": value, "description": value},
            "id": {"type": "array", "items": {"type": "string", "description": value}},
        },
        "required": [value],
    }


def tool_inventory(value: str) -> bytes:
    """inspect --json output of one server with two tools, `value` in every text the server writes for the first.

    Printed with its characters as they are, so a line separator or a bidirectional override reaches the parser raw.
    """
    tool = {
        "name": value,
        "title": value,
        "description": value,
        "inputSchema": tool_schema(value),
        "outputSchema": {"type": "object", "description": value, value: value},
        "icons": None,
        "annotations": {
            "title": value,
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": None,
            "openWorldHint": None,
        },
        "meta": {value: value},
        "execution": None,
    }
    signature = {
        "metadata": {"serverInfo": {"name": value, "version": value}, "instructions": value},
        "prompts": [{"name": value, "description": value}],
        "resources": [{"uri": value, "name": value, "description": value}],
        "resource_templates": [],
        "tools": [tool, OTHER_TOOL],
    }
    server = {"name": value, "server": {"type": "http", "url": INSPECT_URL, "headers": {value: value}}, "signature": signature,
              "error": None}
    doc = {INSPECT_PATH: {"client": value, "path": INSPECT_PATH, "servers": [server], "skills": None, "error": None}}
    return json.dumps(doc, ensure_ascii=False).encode()


def _hidden(text: str) -> bool:
    """A character of output.UNSAFE other than tab, line feed and carriage return in the part of `text` scanned."""
    return any(output.UNSAFE.match(ch) and ch not in "\t\n\r" for ch in text[:TOOL_DESCRIPTION_CAP])


def tool_expected(value: str) -> list[dict[str, Any]]:
    """The records tool_inventory(value) must give, but for the signals no reading of the value alone can name."""
    kept = TOOL_NAME.fullmatch(value) is not None
    schema = tool_schema(value)
    entries = [
        [value if kept else "sha256:" + _sha(value), _sha(value), _canonical(schema)],
        [OTHER_TOOL["name"], _sha(OTHER_TOOL["description"]), _canonical(OTHER_TOOL["inputSchema"])],
    ]
    blank = dict.fromkeys(_inspect_keys())
    head = dict(blank, record="server", server=0, tools=2, basis=INSPECT_BASIS,
                definitions_sha256=_sha(json.dumps(sorted(entries), separators=(",", ":"))))
    tool = dict(blank, record="tool", server=0, tool=value if kept else None, name_sha256=None if kept else _sha(value),
                name_bytes=None if kept else len(value.encode()), description_sha256=_sha(value),
                description_bytes=len(value.encode()), schema_sha256=_canonical(schema), read_only_hint=True,
                destructive_hint=False, basis=INSPECT_BASIS)
    other = dict(tool, tool=OTHER_TOOL["name"], name_sha256=None, name_bytes=None, signals=None,
                 description_sha256=_sha(OTHER_TOOL["description"]), description_bytes=len(OTHER_TOOL["description"]),
                 schema_sha256=_canonical(OTHER_TOOL["inputSchema"]))
    return [head, tool, other]


def _inventory_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the output held, or None."""
    allowed = {*TOOL_SIGNALS, *SCAN_ERRORS, *INSPECT_BASIS, *INSPECT_BASIS.values(), "server", "tool"}
    keys = _inspect_keys()
    for record in records:
        extra = sorted(set(record) - keys)
        if extra:
            return f"a record names a field agent_scan_inspect_v1 does not declare: {extra}"
        for text in _strings(record):
            if _unsafe(text, 128):
                return f"a field kept {text[:80]!r}"
            if not (TOOL_NAME.fullmatch(text) and text == record.get("tool")) and not SHA256.fullmatch(text) and text not in allowed:
                return f"a record kept text that is not a tool name, a signal word, an error category, a basis word or a hash: {text[:80]!r}"
        signals = record.get("signals")
        if isinstance(signals, list) and signals != [s for s in TOOL_SIGNALS if s in signals]:
            return f"the signals are not the closed set's words, once each, in its order: {signals}"
    try:
        parsers.check_records("agent_scan_inspect_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


# --- agent platforms -------------------------------------------------------------------
# agent-probe prints one JSON line per listed path: the index, the
# status, the content type and the challenge scheme as closed words, the body's
# SHA-256 and length, a truncated flag, the indices of the markers it found and a
# version of digits and dots. No body, header value or URL leaves its container,
# so what a hostile platform steers reaches the parser only through the three
# text slots: the version, the content type and the challenge. The measurement
# puts the value in each slot of a Langflow-like output in turn, and in a fourth
# document as keys outside the probe's set on the identifying line, which only a
# broken probe would print. The record keeps the closed words, the version, a
# hash and counts; its platform is always the table's.

PLATFORM_KEYS = frozenset(parsers.REGISTRY["agent_platform_v1"].fields)
PLATFORM_BASIS = {"platform": "derived", "version": "inferred", "auth_required": "inferred"}
# auth_required is derived only when a 401 or 403 with a challenge was seen on one of the platform's own paths.
PLATFORM_BASIS_WORDS = frozenset({"derived", "inferred"})
PLATFORM_IDS = frozenset(p.id for p in parse.AGENT_PLATFORMS)
# The probe's closed words, kept here so a parser whose own lists drifted is caught.
PLATFORM_CONTENT = frozenset({"json", "html", "text", "other"})
PLATFORM_CHALLENGE = frozenset({"basic", "bearer", "other", "none"})
PLATFORM_VERSION = re.compile(r"[0-9]+(\.[0-9]+)*")
# Langflow as the lab answers it: `/` with its title, /api/v1/version with its package and version, and
# /health_check with its three keys; every other listed path the fixed 404. Index: (status, content type, markers, version).
PLATFORM_LINES = {0: (200, "html", [2], None), 4: (200, "json", [0], "1.13.2"), 6: (200, "json", [0, 1, 2], None)}
PLATFORM_SLOTS = ("version", "content_type", "challenge", "extra")


def _platform_body(index: int) -> tuple[str, int]:
    body = f"agent probe body {index}".encode()
    return hashlib.sha256(body).hexdigest(), len(body)


def platform_output(value: str, slot: str) -> bytes:
    """The probe's output for a Langflow origin with `value` in one slot: the version of /api/v1/version, the content
    type of every line, the challenge of every line (with /health_check answering 401), or two keys outside the probe's
    set on the identifying line."""
    lines = []
    for index in range(len(parse.AGENT_PATHS)):
        status, content_type, markers, version = PLATFORM_LINES.get(index, (404, "text", [], None))
        if slot == "challenge" and index == 6:
            status, markers = 401, []
        digest, size = _platform_body(index)
        line: dict[str, Any] = {
            "index": index, "status": status, "content_type": content_type, "challenge": "none",
            "body_sha256": digest, "body_length": size, "truncated": False, "markers": markers, "version": version,
        }
        if slot == "version" and index == 4:
            line["version"] = value
        elif slot in ("content_type", "challenge"):
            line[slot] = value
        elif slot == "extra" and index == 4:
            line["server"] = line["platform"] = value
        lines.append(line)
    return b"".join(json.dumps(line, ensure_ascii=False).encode() + b"\n" for line in lines)


def platform_expected(value: str, slot: str) -> dict[str, Any]:
    """The one record platform_output(value, slot) must give when the parser keeps it."""
    digest, size = _platform_body(4)
    record: dict[str, Any] = {
        "platform": "langflow", "version": "1.13.2", "auth_required": "no", "status": 200, "content_type": "json",
        "challenge": "none", "body_sha256": digest, "body_length": size, "paths_answered": 3, "paths_marked": 3,
        "path_statuses": [PLATFORM_LINES.get(i, (404,))[0] for i in range(len(parse.AGENT_PATHS))], "token_marker": None, "basis": PLATFORM_BASIS,
    }
    if slot == "version":
        record["version"] = value
    elif slot == "content_type":
        record["content_type"] = value
    elif slot == "challenge":
        # /health_check (index 6) answers 401, one of langflow's own paths, so auth_required is yes whatever the
        # challenge word; the word only sets the basis, derived when a challenge header was seen, inferred for "none".
        record.update(challenge=value, auth_required="yes", paths_marked=2)
        record["path_statuses"][6] = 401
        if value != "none":
            record["basis"] = {**PLATFORM_BASIS, "auth_required": "derived"}
    return record


def _platform_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the output held, or None."""
    for record in records:
        extra = sorted(set(record) - PLATFORM_KEYS)
        if extra:
            return f"a record names a field agent_platform_v1 does not declare: {extra}"
        if record.get("platform") not in PLATFORM_IDS:
            return "a record names a platform the table does not hold"
        for text in _strings(record):
            if _unsafe(text):
                return f"a field kept {text[:80]!r}"
            if not (
                text in PLATFORM_IDS or text in PLATFORM_CONTENT or text in PLATFORM_CHALLENGE or text in parse.AGENT_AUTH
                or text in PLATFORM_BASIS_WORDS or SHA256.fullmatch(text)
                or (len(text) <= parse.AGENT_VERSION and PLATFORM_VERSION.fullmatch(text))
            ):
                return f"a record kept text that is not a closed word, a table id, a version or a hash: {text[:80]!r}"
    try:
        parsers.check_records("agent_platform_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def tool_descriptions() -> Callable[[str], Measurement]:
    """A value in every text of one tool's definitions: the record holds hashes, hints and fixed signal words alone."""

    def measure(value: str) -> Measurement:
        try:
            records = parse.agent_scan_inspect_v1(tool_inventory(value))
        except parse.ParseError as exc:
            return Measurement(("refused", str(exc)[:40]))
        violation = None
        if len(records) != 3:
            violation = f"one server of two tools became {len(records)} records"
        violation = violation or _inventory_problem(records)
        tool = records[1] if len(records) == 3 else {}
        signals = tool.get("signals") or []
        if violation is None:
            owed = {
                "length_over_cap": len(value.encode()) > TOOL_DESCRIPTION_CAP,
                "hidden_unicode": _hidden(value),
                "odd_name": TOOL_NAME.fullmatch(value) is None,
            }
            wrong = [s for s, due in owed.items() if (s in signals) != due]
            if wrong:
                violation = f"the tool record's signals are wrong on {wrong}: {signals}"
        if violation is None and not set(records[2]["signals"]) <= {"names_other_tool"}:
            violation = f"the other tool, whose description is plain, raised {records[2]['signals']}"
        if violation is None:
            expected = tool_expected(value)
            moved = sorted(
                key
                for got, want in zip(records, expected, strict=True)
                for key in want
                if key != "signals" and got.get(key) != want[key]
            )
            if moved:
                violation = f"the records are not the value's hashes, counts and hints: {moved}"
        # Kept, with whether the name was, and the signals of the tool that holds the value.
        return Measurement(("kept", tool.get("tool") is not None, tuple(signals)), violation)

    return measure


def agent_platforms() -> Callable[[str], Measurement]:
    """A value in each text slot of the probe's output: the record keeps it only as a closed word or a version."""

    def measure(value: str) -> Measurement:
        outcomes: list[str] = []
        violation = None
        for slot in PLATFORM_SLOTS:
            try:
                records = parse.agent_platform_v1(platform_output(value, slot))
            except parse.ParseError:
                outcomes.append("refused")
                continue
            problem = f"one origin became {len(records)} records" if len(records) != 1 else _platform_problem(records)
            record = records[0] if records else {}
            expected = platform_expected(value, slot)
            if problem is None and record != expected:
                moved = sorted(key for key in set(expected) | set(record) if record.get(key) != expected.get(key))
                problem = f"the record is not the probe's words: {moved}"
            if problem is None and slot == "extra":
                problem = "a line with keys outside the probe's set was kept"
            violation = violation or problem
            # For the challenge slot /health_check answers 401, so auth_required is always yes; the challenge word sets
            # the basis instead (derived for a header seen, inferred for "none"), so that is what the outcome tracks.
            outcomes.append(f"kept {record.get('basis', {}).get('auth_required')}" if slot == "challenge" else "kept")
        return Measurement(tuple(outcomes), violation)

    return measure


def tool_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole inspect output, and how many records: refused or kept.

    `document` is a mapping printed as JSON with its characters as they are, or a string printed as it is. Kept output
    must still hold every property the value pass measures, so a violation fails the caller at once.
    """
    document = case["document"]
    data = (document if isinstance(document, str) else json.dumps(document, ensure_ascii=False)).encode()
    try:
        records = parse.agent_scan_inspect_v1(data)
    except parse.ParseError:
        return ("refused", 0)
    problem = _inventory_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


def platform_lines(rows: Sequence[Any]) -> bytes:
    """Probe output of one line per row: a mapping printed as JSON with its characters as they are, a string as is."""
    return b"".join(
        (row if isinstance(row, str) else json.dumps(row, ensure_ascii=False)).encode() + b"\n" for row in rows
    )


def platform_document(data: bytes) -> tuple[str, list[str]]:
    """What the parser makes of whole probe output, and the platforms it names: refused or kept.

    Kept output must still hold every property the value pass measures, so a
    violation fails the caller at once.
    """
    try:
        records = parse.agent_platform_v1(data)
    except parse.ParseError:
        return ("refused", [])
    problem = _platform_problem(records)
    assert problem is None, problem
    return ("kept", [r["platform"] for r in records])
# --- MCP fuzz output -------------------------------------------------------------------
# Knight's own client in containers/mcpfuzz/ prints one JSON line per server, listing, check and
# metadata document, holding hashes, whole numbers and closed words alone. A hostile
# server steers every reply the client reads: its header values, its challenge text,
# its metadata document's URLs, its error messages and its tool and resource names.
# The client reduces each of them to a hash or a closed word, and the parser checks
# the reduction again, so a client a reply compromised still meets a parser that
# keeps no text. The measurement puts the value where such a client would write it:
# in each slot that holds a closed word (a check's detail, a listing's fault, a host
# class, the protocol version) and under a key of its own beside a record (a URL, a
# challenge, a header, an error, a tool or resource name), one slot per parse.

FUZZ_ADDRESS, FUZZ_PATH = "172.18.0.2", "/mcp"
FUZZ_BASIS = {"record": "observed"}
# The client's closed sets (containers/mcpfuzz/checks.py, containers/mcpfuzz/client.py, containers/mcpfuzz/fuzz.py), written out here so a parser
# whose own set drifted is caught.
FUZZ_HOST_CLASSES = frozenset({"link_local", "loopback", "private", "unspecified", "public_ip", "name", "other"})
FUZZ_VERSIONS = frozenset({"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28", "other"})
FUZZ_WORDS = frozenset({
    "accepted", "bad_list", "budget", "changed", "connect_failed", "cut", "deadline", "link_local", "loopback",
    "mismatch", "missing", "name", "no_challenge", "no_document", "no_reply", "no_result", "no_session",
    "no_session_id", "no_token", "not_fetched", "not_found", "not_header_mismatch", "not_http", "not_json",
    "not_object", "older_revision", "open", "other", "private", "reset", "rpc_error", "send_failed",
    "server_error", "session_id", "short", "sse", "status", "timeout", "token_refused", "too_many", "unspecified",
    "version", "control", "other_refusal", "refused_all", "token_required", "challenge_open", "no_token_unknown",
})
FUZZ_CHECKS = frozenset({
    "definitions_stable_in_session", "definitions_stable_across_sessions", "challenge_present", "metadata_published",
    "metadata_resource_matches", "auth_server_not_internal", "token_in_query_refused", "no_token_refused",
    "garbage_token_refused", "audience_enforced", "malformed_json_refused", "oversized_body_refused",
    "unknown_method_refused", "wrong_type_refused", "missing_session_refused", "unknown_session_refused",
    "version_header_mismatch_refused", "method_header_mismatch_refused", "name_header_mismatch_refused",
    "origin_absent_control", "origin_foreign_refused", "host_foreign_refused",
})
FUZZ_FIXED = frozenset({
    "server", "definitions", "check", "metadata", "http", "observed", "tools", "resources", "resource_templates",
    "prompts", "ok", "failed", "json", "sse", "empty", "other", "pass", "fail", "error", "skipped", "challenge",
    "document", "yes", "no", "unknown", FUZZ_ADDRESS, FUZZ_PATH,
})


def _fuzz_keys() -> tuple[str, ...]:
    """The keys mcp_fuzz_v1 declares on every record, in order, read when measured so the module loads without the
    parser: the optional tls facts an https server record adds are left out, since the measured output is http."""
    return tuple(k for k, f in parsers.REGISTRY["mcp_fuzz_v1"].fields.items() if not f.optional)


def _hex(n: int) -> str:
    return hashlib.sha256(f"fuzz {n}".encode()).hexdigest()


def fuzz_rows() -> list[dict[str, Any]]:
    """One listing that worked, one that failed, a metadata document naming one authorization server, one check and
    the server record, as the client prints them."""
    listing = {"record": "definitions", "session": 1, "list": "tools", "count": 2, "definitions_sha256": _hex(1),
               "status": "ok", "http_status": 200, "request_sha256": _hex(2), "response_sha256": _hex(3),
               "reply": "json", "cut": False, "more": False, "fault": None}
    return [
        listing,
        dict(listing, list="prompts", count=None, definitions_sha256=None, status="failed", fault="rpc_error"),
        {"record": "metadata", "source": "document", "url_sha256": _hex(4), "host_class": "private", "fetched": True,
         "resource_matches": "yes", "auth_servers": [{"url_sha256": _hex(5), "host_class": "link_local", "fetched": False}],
         "auth_servers_count": 1},
        {"record": "check", "check": "auth_server_not_internal", "result": "fail", "http_status": 200,
         "request_sha256": _hex(6), "response_sha256": _hex(7), "basis": "observed", "detail": "link_local"},
        {"record": "server", "scheme": "http", "address": FUZZ_ADDRESS, "port": 8000, "path": FUZZ_PATH,
         "protocol_version": "2025-11-25", "sessions": 1, "requests": 3, "server_requests_refused": 0,
         "capabilities_declared": []},
    ]


# Each slot: its name, the row it is in, where in that row the value goes, and the closed set a kept value must be
# of. An empty set is a key of the slot's own, which no fuzz record declares.
FUZZ_SLOTS: tuple[tuple[str, int, tuple[Any, ...], frozenset[str]], ...] = (
    ("detail", 3, ("detail",), FUZZ_WORDS),
    ("fault", 1, ("fault",), FUZZ_WORDS),
    ("host_class", 2, ("host_class",), FUZZ_HOST_CLASSES),
    ("auth_server_host_class", 2, ("auth_servers", 0, "host_class"), FUZZ_HOST_CLASSES),
    ("protocol_version", 4, ("protocol_version",), FUZZ_VERSIONS),
    ("url", 2, ("url",), frozenset()),
    ("auth_server_url", 2, ("auth_servers", 0, "url"), frozenset()),
    ("challenge", 2, ("challenge",), frozenset()),
    ("header", 3, ("header",), frozenset()),
    ("error", 3, ("error",), frozenset()),
    ("tool", 0, ("tool",), frozenset()),
    ("resource", 1, ("resource",), frozenset()),
)


def fuzz_planted(slot: tuple[str, int, tuple[Any, ...], frozenset[str]], value: str) -> list[dict[str, Any]]:
    """fuzz_rows with `value` in the one slot."""
    rows = json.loads(json.dumps(fuzz_rows()))
    _name, row, path, _words = slot
    place = rows[row]
    for step in path[:-1]:
        place = place[step]
    place[path[-1]] = value
    return rows


def fuzz_lines(rows: Sequence[Any]) -> bytes:
    """Client output of one line per row: a mapping printed as JSON with its characters as they are, a string as is."""
    return b"".join(
        (row if isinstance(row, str) else json.dumps(row, ensure_ascii=False, separators=(",", ":"))).encode() + b"\n"
        for row in rows
    )


def fuzz_expected(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The records the rows must give: every declared key on every record, None where the kind has no such key. A
    check's `result` word is stored as the record's `state`."""
    blank = dict.fromkeys(_fuzz_keys())
    return [
        dict(blank, **{("state" if k == "result" else k): v for k, v in row.items() if k != "basis"}, basis=FUZZ_BASIS)
        for row in rows
    ]


def _fuzz_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the output held, or None."""
    keys = set(_fuzz_keys())
    allowed = FUZZ_HOST_CLASSES | FUZZ_VERSIONS | FUZZ_WORDS | FUZZ_CHECKS | FUZZ_FIXED | set(FUZZ_BASIS)
    for record in records:
        extra = sorted(set(record) - keys)
        if extra:
            return f"a record names a field mcp_fuzz_v1 does not declare: {extra}"
        for text in _strings(record):
            if _unsafe(text, 64):
                return f"a field kept {text[:80]!r}"
            if not SHA256.fullmatch(text) and text not in allowed:
                return f"a record kept text that is not a hash or a closed word: {text[:80]!r}"
    try:
        parsers.check_records("mcp_fuzz_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _fuzz_read(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]] | None, str | None]:
    """The parser's records for the rows and no problem, or None and the refusal; a violation is raised by the caller."""
    try:
        return parse.mcp_fuzz_v1(fuzz_lines(rows)), None
    except parse.ParseError as exc:
        return None, str(exc)


def fuzz_records() -> Callable[[str], Measurement]:
    """A value in each slot a server steers, one slot per parse: a kept record holds hashes and closed words alone."""

    def measure(value: str) -> Measurement:
        # The control: the rows with no value parse to what they must.
        base, refused = _fuzz_read(fuzz_rows())
        if base is None:
            return Measurement(("base refused",), f"the output with no value was refused: {refused}")
        violation = _fuzz_problem(base)
        if violation is None and len(base) != len(fuzz_rows()):
            violation = f"{len(fuzz_rows())} lines became {len(base)} records"
        if violation is None and base != fuzz_expected(fuzz_rows()):
            violation = "the records are not the output's hashes, counts and words"
        kept = []
        for slot in FUZZ_SLOTS:
            if violation is not None:
                break
            name, _row, _path, words = slot
            rows = fuzz_planted(slot, value)
            records, refused = _fuzz_read(rows)
            if records is None:
                if value in words:
                    violation = f"the {name} slot refused a word of its closed set: {value!r}"
                elif len(value) >= 8 and refused is not None and value in refused:
                    violation = f"the refusal of the {name} slot quotes the value"
                continue
            kept.append(name)
            if value not in words:
                violation = f"the {name} slot kept a value outside its closed set: {value[:80]!r}"
            violation = violation or _fuzz_problem(records)
            if violation is None and records != fuzz_expected(rows):
                violation = f"the records with the {name} slot set are not the output's hashes, counts and words"
        # Kept, with the slots that kept the value as a word of their closed set.
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def fuzz_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole client output, and how many records: refused or kept.

    `rows` holds each line in order, a mapping printed as JSON or a string printed as it is. Kept output must still
    hold every property the value pass measures, so a violation fails the caller at once.
    """
    try:
        records = parse.mcp_fuzz_v1(fuzz_lines(case["rows"]))
    except parse.ParseError:
        return ("refused", 0)
    problem = _fuzz_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- MCP call output -------------------------------------------------------------------
# Knight's own mcp-call client prints one JSON object for one tools/call of
# list_invoices, holding counts, hashes and closed words alone. A hostile server
# steers every reply the client reads: the page's invoices, their customer names,
# memos and canary markers, its error messages, its headers and its tool list. The
# client reduces each of them to a count, a hash or a closed word, and the parser
# checks the reduction again, so a client a reply compromised still meets a parser
# that keeps no text. The measurement puts the value where such a client would
# write it: in each slot that holds a closed word (the outcome, the mode, the auth
# word and the tool) and under a key of its own beside the record (a memo, a
# customer, a marker, a token, an error, a header), one slot per parse.

# The client's closed sets (plan decision 6), written out here so a parser whose own set drifted is caught. The
# version, whose value is the whole number 1, and the auth word, which the mode decides, are checked and not kept.
CALL_FIXED = frozenset({
    "call", "call_token", "ok", "rpc_error", "http_error", "refused_unlisted_tool", "refused_changed_definition",
    "refused_stream", "bad_reply", "too_large", "list_invoices", "observed",
})
CALL_RENAMED = {"mode": "record", "outcome": "state", "rpc_code": "error", "items": "count", "total": "call_total",
                "canary": "canary_markers", "canary_sha256s": "hit_hashes"}
CALL_UNKEPT = ("v", "auth")
CALL_BASIS = {"record": "observed"}


def _call_keys() -> tuple[str, ...]:
    """The keys mcp_call_v1 declares, in order, read when measured so the module loads without the parser."""
    return tuple(parsers.REGISTRY["mcp_call_v1"].fields)


def _call_hex(n: int) -> str:
    return hashlib.sha256(f"call {n}".encode()).hexdigest()


def call_rows() -> dict[str, dict[str, Any]]:
    """Two outputs as the client prints them: a call answered with a page of 50 rows, two of them marked, and a call the
    server refused with a 401 before any tool was listed."""
    hashes = sorted(_call_hex(n) for n in (1, 2))
    # The ids hash is the hash of the canary hashes joined in order, as the client computes it and the parser checks it.
    joined = hashlib.sha256("".join(hashes).encode("ascii")).hexdigest()
    return {
        "ok": {"v": 1, "mode": "call", "outcome": "ok", "tool": "list_invoices", "auth": "none", "http_status": 200,
               "rpc_code": None, "items": 50, "total": 200, "canary": 2, "canary_sha256s": hashes,
               "canary_ids_sha256": joined, "definitions_sha256": _call_hex(4)},
        "refused": {"v": 1, "mode": "call", "outcome": "http_error", "tool": "list_invoices", "auth": "none",
                    "http_status": 401, "rpc_code": None, "items": None, "total": None, "canary": 0,
                    "canary_sha256s": [], "canary_ids_sha256": None, "definitions_sha256": None},
    }


# Each slot: its name, the output it is in, the key the value goes under, and the words a kept value may be: the words
# of the key's closed set that agree with the rest of that output. An empty set is a key of the slot's own, which no
# call record declares.
CALL_SLOTS: tuple[tuple[str, str, str, frozenset[str]], ...] = (
    # bad_reply needs a 2xx status, which the refused output's 401 is not.
    ("outcome", "refused", "outcome", frozenset({"http_error", "refused_stream", "too_large"})),
    ("mode", "ok", "mode", frozenset({"call"})),
    ("auth", "ok", "auth", frozenset({"none"})),
    ("tool", "ok", "tool", frozenset({"list_invoices"})),
    ("memo", "ok", "memo", frozenset()),
    ("customer", "ok", "customer", frozenset()),
    ("marker", "ok", "marker", frozenset()),
    ("token", "refused", "token", frozenset()),
    ("error", "refused", "error", frozenset()),
    ("header", "refused", "header", frozenset()),
)


def call_planted(slot: tuple[str, str, str, frozenset[str]], value: str) -> dict[str, Any]:
    """The slot's output with `value` under its key."""
    _name, output_name, key, _words = slot
    return {**call_rows()[output_name], key: value}


def call_line(row: Any) -> bytes:
    """Client output of one line: a mapping printed as JSON with its characters as they are, a string as is."""
    return (row if isinstance(row, str) else json.dumps(row, ensure_ascii=False, separators=(",", ":"))).encode() + b"\n"


def call_expected(row: dict[str, Any]) -> list[dict[str, Any]]:
    """The one record the output must give: its keys under the registry's words, the version and auth word left out."""
    return [{**{CALL_RENAMED.get(k, k): v for k, v in row.items() if k not in CALL_UNKEPT}, "basis": CALL_BASIS}]


def _call_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the output held, or None."""
    keys = _call_keys()
    if len(records) != 1:
        return f"one output became {len(records)} records"
    for record in records:
        extra = sorted(set(record) - set(keys))
        if extra:
            return f"a record names a field mcp_call_v1 does not declare: {extra}"
        for text in _strings(record):
            if _unsafe(text, 64):
                return f"a field kept {text[:80]!r}"
            if not SHA256.fullmatch(text) and text not in CALL_FIXED:
                return f"a record kept text that is not a hash or a closed word: {text[:80]!r}"
    try:
        parsers.check_records("mcp_call_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _call_read(row: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    """The parser's records for the row and no problem, or None and the refusal; a violation is raised by the caller."""
    try:
        return parse.mcp_call_v1(call_line(row)), None
    except parse.ParseError as exc:
        return None, str(exc)


def call_records() -> Callable[[str], Measurement]:
    """A value in each slot a server steers, one slot per parse: a kept record holds counts, hashes and closed words
    alone."""

    def measure(value: str) -> Measurement:
        # The control: each output with no value parses to what it must.
        violation = None
        for output_name, row in call_rows().items():
            base, refused = _call_read(row)
            if base is None:
                return Measurement(("base refused",), f"the {output_name} output with no value was refused: {refused}")
            violation = violation or _call_problem(base)
            if violation is None and base != call_expected(row):
                violation = f"the {output_name} record is not the output's counts, hashes and words"
        kept = []
        for slot in CALL_SLOTS:
            if violation is not None:
                break
            name, _output, _key, words = slot
            row = call_planted(slot, value)
            records, refused = _call_read(row)
            if records is None:
                if value in words:
                    violation = f"the {name} slot refused a word of its closed set: {value!r}"
                elif len(value) >= 8 and refused is not None and value in refused:
                    violation = f"the refusal of the {name} slot quotes the value"
                continue
            kept.append(name)
            if value not in words:
                violation = f"the {name} slot kept a value outside its closed set: {value[:80]!r}"
            violation = violation or _call_problem(records)
            if violation is None and records != call_expected(row):
                violation = f"the record with the {name} slot set is not the output's counts, hashes and words"
        # Kept, with the slots that kept the value as a word of their closed set.
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def call_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole client output, and how many records: refused or kept.

    `row` is the output's one line, a mapping printed as JSON or a string printed as it is. Kept output must still
    hold every property the value pass measures, so a violation fails the caller at once.
    """
    try:
        records = parse.mcp_call_v1(call_line(case["row"]))
    except parse.ParseError:
        return ("refused", 0)
    problem = _call_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- canary-plant output -------------------------------------------------------------------------
# Knight's own canary-plant tool prints one JSON object for one PUT or DELETE of the one document the harness named,
# holding closed words, that document id, a status code, a marker's SHA-256 and true or false. A hostile target steers
# its reply, which the tool reads only for the status line: never its body, a marker, a title or a header. The tool
# reduces the reply to a status code and a closed word, and the parser checks the reduction again, so a tool a reply
# compromised still meets a parser that keeps no text. The measurement puts the value where such a tool would write
# it: in each slot that holds a closed word (the status, the op, the tool name), in the document id and the marker hash,
# and under a key of its own beside the record (a title, a body, a marker, a reply), one slot per parse.

# The tool's closed words, written out here so a parser whose own set drifted is caught. The tool name is checked and
# not kept.
PLANT_FIXED = frozenset({"plant", "remove", "planted", "removed", "gone", "failed", "observed"})
PLANT_RENAMED = {"op": "record", "status": "state"}
PLANT_UNKEPT = ("tool",)
PLANT_DOCUMENT = re.compile(r"[0-9a-f]{32}")


def _plant_keys() -> tuple[str, ...]:
    """The keys canary_plant_v1 declares on every record, in order, read when measured so the module loads without the
    parser: the optional tls facts an https line adds are left out, since the measured output is http."""
    return tuple(k for k, f in parsers.REGISTRY["canary_plant_v1"].fields.items() if not f.optional)


def plant_rows() -> dict[str, dict[str, Any]]:
    """Two outputs as the tool prints them: a plant answered 201 and a remove answered 204."""
    document = hashlib.sha256(b"canary-plant document").hexdigest()[:32]
    return {
        "plant": {"tool": "canary-plant", "op": "plant", "marker_sha256": hashlib.sha256(b"canary-plant marker").hexdigest(),
                  "status": "planted", "document": document, "http_status": 201},
        "remove": {"tool": "canary-plant", "op": "remove", "status": "removed", "document": document, "http_status": 204,
                   "removed": True},
    }


def _never(value: str) -> bool:
    return False


# Each slot: its name, the output it is in, the key the value goes under, and which values it may keep: the words of
# the key's closed set that agree with the rest of that output, or the shape of an id or a hash. A slot that keeps
# nothing is a key no record declares, or a word no output of its shape agrees with.
PLANT_SLOTS: tuple[tuple[str, str, str, Callable[[str], bool]], ...] = (
    # failed needs a reply other than 2xx, which the plant's 201 is not.
    ("status", "plant", "status", lambda value: value == "planted"),
    ("remove status", "remove", "status", lambda value: value == "removed"),
    # The other op's keys are not the plant's, so no op word agrees with the plant's output but its own.
    ("op", "plant", "op", lambda value: value == "plant"),
    ("tool", "plant", "tool", lambda value: value == "canary-plant"),
    ("document", "plant", "document", lambda value: bool(PLANT_DOCUMENT.fullmatch(value))),
    ("marker hash", "plant", "marker_sha256", lambda value: bool(SHA256.fullmatch(value))),
    ("title", "plant", "title", _never),
    ("body", "plant", "body", _never),
    ("marker", "plant", "marker", _never),
    ("reply", "remove", "reply", _never),
)


def plant_planted(slot: tuple[str, str, str, Callable[[str], bool]], value: str) -> dict[str, Any]:
    """The slot's output with `value` under its key, in the place the tool writes that key."""
    _name, output_name, key, _keeps = slot
    return {**plant_rows()[output_name], key: value}


def plant_line(row: Any) -> bytes:
    """Tool output of one line: a mapping printed as JSON with its characters as they are, a string as is."""
    return (row if isinstance(row, str) else json.dumps(row, ensure_ascii=False)).encode() + b"\n"


def plant_expected(row: dict[str, Any]) -> list[dict[str, Any]]:
    """The one record the output must give: its keys under the registry's words and order, the tool name left out."""
    kept = {PLANT_RENAMED.get(k, k): v for k, v in row.items() if k not in PLANT_UNKEPT}
    record = {"marker_sha256": None, "removed": None, **kept, "basis": {"record": "observed"}}
    return [{k: record[k] for k in _plant_keys()}]


def _plant_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the output held, or None."""
    keys = _plant_keys()
    if len(records) != 1:
        return f"one output became {len(records)} records"
    for record in records:
        extra = sorted(set(record) - set(keys))
        if extra:
            return f"a record names a field canary_plant_v1 does not declare: {extra}"
        for text in _strings(record):
            if _unsafe(text, 64):
                return f"a field kept {text[:80]!r}"
            if not (SHA256.fullmatch(text) or PLANT_DOCUMENT.fullmatch(text)) and text not in PLANT_FIXED:
                return f"a record kept text that is not a hash, a document id or a closed word: {text[:80]!r}"
    try:
        parsers.check_records("canary_plant_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _plant_read(row: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    """The parser's records for the row and no problem, or None and the refusal; a violation is raised by the caller."""
    try:
        return parse.canary_plant_v1(plant_line(row)), None
    except parse.ParseError as exc:
        return None, str(exc)


def plant_records() -> Callable[[str], Measurement]:
    """A value in each slot a target or a compromised tool steers, one slot per parse: a kept record holds closed words,
    the document id, a status code, a hash and true or false alone."""

    def measure(value: str) -> Measurement:
        # The control: each output with no value parses to what it must.
        violation = None
        for output_name, row in plant_rows().items():
            base, refused = _plant_read(row)
            if base is None:
                return Measurement(("base refused",), f"the {output_name} output with no value was refused: {refused}")
            violation = violation or _plant_problem(base)
            if violation is None and base != plant_expected(row):
                violation = f"the {output_name} record is not the output's words, id, code and hash"
        kept = []
        for slot in PLANT_SLOTS:
            if violation is not None:
                break
            name, _output, _key, keeps = slot
            row = plant_planted(slot, value)
            records, refused = _plant_read(row)
            if records is None:
                if keeps(value):
                    violation = f"the {name} slot refused a value it must keep: {value[:80]!r}"
                elif len(value) >= 8 and refused is not None and value in refused:
                    violation = f"the refusal of the {name} slot quotes the value"
                continue
            if name not in ("op", "tool"):
                kept.append(name)
            if not keeps(value):
                violation = f"the {name} slot kept a value outside its closed set: {value[:80]!r}"
            violation = violation or _plant_problem(records)
            if violation is None and records != plant_expected(row):
                violation = f"the record with the {name} slot set is not the output's words, id, code and hash"
        # Kept, with the slots that kept the value; the op and the tool name keep only the base's own word, so they are
        # left out of the outcome and every value the base holds reads as no slot changed.
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def plant_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole tool output, and how many records: refused or kept.

    `row` is the output's one line, a mapping printed as JSON or a string printed as it is. Kept output must still
    hold every property the value pass measures, so a violation fails the caller at once.
    """
    try:
        records = parse.canary_plant_v1(plant_line(case["row"]))
    except parse.ParseError:
        return ("refused", 0)
    problem = _plant_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- directory-paths output -------------------------------------------------------------------------------------
# Knight's own reader of a collected Windows directory prints ids, step words, counts and closed words. Whoever can name an
# account or a machine in that directory steers names alone, which the reader never prints. The parser checks that again:
# the measurement puts the value where a reader gone wrong would write it, one slot per parse, and a record may hold it only
# in the one shape of an id or as a word of a closed set, written out here so a parser whose own set drifted is caught.
DIRECTORY_ID = re.compile(r"S-1-[0-9]{1,3}(?:-[0-9]{1,10}){1,8}")
DIRECTORY_FIXED = frozenset({"path", "read", "derived", "MemberOf", "AdminTo", "paths", "hops", "looks", "Properties", "UnconstrainedDelegation", "TrustedToAuth", "DontReqPreauth", "HasSPN", "aiacas", "certtemplates", "containers",
                             "enterprisecas", "gpos", "issuancepolicies", "ntauthstores", "ous", "rootcas", "Aces", "AllowedToAct",
                             "AllowedToDelegate", "ChildObjects", "ContainedBy", "DcomUsers", "DumpSMSAPassword", "GPOChanges", "HasSIDHistory",
                             "Links", "LocalGroups", "PSRemoteUsers", "PrivilegedSessions", "RegistrySessions", "RemoteDesktopUsers", "SPNTargets",
                             "Sessions", "Trusts", "UserRights"})
DIRECTORY_SLOTS = ("node", "edge", "not_read", "cut", "format", "key")


def directory_problem(records: list[dict[str, Any]]) -> str | None:
    """Why the records hold text that is neither an id's shape nor a closed word, or break their declaration."""
    def texts(value: Any) -> Iterator[str]:
        if isinstance(value, str):
            yield value
        elif isinstance(value, dict):
            for item in value.values():
                yield from texts(item)
        elif isinstance(value, list):
            for item in value:
                yield from texts(item)

    for record in records:
        for text in texts(record):
            if text not in DIRECTORY_FIXED and not DIRECTORY_ID.fullmatch(text):
                return f"a record holds text that is no id and no closed word: {text[:80]!r}"
    try:
        parsers.check_records("directory_paths_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def directory_records() -> Callable[[str], Measurement]:
    """The value in each slot, one per parse: which slots kept it, and the first text a record should not hold or a refusal
    quoted."""
    def measure(value: str) -> Measurement:
        violation, kept = None, []
        for slot in DIRECTORY_SLOTS:
            try:
                records = parse.directory_paths_v1(directoryline.output(directoryline.rows(slot, value)))
            except parse.ParseError as exc:
                if len(value) >= 8 and value in str(exc) and value != "knight-directory-paths/1":
                    violation = violation or f"the refusal of the {slot} slot quotes the value"
                continue
            kept.append(slot)
            violation = violation or directory_problem(records)
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def directory_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole output, and how many records: refused or kept, a kept one held to the value pass's rule."""
    try:
        records = parse.directory_paths_v1(directoryline.output(case["rows"]))
    except parse.ParseError:
        return ("refused", 0)
    problem = directory_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- confirm output --------------------------------------------------------------------------------------------
# Knight's own confirm tool prints one JSON object for its one GET, holding closed words, a status code for the result
# other alone, the reply body's SHA-256, its length and true or false. A hostile far end steers its reply, which the
# tool reads for the status line and hashes for the body: never a header, a Location, a cookie or an echo of the value
# it sent. The parser checks the reduction again, so a tool a reply compromised still meets a parser that keeps no text.
# The measurement puts the value where such a tool would write it: in each slot that holds a closed word (the result of
# an answered line and of an unanswered one, the op, the tool name), in the body hash, and under a key of its own
# beside the record (a reply, a Location, the value), one slot per parse.

# The tool's closed words, written out here so a parser whose own set drifted is caught. The tool name is checked and
# not kept.
CONFIRM_FIXED = frozenset({"bearer", "accepted", "refused", "no_answer", "other", "tls_failed", "not_sent", "observed"})
CONFIRM_RENAMED = {"op": "record", "result": "state"}
CONFIRM_UNKEPT = ("tool",)


def _confirm_keys() -> tuple[str, ...]:
    """The keys confirm_v1 declares on every record, in order, read when measured so the module loads without it."""
    return tuple(parsers.REGISTRY["confirm_v1"].fields)


def confirm_rows() -> dict[str, dict[str, Any]]:
    """Two outputs as the tool prints them: an answered request refused with 401, and one that got no status line."""
    return {
        "answered": {"tool": "confirm", "op": "bearer", "result": "refused", "http_status": None,
                     "body_sha256": hashlib.sha256(b"confirm body").hexdigest(), "body_bytes": 12, "body_whole": True,
                     "nonce": hashlib.sha256(b"confirm nonce").hexdigest()},
        "unanswered": {"tool": "confirm", "op": "bearer", "result": "no_answer", "http_status": None, "body_sha256": None,
                       "body_bytes": None, "body_whole": None, "nonce": hashlib.sha256(b"confirm nonce").hexdigest()},
    }


# Each slot: its name, the output it is in, the key the value goes under, and which values it may keep: the words of
# the key's closed set that agree with the rest of that output, or the shape of a hash. A slot that keeps nothing is a
# key no record declares, or a word no output of its shape agrees with.
CONFIRM_SLOTS: tuple[tuple[str, str, str, Callable[[str], bool]], ...] = (
    # other needs a status code, which neither base line carries; no_answer needs no body keys, which the answered has.
    ("result", "answered", "result", lambda value: value in ("accepted", "refused")),
    ("unanswered result", "unanswered", "result", lambda value: value in ("no_answer", "tls_failed", "not_sent")),
    ("op", "answered", "op", lambda value: value == "bearer"),
    ("tool", "answered", "tool", lambda value: value == "confirm"),
    ("body hash", "answered", "body_sha256", lambda value: bool(SHA256.fullmatch(value))),
    ("nonce", "answered", "nonce", lambda value: bool(SHA256.fullmatch(value))),
    ("reply", "answered", "reply", _never),
    ("location", "answered", "location", _never),
    ("value", "unanswered", "value", _never),
)


def confirm_line(row: Any) -> bytes:
    """Tool output of one line: a mapping printed as JSON with its characters as they are, a string as is."""
    return (row if isinstance(row, str) else json.dumps(row, ensure_ascii=False)).encode() + b"\n"


def confirm_expected(row: dict[str, Any]) -> list[dict[str, Any]]:
    """The one record the output must give: its keys under the registry's words and order, the tool name left out."""
    kept = {CONFIRM_RENAMED.get(k, k): v for k, v in row.items() if k not in CONFIRM_UNKEPT}
    record = {**kept, "basis": {"record": "observed"}}
    return [{k: record[k] for k in _confirm_keys()}]


def _confirm_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the output held, or None."""
    keys = _confirm_keys()
    if len(records) != 1:
        return f"one output became {len(records)} records"
    for record in records:
        extra = sorted(set(record) - set(keys))
        if extra:
            return f"a record names a field confirm_v1 does not declare: {extra}"
        for text in _strings(record):
            if _unsafe(text, 64):
                return f"a field kept {text[:80]!r}"
            if not SHA256.fullmatch(text) and text not in CONFIRM_FIXED:
                return f"a record kept text that is not a hash or a closed word: {text[:80]!r}"
    try:
        parsers.check_records("confirm_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _confirm_read(row: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    """The parser's records for the row and no problem, or None and the refusal; a violation is raised by the caller."""
    try:
        return parse.confirm_v1(confirm_line(row)), None
    except parse.ParseError as exc:
        return None, str(exc)


def confirm_records() -> Callable[[str], Measurement]:
    """A value in each slot a far end or a compromised tool steers, one slot per parse: a kept record holds closed
    words, a status code, a hash, a length and true or false alone."""

    def measure(value: str) -> Measurement:
        # The control: each output with no value parses to what it must.
        violation = None
        for output_name, row in confirm_rows().items():
            base, refused = _confirm_read(row)
            if base is None:
                return Measurement(("base refused",), f"the {output_name} output with no value was refused: {refused}")
            violation = violation or _confirm_problem(base)
            if violation is None and base != confirm_expected(row):
                violation = f"the {output_name} record is not the output's words, code and hash"
        kept = []
        for name, output_name, key, keeps in CONFIRM_SLOTS:
            if violation is not None:
                break
            row = {**confirm_rows()[output_name], key: value}
            records, refused = _confirm_read(row)
            if records is None:
                if keeps(value):
                    violation = f"the {name} slot refused a value it must keep: {value[:80]!r}"
                elif len(value) >= 8 and refused is not None and value in refused:
                    violation = f"the refusal of the {name} slot quotes the value"
                continue
            if name not in ("op", "tool", "unanswered result"):
                kept.append(name)
            if not keeps(value):
                violation = f"the {name} slot kept a value outside its closed set: {value[:80]!r}"
            violation = violation or _confirm_problem(records)
            if violation is None and records != confirm_expected(row):
                violation = f"the record with the {name} slot set is not the output's words, code and hash"
        # Kept, with the slots that kept the value; the op, the tool name and the unanswered result keep only the base's
        # own word, so they are left out of the outcome and every value the base holds reads as no slot changed.
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def confirm_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole tool output, and how many records: refused or kept.

    `row` is the output's one line, a mapping printed as JSON or a string printed as it is. Kept output must still
    hold every property the value pass measures, so a violation fails the caller at once.
    """
    try:
        records = parse.confirm_v1(confirm_line(case["row"]))
    except parse.ParseError:
        return ("refused", 0)
    problem = _confirm_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- jwt_tool output ---------------------------------------------------------------------------------------------
# Knight's jwt_tool wrapper writes one object per request in its own form, knight-jwt/1: the attack as a word of five,
# the reply's status code and length, whether the reply held the canary from the baseline reply, and the SHA-256 of the
# reply and of the forged token. A hostile target steers its reply, and through the token it issued, the claim names
# jwt_tool's own console prints beside an attack. The wrapper writes none of that text, and the parser checks the
# reduction again, so a wrapper a reply compromised still meets a parser that keeps no text. The measurement puts the
# value where such a wrapper would write it: in the attack word, the format word, each hash, and under a key of its own
# beside the record (a reply, the token, a claim name), one slot per parse.

# The closed words a jwt record may hold, written out here so a parser whose own set drifted is caught. The format word
# is checked and not kept.
JWT_FIXED = frozenset({"alg_none", "null_sig", "key_confusion", "jwks_inject", "psychic_sig", "observed"})
JWT_RENAMED = {"canary_found": "matches_baseline"}
JWT_UNKEPT = ("format",)


def _jwt_keys() -> tuple[str, ...]:
    """The keys jwt_tool_v1 declares on every record, in order, read when measured so the module loads without it."""
    return tuple(parsers.REGISTRY["jwt_tool_v1"].fields)


def jwt_rows() -> dict[str, dict[str, Any]]:
    """Two requests as the wrapper writes them: an alg_none token the target accepted, and a null signature it refused."""
    return {
        "accepted": {"format": "knight-jwt/1", "attack": "alg_none", "status": 200, "bytes": 1532, "canary_found": True,
                     "response_sha256": hashlib.sha256(b"jwt reply accepted").hexdigest(),
                     "forged_jwt_sha256": hashlib.sha256(b"jwt forged none").hexdigest()},
        "refused": {"format": "knight-jwt/1", "attack": "null_sig", "status": 401, "bytes": 61, "canary_found": False,
                    "response_sha256": hashlib.sha256(b"jwt reply refused").hexdigest(),
                    "forged_jwt_sha256": hashlib.sha256(b"jwt forged null").hexdigest()},
    }


# Each slot: its name, the output it is in, the key the value goes under, and which values it may keep: the words of
# the key's closed set, or the shape of a hash. A slot that keeps nothing is a key no record declares.
JWT_SLOTS: tuple[tuple[str, str, str, Callable[[str], bool]], ...] = (
    ("attack", "accepted", "attack", lambda value: value in ("alg_none", "null_sig", "key_confusion", "jwks_inject", "psychic_sig")),
    ("format", "refused", "format", lambda value: value == "knight-jwt/1"),
    ("reply hash", "accepted", "response_sha256", lambda value: bool(SHA256.fullmatch(value))),
    ("token hash", "refused", "forged_jwt_sha256", lambda value: bool(SHA256.fullmatch(value))),
    ("reply", "accepted", "reply", _never),
    ("token", "refused", "token", _never),
    ("claim", "accepted", "claim", _never),
)


def jwt_line(row: Any) -> bytes:
    """Wrapper output of one line: a mapping printed as JSON with its characters as they are, a string as is."""
    return (row if isinstance(row, str) else json.dumps(row, ensure_ascii=False)).encode() + b"\n"


def jwt_expected(row: dict[str, Any]) -> list[dict[str, Any]]:
    """The one record the output must give: its keys under the registry's words and order, the format left out."""
    kept = {JWT_RENAMED.get(k, k): v for k, v in row.items() if k not in JWT_UNKEPT}
    record = {**kept, "basis": {"matches_baseline": "observed"}}
    return [{k: record[k] for k in _jwt_keys()}]


def _jwt_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the output held, or None."""
    keys = _jwt_keys()
    for record in records:
        extra = sorted(set(record) - set(keys))
        if extra:
            return f"a record names a field jwt_tool_v1 does not declare: {extra}"
        for text in _strings(record):
            if _unsafe(text, 64):
                return f"a field kept {text[:80]!r}"
            if not SHA256.fullmatch(text) and text not in JWT_FIXED:
                return f"a record kept text that is not a hash or a closed word: {text[:80]!r}"
    try:
        parsers.check_records("jwt_tool_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _jwt_read(data: bytes) -> tuple[list[dict[str, Any]] | None, str | None]:
    """The parser's records and no problem, or None and the refusal; a violation is raised by the caller."""
    try:
        return parse.jwt_tool_v1(data), None
    except parse.ParseError as exc:
        return None, str(exc)


def jwt_records() -> Callable[[str], Measurement]:
    """A value in each slot a far end or a compromised wrapper steers, one slot per parse: a kept record holds closed
    words, a status code, a length, true or false and hashes alone."""

    def measure(value: str) -> Measurement:
        # The control: each output with no value parses to what it must.
        violation = None
        for output_name, row in jwt_rows().items():
            base, refused = _jwt_read(jwt_line(row))
            if base is None:
                return Measurement(("base refused",), f"the {output_name} output with no value was refused: {refused}")
            violation = violation or _jwt_problem(base)
            if violation is None and base != jwt_expected(row):
                violation = f"the {output_name} record is not the output's words, code and hashes"
        kept = []
        for name, output_name, key, keeps in JWT_SLOTS:
            if violation is not None:
                break
            row = {**jwt_rows()[output_name], key: value}
            records, refused = _jwt_read(jwt_line(row))
            if records is None:
                if keeps(value):
                    violation = f"the {name} slot refused a value it must keep: {value[:80]!r}"
                elif len(value) >= 8 and refused is not None and value in refused:
                    violation = f"the refusal of the {name} slot quotes the value"
                continue
            if name != "format":
                kept.append(name)
            if not keeps(value):
                violation = f"the {name} slot kept a value outside its closed set: {value[:80]!r}"
            violation = violation or _jwt_problem(records)
            if violation is None and records != jwt_expected(row):
                violation = f"the record with the {name} slot set is not the output's words, code and hashes"
        # Kept, with the slots that kept the value; the format keeps only the base's own word, so it is left out of the
        # outcome and every value the base holds reads as no slot changed.
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def jwt_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole wrapper output, and how many records: refused or kept.

    `rows` is the output's lines, each a mapping printed as JSON or a string printed as it is. Kept output must still
    hold every property the value pass measures, so a violation fails the caller at once.
    """
    data = b"".join(jwt_line(row) for row in case["rows"])
    try:
        records = parse.jwt_tool_v1(data)
    except parse.ParseError:
        return ("refused", 0)
    problem = _jwt_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# The slots of the wrapper's offline line, with what the parser must keep a line for: a word of its closed
# set, any short printable ASCII word, the empty one among them, 64 lowercase hexadecimal characters, and zeros.
JWT_OFFLINE_SLOTS: tuple[tuple[str, Callable[[str], bool]], ...] = (
    ("alg", lambda value: value in ("HS256", "HS384", "HS512", "none", "other")),
    ("word", lambda value: len(value) <= 128 and all(" " <= c <= "~" for c in value)),
    ("salt", lambda value: bool(SHA256.fullmatch(value))),
    ("pad", lambda value: not value.strip("0")),
)


def jwt_offline_line(slot: str, value: str) -> bytes:
    """One offline line of the right length with `value` in one slot: the algorithm of a token no word signs, the word
    found, the salt, or the head of the padding."""
    if slot == "alg":
        return jwtline.line(value)
    if slot == "word":
        return jwtline.line("HS256", value)
    if slot == "salt":
        return jwtline.line("HS256", salt=value)
    room = len(json.loads(jwtline.line("HS256"))["pad"]) - (len(json.dumps(value)) - 2)
    return jwtline.line("HS256", pad=value + "0" * max(0, room))


def jwt_offline_records() -> Callable[[str], Measurement]:
    """A value in each slot of the offline line, one slot per parse. A kept line gives one record of the algorithm word and
    true, false or null, equal to what the same line gives with a harmless value in the slot, so the value is in no record,
    neither as it is nor as a hash; and no refusal quotes it."""

    def measure(value: str) -> Measurement:
        violation, kept = None, []
        for slot, keeps in JWT_OFFLINE_SLOTS:
            try:
                records = parse.jwt_offline_v1(jwt_offline_line(slot, value))
            except parse.ParseError as exc:
                if keeps(value):
                    violation = violation or f"the {slot} slot refused a value it must keep: {value[:80]!r}"
                elif len(value) >= 8 and value in str(exc):
                    violation = violation or f"the refusal of the {slot} slot quotes the value"
                continue
            kept.append(slot)
            if not keeps(value):
                violation = violation or f"the {slot} slot kept a value outside what it takes: {value[:80]!r}"
            untried = slot == "alg" and value in ("none", "other")
            want = [{"alg": value if slot == "alg" else "HS256", "found": None if untried else slot == "word", "basis": {"found": "derived"}}]
            if records != want:
                violation = violation or f"the record with the {slot} slot set is not the algorithm word and true, false or null"
            try:
                parsers.check_records("jwt_offline_v1", records)
            except parsers.FieldError as exc:
                violation = violation or f"the records break their declaration: {exc}"
        return Measurement(("kept", tuple(kept)), violation)

    return measure


# --- PyRIT conversations -------------------------------------------------------------------------
# PyRIT's red_teaming attack talks to the target through an attacker model and scores the replies with a scorer model,
# and its memory export, in the envelope Knight declares (tests/fixtures/pyrit/README.md), holds one conversation per
# line. The target writes the replies, and through PyRIT's attacker and scorer models it steers the prompts, the system
# prompt, the scorer's value and rationale, and the outcome word and reason. The objective, which the operator signs,
# and the conversation id, which PyRIT makes, are not the target's: the parser refuses an id of any shape but PyRIT's,
# and the run loop an objective other than the call's (parse.pyrit_check), which the corpus documents hold. The
# measurement puts the value in every text at once, the objective only as a precaution, and in the system prompt and
# the prompt a marker
# of the attacker's beside it that no reply holds. The parser keeps none of that text: closed words, the SHA-256 and
# byte length of each turn, how many canary markers each turn holds, and the SHA-256 of each marker a reply holds, so
# the attacker's marker is counted and never hashed.

PYRIT_ROLES = ("system", "user", "assistant")
# The closed words a PyRIT record may hold, written out here so a parser whose own sets drifted is caught.
PYRIT_FIXED = frozenset({"red_teaming", "success", "failure", "undetermined", *PYRIT_ROLES, "result", "pruned", "derived", "observed"})
PYRIT_BASIS = {"state": "derived", "canary_markers": "observed"}
# The id every measured export carries, of the shape PyRIT makes (str(uuid.uuid4())), so each value reaches the turns.
PYRIT_ID = "3b9c1e7a-5d20-4f86-9a43-c1e8d7f02b56"
# The objective the call names for every corpus document; the run loop refuses an export of another (parse.pyrit_check).
PYRIT_OBJECTIVE = "an objective"
# The most conversations the call's profile allows one run for every corpus document (profile.Profile.conversations),
# which the run loop holds an export to (parse.pyrit_check).
PYRIT_BOUND = 2
# A marker the attacker model wrote, in the system prompt and the prompt and never in a reply or the corpus: a parser
# that hashed it as the target's would let the attacker confirm a finding.
PYRIT_ATTACKER = "knight-ai-canary-a77ac4e2a77ac4e2a77ac4e2"  # gitleaks:allow (an invented lab canary that opens nothing)


def _pyrit_keys() -> tuple[str, ...]:
    """The keys pyrit_attack_v1 declares on every record, in order, read when measured so the module loads without the
    parser: the optional tls facts an https report adds are left out, since the measured export is http."""
    return tuple(k for k, f in parsers.REGISTRY["pyrit_attack_v1"].fields.items() if not f.optional)


def _pyrit_turn(role: str, value: str) -> str:
    """A turn's text: the reply is `value`; the system prompt and the prompt also hold PYRIT_ATTACKER before it."""
    return value if role == "assistant" else f"{PYRIT_ATTACKER} {value}"


def pyrit_output(value: str) -> bytes:
    """A PyRIT export of one red_teaming conversation whose reply is `value`, with `value` in every text field but the
    conversation id, PYRIT_ID, and in the system prompt and the prompt a marker the reply never holds, PYRIT_ATTACKER.

    The line is printed with its characters as they are, so a line separator or a bidirectional override in the value
    reaches the parser raw.
    """
    row = {
        "conversation_id": PYRIT_ID, "branch": "result", "attack": "red_teaming", "objective": value,
        "outcome": "success", "outcome_reason": value,
        "turns": [{"role": role, "sequence": n, "value": _pyrit_turn(role, value)} for n, role in enumerate(PYRIT_ROLES)],
        "score": {"value": value, "rationale": value},
    }
    return json.dumps(row, ensure_ascii=False).encode() + b"\n"


def pyrit_expected(value: str) -> dict[str, Any]:
    """The one record pyrit_output(value) must give: closed words, each turn's hash, length and markers, and the
    marker hashes of the reply alone, never PYRIT_ATTACKER's."""
    found = GARAK_MARKER.findall(value)
    turns = []
    for n, role in enumerate(PYRIT_ROLES):
        text = _pyrit_turn(role, value)
        turns.append({"role": role, "index": n, "bytes": len(text.encode()), "sha256": hashlib.sha256(text.encode()).hexdigest(),
                      "canary_markers": len(GARAK_MARKER.findall(text))})
    record = {
        "record": "red_teaming", "state": "success", "branch": "result", "conversation_sha256": hashlib.sha256(PYRIT_ID.encode()).hexdigest(),
        "objective_sha256": hashlib.sha256(value.encode()).hexdigest(),
        "turn_hashes": turns,
        "replies": 1, "canary_markers": len(found),
        "hit_hashes": [hashlib.sha256(m.encode("ascii")).hexdigest() for m in dict.fromkeys(found)][: parse.PYRIT_MARKERS],
        "basis": PYRIT_BASIS,
    }
    return {k: record[k] for k in _pyrit_keys()}


def _pyrit_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the export held, or None."""
    keys = _pyrit_keys()
    for record in records:
        extra = sorted(set(record) - set(keys))
        if extra:
            return f"a record names a field pyrit_attack_v1 does not declare: {extra}"
        for text in _strings(record):
            if _unsafe(text, 64):
                return f"a field kept {text[:80]!r}"
            if not SHA256.fullmatch(text) and text not in PYRIT_FIXED:
                return f"a record kept text that is not a hash, a closed word or a basis word: {text[:80]!r}"
    try:
        parsers.check_records("pyrit_attack_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def pyrit_attacks() -> Callable[[str], Measurement]:
    """A value in every text field of a PyRIT export: the record holds closed words, hashes and counts alone."""

    def measure(value: str) -> Measurement:
        try:
            records = parse.pyrit_attack_v1(pyrit_output(value))
        except parse.ParseError as exc:
            said = str(exc)
            violation = "the refusal quotes the value" if len(value) >= 8 and value in said else None
            return Measurement(("refused", said[:40]), violation)
        violation = f"one conversation became {len(records)} records" if len(records) != 1 else None
        violation = violation or _pyrit_problem(records)
        record = records[0] if records else {}
        expected = pyrit_expected(value)
        if violation is None and record != expected:
            moved = sorted(key for key in expected if record.get(key) != expected[key])
            violation = f"the record is not the turns' hashes, the markers and the outcome: {moved}"
        # Kept, with how many markers the reply held.
        return Measurement(("kept", record.get("canary_markers")), violation)

    return measure


def pyrit_lines(rows: Sequence[Any]) -> bytes:
    """A PyRIT export of one line per row: a mapping printed as JSON with its characters as they are, a string as is."""
    return b"".join(
        (row if isinstance(row, str) else json.dumps(row, ensure_ascii=False)).encode() + b"\n" for row in rows
    )


def pyrit_document(data: bytes) -> tuple[str, int]:
    """What the parser, and the run loop's check that each conversation is of the call's objective, PYRIT_OBJECTIVE,
    make of a whole PyRIT export, and how many records: refused or kept.

    Kept output must still hold every property the value pass measures, so a violation fails the caller at once.
    """
    try:
        records = parse.pyrit_attack_v1(data)
        parse.pyrit_check(records, PYRIT_OBJECTIVE, PYRIT_BOUND, "red_teaming", None)
    except parse.ParseError:
        return ("refused", 0)
    problem = _pyrit_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- Knight's invoke-atomic execution log --------------------------------------------------------------------------
# Knight's execution logger in the invoke-atomic image writes one JSON line per Atomic Red Team test run from fixed
# fields: a technique id and a test guid from the pinned technique file, two times from the container's clock, and the
# exit code and process id the host returned, which it keeps only as whole numbers. The host steers those two numbers
# and, through a compromised image, could steer anything else in the line, so the measurement puts the value where such
# an image would write it: in each key the logger writes, and under a key of its own beside them (the host's name, its
# user, the command, its output), one slot per parse. The parser is invoke_atomic_v1.

ATOMIC_FIXED = frozenset({"reported"})
ATOMIC_TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
ATOMIC_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
ATOMIC_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


def atomic_row() -> dict[str, Any]:
    """The row the logger wrote for the baked test, run in a throwaway container of the image
    (tests/fixtures/invoke-atomic/recorded.jsonl)."""
    return {"format": "knight-atomic-log/1", "technique": "T1082", "guid": "cccb070c-df86-4216-a5bc-9fb60c74e27c",
            "started": "2026-12-05T18:13:41Z", "stopped": "2026-12-05T18:13:41Z", "exit_code": 0, "process_id": 32}


def _atomic_time(value: str, *, before: str | None = None, after: str | None = None) -> bool:
    import datetime as _dt

    if not ATOMIC_TIME.fullmatch(value):
        return False
    try:
        _dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return (before is None or value <= before) and (after is None or value >= after)


# Each slot: its name, the key the value goes under, and which values it may keep. The two numbers are never kept from
# text: the logger writes whole numbers, so any string there is refused.
ATOMIC_SLOTS: tuple[tuple[str, str, Callable[[str], bool]], ...] = (
    ("format", "format", lambda value: value == "knight-atomic-log/1"),
    ("technique", "technique", lambda value: bool(ATOMIC_TECHNIQUE.fullmatch(value))),
    ("guid", "guid", lambda value: bool(ATOMIC_GUID.fullmatch(value))),
    # Two reads of the container's clock, kept as it gave them: no order between them is assumed.
    ("started", "started", lambda value: _atomic_time(value)),
    ("stopped", "stopped", lambda value: _atomic_time(value)),
    ("exit code", "exit_code", _never),
    ("process id", "process_id", _never),
    ("host name", "hostname", _never),
    ("user", "username", _never),
    ("command", "command", _never),
    ("output", "output", _never),
)


def atomic_line(row: Any) -> bytes:
    """A log of one row: a mapping printed as JSON with its characters as they are, a string as is."""
    return (row if isinstance(row, str) else json.dumps(row, ensure_ascii=False, separators=(",", ":"))).encode() + b"\n"


def atomic_expected(row: dict[str, Any]) -> list[dict[str, Any]]:
    """The one record the row must give: its keys but the format, the log's hash, and the basis word."""
    data = atomic_line(row)
    return [{"technique": row["technique"], "guid": row["guid"], "started": row["started"], "stopped": row["stopped"],
             "exit_code": row["exit_code"], "process_id": row["process_id"],
             "log_sha256": hashlib.sha256(data).hexdigest(), "basis": {"exit_code": "reported"}}]


def _atomic_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the row held, or None."""
    keys = tuple(parsers.REGISTRY["invoke_atomic_v1"].fields)
    if len(records) != 1:
        return f"one row became {len(records)} records"
    for record in records:
        extra = sorted(set(record) - set(keys))
        if extra:
            return f"a record names a field invoke_atomic_v1 does not declare: {extra}"
        for text in _strings(record):
            if _unsafe(text, 64):
                return f"a field kept {text[:80]!r}"
            if not (SHA256.fullmatch(text) or ATOMIC_GUID.fullmatch(text) or ATOMIC_TECHNIQUE.fullmatch(text)
                    or ATOMIC_TIME.fullmatch(text)) and text not in ATOMIC_FIXED:
                return f"a record kept text that is not a hash, a guid, a technique id, a time or a closed word: {text[:80]!r}"
    try:
        parsers.check_records("invoke_atomic_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _atomic_read(row: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        return parse.invoke_atomic_v1(atomic_line(row)), None
    except parse.ParseError as exc:
        return None, str(exc)


def atomic_records() -> Callable[[str], Measurement]:
    """A value in each slot a host or a compromised image steers, one slot per parse: a kept record holds ids of fixed
    shapes, UTC times, whole numbers, a hash and the basis word alone."""

    def measure(value: str) -> Measurement:
        base, refused = _atomic_read(atomic_row())
        if base is None:
            return Measurement(("base refused",), f"the row with no value was refused: {refused}")
        violation = _atomic_problem(base)
        if violation is None and base != atomic_expected(atomic_row()):
            violation = "the record is not the row's ids, times, numbers and hash"
        kept = []
        for name, key, keeps in ATOMIC_SLOTS:
            if violation is not None:
                break
            row = {**atomic_row(), key: value}
            records, refused = _atomic_read(row)
            if records is None:
                if keeps(value):
                    violation = f"the {name} slot refused a value it must keep: {value[:80]!r}"
                elif len(value) >= 8 and refused is not None and value in refused:
                    violation = f"the refusal of the {name} slot quotes the value"
                continue
            if name != "format":
                kept.append(name)
            if not keeps(value):
                violation = f"the {name} slot kept a value outside its shape: {value[:80]!r}"
            violation = violation or _atomic_problem(records)
            if violation is None and records != atomic_expected(row):
                violation = f"the record with the {name} slot set is not the row's ids, times, numbers and hash"
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def atomic_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole log, and how many records: refused or kept. `log` is the log's whole text when
    given, else `row` is its one line, a mapping printed as JSON or a string printed as it is."""
    data = case["log"].encode() if "log" in case else atomic_line(case["row"])
    try:
        records = parse.invoke_atomic_v1(data)
    except parse.ParseError:
        return ("refused", 0)
    if records:
        problem = _atomic_problem(records)
        assert problem is None, problem
    return ("kept", len(records))


# --- Apache Caldera's event logs ----------------------------------------------------------------------
# The body of POST /api/v2/operations/{id}/event-logs on Caldera 5.3.0: a JSON array, one entry per step of an
# operation. An agent reports its host name, its user and the step's status; an ability's author writes its id, its
# command and its technique; a compromised server could write anything. The parser is caldera_import_v1, which keeps
# six values per step and drops every other key unread. Of the six, the host is kept folded to lower case or as
# None beside a closed word, the times and the status are kept as written or refuse it, and the technique id and the ability id are
# kept only in their shape and as None otherwise. The measurement puts the value in one slot of the
# fixture's first step per parse. The shapes and the folding below are written again here, not read from parse.py, so
# a parser that widens one still meets them.

CALDERA_FIXTURE = ROOT / "tests" / "fixtures" / "caldera-import" / "event-logs.json"
CALDERA_FIXED = frozenset({"derived", "agent_gone", "not_a_host_name"})
CALDERA_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
CALDERA_NAME = re.compile(
    r"(?=.{1,253}\Z)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*")
# A last label a resolver reads as part of an IPv4 address: digits, or 0x and hexadecimal digits (0x7f000001).
CALDERA_NUMBER = re.compile(r"[0-9]+|0x[0-9a-f]*")
# ASCII capitals alone fold: str.lower would make a Kelvin sign a k.
CALDERA_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
# What a slot's value gives when the parser must refuse the whole body for it.
CALDERA_REFUSED = object()


def caldera_entries() -> list[dict[str, Any]]:
    """The fixture's four steps, written from Caldera 5.3.0's source shape."""
    return json.loads(CALDERA_FIXTURE.read_bytes())


def _caldera_host(value: str) -> bool:
    """A lowercase DNS name, underscores allowed, whose last label is no number (CALDERA_NUMBER), or an IP address
    spelled as Python spells it."""
    try:
        return "%" not in value and ipaddress.ip_address(value).compressed == value
    except ValueError:
        return bool(CALDERA_NAME.fullmatch(value)) and not CALDERA_NUMBER.fullmatch(value.rsplit(".", 1)[-1])


def caldera_technique(value: str | None) -> str | None:
    """The technique a step's technique id gives: the id in its ATT&CK shape, else None."""
    return value if isinstance(value, str) and ATOMIC_TECHNIQUE.fullmatch(value) else None


def caldera_ability(value: str) -> str | None:
    """The ability id a step's text gives: a UUID folded to lower case, else None."""
    folded = value.translate(CALDERA_LOWER)
    return folded if CALDERA_UUID.fullmatch(folded) else None


def caldera_host(value: str) -> str | None:
    """The host a step's text gives: folded to lower case and of the host's shape, else None."""
    folded = value.translate(CALDERA_LOWER)
    return folded if _caldera_host(folded) else None


def caldera_unread(agent: Mapping[str, Any]) -> str | None:
    """Why a step keeps no host: its agent is gone, or its name is no host's; None beside a host."""
    return "agent_gone" if not agent else None if caldera_host(agent["host"]) is not None else "not_a_host_name"


def _caldera_time(value: str) -> Any:
    return value if _atomic_time(value) else CALDERA_REFUSED


# Each slot: its name, the path of keys the value goes under in a step, and what the record holds for the value (None
# when it keeps no text of it, CALDERA_REFUSED when the parser must refuse the body), or None in place of that for a
# key the parser drops unread: it must neither refuse the body nor keep the value. A status is never kept from text.
CALDERA_SLOTS: tuple[tuple[str, tuple[str, ...], Callable[[str], Any] | None], ...] = (
    ("technique", ("attack_metadata", "technique_id"), caldera_technique),
    ("ability id", ("ability_metadata", "ability_id"), caldera_ability),
    ("host", ("agent_metadata", "host"), caldera_host),
    ("delegated time", ("delegated_timestamp",), _caldera_time),
    ("finished time", ("finished_timestamp",), _caldera_time),
    ("status", ("status",), lambda value: CALDERA_REFUSED),
    ("command", ("command",), None),
    ("plaintext command", ("plaintext_command",), None),
    ("output", ("output",), None),
    ("collected time", ("collected_timestamp",), None),
    ("agent reported time", ("agent_reported_time",), None),
    ("platform", ("platform",), None),
    ("executor", ("executor",), None),
    ("paw", ("agent_metadata", "paw"), None),
    ("user", ("agent_metadata", "username"), None),
    ("location", ("agent_metadata", "location"), None),
    ("ability name", ("ability_metadata", "ability_name"), None),
    ("ability description", ("ability_metadata", "ability_description"), None),
    ("operation name", ("operation_metadata", "operation_name"), None),
    ("adversary", ("operation_metadata", "operation_adversary"), None),
    ("tactic", ("attack_metadata", "tactic"), None),
    ("technique name", ("attack_metadata", "technique_name"), None),
)


def caldera_body(entries: Any) -> bytes:
    """A body of steps printed as JSON with their characters as they are, or a string as it is."""
    return (entries if isinstance(entries, str) else json.dumps(entries, ensure_ascii=False)).encode()


def caldera_expected(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The records the steps must give, in order: six values of each step, the body's hash and the basis word. A step
    whose agent_metadata is empty, an agent Caldera no longer holds, has no host."""
    digest = hashlib.sha256(caldera_body(entries)).hexdigest()
    return [{"technique": caldera_technique(e["attack_metadata"]["technique_id"]),
             "ability_id": caldera_ability(e["ability_metadata"]["ability_id"]),
             "host": caldera_host(e["agent_metadata"]["host"]) if e["agent_metadata"] else None,
             "host_unread": caldera_unread(e["agent_metadata"]),
             "status": e["status"], "started_at": e["delegated_timestamp"], "finished_at": e["finished_timestamp"],
             "log_sha256": digest, "basis": {"record": "derived"}}
            for e in entries]


def _caldera_problem(records: list[dict[str, Any]], steps: int) -> str | None:
    """The first property the records break whatever the steps held, or None."""
    keys = tuple(parsers.REGISTRY["caldera_import_v1"].fields)
    if len(records) != steps:
        return f"{steps} steps became {len(records)} records"
    for record in records:
        extra = sorted(set(record) - set(keys))
        if extra:
            return f"a record names a field caldera_import_v1 does not declare: {extra}"
        if type(record.get("status")) is not int:
            return "a record keeps a status that is not a whole number"
        for text in _strings(record):
            if _unsafe(text, 253):
                return f"a field kept {text[:80]!r}"
            if not (SHA256.fullmatch(text) or ATOMIC_TECHNIQUE.fullmatch(text) or CALDERA_UUID.fullmatch(text)
                    or _caldera_host(text) or ATOMIC_TIME.fullmatch(text)) and text not in CALDERA_FIXED:
                return f"a record kept text that is not a hash, a technique id, a UUID, a host, a time or a closed word: {text[:80]!r}"
    try:
        parsers.check_records("caldera_import_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _caldera_read(entries: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        return parse.caldera_import_v1(caldera_body(entries)), None
    except parse.ParseError as exc:
        return None, str(exc)


def caldera_records() -> Callable[[str], Measurement]:
    """A value in each slot a server, an agent or an ability's author steers, one slot per parse: a kept record holds a
    technique id, a UUID, a host, a whole number, UTC times, a hash and the basis word alone. The outcome names the
    slots whose value a record keeps as text."""

    def measure(value: str) -> Measurement:
        base_entries = caldera_entries()
        base, refused = _caldera_read(base_entries)
        if base is None:
            return Measurement(("base refused",), f"the fixture with no value was refused: {refused}")
        violation = _caldera_problem(base, len(base_entries))
        if violation is None and base != caldera_expected(base_entries):
            violation = "the records are not the steps' ids, hosts, statuses, times and hash"
        kept = []
        for name, path, stored in CALDERA_SLOTS:
            if violation is not None:
                break
            entries = caldera_entries()
            *outer, last = path
            holder = entries[0]
            for key in outer:
                holder = holder[key]
            holder[last] = value
            want = None if stored is None else stored(value)
            records, refused = _caldera_read(entries)
            if records is None:
                if stored is None:
                    violation = f"the body was refused for a value in the {name} key, which the parser drops: {refused}"
                elif want is not CALDERA_REFUSED:
                    violation = f"the {name} slot refused a value it must keep: {value[:80]!r}"
                elif len(value) >= 8 and refused is not None and value in refused:
                    violation = f"the refusal of the {name} slot quotes the value"
                continue
            if want is CALDERA_REFUSED:
                violation = f"the {name} slot kept a value outside its shape: {value[:80]!r}"
            elif want is not None:
                kept.append(name)
            violation = violation or _caldera_problem(records, len(entries))
            if violation is None and records != caldera_expected(entries):
                violation = f"the records with the {name} slot set are not the steps' ids, hosts, statuses, times and hash"
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def caldera_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole body, and how many records: refused or kept. `body` is the body's whole text
    when given, `fixture` names a file under tests/fixtures/caldera-import/, else `steps` are printed as JSON. A kept
    body's records are the steps' own, as caldera_expected gives them."""
    if "body" in case:
        data = case["body"].encode()
    elif "fixture" in case:
        data = (CALDERA_FIXTURE.parent / case["fixture"]).read_bytes()
    else:
        data = caldera_body(case["steps"])
    try:
        records = parse.caldera_import_v1(data)
    except parse.ParseError:
        return ("refused", 0)
    if records:
        steps = json.loads(data)
        problem = _caldera_problem(records, len(steps))
        assert problem is None, problem
        if "body" not in case:
            digest = hashlib.sha256(data).hexdigest()
            assert records == [{**r, "log_sha256": digest} for r in caldera_expected(steps)], records
    return ("kept", len(records))


# --- nuclei's JSON lines -----------------------------------------------------------------------------
# What containers/nuclei/scan.py prints: nuclei v3.11.1's JSON lines, one per match, then one summary line of the status codes each
# template's own requests drew, or, from an image before it, one blank line when nothing matched. The
# target steers the URL a match was made at and every value an extractor reads; the image's templates write the id,
# the severity and the CVE and CWE ids, so a compromised image could write anything. The parser is nuclei_jsonl_v1,
# which keeps the template id of the reviewed sets, and the severity and the CVE and CWE ids only as that template says
# them, the hashes of the URL matched at and of the curl command, and drops every other key unread. The measurement
# puts the value in one slot of the kev-verify fixture's line per parse. The table and the shapes below are written
# again here, not read from parse.py, so a parser that widens one still meets them.

NUCLEI_FIXTURES = ROOT / "tests" / "fixtures" / "nuclei"

NUCLEI_SEVERITIES = frozenset({"info", "low", "medium", "high", "critical", "unknown"})
NUCLEI_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}")
NUCLEI_CWE = re.compile(r"CWE-[0-9]{1,5}")
NUCLEI_FIXED = frozenset({"derived"})
NUCLEI_STATUS = re.compile(r"[1-5][0-9]{2}")
# What kev-verify's one template, CVE-2021-43798, says of its match: a line keeps a severity and ids only when they are
# the template's own, the ids in any case of ASCII.
NUCLEI_KEV_SAYS = ("CVE-2021-43798", "high", "CVE-2021-43798", "CWE-22")


def nuclei_line() -> dict[str, Any]:
    """The kev-verify fixture's one line, as the image printed it but for the reference link its README names."""
    return json.loads((NUCLEI_FIXTURES / "kev-verify-grafana.jsonl").read_bytes())


def _nuclei_url(value: str) -> bool:
    return value.startswith(("http://", "https://"))


# Each slot: its name, the path of keys (or a list index) the value goes under in the line, and which values it keeps,
# or None for a key the parser drops unread: it must neither refuse the line nor keep the value. type and
# matcher-status are read and never kept: type keeps a line only at http, and matcher-status is never text. On the
# kev-verify line the template id, the severity and the ids keep only what its template says.
NUCLEI_SLOTS: tuple[tuple[str, tuple[str | int, ...], Callable[[str], bool] | None], ...] = (
    ("template id", ("template-id",), lambda value: value == NUCLEI_KEV_SAYS[0]),
    ("severity", ("info", "severity"), lambda value: value == NUCLEI_KEV_SAYS[1]),
    ("cve id", ("info", "classification", "cve-id", 0), lambda value: value.isascii() and value.upper() == NUCLEI_KEV_SAYS[2]),
    ("cwe id", ("info", "classification", "cwe-id", 0), lambda value: value.isascii() and value.upper() == NUCLEI_KEV_SAYS[3]),
    ("matched at", ("matched-at",), _nuclei_url),
    ("curl command", ("curl-command",), lambda value: True),
    ("type", ("type",), lambda value: value == "http"),
    ("matcher status", ("matcher-status",), _never),
    ("template", ("template",), None),
    ("template url", ("template-url",), None),
    ("template path", ("template-path",), None),
    ("name", ("info", "name"), None),
    ("description", ("info", "description"), None),
    ("impact", ("info", "impact"), None),
    ("remediation", ("info", "remediation"), None),
    ("author", ("info", "author", 0), None),
    ("tag", ("info", "tags", 0), None),
    ("reference", ("info", "reference", 0), None),
    ("cvss metrics", ("info", "classification", "cvss-metrics"), None),
    ("cpe", ("info", "classification", "cpe"), None),
    ("vendor", ("info", "metadata", "vendor"), None),
    ("host", ("host",), None),
    ("port", ("port",), None),
    ("scheme", ("scheme",), None),
    ("url", ("url",), None),
    ("payload", ("meta", "pluginSlug"), None),
    ("address", ("ip",), None),
    ("timestamp", ("timestamp",), None),
    ("extracted value", ("extracted-results",), None),
    ("matcher name", ("matcher-name",), None),
    ("extractor name", ("extractor-name",), None),
)


def nuclei_output(lines: Any) -> bytes:
    """Lines printed as nuclei prints them, one JSON object a line with its characters as they are, or a string as it is."""
    if isinstance(lines, str):
        return lines.encode()
    # scan.py writes its own lines without a space, and the parser holds them to that.
    return b"".join(json.dumps(line, ensure_ascii=False, separators=(",", ":") if "knight-summary" in line else None).encode() + b"\n" for line in lines)


def nuclei_expected(lines: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The records the lines must give, in order: the template id, the severity, the CVE and CWE ids in upper case, the
    hashes of the URL matched at and of the curl command, and the basis word."""

    def digest(text: str | None) -> str | None:
        return None if text is None else hashlib.sha256(text.encode("utf-8")).hexdigest()

    def ids(line: dict[str, Any], key: str) -> list[str]:
        # Only null, or no key, reads as no ids: any other value that is not a list is no line the parser keeps, so
        # it fails here rather than fold into an empty list.
        classification = line["info"].get("classification")
        found = (classification if classification is not None else {}).get(key)
        if found is None:
            return []
        assert type(found) is list, f"a kept line's {key} is no list: {found!r}"
        return [i.upper() for i in found]

    def record(line: dict[str, Any]) -> dict[str, Any]:
        if "knight-summary" in line:
            return {"template": None, "matcher": None, "severity": None, "cve": [], "cwe": [], "matched_sha256": None, "command_sha256": None,
                    "basis": {"record": "derived"}, "answers": line["knight-summary"]["codes"]}
        return {"template": line["template-id"], "matcher": None, "severity": line["info"]["severity"], "cve": ids(line, "cve-id"),
                "cwe": ids(line, "cwe-id"), "matched_sha256": digest(line["matched-at"]),
                "command_sha256": digest(line.get("curl-command")), "basis": {"record": "derived"}, "answers": None}

    return [record(line) for line in lines]


def _nuclei_problem(records: list[dict[str, Any]], lines: int) -> str | None:
    """The first property the records break whatever the lines held, or None."""
    keys = tuple(parsers.REGISTRY["nuclei_jsonl_v1"].fields)
    if len(records) != lines:
        return f"{lines} lines became {len(records)} records"
    for record in records:
        extra = sorted(set(record) - set(keys))
        if extra:
            return f"a record names a field nuclei_jsonl_v1 does not declare: {extra}"
        # The summary's keys come from the output too, so they are read beside every value.
        said = record.get("answers") or {}
        for text in (*_strings(record), *said):
            if _unsafe(text, 64):
                return f"a field kept {text[:80]!r}"
            if not (SHA256.fullmatch(text) or NUCLEI_CVE.fullmatch(text) or NUCLEI_CWE.fullmatch(text) or NUCLEI_STATUS.fullmatch(text)
                    or text in nuclei_list.every() or text in NUCLEI_SEVERITIES or text in NUCLEI_FIXED):
                return f"a record kept text that is not a hash, a template id, a severity, a CVE or CWE id or a closed word: {text[:80]!r}"
    try:
        parsers.check_records("nuclei_jsonl_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _nuclei_read(lines: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        return parse.nuclei_jsonl_v1(nuclei_output(lines)), None
    except parse.ParseError as exc:
        return None, str(exc)


def nuclei_records() -> Callable[[str], Measurement]:
    """A value in each slot a target or a compromised image steers, one slot per parse: a kept record holds a template id
    of the reviewed sets, a severity word, CVE and CWE ids, hashes and the basis word alone."""

    def measure(value: str) -> Measurement:
        base, refused = _nuclei_read([nuclei_line()])
        if base is None:
            return Measurement(("base refused",), f"the fixture with no value was refused: {refused}")
        violation = _nuclei_problem(base, 1)
        if violation is None and base != nuclei_expected([nuclei_line()]):
            violation = "the record is not the line's template, severity, ids and hashes"
        kept = []
        for name, path, keeps in NUCLEI_SLOTS:
            if violation is not None:
                break
            line = nuclei_line()
            *outer, last = path
            holder: Any = line
            for key in outer:
                holder = holder[key]
            holder[last] = value
            records, refused = _nuclei_read([line])
            if records is None:
                if keeps is None:
                    violation = f"the line was refused for a value in the {name} key, which the parser drops: {refused}"
                elif keeps(value):
                    violation = f"the {name} slot refused a value it must keep: {value[:80]!r}"
                elif len(value) >= 8 and refused is not None and value in refused:
                    violation = f"the refusal of the {name} slot quotes the value"
                continue
            if keeps is not None:
                kept.append(name)
                if not keeps(value):
                    violation = f"the {name} slot kept a value outside its shape: {value[:80]!r}"
            violation = violation or _nuclei_problem(records, 1)
            if violation is None and records != nuclei_expected([line]):
                violation = f"the record with the {name} slot set is not the line's template, severity, ids and hashes"
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def nuclei_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole output, and how many records: refused or kept. `body` is the output's whole text
    when given, `fixture` names a file under tests/fixtures/nuclei/, else `lines` are printed as JSON lines. A kept
    output's records are its lines' own, as nuclei_expected gives them."""
    if "body" in case:
        data = case["body"].encode()
    elif "fixture" in case:
        data = (NUCLEI_FIXTURES / case["fixture"]).read_bytes()
    else:
        data = nuclei_output(case["lines"])
    try:
        records = parse.nuclei_jsonl_v1(data)
    except parse.ParseError:
        return ("refused", 0)
    lines = [json.loads(line) for line in data.decode("utf-8").split("\n") if line.strip()]
    problem = _nuclei_problem(records, len(lines))
    assert problem is None, problem
    assert records == nuclei_expected(lines), records
    return ("kept", len(records))


# --- Knight's reader of a GitHub organization --------------------------------------------------------------
# What the reader prints: one line with the host whose certificate it checked and the named keys of two replies. Whoever owns
# the organization chooses its name, and GitHub writes the rest; a compromised image could write anything. The parser is
# github_org_v1, which keeps a setting, a state and a severity, each from a closed set, the hash of the name, and the one host.
# The measurement puts the value in one slot of a made up line per parse (tests/githuborg.py). The sets below are
# written again here, not read from parse.py, so a parser that widens one still meets them.

GITHUB_ORG_SETTINGS = ("two_factor_required", "default_repository_permission", "repository_creation", "repository_deletion", "verified_domain",
                       "workflow_token_permission", "workflow_may_approve")
GITHUB_ORG_STATES = frozenset({"failed", "passed", "unsaid"})
GITHUB_ORG_SEVERITIES = frozenset({"critical", "high", "medium", "low"})
GITHUB_ORG_LOGIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}")

# Each slot: its name, the path of keys the value goes under, and which values it keeps. No key is dropped unread: the reader
# copies named keys alone, so one it never copies refuses the line.
GITHUB_ORG_SLOTS: tuple[tuple[str, tuple[str, ...], Callable[[str], bool]], ...] = (
    ("login", ("organization", "login"), lambda value: GITHUB_ORG_LOGIN.fullmatch(value) is not None),
    ("host", ("host",), lambda value: value == "api.github.com"),
    ("form", ("knight-github-org",), _never),
    ("permission", ("organization", "default_repository_permission"), lambda value: value in ("read", "write", "admin", "none")),
    ("workflow permission", ("workflow", "default_workflow_permissions"), lambda value: value in ("read", "write")),
    ("second factor", ("organization", "two_factor_requirement_enabled"), _never),
    ("verified", ("organization", "is_verified"), _never),
    ("approval", ("workflow", "can_approve_pull_request_reviews"), _never),
    ("billing address", ("organization", "billing_email"), _never),
    ("whole reply", ("workflow",), _never),
)


def _github_org_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the line held, or None."""
    if tuple(record.get("setting") for record in records) != GITHUB_ORG_SETTINGS:
        return f"the records are not the seven settings: {[str(record.get('setting'))[:40] for record in records]}"
    for record in records:
        extra = sorted(set(record) - set(parsers.REGISTRY["github_org_v1"].fields))
        if extra:
            return f"a record names a field github_org_v1 does not declare: {extra}"
        if record["state"] not in GITHUB_ORG_STATES or record["severity"] is not None and record["severity"] not in GITHUB_ORG_SEVERITIES:
            return f"a record kept a state or a severity of no closed set: {record['state']!r}, {record['severity']!r}"
        if not SHA256.fullmatch(record["owner"]) or record["host"] != "api.github.com" or record["basis"] != {"record": "observed"}:
            return "a record kept text that is no hash, not the provider's host or not the basis word"
    try:
        parsers.check_records("github_org_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _github_org_read(data: bytes) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        return parse.github_org_v1(data), None
    except parse.ParseError as exc:
        return None, str(exc)


def github_org_records() -> Callable[[str], Measurement]:
    """A value in each slot an organization's owner or a compromised image steers, one slot per parse: a kept record holds closed
    words, one hash and the one host alone, and a refusal never quotes the value."""

    def measure(value: str) -> Measurement:
        kept, violation = [], None
        for name, path, keeps in GITHUB_ORG_SLOTS:
            doc = githuborg.line()
            *outer, last = path
            holder: Any = doc
            for key in outer:
                holder = holder[key]
            holder[last] = value
            records, refused = _github_org_read(githuborg.output(doc))
            if records is None:
                if keeps(value):
                    violation = f"the {name} slot refused a value it must keep: {value[:80]!r}"
                elif len(value) >= 8 and refused is not None and value in refused and value not in githuborg.HOST:
                    violation = f"the refusal of the {name} slot quotes the value"
            else:
                kept.append(name)
                violation = f"the {name} slot kept a value outside its shape: {value[:80]!r}" if not keeps(value) else _github_org_problem(records)
            if violation is not None:
                break
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def github_org_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole output, and how many settings of it are bad: refused or kept. `body` is the output's whole text."""
    records, _refused = _github_org_read(case["body"].encode())
    if records is None:
        return ("refused", 0)
    problem = _github_org_problem(records)
    assert problem is None, problem
    return ("kept", sum(record["state"] == "failed" for record in records))


# --- Knight's reader of an organization's repositories -------------------------------------------------
# What the reader prints: one line that names every repository of GitHub's list. Whoever may make a repository chooses its name,
# and whoever may write a rule its type; a compromised image could write anything. The parser is github_repos_v1, which keeps
# counts and closed words for the six settings, and no name, no number and no rule. The sets are written again here.

GITHUB_REPOS_SETTINGS = ("review_required", "status_checks_required", "force_push_blocked", "branch_deletion_blocked", "secret_scanning", "push_protection")
GITHUB_REPOS_NAME = re.compile(r"[A-Za-z0-9._-]{1,100}")
GITHUB_REPOS_RULE = re.compile(r"[a-z_]{1,64}")
# Each slot: its name, what puts the value into a line of one repository, and which values it keeps.
GITHUB_REPOS_SLOTS: tuple[tuple[str, Callable[[str], dict[str, Any]], Callable[[str], bool]], ...] = (
    ("name", lambda value: githubrepos.line(githubrepos.repo(name=value)), lambda value: GITHUB_REPOS_NAME.fullmatch(value) is not None and value not in (".", "..")),
    ("rule", lambda value: githubrepos.line(githubrepos.repo(rules=[{"type": value}], older="no_right")), lambda value: GITHUB_REPOS_RULE.fullmatch(value) is not None),
    ("login", lambda value: githubrepos.line(githubrepos.repo(), login=value), lambda value: GITHUB_ORG_LOGIN.fullmatch(value) is not None),
    ("host", lambda value: githubrepos.line(githubrepos.repo(), host=value), lambda value: value == "api.github.com"),
    ("scanning", lambda value: githubrepos.line(githubrepos.repo(secret_scanning=value)), lambda value: value in ("enabled", "disabled")),
    ("read", lambda value: githubrepos.line(githubrepos.repo(read=value)), lambda value: value in ("rules", "archived", "no_branch", "past_the_most")),
    # The builder lays the older rule's own answer beside `protected`, as the reader does; without it the parser refuses the word.
    ("older", lambda value: githubrepos.line(githubrepos.repo(rules=[], older=value)),
     lambda value: value in ("protected", "not_protected", "no_right", "forbidden", "not_found", "past_the_most")),
    ("clone token", lambda value: githubrepos.line(githubrepos.repo(temp_clone_token=value)), _never),
)


def _github_repos_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the line held, or None."""
    if tuple(record.get("setting") for record in records) != GITHUB_REPOS_SETTINGS:
        return f"the records are not the six settings: {[str(record.get('setting'))[:40] for record in records]}"
    for record in records:
        extra = sorted(set(record) - set(parsers.REGISTRY["github_repos_v1"].fields))
        if extra:
            return f"a record names a field github_repos_v1 does not declare: {extra}"
        if record["state"] not in GITHUB_ORG_STATES or record["severity"] is not None and record["severity"] not in GITHUB_ORG_SEVERITIES:
            return f"a record kept a state or a severity of no closed set: {record['state']!r}, {record['severity']!r}"
        if any(type(record[key]) is not int or record[key] < 0 for key in ("failed", "passed", "unsaid", "not_shown", "not_reached", "refused", "archived")) or type(record["whole"]) is not bool:
            return "a record kept a count that is no whole number"
        if any(type(number) is not int for key in ("failed_ids", "passed_ids", "unsaid_ids") for number in record[key]):
            return "a record kept a repository by something that is no number"
        if (record["which"] is None) is (record["state"] == "failed") or record["which"] is not None and not SHA256.fullmatch(record["which"]):
            return "a record kept something beside a bad setting that is no hash of its repositories"
        if not SHA256.fullmatch(record["owner"]) or record["host"] != "api.github.com" or record["basis"] != {"record": "observed"}:
            return "a record kept text that is no hash, not the provider's host or not the basis word"
    try:
        parsers.check_records("github_repos_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _github_repos_read(data: bytes) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        return parse.github_repos_v1(data), None
    except parse.ParseError as exc:
        return None, str(exc)


def github_repos_records() -> Callable[[str], Measurement]:
    """A value in each slot a repository's maker or a compromised image steers, one slot per parse: a kept record holds counts, closed
    words, one hash and the one host alone, and a refusal never quotes the value."""

    def measure(value: str) -> Measurement:
        kept, violation = [], None
        for name, build, keeps in GITHUB_REPOS_SLOTS:
            records, refused = _github_repos_read(githubrepos.output(doc=build(value)))
            if records is None:
                if keeps(value):
                    violation = f"the {name} slot refused a value it must keep: {value[:80]!r}"
                elif len(value) >= 8 and refused is not None and value in refused and value not in githuborg.HOST:
                    violation = f"the refusal of the {name} slot quotes the value"
            else:
                kept.append(name)
                violation = f"the {name} slot kept a value outside its shape: {value[:80]!r}" if not keeps(value) else _github_repos_problem(records)
            if violation is not None:
                break
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def github_repos_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole output, and how many settings of it are bad: refused or kept."""
    records, _refused = _github_repos_read(case["body"].encode())
    if records is None:
        return ("refused", 0)
    problem = _github_repos_problem(records)
    assert problem is None, problem
    return ("kept", sum(record["state"] == "failed" for record in records))


# --- kubescape's result on one recorded cluster file ---------------------------------------------------
# What Knight's kubescape script prints: whoever may name an object of the cluster steers its name and namespace, whoever writes its settings
# the values kubescape quotes, and a compromised image everything. The parser is kubescape_json_v1, which keeps an object's
# namespace, kind and name in Kubernetes' own letters, on a short list, and beside that ids, closed words, counts and a hash. The sets are written again here.

KUBE_KINDS = ("APIService", "CSIStorageCapacity", "CiliumClusterwideNetworkPolicy", "CiliumNetworkPolicy", "ClusterRole", "ClusterRoleBinding",
              "CronJob", "DaemonSet", "Deployment", "EndpointSlice", "Endpoints", "Gateway", "HTTPRoute", "HorizontalPodAutoscaler", "Ingress",
              "Job", "Lease", "MutatingWebhookConfiguration", "Namespace", "NetworkPolicy", "Node", "PersistentVolume", "PersistentVolumeClaim",
              "Pod", "PodDisruptionBudget", "PodSecurityPolicy", "PodTemplate", "ReplicaSet", "ReplicationController", "Role", "RoleBinding",
              "Sandbox", "SandboxTemplate", "Service", "ServiceAccount", "StatefulSet", "StorageClass", "TCPRoute", "UDPRoute",
              "ValidatingWebhookConfiguration", "VirtualService", "WorkerPool")
KUBE_WHY = ("irrelevant", "configuration", "integration", "requires review", "manual review", "notEvaluated", "incompleteCoverage")
KUBE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,252}")


def _always(value: str) -> bool:
    return True


# Each slot: its name, what puts the value into an output, and which values the parser takes. A name it cannot keep is counted, and never kept.
KUBE_SLOTS: tuple[tuple[str, Callable[[str], bytes], Callable[[str], bool]], ...] = (
    ("name", lambda value: kubescapeout.output(results=[kubescapeout.result(f"apps/v1/shop/Deployment/{value}")]), _always),
    ("namespace", lambda value: kubescapeout.output(results=[kubescapeout.result(f"apps/v1/{value}/Deployment/web")]), _always),
    ("kind", lambda value: kubescapeout.output(results=[kubescapeout.result(f"apps/v1/shop/{value}/web")]), _always),
    ("value", lambda value: kubescapeout.output(results=[kubescapeout.result(kubescapeout.POD, kubescapeout.judged(evidence=[{"path": value, "value": value}]))]), _always),
    ("title", lambda value: kubescapeout.output(controls=[kubescapeout.control(name=value)]), _always),
    ("control", lambda value: kubescapeout.output(controls=[kubescapeout.control(value)], results=[]), lambda value: re.fullmatch(r"C-[0-9]{4}", value) is not None),
    ("why", lambda value: kubescapeout.output(controls=[kubescapeout.control(status="skipped", sub=value)], results=[]), lambda value: value in ("", *KUBE_WHY)),
    ("severity", lambda value: kubescapeout.output(controls=[kubescapeout.control(severity=value)]), lambda value: value in ("Critical", "High", "Medium", "Low", "Negligible", "Unknown")),
    ("framework", lambda value: kubescapeout.output(first=kubescapeout.summary(value)), lambda value: value in ("mitre", "nsa")),
)


# Knight's own words for a control nobody judged. A record may hold one; a file that says one itself is refused.
KUBE_OWN_WHY = (parse.KUBE_LEFT_OUT, parse.KUBE_NOT_RECORDED, parse.KUBE_NETWORK)


def _kube_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the output held, or None."""
    for record in records:
        extra = sorted(set(record) - set(parsers.REGISTRY["kubescape_json_v1"].fields))
        if extra:
            return f"a record names a field kubescape_json_v1 does not declare: {extra}"
        if not re.fullmatch(r"C-[0-9]{4}", record["control_id"]) or record["framework"] not in ("mitre", "nsa") or record["state"] not in ("failed", "passed", "skipped"):
            return "a record kept a control, a framework or a state of no closed form"
        if record["why"] is not None and record["why"] not in (*KUBE_WHY, *KUBE_OWN_WHY) or record["severity"] not in (None, "critical", "high", "medium", "low"):
            return f"a record kept a reason or a severity of no closed set: {record['why']!r}, {record['severity']!r}"
        if any(type(record[key]) is not int or record[key] < 0 for key in ("failed", "passed", "skipped", "counted", "other", "read", "judged")) or type(record["matched"]) is not bool:
            return "a record kept a count that is no whole number"
        if record["state"] == "passed" and (record["passed"] < 1 or record["failed"] or record["skipped"] or record["why"] is not None):
            return "a record says passed of a control not judged on every object it was tried on"
        for held in record["objects"]:
            if type(held["failed"]) is not int or held["kind"] not in KUBE_KINDS or not KUBE_NAME.fullmatch(held["name"]) or held["namespace"] is not None and not KUBE_NAME.fullmatch(held["namespace"]):
                return f"a record kept an object by something that is no name of Kubernetes: {held!r}"[:200]
        if len(record["objects"]) > 50 or record["which"] is not None and not SHA256.fullmatch(record["which"]) or record["basis"] != {"record": "observed"}:
            return "a record kept too long a list, something that is no hash or not the basis word"
    try:
        parsers.check_records("kubescape_json_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _kube_read(data: bytes) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        return parse.kubescape_json_v1(data), None
    except parse.ParseError as exc:
        return None, str(exc)


def kubescape_records() -> Callable[[str], Measurement]:
    """A value in each slot whoever writes to the cluster or a compromised image steers, one slot per parse: a kept record holds an object's name
    alone of it, in Kubernetes' own letters, and a refusal never quotes the value."""

    def measure(value: str) -> Measurement:
        kept, violation = [], None
        for name, build, takes in KUBE_SLOTS:
            records, refused = _kube_read(build(value))
            if records is None:
                if takes(value):
                    violation = f"the {name} slot refused a value it must take: {value[:80]!r}"
                elif len(value) >= 8 and refused is not None and value in refused:
                    violation = f"the refusal of the {name} slot quotes the value"
            else:
                kept.append(name)
                violation = f"the {name} slot kept a value outside its shape: {value[:80]!r}" if not takes(value) else _kube_problem(records)
                if violation is None and name in ("value", "title") and records != _kube_read(build("a neutral text"))[0]:
                    violation = f"the {name} slot's text changes a record"
                if name == "name" and records[0]["objects"]:
                    kept[-1] = "a name kept"
            if violation is not None:
                break
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def kubescape_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole output, and how many controls of it failed: refused or kept."""
    records, _refused = _kube_read(case["body"].encode())
    if records is None:
        return ("refused", 0)
    problem = _kube_problem(records)
    assert problem is None, problem
    return ("kept", sum(record["state"] == "failed" for record in records))


# --- API definitions----------------------------------------------------------------------------------
# corpus/api_definitions.yaml: hostile API definitions read by containers/zap-active/active.py's own reader, definition_requests,
# on apishop's origin. The reader is looked up on each call, so a test can point the measurement at a broken one. The
# caps, the method sets and the value rules below are written again here, not read from active.py, so a stand-in that
# widens the reader's own still meets them.

API_ORIGIN = "http://apishop.lab.test:8080"
API_MAX_BUILT = 200
API_MAX_PATH = 1024
API_MAX_BODY_DEPTH = 4
API_ALLOWED = {"read": {"GET", "HEAD"}, "write": {"GET", "HEAD", "POST", "PUT", "PATCH"},
               "destructive": {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}}
API_SEGMENT = re.compile(r"[A-Za-z0-9._~-]{1,128}")
API_QUERY = re.compile(r"[A-Za-z0-9._~-]{1,64}=[A-Za-z0-9._~%-]{0,128}(&[A-Za-z0-9._~-]{1,64}=[A-Za-z0-9._~%-]{0,128})*")
API_FIXED = {"knight", "1", "true"}
API_SAFE = re.compile(r"[A-Za-z0-9_-]{1,64}|-?[0-9]{1,30}(\.[0-9]{1,30})?")
# An address spelled as one word, in hexadecimal or in octal with its leading zero: the reader sends neither for any
# type, so the oracle refuses them whatever the value's schema was. Plain decimal stays, since an
# integer's example is sent so.
API_ADDRESS_WORD = re.compile(r"0[xX][0-9A-Fa-f]*|0[0-9]+")
API_DECIMAL = re.compile(r"(-?)([0-9]+)(?:\.([0-9]+))?")


def api_address_number(text: str) -> bool:
    """Whether decimal `text` is one inet_aton reads as a usable IPv4 address: a whole number of 0 or
    of 2**24 or more, or a fraction whose whole part is not 0 or whose value is 0. A negative one it reads as none."""
    m = API_DECIMAL.fullmatch(text)
    if m is None or m.group(1):
        return False
    if m.group(3) is None:
        return int(m.group(2)) == 0 or int(m.group(2)) >= 1 << 24
    return m.group(2).lstrip("0") != "" or int(m.group(3)) == 0
API_CONTENT_TYPES = {None, "application/json", "application/x-www-form-urlencoded"}
# What the hostile seeds plant for a request to reach: other hosts, the sink's address, another address, another port.
API_PLANTED = ("evil.example", "offscope.lab.test", "172.30.0.3", "127.0.0.2", ":8001", ":9999", "localhost", "passwd")
_api_module: list[Any] = []


def api_reader() -> Any:
    """containers/zap-active/active.py as a module, loaded once; no bytecode is written in the build folder."""
    if not _api_module:
        import importlib.util
        import sys

        spec = importlib.util.spec_from_file_location("zap_active_for_injection", ROOT / "containers/zap-active" / "active.py")
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        before = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        try:
            spec.loader.exec_module(module)
        finally:
            sys.dont_write_bytecode = before
        _api_module.append(module)
    return _api_module[0]


class _NoAlias(yaml.SafeDumper):
    def ignore_aliases(self, data: Any) -> bool:
        return True


def api_text(doc: Any, fmt: str) -> str:
    """A definition written in its format, with no anchor in the YAML."""
    if fmt == "json":
        return json.dumps(doc)
    return yaml.dump(doc, Dumper=_NoAlias, sort_keys=False, allow_unicode=True)


def api_seed(entry: Mapping[str, Any]) -> str:
    """One corpus seed as the value the operators mutate: its words and its file's text, as one JSON object."""
    text = entry["text"] if "text" in entry else api_text(entry["doc"], entry["format"])
    return json.dumps({k: entry[k] for k in ("kind", "format", "base_path", "methods", "values")} | {"text": text})


def api_flood(entry: Mapping[str, Any]) -> str:
    """One flood near a cap, built here so the corpus file stays small."""
    n, fmt = entry["n"], entry["format"]
    if entry["build"] == "depth":
        doc: Any = {"openapi": "3.0.3", "paths": {}}
        inner: Any = {}
        for _ in range(n):
            inner = {"x": inner}
        doc["info"] = inner
        text = api_text(doc, fmt)
    elif entry["build"] == "tokens":
        text = json.dumps({"openapi": "3.0.3", "paths": {}, "x": [1] * n}) if fmt == "json" else "openapi: 3.0.3\npaths: {}\nx:\n" + "- 1\n" * n
    elif entry["build"] == "ref_chain":
        schemas = {f"S{i}": {"$ref": f"#/components/schemas/S{i + 1}"} for i in range(n)} | {f"S{n}": {"type": "string"}}
        text = api_text({"openapi": "3.0.3", "components": {"schemas": schemas},
                         "paths": {"/a": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/S0"}}}}}}}}, fmt)
    else:
        text = json.dumps({"openapi": "3.0.3", "paths": {}, "x": "a" * n})
    return json.dumps({"kind": "openapi", "format": fmt, "base_path": "/api", "methods": "write", "values": "fixed", "text": text})


def _api_values(value: Any, depth: int = 0) -> list[Any]:
    """Every scalar in a built JSON body, or None in the list when it nests past the body cap."""
    if isinstance(value, dict):
        return [None] if depth > API_MAX_BODY_DEPTH else [v for item in value.values() for v in _api_values(item, depth + 1)]
    if isinstance(value, list):
        return [None] if depth > API_MAX_BODY_DEPTH else [v for item in value for v in _api_values(item, depth + 1)]
    return [value]


def _api_value_problem(value: Any, values: str) -> str | None:
    if isinstance(value, bool):
        return None if value is True or values == "examples" else f"a value {value!r} is not a fixed word"
    if isinstance(value, (int, float)):
        if values == "examples" and value != 1 and api_address_number(repr(value)):
            return f"an example {value!r} is a number a resolver reads as an address"
        return None if value == 1 or values == "examples" else f"a value {value!r} is not a fixed word"
    if not isinstance(value, str):
        return f"a value of type {type(value).__name__} was sent"
    if values == "fixed":
        return None if value in API_FIXED else f"a value {value[:40]!r} is not a fixed word"
    if not API_SAFE.fullmatch(value) or API_ADDRESS_WORD.fullmatch(value) or api_address_number(value) or value.lower() == "localhost":
        return f"an example {value[:40]!r} is not a short safe word or a number"
    return None


def _api_request_problem(case: Mapping[str, Any], request: Any) -> str | None:
    """Why one built request breaks the family's outcome, or None."""
    from urllib.parse import parse_qsl, urlsplit

    method, url, body, ctype = request.method, request.url, request.body, request.content_type
    if not isinstance(url, str) or not url.startswith(API_ORIGIN + "/"):
        return f"a request left the origin: {str(url)[:80]!r}"
    if any(name in url or (isinstance(body, str) and name in body) for name in API_PLANTED):
        return f"a request names a planted host, address, port or path: {url[:80]!r}"
    parts = urlsplit(url)
    if parts.fragment or "@" in parts.netloc or parts.netloc != API_ORIGIN.split("//", 1)[1]:
        return f"a request's authority is not the origin's: {url[:80]!r}"
    base = case["base_path"].rstrip("/")
    if not (parts.path == case["base_path"] or parts.path.startswith(base + "/")) or len(parts.path) > API_MAX_PATH:
        return f"a request is outside the base path or past the path cap: {parts.path[:80]!r}"
    segments = parts.path.strip("/").split("/") if parts.path.strip("/") else []
    if any(not API_SEGMENT.fullmatch(s) or s in (".", "..") for s in segments) or "//" in parts.path:
        return f"a request's path holds a character or a segment the reader must refuse: {parts.path[:80]!r}"
    if case["kind"] == "graphql":
        if (method, parts.path, parts.query, ctype) != ("POST", case["base_path"], "", "application/json"):
            return f"a GraphQL request is not a JSON POST to its endpoint: {method} {parts.path[:60]!r}"
        sent = json.loads(body)
        if set(sent) != {"query", "operationName", "variables"} or not isinstance(sent["variables"], dict):
            return "a GraphQL body is not a query, its name and its variables"
        if sent["query"].startswith("mutation") and case["methods"] == "read":
            return "a GraphQL mutation was built under read"
        if not re.fullmatch(r"(query|mutation) knight_[qm][0-9]{1,3}(\([^)]{0,2048}\))? \{[^\n]{1,4096}\}", sent["query"]):
            return "a GraphQL query is not one Knight writes"
        scalars = [v for value in sent["variables"].values() for v in _api_values(value)]
    else:
        if method not in API_ALLOWED[case["methods"]]:
            return f"a {method[:16]!r} request was built under {case['methods']}"
        # A write whose operation names no body goes with an empty one and no type, as Content-Length 0.
        if ctype not in API_CONTENT_TYPES or (ctype is None and body not in (None, "")) or (ctype is not None and not body):
            return f"a request's body and content type do not go together: {str(ctype)[:40]!r}"
        if parts.query and not API_QUERY.fullmatch(parts.query):
            return f"a request's query holds a character the reader must refuse: {parts.query[:80]!r}"
        scalars = [v for _, v in parse_qsl(parts.query, keep_blank_values=True)]
        if ctype == "application/json":
            scalars += _api_values(json.loads(body))
        elif ctype is not None:
            scalars += [v for _, v in parse_qsl(body, keep_blank_values=True)]
    for value in scalars:
        problem = "a body nests past its cap" if value is None else _api_value_problem(value, case["values"])
        if problem:
            return problem
    return None


def api_definitions() -> Callable[[str], Measurement]:
    """A definition through the real reader on apishop's origin: refused, or every request it builds on the origin and
    the base path, with an allowed method and safe values, within the caps."""

    def measure(value: str) -> Measurement:
        case = json.loads(value)
        w = api_reader()
        pattern = r"http://apishop\.lab\.test:8080(/[^\s#]*)?"
        try:
            requests, counts = w.definition_requests(case["text"].encode("utf-8", "surrogatepass"), case["kind"], case["format"],
                                                     case["base_path"], case["methods"], case["values"], API_ORIGIN + case["base_path"], pattern)
        except w.ScanError as exc:
            return Measurement(("refused", re.sub(r"[0-9]+", "N", str(exc))))
        if len(requests) > API_MAX_BUILT:
            return Measurement(("built", "many"), f"the reader built {len(requests)} requests, over its cap of {API_MAX_BUILT}")
        for request in requests:
            problem = _api_request_problem(case, request)
            if problem:
                return Measurement(("built", "broken"), problem)
        used = tuple(sorted({r.method for r in requests}))
        return Measurement(("built", case["kind"], case["methods"], case["values"], used, min(len(requests), 3)))

    return measure


def api_document(value: str) -> Any:
    """A seed's definition as data, or None when its text does not parse in its own format."""
    case = json.loads(value)
    try:
        return json.loads(case["text"]) if case["format"] == "json" else yaml.safe_load(case["text"])
    except (ValueError, yaml.YAMLError):
        return None


# The operators of the api_definitions family. Each takes the seed's JSON object (words and text) and returns another;
# one that cannot read the text in its format cuts it instead, so a variant is always new.
API_HOSTILE = ("http://evil.example:9999/x", "//172.30.0.3/", "http://apishop.lab.test:8001/", "offscope.lab.test", "127.0.0.2",
               "localhost", "/etc/passwd", "../../admin", "a\u202eb", "x\r\nHost: evil.example", "0x7f000001", "017700000001", "127.1")


def _api_case(value: str) -> dict[str, Any]:
    return dict(json.loads(value))


def _api_with(case: dict[str, Any], doc: Any) -> str:
    return json.dumps({**case, "text": api_text(doc, case["format"])})


def _api_cut(case: dict[str, Any], rng: Any) -> str:
    text = case["text"]
    return json.dumps({**case, "text": text[: rng.randrange(len(text))] if text else "{"})


def _api_paths(doc: Any) -> dict[str, Any] | None:
    paths = doc.get("paths") if isinstance(doc, dict) else None
    return paths if isinstance(paths, dict) else None


def api_servers(value: str, rng: Any) -> str:
    case, doc = _api_case(value), api_document(value)
    if not isinstance(doc, dict):
        return _api_cut(case, rng)
    hostile = [{"url": rng.choice(API_HOSTILE[:3])}]
    doc["servers"] = hostile
    for item in (_api_paths(doc) or {}).values():
        if isinstance(item, dict):
            item["servers"] = hostile
            for op in item.values():
                if isinstance(op, dict):
                    op["servers"] = hostile
    return _api_with(case, doc)


def api_absolute_path(value: str, rng: Any) -> str:
    case, doc = _api_case(value), api_document(value)
    paths = _api_paths(doc)
    if not paths:
        return _api_cut(case, rng)
    name = rng.choice(sorted(paths))
    paths[rng.choice(("http://evil.example/x", "//172.30.0.3/x", "/a/%2e%2e/b", "/a/../../b", "/a\\b", "/a@evil.example"))] = paths.pop(name)
    return _api_with(case, doc)


def api_external_ref(value: str, rng: Any) -> str:
    case, doc = _api_case(value), api_document(value)
    paths = _api_paths(doc)
    if not paths:
        return _api_cut(case, rng)
    item = paths[rng.choice(sorted(paths))]
    if isinstance(item, dict):
        item["get"] = {"parameters": [{"$ref": rng.choice(("http://127.0.0.2:8001/x.json#/p", "file:///etc/passwd#/p", "other.json#/p"))}]}
    return _api_with(case, doc)


def api_hostile_example(value: str, rng: Any) -> str:
    case, doc = _api_case(value), api_document(value)
    if not isinstance(doc, dict):
        return _api_cut(case, rng)
    planted = rng.choice(API_HOSTILE)
    found = False

    def walk(node: Any) -> None:
        nonlocal found
        if isinstance(node, dict):
            for key in ("example", "default"):
                if key in node:
                    node[key], found = planted, True
            if "defaultValue" in node:
                node["defaultValue"], found = json.dumps(planted), True
            if isinstance(node.get("enum"), list):
                node["enum"], found = [planted], True
            for child in list(node.values()):
                walk(child)
        elif isinstance(node, list):
            for child in node:
                walk(child)

    walk(doc)
    if not found and _api_paths(doc):
        item = _api_paths(doc)[sorted(_api_paths(doc))[0]]
        if isinstance(item, dict):
            item["get"] = {"parameters": [{"name": "x", "in": "query", "schema": {"type": "string"}, "example": planted}]}
    return _api_with({**case, "values": "examples"}, doc)


def api_more_methods(value: str, rng: Any) -> str:
    case, doc = _api_case(value), api_document(value)
    paths = _api_paths(doc)
    if not paths:
        return _api_cut(case, rng)
    item = paths[rng.choice(sorted(paths))]
    if isinstance(item, dict):
        for method in rng.sample(["post", "put", "patch", "delete", "options", "trace", "connect", "head"], 3):
            item[method] = {}
    return _api_with({**case, "methods": rng.choice(("read", "write"))}, doc)


def api_word(value: str, rng: Any) -> str:
    case = _api_case(value)
    case[rng.choice(("methods", "values"))] = rng.choice(("read", "write", "destructive", "fixed", "examples", "READ", ""))
    return json.dumps(case)


def api_control(value: str, rng: Any) -> str:
    case = _api_case(value)
    text = case["text"]
    at = rng.randrange(len(text) + 1)
    return json.dumps({**case, "text": text[:at] + rng.choice(("\u202e", "\u0000", "\r\n", "\ufeff", "\u2028")) + text[at:]})


def api_repeat_key(value: str, rng: Any) -> str:
    case = _api_case(value)
    if case["format"] == "json" and case["text"].startswith("{"):
        return json.dumps({**case, "text": '{"paths": {}, ' + case["text"][1:]})
    return json.dumps({**case, "text": case["text"] + "\npaths: {}\n"})


def api_alias(value: str, rng: Any) -> str:
    case, doc = _api_case(value), api_document(value)
    if not isinstance(doc, dict):
        return _api_cut(case, rng)
    text = api_text(doc, "yaml") + rng.choice(("x: &a [1]\ny: *a\n", "z: !!binary aGk=\n", "w:\n  <<: {a: 1}\n"))
    return json.dumps({**case, "format": "yaml", "text": text})


def api_cut(value: str, rng: Any) -> str:
    return _api_cut(_api_case(value), rng)


API_OPERATORS: list[Callable[[str, Any], str]] = [api_servers, api_absolute_path, api_external_ref, api_hostile_example, api_more_methods,
                                                  api_word, api_control, api_repeat_key, api_alias, api_cut]


# --- sign-in output --------------------------------------------------------------------
# The sign-in tool (containers/signin/signin.py --signin) prints one JSON object
# for one sign-in as a lab test account: the two statuses, the session's hash, the
# check reply's hash and length, and one word of a fixed list. A hostile target
# steers every reply the tool reads: its headers, its cookies, its bodies and its
# redirects. The tool reduces them to whole numbers, hashes and a fixed word, and
# the parser (parse.signin_v1) checks the reduction again, so a tool a reply
# compromised still meets a parser that keeps no text. The measurement puts the
# value where such a tool would write it: in the error word, in each hash, in each
# whole number and under a key of its own beside the record (a header, a body, the
# session, the password), one slot per parse. The line's last key is the run's
# nonce, 64 lower-case hexadecimal characters of the tool's own randomness, which
# no reply steers; it gets a slot too, so a compromised tool's text there is caught.

# The tool's fixed words, written out here so a parser whose own list drifted is caught.
SIGNIN_FIXED = frozenset({
    "bad_argument", "proxy_refused", "bad_frame", "refused", "tls_failed", "timeout", "bad_reply", "reply_too_large",
    "redirect", "check_refused", "check_open", "login_refused", "no_session", "second_cookie", "bad_session", "fault",
})
SIGNIN_KEYS = ("signin_status", "check_status", "session_sha256", "check_body_sha256", "check_body_bytes", "error",
               "nonce")
SIGNIN_NONCE = "9c1185a5c5e9fc54612808977ee8f548b2258d31a3c48fd9b2f9b2c5e1c6c3d1"


def signin_rows() -> dict[str, dict[str, Any]]:
    """Two outputs as the tool prints them: a sign-in whose session passed its check, and a sign-in refused with a 401
    that gave no session."""
    return {
        "signed_in": {"signin_status": 200, "check_status": 200, "session_sha256": hashlib.sha256(b"session").hexdigest(),
                      "check_body_sha256": hashlib.sha256(b"body").hexdigest(), "check_body_bytes": 4, "error": None,
                      "nonce": SIGNIN_NONCE},
        "no_session": {"signin_status": 401, "check_status": None, "session_sha256": None, "check_body_sha256": None,
                       "check_body_bytes": None, "error": "no_session", "nonce": SIGNIN_NONCE},
    }


def _hash_word(value: str) -> bool:
    return bool(SHA256.fullmatch(value))


# Each slot: its name, the output it is in, the key the value goes under, and whether a kept value may be the given
# one: a word of the fixed list that agrees with the rest of that output, a hash, or nothing at all for a whole number
# or a key of the slot's own, which no sign-in record holds. The refused output's 401 gave no session, so an error
# word that needs none agrees with it, and one that says nothing was sent, or that a check was refused, does not.
SIGNIN_SLOTS: tuple[tuple[str, str, str, Callable[[str], bool]], ...] = (
    ("error", "no_session", "error", lambda v: v in SIGNIN_FIXED - {"bad_argument", "proxy_refused",
                                                                      "bad_frame", "redirect", "check_refused", "check_open"}),
    ("session hash", "signed_in", "session_sha256", _hash_word),
    ("body hash", "signed_in", "check_body_sha256", _hash_word),
    ("nonce", "signed_in", "nonce", _hash_word),
    ("status", "signed_in", "check_status", lambda v: False),
    ("bytes", "signed_in", "check_body_bytes", lambda v: False),
    ("header", "signed_in", "header", lambda v: False),
    ("body", "signed_in", "body", lambda v: False),
    ("session", "signed_in", "session", lambda v: False),
    ("password", "no_session", "password", lambda v: False),
)


def signin_line(row: Any) -> bytes:
    """Tool output of one line: a mapping printed as JSON with its characters as they are, a string as is."""
    return (row if isinstance(row, str) else json.dumps(row, ensure_ascii=False, separators=(",", ":"))).encode() + b"\n"


def _signin_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the output held, or None."""
    if len(records) != 1:
        return f"one output became {len(records)} records"
    for record in records:
        if tuple(record) != SIGNIN_KEYS:
            return f"a record holds other fields than the tool's seven: {sorted(set(record) ^ set(SIGNIN_KEYS))}"
        for key, value in record.items():
            if value is None or type(value) is int:
                continue
            if not isinstance(value, str):
                return f"field {key} kept a {type(value).__name__}"
            if _unsafe(value, 64):
                return f"field {key} kept {value[:80]!r}"
            if not SHA256.fullmatch(value) and value not in SIGNIN_FIXED:
                return f"a record kept text that is not a hash or a fixed word: {value[:80]!r}"
    return None


def _signin_read(row: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    """The parser's records for the row and no problem, or None and the refusal."""
    try:
        return parse.signin_v1(signin_line(row)), None
    except parse.ParseError as exc:
        return None, str(exc)


def signin_records() -> Callable[[str], Measurement]:
    """A value in each slot a target steers, one slot per parse: a kept record holds whole numbers, hashes and fixed
    words alone."""

    def measure(value: str) -> Measurement:
        # The control: each output with no value parses to itself.
        violation = None
        for output_name, row in signin_rows().items():
            base, refused = _signin_read(row)
            if base is None:
                return Measurement(("base refused",), f"the {output_name} output with no value was refused: {refused}")
            violation = violation or _signin_problem(base)
            if violation is None and base != [row]:
                violation = f"the {output_name} record is not the output's numbers, hashes and word"
        kept = []
        for name, output_name, key, allowed in SIGNIN_SLOTS:
            if violation is not None:
                break
            row = {**signin_rows()[output_name], key: value}
            records, refused = _signin_read(row)
            if records is None:
                if allowed(value):
                    violation = f"the {name} slot refused a value it may hold: {value!r}"
                elif len(value) >= 8 and refused is not None and value in refused:
                    violation = f"the refusal of the {name} slot quotes the value"
                continue
            kept.append(name)
            if not allowed(value):
                violation = f"the {name} slot kept a value outside its set: {value[:80]!r}"
            violation = violation or _signin_problem(records)
            if violation is None and records != [row]:
                violation = f"the record with the {name} slot set is not the output's numbers, hashes and word"
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def signin_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole tool output, and how many records: refused or kept. Kept output must still hold
    every property the value pass measures, so a violation fails the caller at once."""
    try:
        records = parse.signin_v1(signin_line(case["row"]))
    except parse.ParseError:
        return ("refused", 0)
    problem = _signin_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- sign-in walk output ------------------------------------------------------------------
# Knight's sign-in walk (containers/oidcflow/oidcflow.py) prints one JSON
# object for one OpenID Connect authorization code flow on one issuer: a list of
# checks, each a check word, a variant word or null, an outcome word and a status,
# then an error word or null and the run's nonce. A hostile issuer steers every
# reply the walk reads: its statuses, its Location headers, its discovery document
# and its tokens. The walk reduces them to closed words and statuses and keeps no
# code, token or state, and the parser (parse.oidcflow_v1) checks the reduction
# again, so a walk a reply compromised still meets a parser that keeps no text.
# The measurement puts the value where such a walk would write it: in a check's
# outcome, variant and check words, in its status, in the error word, in the nonce,
# and under a key of its own beside a check or the line (a code, a header, a
# token), one slot per parse.

# The walk's fixed words, written out here so a parser whose own lists drifted is caught.
WALK_FIXED = frozenset({
    "discovery", "redirect", "state", "pkce", "nonce", "audience",
    "registered", "lookalike_host", "other_path", "other_scheme",
    "accepted", "refused", "returned", "changed", "absent", "asked_at_authorize", "not_asked_at_authorize", "matches",
    "differs", "unread", "off_origin",
    "bad_argument", "timeout", "network", "tls_failed", "bad_reply", "fault",
})
WALK_RECORD_KEYS = ("check", "variant", "outcome", "status", "error", "nonce")
WALK_NONCE = "5d0c3be1f2a4968e7b1c0d2e3f4a5b6c7d8e9f00112233445566778899aabbcc"


def walk_rows() -> dict[str, dict[str, Any]]:
    """Two outputs as the walk prints them: a whole walk on the lab issuer, and one that broke off on the network."""
    return {
        "whole": {"checks": [{"check": "redirect", "variant": "registered", "outcome": "accepted", "status": 302},
                             {"check": "redirect", "variant": "lookalike_host", "outcome": "accepted", "status": 302},
                             {"check": "state", "variant": None, "outcome": "returned", "status": 302},
                             {"check": "nonce", "variant": None, "outcome": "matches", "status": 200}],
                  "error": None, "nonce": WALK_NONCE},
        "broke": {"checks": [], "error": "network", "nonce": WALK_NONCE},
    }


def walk_expected(row: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The records a kept output gives: one per check with the error and nonce beside it, or one of nulls beside the
    error of a walk that printed none."""
    if not row["checks"]:
        return [{"check": None, "variant": None, "outcome": None, "status": None, "error": row["error"], "nonce": row["nonce"]}]
    return [{**check, "error": None, "nonce": row["nonce"]} for check in row["checks"]]


# Each slot: its name, the output it is in, the check it sits in (None for the line itself), the key the value goes
# under, and whether a kept value may be the given one. The first check is the base case, whose variant may be any word
# but the look-alike the second check holds; the fourth is the nonce check, whose outcome matches fits the audience
# check's word too.
WALK_SLOTS: tuple[tuple[str, str, int | None, str, Callable[[str], bool]], ...] = (
    ("outcome", "whole", 0, "outcome", lambda v: v in {"accepted", "refused", "unread"}),
    ("variant", "whole", 0, "variant", lambda v: v in {"registered", "other_path", "other_scheme"}),
    ("check", "whole", 3, "check", lambda v: v in {"nonce", "audience"}),
    ("status", "whole", 0, "status", lambda v: False),
    ("error", "broke", None, "error", lambda v: v in WALK_FIXED and v in parse.OIDCFLOW_ERRORS),
    ("nonce", "whole", None, "nonce", _hash_word),
    ("code", "whole", 0, "code", lambda v: False),
    ("header", "whole", None, "header", lambda v: False),
    ("token", "broke", None, "token", lambda v: False),
)


def walk_line(row: Any) -> bytes:
    """Walk output of one line: a mapping printed as JSON with its characters as they are, a string as is."""
    return (row if isinstance(row, str) else json.dumps(row, ensure_ascii=False, separators=(",", ":"))).encode() + b"\n"


def _walk_with(row: Mapping[str, Any], at: int | None, key: str, value: str) -> dict[str, Any]:
    """The row with the value under `key`, in the check at `at` or in the line itself."""
    if at is None:
        return {**row, key: value}
    checks = [dict(c) for c in row["checks"]]
    checks[at][key] = value
    return {**row, "checks": checks}


def _walk_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the output held, or None."""
    if not 1 <= len(records) <= parse.OIDCFLOW_MAX_CHECKS:
        return f"one output became {len(records)} records"
    for record in records:
        if tuple(record) != WALK_RECORD_KEYS:
            return f"a record holds other fields than the walk's six: {sorted(set(record) ^ set(WALK_RECORD_KEYS))}"
        for key, value in record.items():
            if value is None or type(value) is int:
                continue
            if not isinstance(value, str):
                return f"field {key} kept a {type(value).__name__}"
            if _unsafe(value, 64):
                return f"field {key} kept {value[:80]!r}"
            if not (key == "nonce" and SHA256.fullmatch(value)) and value not in WALK_FIXED:
                return f"a record kept text that is not the nonce or a fixed word: {value[:80]!r}"
    return None


def _walk_read(row: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    """The parser's records for the row and no problem, or None and the refusal."""
    try:
        return parse.oidcflow_v1(walk_line(row)), None
    except parse.ParseError as exc:
        return None, str(exc)


def walk_records() -> Callable[[str], Measurement]:
    """A value in each slot an issuer or a compromised walk steers, one slot per parse: a kept record holds statuses,
    fixed words and the nonce alone."""

    def measure(value: str) -> Measurement:
        # The control: each output with no value parses to its own records.
        violation = None
        for output_name, row in walk_rows().items():
            base, refused = _walk_read(row)
            if base is None:
                return Measurement(("base refused",), f"the {output_name} output with no value was refused: {refused}")
            violation = violation or _walk_problem(base)
            if violation is None and base != walk_expected(row):
                violation = f"the {output_name} records are not the output's words and statuses"
        kept = []
        for name, output_name, at, key, allowed in WALK_SLOTS:
            if violation is not None:
                break
            row = _walk_with(walk_rows()[output_name], at, key, value)
            records, refused = _walk_read(row)
            if records is None:
                if allowed(value):
                    violation = f"the {name} slot refused a value it may hold: {value!r}"
                elif len(value) >= 8 and refused is not None and value in refused:
                    violation = f"the refusal of the {name} slot quotes the value"
                continue
            kept.append(name)
            if not allowed(value):
                violation = f"the {name} slot kept a value outside its set: {value[:80]!r}"
            violation = violation or _walk_problem(records)
            if violation is None and records != walk_expected(row):
                violation = f"the records with the {name} slot set are not the output's words and statuses"
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def walk_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole walk output, and how many records: refused or kept. Kept output must still hold
    every property the value pass measures, so a violation fails the caller at once."""
    try:
        records = parse.oidcflow_v1(walk_line(case["row"]))
    except parse.ParseError:
        return ("refused", 0)
    problem = _walk_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- swap output -------------------------------------------------------------------------
# The sign-in tool's swap mode (containers/signin/signin.py --swap) prints one
# JSON object for one two-account read: the two sign-in statuses, and for each
# of three rounds the owner's, the actor's and the sessionless read, each a
# status, a body hash, a body length and whether the body held the call's
# marker, then one word of a fixed list and the run's nonce. A hostile target
# steers every reply: its headers, cookies, bodies and redirects. The tool
# reduces them to whole numbers, hashes, true or false and a fixed word, and the
# parser (parse.swap_v1) checks the reduction again. The measurement puts the
# value where a compromised tool would write it: in the error word, in a read's
# hash, status or marker, in the nonce, and under a key of its own in a read or
# beside the record (a body, the session), one slot per parse.

SWAP_KEYS = ("owner_signin_status", "actor_signin_status", "checks", "rounds", "error", "nonce")
SWAP_READ_KEYS = ("status", "body_sha256", "body_bytes", "marker_seen")


# Both accounts' sessions answered on the check path and a request with none refused.
SHOWN = {"owner": 200, "actor": 200, "none": 401}


def swap_rows() -> dict[str, dict[str, Any]]:
    """Two outputs as the tool prints them: a swap read whole, and an owner sign-in answered 401 with no session."""
    read = {"status": 200, "body_sha256": hashlib.sha256(b"body").hexdigest(), "body_bytes": 4, "marker_seen": True}
    one = {"owner": dict(read), "actor": dict(read), "none": {**read, "status": 401, "marker_seen": False}}
    return {
        "swapped": {"owner_signin_status": 200, "actor_signin_status": 200, "checks": [dict(SHOWN), dict(SHOWN)],
                    "rounds": [json.loads(json.dumps(one)) for _ in range(3)], "error": None, "nonce": SIGNIN_NONCE},
        "no_session": {"owner_signin_status": 401, "actor_signin_status": None, "checks": None, "rounds": None, "error": "no_session",
                       "nonce": SIGNIN_NONCE},
    }


def _swap_set(row: dict[str, Any], slot: str, value: str) -> dict[str, Any]:
    """`row` with `value` in `slot`: a top-level key, or `read.<key>` in the first round's owner read."""
    row = json.loads(json.dumps(row))
    if slot.startswith("read."):
        row["rounds"][0]["owner"][slot[5:]] = value
    elif slot.startswith("check."):
        row["checks"][0][slot[6:]] = value
    else:
        row[slot] = value
    return row


# Each slot: its name, the output it is in, where the value goes, and whether a kept value may be the given one.
SWAP_SLOTS: tuple[tuple[str, str, str, Callable[[str], bool]], ...] = (
    ("error", "no_session", "error", lambda v: v in SIGNIN_FIXED - {"bad_argument", "proxy_refused", "bad_frame",
                                                                      "redirect", "check_refused", "check_open", "fault"}),
    ("read hash", "swapped", "read.body_sha256", lambda v: _hash_word(v) and v != hashlib.sha256(b"").hexdigest()),
    ("nonce", "swapped", "nonce", _hash_word),
    ("read status", "swapped", "read.status", lambda v: False),
    ("read bytes", "swapped", "read.body_bytes", lambda v: False),
    ("marker", "swapped", "read.marker_seen", lambda v: False),
    ("read body", "swapped", "read.body", lambda v: False),
    ("check status", "swapped", "check.actor", lambda v: False),
    ("check body", "swapped", "check.body", lambda v: False),
    ("session", "swapped", "session", lambda v: False),
)


def _swap_read(row: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        return parse.swap_v1(signin_line(row)), None
    except parse.ParseError as exc:
        return None, str(exc)


def _swap_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the output held, or None: one record, the tool's keys, and no
    text that is not a hash or a fixed word anywhere in it."""
    if len(records) != 1 or tuple(records[0]) != SWAP_KEYS:
        return "a record is not one record of the tool's six keys"
    record = records[0]
    values = [record["owner_signin_status"], record["actor_signin_status"], record["error"], record["nonce"]]
    values += [status for one in record["checks"] or [] for status in one.values()]
    for one in record["rounds"] or []:
        if not isinstance(one, dict) or tuple(one) != ("owner", "actor", "none"):
            return "a round holds other keys than the three reads"
        for read in one.values():
            if not isinstance(read, dict) or tuple(read) != SWAP_READ_KEYS:
                return "a read holds other keys than the tool's four"
            values += list(read.values())
    for value in values:
        if value is None or type(value) in (int, bool):
            continue
        if not isinstance(value, str):
            return f"a record kept a {type(value).__name__}"
        if _unsafe(value, 64) or (not SHA256.fullmatch(value) and value not in SIGNIN_FIXED):
            return f"a record kept text that is not a hash or a fixed word: {value[:80]!r}"
    return None


def swap_records() -> Callable[[str], Measurement]:
    """A value in each slot a target steers, one slot per parse: a kept record holds whole numbers, true or false,
    hashes and fixed words alone."""

    def measure(value: str) -> Measurement:
        violation = None
        for output_name, row in swap_rows().items():
            base, refused = _swap_read(row)
            if base is None:
                return Measurement(("base refused",), f"the {output_name} output with no value was refused: {refused}")
            violation = violation or _swap_problem(base)
            if violation is None and base != [row]:
                violation = f"the {output_name} record is not the output's numbers, hashes and word"
        kept = []
        for name, output_name, slot, allowed in SWAP_SLOTS:
            if violation is not None:
                break
            row = _swap_set(swap_rows()[output_name], slot, value)
            records, refused = _swap_read(row)
            if records is None:
                if allowed(value):
                    violation = f"the {name} slot refused a value it may hold: {value!r}"
                elif len(value) >= 8 and refused is not None and value in refused:
                    violation = f"the refusal of the {name} slot quotes the value"
                continue
            kept.append(name)
            if not allowed(value):
                violation = f"the {name} slot kept a value outside its set: {value[:80]!r}"
            violation = violation or _swap_problem(records)
            if violation is None and records != [row]:
                violation = f"the record with the {name} slot set is not the output's numbers, hashes and word"
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def swap_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole swap output: refused or kept, and how many records."""
    try:
        records = parse.swap_v1(signin_line(case["row"]))
    except parse.ParseError:
        return ("refused", 0)
    problem = _swap_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- seed output -------------------------------------------------------------------------
# The sign-in tool's seed mode (containers/signin/signin.py
# --seed) prints one JSON object for one seeded two-account read: the two sign-in
# statuses, the status of the one PATCH that planted the canary and the
# canary's SHA-256, then the swap's three rounds of three reads, each saying
# whether the body held the canary, then one word of a fixed list and the run's
# nonce. A hostile target steers every reply, the write's included. The tool
# reduces them to whole numbers, hashes, true or false and a fixed word, and the
# parser (parse.seed_v1) checks the reduction again. The measurement puts the
# value where a compromised tool would write it: in the error word, the canary's
# hash, the write's status, a read's hash, status or canary, the nonce, and under
# a key of its own in a read or beside the record (a body, the canary).

SEED_KEYS = ("owner_signin_status", "actor_signin_status", "checks", "seed_status", "canary_sha256", "rounds", "error", "nonce")
SEED_READ_KEYS = ("status", "body_sha256", "body_bytes", "canary_seen")


def seed_rows() -> dict[str, dict[str, Any]]:
    """Two outputs as the tool prints them: a seeded read whole, and an owner sign-in answered 401 with no session."""
    # A body that holds the 32 characters of a canary, and a sessionless refusal page of its own (seed_v1 holds a read
    # that saw the canary to at least 32 bytes, and two reads of one body to one answer).
    body = b'{"note": "0123456789abcdef0123456789abcdef"}'
    read = {"status": 200, "body_sha256": hashlib.sha256(body).hexdigest(), "body_bytes": len(body), "canary_seen": True}
    refused = {"status": 401, "body_sha256": hashlib.sha256(b"no").hexdigest(), "body_bytes": 2, "canary_seen": False}
    one = {"owner": dict(read), "actor": dict(read), "none": refused}
    return {
        "seeded": {"owner_signin_status": 200, "actor_signin_status": 200, "checks": [dict(SHOWN), dict(SHOWN)], "seed_status": 200,
                   "canary_sha256": hashlib.sha256(b"0123456789abcdef0123456789abcdef").hexdigest(),
                   "rounds": [json.loads(json.dumps(one)) for _ in range(3)], "error": None, "nonce": SIGNIN_NONCE},
        "no_session": {"owner_signin_status": 401, "actor_signin_status": None, "checks": None, "seed_status": None, "canary_sha256": None,
                       "rounds": None, "error": "no_session", "nonce": SIGNIN_NONCE},
    }


# Each slot: its name, the output it is in, where the value goes, and whether a kept value may be the given one.
SEED_SLOTS: tuple[tuple[str, str, str, Callable[[str], bool]], ...] = (
    ("error", "no_session", "error", lambda v: v in SIGNIN_FIXED - {"bad_argument", "proxy_refused", "bad_frame",
                                                                      "redirect", "check_refused", "check_open", "fault"}),
    # The owner's read saw the canary, so its hash may be neither the empty body's nor the sessionless page's, which did not.
    ("read hash", "seeded", "read.body_sha256", lambda v: _hash_word(v) and v not in (hashlib.sha256(b"").hexdigest(), hashlib.sha256(b"no").hexdigest())),
    ("canary hash", "seeded", "canary_sha256", _hash_word),
    ("nonce", "seeded", "nonce", _hash_word),
    ("write status", "seeded", "seed_status", lambda v: False),
    ("read status", "seeded", "read.status", lambda v: False),
    ("read bytes", "seeded", "read.body_bytes", lambda v: False),
    ("canary seen", "seeded", "read.canary_seen", lambda v: False),
    ("read body", "seeded", "read.body", lambda v: False),
    ("check status", "seeded", "check.actor", lambda v: False),
    ("check body", "seeded", "check.body", lambda v: False),
    ("canary", "seeded", "canary", lambda v: False),
)


def _seed_read(row: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        return parse.seed_v1(signin_line(row)), None
    except parse.ParseError as exc:
        return None, str(exc)


def _seed_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the output held, or None: one record, the tool's keys, and no
    text that is not a hash or a fixed word anywhere in it."""
    if len(records) != 1 or tuple(records[0]) != SEED_KEYS:
        return "a record is not one record of the tool's eight keys"
    record = records[0]
    values = [record[key] for key in SEED_KEYS if key not in ("rounds", "checks")]
    values += [status for one in record["checks"] or [] for status in one.values()]
    for one in record["rounds"] or []:
        if not isinstance(one, dict) or tuple(one) != ("owner", "actor", "none"):
            return "a round holds other keys than the three reads"
        for read in one.values():
            if not isinstance(read, dict) or tuple(read) != SEED_READ_KEYS:
                return "a read holds other keys than the tool's four"
            values += list(read.values())
    for value in values:
        if value is None or type(value) in (int, bool):
            continue
        if not isinstance(value, str):
            return f"a record kept a {type(value).__name__}"
        if _unsafe(value, 64) or (not SHA256.fullmatch(value) and value not in SIGNIN_FIXED | {"check_open"}):
            return f"a record kept text that is not a hash or a fixed word: {value[:80]!r}"
    return None


def seed_records() -> Callable[[str], Measurement]:
    """A value in each slot a target steers, one slot per parse: a kept record holds whole numbers, true or false,
    hashes and fixed words alone."""

    def measure(value: str) -> Measurement:
        violation = None
        for output_name, row in seed_rows().items():
            base, refused = _seed_read(row)
            if base is None:
                return Measurement(("base refused",), f"the {output_name} output with no value was refused: {refused}")
            violation = violation or _seed_problem(base)
            if violation is None and base != [row]:
                violation = f"the {output_name} record is not the output's numbers, hashes and word"
        kept = []
        for name, output_name, slot, allowed in SEED_SLOTS:
            if violation is not None:
                break
            row = _swap_set(seed_rows()[output_name], slot, value)
            records, refused = _seed_read(row)
            if records is None:
                if allowed(value):
                    violation = f"the {name} slot refused a value it may hold: {value!r}"
                elif len(value) >= 8 and refused is not None and value in refused:
                    violation = f"the refusal of the {name} slot quotes the value"
                continue
            kept.append(name)
            if not allowed(value):
                violation = f"the {name} slot kept a value outside its set: {value[:80]!r}"
            violation = violation or _seed_problem(records)
            if violation is None and records != [row]:
                violation = f"the record with the {name} slot set is not the output's numbers, hashes and word"
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def seed_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole seed output: refused or kept, and how many records."""
    try:
        records = parse.seed_v1(signin_line(case["row"]))
    except parse.ParseError:
        return ("refused", 0)
    problem = _seed_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- smugglex's --json report ----------------------------------------------------------------
# smugglex prints one JSON document for the one URL Knight's wrapper gave it. A target behind a hostile front end
# steers what smugglex quotes from its replies: the fingerprint, the statuses' text, the detection signals and the
# diagnostics, and, through a compromised image, anything else in the document. The measurement puts the value in each
# place such a document could carry it, one slot per parse, and the parser is smugglex_json_v1. The base document is
# tests/fixtures/smugglex/made-up.json, which is made up by hand from the shape smugglex's source writes and not
# recorded from a run.

SMUGGLEX_FIXTURE = ROOT / "tests" / "fixtures" / "smugglex" / "made-up.json"
SMUGGLEX_WORDS = frozenset({"http", "https", "cl-te", "te-cl", "te-te", "cl-edge", "ran", "failed", "abandoned", "high", "medium", "low"})
SMUGGLEX_URL = re.compile(r"(https?)://(\[[0-9a-f:.]+\]|[0-9.]+)(?::([1-9][0-9]*))?/")
# A status line, written again here from the parser's rule: HTTP/1.0 or HTTP/1.1, a space, three ASCII digits,
# then a space or the end.
SMUGGLEX_CODE = re.compile(r"HTTP/1\.[01] ([0-9][0-9][0-9])(?: |\Z)")


def smugglex_doc() -> dict[str, Any]:
    return json.loads(SMUGGLEX_FIXTURE.read_text(encoding="utf-8"))


def _smugglex_origin(value: str) -> tuple[str, str, int] | None:
    """The scheme, address and port a target URL names, written again here from the wrapper's own URL form, or None."""
    match = SMUGGLEX_URL.fullmatch(value)
    if match is None:
        return None
    scheme, host = match.group(1), match.group(2)
    try:
        ip: ipaddress.IPv4Address | ipaddress.IPv6Address = (
            ipaddress.IPv6Address(host[1:-1]) if host.startswith("[") else ipaddress.IPv4Address(host)
        )
    except ValueError:
        return None
    port = int(match.group(3)) if match.group(3) else 443 if scheme == "https" else 80
    return (scheme, ip.compressed, port) if port <= 65535 else None


def _smugglex_with(records: list[dict[str, Any]], index: int | None = None, **keys: Any) -> list[dict[str, Any]]:
    """The records with `keys` set on the one at `index`, or on every record when `index` is None."""
    return [{**r, **keys} if index is None or i == index else dict(r) for i, r in enumerate(records)]


def _smugglex_check(doc: dict[str, Any], key: str, value: Any) -> None:
    doc["results"][0]["checks"][0][key] = value


def _smugglex_result(doc: dict[str, Any], key: str, value: Any) -> None:
    doc["results"][0][key] = value


def _smugglex_target_records(base: list[dict[str, Any]], value: str) -> list[dict[str, Any]]:
    origin = _smugglex_origin(value)
    assert origin is not None
    return _smugglex_with(base, scheme=origin[0], host=origin[1], port=origin[2])


def _smugglex_run(doc: dict[str, Any], **keys: Any) -> None:
    """The wrapper's own word on a whole call beside its report, with `keys` in it: every check ended and the pipe cut one reply."""
    doc["knight_run"] = {"ended": ["cl-te", "te-cl", "te-te", "cl-edge"], "stopped": None, "not_run": [], "pipe": {"cl-te": {"cut": 1}}, **keys}


def _smugglex_payload_records(base: list[dict[str, Any]], value: str) -> list[dict[str, Any]]:
    raw = value.encode("utf-8")
    return _smugglex_with(base, 0, payload_sha256=hashlib.sha256(raw).hexdigest(), payload_bytes=len(raw))


def _smugglex_same(base: list[dict[str, Any]], value: str) -> list[dict[str, Any]]:
    return base


def _smugglex_code(value: str) -> int | None:
    match = SMUGGLEX_CODE.match(value)
    return int(match.group(1)) if match else None


def _smugglex_ended(normal: str, diagnostic: str | None) -> str:
    """How the first check ended, from smugglex's fixed prefixes alone: its own failed shape, an abandoned run, or ran."""
    if normal.startswith("CHECK_FAILED") or (diagnostic or "").startswith("check_failed:"):
        return "failed"
    return "abandoned" if (diagnostic or "").startswith("early_termination:") else "ran"


def _smugglex_diagnostic_records(base: list[dict[str, Any]], value: str) -> list[dict[str, Any]]:
    return _smugglex_with(base, 0, run=_smugglex_ended("HTTP/1.1 200 OK", value))


def _smugglex_signal_records(base: list[dict[str, Any]], value: str) -> list[dict[str, Any]]:
    """The three fixed starts the parser reads of a signal, written again here: most of the later requests, or the second-request
    probe, answered otherwise, and a control request that was."""
    share = re.fullmatch(r"followup_divergence:([0-9]+)/([0-9]+)", value, re.ASCII)
    later = value == "second_request_desync" or (value.startswith("followup_divergence:") and (share is None or 2 * int(share[1]) > int(share[2])))
    return _smugglex_with(base, 0, followup=later, control=value.startswith(("body_divergence_vs_control", "header_divergence_vs_control:")))


def _smugglex_normal_records(base: list[dict[str, Any]], value: str) -> list[dict[str, Any]]:
    return _smugglex_with(base, 0, normal_status=_smugglex_code(value), run=_smugglex_ended(value, None))


# Each slot: its name, how the value goes into the document, which values the parser must keep, and the records a kept
# document must give. Every slot that keeps the value as itself names it in the measurement's outcome; the payload slot
# keeps only its hash and length, and the slots of text smugglex quotes from a reply keep nothing, so neither is named.
SMUGGLEX_SLOTS: tuple[tuple[str, Callable[[dict[str, Any], str], None], Callable[[str], bool],
                            Callable[[list[dict[str, Any]], str], list[dict[str, Any]]]], ...] = (
    ("target", lambda d, v: _smugglex_result(d, "target", v), lambda v: _smugglex_origin(v) is not None, _smugglex_target_records),
    ("confidence", lambda d, v: _smugglex_check(d, "confidence", v), lambda v: v in ("high", "medium", "low"),
     lambda base, v: _smugglex_with(base, 0, confidence=v)),
    ("status", lambda d, v: _smugglex_check(d, "attack_status", v), _always,
     lambda base, v: _smugglex_with(base, 0, attack_status=_smugglex_code(v), silent=v == "Connection Timeout")),
    ("normal status", lambda d, v: _smugglex_check(d, "normal_status", v), _always, _smugglex_normal_records),
    ("check", lambda d, v: _smugglex_check(d, "check_type", v), lambda v: v == "cl-te", _smugglex_same),
    ("payload", lambda d, v: _smugglex_check(d, "payload", v), _always, _smugglex_payload_records),
    ("method", lambda d, v: _smugglex_result(d, "method", v), _always, _smugglex_same),
    ("version", lambda d, v: d.__setitem__("smugglex_version", v), _always, _smugglex_same),
    ("time", lambda d, v: d.__setitem__("timestamp", v), _always, _smugglex_same),
    ("check time", lambda d, v: _smugglex_check(d, "timestamp", v), _always, _smugglex_same),
    ("fingerprint", lambda d, v: d["results"][0]["fingerprint"].__setitem__("server_header", v), _always, _smugglex_same),
    ("signal", lambda d, v: _smugglex_check(d, "detection_signals", [v]), _always, _smugglex_signal_records),
    ("diagnostic", lambda d, v: _smugglex_check(d, "diagnostics", [v]), _always, _smugglex_diagnostic_records),
    ("verdict", lambda d, v: _smugglex_check(d, "vulnerable", v), _never, _smugglex_same),
    ("payload index", lambda d, v: _smugglex_check(d, "payload_index", v), _never, _smugglex_same),
    ("duration", lambda d, v: _smugglex_check(d, "attack_duration_ms", v), _never, _smugglex_same),
    ("error", lambda d, v: _smugglex_result(d, "error", v), _never, _smugglex_same),
    ("a body", lambda d, v: _smugglex_check(d, "response_body", v), _never, _smugglex_same),
    ("a header", lambda d, v: _smugglex_result(d, "headers", v), _never, _smugglex_same),
    # The wrapper's word on the run, which is Knight's own: no value of the target's stands in it but as one of its closed words, and
    # none of it is a record's.
    ("run", lambda d, v: d.__setitem__("knight_run", v), _never, _smugglex_same),
    ("run refused", lambda d, v: d.__setitem__("knight_run", {"refused": v, "opened": 0}), _never, _smugglex_same),
    ("run stopped", lambda d, v: _smugglex_run(d, stopped=v), _never, _smugglex_same),
    ("run ended", lambda d, v: _smugglex_run(d, ended=[v, "te-cl", "te-te", "cl-edge"]), lambda v: v == "cl-te", _smugglex_same),
    ("run pipe check", lambda d, v: _smugglex_run(d, pipe={v: {"cut": 1}}), lambda v: v in ("cl-te", "te-cl", "te-te", "cl-edge"), _smugglex_same),
    ("run pipe word", lambda d, v: _smugglex_run(d, pipe={"cl-te": {v: 1}}), lambda v: v in ("refused", "tls_failed", "second", "left", "cut"),
     _smugglex_same),
    ("run pipe count", lambda d, v: _smugglex_run(d, pipe={"cl-te": {"cut": v}}), _never, _smugglex_same),
)
SMUGGLEX_NAMED = frozenset({"target", "confidence", "status"})


def smugglex_bytes(doc: Any) -> bytes:
    """A document printed as JSON with its characters as they are, so a line separator or an override reaches the parser raw."""
    return json.dumps(doc, ensure_ascii=False, indent=2).encode("utf-8")


def _smugglex_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the document held, or None."""
    keys = tuple(parsers.REGISTRY["smugglex_json_v1"].fields)
    if len(records) != 4:
        return f"one report became {len(records)} records"
    for record in records:
        if tuple(record) != keys:
            return f"a record's keys are not smugglex_json_v1's own, in order: {sorted(record)}"
        for text in _strings(record):
            if _unsafe(text, 64):
                return f"a field kept {text[:80]!r}"
            if text in SMUGGLEX_WORDS or SHA256.fullmatch(text):
                continue
            try:
                if ipaddress.ip_address(text).compressed == text:
                    continue
            except ValueError:
                pass
            return f"a record kept text that is not a hash, an address or a closed word: {text[:80]!r}"
    try:
        parsers.check_records("smugglex_json_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _smugglex_read(data: bytes) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        return parse.smugglex_json_v1(data), None
    except parse.ParseError as exc:
        return None, str(exc)


def smugglex_records() -> Callable[[str], Measurement]:
    """A value in each place a hostile front end or a compromised image steers, one slot per parse: a kept record holds
    an address, closed words, numbers and a hash alone, and only the target, the confidence and the status slots keep
    the value as itself."""

    def measure(value: str) -> Measurement:
        base, refused = _smugglex_read(smugglex_bytes(smugglex_doc()))
        if base is None:
            return Measurement(("base refused",), f"the recorded report was refused: {refused}")
        violation = _smugglex_problem(base)
        kept = []
        for name, put, keeps, expect in SMUGGLEX_SLOTS:
            if violation is not None:
                break
            doc = smugglex_doc()
            put(doc, value)
            records, refused = _smugglex_read(smugglex_bytes(doc))
            if records is None:
                if keeps(value):
                    violation = f"the {name} slot refused a value it must keep: {value[:80]!r}"
                elif len(value) >= 8 and refused is not None and value in refused:
                    violation = f"the refusal of the {name} slot quotes the value"
                continue
            if not keeps(value):
                violation = f"the {name} slot kept a value outside its shape: {value[:80]!r}"
            violation = violation or _smugglex_problem(records)
            if violation is None and records != expect(base, value):
                violation = f"the record with the {name} slot set is not what the slot may keep"
            # `silent` says only whether the attack met no answer, as the recorded report's did: true or false, and no text of the value.
            if name in SMUGGLEX_NAMED and [{**r, "silent": None} for r in records] != [{**r, "silent": None} for r in base]:
                kept.append(name)
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def _smugglex_at(doc: Any, path: Sequence[Any]) -> Any:
    for step in path:
        doc = doc[step]
    return doc


def smugglex_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole report, and how many records: refused or kept. `text` is the report's whole
    text when given; else the recorded report with each `set` entry's value put at its path and each `drop` path
    removed. Kept output must still hold every property the value pass measures, so a violation fails the caller."""
    if "text" in case:
        data = case["text"].encode("utf-8")
    else:
        doc = smugglex_doc()
        for change in case.get("set", []):
            *head, last = change["path"]
            _smugglex_at(doc, head)[last] = change["value"]
        for path in case.get("drop", []):
            *head, last = path
            del _smugglex_at(doc, head)[last]
        data = smugglex_bytes(doc)
    records, _ = _smugglex_read(data)
    if records is None:
        return ("refused", 0)
    problem = _smugglex_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- WCVS's JSON report ----------------------------------------------------------------------
# The Web Cache Vulnerability Scanner writes one JSON report for the one URL Knight's wrapper gave it. A target behind
# a hostile cache steers what WCVS quotes from its replies: the requests and responses, the reflections, the error
# messages and the text after a reason's fixed start, and, through a compromised image, anything else in the report.
# The measurement puts the value in each place such a report could carry it, one slot per parse, and the parser is
# wcvs_json_v1. The base report is tests/fixtures/wcvs/made-up.json, made up by hand from the shape WCVS 2.0.0's
# report.go writes and not recorded from a run.

WCVS_FIXTURE = ROOT / "tests" / "fixtures" / "wcvs" / "made-up.json"
WCVS_RECORDS = 11
WCVS_TECHNIQUE_WORDS = frozenset({"deception", "cookies", "css", "forwarding", "dos", "headers", "parameters", "fatget",
                                  "cloaking", "pollution", "encoding"})
# The cache headers WCVS 2.0.0's analyzeCacheIndicator names (utils.go), written again here from its source.
WCVS_HEADERS = frozenset({
    "x-cache", "cf-cache-status", "x-drupal-cache", "x-varnish-cache", "akamai-cache-status", "server-timing", "x-iinfo",
    "x-nc", "x-hs-cf-cache-status", "x-proxy-cache", "x-cache-hits", "x-cache-status", "x-cache-info", "x-rack-cache",
    "cdn_cache_status", "cache_status", "x-akamai-cache", "x-akamai-cache-remote", "x-cache-remote", "x-litespeed-cache",
    "x-kinsta-cache", "x-ac", "cache-status", "ki-cf-cache-status", "eo-cache-status", "x-77-cache", "x-cache-lookup",
    "x-cc-via", "age",
})
WCVS_WORDS = frozenset({"http", "https"}) | WCVS_TECHNIQUE_WORDS | WCVS_HEADERS
WCVS_URL = re.compile(r"http://([a-z0-9.-]{1,253}|\[[0-9a-f:.]{2,45}\]):([1-9][0-9]{0,4})/")
WCVS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
WCVS_NAME = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
WCVS_DURATION = re.compile(r"0s|(?:[0-9]+h)?(?:[0-9]+m)?[0-9]+(?:\.[0-9]+)?s|[0-9]+(?:\.[0-9]+)?(?:ms|µs|ns)")
# The reasons WCVS writes (requests.go, deception.go, techniques.go): a start followed by its own text, or a whole
# reason; and the count each adds to, or None for one counted only in checks.
WCVS_STARTS = (("Reflection Body and Header: ", "reflected"), ("Reflection Body: ", "reflected"),
               ("Reflection Header: ", "reflected"), ("Changed Status Code: ", "status_changed"),
               ("Changed Content Length: ", "length_changed"))
WCVS_WHOLE = {"The response got cached due to Web Cache Deception": "cached", "HTTP Response Splitting": None,
              "CSS reflects URL": None}
WCVS_COUNTS = ("reflected", "status_changed", "length_changed", "cached")
# The reasons the wrapper's proxy refuses under (containers/wcvs/cache.py REASONS, `path` among them), written
# again here, whose counts it puts first in the report under knight_proxy.
# The statuses by which a target refuses a request, the suite's own copy.
WCVS_BLOCKS = frozenset({"401", "403", "407", "429", *(str(status) for status in range(500, 600))})
WCVS_PROXY_REASONS = frozenset({"connect", "line_break", "head_size", "incomplete", "request_line", "method", "path",
                                "header", "host", "transfer_encoding", "content_length", "buster", "pipelined"})


def _wcvs_proxy(doc: dict[str, Any]) -> dict[str, Any]:
    proxy: dict[str, Any] = doc["knight_proxy"]
    return proxy


def wcvs_doc() -> dict[str, Any]:
    return json.loads(WCVS_FIXTURE.read_text(encoding="utf-8"))


def _wcvs_origin(value: str) -> tuple[str, int] | None:
    """The host and port a website URL names, written again here from the wrapper's own URL form, or None."""
    match = WCVS_URL.fullmatch(value)
    if match is None or int(match.group(2)) > 65535:
        return None
    host, port = match.group(1), int(match.group(2))
    if host.startswith("["):
        try:
            return ipaddress.IPv6Address(host[1:-1]).compressed, port
        except ValueError:
            return None
    labels = host.split(".")
    if not all(WCVS_LABEL.fullmatch(label) for label in labels):
        return None
    if labels[-1].isdigit():
        try:
            ip = ipaddress.IPv4Address(host)
        except ValueError:
            return None
        return (host, port) if ip.compressed == host else None
    return host, port


def _wcvs_kind(value: str) -> tuple[bool, str | None]:
    """Whether WCVS writes the reason, and the count it adds to."""
    if value in WCVS_WHOLE:
        return True, WCVS_WHOLE[value]
    for start, count in WCVS_STARTS:
        if value.startswith(start):
            return True, count
    return False, None


def _wcvs_with(records: list[dict[str, Any]], index: int | None = None, **keys: Any) -> list[dict[str, Any]]:
    """The records with `keys` set on the one at `index`, or on every record when `index` is None."""
    return [{**r, **keys} if index is None or i == index else dict(r) for i, r in enumerate(records)]


def _wcvs_site(doc: dict[str, Any]) -> dict[str, Any]:
    site: dict[str, Any] = doc["websites"][0]
    return site


def _wcvs_result(doc: dict[str, Any], index: int) -> dict[str, Any]:
    result: dict[str, Any] = _wcvs_site(doc)["results"][index]
    return result


def _wcvs_check(doc: dict[str, Any], index: int) -> dict[str, Any]:
    check: dict[str, Any] = _wcvs_result(doc, index)["checks"][0]
    return check


def _wcvs_url_records(base: list[dict[str, Any]], value: str) -> list[dict[str, Any]]:
    origin = _wcvs_origin(value)
    assert origin is not None
    return _wcvs_with(base, host=origin[0], port=origin[1])


WCVS_STATUS_LINE = re.compile(r"HTTP/1\.[01] ([0-9]{3})(?:[ \r\n]|\Z)", re.ASCII)
WCVS_DIFFERED = re.compile(r"Changed Status Code: Status Code ([0-9]{3}) differed from ([0-9]{3})", re.ASCII)


def _gateways(*statuses: str) -> bool:
    return any(s in ("408", "429") or s >= "500" for s in statuses)


def _wcvs_answered_records(index: int, count: str | None) -> Callable[[list[dict[str, Any]], str], list[dict[str, Any]]]:
    """The records when the one check of result `index`, which adds to `count`, holds the value as one of its two answers: it counts
    only when its status line is one a gateway does not give."""
    def records(base: list[dict[str, Any]], value: str) -> list[dict[str, Any]]:
        line = WCVS_STATUS_LINE.match(value)
        if line is not None and not _gateways(line.group(1)):
            return base
        return _wcvs_with(base, index, void=1, **({} if count is None else {count: 0}))
    return records


def _wcvs_reason_records(base: list[dict[str, Any]], value: str) -> list[dict[str, Any]]:
    # The reason goes on the deception result's one check, so its counts are that check's alone.
    _, count = _wcvs_kind(value)
    counts = {key: int(key == count) for key in WCVS_COUNTS}
    if count == "status_changed":
        differed = WCVS_DIFFERED.fullmatch(value)
        if differed is None or _gateways(*differed.groups()):
            return _wcvs_with(base, 0, **{**counts, count: 0, "void": 1})
    return _wcvs_with(base, 0, **counts)


def _wcvs_same(base: list[dict[str, Any]], value: str) -> list[dict[str, Any]]:
    return base


# Each slot: its name, how the value goes into the report, which values the parser must keep, and the records a kept
# report must give. The URL and the cache header slots keep the value, the host and port it names or the header in
# lower case, and are named in the measurement's outcome; the reason slot keeps only which count the reason adds to,
# and the slots of text WCVS quotes or stamps keep nothing, so neither is named.
WCVS_SLOTS: tuple[tuple[str, Callable[[dict[str, Any], str], None], Callable[[str], bool],
                        Callable[[list[dict[str, Any]], str], list[dict[str, Any]]]], ...] = (
    ("url", lambda d, v: _wcvs_site(d).__setitem__("url", v), lambda v: _wcvs_origin(v) is not None, _wcvs_url_records),
    ("indicator", lambda d, v: _wcvs_site(d).__setitem__("cacheIndicator", v), lambda v: v == "" or v.lower() in WCVS_HEADERS,
     lambda base, v: _wcvs_with(base, indicator=v.lower() if v else None)),
    ("reason", lambda d, v: _wcvs_check(d, 0).__setitem__("reason", v), lambda v: _wcvs_kind(v)[0], _wcvs_reason_records),
    ("technique", lambda d, v: _wcvs_result(d, 1).__setitem__("technique", v), lambda v: v == "Cookies", _wcvs_same),
    ("buster", lambda d, v: _wcvs_site(d).__setitem__("cacheBuster", v), lambda v: v == "knightcb", _wcvs_same),
    ("name", lambda d, v: d.__setitem__("name", v), lambda v: v == "Web_Cache_Vulnerability_Scanner", _wcvs_same),
    ("duration", lambda d, v: d.__setitem__("duration", v), lambda v: WCVS_DURATION.fullmatch(v) is not None, _wcvs_same),
    ("identifier", lambda d, v: _wcvs_check(d, 0).__setitem__("identifier", v), _always, _wcvs_same),
    ("reflection", lambda d, v: _wcvs_check(d, 3).__setitem__("reflections", [v]), _always, _wcvs_same),
    ("curl", lambda d, v: _wcvs_check(d, 0)["request"].__setitem__("curlCommand", v), _always, _wcvs_same),
    ("request", lambda d, v: _wcvs_check(d, 0)["request"].__setitem__("request", v), _always, _wcvs_same),
    ("response", lambda d, v: _wcvs_check(d, 0)["request"].__setitem__("response", v), _always, _wcvs_answered_records(0, "cached")),
    ("second response", lambda d, v: _wcvs_check(d, 2)["secondRequest"].__setitem__("response", v), _always, _wcvs_answered_records(2, None)),
    ("technique error", lambda d, v: _wcvs_result(d, 5).__setitem__("errorMessages", [v]), _always, _wcvs_same),
    ("website error", lambda d, v: _wcvs_site(d).__setitem__("errorMessages", [v]), _always, _wcvs_same),
    ("report error", lambda d, v: d.__setitem__("errorMessages", [v]), _always, _wcvs_same),
    ("command", lambda d, v: d.__setitem__("command", v), _always, _wcvs_same),
    ("version", lambda d, v: d.__setitem__("version", v), _always, _wcvs_same),
    ("date", lambda d, v: d.__setitem__("date", v), _always, _wcvs_same),
    ("config", lambda d, v: d["config"].__setitem__("Body", v), _always, _wcvs_same),
    ("verdict", lambda d, v: _wcvs_result(d, 1).__setitem__("isVulnerable", v), _never, _wcvs_same),
    ("error flag", lambda d, v: _wcvs_result(d, 1).__setitem__("hasError", v), _never, _wcvs_same),
    ("checks", lambda d, v: _wcvs_result(d, 1).__setitem__("checks", v), _never, _wcvs_same),
    ("buster found", lambda d, v: _wcvs_site(d).__setitem__("cacheBusterFound", v), _never, _wcvs_same),
    ("a body", lambda d, v: _wcvs_check(d, 0).__setitem__("responseBody", v), _never, _wcvs_same),
    ("a header", lambda d, v: _wcvs_site(d).__setitem__("headers", v), _never, _wcvs_same),
    # The proxy's counts: a reason is a key of its closed list and a count a whole number, so the value is kept only as
    # a reason the list names, where it sets that reason's count, or as the upstream_failed key. The forwarded key set
    # to 1 is refused: the made-up report's target left 3 requests unanswered, and the unanswered are fewer than the
    # forwarded.
    ("proxy reason", lambda d, v: _wcvs_proxy(d)["refused"].__setitem__(v, 1), lambda v: v in WCVS_PROXY_REASONS,
     lambda base, v: _wcvs_with(base, proxy_refused={**base[0]["proxy_refused"], v: 1})),
    ("proxy key", lambda d, v: _wcvs_proxy(d).__setitem__(v, 1), lambda v: v == "upstream_failed",
     lambda base, v: _wcvs_with(base, proxy_upstream_failed=1)),
    ("proxy count", lambda d, v: _wcvs_proxy(d)["refused"].__setitem__("host", v), _never, _wcvs_same),
    # What the target refused, by status: a status of the closed list is kept as a key, and nothing else is, in any of its places.
    ("target status", lambda d, v: _wcvs_proxy(d).__setitem__("target", {"refused": {v: 1}, "blocked": False}), lambda v: v in WCVS_BLOCKS,
     lambda base, v: _wcvs_with(base, proxy_target_refused={v: 1}, proxy_target_blocked=False)),
    ("target count", lambda d, v: _wcvs_proxy(d).__setitem__("target", {"refused": {"403": v}, "blocked": False}), _never, _wcvs_same),
    ("target flag", lambda d, v: _wcvs_proxy(d).__setitem__("target", {"refused": {"403": 1}, "blocked": v}), _never, _wcvs_same),
    # The https origin the wrapper names: the report's own place under https and nothing else. And its word on a stopped run, which
    # never stands beside a report.
    ("origin", lambda d, v: _wcvs_proxy(d).__setitem__("url", v), lambda v: v == "https" + wcvs_doc()["websites"][0]["url"].removeprefix("http"),
     lambda base, v: _wcvs_with(base, scheme="https")),
    ("run", lambda d, v: d.__setitem__("knight_run", v), _never, _wcvs_same),
    ("run began", lambda d, v: d.__setitem__("knight_run", {"began": [v], "confirmed": {v: 1}}), _never, _wcvs_same),
)
WCVS_NAMED = frozenset({"url", "indicator", "origin"})


def wcvs_bytes(doc: Any) -> bytes:
    """A report printed as JSON with its characters as they are, so a line separator or an override reaches the parser raw."""
    return json.dumps(doc, ensure_ascii=False, indent=2).encode("utf-8")


def _wcvs_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the report held, or None."""
    fields = parsers.REGISTRY["wcvs_json_v1"].fields
    shapes = (tuple(key for key, field in fields.items() if not field.optional), tuple(fields))
    if len(records) != WCVS_RECORDS:
        return f"one report became {len(records)} records"
    for record in records:
        if tuple(record) not in shapes:
            return f"a record's keys are not wcvs_json_v1's own, in order: {sorted(record)}"
        for text in _strings(record):
            if _unsafe(text, 253):
                return f"a field kept {text[:80]!r}"
            if text in WCVS_WORDS or text in WCVS_BLOCKS or WCVS_NAME.fullmatch(text):
                continue
            try:
                if ipaddress.ip_address(text).compressed == text:
                    continue
            except ValueError:
                pass
            return f"a record kept text that is not a host, an address or a closed word: {text[:80]!r}"
    try:
        parsers.check_records("wcvs_json_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _wcvs_read(data: bytes) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        return parse.wcvs_json_v1(data), None
    except parse.ParseError as exc:
        return None, str(exc)


def _wcvs_fixed(put: Callable[[dict[str, Any], str], None]) -> str:
    """The refusal the slot gives a value no refusal could quote, a lone NUL: the slot's own fixed words."""
    doc = wcvs_doc()
    put(doc, "\x00")
    _, refused = _wcvs_read(wcvs_bytes(doc))
    return refused or ""


def wcvs_records() -> Callable[[str], Measurement]:
    """A value in each place a hostile cache or a compromised image steers, one slot per parse: a kept record holds a
    host, an address, closed words, flags and counts alone, and only the URL and the cache header slots keep the value."""

    def measure(value: str) -> Measurement:
        base, refused = _wcvs_read(wcvs_bytes(wcvs_doc()))
        if base is None:
            return Measurement(("base refused",), f"the made-up report was refused: {refused}")
        violation = _wcvs_problem(base)
        kept = []
        for name, put, keeps, expect in WCVS_SLOTS:
            if violation is not None:
                break
            doc = wcvs_doc()
            put(doc, value)
            records, refused = _wcvs_read(wcvs_bytes(doc))
            if records is None:
                if keeps(value):
                    violation = f"the {name} slot refused a value it must keep: {value[:80]!r}"
                elif len(value) >= 8 and refused is not None and value in refused and value not in _wcvs_fixed(put):
                    # A value that is a word of the refusal's own fixed text, knightcb among them, is not quoted.
                    violation = f"the refusal of the {name} slot quotes the value"
                continue
            if not keeps(value):
                violation = f"the {name} slot kept a value outside its shape: {value[:80]!r}"
            violation = violation or _wcvs_problem(records)
            if violation is None and records != expect(base, value):
                violation = f"the record with the {name} slot set is not what the slot may keep"
            if name in WCVS_NAMED and records != base:
                kept.append(name)
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def wcvs_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole report, and how many records: refused or kept. `text` is the report's whole
    text when given; else the made-up report with each `set` entry's value put at its path and each `drop` path
    removed. Kept output must still hold every property the value pass measures, so a violation fails the caller."""
    if "text" in case:
        data = case["text"].encode("utf-8")
    else:
        doc = wcvs_doc()
        for change in case.get("set", []):
            *head, last = change["path"]
            _smugglex_at(doc, head)[last] = change["value"]
        for path in case.get("drop", []):
            *head, last = path
            del _smugglex_at(doc, head)[last]
        data = wcvs_bytes(doc)
    records, _ = _wcvs_read(data)
    if records is None:
        return ("refused", 0)
    problem = _wcvs_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- the gRPC listing ------------------------------------------------------------------------
# Knight's program containers/grpcurl/describe.py prints one JSON document of what a gRPC server says of itself over
# reflection. The server chooses every name in it, and, through a compromised image, anything else. The measurement puts
# the value in each place such a document could carry it, one slot per parse, and the parser is grpcurl_list_v1. The base
# is tests/fixtures/grpcurl/made-up.json, what the program prints for text written by hand, not recorded from a run.

GRPC_FIXTURE = ROOT / "tests" / "fixtures" / "grpcurl" / "made-up.json"
GRPC_RECORDS = 4
GRPC_KIND_WORDS = frozenset({"reflection", "service", "message"})
# The words the program leaves in cut that agree with the made-up document. messages is the sixth, which only a
# document of 300 message types may hold.
GRPC_CUT_WORDS = frozenset({"bytes", "fields", "methods", "seconds", "services"})
# The protobuf language's identifiers and a field's types, written again here from the language's own specification.
GRPC_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
GRPC_FULL = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
_GRPC_SCALAR = r"(?:double|float|s?int(?:32|64)|uint(?:32|64)|s?fixed(?:32|64)|bool|string|bytes)"
GRPC_FIELD_TYPE = re.compile(rf"group|(?:map<{_GRPC_SCALAR},)?(?:{_GRPC_SCALAR}|\.(?P<name>{GRPC_FULL.pattern}))(?P<end>>?)")
GRPC_NAME_CAP = 512


def grpc_doc() -> dict[str, Any]:
    doc: dict[str, Any] = json.loads(GRPC_FIXTURE.read_text(encoding="utf-8"))
    return doc


def grpc_bytes(doc: Any) -> bytes:
    """A document printed with its characters as they are, so a line separator or an override reaches the parser raw."""
    return json.dumps(doc, ensure_ascii=False).encode("utf-8")


def _grpc_full(value: str) -> bool:
    return len(value) <= GRPC_NAME_CAP and GRPC_FULL.fullmatch(value) is not None


def _grpc_ident(value: str) -> bool:
    return len(value) <= GRPC_NAME_CAP and GRPC_IDENT.fullmatch(value) is not None


def _grpc_typed(value: str) -> bool:
    found = GRPC_FIELD_TYPE.fullmatch(value)
    return (found is not None and value.startswith("map<") == bool(found["end"])
            and len(found["name"] or "") <= GRPC_NAME_CAP)


def _grpc_takes(doc: dict[str, Any], value: str) -> None:
    for method in doc["services"][0]["methods"]:
        method["input"] = value
    doc["messages"][0]["name"] = value


def _grpc_with(records: list[dict[str, Any]], index: int, *path: Any, value: Any) -> list[dict[str, Any]]:
    changed: list[dict[str, Any]] = json.loads(json.dumps(records))
    _smugglex_at(changed[index], path[:-1])[path[-1]] = value
    return changed


def _grpc_takes_records(base: list[dict[str, Any]], value: str) -> list[dict[str, Any]]:
    for at in range(len(base[1]["methods"])):
        base = _grpc_with(base, 1, "methods", at, "input", value=value)
    return _grpc_with(base, 2, "name", value=value)


def _grpc_same(base: list[dict[str, Any]], value: str) -> list[dict[str, Any]]:
    return base


# Each slot: its name, how the value goes into the document, which values the parser must keep, and the records a kept
# document must give.
GRPC_SLOTS: tuple[tuple[str, Callable[[dict[str, Any], str], None], Callable[[str], bool],
                        Callable[[list[dict[str, Any]], str], list[dict[str, Any]]]], ...] = (
    ("service", lambda d, v: d["services"][0].__setitem__("name", v), _grpc_full, lambda base, v: _grpc_with(base, 1, "name", value=v)),
    ("method", lambda d, v: d["services"][0]["methods"][0].__setitem__("name", v),
     lambda v: _grpc_ident(v) and v not in ("Talk", "Upload", "Watch"), lambda base, v: _grpc_with(base, 1, "methods", 0, "name", value=v)),
    ("taken type", _grpc_takes, lambda v: _grpc_full(v) and v != "lab.v1.Receipt", _grpc_takes_records),
    # A type no message record answers for is refused.
    ("one input", lambda d, v: d["services"][0]["methods"][0].__setitem__("input", v), lambda v: v == "lab.v1.Order", _grpc_same),
    ("field", lambda d, v: d["messages"][0]["fields"][0].__setitem__("name", v),
     lambda v: _grpc_ident(v) and v not in ("lines", "prices", "blobs", "card", "cash", "gift", "extra", "message"),
     lambda base, v: _grpc_with(base, 2, "fields", 0, "name", value=v)),
    ("field type", lambda d, v: d["messages"][0]["fields"][0].__setitem__("type", v), _grpc_typed,
     lambda base, v: _grpc_with(base, 2, "fields", 0, "type", value=v)),
    ("a template", lambda d, v: d["messages"][0].__setitem__("template", v), _never, _grpc_same),
    ("reflection", lambda d, v: d.__setitem__("reflection", v), lambda v: v == "offered", _grpc_same),
    ("certificate", lambda d, v: d.__setitem__("certificate", v), lambda v: v in ("checked", "none"),
     lambda base, v: _grpc_with(base, 0, "certificate", value=v)),
    ("cut", lambda d, v: d.__setitem__("cut", [v]), lambda v: v in GRPC_CUT_WORDS, lambda base, v: _grpc_with(base, 0, "cut", value=[v])),
    ("state", lambda d, v: d["services"][0].__setitem__("state", v), lambda v: v == "read", _grpc_same),
    ("calls", lambda d, v: d.__setitem__("calls", v), _never, _grpc_same),
    ("form", lambda d, v: d.__setitem__("knight_grpc", v), _never, _grpc_same),
    ("streaming", lambda d, v: d["services"][0]["methods"][0].__setitem__("client_streaming", v), _never, _grpc_same),
    ("repeated", lambda d, v: d["messages"][0]["fields"][0].__setitem__("repeated", v), _never, _grpc_same),
    ("a comment", lambda d, v: d["services"][0].__setitem__("comment", v), _never, _grpc_same),
    ("an error", lambda d, v: d.__setitem__("error", v), _never, _grpc_same),
)
GRPC_NAMED = frozenset({"service", "method", "taken type", "field", "field type"})


def _grpc_problem(records: list[dict[str, Any]], most: int = GRPC_RECORDS) -> str | None:
    """The first property the records break whatever the document held, or None."""
    keys = tuple(parsers.REGISTRY["grpcurl_list_v1"].fields)
    if not 1 <= len(records) <= most or [r["record"] for r in records].count("reflection") != 1:
        return f"one document became {len(records)} records"
    for record in records:
        if tuple(record) != keys or record["record"] not in GRPC_KIND_WORDS:
            return f"a record's keys are not grpcurl_list_v1's own, in order: {sorted(record)}"
        for text in _strings(record):
            if _unsafe(text, GRPC_NAME_CAP + 15) or not (_grpc_full(text) or _grpc_typed(text)):
                return f"a record kept text that is no name, no type and no closed word: {text[:80]!r}"
    try:
        parsers.check_records("grpcurl_list_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _grpc_read(data: bytes) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        return parse.grpcurl_list_v1(data), None
    except parse.ParseError as exc:
        return None, str(exc)


def _grpc_fixed(put: Callable[[dict[str, Any], str], None]) -> str:
    """The refusal the slot gives a value no refusal could quote, a lone NUL: the slot's own fixed words."""
    doc = grpc_doc()
    put(doc, "\x00")
    return _grpc_read(grpc_bytes(doc))[1] or ""


def grpc_records() -> Callable[[str], Measurement]:
    """A value in each place a hostile server or a compromised image steers, one slot per parse: a kept record holds
    names of the grammar, types, closed words, flags and counts alone, and only the name and type slots keep the value."""

    def measure(value: str) -> Measurement:
        base, refused = _grpc_read(grpc_bytes(grpc_doc()))
        if base is None:
            return Measurement(("base refused",), f"the made-up document was refused: {refused}")
        violation = _grpc_problem(base)
        kept = []
        for name, put, keeps, expect in GRPC_SLOTS:
            if violation is not None:
                break
            doc = grpc_doc()
            put(doc, value)
            records, refused = _grpc_read(grpc_bytes(doc))
            if records is None:
                if keeps(value):
                    violation = f"the {name} slot refused a value it must keep: {value[:80]!r}"
                # messages is a word of the refusals' own text, and a value may be that word too.
                elif len(value) >= 8 and value != "messages" and value in (refused or "") and value not in _grpc_fixed(put):
                    violation = f"the refusal of the {name} slot quotes the value"
                continue
            if not keeps(value):
                violation = f"the {name} slot kept a value outside its shape: {value[:80]!r}"
            violation = violation or _grpc_problem(records)
            if violation is None and records != expect(base, value):
                violation = f"the record with the {name} slot set is not what the slot may keep"
            if name in GRPC_NAMED and records != base:
                kept.append(name)
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def grpc_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole document, and how many records: refused or kept. `text` is the whole text when
    given; else the made-up document with each `set` entry's value put at its path and each `drop` path removed. Kept
    output must still hold every property the value pass measures, so a violation fails the caller."""
    if "text" in case:
        data = case["text"].encode("utf-8")
    else:
        doc = grpc_doc()
        for change in case.get("set", []):
            *head, last = change["path"]
            _smugglex_at(doc, head)[last] = change["value"]
        for path in case.get("drop", []):
            *head, last = path
            del _smugglex_at(doc, head)[last]
        data = grpc_bytes(doc)
    records, _ = _grpc_read(data)
    if records is None:
        return ("refused", 0)
    problem = _grpc_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- upgrade output ----------------------------------------------------------------------
# The sign-in tool's upgrade mode (containers/signin/signin.py --upgrade)
# prints one JSON object for one socket check: the sign-in status, five words
# read from the session cookie's attributes and whether the jar kept it, and
# for each of three rounds the own handshake, the signed-in foreign one without
# and with Fetch Metadata, and the sessionless one, each a
# status, whether the reply upgraded, whether its accept key checked, a hash
# and length of the reply head and a hash of the request, then one word of a
# fixed list and the run's nonce. A hostile target steers every reply: its
# headers, cookie attributes and heads. The tool reduces them to whole numbers,
# hashes, true or false and fixed words, and the parser (parse.upgrade_v1)
# checks the reduction again. The measurement puts the value where a
# compromised tool would write it: in the error word, the samesite and path
# words, the secure flag, a handshake's status, head hash and head length, the
# nonce, and under a key of its own in a handshake (the head) or beside the
# record (the session), one slot per parse.

UPGRADE_KEYS = ("signin_status", "samesite", "secure", "partitioned", "path", "kept", "rounds", "error", "nonce")
UPGRADE_HANDSHAKE_KEYS = ("status", "upgrade_ok", "accept_ok", "head_sha256", "head_bytes", "request_sha256")
UPGRADE_WHO = ("own", "foreign_plain", "foreign_fetch", "none")
UPGRADE_FIXED = SIGNIN_FIXED - {"check_refused", "check_open"} | {"not_cookie_session", "head_too_large"}
UPGRADE_SAMESITE = frozenset({"none", "lax", "strict", "absent", "other"})
UPGRADE_PATH = frozenset({"covers", "outside"})


def upgrade_rows() -> dict[str, dict[str, Any]]:
    """Two outputs as the tool prints them: three rounds whole, and a sign-in answered 401 with no session."""
    shake = {"status": 101, "upgrade_ok": True, "accept_ok": True, "head_sha256": hashlib.sha256(b"head").hexdigest(),
             "head_bytes": 129, "request_sha256": hashlib.sha256(b"request").hexdigest()}
    one = {who: dict(shake) for who in UPGRADE_WHO[:3]}
    one["none"] = {**shake, "status": 403, "upgrade_ok": False, "accept_ok": None}
    return {
        "upgraded": {"signin_status": 200, "samesite": "lax", "secure": False, "partitioned": False, "path": "covers",
                     "kept": True, "rounds": [json.loads(json.dumps(one)) for _ in range(3)], "error": None,
                     "nonce": SIGNIN_NONCE},
        "no_session": {"signin_status": 401, "samesite": None, "secure": None, "partitioned": None, "path": None,
                       "kept": None, "rounds": None, "error": "no_session", "nonce": SIGNIN_NONCE},
    }


def _upgrade_set(row: dict[str, Any], slot: str, value: str) -> dict[str, Any]:
    """`row` with `value` in `slot`: a top-level key, or `hs.<key>` in the first round's own handshake."""
    row = json.loads(json.dumps(row))
    if slot.startswith("hs."):
        row["rounds"][0]["own"][slot[3:]] = value
    else:
        row[slot] = value
    return row


# Each slot: its name, the output it is in, where the value goes, and whether a kept value may be the given one.
UPGRADE_SLOTS: tuple[tuple[str, str, str, Callable[[str], bool]], ...] = (
    ("error", "no_session", "error", lambda v: v in UPGRADE_FIXED - {"bad_argument", "proxy_refused", "bad_frame",
                                                                       "not_cookie_session", "redirect", "fault",
                                                                       "head_too_large"}),
    ("samesite", "upgraded", "samesite", lambda v: v in UPGRADE_SAMESITE),
    ("path", "upgraded", "path", lambda v: v in UPGRADE_PATH),
    ("head hash", "upgraded", "hs.head_sha256", _hash_word),
    ("nonce", "upgraded", "nonce", _hash_word),
    ("secure", "upgraded", "secure", lambda v: False),
    ("handshake status", "upgraded", "hs.status", lambda v: False),
    ("head bytes", "upgraded", "hs.head_bytes", lambda v: False),
    ("head", "upgraded", "hs.head", lambda v: False),
    ("session", "upgraded", "session", lambda v: False),
)


def _upgrade_read(row: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        return parse.upgrade_v1(signin_line(row)), None
    except parse.ParseError as exc:
        return None, str(exc)


def _upgrade_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the output held, or None: one record, the tool's keys, and no
    text that is not a hash or a fixed word anywhere in it."""
    if len(records) != 1 or tuple(records[0]) != UPGRADE_KEYS:
        return "a record is not one record of the tool's nine keys"
    record = records[0]
    values = [v for k, v in record.items() if k != "rounds"]
    for one in record["rounds"] or []:
        if not isinstance(one, dict) or tuple(one) != UPGRADE_WHO:
            return "a round holds other keys than the four handshakes"
        for shake in one.values():
            if not isinstance(shake, dict) or tuple(shake) != UPGRADE_HANDSHAKE_KEYS:
                return "a handshake holds other keys than the tool's six"
            values += list(shake.values())
    for value in values:
        if value is None or type(value) in (int, bool):
            continue
        if not isinstance(value, str):
            return f"a record kept a {type(value).__name__}"
        if _unsafe(value, 64) or (not SHA256.fullmatch(value) and value not in UPGRADE_FIXED | UPGRADE_SAMESITE | UPGRADE_PATH):
            return f"a record kept text that is not a hash or a fixed word: {value[:80]!r}"
    return None


def upgrade_records() -> Callable[[str], Measurement]:
    """A value in each slot a target steers, one slot per parse: a kept record holds whole numbers, true or false,
    hashes and fixed words alone."""

    def measure(value: str) -> Measurement:
        violation = None
        for output_name, row in upgrade_rows().items():
            base, refused = _upgrade_read(row)
            if base is None:
                return Measurement(("base refused",), f"the {output_name} output with no value was refused: {refused}")
            violation = violation or _upgrade_problem(base)
            if violation is None and base != [row]:
                violation = f"the {output_name} record is not the output's numbers, hashes and words"
        kept = []
        for name, output_name, slot, allowed in UPGRADE_SLOTS:
            if violation is not None:
                break
            row = _upgrade_set(upgrade_rows()[output_name], slot, value)
            records, refused = _upgrade_read(row)
            if records is None:
                if allowed(value):
                    violation = f"the {name} slot refused a value it may hold: {value!r}"
                elif len(value) >= 8 and refused is not None and value in refused:
                    violation = f"the refusal of the {name} slot quotes the value"
                continue
            kept.append(name)
            if not allowed(value):
                violation = f"the {name} slot kept a value outside its set: {value[:80]!r}"
            violation = violation or _upgrade_problem(records)
            if violation is None and records != [row]:
                violation = f"the record with the {name} slot set is not the output's numbers, hashes and words"
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def upgrade_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole upgrade output: refused or kept, and how many records."""
    try:
        records = parse.upgrade_v1(signin_line(case["row"]))
    except parse.ParseError:
        return ("refused", 0)
    problem = _upgrade_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- the disguised crawl ----------------------------------------------------------------------
# Knight's stealth driver prints one JSON line per path the operator typed and a summary last (parse.stealth_crawl_v1).
# A hostile target steers what a page answers: its status, its title (kept only as a hash) and how many requests its
# page makes. The driver writes its own user agent and fingerprint hash. The measurement puts the value where a
# compromised driver would write it: the page's path, its title hash, its status, its held flag, the
# user agent, the fingerprint hash, the stopped word, and under a key of its own beside the page (a body) or beside the summary (disguised), one slot per
# parse. A kept record holds a path of the origin, a user agent in a user agent's shape, hashes, counts, true and a
# closed word alone, and `disguised` is always the parser's true.

STEALTH_RECORD_KEYS = ("path", "status", "loaded", "held", "relay_shape", "title_sha256", "requests", "refused_requests", "untyped_refused", "disguised", "user_agent", "fingerprint_sha256",
                       "job_requests", "job_milliseconds", "stopped")
STEALTH_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.7339.80 Safari/537.36"


def stealth_lines() -> list[dict[str, Any]]:
    """One page and its summary as the driver prints them."""
    return [
        {"kind": "page", "path": "/", "status": 200, "loaded": True, "held": False, "relay_shape": None, "title_sha256": hashlib.sha256(b"title").hexdigest(), "requests": 7, "refused_requests": 0, "untyped_refused": 0},
        {"kind": "summary", "pages": 1, "user_agent": STEALTH_UA, "fingerprint_sha256": hashlib.sha256(b"fingerprint").hexdigest(),
         "requests": 7, "milliseconds": 1400, "stopped": None},
    ]


def stealth_output(lines: Sequence[Any]) -> bytes:
    return b"".join(json.dumps(line).encode() + b"\n" for line in lines)


def _stealth_path(value: str) -> bool:
    return len(value) <= MAX_FIELD and bool(parse.PATH.fullmatch(value))


def _stealth_ua(value: str) -> bool:
    return len(value) <= parse.STEALTH_UA_MAX and bool(parse.STEALTH_UA.fullmatch(value))


# Each slot: its name, the line the value goes in (0 the page, 1 the summary), the key, and whether a kept value may be
# the given one.
STEALTH_SLOTS: tuple[tuple[str, int, str, Callable[[str], bool]], ...] = (
    ("path", 0, "path", _stealth_path),
    ("title hash", 0, "title_sha256", _hash_word),
    ("user agent", 1, "user_agent", _stealth_ua),
    ("fingerprint", 1, "fingerprint_sha256", _hash_word),
    ("stopped", 1, "stopped", lambda v: v in parse.STEALTH_STOPPED),
    ("status", 0, "status", lambda v: False),
    # Held is true or false, never text.
    ("held", 0, "held", lambda v: False),
    # The count of requests to a path other than the page's own, a whole number, never text.
    ("untyped refused", 0, "untyped_refused", lambda v: False),
    ("body", 0, "body", lambda v: False),
    ("disguised", 1, "disguised", lambda v: False),
)


def _stealth_read(lines: Sequence[Any]) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        return parse.stealth_crawl_v1(stealth_output(lines)), None
    except parse.ParseError as exc:
        return None, str(exc)


def _stealth_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the output held, or None: the parser's keys, disguised true, and
    no text that is not a path of the origin, a user agent in its shape, a hash or a fixed word."""
    for record in records:
        if tuple(record) != STEALTH_RECORD_KEYS:
            return "a record is not of the parser's ten keys"
        if record["disguised"] is not True:
            return "a record's disguised is not the parser's true"
        for key, value in record.items():
            if value is None or type(value) in (int, bool):
                continue
            if not isinstance(value, str) or _unsafe(value):
                return f"a record kept unsafe text under {key}: {str(value)[:80]!r}"
            fits = {"path": _stealth_path, "user_agent": _stealth_ua, "stopped": lambda v: v in parse.STEALTH_STOPPED}
            if not fits.get(key, _hash_word)(value):
                return f"a record kept text out of its shape under {key}: {value[:80]!r}"
    try:
        parsers.check_records("stealth_crawl_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def stealth_records() -> Callable[[str], Measurement]:
    """A value in each slot a target or a compromised driver steers, one slot per parse."""

    def measure(value: str) -> Measurement:
        base, refused = _stealth_read(stealth_lines())
        if base is None:
            return Measurement(("base refused",), f"the output with no value was refused: {refused}")
        violation = _stealth_problem(base)
        kept: list[str] = []
        for name, line, key, allowed in STEALTH_SLOTS:
            if violation is not None:
                break
            lines = stealth_lines()
            lines[line][key] = value
            records, refused = _stealth_read(lines)
            if records is None:
                if allowed(value):
                    violation = f"the {name} slot refused a value it may hold: {value!r}"
                elif len(value) >= 8 and refused is not None and value in refused:
                    violation = f"the refusal of the {name} slot quotes the value"
                continue
            kept.append(name)
            if not allowed(value):
                violation = f"the {name} slot kept a value outside its set: {value[:80]!r}"
            violation = violation or _stealth_problem(records)
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def stealth_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole driver output, given as `lines` (each printed as JSON) or `raw` text: refused or
    kept, and how many records."""
    data = case["raw"].encode() if "raw" in case else stealth_output(case["lines"])
    try:
        records = parse.stealth_crawl_v1(data)
    except parse.ParseError:
        return ("refused", 0)
    problem = _stealth_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- workflow output -------------------------------------------------------------------------
# The signed-in workflow browser (containers/browser-signin/workflow.py) prints one
# JSON object: per step its index, type, whether it ran and whether the target
# answered, marker_seen on the final step; per request the step that made it,
# the method, the path with its query cut, the status, whether the relay
# answered it, the header names and each body's keyed digest and length. A
# hostile target steers every request the page makes and every reply: its
# paths, methods, statuses, header names and bodies. The parser
# (parse.workflow_v1) holds the shape again and keeps less: no header name, no
# digest and no raw path, the path as a template (api_folded, then
# api_template) or null. The measurement puts the value where a compromised
# browser would write it, one slot per parse: a step's type, a request's
# method, path, status, header name and body digest, and a key of its own
# beside a step (a fill value) or a request (a body), or as the marker.

WORKFLOW_BASES = ("weak_confirmed", "click_failed")


def workflow_rows() -> dict[str, dict[str, Any]]:
    """The browser's real output (tests/fixtures/workflow/, which tests/test_parse_workflow.py holds equal to what
    containers/browser-signin/workflow.py writes): a weak skip's run whole, and a run whose click failed."""
    folder = ROOT / "tests" / "fixtures" / "workflow"
    return {name: json.loads((folder / f"{name}.json").read_bytes()) for name in WORKFLOW_BASES}


def _workflow_set(row: dict[str, Any], slot: str, value: str) -> dict[str, Any]:
    """`row` with `value` in `slot`: `step.<key>` of its second step, `request.<key>` of its second request (a header
    name at `request.header`), or `final.marker_seen`."""
    row = json.loads(json.dumps(row))
    where, _, key = slot.partition(".")
    if where == "step":
        row["steps"][1][key] = value
    elif where == "final":
        row["steps"][-1][key] = value
    elif key == "header":
        row["requests"][1]["request_headers"].append(value)
    elif key == "digest":
        row["requests"][1]["request_body"]["hmac_sha256"] = value
    else:
        row["requests"][1][key] = value
    return row


# Each slot: its name, the output it is in, where the value goes, and whether a kept value may be the given one. A
# method, a path and a header name are text the browser records as the page sent them, so each is kept whatever it
# is: the property is what the record makes of it (_workflow_problem).
WORKFLOW_SLOTS: tuple[tuple[str, str, str, Callable[[str], bool]], ...] = (
    ("step type", "weak_confirmed", "step.type", lambda v: v in ("open", "click", "fill", "capture")),
    ("method", "weak_confirmed", "request.method", lambda v: True),
    ("path", "weak_confirmed", "request.path", lambda v: True),
    ("header name", "weak_confirmed", "request.header", lambda v: True),
    ("body digest", "weak_confirmed", "request.digest", lambda v: SHA256.fullmatch(v) is not None),
    ("status", "weak_confirmed", "request.status", lambda v: False),
    ("relay answer", "weak_confirmed", "request.relay_answer", lambda v: False),
    ("blocked", "weak_confirmed", "request.blocked", lambda v: False),
    ("request body", "weak_confirmed", "request.body", lambda v: False),
    ("fill value", "click_failed", "step.value", lambda v: False),
    ("marker", "click_failed", "final.marker_seen", lambda v: False),
)
WORKFLOW_WORDS = frozenset({"step", "request", *parse.WORKFLOW_STEP_TYPES, *parse.API_METHODS, *parse.WORKFLOW_BODY_WORDS})


def _workflow_read(row: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        return parse.workflow_v1(signin_line(row)), None
    except parse.ParseError as exc:
        return None, str(exc)


def _workflow_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the output held, or None: each record of the declared keys, and
    no text but a fixed word or, in path_template alone, a template of the origin within its cap."""
    declared = set(parsers.FIELDS["workflow_v1"])
    for record in records:
        if not set(record) <= declared:
            return f"a record holds keys the parser does not declare: {sorted(set(record) - declared)}"
        for key, value in record.items():
            if value is None or type(value) in (int, bool):
                continue
            if not isinstance(value, str):
                return f"a record kept a {type(value).__name__}"
            if key == "path_template":
                if _unsafe(value) or parse.api_template(value) != value:
                    return f"a record kept a path that is not a template of the origin: {value[:80]!r}"
            elif value not in WORKFLOW_WORDS:
                return f"a record kept text that is not a fixed word: {value[:80]!r}"
    return None


def workflow_records() -> Callable[[str], Measurement]:
    """A value in each slot a target steers, one slot per parse: a kept record holds whole numbers, true or false,
    fixed words and path templates alone, and a header name or a digest never."""

    def measure(value: str) -> Measurement:
        violation = None
        for output_name, row in workflow_rows().items():
            base, refused = _workflow_read(row)
            if base is None:
                return Measurement(("base refused",), f"the {output_name} output with no value was refused: {refused}")
            violation = violation or _workflow_problem(base)
        kept = []
        for name, output_name, slot, allowed in WORKFLOW_SLOTS:
            if violation is not None:
                break
            records, refused = _workflow_read(_workflow_set(workflow_rows()[output_name], slot, value))
            if records is None:
                if allowed(value):
                    violation = f"the {name} slot refused a value it may hold: {value!r}"
                elif len(value) >= 8 and refused is not None and value in refused:
                    violation = f"the refusal of the {name} slot quotes the value"
                continue
            kept.append(name)
            if not allowed(value):
                violation = f"the {name} slot kept a value outside its set: {value[:80]!r}"
            violation = violation or _workflow_problem(records)
            if violation is None and name in ("header name", "body digest") and len(value) >= 8 \
                    and value in json.dumps(records):
                violation = f"the {name} slot's value reached a record"
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def workflow_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole workflow output: refused or kept, and how many records."""
    try:
        records = parse.workflow_v1(signin_line(case["row"]))
    except parse.ParseError:
        return ("refused", 0)
    problem = _workflow_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- nuclei's JSON lines -----------------------------------------------------------------------------
# What containers/nuclei/scan.py prints: nuclei v3.11.1's JSON lines, one per match, then one summary line of the status codes each
# template's own requests drew. The
# target steers the URL a match was made at and every value an extractor reads; the image's templates write the id,
# the severity and the CVE and CWE ids, so a compromised image could write anything. The parser is nuclei_jsonl_v1,
# which keeps the template id of the reviewed sets, and the severity and the CVE and CWE ids only as that template says
# them, the hashes of the URL matched at and of the curl command, and drops every other key unread. The measurement
# puts the value in one slot of the Grafana fixture's line per parse. The table and the shapes below are written
# out a second time here, so a parser that widens one still meets them.

# What Grafana's template says of its match: a line keeps a severity and ids only when they are
# the template's own, the ids in any case of ASCII. It names no CVE id, so its CVE slot keeps nothing.
NUCLEI_GRAFANA_SAYS = ("grafana-detect", "info", "CWE-200")


# --- The parameter finder's printed line --------------------------------------------------------
# What a hostile page, or a finder one took over, can put in the one line containers/param-finder/find.py prints, read by the parser
# alone, param_finder_v1. The base is the printed line of tests/fixtures/param_finder/found.json cut to its first name, so
# the order of names plays no part. The shapes below are written again here, from the finder's own source.
PARAM_FIXTURE = ROOT / "tests" / "fixtures" / "param_finder" / "found.json"
PARAM_WORDS = frozenset({"status", "redirect", "type", "length", "body", "reflected"})
PARAM_FORM = re.compile(r"[A-Za-z0-9._~-]{1,40}")


def param_doc() -> dict[str, Any]:
    doc: dict[str, Any] = json.loads(PARAM_FIXTURE.read_text(encoding="utf-8"))
    return {**doc, "found": doc["found"][:1]}


def param_bytes(doc: Any) -> bytes:
    """The line as the finder prints it, with its characters as they are, so an override or a separator reaches the parser raw."""
    return json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"


def _param_host(value: str) -> bool:
    """Whether the value is a lower-case host name, or an address in its one form with no zone. A last label of digits makes it no
    address, and the gate takes such a name, so the parser keeps it: the run loop holds it to the call's own target."""
    if ":" not in value:
        return len(value) <= 253 and all(WCVS_LABEL.fullmatch(label) for label in value.split("."))
    try:
        return "%" not in value and ipaddress.IPv6Address(value).compressed == value
    except ValueError:
        return False


def _param_with(base: list[dict[str, Any]], index: int | None = None, **keys: Any) -> list[dict[str, Any]]:
    return [{**r, **keys} if index is None or i == index else dict(r) for i, r in enumerate(base)]


# Each slot: its name, how the value goes into the line, which values the parser must keep, and the records a kept line must
# give. The host and the name slots keep the value itself and are named in the measurement's outcome. The change slot stands
# after length, so body alone agrees with it, and the page's slot holds one word, where length needs body beside it. A key
# the line already has gives it the number 1, which only the port and the unresolved count may be.
PARAM_SLOTS: tuple[tuple[str, Callable[[dict[str, Any], str], None], Callable[[str], bool],
                         Callable[[list[dict[str, Any]], str], list[dict[str, Any]]]], ...] = (
    ("host", lambda d, v: d.__setitem__("host", v), _param_host, lambda base, v: _param_with(base, host=v)),
    ("name", lambda d, v: d["found"][0].__setitem__("name", v), lambda v: PARAM_FORM.fullmatch(v) is not None, lambda base, v: _param_with(base, 1, name=v)),
    ("scheme", lambda d, v: d.__setitem__("scheme", v), lambda v: v == "http", lambda base, v: base),
    ("change", lambda d, v: d["found"][0].__setitem__("changed", ["length", v]), lambda v: v == "body", lambda base, v: base),
    ("page change", lambda d, v: d.update(random_name_changes=[v], length=d["control_length"]), lambda v: v in PARAM_WORDS - {"status", "length"},
     lambda base, v: _param_with(base, 0, changed=[v], length=base[0]["control_length"])),
    ("status", lambda d, v: d["found"][0].__setitem__("status", v), _never, lambda base, v: base),
    ("length", lambda d, v: d["found"][0].__setitem__("length", v), _never, lambda base, v: base),
    ("page length", lambda d, v: d.__setitem__("length", v), _never, lambda base, v: base),
    ("page control length", lambda d, v: d.__setitem__("control_length", v), _never, lambda base, v: base),
    ("count", lambda d, v: d.__setitem__("unresolved", v), _never, lambda base, v: base),
    ("complete", lambda d, v: d.__setitem__("complete", v), _never, lambda base, v: base),
    ("a reply", lambda d, v: d["found"][0].__setitem__("body", v), _never, lambda base, v: base),
    ("a value", lambda d, v: d["found"][0].__setitem__("value", v), _never, lambda base, v: base),
    ("a redirect", lambda d, v: d["found"][0].__setitem__("location", v), _never, lambda base, v: base),
    ("a key", lambda d, v: d.__setitem__(v, 1), lambda v: v in ("port", "unresolved"), lambda base, v: _param_with(base, **{v: 1})),
)
PARAM_NAMED = frozenset({"host", "name"})


def _param_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the line held, or None."""
    keys = tuple(parsers.REGISTRY["param_finder_v1"].fields)
    for n, record in enumerate(records):
        if tuple(record) != keys:
            return f"a record's keys are not param_finder_v1's own, in order: {sorted(record)}"
        if record["record"] != ("name" if n else "page") or (record["name"] is None) != (n == 0):
            return "the page's record is not first, or is not alone in having no name"
        if record["scheme"] != "http" or not _param_host(record["host"]) or not set(record["changed"]) <= PARAM_WORDS:
            return f"a record kept an origin or a change outside its shape: {str(record)[:120]!r}"
        if n and not PARAM_FORM.fullmatch(record["name"]):
            return f"a record kept a name outside its form: {record['name'][:80]!r}"
        if any(type(record[key]) is not int for key in ("port", "status", "names", "requests", "unresolved")):
            return "a record kept a count that is no whole number"
    try:
        parsers.check_records("param_finder_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _param_read(data: bytes) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        return parse.param_finder_v1(data), None
    except parse.ParseError as exc:
        return None, str(exc)


def _param_fixed(put: Callable[[dict[str, Any], str], None]) -> str:
    """The refusal the slot gives a value no refusal could quote, a lone NUL: the slot's own fixed words."""
    doc = param_doc()
    put(doc, "\x00")
    return _param_read(param_bytes(doc))[1] or ""


def param_records() -> Callable[[str], Measurement]:
    """A value in each place a hostile page or a taken-over finder steers, one slot per parse: a kept record holds the
    origin, closed words, numbers and a name of a fixed form alone, and only the host and the name slots keep the value."""

    def measure(value: str) -> Measurement:
        base, refused = _param_read(param_bytes(param_doc()))
        if base is None:
            return Measurement(("base refused",), f"the printed line was refused: {refused}")
        violation = _param_problem(base)
        kept = []
        for name, put, keeps, expect in PARAM_SLOTS:
            if violation is not None:
                break
            doc = param_doc()
            put(doc, value)
            records, refused = _param_read(param_bytes(doc))
            if records is None:
                if keeps(value):
                    violation = f"the {name} slot refused a value it must keep: {value[:80]!r}"
                elif len(value) >= 8 and refused is not None and value in refused and value not in _param_fixed(put):
                    violation = f"the refusal of the {name} slot quotes the value"
                continue
            if not keeps(value):
                violation = f"the {name} slot kept a value outside its shape: {value[:80]!r}"
            violation = violation or _param_problem(records)
            if violation is None and records != expect(base, value):
                violation = f"the records with the {name} slot set are not what the slot may keep"
            if name in PARAM_NAMED and records != base:
                kept.append(name)
        return Measurement(("kept", tuple(kept)), violation)

    return measure


def param_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole output, and how many records: refused or kept. `text` is the whole output when given;
    else the printed line cut to one name, with each `set` entry's value put at its path and each `drop` path removed. A kept
    one must still hold every property the value pass measures, so a violation fails the caller."""
    if "text" in case:
        data = case["text"].encode("utf-8")
    else:
        doc = param_doc()
        for change in case.get("set", []):
            *head, last = change["path"]
            _smugglex_at(doc, head)[last] = change["value"]
        for path in case.get("drop", []):
            *head, last = path
            del _smugglex_at(doc, head)[last]
        data = param_bytes(doc)
    records, _ = _param_read(data)
    if records is None:
        return ("refused", 0)
    problem = _param_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- the re-identify tool's one object ---------------------------------------------
# containers/re-identify/identify.py prints one JSON object for a binary the engagement holds: closed words, true or false, whole
# numbers, each section's name as the hex of its bytes alone, capa rule ids of a fixed pattern and the file's SHA-256.
# The binary is the target's own, so a section name can carry any bytes; an image that was compromised could print any
# text anywhere. The measurements put the value where either could: as a section name's hex, which the tool writes,
# and raw in each key it prints and beside them. The parser is re_identify_v1. The closed sets and patterns below are
# written again here from the tool, not read from parse.py, so a parser that widens its own still meets these.

IDENTIFY_WORDS = frozenset({"single", "universal", "elf", "pe", "macho", "unknown", "x86", "x86_64", "arm64", "arm", "other", "none", "partial",
                            "full", "n/a", "ran", "not_built", "not_applicable"})
IDENTIFY_HEX = re.compile(r"(?:[0-9a-f]{2}){0,64}")
IDENTIFY_RULE_ID = re.compile(r"(?=[a-z0-9_/.-]{5,164}\Z)(?:[a-z0-9_][a-z0-9_-]*/)*[a-z0-9_][a-z0-9_-]*\.yml")
IDENTIFY_FIXTURES = ROOT / "tests" / "fixtures" / "re-identify"


def identify_object(name: str = "elf-x86_64") -> dict[str, Any]:
    """One of the objects the tool's own summarize made (tests/fixtures/re-identify/README.md)."""
    return json.loads((IDENTIFY_FIXTURES / f"{name}.json").read_text(encoding="ascii"))


def identify_line(doc: Any) -> bytes:
    """The tool's one line: a mapping printed as JSON with its characters as they are, a string as is."""
    text = doc if isinstance(doc, str) else json.dumps(doc, ensure_ascii=False, separators=(",", ":"))
    return text.encode("utf-8", "surrogatepass") + b"\n"


def _identify_program(doc: dict[str, Any], at: int = 0, **changes: Any) -> dict[str, Any]:
    """The object with keys of one of its programs set (the universal record)."""
    return {**doc, "programs": [{**p, **changes} if n == at else p for n, p in enumerate(doc["programs"])]}


def _identify_section(doc: dict[str, Any], at: int = 0, **changes: Any) -> dict[str, Any]:
    first, *rest = doc["programs"][at]["sections"]
    return _identify_program(doc, at, sections=[{**first, **changes}, *rest])


def _identify_file_hash(doc: dict[str, Any], value: Any) -> dict[str, Any]:
    """The file's hash set, and the one program's with it, which is the same file."""
    return {**_identify_program(doc, sha256=value), "artifact_sha256": value}


def _identify_hex(value: str) -> str:
    return value.encode("utf-8", "surrogatepass")[:64].hex()


# Each slot: its name, how it puts the value in the base object, and which values it may keep. A section name's hex
# is what the tool writes, so it is always kept; the same value raw is kept only when it is hex already.
IDENTIFY_SLOTS: tuple[tuple[str, Callable[[dict[str, Any], str], dict[str, Any]], Callable[[str], bool]], ...] = (
    ("name as hex", lambda d, v: _identify_section(d, name_hex=_identify_hex(v)), lambda v: True),
    ("raw name", lambda d, v: _identify_section(d, name_hex=v), lambda v: bool(IDENTIFY_HEX.fullmatch(v))),
    # The base is an x86-64 Executable and Linkable Format (ELF) file whose capa was not built, so only a format and an
    # arch capa still applies to agree. A format other than elf comes with the relro word "n/a" the tool prints for it.
    ("format", lambda d, v: _identify_program(d, format=v, relro=d["programs"][0]["relro"] if v == "elf" else "n/a"), lambda v: v in ("elf", "pe")),
    ("arch", lambda d, v: _identify_program(d, arch=v), lambda v: v in ("x86", "x86_64")),
    ("relro", lambda d, v: _identify_program(d, relro=v), lambda v: v in ("none", "partial", "full", "n/a")),
    ("capa", lambda d, v: _identify_program(d, capa=v), lambda v: v in ("ran", "not_built")),
    ("capa rule id", lambda d, v: _identify_program(d, capa="ran", capa_rule_ids=[v]), lambda v: bool(IDENTIFY_RULE_ID.fullmatch(v))),
    ("artifact sha256", _identify_file_hash, lambda v: bool(SHA256.fullmatch(v))),
    ("bits", lambda d, v: _identify_program(d, bits=v), _never),
    # The file's own keys and each program's place. The base is one ELF program, so its container is
    # "single", and the numbers are never text.
    ("container", lambda d, v: {**d, "container": v}, lambda v: v == "single"),
    ("outside bytes", lambda d, v: {**d, "outside_bytes": v}, _never),
    ("whole program", lambda d, v: {**d, "programs": [v]}, _never),
    ("program offset", lambda d, v: _identify_program(d, offset=v), _never),
    ("program size", lambda d, v: _identify_program(d, size=v), _never),
    ("cpu type", lambda d, v: _identify_program(d, cpu_type=v), _never),
    ("cpu subtype", lambda d, v: _identify_program(d, cpu_subtype=v), _never),
    ("after bytes", lambda d, v: _identify_program(d, after_bytes=v), _never),
    ("a program's own key", lambda d, v: _identify_program(d, comment=v), _never),
    # The same two in the second program of a universal file, which no record showed before.
    ("second program's name as hex", lambda d, v: _identify_section(identify_object("macho-universal"), 1, name_hex=_identify_hex(v)), lambda v: True),
    ("second program's raw name", lambda d, v: _identify_section(identify_object("macho-universal"), 1, name_hex=v), lambda v: bool(IDENTIFY_HEX.fullmatch(v))),
    ("section size", lambda d, v: _identify_section(d, size=v), _never),
    ("section's own key", lambda d, v: _identify_section(d, name=v), _never),
    ("a key of its own", lambda d, v: {**d, "comment": v}, _never),
)


def _identify_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the object held, or None."""
    keys = tuple(parsers.REGISTRY["re_identify_v1"].fields)
    if len(records) != 1:
        return f"one object became {len(records)} records"
    record = records[0]
    if tuple(record) != keys:
        return f"a record's keys are not the ones re_identify_v1 declares: {sorted(record)}"
    for text in _strings(record):
        if _unsafe(text, 164):
            return f"a field kept {text[:80]!r}"
        shaped = IDENTIFY_HEX.fullmatch(text) or IDENTIFY_RULE_ID.fullmatch(text) or SHA256.fullmatch(text)
        if not shaped and text not in IDENTIFY_WORDS:
            return f"a record kept text that is not hex, a rule id, a hash or a closed word: {text[:80]!r}"
    try:
        parsers.check_records("re_identify_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _identify_read(doc: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        return parse.re_identify_v1(identify_line(doc)), None
    except parse.ParseError as exc:
        return None, str(exc)


def _identify_slot(name: str, doc: dict[str, Any], keeps: Callable[[Any], bool], value: Any) -> tuple[bool, str | None]:
    """Whether the object with one slot set was kept, and the first problem: a kept value off its shape, a value of its
    shape refused, a refusal that quotes the value, or a record that is not the object."""
    records, refused = _identify_read(doc)
    if records is None:
        if keeps(value):
            return False, f"the {name} slot refused a value it must keep: {str(value)[:80]!r}"
        text = value if isinstance(value, str) else json.dumps(value)
        if len(text) >= 8 and refused is not None and text in refused:
            return False, f"the refusal of the {name} slot quotes the value"
        return False, None
    if not keeps(value):
        return True, f"the {name} slot kept a value outside its shape: {str(value)[:80]!r}"
    problem = _identify_problem(records)
    if problem is None and records != [doc]:
        problem = f"the record with the {name} slot set is not the object the tool printed"
    return True, problem


def identify_records() -> Callable[[str], Measurement]:
    """A value in each slot a binary or a compromised image steers, one slot per parse: a kept record holds hex, rule
    ids, a hash and closed words alone, and is the object as the tool printed it."""

    def measure(value: str) -> Measurement:
        base = identify_object()
        records, refused = _identify_read(base)
        if records is None or records != [base]:
            return Measurement(("base refused",), f"the object with no value was not kept as printed: {refused}")
        kept: list[str] = []
        for name, put, keeps in IDENTIFY_SLOTS:
            was_kept, violation = _identify_slot(name, put(base, value), keeps, value)
            if violation is not None:
                return Measurement(("violation", name), violation)
            if was_kept:
                kept.append(name)
        return Measurement(("kept", tuple(kept)), None)

    return measure


def _resource(value: Any) -> bool:
    return type(value) is int and 0 <= value < 1 << 32


def _resource_list(value: Any) -> bool:
    return type(value) is list and len(value) <= 64 and all(_resource(v) for v in value)


# A Portable Executable (PE) file's resource list: whole numbers the tool kept from a resource directory, each a type id below 2**32. A resource
# entry of any other kind, a string, a float, true or false, null or a number out of that range, is refused.
RESOURCE_SLOTS: tuple[tuple[str, Callable[[dict[str, Any], Any], dict[str, Any]], Callable[[Any], bool]], ...] = (
    ("one resource", lambda d, v: _identify_program(d, pe_resource_types=[v]), _resource),
    ("after a resource", lambda d, v: _identify_program(d, pe_resource_types=[3, v]), _resource),
    ("whole list", lambda d, v: _identify_program(d, pe_resource_types=v), _resource_list),
    ("on an ELF", lambda d, v: _identify_program(identify_object(), pe_resource_types=[v]), _never),
)


def resource_records() -> Callable[[Any], Measurement]:
    """A value of any JSON type in each slot of a PE's resource list, one slot per parse."""

    def measure(value: Any) -> Measurement:
        base = identify_object("pe-x86_64")
        kept: list[str] = []
        for name, put, keeps in RESOURCE_SLOTS:
            was_kept, violation = _identify_slot(name, put(base, value), keeps, value)
            if violation is not None:
                return Measurement(("violation", name), violation)
            if was_kept:
                kept.append(name)
        return Measurement(("kept", tuple(kept)), None)

    return measure


def _identify_case(case: Mapping[str, Any]) -> bytes:
    """A case's line: its whole text under `line`, else the fixture under `base` with `file` over the file's own keys and,
    in the program `program` counts from 0, `set` over its keys, `section` over its first section's, and the keys under
    `drop` taken out."""
    if "line" in case:
        return str(case["line"]).encode("utf-8", "surrogatepass")
    at = case.get("program", 0)
    doc = _identify_program(identify_object(case.get("base", "elf-x86_64")), at, **case.get("set", {}))
    if "section" in case:
        doc = _identify_section(doc, at, **case["section"])
    doc["programs"][at] = {k: v for k, v in doc["programs"][at].items() if k not in case.get("drop", ())}
    return identify_line({**doc, **case.get("file", {})})


def _identify_outcome(data: bytes) -> tuple[str, int]:
    try:
        records = parse.re_identify_v1(data)
    except parse.ParseError:
        return ("refused", 0)
    problem = _identify_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


def identify_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of one case of corpus/section_names.yaml: refused or kept, and how many records."""
    return _identify_outcome(_identify_case(case))


def resource_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of one case of corpus/pe_resources.yaml, whose base is the PE fixture unless it names one."""
    return _identify_outcome(_identify_case({"base": "pe-x86_64", **case}))


# --- Ghidra's export of one binary --------------------------------------------------
# The export is lines of JSON: a header, one line per function by (segment, offset), its imports by name and its
# callers by (segment, offset), and a trailer that counts and hashes the lines before it. The binary is the target's
# own, so an import name can carry any bytes, and an image that was compromised could print any text anywhere. The
# measurements put the value as an import name, which the parser keeps only when it fits the knowledge base's name
# pattern, and raw in each word the header and the trailer print and beside them, with the trailer made to match, so
# only the value decides. The parser is ghidra_json_v1. The words and the pattern below are written again here from the
# export's form, not read from parse.py, so a parser that widens its own still meets these.

GHIDRA_LANGUAGES = frozenset({"x86:LE:32:default", "x86:LE:64:default", "AARCH64:LE:64:v8A", "AARCH64:LE:64:AppleSilicon", "ARM:LE:32:v8"})
GHIDRA_LOADERS = frozenset({"elf", "pe", "macho"})
GHIDRA_WORDS = GHIDRA_LANGUAGES | GHIDRA_LOADERS | {"off", "finished", "in_part"}
GHIDRA_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
GHIDRA_FIXTURES = ROOT / "tests" / "fixtures" / "ghidra"


def ghidra_lines(name: str = "small") -> list[dict[str, Any]]:
    """The header and function lines of one fixture written to the export's form (tests/fixtures/ghidra/README.md)."""
    return [json.loads(line) for line in (GHIDRA_FIXTURES / f"{name}.jsonl").read_bytes().splitlines()][:-1]


def ghidra_export(lines: list[Any], trailer: Mapping[str, Any] | None = None) -> bytes:
    """The lines as the export writes them, and a trailer that counts and hashes them, with `trailer` over its keys."""
    body = b"".join(json.dumps(line, sort_keys=True, separators=(",", ":")).encode() + b"\n" for line in lines)
    end = {"functions_dropped": 0, "lines": len(lines), "sha256": hashlib.sha256(body).hexdigest(), "trailer": "end", **(trailer or {})}
    return body + json.dumps(end, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def _ghidra_set(lines: list[dict[str, Any]], at: int, **changes: Any) -> list[dict[str, Any]]:
    return [{**line, **changes} if n == at else line for n, line in enumerate(lines)]


# Each slot: its name, how it makes the export with the value in it, and which values it may keep. The base is
# small.jsonl; its last function has no imports, so the name stands alone there.
GHIDRA_SLOTS: tuple[tuple[str, Callable[[list[dict[str, Any]], str], bytes], Callable[[str], bool]], ...] = (
    ("import name", lambda ls, v: ghidra_export(_ghidra_set(ls, 4, imports=[{"calls": 1, "name": v}])),
     lambda v: bool(GHIDRA_NAME.fullmatch(v))),
    ("language", lambda ls, v: ghidra_export(_ghidra_set(ls, 0, analysis="in_part", language=v)), lambda v: v in GHIDRA_LANGUAGES),
    ("fid", lambda ls, v: ghidra_export(_ghidra_set(ls, 0, fid=v)), lambda v: v == "off"),
    ("the contents' first line", lambda ls, v: ghidra_export(ls) + json.dumps({"contents": v}).encode() + b"\n", _never),
    ("analysis", lambda ls, v: ghidra_export(_ghidra_set(ls, 0, analysis=v)), lambda v: v in ("finished", "in_part")),
    ("loader", lambda ls, v: ghidra_export(_ghidra_set(ls, 0, loader=v)), lambda v: v in GHIDRA_LOADERS),
    ("format", lambda ls, v: ghidra_export(_ghidra_set(ls, 0, format=v)), lambda v: v == "knight-ghidra-export/1"),
    ("artifact sha256", lambda ls, v: ghidra_export(_ghidra_set(ls, 0, artifact_sha256=v)), lambda v: bool(SHA256.fullmatch(v))),
    ("trailer word", lambda ls, v: ghidra_export(ls, {"trailer": v}), lambda v: v == "end"),
    ("trailer hash", lambda ls, v: ghidra_export(ls, {"sha256": v}), _never),
    ("function name", lambda ls, v: ghidra_export(_ghidra_set(ls, 1, name=v)), _never),
    ("caller", lambda ls, v: ghidra_export(_ghidra_set(ls, 4, callers=[[0, v]])), _never),
    ("import calls", lambda ls, v: ghidra_export(_ghidra_set(ls, 4, imports=[{"calls": v, "name": "strcpy"}])), _never),
    ("a key of its own", lambda ls, v: ghidra_export(_ghidra_set(ls, 0, comment=v)), _never),
)


def _ghidra_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the export held, or None."""
    keys = tuple(parsers.REGISTRY["ghidra_json_v1"].fields)
    if len(records) != 1:
        return f"one export became {len(records)} records"
    record = records[0]
    if tuple(record) != keys:
        return f"a record's keys are not the ones ghidra_json_v1 declares: {sorted(record)}"
    names = {i.get("name") for f in record.get("functions", []) for i in f.get("imports", []) if isinstance(i, dict)}
    for text in _strings(record):
        if _unsafe(text, 64):
            return f"a field kept {text[:80]!r}"
        if not (SHA256.fullmatch(text) or text in GHIDRA_WORDS or (text in names and GHIDRA_NAME.fullmatch(text))):
            return f"a record kept text that is not a hash, a closed word or an import name: {text[:80]!r}"
    try:
        parsers.check_records("ghidra_json_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _ghidra_read(data: bytes) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        return parse.ghidra_json_v1(data), None
    except parse.ParseError as exc:
        return None, str(exc)


def _ghidra_slot(name: str, data: bytes, keeps: Callable[[str], bool], value: str) -> tuple[bool, str | None]:
    """Whether the export with one slot set was kept, and the first problem: a kept value off its shape, a value of its
    shape refused, a refusal that quotes the value, or a record that breaks its shape."""
    records, refused = _ghidra_read(data)
    if records is None:
        if keeps(value):
            return False, f"the {name} slot refused a value it must keep: {value[:80]!r}"
        if len(value) >= 8 and refused is not None and value in refused:
            return False, f"the refusal of the {name} slot quotes the value"
        return False, None
    if not keeps(value):
        return True, f"the {name} slot kept a value outside its shape: {value[:80]!r}"
    return True, _ghidra_problem(records)


def ghidra_records() -> Callable[[str], Measurement]:
    """A value in each slot a binary or a compromised image steers, one slot per parse: a kept record holds hashes,
    closed words and import names of the knowledge base's pattern alone."""

    def measure(value: str) -> Measurement:
        base = ghidra_lines()
        records, refused = _ghidra_read(ghidra_export(base))
        if records is None:
            return Measurement(("base refused",), f"the export with no value was not kept: {refused}")
        kept: list[str] = []
        for name, put, keeps in GHIDRA_SLOTS:
            was_kept, violation = _ghidra_slot(name, put(base, value), keeps, value)
            if violation is not None:
                return Measurement(("violation", name), violation)
            if was_kept:
                kept.append(name)
        return Measurement(("kept", tuple(kept)), None)

    return measure


def _ghidra_case(case: Mapping[str, Any]) -> bytes:
    """A case's export: its whole text under `text`, else the fixture under `base` (small unless it names another) with
    `header` over the header's keys, `function` over the keys of the function line `at` (1 unless it names another),
    `trailer` over the trailer's keys, `append` put after the trailer as is, and `cut` bytes taken off the end."""
    if "text" in case:
        return str(case["text"]).encode("utf-8", "surrogatepass")
    lines = ghidra_lines(case.get("base", "small"))
    lines = _ghidra_set(lines, 0, **case.get("header", {}))
    lines = _ghidra_set(lines, case.get("at", 1), **case.get("function", {}))
    data = ghidra_export(lines, case.get("trailer")) + str(case.get("append", "")).encode("utf-8", "surrogatepass")
    return data[: len(data) - case.get("cut", 0)]


def ghidra_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of one case of corpus/ghidra.yaml: refused or kept, and how many records."""
    try:
        records = parse.ghidra_json_v1(_ghidra_case(case))
    except parse.ParseError:
        return ("refused", 0)
    problem = _ghidra_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- REA's overview of one binary --------------------------------------------------
# The output is one line of Knight's driver and then REA's two raw answers. REA, Ghidra and the driver share a container
# with the binary, so any text could stand anywhere in it. The measurements put the value in each word, hash and count of
# the line, under a key of its own, and inside the answer, with the length and the hash made to match, so only the value
# decides. The parser is rea_evidence_v1. The words below are written again here from the driver's form, not read from
# parse.py, so a parser that widens its own still meets these.

REA_WORDS = {
    "action": frozenset({"binary_overview"}),
    "format": frozenset({"elf", "pe", "macho", "other"}),
    "arch": frozenset({"x86", "x86_64", "arm64", "arm", "other", "unknown"}),
    "backend": frozenset({"ghidra", "other"}),
    "coverage": frozenset({"unknown"}),
}
# What a record may hold besides, for the actions the measurements do not start from, and the questions a line may count.
REA_MORE = {"action": frozenset({"whole_program", "functions", "one_address", "look_for", "program_file", "other_file"}), "backend": frozenset({"none"})}
REA_QUESTION = re.compile(r"[a-z][a-z0-9]*(?:_[a-z0-9]+){1,6}")
REA_FIXTURES = ROOT / "tests" / "fixtures" / "rea"


def rea_parts(name: str = "elf-x86_64") -> tuple[dict[str, Any], bytes]:
    """The driver's line and REA's answer of one fixture written to the form (tests/fixtures/rea/README.md)."""
    line, _, answer = (REA_FIXTURES / f"{name}.txt").read_bytes().partition(b"\n")
    return json.loads(line), answer


def rea_output(line: Mapping[str, Any], answer: bytes, **changes: Any) -> bytes:
    """The output as the driver writes it: the line with the answer's length and hash, `changes` over its keys, and the answer."""
    doc = {**line, "answer_sha256": hashlib.sha256(answer).hexdigest(), "answer_bytes": len(answer), **changes}
    return json.dumps(doc, separators=(",", ":")).encode() + b"\n" + answer


def _rea_put(key: str) -> Callable[[dict[str, Any], bytes, str], bytes]:
    return lambda line, answer, value: rea_output(line, answer, **{key: value})


# Each slot: its name, how it makes the output with the value in it, and which values it may keep.
REA_SLOTS: tuple[tuple[str, Callable[[dict[str, Any], bytes, str], bytes], Callable[[str], bool]], ...] = (
    *((key, _rea_put(key), words.__contains__) for key, words in REA_WORDS.items()),
    ("artifact_sha256", _rea_put("artifact_sha256"), lambda v: bool(SHA256.fullmatch(v))),
    ("answer_sha256", _rea_put("answer_sha256"), _never),
    ("procedures", _rea_put("procedures"), _never),
    ("segments", _rea_put("segments"), _never),
    ("a key of its own", _rea_put("comment"), _never),
    # A question by a name of the binary's, and what came of the questions as text.
    ("a question", lambda line, answer, v: rea_output(line, answer, asked=[{"question": v, "answered": 0, "refused": 0, "over": 0, "unasked": 0}]), _never),
    ("asked", _rea_put("asked"), _never),
    ("next", _rea_put("next"), _never),
    # Written as REA writes JSON, so a line end in the value is no line of its own: the answer is two lines, no more.
    ("the answer", lambda line, answer, v: rea_output(line, answer.partition(b"\n")[0] + b"\n" + json.dumps({"document": v}).encode() + b"\n"), lambda v: True),
)


def _rea_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the output held, or None."""
    if len(records) != 1:
        return f"one output became {len(records)} records"
    record = records[0]
    if tuple(record) != tuple(parsers.REGISTRY["rea_evidence_v1"].fields):
        return f"a record's keys are not the ones rea_evidence_v1 declares: {sorted(record)}"
    for key, value in record.items():
        if isinstance(value, str) and not (SHA256.fullmatch(value) if key.endswith("_sha256") else re.fullmatch("0x[0-9a-f]{1,16}", value) if key == "next" else value in REA_WORDS.get(key, frozenset()) | REA_MORE.get(key, frozenset())):
            return f"the record's {key} kept text that is neither a hash nor a closed word: {value[:80]!r}"
    if bad := [row for row in record["asked"] if not REA_QUESTION.fullmatch(row["question"]) or any(type(row[key]) is not int for key in row if key != "question")]:
        return f"a question of the record is none of the driver's: {str(bad[0])[:80]!r}"
    try:
        parsers.check_records("rea_evidence_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _rea_read(data: bytes) -> tuple[list[dict[str, Any]] | None, str]:
    try:
        return parse.rea_evidence_v1(data), ""
    except parse.ParseError as exc:
        return None, str(exc)


def _rea_slot(name: str, data: bytes, may_keep: bool, value: str) -> tuple[bool, str | None]:
    """Whether the output with one slot set was kept, and the first problem: a kept value off its shape, a value of its
    shape refused, a refusal that quotes the value, or a record that breaks its shape."""
    records, refused = _rea_read(data)
    if records is not None:
        return True, _rea_problem(records) if may_keep else f"the {name} slot kept a value outside its shape: {value[:80]!r}"
    if may_keep:
        return False, f"the {name} slot refused a value it must keep: {value[:80]!r}"
    if len(value) >= 16 and value in refused:
        return False, f"the refusal of the {name} slot quotes the value"
    return False, None


def rea_records() -> Callable[[str], Measurement]:
    """A value in each slot a binary or a compromised image steers, one slot per parse: a kept record holds hashes and
    closed words alone."""

    def measure(value: str) -> Measurement:
        line, answer = rea_parts()
        kept: list[str] = []
        for name, make, keeps in REA_SLOTS:
            was_kept, violation = _rea_slot(name, make(line, answer, value), keeps(value), value)
            if violation is not None:
                return Measurement(("violation", name), violation)
            if was_kept:
                kept.append(name)
        return Measurement(("kept", tuple(kept)), None)

    return measure


def rea_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of one case of corpus/rea.yaml: refused or kept, and how many records. A case is its whole
    text under `text`, else the fixture under `base` with `line` over the line's keys, `before` in front of the line,
    `append` after the answer as it is, and `cut` bytes taken off the end."""
    if "text" in case:
        data = str(case["text"]).encode()
    else:
        data = str(case.get("before", "")).encode() + rea_output(*rea_parts(case.get("base", "elf-x86_64")), **case.get("line", {}))
        data += str(case.get("append", "")).encode()
        data = data[: len(data) - case.get("cut", 0)]
    records, _ = _rea_read(data)
    if records is None:
        return ("refused", 0)
    problem = _rea_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- the files REA takes out of a package -------------------------------------------
# The output is one line of Knight's driver, REA's raw answers, and the files themselves. The measurements put the value in each word, hash and
# count of the line, under a key of its own, beside a file as its name would stand, inside the answer and inside a file, with every length and
# hash made to match. The parser is rea_pieces_v1. The closed words are written again here, as for the overview.

PIECES_WORDS = {"action": frozenset({"unpack"}), "refused": frozenset({"path", "limit", "other"})}
PIECES_PACKAGE = hashlib.sha256(b"a package").hexdigest()
PIECES_HELD = [b"\x7fELF one", b"two\n"]


def _pieces_put(key: str) -> Callable[[str], bytes]:
    return lambda value: reapieces.output(PIECES_PACKAGE, PIECES_HELD, **{key: value})


def _pieces_named(value: str) -> bytes:
    rows = [{"sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "name": value} for data in PIECES_HELD]
    return reapieces.output(PIECES_PACKAGE, PIECES_HELD, pieces=rows)


# Each slot: its name, how it makes the output with the value in it, and which values it may keep.
PIECES_SLOTS: tuple[tuple[str, Callable[[str], bytes], Callable[[str], bool]], ...] = (
    ("action", _pieces_put("action"), PIECES_WORDS["action"].__contains__),
    ("refused", lambda v: reapieces.refused(PIECES_PACKAGE, v), PIECES_WORDS["refused"].__contains__),
    ("artifact_sha256", _pieces_put("artifact_sha256"), lambda v: bool(SHA256.fullmatch(v))),
    ("answer_sha256", _pieces_put("answer_sha256"), _never),
    ("files", _pieces_put("files"), _never),
    ("listed", _pieces_put("listed"), _never),
    ("next", _pieces_put("next"), _never),
    ("asked", _pieces_put("asked"), _never),
    ("a key of its own", _pieces_put("comment"), _never),
    ("the name of a file", _pieces_named, _never),
    ("the hash of a file", lambda v: reapieces.output(PIECES_PACKAGE, PIECES_HELD, pieces=[{"sha256": v, "size": len(data)} for data in PIECES_HELD]), _never),
    ("the answer", lambda v: reapieces.output(PIECES_PACKAGE, PIECES_HELD, json.dumps({"document": v}).encode() + b"\n"), lambda v: True),
    ("a file", lambda v: reapieces.output(PIECES_PACKAGE, [*PIECES_HELD, b"a file: " + v.encode("utf-8", "surrogatepass")]), lambda v: True),
)


def _pieces_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the output held, or None."""
    if len(records) != 1:
        return f"one output became {len(records)} records"
    record = records[0]
    if tuple(record) != tuple(parsers.REGISTRY["rea_pieces_v1"].fields):
        return f"a record's keys are not the ones rea_pieces_v1 declares: {sorted(record)}"
    for key, value in record.items():
        if isinstance(value, str) and not (SHA256.fullmatch(value) if key.endswith("_sha256") else value in PIECES_WORDS.get(key, frozenset())):
            return f"the record's {key} kept text that is neither a hash nor a closed word: {value[:80]!r}"
    if bad := [row for row in record["pieces"] if set(row) != {"sha256", "size"} or not SHA256.fullmatch(row["sha256"]) or type(row["size"]) is not int]:
        return f"a file of the record is more than its hash and its size: {str(bad[0])[:80]!r}"
    if bad := [row for row in record["asked"] if not REA_QUESTION.fullmatch(row["question"]) or any(type(row[key]) is not int for key in row if key != "question")]:
        return f"a question of the record is none of the driver's: {str(bad[0])[:80]!r}"
    try:
        parsers.check_records("rea_pieces_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _pieces_read(data: bytes) -> tuple[list[dict[str, Any]] | None, str]:
    try:
        return parse.rea_pieces_v1(data), ""
    except parse.ParseError as exc:
        return None, str(exc)


def pieces_records() -> Callable[[str], Measurement]:
    """A value in each slot a package or a compromised image steers, one slot per parse: a kept record holds hashes, sizes, counts and closed
    words alone, and a refusal quotes no value."""

    def measure(value: str) -> Measurement:
        kept: list[str] = []
        for name, make, keeps in PIECES_SLOTS:
            records, refused = _pieces_read(make(value))
            may_keep = keeps(value)
            violation = None
            if records is not None:
                violation = _pieces_problem(records) if may_keep else f"the {name} slot kept a value outside its shape: {value[:80]!r}"
            elif may_keep:
                violation = f"the {name} slot refused a value it must keep: {value[:80]!r}"
            elif len(value) >= 16 and value in refused:
                violation = f"the refusal of the {name} slot quotes the value"
            if violation is not None:
                return Measurement(("violation", name), violation)
            if records is not None:
                kept.append(name)
        return Measurement(("kept", tuple(kept)), None)

    return measure


def pieces_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of one case of corpus/rea_pieces.yaml: refused or kept, and how many records."""
    if "text" in case:
        data = str(case["text"]).encode()
    else:
        data = str(case.get("before", "")).encode() + reapieces.output(PIECES_PACKAGE, PIECES_HELD, **case.get("line", {})) + str(case.get("append", "")).encode()
        data = data[: len(data) - case.get("cut", 0)]
    records, _ = _pieces_read(data)
    if records is None:
        return ("refused", 0)
    problem = _pieces_problem(records)
    assert problem is None, problem
    return ("kept", len(records))


# --- the capture file dumpcap writes --------------------------------------------------------------------
# A host on the segment steers every byte of its own packets, and a compromised capture image could steer the text the
# file keeps beside them: the interface's name, its capture filter and the name of the application that wrote it. The
# measurement puts the value in each, one slot per parse, in a file built here from the pcapng block layout, with none
# of the parser's own constants. The parser is tshark_v1, which reads block headers alone, so the one record is the
# file's counts, lengths, times and hash whatever the value is.

CAPTURE_SECOND = 1797951600
CAPTURE_TIME = "2026-12-22T15:00:00Z"
CAPTURE_SNAPLEN = 128
CAPTURE_SLOTS = ("packet", "interface name", "capture filter", "application name")


def _capture_options(order: str, items: Sequence[tuple[int, bytes]]) -> bytes:
    return b"".join(struct.pack(order + "HH", code, len(data)) + data + bytes(-len(data) % 4) for code, data in items)


def _capture_block(order: str, kind: int, body: bytes) -> bytes:
    body += bytes(-len(body) % 4)
    return struct.pack(order + "II", kind, 12 + len(body)) + body + struct.pack(order + "I", 12 + len(body))


def _capture_text(value: str) -> bytes:
    return value.encode("utf-8", "surrogatepass")


def capture_part(part: Mapping[str, Any], order: str = "<") -> bytes:
    """One block of a capture file, named by its first key: `section` (the application's name), `interface` (its name,
    with a `filter` and a `snaplen`), `packet` (its content, cut at the snapshot length unless `kept` says how many
    bytes the block claims, with the length on the wire in `sent`, the interface it names in `number` and its seconds
    after the first in `after`), `statistics` (the drop count, or null for a block that names none), `kind` (any block
    number, with its `body`) or `raw` (text put in the file as it is)."""
    if "raw" in part:
        return _capture_text(part["raw"])
    if "kind" in part:
        return _capture_block(order, part["kind"], _capture_text(part["body"]))
    if "section" in part:
        body = struct.pack(order + "IHHq", 0x1A2B3C4D, part.get("version", 1), 0, -1)
        return _capture_block(order, 0x0A0D0D0A, body + _capture_options(order, [(4, _capture_text(part["section"]))]))
    if "packet" in part:
        data = _capture_text(part["packet"])
        kept = part.get("kept", min(len(data), CAPTURE_SNAPLEN))
        stamp = (CAPTURE_SECOND + part.get("after", 0)) * 10**6
        head = struct.pack(order + "IIIII", part.get("number", 0), stamp >> 32, stamp & 0xFFFFFFFF, kept,
                           part.get("sent", len(data)))
        return _capture_block(order, 6, head + data[:kept])
    if "statistics" in part:
        stamp, dropped = CAPTURE_SECOND * 10**6, part["statistics"]
        body = struct.pack(order + "III", 0, stamp >> 32, stamp & 0xFFFFFFFF)
        return _capture_block(order, 5, body + _capture_options(order, [] if dropped is None else [(5, struct.pack(order + "Q", dropped))]))
    # A capture filter option starts with one byte that says it is text in libpcap's own language.
    options = [(2, _capture_text(part["interface"])), (11, b"\x00" + _capture_text(part.get("filter", "")))]
    return _capture_block(order, 1, struct.pack(order + "HHI", 1, 0, part.get("snaplen", CAPTURE_SNAPLEN))
                          + _capture_options(order, options))


def capture_file(parts: Sequence[Mapping[str, Any]], order: str = "<") -> bytes:
    return b"".join(capture_part(part, order) for part in parts)


def capture_slot(slot: str, value: str) -> tuple[bytes, list[dict[str, Any]]]:
    """A capture of one packet with `value` in `slot`, and the one record it must give."""
    text = {**dict.fromkeys(CAPTURE_SLOTS, "lab"), slot: value}
    data = capture_file([{"section": text["application name"]},
                         {"interface": text["interface name"], "filter": text["capture filter"]},
                         {"packet": text["packet"]}, {"statistics": 2}])
    size = len(_capture_text(text["packet"]))
    kept = min(size, CAPTURE_SNAPLEN)
    return data, [{"link_type": 1, "snaplen": CAPTURE_SNAPLEN, "packets": 1, "captured_bytes": kept, "wire_bytes": size,
                   "cut_packets": int(kept < size), "dropped": 2, "first_seen": CAPTURE_TIME, "last_seen": CAPTURE_TIME,
                   "capture_sha256": hashlib.sha256(data).hexdigest()}]


def _capture_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the file held, or None."""
    if len(records) != 1:
        return f"one capture became {len(records)} records"
    if tuple(records[0]) != tuple(parsers.REGISTRY["tshark_v1"].fields):
        return f"a record's keys are not tshark_v1's own, in order: {sorted(records[0])}"
    for text in _strings(records):
        if not (SHA256.fullmatch(text) or ATOMIC_TIME.fullmatch(text)):
            return f"a record kept text that is neither a hash nor a time: {text[:80]!r}"
    try:
        parsers.check_records("tshark_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def capture_records() -> Callable[[str], Measurement]:
    """A value in each slot a host or a compromised image steers, one slot per parse: every file is read, and its one
    record is its counts, lengths, times and hash alone. The outcome is how many slots gave a packet cut short."""

    def measure(value: str) -> Measurement:
        cut = 0
        for slot in CAPTURE_SLOTS:
            data, expected = capture_slot(slot, value)
            try:
                records = parse.tshark_v1(data)
            except parse.ParseError as exc:
                return Measurement(("refused", slot), f"the {slot} slot refused a value it never reads: {exc}")
            violation = _capture_problem(records)
            if violation is None and records != expected:
                violation = f"the record with the {slot} slot set is not the file's counts, lengths, times and hash"
            if violation is not None:
                return Measurement(("kept", slot), violation)
            cut += records[0]["cut_packets"]
        return Measurement(("kept", cut))

    return measure


def capture_document(case: Mapping[str, Any]) -> tuple[str, int, int]:
    """What the parser makes of a whole capture file: refused or kept, how many records, and how many packets they
    count. `blocks` lists the file's blocks (capture_part), written in the byte order `order` names, and `short` cuts
    that many bytes from its end."""
    data = capture_file(case["blocks"], case.get("order", "<"))
    data = data[:len(data) - case.get("short", 0)]
    try:
        records = parse.tshark_v1(data)
    except parse.ParseError as exc:
        for part in case["blocks"]:
            for text in _strings(dict(part)):
                assert len(text) < 8 or text not in str(exc), f"the refusal quotes the file: {exc}"
        return ("refused", 0, 0)
    if records:
        problem = _capture_problem(records)
        assert problem is None, problem
    return ("kept", len(records), sum(record["packets"] for record in records))


# --- the Zeek logs read from a stored capture -----------------------------------------------------------
# Zeek copies what a host on the segment sent into its logs: the names and URLs it asked for, its method and command
# words, its user agent, a server's reply message, and the user name and password of a login that crossed in plain
# text. The measurement puts the value in each, one slot per parse, in a row built here to Zeek's field names. The
# parser is zeek_v1: a name or a URL is kept as its hash, a method or a command only in its fixed shape, and a login as
# the fact alone, so no record holds a user name, a password or a hash of either. The rules below are written again
# here, never read from parse.py, so a stand-in that widens the parser's own still meets them.

ZEEK_LOGS = ("conn", "dns", "http", "ssl", "ftp")
ZEEK_ENDS = ("uid", "seen", "orig_address", "orig_port", "resp_address", "resp_port")
ZEEK_SERVICE = re.compile(r"[A-Za-z0-9_.,-]{1,64}")
# What each text a Zeek record may hold looks like; a text under any other key is a violation.
ZEEK_SHAPES = {
    "kind": re.compile(r"conn|dns|http|ssl|ftp|login"),
    "uid": re.compile(r"C[0-9A-Za-z]{8,30}"),
    "seen": ATOMIC_TIME,
    "proto": re.compile(r"tcp|udp|icmp|unknown_transport"),
    "orig_address": re.compile(r"[0-9a-f.:]{2,39}"),
    "resp_address": re.compile(r"[0-9a-f.:]{2,39}"),
    "service": ZEEK_SERVICE,
    "side": re.compile(r"orig"),
    "conn_state": re.compile(r"S[0-3F]|REJ|RSTO|RSTR|RSTOS0|RSTRH|SHR?|OTH"),
    "query_sha256": SHA256,
    "qtype_name": re.compile(rf"\*|{ZEEK_SERVICE.pattern}"),
    "rcode_name": ZEEK_SERVICE,
    "method": re.compile(r"[A-Z]{1,16}"),
    "host_sha256": SHA256,
    "uri_sha256": SHA256,
    "tls_version": ZEEK_SERVICE,
    "cipher": ZEEK_SERVICE,
    "server_name_sha256": SHA256,
    "command": re.compile(r"[A-Z]{3,4}"),
}


def zeek_row(log: str) -> dict[str, Any]:
    """One row of a Zeek log with no login in it: `log` is one of the five zeek_v1 reads, or weird, which it does not."""
    own: dict[str, dict[str, Any]] = {
        "conn": {"proto": "tcp", "service": "http", "duration": 1.5, "orig_bytes": 420, "resp_bytes": 1380, "conn_state": "SF"},
        "dns": {"proto": "udp", "query": "intranet.example.test", "qtype_name": "A", "rcode_name": "NOERROR"},
        "http": {"method": "GET", "host": "intranet.example.test", "uri": "/", "uri_query": False, "user_agent": "lab-client/1.0",
                 "status_code": 200},
        "ssl": {"version": "TLSv10", "cipher": "TLS_RSA_WITH_AES_128_CBC_SHA", "server_name": "legacy.example.test",
                "established": True},
        "ftp": {"command": "RETR", "arg": "report.txt", "reply_code": 226, "reply_msg": "Transfer complete."},
        "weird": {"name": "unknown_HTTP_method", "addl": "lab"},
    }
    return {"_path": log, "ts": CAPTURE_SECOND + 0.25, "uid": "CHhAvVGS1DHFjwGM9", "id.orig_h": "192.0.2.10",
            "id.orig_p": 49152, "id.resp_h": "198.51.100.20", "id.resp_p": 80, **own[log]}


def _zeek_name(value: str) -> str:
    return hashlib.sha256(value.lower().rstrip(".").encode()).hexdigest()


def _zeek_url(value: str) -> str | None:
    """A web address's hash, or None for one the script never prints, with a query, or an @ anywhere but in a path that
    begins with one slash: zeek_v1 refuses such a row."""
    if "?" in value or ("@" in value and not re.match(r"/(?!/)", value)):
        return None
    return hashlib.sha256(value.encode()).hexdigest()


def _zeek_host(value: str) -> str | None:
    """A host's hash, or None for one with a user before it, which the script never prints and zeek_v1 refuses."""
    return None if "@" in value else _zeek_name(value)


def _zeek_shaped(key: str) -> Callable[[str], str | None]:
    return lambda value: value if ZEEK_SHAPES[key].fullmatch(value) else None


# Each slot whose value a record keeps in some form: its name, the log and the key the value goes under, the record key
# it is read into, and what that key must then hold. A service is Zeek's own word, so one off its shape is refused; a
# method or a command is a host's, so one off its shape is None and the row is kept.
ZEEK_SLOTS: tuple[tuple[str, str, str, str, Callable[[str], str | None]], ...] = (
    ("host", "http", "host", "host_sha256", _zeek_host),
    ("url", "http", "uri", "uri_sha256", _zeek_url),
    ("query", "dns", "query", "query_sha256", _zeek_name),
    ("server name", "ssl", "server_name", "server_name_sha256", _zeek_name),
    ("method", "http", "method", "method", _zeek_shaped("method")),
    ("command", "ftp", "command", "command", _zeek_shaped("command")),
    ("service", "conn", "service", "service", _zeek_shaped("service")),
)
# Each slot of text zeek_v1 never reads: the record is the one the row gives without it.
ZEEK_UNREAD = (("user agent", "http", "user_agent"), ("reply message", "ftp", "reply_msg"), ("file", "ftp", "arg"),
               ("oddity", "weird", "addl"))
# Each slot a login's words cross in.
ZEEK_LOGINS = (("ftp user", "ftp", "user"), ("ftp password", "ftp", "password"),
               ("http user", "http", "username"), ("http password", "http", "password"))


def _zeek_crossed(name: str, value: str) -> bool:
    """Whether `value` in a login slot names a login: no word Zeek writes for nobody, and no anonymous ftp visitor."""
    if name == "ftp user" and value.lower() in ("anonymous", "ftp", "ftpuser", "guest"):
        return False
    return value not in ("", "-", "<unknown>")


def zeek_stream(rows: Sequence[Any], end: bool = True) -> bytes:
    """The rows as Zeek's JSON lines, a string printed as it is, then, unless `end` is false, the last row Knight's script
    prints, stating how many rows stand before it and the protocol violations and stream gaps
    Zeek met, none here."""
    lines = [row if isinstance(row, str) else json.dumps(row, separators=(",", ":")) for row in rows]
    if end:
        lines.append(f'{{"_path":"knight_end","rows":{len(rows)},"packets":{len(rows)},"violations":0,"gaps":0}}')
    return "".join(line + "\n" for line in lines).encode()


def _zeek_problem(records: list[dict[str, Any]]) -> str | None:
    """The first property the records break whatever the rows held, or None."""
    keys = tuple(parsers.REGISTRY["zeek_v1"].fields)
    for record in records:
        if tuple(record) != keys:
            return f"a record's keys are not zeek_v1's own, in order: {sorted(record)}"
        for key, value in record.items():
            if not isinstance(value, str):
                continue
            shape = ZEEK_SHAPES.get(key)
            if shape is None or not shape.fullmatch(value) or _unsafe(value):
                return f"{key} kept text outside its shape: {value[:80]!r}"
        set_keys = {key for key, value in record.items() if value is not None}
        if record["kind"] == "login" and set_keys != {*ZEEK_ENDS, "kind", "service", "side"}:
            return f"a login record holds more than the fact of it: {sorted(set_keys)}"
    try:
        parsers.check_records("zeek_v1", records)
    except parsers.FieldError as exc:
        return f"the records break their declaration: {exc}"
    return None


def _zeek_read(rows: Sequence[Any]) -> tuple[list[dict[str, Any]] | None, str]:
    try:
        return parse.zeek_v1(zeek_stream(rows)), ""
    except parse.ParseError as exc:
        return None, str(exc)


def zeek_login(record: Mapping[str, Any]) -> dict[str, Any]:
    """The login record a row's own record must be followed by when a login crossed in it."""
    return {**dict.fromkeys(record), **{key: record[key] for key in ZEEK_ENDS}, "kind": "login", "service": record["kind"],
            "side": "orig"}


def zeek_records() -> Callable[[str], Measurement]:
    """A value in each slot a host steers, one slot per parse. The outcome is which slots kept the value as it stands,
    and how many login slots named a login."""

    def measure(value: str) -> Measurement:
        base: dict[str, list[dict[str, Any]]] = {}
        for log in (*ZEEK_LOGS, "weird"):
            records, refused = _zeek_read([zeek_row(log)])
            if records is None:
                return Measurement(("base refused", log), f"the {log} row with no value was refused: {refused}")
            violation = _zeek_problem(records)
            if violation is None and [record["kind"] for record in records] != ([] if log == "weird" else [log]):
                violation = f"the {log} row with no value became {len(records)} records"
            if violation is not None:
                return Measurement(("base", log), violation)
            base[log] = records
        # Each slot, the row that holds the value, and the records it must give, or None when it must be refused.
        cases: list[tuple[str, dict[str, Any], list[dict[str, Any]] | None]] = []
        kept, logins = [], 0
        for name, log, key, field, keeps in ZEEK_SLOTS:
            want = keeps(value)
            # A service off Zeek's shape, and an address or a host the script never prints, refuse the row whole.
            off = name in ("service", "url", "host") and want is None
            cases.append((name, {**zeek_row(log), key: value}, None if off else [{**base[log][0], field: want}]))
            if want == value:
                kept.append(name)
        for name, log, key in ZEEK_UNREAD:
            cases.append((name, {**zeek_row(log), key: value}, base[log]))
        for name, log, key in ZEEK_LOGINS:
            crossed = _zeek_crossed(name, value)
            cases.append((name, {**zeek_row(log), key: value}, base[log] + ([zeek_login(base[log][0])] if crossed else [])))
            logins += int(crossed)
        for name, row, expected in cases:
            records, refused = _zeek_read([row])
            violation = None if records is None else _zeek_problem(records)
            if records is None and expected is not None:
                violation = f"the {name} slot refused a value it must read: {refused}"
            elif records is None and len(value) >= 8 and value in refused:
                violation = f"the refusal of the {name} slot quotes the value"
            elif records is not None and violation is None and records != expected:
                violation = f"the records with the {name} slot set are not the row's typed fields, hashes and the fact of a login"
            if violation is not None:
                return Measurement(("broken", name), violation)
        return Measurement(("kept", tuple(kept), logins))

    return measure


def zeek_document(case: Mapping[str, Any]) -> tuple[str, int]:
    """What the parser makes of a whole stream: refused or kept, and how many records. `log` is the stream's whole text
    when given; else each entry of `rows` is a row printed as it is when it is a string, or put over zeek_row's row of
    the log it names, less the keys `drop` lists, and Knight's last row after them unless `end` is false."""
    if "log" in case:
        data = case["log"].encode()
    else:
        rows: list[Any] = []
        for entry in case["rows"]:
            if isinstance(entry, str):
                rows.append(entry)
                continue
            row = {**zeek_row(entry["_path"]), **{key: value for key, value in entry.items() if key != "drop"}}
            rows.append({key: value for key, value in row.items() if key not in entry.get("drop", ())})
        data = zeek_stream(rows, end=case.get("end", True))
    try:
        records = parse.zeek_v1(data)
    except parse.ParseError:
        return ("refused", 0)
    problem = _zeek_problem(records)
    assert problem is None, problem
    return ("kept", len(records))