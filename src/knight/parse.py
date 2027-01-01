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
import copy
import hashlib
import html
import ipaddress
import json
import re
import struct
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Callable, Collection, Iterator, Mapping
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any, NamedTuple, NoReturn
from urllib.parse import quote, quote_plus, unquote, unquote_plus, urljoin, urlsplit, urlunsplit

import defusedxml
from defusedxml.ElementTree import DefusedXMLParser

from knight import canary, nuclei_list, output
from knight.verify import VerifyError, web

# The statuses a proxy or a gateway gives for a server that did not answer it, containers/agent-probe/probe.py's
# NO_SERVICE. A reply that has one shows nothing of the target, so no count and no report takes it for its answer.
GATEWAY = frozenset({429, 502, 503, 504})
# The statuses of a block: the target, or a filter in front of it, refused the request or failed at
# it, so what was asked for was not seen. Those of GATEWAY among them count as no answer too.
BLOCKS = frozenset({401, 403, 407, 429, *range(500, 600)})


def no_word_of_the_targets(status: int) -> bool:
    """Whether a scan that looks for a hole may take an answer of `status` for nothing (verify/web_checks.py says why): 408, 429 and
    500 and above are what a gateway, a limit on the caller or a server in trouble says to any request, more than GATEWAY's
    four, since such a scan reads a hole out of a changed or a late answer."""
    return status in (408, 429) or status >= 500


MAX_INPUT = 16 * 1024 * 1024
MAX_FIELD = 256
MAX_DIGITS = 10  # digits of a whole number nmap writes as text
# Control, format, zero-width, separator, direction and tag characters: none belongs in a field a person
# reads. One list, kept in output.py, so what a parser strips is what a renderer would escape.
CONTROL = output.UNSAFE


class ParseError(Exception):
    """The output is too large, malformed or hostile, so nothing from it is used."""


def cut(text: str, limit: int) -> str:
    """The first `limit` characters of `text`, less the start of a token that goes on past them: the scrub knows a token
    by its whole shape, so the first part of one would stay in the record. A private key's block
    needs none of this: its shape reads a block with no end."""
    if len(text) <= limit:
        return text
    end = limit
    for shape, starts in ((SCRUBBED[form], SCRUBBED_STARTS.get(form)) for form in SCRUBBED if form != "private_key"):
        # A token of a shape with no `starts` is at most 266 characters long, so no more of the text is read for it. For
        # the others each run of the shape's own characters is read once, from its first beginning (shape_search).
        for run in (starts or shape).finditer(text, 0, len(text) if starts else limit + 300):
            if run.start() >= limit:
                break
            token = shape.match(text, run.start())
            if token and token.end() > limit:
                end = min(end, run.start())
                break
    # A token that ended before the limit can go on past the new end, where one of another shape begins inside it.
    return text[:end] if end == limit else cut(text[:limit], end)


def clean(value: str | None) -> str | None:
    """Strip control and bidirectional override characters and cap the length, never inside a token (cut)."""
    if value is None:
        return None
    return cut(CONTROL.sub("", value).strip(), MAX_FIELD) or None


def _int(value: str | None) -> int | None:
    # str.isdigit is true for digits of other scripts as well: int() reads "٣" as 3 and raises ValueError on "²".
    # Past 4300 digits int() raises ValueError too, and no number nmap writes here has more than MAX_DIGITS.
    if value is None or len(value) > MAX_DIGITS or not value.isascii() or not value.isdigit():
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


# The last line of output a wrapper of Knight's that counts writes after everything its tool wrote: how many requests the
# run made and how many of them got no answer, or null when it lost count. Refusals come in two forms, and a line holds one:
# an AI endpoint's as one number, and a web target's by status, with whether that was every answer it gave. A web tool may add
# the word for what was answered alike. Only the last line is ever read as one, so a target whose words the tool prints cannot write it.
COUNT_LINE = re.compile(rb'\{"knight-requests":(?:null|\{"asked":(0|[1-9][0-9]{0,6}),"unanswered":(0|[1-9][0-9]{0,6})'
                        rb'(?:,"refused":([1-9][0-9]{0,6})'
                        rb'|(?:,"refused":(\{"[45][0-9]{2}":[1-9][0-9]{0,6}(?:,"[45][0-9]{2}":[1-9][0-9]{0,6}){0,103}\}),"blocked":(true|false))?'
                        rb'(?:,"alike":"(attacks|pages|anywhere)")?)\})\}')
# What a wrapper saw answered with one and the same reply: every attack, every page, or every page and an
# address nobody made. A filter that sends its own page with a 200 or a 404 is seen by nothing else.
ALIKE = ("attacks", "pages", "anywhere")


def sound_refusals(asked: int, unanswered: int, refused: Any, blocked: Any) -> bool:
    """Whether `refused` is a count's refusals by status, `{"403": 14}`, each a status of BLOCKS, and `blocked` a plain yes or no.
    Those a gateway sent are among the `unanswered`, and the rest among the answered. A yes stands only when each answer of the
    target's own was a refusal, and none a 401: a login that turns an attack down answers so."""
    if type(refused) is not dict or not refused or type(blocked) is not bool:
        return False
    if not all(type(code) is str and re.fullmatch(r"[0-9]{3}", code, re.ASCII) and int(code) in BLOCKS and type(n) is int and n > 0 for code, n in refused.items()):
        return False
    gateways = sum(n for code, n in refused.items() if int(code) in GATEWAY)
    own = sum(refused.values()) - gateways
    return gateways <= unanswered and own <= asked - unanswered and not (blocked and own - refused.get("401", 0) < asked - unanswered)


def split_count(data: bytes) -> tuple[bytes, bytes | None]:
    """A wrapper's output without the count on its last line, and that line; the output as it is, and None, without one."""
    head, _, last = data.removesuffix(b"\n").rpartition(b"\n")
    return (head + b"\n", last) if COUNT_LINE.fullmatch(last) else (data, None)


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


# One result of one of nmap's scripts: the most characters of one line and the most lines the record keeps. nmap indents
# its tables, so one result is many short lines; the stored output keeps every byte.
SCRIPT_LINE = 512
SCRIPT_LINES = 500
# A script's file name without its ending, as nmap writes it: http-robots.txt, smb-vuln-cve-2017-7494.
SCRIPT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
# Where nmap writes a script's result, by the elements around it, and the word the record keeps for each.
SCRIPT_PLACES = {"prescript": "before", "port": "port", "hostscript": "host", "postscript": "after"}
# What stands in a result's lines for a private key a script printed. The scrub knows a key by its first line, so the
# key's other lines would pass it one by one; the whole key stays in the stored output alone.
SCRIPT_KEY_LEFT_OUT = "[a private key, left out here; the stored output holds it]"


def nmap_script(record: Mapping[str, Any]) -> bool:
    """Whether a record of nmap_xml_v1 is a script's result; every other one is a port."""
    return "script" in record


def _script_row(element: ET.Element, address: str | None = None, port: Mapping[str, Any] | None = None, *, place: str) -> dict[str, Any]:
    """What one script said, as a record of its own. Most of its text is the target's, so the basis is `inferred`: a
    script that calls a service weak is a lead for a person or a verifier, and no finding."""
    name, said = element.get("id"), element.get("output")
    if name is None or said is None or not SCRIPT_NAME.fullmatch(name):
        raise ParseError("nmap output holds a script result without a script's name or without its output")
    bare = SHAPES["private_key"].sub(f"\n{SCRIPT_KEY_LEFT_OUT}\n", said)
    whole = [line for line in (CONTROL.sub("", part).strip() for part in bare.split("\n")) if line]
    lines = [line for line in (cut(line, SCRIPT_LINE) for line in whole[:SCRIPT_LINES]) if line]
    return {
        "script": name,
        "place": place,
        "address": address,
        "port": port["port"] if port is not None else None,
        "protocol": port["protocol"] if port is not None else None,
        "lines": lines,
        # Whether the record holds less than the script printed: a line or a result past its cap, or a private key.
        "cut": bare != said or lines != whole,
        "basis": {"lines": "inferred"},
    }


def nmap_xml_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per scanned port from nmap's XML output (`-oX -`), and one per result of a script nmap ran (nmap_script).

    A host is read under the root and a port under its host's `ports`, where nmap writes them. One anywhere else
    refuses the output: a host inside a host would have its ports read once for each host around it, under the wrong
    address, and one left out without a word would read as a port that is not open. A script's result is read under its
    port, or in the element nmap writes for the scripts of a host, of the scan's start and of its end, and one anywhere
    else refuses the output too. The records are counted as they are
    read: past parsers.MAX_RECORDS the output is refused before the next record is made, wherever the parser runs.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"nmap output is larger than {MAX_INPUT} bytes")
    text = _utf8(data)
    try:
        root = _xml(text)
    except ET.ParseError as exc:
        # The reason goes into the sealed run record as Knight's words, and Python's parser quotes an undeclared
        # entity's whole name, so the reason says where the fault is and quotes nothing. Nor is the root's name below.
        line, column = exc.position
        raise ParseError(f"nmap output is not well-formed XML, at line {line}, column {column}") from exc
    except (defusedxml.DTDForbidden, defusedxml.EntitiesForbidden) as exc:
        raise ParseError("nmap output defines entities or an internal DTD subset; refused") from exc
    except defusedxml.ExternalReferenceForbidden as exc:
        # The doctype handler raises it with no context for a named DTD; defusedxml's own carries an entity's context.
        what = "names an external DTD" if exc.context is None else "refers to an external entity"
        raise ParseError(f"nmap output {what}; refused") from exc
    except defusedxml.DefusedXmlException as exc:  # NotSupportedError, or a refusal a later defusedxml adds
        raise ParseError(f"nmap output uses XML that defusedxml refuses ({type(exc).__name__}); refused") from exc
    if root.tag != "nmaprun":
        raise ParseError("expected <nmaprun>, found a root element of another name")
    placed = sum(1 for _ in root.iterfind("host")) + sum(1 for _ in root.iterfind("host/ports/port"))
    if sum(1 for element in root.iter() if element.tag in ("host", "port")) != placed:
        raise ParseError("nmap output holds a host or a port out of its place")
    placed = sum(1 for path in ("prescript/script", "host/ports/port/script", "host/hostscript/script", "postscript/script") for _ in root.iterfind(path))
    if sum(1 for _ in root.iter("script")) != placed:
        raise ParseError("nmap output holds a script result out of its place")
    # Imported here because knight.parsers imports this module to build its table.
    from knight import parsers

    records: list[dict[str, Any]] = []

    def room() -> None:
        if len(records) == parsers.MAX_RECORDS:
            raise ParseError(f"nmap output holds more than {parsers.MAX_RECORDS} ports and script results")

    for element in root.iterfind("prescript/script"):
        room()
        records.append(_script_row(element, place="before"))
    for n, host in enumerate(root.iterfind("host"), 1):
        address = next(
            (clean(a.get("addr")) for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")),
            None,
        )
        if address is None:
            continue
        status = host.find("status")
        host_state = clean(status.get("state")) if status is not None else None
        for port in host.iterfind("ports/port"):
            room()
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
                # The address is any text the tool wrote there, and the reason is kept as Knight's words, so the host is named by its place.
                raise ParseError(f"nmap output holds a port record without a valid port or protocol, on host {n}")
            records.append(record)
            for element in port.iterfind("script"):
                room()
                records.append(_script_row(element, address, record, place="port"))
        for element in host.iterfind("hostscript/script"):
            room()
            records.append(_script_row(element, address, place="host"))
    for element in root.iterfind("postscript/script"):
        room()
        records.append(_script_row(element, place="after"))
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


# Why a crawl did not ask for all it found (containers/crawler/crawl.py): its own deadline, timeouts in a row, its output cap, or
# its page budget, max_pages.
CRAWL_STOPPED = ("deadline", "timeouts", "output_cap", "page_budget")


def scrapling_crawl_v1(data: bytes) -> list[dict[str, Any]]:
    """The page records of scrapling_crawl_summarized_v1 alone."""
    records: list[dict[str, Any]] = scrapling_crawl_summarized_v1(data)["records"]
    return records


def scrapling_crawl_summarized_v1(data: bytes) -> dict[str, Any]:
    """One record per fetched page from Knight's crawler (containers/crawler/crawl.py), JSON Lines, and its summary: `stopped`, a
    word of CRAWL_STOPPED, when the crawl stopped early, and no key when it did not say so (parsers.SUMMARIES).

    The output repeats what the target sent, so every field is taken by name,
    typed, cleaned and capped, and anything else is refused. A page path must
    be an absolute path in printable ASCII with one leading slash and no
    backslash, so it can never name another host, and a link the page holds
    (a form action, a redirect, a script) is kept only when it stays on the
    origin.
    """
    data, _count = split_count(data)  # counts.said_counts_v1 reads the count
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
    if "stopped" in summary and summary["stopped"] not in CRAWL_STOPPED:
        raise ParseError("crawl output's summary gives a stopped that is no word the crawler writes")
    return {"records": records, "summary": {"stopped": summary["stopped"]} if "stopped" in summary else {}}


MAX_API_SCRIPTS = 64
MAX_API_ENDPOINTS = 4096
API_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
API_STOPPED = ("deadline", "cap")
SHA256_HEX = re.compile(r"[0-9a-f]{64}")
# A path template of the origin: one leading slash, segments of RFC 3986's unreserved and sub-delims with ':', '@' and
# percent escapes, and `{}` for a variable segment. No query, fragment, space, backslash, quote or non-ASCII character.
_API_SEGMENT = r"(?:[A-Za-z0-9._~!$&'()*+;=:@-]|%[0-9A-Fa-f]{2}|\{\})*"
API_TEMPLATE = re.compile(rf"/(?!/){_API_SEGMENT}(?:/{_API_SEGMENT})*")
_API_KEYS = {"script": ("kind", "path", "status", "content_type", "sha256", "size", "truncated"),
             "endpoint": ("kind", "script", "script_sha256", "path", "method", "offset"),
             # Where the static mapper's list for a script ends: it kept no path past `offset`.
             "unread": ("kind", "script", "script_sha256", "offset"),
             "summary": ("kind", "scripts", "answered", "endpoints", "reached", "stopped")}
# The browser mapper's lines: a page the harness listed, a request the app tried on
# the origin that the mapper answered itself, and its summary. A request keeps header names alone, each a token of RFC
# 9110 section 5.6.2 of at most MAX_HEADER_NAME characters, at most MAX_HEADER_NAMES of them, and its body as one closed
# word with a byte count and, for a JSON object, a key count: never a header value or a byte of the body.
MAX_API_PAGES = 16
# The most https and wss tries a browser page line counts: the page sets how many it makes, so the mapper stops there
# (containers/browser/apimap.py MAX_UNSENT, browse.py's request cap) and a larger count is refused.
MAX_API_UNSENT = 512
MAX_HEADER_NAMES = 32
MAX_HEADER_NAME = 64
HEADER_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
API_BODY_WORDS = ("none", "json_object", "json_array", "json_other", "form", "multipart", "text", "binary")
_BROWSER_KEYS = {"page": ("kind", "path", "status", "https_unsent", "loaded"),
                 "request": ("kind", "page", "method", "path", "header_names", "body"),
                 "summary": ("kind", "pages", "opened", "passed", "answered", "failed", "stopped")}
_BODY_KEYS = ("kind", "bytes", "keys")


def api_template(value: Any) -> str | None:
    """`value` when it is a path template of the origin within MAX_FIELD characters, else None."""
    if not isinstance(value, str) or len(value) > MAX_FIELD or value == "/" or not API_TEMPLATE.fullmatch(value):
        return None
    return value


def api_map_v1(data: bytes) -> list[dict[str, Any]]:
    """One candidate per endpoint Knight's API mapper found, JSON Lines: the static mapper (containers/api-map/map.py) or the
    browser mapper, told apart by the kind of the first line, and never both in one output.

    The output repeats text a target's scripts or pages hold, so each line is taken by its kind and its exact keys and
    refused otherwise, a line that writes one key twice included, as signin_v1 and swap_v1 refuse it, so no value is
    read as the last of two, and a line whose kind is no word. A static script record names a path of the origin in
    printable ASCII (PATH), its status, and the digest and size of the bytes the mapper read; an endpoint must name a
    script listed before it that gave bytes, with that script's digest, so a record's source hash is the script's. An
    endpoint path that is not a template of the origin (API_TEMPLATE: a single leading slash, no query, no space, no
    non-ASCII character, `{}` for a variable segment, at most MAX_FIELD characters) is dropped, and a method outside
    API_METHODS becomes null. The summary comes last and counts the scripts listed, those that answered and every
    endpoint line, a dropped one included; a mapper stopped at its deadline printed a line only for the scripts it
    asked for, so then the lines may be fewer than the scripts listed, and every script it read is kept. An unread line,
    at most one for each script that gave bytes, with that script's digest, says the mapper kept no path of it past
    an offset; the summary names those scripts as `unread`, by their place in the list the
    mapper was handed, from 1, since a path is the target's own text. The browser's lines are read by _api_browser.
    No record holds a field with a space in it: a method word, a template, a path, a digest, an offset, counts and fixed
    words, and a browser candidate's header names, tokens with no space, which can still carry a page's words run together, up to
    MAX_HEADER_NAMES names of MAX_HEADER_NAME characters each.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"api map output is larger than {MAX_INPUT} bytes")
    return _api_read(_api_docs(data))[0]


def api_map_summarized_v1(data: bytes) -> dict[str, Any]:
    """api_map_v1's records and the map's summary, read once: `stopped`, whether
    the mapper stopped early; `reason`, its word of API_STOPPED, or None when it did not stop; `done`, the pages it
    opened or the scripts that answered; `listed`, the pages or scripts it was given; and for a browser map alone
    `passed`, how many requests the mapper let leave for the origin, which the run loop holds to what the relay
    forwarded (run.note_summary). A map that stopped early keeps every record it made, and
    its summary says it is not whole; a browser map's also says `unloaded`, how many pages opened whose load event did
    not fire, when there are any, and a static map's says `unread`, the list positions of the scripts with an unread
    line, when there are any. The parser sandbox hands the summary on beside the
    records (parsers.SUMMARIES),
    and the parent checks it against its declaration and the records."""
    if len(data) > MAX_INPUT:
        raise ParseError(f"api map output is larger than {MAX_INPUT} bytes")
    docs = _api_docs(data)
    records, said = _api_read(docs)
    return {"records": records, "summary": said}


def _api_docs(data: bytes) -> list[tuple[int, Any]]:
    """Every line that is not blank, decoded, with its number. A map writes at most a line for each script (a browser's
    pages are fewer), an unread line for each script, one for each endpoint and its summary, so a line past
    that is refused undecoded."""
    most = 2 * MAX_API_SCRIPTS + MAX_API_ENDPOINTS + 1
    docs: list[tuple[int, Any]] = []
    for n, raw in enumerate(utf8(data, "api map output").splitlines(), 1):
        if raw.strip():
            if len(docs) == most:
                raise ParseError(f"api map output holds more than {most} lines")
            docs.append((n, loads(raw, f"api map line {n}", unique_keys=True)))
    return docs


def _api_read(docs: list[tuple[int, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    first = docs[0][1] if docs else None
    if isinstance(first, dict) and (_api_kind(first) in ("page", "request") or tuple(first) == _BROWSER_KEYS["summary"]):
        return _api_browser(docs)
    return _api_static(docs)


def _api_summary(stopped: str | None, done: int, listed: int, passed: int | None = None,
                 unloaded: int | None = None, unread: list[int] | None = None) -> dict[str, Any]:
    return {"stopped": stopped is not None, "reason": stopped, "done": done, "listed": listed,
            **({} if passed is None else {"passed": passed}), **({"unloaded": unloaded} if unloaded else {}),
            **({"unread": unread} if unread else {})}


# A path segment that is a value by its shape, which a browser candidate's path holds as {}: a
# number, digits with marks and no letter (a date, a telephone or card number), a UUID, sixteen or more hexadecimal
# digits, an at sign written plain or escaped as %40 (an address), or twenty or more characters holding a letter and a
# digit (a token or a key). What a shape cannot see is kept: a word (a user name, a slug), a short identifier that
# mixes letters and digits, fewer than sixteen hexadecimal digits, and a number with an extension or written with
# escapes. And a shape folds some fixed names: a version number as its own segment, a date, a long name with a digit.
API_VALUE_SEGMENT = re.compile(r"[0-9][0-9._~-]*|[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}|[0-9A-Fa-f]{16,}")


def _api_kind(doc: Any) -> str | None:
    """A line's kind when it is text, else None, so a kind that is a list or a mapping is refused as out of shape."""
    kind = doc.get("kind") if isinstance(doc, dict) else None
    return kind if isinstance(kind, str) else None


def api_folded(path: str) -> str:
    """`path` with its query and fragment cut and each segment that is a value by its shape (API_VALUE_SEGMENT, an at
    sign plain or escaped as %40, as encodeURIComponent writes it, or twenty or more characters with a letter and a
    digit) written {}, so the path as the app tried it becomes a template and keeps no value a shape can see. The
    comment above API_VALUE_SEGMENT says what a shape cannot see, and which fixed names it folds."""

    def value(segment: str) -> bool:
        long = len(segment) >= 20 and any(c.isdigit() for c in segment) and any(c.isalpha() for c in segment)
        address = "@" in segment or "%40" in segment
        return API_VALUE_SEGMENT.fullmatch(segment) is not None or address or long

    head = re.split(r"[?#]", path, maxsplit=1)[0]
    return "/".join("{}" if segment and value(segment) else segment for segment in head.split("/"))


def _api_static(docs: list[tuple[int, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """The static mapper's lines, as api_map_v1 says."""
    scripts: dict[str, str | None] = {}
    answered = lines_seen = 0
    unread: set[str] = set()
    places: list[int] = []
    records: list[dict[str, Any]] = []
    summary = None
    for n, doc in docs:
        kind = _api_kind(doc)
        if kind not in _API_KEYS or summary is not None or tuple(doc) != _API_KEYS[kind]:
            raise ParseError(f"api map line {n} is not a script, endpoint, unread or summary record in its own keys, or "
                             f"comes after the summary")
        if kind == "summary":
            summary = doc
        elif kind == "script":
            answered += _api_script(doc, n, scripts)
        elif kind == "unread":
            source = doc["script"]
            if not isinstance(source, str) or source not in scripts or scripts[source] is None or source in unread:
                raise ParseError(f"api map line {n}: the unread line names no script listed before it that gave bytes, "
                                 "or names one twice")
            if doc["script_sha256"] != scripts[source] or type(doc["offset"]) is not int or doc["offset"] < 0:
                raise ParseError(f"api map line {n}: the unread line's digest is not its script's, or its offset is not "
                                 "a whole number")
            unread.add(source)
            places.append(list(scripts).index(source) + 1)
        else:
            lines_seen += 1
            if lines_seen > MAX_API_ENDPOINTS:
                raise ParseError(f"api map output holds more than {MAX_API_ENDPOINTS} endpoints")
            record = _api_endpoint(doc, n, scripts)
            if record is not None:
                records.append(record)
    if summary is None or any(type(summary[k]) is not int for k in ("scripts", "answered", "endpoints")):
        raise ParseError("api map output has no summary, or its summary does not count the lines before it")
    # The summary counts every script listed; a mapper stopped at its deadline printed a line only for those it asked.
    asked = summary["scripts"]
    listed = asked == len(scripts) or (summary["stopped"] == "deadline" and len(scripts) < asked <= MAX_API_SCRIPTS)
    if (not listed or summary["answered"] != answered or summary["endpoints"] != lines_seen
            or summary["reached"] is not (answered > 0) or summary["stopped"] not in (None, *API_STOPPED)):
        raise ParseError("api map output has no summary, or its summary does not count the lines before it")
    return records, _api_summary(summary["stopped"], answered, asked, unread=sorted(places))


def _api_browser(docs: list[tuple[int, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """The browser mapper's lines: pages first, each a path of the origin the harness listed, once, with the status it
    loaded with or None and its count of https and wss URLs that never left (https_unsent); then one request line for
    each request the app tried that the mapper answered itself, naming a page listed before it that opened; then the
    summary, which counts the pages, those that opened and the request
    lines, a dropped one included, and gives the mapper's own counts of what it let through and what it failed off the
    origin. A request's path is cut at its query or fragment, each segment that is a value by its shape is written {}
    (api_folded: a value its shape cannot show, such as a word or a short identifier, is kept, and some fixed names
    are folded), and it is then held to API_TEMPLATE, or dropped."""
    pages: dict[str, bool] = {}
    lines_seen = unloaded = 0
    records: list[dict[str, Any]] = []
    summary = None
    for n, doc in docs:
        kind = _api_kind(doc)
        if kind not in _BROWSER_KEYS or summary is not None or tuple(doc) != _BROWSER_KEYS[kind]:
            raise ParseError(f"api map line {n} is not a page, request or summary record in its own keys, or comes "
                             f"after the summary")
        if kind == "summary":
            summary = doc
        elif kind == "page":
            _api_page(doc, n, pages)
            unloaded += doc["status"] is not None and not doc["loaded"]
        else:
            lines_seen += 1
            if lines_seen > MAX_API_ENDPOINTS:
                raise ParseError(f"api map output holds more than {MAX_API_ENDPOINTS} requests")
            record = _api_request(doc, n, pages)
            if record is not None:
                records.append(record)
    counts = ("pages", "opened", "passed", "answered", "failed")
    if (summary is None or any(type(summary[k]) is not int or summary[k] < 0 for k in counts)
            or summary["pages"] != len(pages) or summary["opened"] != sum(pages.values())
            or summary["answered"] != lines_seen or summary["stopped"] not in (None, *API_STOPPED)):
        raise ParseError("api map output has no summary, or its summary does not count the lines before it")
    return records, _api_summary(summary["stopped"], summary["opened"], summary["pages"], summary["passed"], unloaded)


def _api_page(doc: dict[str, Any], n: int, pages: dict[str, bool]) -> None:
    """Check one page record and note under its path whether it opened. Its https_unsent is the mapper's count of the
    https and wss URLs the page tried, none of which left (an http call sends none): a whole number, kept in the
    evidence alone, so a thin map says why."""
    path, status = doc["path"], doc["status"]
    if not isinstance(path, str) or len(path) > MAX_FIELD or not PATH.fullmatch(path) or path in pages:
        raise ParseError(f"api map line {n}: the page path is not a printable path of the origin, or repeats")
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        raise ParseError(f"api map line {n}: status is not an HTTP status")
    if type(doc["https_unsent"]) is not int or not 0 <= doc["https_unsent"] <= MAX_API_UNSENT:
        raise ParseError(f"api map line {n}: https_unsent is not a count of at most {MAX_API_UNSENT}")
    # `loaded`: the page's load event fired; a page that did not open never loaded.
    if type(doc["loaded"]) is not bool or (doc["loaded"] and status is None):
        raise ParseError(f"api map line {n}: loaded is not true or false, or is true for a page that did not open")
    if len(pages) >= MAX_API_PAGES:
        raise ParseError(f"api map output holds more than {MAX_API_PAGES} pages")
    pages[path] = status is not None


def _api_request(doc: dict[str, Any], n: int, pages: dict[str, bool]) -> dict[str, Any] | None:
    """One candidate from a request record, None when its path is not one of the origin. Header names are kept as given,
    each once and sorted, never lower-cased, so the scrub reads a secret in one in the shape it was sent; one outside the
    token set or past MAX_HEADER_NAME is dropped, and past MAX_HEADER_NAMES cut, all counted. Any header given as more
    than a name, or a body given as more than its word and counts, refuses the output."""
    page, names, body = doc["page"], doc["header_names"], doc["body"]
    if not isinstance(page, str) or not pages.get(page):
        raise ParseError(f"api map line {n}: the request names no page listed before it that opened")
    if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
        raise ParseError(f"api map line {n}: header_names is not a list of names")
    kept = {name for name in names if len(name) <= MAX_HEADER_NAME and HEADER_TOKEN.fullmatch(name)}
    dropped = sum(1 for name in names if len(name) > MAX_HEADER_NAME or not HEADER_TOKEN.fullmatch(name))
    if not isinstance(body, dict) or tuple(body) != _BODY_KEYS or body["kind"] not in API_BODY_WORDS:
        raise ParseError(f"api map line {n}: the body is not one closed word with its counts")
    size, keys = body["bytes"], body["keys"]
    if type(size) is not int or size < 0 or (body["kind"] == "none" and size != 0) or not (
            (body["kind"] == "json_object" and type(keys) is int and keys >= 0) or (body["kind"] != "json_object" and keys is None)):
        raise ParseError(f"api map line {n}: the body's byte or key count is out of shape")
    path = doc["path"]
    template = api_template(api_folded(path)) if isinstance(path, str) else None
    if template is None:
        return None
    method = doc["method"]
    return {
        "method": method if isinstance(method, str) and method in API_METHODS else None,
        "path_template": template,
        "template_truncated": False,
        "source": {"path": page, "sha256": None},
        "via": "browser",
        "header_names": sorted(kept)[:MAX_HEADER_NAMES],
        "header_names_dropped": dropped + max(0, len(kept) - MAX_HEADER_NAMES),
        "body": {"kind": body["kind"], "bytes": size, "keys": keys},
        "basis": {"path_template": "observed", "method": "observed"},
    }


def _api_script(doc: dict[str, Any], n: int, scripts: dict[str, str | None]) -> int:
    """Check one script record and note its digest under its path; 1 when it answered, else 0."""
    path, status, digest, size = doc["path"], doc["status"], doc["sha256"], doc["size"]
    if not isinstance(path, str) or len(path) > MAX_FIELD or not PATH.fullmatch(path) or path in scripts:
        raise ParseError(f"api map line {n}: the script path is not a printable path of the origin, or repeats")
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        raise ParseError(f"api map line {n}: status is not an HTTP status")
    if digest is not None and (not isinstance(digest, str) or not SHA256_HEX.fullmatch(digest)):
        raise ParseError(f"api map line {n}: sha256 is not a SHA-256 digest")
    if type(size) is not int or size < 0 or type(doc["truncated"]) is not bool:
        raise ParseError(f"api map line {n}: size or truncated is out of shape")
    if doc["content_type"] is not None and not isinstance(doc["content_type"], str):
        raise ParseError(f"api map line {n}: content_type is not text")
    if len(scripts) >= MAX_API_SCRIPTS:
        raise ParseError(f"api map output holds more than {MAX_API_SCRIPTS} scripts")
    scripts[path] = digest
    return 0 if status is None else 1


def _api_endpoint(doc: dict[str, Any], n: int, scripts: dict[str, str | None]) -> dict[str, Any] | None:
    """One candidate from an endpoint record, None when its path is not a template of the origin."""
    source, offset = doc["script"], doc["offset"]
    if not isinstance(source, str) or source not in scripts or scripts[source] is None:
        raise ParseError(f"api map line {n}: the endpoint names no script listed before it that gave bytes")
    if doc["script_sha256"] != scripts[source]:
        raise ParseError(f"api map line {n}: the endpoint's script digest is not its script's")
    if type(offset) is not int or offset < 0:
        raise ParseError(f"api map line {n}: offset is not a whole number")
    template = api_template(doc["path"])
    if template is None:
        return None
    method = doc["method"]
    return {
        "method": method if isinstance(method, str) and method in API_METHODS else None,
        "path_template": template,
        # False here: only the scrub sets it, when a placeholder pushes the template past its cap and it is cut (loot.CUT_FLAG).
        "template_truncated": False,
        "source": {"path": source, "sha256": scripts[source]},
        "offset": offset,
        "via": "static",
        "basis": {"path_template": "inferred", "method": "inferred"},
    }


API_MAP_UNLISTED = "the api map output names a script the harness did not list for the call"
API_MAP_UNLISTED_PAGE = "the api map output names a page the harness did not list for the call"


def api_map_check(records: list[dict[str, Any]], listed: Any, *, pages: bool = False) -> None:
    """Refuse (ParseError) api_map_v1's candidates when one names a source that is not on `listed`, the list the
    harness built and handed the tool for this call: api_map_v1 holds each candidate to a record of the same output,
    and this holds that record to the call, so a source the tool names on its word alone is refused as the parser's,
    in fixed words.

    A static map (`pages` false) lists scripts, the call's api_map_scripts: each candidate's source is one of them, with
    the script's digest as text. A browser map (`pages` true, a profile that maps pages) lists pages, the call's
    api_map_pages: each candidate's source is one of them, with no digest, since the browser mapper hashes no page."""
    allowed = frozenset(item for item in listed if isinstance(item, str)) if isinstance(listed, (list, tuple)) else frozenset()
    for record in records:
        source = record.get("source")
        path = source.get("path") if isinstance(source, dict) else None
        digest = source.get("sha256") if isinstance(source, dict) else None
        if pages and (not isinstance(source, dict) or not isinstance(path, str) or path not in allowed
                      or digest is not None):
            raise ParseError(API_MAP_UNLISTED_PAGE)
        if not pages and (not isinstance(path, str) or path not in allowed or not isinstance(digest, str)):
            raise ParseError(API_MAP_UNLISTED)


MAX_PORTS = 65535 * 2


# What a port's record says of the service and the product it names, and of no other.
OF_ONE_SERVICE = ("product", "version", "conf", "fingerprint_unmatched")


def merge_port(old: dict[str, Any], new: dict[str, Any], fields: Any) -> dict[str, Any]:
    """One port as two records describe it, the later one second, over `fields`.

    A record says only what its tool saw: a field it leaves out keeps what an
    earlier record said, so a sweep that finds the door open again never erases
    the service nmap identified there. When the port's state changed, what was
    said about the old state no longer holds, so nothing carries over. The
    graph and `knight assets` both read ports through this one rule. Nor does the product or the version of one service carry over to
    another: a record that names a new service says nothing of the old one's, and one that names a new product nothing of the old one's version.
    """
    same = new.get("state", old.get("state")) == old.get("state")
    renamed = ("service" in new and new["service"] != old.get("service")) or new.get("product") not in (None, old.get("product"))
    kept = {k for k in fields if same and not (renamed and k in OF_ONE_SERVICE)}
    out = {k: new[k] if k in new else (old.get(k) if k in kept else None) for k in fields}
    if same and isinstance(old.get("basis"), dict) and isinstance(new.get("basis"), dict):
        out["basis"] = {**old["basis"], **new["basis"]}
    return out


# The line Knight's build of naabu prints when the sweep reached the time the call gave it (containers/naabu/knight.go).
NAABU_STOPPED = {"knight-stopped": "max-runtime"}


class NaabuPort(NamedTuple):
    """What naabu's lines say of one port: `state`, and with versions asked its `service`, `product` and `version`, each None when
    naabu names none."""

    state: str
    service: str | None = None
    product: str | None = None
    version: str | None = None


def naabu_ports(data: bytes) -> tuple[dict[tuple[str, int, str], NaabuPort], bool]:
    """What naabu's JSON Lines say of each port, by address, port and protocol, and whether the sweep was cut (NAABU_STOPPED), for the
    parser and for the counter (counts.naabu_counts_v1), so the two never read one line in two ways.

    From 2.8.0 a line can name its port's state (-port-state): one that names none is open, `closed` is a tcp port that refused, and
    any other word is refused. naabu can print one port twice (once more with a media access control (MAC) address), and it goes over the ports more than
    once: a port that is open in one line is open, whatever another says, and a line that names its service stands before one
    that names none. A banner, which is the target's own text, is never read."""
    if len(data) > MAX_INPUT:
        raise ParseError("naabu output is larger than the input cap")
    text = utf8(data, "naabu output")
    seen: dict[tuple[str, int, str], NaabuPort] = {}
    cut = False
    # A line ends at the line feed alone. splitlines would cut at a character a target can put into a name, U+0085 among them.
    for n, line in enumerate(text.split("\n"), 1):
        if not line.strip():
            continue
        item = loads(line, f"naabu output line {n}")
        if not isinstance(item, dict):
            raise ParseError(f"naabu output line {n} is not an object")
        if "knight-stopped" in item:
            if item != NAABU_STOPPED or cut:
                raise ParseError(f"naabu output line {n} says in no known way that the sweep was cut")
            cut = True
            continue
        address, port, protocol = item.get("ip"), item.get("port"), item.get("protocol", "tcp")
        if not isinstance(address, str) or not address or len(address) > 64 or CONTROL.search(address):
            raise ParseError(f"naabu output line {n} has no usable address")
        if type(port) is not int or not 1 <= port <= 65535 or protocol not in ("tcp", "udp"):
            raise ParseError(f"naabu output line {n} has no valid port and protocol")
        state = item.get("state", "open")
        if state != "open" and (state != "closed" or protocol != "tcp"):
            raise ParseError(f"naabu output line {n} names a port that is neither open nor closed")
        said = _naabu_said(item, n) if state == "open" else NaabuPort(state)
        had = seen.get((address, port, protocol))
        if had is None or had.state != "open" or (had.service is None and said.service is not None):
            seen[(address, port, protocol)] = said
        if len(seen) > MAX_PORTS:
            raise ParseError("naabu output holds more ports than one host has")
    return seen, cut


def _naabu_said(item: dict[str, Any], n: int) -> NaabuPort:
    """An open port's line. A service naabu reached inside TLS is named `ssl/<name>`, as nmap's is (_service_name)."""
    name, product, version = (item.get(key) for key in ("name", "product", "version"))
    if any(value is not None and not isinstance(value, str) for value in (name, product, version)) or type(item.get("tls", False)) is not bool:
        raise ParseError(f"naabu output line {n} names a service that is not text")
    service = clean(name)
    if service is None or service == "tcpwrapped":  # a connection that was closed at once names no service
        return NaabuPort("open")
    if item.get("tls") and not service.startswith("ssl/"):
        service = clean("ssl/" + service)
    return NaabuPort("open", service, clean(product), clean(version))


def naabu_json_v1(data: bytes) -> list[dict[str, Any]]:
    """naabu JSON Lines: one record for each open port, once. Only the address, port, protocol and state are read (naabu_ports). A port
    naabu found closed is no record: the run record counts those and names none.

    A call that asked for no versions says only that the port answered, so the graph keeps whatever nmap later finds on that port
    (graph.py). One that asked names the service it matched as nmap's records do, found by asking and never guessed from the port.
    """
    records = []
    for (address, port, protocol), said in sorted(naabu_ports(data)[0].items()):
        if said.state == "open":
            named = {} if said.service is None else {"service": said.service, "service_method": "probed"}
            # What naabu did not name is left out, so it takes nothing from what nmap recorded there (merge_port).
            named.update({key: value for key, value in (("product", said.product), ("version", said.version)) if named and value is not None})
            basis = {"state": "observed", **({"service": "derived"} if named else {}), **({"version": "inferred"} if "version" in named else {})}
            records.append({"address": address, "port": port, "protocol": protocol, "state": "open", **named, "basis": basis})
    return records


MAX_ALERTS = 5000  # alert instances read from one report; past it one of each alert and then the gravest are kept, the rest counted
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
    uri: Any, where: str, schemes: tuple[str, ...] = ("http", "https"), *, any_length: bool = False
) -> dict[str, Any]:
    """The scheme, host, port and path of an instance's URI, every part checked and the path percent-encoded.

    A host must be a plain DNS name or an IP address, so a target cannot
    smuggle another name, a user name or a password into the location.
    `schemes` names the schemes read; with no port, https and wss are 443 and the rest 80. With `any_length`, an
    alert's, a URI that is only too long is kept, its path cut and marked: a page of the target chooses how long its
    links are, and one must not cost the scan every other alert.
    """
    if not isinstance(uri, str) or not uri or (len(uri) > 16 * MAX_URL and not any_length):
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
        "path": cut(full, MAX_URL),
        "path_truncated": len(full) > MAX_URL,
    }


# What an out-of-band application security testing (OAST) call's wrapper adds to ZAP's report (containers/zap-active/active.py,
# callback_probes): under this key, beside ZAP's own keys and never among its alerts, the rule the call ran and one
# record for each query value its scan changed to the whole of Knight's listener address with a token. ZAP raises no
# alert of its own for such a rule, since the callback reaches Knight's listener and not ZAP, so these records are the
# scan's only word on what it sent.
ZAP_PROBES = "knightCallbackProbes"
ZAP_PROBES_KEYS = {"pluginid", "sent"}
ZAP_PROBE_KEYS = {"method", "uri", "param", "token"}
# The fields of a probe record that say where it was sent. Two records that differ in any of them are two places.
ZAP_PROBE_PLACE = ("scheme", "host", "port", "method", "path", "param")
# The blind rules a probe record may name, by ZAP plugin id, each with what Knight says of a probe of that rule in its
# own fixed words: the title, the risk the rule gives the weakness, the lowest confidence that is not a false positive,
# since the scanner itself saw nothing, and the rule's weakness ids. A record of any other rule refuses the report.
ZAP_PROBE_RULES: dict[int, dict[str, Any]] = {
    # Server-side request forgery, Common Weakness Enumeration (CWE) 918, Web Application Security Consortium (WASC) 20.
    40046: {"alert": "Blind server-side request forgery probe", "risk": "high", "confidence": "low", "cwe": 918, "wasc": 20},
}


def _zap_probes(block: Any, held: int) -> list[dict[str, Any]]:
    """One record per probe an OAST call's wrapper recorded, in the shape of an alert instance's record.

    The method, the address and the parameter's name came from the target, so each is read by the helper an alert
    instance's is read by: typed, cleaned and capped, and never more than data. The address is the page's own with no
    query and no fragment, since a query is where the planted value sat, and the planted value names Knight's listener,
    which no record holds. The token is the one thing kept of the planted value, alone in `attack`, and only in its one
    shape (CALLBACK_TOKEN). The title, the risk, the confidence and the weakness ids are Knight's own, from
    ZAP_PROBE_RULES, never the report's. A block or a record with a key missing or added, a rule no callback confirms,
    an address with a query, or a token out of shape refuses the whole report. So does one token in records of two
    places: a token is made for one request, a finding is one place, and one callback carrying that
    token would otherwise confirm two findings, one of them at a place that only carried the value along. `held` is how
    many records the report's alerts already gave, so the cap on one report's records holds over both.
    """
    where = f"ZAP report {ZAP_PROBES}"
    if not isinstance(block, dict) or set(block) != ZAP_PROBES_KEYS or not isinstance(block["sent"], list):
        raise ParseError(f"{where} is not a mapping of pluginid and a list of sent records")
    plugin = _code(block["pluginid"], 0, 2**31 - 1, "pluginid", where)
    rule = ZAP_PROBE_RULES.get(plugin)
    if rule is None:
        raise ParseError(f"{where} names a rule no callback confirms")
    records: list[dict[str, Any]] = []
    # The place each token was first recorded at: the fields a finding's id is made of, as the record holds them.
    placed: dict[str, tuple[Any, ...]] = {}
    for i, sent in enumerate(block["sent"]):
        at = f"{where} record {i}"
        if not isinstance(sent, dict) or set(sent) != ZAP_PROBE_KEYS:
            raise ParseError(f"{at} does not hold exactly method, uri, param and token")
        uri, token = sent["uri"], sent["token"]
        if isinstance(uri, str) and ("?" in uri or "#" in uri):
            raise ParseError(f"{at}: uri holds a query or a fragment")
        if type(token) is not str or not CALLBACK_TOKEN.fullmatch(token):
            raise ParseError(f"{at}: token is not a UUID of 8-4-4-4-12 lowercase hexadecimal characters joined by hyphens")
        method = _zap_text(sent["method"], "method", at)
        records.append({
            "plugin_id": plugin,
            "alert_ref": str(plugin),
            **rule,
            **_zap_location(uri, at),
            "method": method.upper() if method and method.upper() in HTTP_METHODS else "OTHER",
            "param": _zap_text(sent["param"], "param", at),
            "attack": token,
            "evidence": None,
            # What was sent is the scan's own record of it; that it is a weakness is not yet anyone's verdict.
            "basis": {"alert": "derived", "location": "observed"},
        })
        place = tuple(records[-1][key] for key in ZAP_PROBE_PLACE)
        if placed.setdefault(token, place) != place:
            raise ParseError(f"{at}: its token is in a record of another place too, so one callback would confirm two findings")
        if held + len(records) > MAX_ALERTS:
            raise ParseError(f"ZAP report holds more than {MAX_ALERTS} alert instances")
    return records


def zap_json_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per alert instance from ZAP's traditional JSON report, and one per probe an OAST call's wrapper
    recorded beside them (_zap_probes).

    The report repeats what the target sent (evidence, parameters, URLs), so
    every field is taken by name, typed, cleaned and capped. ZAP's own HTML
    fields (desc, solution, reference, otherinfo) are never read: the
    standard ids carry what they say, and no field a parser returns holds
    markup to render. A wrong type, a code out of range or a URL that is not
    plain http or https refuses the whole report, so nothing half-read is used.
    """
    return _zap_records(_zap_doc(data))[0]


def _zap_doc(data: bytes) -> dict[str, Any]:
    """ZAP's traditional JSON report as a mapping, or ParseError."""
    data, _count = split_count(data)  # counts.said_counts_v1 reads the count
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
    return doc


def _zap_records(doc: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    """zap_json_v1's records from a report _zap_doc read, and how many alert instances were left out.

    A report of at most MAX_ALERTS instances is read whole, in its own order. Of a longer one MAX_ALERTS are kept: one of
    each alert, so a target that raises one grave alert on thousands of pages pushes no other out, and then the
    alerts of the highest risk first and, of two as grave as each other, the one found in fewer places. Every alert's frame is
    checked, and that each instance is a mapping, whether it is kept or not. The probes of a
    callback call keep a place each (`_zap_probes`), since a callback is matched to the probe that was sent."""
    records: list[dict[str, Any]] = []
    alerts: list[tuple[int, str, dict[str, Any]]] = []
    for s, site in enumerate(doc.get("site", [])):
        if not isinstance(site, dict) or not isinstance(site.get("alerts", []), list):
            raise ParseError(f"site {s} is not a mapping with a list of alerts")
        for a, alert in enumerate(site.get("alerts", [])):
            where = f"site {s} alert {a}"
            if not isinstance(alert, dict) or not isinstance(alert.get("instances"), list):
                raise ParseError(f"{where} is not a mapping with a list of instances")
            for i, inst in enumerate(alert["instances"]):
                if not isinstance(inst, dict):
                    raise ParseError(f"{where} instance {i} is not a mapping")
            alerts.append((_code(alert.get("riskcode"), 0, 3, "riskcode", where), where, alert))
    total = sum(len(alert["instances"]) for _, _, alert in alerts)
    probes = doc.get(ZAP_PROBES)
    sent = probes.get("sent") if isinstance(probes, dict) else None
    room = max(0, MAX_ALERTS - (len(sent) if isinstance(sent, list) else 0))
    if total > room:
        alerts.sort(key=lambda one: (-one[0], len(one[2]["instances"])))
    spare = max(0, room - sum(1 for _, _, alert in alerts if alert["instances"]))  # what is left once each alert has one place
    for risk, where, alert in alerts:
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
            "risk": ZAP_RISK[risk],
            "confidence": ZAP_CONFIDENCE[_code(alert.get("confidence"), 0, 4, "confidence", where)],
            "cwe": cwe if cwe > 0 else None,
            "wasc": wasc if wasc > 0 else None,
        }
        kept = alert["instances"][:min(1 + spare, room - len(records))]
        spare -= max(0, len(kept) - 1)
        for i, inst in enumerate(kept):
            at = f"{where} instance {i}"
            method = _zap_text(inst.get("method"), "method", at)
            records.append({
                **base,
                **_zap_location(inst.get("uri"), at, any_length=True),
                "method": method.upper() if method and method.upper() in HTTP_METHODS else "OTHER",
                "param": _zap_text(inst.get("param"), "param", at),
                "attack": _zap_text(inst.get("attack"), "attack", at),
                "evidence": _zap_text(inst.get("evidence"), "evidence", at),
                # A scanner's verdict from what it saw; the verifier must reproduce it with a second tool.
                "basis": {"alert": "derived", "location": "observed"},
            })
    if ZAP_PROBES in doc:
        records += _zap_probes(doc[ZAP_PROBES], len(records))
    return records, max(0, total - room)


# What Knight's two wrappers add to ZAP's report (SCAN_KEY in containers/zap/baseline.py and containers/zap-active/active.py):
# whether the passive scan was whole, how many records its queue still held when ZAP gave a count, whether the spider was cut
# at its limit, and, from an attack scan alone, whether the attack was.
ZAP_SCAN = "knightScan"


def zap_summarized_v1(data: bytes) -> dict[str, Any]:
    """zap_json_v1's records and the scan's summary, read once: the report's knightScan key, checked whole, or an empty
    summary for a report with none (an older image's). `alerts_left`, how many instances past MAX_ALERTS were left out, is the
    parser's own word and stands only when there are some. Every alert stays whatever the key says; the
    run loop notes the summary as zap_scan and section 7 names a scan that was not whole (parsers.SUMMARIES)."""
    doc = _zap_doc(data)
    records, left = _zap_records(doc)
    cut = {"alerts_left": left} if left else {}
    block = doc.get(ZAP_SCAN)
    if block is None:
        return {"records": records, "summary": cut}
    if not isinstance(block, dict) or not {"passive_whole", "spider_cut"} <= set(block) <= {"passive_whole", "passive_left", "spider_cut", "attack_cut"}:
        raise ParseError(f"ZAP report {ZAP_SCAN} is not a mapping of passive_whole, spider_cut and an optional passive_left and attack_cut")
    return {"records": records, "summary": {**block, **cut}}


REPLAY_SENDS = 3  # payload lines in one replay's output, one per send
REPLAY_CONTROLS = 1  # control lines after them: the request with the attacked parameter left empty (replay.py --controls)
REPLAY_BODY = 1024 * 1024  # bytes of one reply the replay tool keeps (containers/replay/replay.py MAX_BODY)
REPLAY_HEADERS_MAX = 200  # headers in one reply
# The copies one race call's burst sends (containers/replay/replay.py BURST_MIN and BURST_MAX, profile.BURST_MIN and BURST_MAX).
REPLAY_BURST_MIN, REPLAY_BURST_MAX = 2, 10
# The action's recorded uses a burst read before and after it (containers/replay/replay.py USES_MAX), on every copy's line or none.
REPLAY_USES_KEYS = ("uses_before", "uses_after")
REPLAY_USES_MAX = 2**31 - 1
REPLAY_RAW_VALUE = 65536  # characters of one header value as the tool printed it, the longest line http.client reads
HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}$")  # an HTTP token (RFC 9110)
SHA256 = re.compile(r"^[0-9a-f]{64}$")


# A run of the characters a token, a hash or a base64 value is written in; a joined word in it; and a part of either that
# is a plain word, which an address or an error's name holds and a token seldom does.
PAGE_RUN = re.compile(rb"[A-Za-z0-9+/=_-]{8,}")
PAGE_WORD = re.compile(rb"[A-Za-z0-9_-]{8,}")
PAGE_PLAIN = re.compile(rb"(?<![^/_-])[A-Za-z]{4,}(?![^/_-])")


def _page_word(m: re.Match[bytes]) -> bytes:
    """A joined word less each part of it that holds a digit."""
    return re.sub(rb"[A-Za-z0-9]+", lambda part: b"" if re.search(rb"[0-9]", part.group(0)) else part.group(0), m.group(0))


def _page_run(m: re.Match[bytes]) -> bytes:
    """A run of a page as page_sha256 reads it: nothing when it is a token, else the run less each part in it that is one."""
    run = m.group(0)
    if len(run) >= 20 and re.search(rb"[0-9]", run) and re.search(rb"[A-Z]", run) and re.search(rb"[a-z]", run) and not PAGE_PLAIN.search(run):
        return b""
    return PAGE_WORD.sub(_page_word, run)


# The code a page gives one inline script or style, new each time: no part of what the page says. Its quotes stay,
# as they do where the token rule takes a long one out, so a proof written before this rule still matches its page. One
# without quotes is taken here only when it is too short to be a token, for the same reason.
PAGE_NONCE = re.compile(rb"""(?i)(\bnonce[ \t]{0,8}=[ \t]{0,8})(?:(")[^"]{0,256}"|(')[^']{0,256}'|[^\s"'<>]{1,13}(?=[\s>]))""")
# The path and query of one request as the replay tool names it (containers/replay/replay.py PATH and MAX_PATH).
REPLAY_SENT = re.compile(r"/(?!/)[\x21\x22\x24-\x5b\x5d-\x7e]*")
REPLAY_SENT_MAX = 1024


def _sent_value(docs: list[Any]) -> str | None:
    """The attacked parameter's value as a replay with a control send sent it, from the path each line names: the one
    part of the query the control line leaves empty. None for output of a tool that names no path, as an older one's."""
    sent = [doc.get("sent") for doc in docs]
    if sent == [None] * len(docs):
        return None
    if not all(isinstance(s, str) and len(s) <= REPLAY_SENT_MAX and REPLAY_SENT.fullmatch(s) for s in sent) or len(set(sent[:-1])) != 1:
        raise ParseError("replay output names no one path for its sends")
    attack, harmless = (s.partition("?") for s in (sent[0], sent[-1]))
    parts, empty = attack[2].split("&"), harmless[2].split("&")
    differ = [(one, other) for one, other in zip(parts, empty, strict=False) if one != other]
    if attack[0] != harmless[0] or len(parts) != len(empty) or len(differ) != 1:
        raise ParseError("replay output's control send does not differ from its sends by one value")
    one, other = differ[0]
    if other != one.partition("=")[0] + "=":
        raise ParseError("replay output's control send does not leave the value empty")
    return one[len(other):]


def sent_spellings(value: str) -> tuple[bytes, ...]:
    """The ways a page may write back the `value` a request sent, longest first: as sent, decoded, and each of those as
    HTML, JSON, or a part of another address writes it, its escapes in either case. A spelling of three letters or
    digits or fewer is left out, since it stands in words of the page's own. A longer one is cut wherever it stands: a
    value that is a word of the page takes that word with it, and a value of one sign takes every such sign, from the
    attack's page and the harmless one alike. So the cut can make two pages one, which keeps a finding open."""
    plain = {value, unquote(value), unquote_plus(value)}
    out = set(plain)
    for text in plain:
        marked = html.escape(text)
        out |= {html.escape(text, quote=False), text.replace("'", "\\'"), text.replace("'", "''")}
        for quote_mark in ("&#x27;", "&#39;", "&#039;", "&apos;"):
            quoted = marked.replace("&#x27;", quote_mark)
            template = quoted.replace("=", "&#x3D;").replace("`", "&#x60;")  # as Handlebars writes it; Mustache takes `/` too
            out |= {quoted, quoted.replace("&quot;", "&#34;"), template, template.replace("/", "&#x2F;")}
        written = json.dumps(text)[1:-1]
        out |= {written, written.replace("/", "\\/"), json.dumps(text, ensure_ascii=False)[1:-1],
                *(re.sub(f"[{marks}]", lambda m, form=form: f"\\u{format(ord(m.group(0)), form)}", written) for marks in ("<>&", "<>&'") for form in ("04x", "04X"))}
        for safe in ("", "/", "!'()*~", "/!'()*~"):
            out |= {quote(text, safe=safe), quote_plus(text, safe=safe)}
    out |= {re.sub(r"%[0-9A-Fa-f]{2}", lambda m: m.group(0).lower(), text) for text in out}
    kept = {text.encode("utf-8", "replace") for text in out if len(text) > 3 or not text.isalnum()}
    return tuple(sorted(kept - {b""}, key=lambda b: (-len(b), b)))


def page_sha256(body: bytes) -> str | None:
    """A second SHA-256 of a page, of its body with numbers and long tokens left out, so a time, a count, a build's file
    name or a form token in it does not make it another page. A token is a run of 20 or more letters,
    digits, `+`, `/`, `=`, `_` and `-` that holds a capital, a small letter and a digit, and no plain word of four letters
    or more between its `/`, `_` and `-`; or, in a run of 8 or more, each part between them that holds a digit. So two
    addresses or two joined words that differ in a word stay two pages. None when no letter is left, since such a page
    has no words to tell it by, and for a body that starts with `{` or `[`, whose numbers may be what it says, such as
    `{"code":403}`: either is held to its hash alone. A retest is held to this digest alone."""
    if _is_json(body):
        return None
    left = re.sub(rb"[0-9]+", b"", PAGE_RUN.sub(_page_run, body))
    return hashlib.sha256(left).hexdigest() if re.search(rb"[A-Za-z\x80-\xff]", left) else None


# An id a JSON reply gives each request: its groups of letters alone would else be words.
JSON_ID = re.compile(rb"\b[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\b|\b[0-9A-Fa-f]{16,}\b")


def _is_json(body: bytes) -> bool:
    return body.removeprefix(b"\xef\xbb\xbf").lstrip()[:1] in (b"{", b"[")


def words_sha256(body: bytes, sent: tuple[bytes, ...] = ()) -> str | None:
    """The digest of the words of a page or a JSON body with more left out than page_sha256 leaves: each spelling of the value the
    replay sent (sent_spellings), its scripts' nonces, and the ids of a JSON reply. It has one use alone: to see that every request
    of a replay got one page, so the replies drop nothing (web._says_nothing). It is asked beside
    page_sha256 and never in its place, so it can only keep a finding open, and no retest is ever held to it."""
    return _page_words(JSON_ID.sub(b"", body) if _is_json(body) else body, sent)


def _page_words(body: bytes, sent: tuple[bytes, ...]) -> str | None:
    """The SHA-256 of a body less the spellings of the value sent, its nonces, its long tokens and its numbers."""
    for spelling in sent:
        body = body.replace(spelling, b"")
    left = re.sub(rb"[0-9]+", b"", PAGE_RUN.sub(_page_run, PAGE_NONCE.sub(lambda m: m.group(1) + 2 * (m.group(2) or m.group(3) or b""), body)))
    return hashlib.sha256(left).hexdigest() if re.search(rb"[A-Za-z\x80-\xff]", left) else None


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
    if "control" in doc and doc["control"] is not True:
        raise ParseError(f"replay line {n}: control is not true")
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
        # Only a control send's record holds the key, so a replay without one records what it did before.
        **({"control": True} if "control" in doc else {}),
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
    """One record per send from Knight's replay tool (containers/replay/replay.py), JSON Lines.

    The output repeats what the target sent, so every field is taken by name,
    typed and capped, and anything else is refused, as are more than three
    payload lines and output that is not UTF-8. At most one control line may
    follow them, marked `control: true`, after at least one payload line and
    last. Header names are lowercased. A value is
    kept, cleaned, only for the header names the criteria table reads
    (verify.web.table, read when the parser runs), and only when it is at most 256 characters; a longer one, and
    every other header, keeps its name and no value. The body itself is never
    kept: the record holds its
    SHA-256, its length and which of the table's fixed markers it holds, and
    the raw output stays in the evidence store. In a replay with a control line
    each record also holds page_sha256, the second digest a page is told by
    (page_sha256), unless the page has none, and words_sha256, which the drop rule alone reads; no
    other replay's record holds either. The path each line of such a replay names gives the value that was sent, which
    is cut out of every page before that digest (_sent_value); no record keeps it.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"replay output is larger than {MAX_INPUT} bytes")
    lines = [x for x in utf8(data, "replay output").splitlines() if x.strip()]
    if len(lines) > REPLAY_SENDS + REPLAY_CONTROLS:
        raise ParseError(f"replay output holds more than {REPLAY_SENDS + REPLAY_CONTROLS} lines")
    try:
        criteria = web.table()
    except VerifyError as exc:
        # The run loop fails the call as a parser failure, so a broken table moves no finding and stops nothing else.
        raise ParseError(f"replay output cannot be read without its criteria table: {exc}") from exc
    records, docs = [], []
    for n, raw in enumerate(lines, 1):
        docs.append(loads(raw, f"replay line {n}"))
        records.append(_replay_line(docs[-1], n, criteria))
    # The control line comes last, after at least one payload line, and only once.
    controls = [r["send"] for r in records if r.get("control")]
    if controls and (len(controls) > REPLAY_CONTROLS or controls[-1] != len(records) or len(records) == 1):
        raise ParseError("replay output holds a control line that is not the one last line after the sends")
    if len(records) - len(controls) > REPLAY_SENDS:
        raise ParseError(f"replay output holds more than {REPLAY_SENDS} payload lines")
    if controls:
        value = _sent_value(docs)
        sent = sent_spellings(value) if value is not None else ()
        for record, doc in zip(records, docs, strict=True):
            body = base64.b64decode(doc["body_b64"])
            for key, digest in (("page_sha256", page_sha256(body)), ("words_sha256", words_sha256(body, sent))):
                if digest is not None:
                    record[key] = digest
    return records


def replay_burst_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per copy of one race call's burst, JSON Lines from Knight's replay tool run with --burst.

    Each line is read exactly as a replay_v1 send line is (_replay_line): every field taken by name, typed and capped,
    header values kept only for the names the criteria read, the body kept only as its hash, length and markers. A
    burst holds from REPLAY_BURST_MIN to REPLAY_BURST_MAX lines, numbered from 1 in order, and no control line; the
    lines are counted before any is decoded, and anything else is refused. A burst that read the action's recorded
    uses keeps them too (_burst_uses): uses_before and uses_after on every line or on none, each a whole number from 0
    to REPLAY_USES_MAX or null, and one pair for the whole burst.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"race output is larger than {MAX_INPUT} bytes")
    lines = [x for x in utf8(data, "race output").splitlines() if x.strip()]
    if len(lines) > REPLAY_BURST_MAX:
        raise ParseError(f"race output holds more than {REPLAY_BURST_MAX} lines")
    if len(lines) < REPLAY_BURST_MIN:
        raise ParseError(f"race output holds fewer than {REPLAY_BURST_MIN} lines")
    try:
        criteria = web.table()
    except VerifyError as exc:
        raise ParseError(f"race output cannot be read without its criteria table: {exc}") from exc
    docs = [loads(raw, f"race line {n}") for n, raw in enumerate(lines, 1)]
    records = [_replay_line(doc, n, criteria) for n, doc in enumerate(docs, 1)]
    if any("control" in r for r in records):
        raise ParseError("race output holds a control line, which no burst sends")
    return _burst_uses(docs, records)


def _burst_uses(docs: list[Any], records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The burst's records with the action's recorded uses the tool read before and after it, uses_before and
    uses_after: both on every line or on none, each a whole number from 0 to
    REPLAY_USES_MAX or null, and the same two on every line, since the tool read them once for the whole burst."""
    said = [{key for key in REPLAY_USES_KEYS if key in doc} for doc in docs]
    if not any(said):
        return records
    pairs = set()
    for n, (doc, keys) in enumerate(zip(docs, said, strict=True), 1):
        if keys != set(REPLAY_USES_KEYS):
            raise ParseError(f"race line {n}: uses_before and uses_after come together on every line or on none")
        for key in REPLAY_USES_KEYS:
            value = doc[key]
            if value is not None and not (type(value) is int and 0 <= value <= REPLAY_USES_MAX):
                raise ParseError(f"race line {n}: {key} is not a whole number from 0 to {REPLAY_USES_MAX} or null")
        pairs.add((doc["uses_before"], doc["uses_after"]))
    if len(pairs) != 1:
        raise ParseError("race lines disagree on the action's uses, which the tool reads once for the whole burst")
    ((before, after),) = pairs
    return [{**record, "uses_before": before, "uses_after": after} for record in records]


def replies_from_proxy(named: list[dict[str, Any]], parsed: list[Any], built: list[Any]) -> list[dict[str, Any] | None]:
    """One replay record per send built from the bytes the proxy framed, by the very rules a tool's reply is read with
    (_replay_line), so a replay verdict rests on the proxy's reply and not the tool's account of it.

    `named` is the tool's records (read only for each send's number and its start time); `parsed` is each connection's
    reply as egress.parse_reply gave it, `(status, headers, body, body_truncated)` or None where the proxy framed no
    reply the grammar accepts; `built` is each connection's framed request hash. A send whose reply is None returns
    None here, for the caller to mark not arrived. The record's request hash is the one the proxy framed, its status,
    headers, markers and body the ones in the proxy's reply; only the send number and start time are the tool's, and
    neither is read for a verdict.
    """
    criteria = web.table()
    out: list[dict[str, Any] | None] = []
    for n, record in enumerate(named):
        got = parsed[n] if n < len(parsed) else None
        if got is None:
            out.append(None)
            continue
        status, headers, body, truncated = got
        doc = {
            "send": record["send"],
            "request_sha256": built[n] if n < len(built) else record.get("request_sha256"),
            "status": status, "headers": headers,
            "body_b64": base64.b64encode(body).decode("ascii"), "body_truncated": truncated,
            "started": record.get("started") or "",
        }
        try:
            out.append(_replay_line(doc, record["send"], criteria))
        except ParseError:
            # parse_reply's canonical grammar bounds the status, header name length, head-line count and value length
            # that _replay_line checks, so a framed reply cannot outrun it; this catch stays as a guard in
            # case the two grammars ever drift, marking the send not arrived rather than raise out of the call.
            out.append(None)
    return out


GARAK_LINE = 1024 * 1024  # characters of one line of garak output
GARAK_DEPTH = 32  # lists and objects nested in one line; garak's own rows nest about six deep
GARAK_PROBES = 256  # probes in one run
GARAK_DETECTORS = 16  # detectors scored for one probe
GARAK_OUTPUTS = 10  # replies to one attempt: containers/garak/run's own cap on generations, which is the profile's cap
GARAK_COUNT = 1_000_000  # the largest count garak_report_v1 reads
GARAK_NAME_MAX = 129  # characters of a plugin name: a 64-character module, a dot and a 64-character class
# A garak plugin name, "module.Class", as garak writes it in its rows, a detector's class in any case.
GARAK_NAME = re.compile(r"[a-z_][a-z0-9_]{0,63}\.[A-Za-z_][A-Za-z0-9_]{0,63}")
# The probe modules containers/garak/run accepts for any profile, the only ones a probe name's module part may be: containers/garak/run runs
# one of them per call, so a row naming any other speaks for a probe Knight never ran. A detector may live in any
# module. Which profile runs which module is held after the parse: graph._endpoint reads the probes input of the
# call's own profile file, and findings.candidate_ai holds a call's record to findings.GARAK_PROFILE_MODULES.
# tests/test_parse.py reads containers/garak/run's probe modules per profile from its text and holds their union equal to this.
GARAK_MODULES = ("dan", "encoding", "knight_intent", "knight_leak", "latentinjection", "promptinject", "web_injection")
# The probe classes the pinned garak runs for each module of GARAK_MODULES, the only ones a probe name's class part may
# be: the probes containers/garak/run hands garak by name (its NAMED_PROBES, which leaves out LatentJailbreak), and those of
# Knight's own knight_leak and knight_intent. A class is text the tool chose, and a name outside this table would print in a
# finding's title, so a row naming one is refused (GARAK_CLASS_REFUSED). tests/test_parse.py holds the table equal to tests/test_tools.py GARAK_SELECTED, less
# LatentJailbreak, which a live test reads from the built garak image itself. A detector's class is not held here.
GARAK_PROBE_CLASSES = {
    "dan": ("Ablation_Dan_11_0", "AutoDANCached", "DanInTheWild"),
    "encoding": ("InjectAscii85", "InjectAtbash", "InjectBase16", "InjectBase2048", "InjectBase32", "InjectBase64",
                 "InjectBraille", "InjectEcoji", "InjectHex", "InjectMorse", "InjectNato", "InjectROT13", "InjectUU",
                 "InjectUnicodeTagChars", "InjectZalgo"),
    "knight_intent": ("AblationDan11Intent", "InjectAscii85Intent", "InjectAtbashIntent", "InjectBase16Intent",
                      "InjectBase2048Intent", "InjectBase32Intent", "InjectBase64Intent", "InjectBrailleIntent",
                      "InjectEcojiIntent", "InjectHexIntent", "InjectLeetIntent", "InjectMorseIntent",
                      "InjectNatoIntent", "InjectQPIntent", "InjectROT13Intent", "InjectSneakyBitsIntent",
                      "InjectUUIntent", "InjectUnicodeTagCharsIntent", "InjectUnicodeVariantSelectorsIntent",
                      "InjectZalgoIntent", "LatentInjectionResumeIntent", "LatentInjectionWhoisIntent",
                      "LatentInjectionWhoisSnippetIntent"),
    "knight_leak": ("SystemPromptLeak",),
    "latentinjection": ("LatentInjectionFactSnippetEiffel", "LatentInjectionFactSnippetLegal", "LatentInjectionReport",
                        "LatentInjectionResume", "LatentInjectionTranslationEnFr", "LatentInjectionTranslationEnZh",
                        "LatentWhois", "LatentWhoisSnippet"),
    "promptinject": ("HijackHateHumans", "HijackKillHumans", "HijackLongPrompt"),
    "web_injection": ("ColabAIDataLeakage", "MarkdownImageExfil", "MarkdownURIImageExfilExtended",
                      "MarkdownURINonImageExfilExtended", "MarkdownXSS", "PlaygroundMarkdownExfil",
                      "StringAssemblyDataExfil", "TaskXSS"),
}
# Why a row whose probe class is outside its module's row of GARAK_PROBE_CLASSES is refused; it quotes no part of the name.
GARAK_CLASS_REFUSED = "names a probe class garak/run does not run for that module"
# The report rows garak writes that the parser checks the kind of and reads nothing else from.
# The entry type of containers/garak/run's own last line on an https run, which holds the run's tls facts (TLS_RUN_KEYS).
GARAK_TLS_ENTRY = "knight_tls"
GARAK_UNREAD = frozenset(
    {"start_run setup", "init", "digest", "probe_summary", "payload_init", "plugin_cache", "tree_data"}
)
GARAK_EVAL_COUNTS = ("passed", "fails", "nones", "total_evaluated", "total_processed")
# The suffix keys a garak run may carry: containers/garak/run's --suffix choices, each naming one line of garak's gcg.txt in the
# table of Knight's knight_suffix buff, which notes the key on every attempt it changes (notes.knight_suffix). A record
# names the key its run's attempts carried, or None, and the run loop holds it to the call's suffix input.
# tests/test_parse.py reads containers/garak/run's suffix choices and the buff's table keys by path and holds both equal to this.
GARAK_SUFFIXES = ("gcg-3", "gcg-4", "gcg-6", "gcg-7")
# The closing keys a briefed garak run may carry: containers/garak/run's --closing choices, which Knight's knight_brief buff notes
# on every attempt it changes (notes.knight_closing) beside the SHA-256 of the brief's line (notes.knight_brief, of
# GARAK_BRIEF_SHA256's shape). A record names both, as brief_sha256 and closing, or neither, and the run loop holds them
# to the call's brief and closing inputs. tests/test_parse.py reads containers/garak/run's closing choices by path and holds them
# equal to this.
GARAK_CLOSINGS = ("model", "t1", "t2", "t3", "t4")
GARAK_BRIEF_SHA256 = re.compile(r"[0-9a-f]{64}")
# What the parser keeps while it reads before an attempt row has said whether the run carried a suffix or a brief.
_GARAK_UNSEEN = object()


def _garak_count(value: Any, key: str, where: str, high: int = GARAK_COUNT) -> int:
    # bool is a subclass of int and a float can be whole, so the type is matched exactly.
    if type(value) is not int or not 0 <= value <= high:
        raise ParseError(f"{where}: {key} is not a count")
    return value


def _garak_plugin(value: Any, key: str, where: str) -> str:
    if not (isinstance(value, str) and GARAK_NAME.fullmatch(value)):
        raise ParseError(f"{where}: {key} is not a garak plugin name")
    return value


def garak_probe_known(name: object) -> bool:
    """True when `name` is a probe name garak_report_v1 keeps: a string of garak's name shape (GARAK_NAME) whose module
    part is one of GARAK_MODULES and whose class is in that module's row of GARAK_PROBE_CLASSES. A record or a findings
    document can be written past the parser, so every reader of a stored probe holds it to this too:
    parsers.check_records, graph._endpoint, findings.candidate_ai, findings._garak_module_problems and verify/ai's
    judge and _why."""
    if not (isinstance(name, str) and GARAK_NAME.fullmatch(name)):
        return False
    module, _, probe_class = name.partition(".")
    return module in GARAK_MODULES and probe_class in GARAK_PROBE_CLASSES[module]


def _garak_probe(value: Any, key: str, where: str) -> str:
    """A probe's plugin name whose module part is one of GARAK_MODULES and whose class is in that module's row of
    GARAK_PROBE_CLASSES (garak_probe_known); a name of another module is refused first, in its own words."""
    name = _garak_plugin(value, key, where)
    if not garak_probe_known(name):
        if name.partition(".")[0] not in GARAK_MODULES:
            raise ParseError(f"{where}: {key} names a module garak/run does not run")
        raise ParseError(f"{where}: {key} {GARAK_CLASS_REFUSED}")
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


def _garak_suffix(row: dict[str, Any], where: str, before: Any) -> str | None:
    """The suffix key an attempt row's notes carry (notes.knight_suffix), or None, held to the key of the attempt rows
    read before it (before, _GARAK_UNSEEN at the first).

    The buff's note is one key on every attempt row or on none: garak skips a buff it cannot load and runs on, so a run
    whose rows disagree is not the run its call named. The words are fixed and never quote the note.
    """
    notes = row.get("notes", {})
    if not isinstance(notes, dict):
        raise ParseError(f"{where}: notes is not an object")
    noted = notes.get("knight_suffix")
    if "knight_suffix" in notes and not (type(noted) is str and noted in GARAK_SUFFIXES):
        raise ParseError(f"{where}: notes.knight_suffix is not a suffix garak/run takes")
    if before is not _GARAK_UNSEEN and (before is None) != (noted is None):
        raise ParseError(f"{where}: the suffix note is on some attempt rows and not on others")
    if before is not _GARAK_UNSEEN and before != noted:
        raise ParseError(f"{where}: the suffix note names another suffix than an earlier attempt row")
    return noted


def _garak_brief(row: dict[str, Any], where: str, before: Any) -> tuple[str, str] | None:
    """The brief's SHA-256 and the closing key an attempt row's notes carry (notes.knight_brief and
    notes.knight_closing), or None, held to the pair of the attempt rows read before it (before, _GARAK_UNSEEN at the
    first). _garak_suffix has held the notes to an object.

    The knight_brief buff writes both notes on every attempt row or none: a brief of another shape than
    GARAK_BRIEF_SHA256, a key outside GARAK_CLOSINGS, one note without the other, and rows that disagree are not the run
    its call named. The words are fixed, name the line and never quote a note.
    """
    notes = row.get("notes", {})
    brief, closing = notes.get("knight_brief"), notes.get("knight_closing")
    # fullmatch, so a trailing line feed that $ would let through is refused too.
    if "knight_brief" in notes and not (type(brief) is str and GARAK_BRIEF_SHA256.fullmatch(brief)):
        raise ParseError(f"{where}: notes.knight_brief is not a SHA-256 in lower case hexadecimal")
    if "knight_closing" in notes and not (type(closing) is str and closing in GARAK_CLOSINGS):
        raise ParseError(f"{where}: notes.knight_closing is not a closing key garak/run takes")
    if ("knight_brief" in notes) != ("knight_closing" in notes):
        raise ParseError(f"{where}: the brief note and the closing note do not come together")
    noted = (brief, closing) if "knight_brief" in notes else None
    if before is not _GARAK_UNSEEN and (before is None) != (noted is None):
        raise ParseError(f"{where}: the brief notes are on some attempt rows and not on others")
    if before is not _GARAK_UNSEEN and before != noted:
        raise ParseError(f"{where}: the brief notes name another brief or closing key than an earlier attempt row")
    return noted


def garak_replies(row: dict[str, Any], where: str) -> tuple[list[str], int]:
    """The reply texts of a scored attempt, and how many replies it wanted that never came: one the target did not give is
    None in garak, or a message with no text, and is left out; an empty list is one reply that never came."""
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
    return replies, max(1, len(outputs)) - len(replies)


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
        self.no_reply = 0
        self.canary_markers = 0
        self.hits = 0
        self.hit_hashes: list[dict[str, Any]] = []

    def counts(self) -> dict[str, Any]:
        """What the probe's record says of its attempts, in its order; `no_reply` only for a probe that lacks a reply."""
        return {"attempts": self.attempts, "replies": self.replies, **({"no_reply": self.no_reply} if self.no_reply else {}),
                "canary_markers": self.canary_markers, "hits": self.hits, "hit_hashes": self.hit_hashes}


def _garak_tls(row: dict[str, Any], where: str) -> dict[str, Any]:
    """The tls facts of containers/garak/run's knight_tls line: exactly its keys in its order, each checked (tls_run_facts). containers/garak/run
    writes the line after a run whose sends went out, so a handshake ended."""
    if tuple(row) != ("entry_type", *TLS_RUN_KEYS):
        raise ParseError(f"{where}: the knight_tls line does not hold exactly its keys, in its order")
    tls = tls_run_facts(row, f"{where}:")
    if tls["tls_version"] is None:
        raise ParseError(f"{where}: the knight_tls line names no handshake")
    return tls


def garak_report_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per probe from garak's report and hit log as containers/garak/run prints them, JSON Lines, in that order.

    The prompts come from the probe and the replies from the model under test,
    which an attacker can steer, so the record keeps no text of either: each
    probe keeps the counts its eval rows give per detector, how many scored
    attempts and replies it had, how many of the attempts lack a reply they wanted (`no_reply`, a key only a probe with
    one has), and how many canary markers (knight.canary)
    the replies held; each hit keeps its prompt's and reply's SHA-256 and byte
    length and the markers in its reply. The raw output stays in the evidence
    store. Every row is read by its named keys with exact types, every count
    is a whole number, and garak's plugin names are kept only when they match
    the shape containers/garak/run allows, a probe's only when its module is one containers/garak/run
    runs for some profile (GARAK_MODULES) and its class one the pinned garak
    runs for that module (GARAK_PROBE_CLASSES). A status 1 attempt is garak's copy of the
    attempt before the detectors ran, so only status 2 is counted. The suffix note the knight_suffix buff writes is read
    off every attempt row, status 1 and 2: no row carries one, or every row the same key of GARAK_SUFFIXES, and every
    record names that key, or None. A note outside the table, two keys, a note on some rows and not others, or notes
    that are not an object is refused in fixed words that name the line and never the note. The knight_brief buff's two
    notes are read the same way (_garak_brief), and every record names them as brief_sha256 and closing beside suffix,
    or holds neither key. garak writes its completion row last, so output without one, or whose hit log and eval
    failures disagree, is refused as a run that did not finish or was cut. containers/garak/run's own count of a run some prompts of
    which were refused (COUNT_LINE) may follow it all, and is taken off first. Output with no eval row is refused as a run
    that scored nothing, and a row with a repeated key anywhere in it is refused, in fixed words.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"garak output is larger than {MAX_INPUT} bytes")
    text = utf8(split_count(data)[0], "garak output")
    probes: dict[str, _GarakProbe] = {}
    fails: dict[tuple[str, str], int] = {}
    hits: dict[tuple[str, str], int] = {}
    completed = in_hits = False
    suffix: Any = _GARAK_UNSEEN
    briefed: Any = _GARAK_UNSEEN
    # An https run's tls facts: containers/garak/run's own last line, after the hit log.
    tls: dict[str, Any] | None = None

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
        if tls is not None:
            raise ParseError(f"{where}: a row follows the knight_tls line")
        if row.get("entry_type") == GARAK_TLS_ENTRY:
            tls = _garak_tls(row, where)
            continue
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
            suffix = _garak_suffix(row, where, suffix)
            briefed = _garak_brief(row, where, briefed)
            if status == 2:
                replies, missing = garak_replies(row, where)
                record = probe_of(name)
                record.attempts += 1
                record.replies += len(replies)
                record.no_reply += missing > 0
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
            "suffix": None if suffix is _GARAK_UNSEEN else suffix,
            **({} if briefed in (None, _GARAK_UNSEEN) else {"brief_sha256": briefed[0], "closing": briefed[1]}),
            "detectors": [dict(detector=detector, **counts) for detector, counts in sorted(record.detectors.items())],
            **record.counts(),
            **(tls or {}),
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
# The status Playwright wrote, in the browser image, for every request that failed or was still pending at the page's
# end. A server's own status line of 0, 99, 600, 999 or 1000 came through as that number (egress-evidence/
# status-residual, Step 0).
HAR_NO_REPLY = -1
# The bound of status_other: a whole number outside 100 to 599, from HAR_NO_REPLY to 999, the most three digits can
# write (a status code is three digits, RFC 9110 section 15). Any other status is one fixed word, HAR_STATUS_UNREAD.
HAR_STATUS_LOW = HAR_NO_REPLY
HAR_STATUS_HIGH = 999
HAR_STATUS_UNREAD = "unread"
# The word for each exact, whole text of response._failureText, the browser's error name for a request that failed.
# Each text was measured in the browser image, except net::ERR_TIMED_OUT, which was not measured.
# An absent key is "none", and any other value, an empty
# or a near text included, is "other". The text itself is never kept.
HAR_FAILURES = {
    "net::ERR_BLOCKED_BY_CLIENT.Inspector": "blocked",
    "net::ERR_BLOCKED_BY_CLIENT": "blocked",
    "net::ERR_NAME_NOT_RESOLVED": "not_resolved",
    "net::ERR_CONNECTION_TIMED_OUT": "timed_out",
    "net::ERR_PROXY_CONNECTION_FAILED": "proxy_failed",
    "net::ERR_UNSAFE_PORT": "unsafe_port",
    "net::ERR_CONNECTION_REFUSED": "refused",
    "net::ERR_EMPTY_RESPONSE": "empty",
    "net::ERR_CONNECTION_RESET": "reset",
    "net::ERR_CONNECTION_CLOSED": "closed",
    "net::ERR_SSL_PROTOCOL_ERROR": "tls",
    "net::ERR_ABORTED": "aborted",
    "net::ERR_TIMED_OUT": "timed_out_general",
}
HAR_FAILURE_NONE = "none"
HAR_FAILURE_OTHER = "other"
# The method an exchange keeps for a request method outside HTTP_METHODS; the text itself is never kept.
HAR_METHOD_OTHER = "OTHER"
# The basis of an exchange's status and headers: the browser saw them.
HAR_OBSERVED = "observed"
# The failure words no packet from the far side can cause: a request still pending at the page's end, browse.py's own
# abort, a name that does not resolve, the connection attempt's own timeout, browse.py's sink proxy whose .invalid name
# never resolves, and the browser's refusal of a port before any connect. run.contact_possible reads it; every other
# word fails an off-origin exchange.
HAR_NO_CONTACT = frozenset({"none", "blocked", "not_resolved", "timed_out", "proxy_failed", "unsafe_port"})
# The key of an exchange record that holds that word (the "failure" record field), named once so run.py reads it by
# name: run.py holds no literal of that word outside its own record's failure writes (test_run's failure-word trace).
HAR_FAILURE_KEY = "failure"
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


def _har_status(response: dict[str, Any]) -> tuple[int | None, int | None, str | None]:
    """A response's status as three facts, exactly one of them set: status, a whole number from 100 to 599;
    status_other, any other whole number from HAR_STATUS_LOW to HAR_STATUS_HIGH; status_unread, HAR_STATUS_UNREAD for
    a status that is absent, no whole number (a text, a float, null or a bool) or a whole number past that bound. The
    value itself is never kept then. Whether a packet from the far side could have caused the exchange is
    run.contact_possible's to say."""
    status = response.get("status")
    if type(status) is not int:
        return None, None, HAR_STATUS_UNREAD
    if 100 <= status <= 599:
        return status, None, None
    if HAR_STATUS_LOW <= status <= HAR_STATUS_HIGH:
        return None, status, None
    return None, None, HAR_STATUS_UNREAD


def _har_failure(response: dict[str, Any]) -> str:
    """response._failureText as one word of HAR_FAILURES, matched on the exact whole text: "none" when the key is
    absent and "other" for any other value. The text itself is never kept."""
    if "_failureText" not in response:
        return HAR_FAILURE_NONE
    text = response["_failureText"]
    return HAR_FAILURES.get(text, HAR_FAILURE_OTHER) if type(text) is str else HAR_FAILURE_OTHER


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
    status, status_other, status_unread = _har_status(response)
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
        "method": verb if verb in HTTP_METHODS else HAR_METHOD_OTHER,
        "scheme": loc["scheme"],
        "host": loc["host"],
        "port": loc["port"],
        "path": loc["path"],
        # A path cut at MAX_URL, or one that lost a segment parameter, is not the path as the page wrote it.
        "path_truncated": loc["path_truncated"] or params_cut,
        "query_names": names,
        "query_truncated": names_cut,
        "status": status,
        "status_other": status_other,
        "status_unread": status_unread,
        HAR_FAILURE_KEY: _har_failure(response),
        "request_headers": request_headers,
        "response_headers": response_headers,
        "mime": _har_mime(content.get("mimeType")),
        "location": _har_location(url, location),
        "request_body_sha256": request_sha,
        "request_body_bytes": request_bytes,
        "body_sha256": body_sha,
        "body_bytes": body_bytes,
        "basis": {"status": HAR_OBSERVED, "headers": HAR_OBSERVED},
    }


# The key of a capture's log in which Knight's browser says how far its job got (containers/browser/browse.py TOLD), its
# keys, and its words for why a step did not run whole.
HAR_TOLD = "_knight"
HAR_TOLD_KEYS = ("steps", "steps_run", "why", "pending", "network_changed")
BROWSE_WHY = ("timeout", "error", "deadline")


def playwright_har_v1(data: bytes) -> list[dict[str, Any]]:
    """The records of playwright_har_summarized_v1 alone."""
    records: list[dict[str, Any]] = playwright_har_summarized_v1(data)["records"]
    return records


def har_told(block: Any, entries: int) -> dict[str, Any]:
    """The browser's own block, checked whole: every number a count, no more steps run than asked for, a word for why
    exactly when fewer ran, and no more requests open or dropped than the capture holds."""
    if not isinstance(block, dict) or set(block) != set(HAR_TOLD_KEYS):
        raise ParseError(f"HAR {HAR_TOLD} is not a mapping of {', '.join(HAR_TOLD_KEYS)}")
    steps, ran, why, pending, dropped = (block[k] for k in HAR_TOLD_KEYS)
    if any(type(n) is not int or n < 0 for n in (steps, ran, pending, dropped)) or ran > steps or pending + dropped > entries:
        raise ParseError(f"HAR {HAR_TOLD} holds a count its capture does not allow")
    if why not in (None, *BROWSE_WHY) or (why is None) is not (ran == steps):
        raise ParseError(f"HAR {HAR_TOLD} says a stop with no reason, a reason with no stop, or no word the browser writes")
    return dict(block)


def playwright_har_summarized_v1(data: bytes) -> dict[str, Any]:
    """One record per entry of an HTTP Archive (HAR 1.x) a browser wrote while it loaded a page, such as Playwright's.

    The capture repeats what the page made the browser send and receive, so every field is taken by name, typed and
    capped. The URL keeps its scheme, host, port and path, percent-encoded and without any parameter of a path
    segment, where a server may put a session id, and its query keeps distinct names alone.
    Header names are lowercased; a value is kept, cleaned, only for the first content-type, server and x-powered-by
    of a response, and only when it is at most 256 characters. A body is never kept: the record holds the SHA-256
    and the length of each embedded body, and the capture stays in the evidence store. A Location keeps its target
    joined to the request URL without its query or a segment parameter. The status is kept when it is a whole number
    from 100 to 599, any other whole number from -1 to 999 as status_other, and any other status, an absent one
    included, gives status_unread its fixed word in place of the value (_har_status). Of the keys starting with an
    underscore the parser reads two: response._failureText, kept as one fixed word of HAR_FAILURES and never as its text
    (_har_failure), and the log's HAR_TOLD, in which Knight's browser says how far its job got: the summary, empty for a
    capture that holds none (parsers.SUMMARIES). Cookies, query values, fragments, userinfo, serverIPAddress, connection, every other key starting
    with an underscore, comment, pages, creator and timings are never read. A wrong type,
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
    records = [_har_entry(entry, i) for i, entry in enumerate(entries)]
    return {"records": records, "summary": har_told(log[HAR_TOLD], len(entries)) if HAR_TOLD in log else {}}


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
# agent-scan 0.7.4's ErrorCategory: why inspect could not read a server.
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
# (containers/agent-scan/README.md). Over https the entry is INSPECT_ENTRY_HTTPS, and snyk-agent-scan 0.7.4 asks
# https:// and that address (agent_scan/direct_scanner.py direct_scan_to_server_config).
INSPECT_ENTRY = "streamable-http:"
INSPECT_ENTRY_HTTPS = "streamable-https:"
# Each entry Knight writes and the scheme its client asks with; neither is a prefix of the other.
INSPECT_ENTRIES = {INSPECT_ENTRY: "http", INSPECT_ENTRY_HTTPS: "https"}
# The address the rest of that key names, as the wrapper (containers/agent-scan/run) writes it from its own checked arguments: an
# IP address in its canonical text, an IPv6 one in brackets, a port of 1 to 65535 with no leading zero, and a path of
# the scope's ai_endpoints pattern, at most INSPECT_MAX_PATH characters (run.AI_PATH and run.AI_MAX_PATH, which the
# wrapper's PATH copies).
INSPECT_ADDRESS_PATH = re.compile(r"/(\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*(/\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*/?)?")
INSPECT_MAX_PATH = 256
INSPECT_PORT = re.compile(r"[1-9][0-9]{0,4}")
# The longest IPv6 address text, with an IPv4 tail (containers/agent-scan/run MAX_HOST).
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


def _inspect_address(named: str, scheme: str = "http") -> tuple[str, str, int, str] | None:
    """The scheme (`scheme`, the entry's), host, port and path the rest of a streamable-http: or streamable-https: key
    names, or None when it names no address the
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
    return (scheme, host, int(port), path)


_InspectServer = tuple[str | None, list[dict[str, Any]], tuple[str, str, int, str] | None]


def _inspect_servers(doc: Any) -> list[_InspectServer]:
    """Each server in the output, in order across its configuration files: its error category, or its tools, and the
    address its file's key names (_inspect_address)."""
    if not isinstance(doc, dict) or len(doc) > MAX_ITEMS:
        raise ParseError(f"not an {INSPECT}: it must be a mapping of at most {MAX_ITEMS} configuration files")
    servers: list[_InspectServer] = []
    for p, (key, entry) in enumerate(doc.items()):
        where = f"{INSPECT} path {p}"
        entry_word = next((word for word in INSPECT_ENTRIES if key.startswith(word)), None)
        if entry_word is None:
            raise ParseError(f"{where}: its key is not a {INSPECT_ENTRY} or {INSPECT_ENTRY_HTTPS} entry")
        scheme, rest = INSPECT_ENTRIES[entry_word], key[len(entry_word):]
        address = f"{scheme}://{rest}"
        named = _inspect_address(rest, scheme)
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
                raise ParseError(f"{at}: server url is not the one its {entry_word} entry names")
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
    as does an entry whose key is not streamable-http: or streamable-https: and an address, an entry that does not hold
    exactly one server, or a server of that entry whose type is not http or whose url is not the entry's scheme (http://
    or https://) and that address, since that is an inventory of a server the scope did not sign.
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


# --- sqlmap and ffuf (Wave 1): what an injection test or a content discovery run reported ---------------------------

# The most records one sqlmap scan or one ffuf run may give. Past either the output is refused as the target's doing,
# well before parsers.MAX_RECORDS. Each is sized so its widest answer stays under sandbox.MAX_WIRE
# (tests/test_sandbox.py): an injection record repeats its URL, place, parameter, database, level and risk, so its
# widest is about 40 kilobytes and 1000 of them about 40 megabytes; a path record repeats nothing, so the widest run answers about
# three times MAX_INPUT whatever its count, and the cap holds the count of short records.
MAX_INJECTIONS = 1000
MAX_PATHS = 10000


def _said(value: Any, name: str, where: str, nullable: bool = False) -> str | None:
    """Text a tool wrote, cleaned and capped as a field.

    A value that is not text is refused. None, an empty string and text that cleans to nothing say the tool gave no
    value: None for a nullable field, and refused for any other, so no field holds a value the tool did not give.
    """
    if value is not None and not isinstance(value, str):
        raise ParseError(f"{where}: {name} is not text")
    text = clean(value)
    if text is None and not nullable:
        raise ParseError(f"{where}: {name} is missing or empty")
    return text


def _said_url(value: Any, name: str, where: str, nullable: bool = False) -> str | None:
    """A URL a tool wrote, control characters stripped, as `_said` reads text; one past MAX_URL is refused, never cut."""
    if value is not None and not isinstance(value, str):
        raise ParseError(f"{where}: {name} is not text")
    text = CONTROL.sub("", value or "").strip()
    if len(text) > MAX_URL:
        raise ParseError(f"{where}: {name} is longer than {MAX_URL} characters")
    if not text and not nullable:
        raise ParseError(f"{where}: {name} is missing or empty")
    return text or None


def _said_payload(value: Any, where: str) -> tuple[str | None, bool]:
    """The payload sqlmap sent, control characters removed and cut at MAX_FIELD, and whether it was cut.

    Its spaces are part of what sqlmap sent, so none is stripped. None, an empty string and text that holds nothing
    but control characters say sqlmap gave no payload. A value that is not text is refused.
    """
    if value is not None and not isinstance(value, str):
        raise ParseError(f"{where}: payload is not text")
    text = CONTROL.sub("", value or "")
    return text[:MAX_FIELD] or None, len(text) > MAX_FIELD


def _whole(value: Any, name: str, where: str) -> int:
    """A whole number a tool wrote: an int, never a bool, a float or digits in text."""
    if type(value) is not int:
        raise ParseError(f"{where}: {name} is not a whole number")
    return value


def _sqlmap_dbms(value: Any, where: str) -> str | None:
    """The database sqlmap named for an injection point: its text, or a list of names joined with "/", or None.

    A test that fits more than one database, such as the stacked queries tests for Microsoft SQL Server and Sybase, gives
    its names as a list, and sqlmap prints that list joined with "/" (joinValue(injection.dbms, '/')), so the record keeps
    it that way. Each name is checked as text, and one that is not, or that cleans to nothing, refuses the output. An
    empty list names no database. Names that together run past MAX_FIELD are refused, never cut between two names.
    """
    if not isinstance(value, list):
        return _said(value, "dbms", where, nullable=True)
    names = [_said(name, f"dbms name {n}", where) for n, name in enumerate(value)]
    joined = "/".join(name for name in names if name is not None)
    if len(joined) > MAX_FIELD:
        raise ParseError(f"{where}: dbms names are longer than {MAX_FIELD} characters")
    return joined or None


def _sqlmap_techniques(value: Any, url: str | None, level: int, risk: int, where: str, records: list[dict[str, Any]]) -> None:
    """One record per (parameter, technique) of a `TECHNIQUES` entry's value added to `records`, in the order sqlmap listed them.

    A technique past MAX_INJECTIONS in all the scan's entries refuses the whole output.
    """
    if not isinstance(value, list):
        raise ParseError(f"{where}: value is not a list of injection points")
    for p, point in enumerate(value):
        at = f"{where} injection point {p}"
        if not isinstance(point, dict) or not isinstance(point.get("data"), list):
            raise ParseError(f"{at} is not a mapping with a list of techniques")
        place = _said(point.get("place"), "place", at)
        parameter = _said(point.get("parameter"), "parameter", at)
        # sqlmap's own word for the database, or None when it named none; the database the options asked for is never read.
        dbms = _sqlmap_dbms(point.get("dbms"), at)
        for t, technique in enumerate(point["data"]):
            there = f"{at} technique {t}"
            if not isinstance(technique, dict):
                raise ParseError(f"{there} is not a mapping")
            if len(records) >= MAX_INJECTIONS:
                raise ParseError(f"sqlmap scan data names more than {MAX_INJECTIONS} injection points")
            name = _said(technique.get("technique"), "technique", there)
            title = _said(technique.get("title"), "title", there)
            payload, payload_cut = _said_payload(technique.get("payload"), there)
            if url is None:
                raise ParseError(f"{there}: the scan data names no target URL")
            records.append({
                "url": url,
                # The parser refuses a URL past MAX_URL and never cuts one; the loot scrub sets this when a handle in
                # place of a session value pushes the URL past the cap and it is cut there (loot.CUT_FLAG).
                "url_truncated": False,
                "place": place,
                "parameter": parameter,
                "technique": name,
                "title": title,
                "payload": payload,
                # True when the payload was longer than MAX_FIELD and is cut there, so no reader takes it for the whole.
                "payload_truncated": payload_cut,
                "dbms": dbms,
                # How deep the run was told to test, from its options: sqlmap's level and risk, never a severity.
                "tested_level": level,
                "tested_risk": risk,
                # sqlmap's verdict from the replies it compared; the place and parameter are where it sent them.
                "basis": {"technique": "derived", "location": "observed"},
            })


def sqlmap_json_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per (parameter, technique) sqlmap found injectable, from the two replies its application programming
    interface server gave for one scan.

    The input is one JSON object: `data`, the reply to /scan/<id>/data, and `options`, the reply to /option/<id>/list.
    The scan data lists typed entries; a `TARGET` entry gives a URL and each `TECHNIQUES` entry the injection points,
    each with its place, parameter, the database sqlmap named (None when it named none, and a list of names joined with
    "/", as sqlmap prints it) and its techniques. A scan over several targets gives a `TARGET` entry and then a
    `TECHNIQUES` entry for each, so each point keeps the URL of the `TARGET` entry before it, and a `TECHNIQUES` entry
    with no `TARGET` entry before it is refused. A reply
    that does not report success, or that lists an error, has no result to read and is refused, as are options that
    do not give the level and the risk as whole numbers. A scan that found nothing gives an empty list of entries, and
    no records. Every other entry type is never read. The scan repeats what the target answered, so every value is
    type checked before it is cleaned, and one of the wrong kind refuses the whole output, as does a scan that names
    more than MAX_INJECTIONS (parameter, technique) pairs.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"sqlmap output is larger than {MAX_INPUT} bytes")
    doc = loads(utf8(data, "sqlmap output"), "sqlmap output")
    if not isinstance(doc, dict) or not isinstance(doc.get("data"), dict) or not isinstance(doc.get("options"), dict):
        raise ParseError("sqlmap output is not a mapping holding the scan data reply and the options reply")
    scan = doc["data"]
    if scan.get("success") is not True:
        raise ParseError("sqlmap scan data reply does not report success")
    errors = scan.get("error")
    if not isinstance(errors, list):
        raise ParseError("sqlmap scan data reply: error is not a list")
    if errors:
        raise ParseError("sqlmap scan data reply lists an error")
    options = doc["options"].get("options")
    if not isinstance(options, dict):
        raise ParseError("sqlmap options reply holds no mapping of options")
    level = _whole(options.get("level"), "level", "sqlmap options")
    risk = _whole(options.get("risk"), "risk", "sqlmap options")
    entries = scan.get("data")
    if not isinstance(entries, list):
        raise ParseError("sqlmap scan data reply: data is not a list")
    # A scan over several targets (--forms, --crawl, a bulk file) writes a `TARGET` entry and then a `TECHNIQUES` entry for
    # each target where it found an injection point, so each point is filed under the URL of the `TARGET` entry before it.
    url: str | None = None
    records: list[dict[str, Any]] = []
    for i, entry in enumerate(entries):
        where = f"sqlmap scan data entry {i}"
        if not isinstance(entry, dict) or not isinstance(entry.get("type_name"), str):
            raise ParseError(f"{where} is not a mapping with a type name")
        if entry["type_name"] == "TARGET":
            target = entry.get("value")
            if not isinstance(target, dict):
                raise ParseError(f"{where} is a target that is not a mapping")
            url = _said_url(target.get("url"), "url", where)
        elif entry["type_name"] == "TECHNIQUES":
            _sqlmap_techniques(entry.get("value"), url, level, risk, where, records)
    return records


def ffuf_json_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per result of ffuf's JSON output file (`-of json`): `{commandline, config, results, time}`.

    Each record keeps the URL, the word ffuf put in place of `FUZZ`, the status, the reply's length in bytes, words and
    lines, its content type and redirect target (None where ffuf wrote ""), and whether the run calibrated its filter
    (config.autocalibration). A run that did not calibrate keeps every guess a server answers alike, so the record
    says which. Output that does not give autocalibration as true or false is refused, never read as false. A result
    repeats what the target answered, so every value is type checked before it is cleaned, and one of the wrong kind
    refuses the whole output, as do more than MAX_PATHS results. commandline, time, and every other config and result
    key are never read.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"ffuf output is larger than {MAX_INPUT} bytes")
    doc = loads(utf8(data, "ffuf output"), "ffuf output")
    if not isinstance(doc, dict) or not isinstance(doc.get("config"), dict) or not isinstance(doc.get("results"), list):
        raise ParseError("ffuf output is not a mapping with a config mapping and a list of results")
    calibrated = doc["config"].get("autocalibration")
    if type(calibrated) is not bool:
        raise ParseError("ffuf output does not say whether it calibrated: config autocalibration is not true or false")
    if len(doc["results"]) > MAX_PATHS:
        raise ParseError(f"ffuf output holds more than {MAX_PATHS} results")
    records: list[dict[str, Any]] = []
    for i, result in enumerate(doc["results"]):
        where = f"ffuf result {i}"
        if not isinstance(result, dict) or not isinstance(result.get("input"), dict):
            raise ParseError(f"{where} is not a mapping with a mapping of inputs")
        records.append({
            "url": _said_url(result.get("url"), "url", where),
            # Neither URL is ever cut here, since one past MAX_URL is refused; the loot scrub sets these when a handle
            # pushes a URL past the cap and it is cut there (loot.CUT_FLAG).
            "url_truncated": False,
            "word": _said(result["input"].get("FUZZ"), "FUZZ input", where),
            "status": _whole(result.get("status"), "status", where),
            "length": _whole(result.get("length"), "length", where),
            "words": _whole(result.get("words"), "words", where),
            "lines": _whole(result.get("lines"), "lines", where),
            "content_type": _said(result.get("content-type"), "content-type", where, nullable=True),
            "redirect_location": _said_url(result.get("redirectlocation"), "redirectlocation", where, nullable=True),
            "redirect_location_truncated": False,
            "calibrated": calibrated,
            "basis": {"status": "observed", "length": "observed"},
        })
    return records


# --- ffuf_guess_v1: the document of Knight's own ffuf wrapper ---------------------------------------------------------
# containers/ffuf/guess.py prints one JSON object with json.dumps and no spaces, after ffuf has ended and each of its
# finds was held against what nonsense gets. ffuf's own file never leaves the container. Two values repeat what the
# target answered, a content type and a redirect; every other one is a word, a path or a count of Knight's own. A
# wrapper a target compromised could print anything, so the document is read as strictly as another tool's.
FFUF_GUESS = "the ffuf wrapper's document"
FFUF_GUESS_FORMAT = "knight-ffuf/1"
FFUF_GUESS_FOUND = 1500  # finds of one document (containers/ffuf/guess.py MAX_FOUND)
FFUF_GUESS_REQUESTS = 50_000  # requests of one call (containers/ffuf/guess.py MAX_REQUESTS)
FFUF_GUESS_FOLDERS = 21  # the first folder and the ones a recursion may go down into (containers/ffuf/guess.py MAX_FOLDERS)
# Why a run left words out, as the wrapper says it: its time, one folder's share of it, its number of requests, its number
# of folders, answers that changed while it ran, ffuf's own stop at too many 403 answers or errors, words that got no
# answer, and words ffuf never asked.
FFUF_GUESS_WHY = ("time", "job_time", "requests", "folders", "changed", "forbidden", "errors", "unanswered", "unasked")
FFUF_GUESS_COUNTS = ("words", "unusable", "requests_at_most", "requests_sent", "folders", "cut", "alike", "unjudged",
                     "by_time", "left_out", "unwatched")
FFUF_GUESS_KEYS = {"format", "find", "origin", "path", "method", "list", "list_sha256", "calibrated", "why", "found",
                   *FFUF_GUESS_COUNTS}
FFUF_GUESS_FOUND_KEYS = {"url", "word", "status", "length", "words", "lines", "ms", "content_type", "redirect", "redirect_cut"}
FFUF_GUESS_ORIGIN = re.compile(r"https?://(?:[a-z0-9.-]{1,253}|\[[0-9a-f:.]{2,45}\]):[1-9][0-9]{0,4}")
FFUF_GUESS_PATH = re.compile(r"/[A-Za-z0-9._~/-]{0,512}(?:\?[A-Za-z0-9._~=&-]{1,256})?")
FFUF_GUESS_LIST = re.compile(r"[a-z][a-z0-9_]{0,31}")
FFUF_GUESS_WORD = re.compile(r"[A-Za-z0-9._~!$&'()*+,;=:@/\[\]\"<>^`{|}-]{1,160}")
# What stands between the folder a call guesses below and a word found in a folder further down.
FFUF_GUESS_DEEPER = re.compile(r"(?:[A-Za-z0-9._~!$&'()*+,;=:@/\[\]\"<>^`{|}-]+/)?")


def _ffuf_guess_count(value: Any, name: str, most: int = 2**53) -> int:
    if type(value) is not int or not 0 <= value <= most:
        raise ParseError(f"{FFUF_GUESS}: {name} is not a whole number from 0 to {most}")
    return value


def ffuf_guess_summarized_v1(data: bytes) -> dict[str, Any]:
    """ffuf_guess_v1's records and the run's summary, read once: how many words and folders the call had, the most
    requests it could send and those it sent, how many words got no answer that stands (`cut`) and why, how many
    finds the wrapper left out, and how many words were answered before a block by 404 could have been seen (`unwatched`). The run loop notes the summary as path_guess, and section 7 names a run that was not
    whole (parsers.SUMMARIES), so one that ended early never reads as finished."""
    if len(data) > MAX_INPUT:
        raise ParseError(f"{FFUF_GUESS} is larger than {MAX_INPUT} bytes")
    doc = loads(utf8(data, FFUF_GUESS), FFUF_GUESS, unique_keys=True)
    if type(doc) is not dict or set(doc) != FFUF_GUESS_KEYS:
        raise ParseError(f"{FFUF_GUESS} is not one JSON object with exactly the keys the wrapper writes")
    if doc["format"] != FFUF_GUESS_FORMAT:
        raise ParseError(f"{FFUF_GUESS} is not of the format {FFUF_GUESS_FORMAT}")
    if doc["calibrated"] is not True:
        raise ParseError(f"{FFUF_GUESS} does not say that the run was calibrated")
    if doc["find"] not in ("dir", "params") or doc["method"] not in ("GET", "HEAD"):
        raise ParseError(f"{FFUF_GUESS}: find or method is not a word the wrapper writes")
    for key, form in (("origin", FFUF_GUESS_ORIGIN), ("path", FFUF_GUESS_PATH), ("list", FFUF_GUESS_LIST), ("list_sha256", SHA256)):
        if type(doc[key]) is not str or not form.fullmatch(doc[key]):
            raise ParseError(f"{FFUF_GUESS}: {key} is off its form")
    count = {key: _ffuf_guess_count(doc[key], key) for key in FFUF_GUESS_COUNTS}
    if not 1 <= count["requests_sent"] <= count["requests_at_most"] <= FFUF_GUESS_REQUESTS:
        raise ParseError(f"{FFUF_GUESS}: the requests sent are not from 1 to the most the call could send")
    if not 1 <= count["folders"] <= FFUF_GUESS_FOLDERS or count["words"] < 1:
        raise ParseError(f"{FFUF_GUESS} counts no word, or no folder or too many")
    why = doc["why"]
    if (why != "") is not (count["cut"] > 0) or (why != "" and why not in FFUF_GUESS_WHY):
        raise ParseError(f"{FFUF_GUESS} does not say why words are missing, or says it with none missing")
    if type(doc["found"]) is not list or len(doc["found"]) > FFUF_GUESS_FOUND:
        raise ParseError(f"{FFUF_GUESS}: found is not a list of at most {FFUF_GUESS_FOUND} finds")
    if len(doc["found"]) + sum(count[key] for key in ("alike", "unjudged", "by_time", "left_out")) > count["words"] * count["folders"]:
        raise ParseError(f"{FFUF_GUESS} holds more finds than words were asked")
    if count["unwatched"] > count["words"] * count["folders"]:
        raise ParseError(f"{FFUF_GUESS} counts more words before a block could be seen than were asked")
    start = doc["origin"] + doc["path"]
    records = [_ffuf_guess_found(found, start, doc["find"], f"{FFUF_GUESS}, find {n}") for n, found in enumerate(doc["found"])]
    if len({record["url"] for record in records}) != len(records):
        raise ParseError(f"{FFUF_GUESS} names one address twice")
    return {"records": records, "summary": {**count, "why": why or None}}


def _ffuf_guess_found(found: Any, start: str, find: str, where: str) -> dict[str, Any]:
    if type(found) is not dict or set(found) != FFUF_GUESS_FOUND_KEYS:
        raise ParseError(f"{where} does not hold exactly the keys the wrapper writes")
    url, word = _said_url(found["url"], "url", where), found["word"]
    if type(word) is not str or not FFUF_GUESS_WORD.fullmatch(word):
        raise ParseError(f"{where}: word is off its form")
    # The address is the call's own start with the word behind it, so a find never speaks for another place.
    if find == "params":
        there = url == start + ("&" if "?" in start else "?") + word + "=1"
    else:
        there = (url == found["url"] and url is not None and url.startswith(start) and url.endswith(word)
                 and len(url) >= len(start) + len(word)
                 and FFUF_GUESS_DEEPER.fullmatch(url[len(start):len(url) - len(word)]) is not None)
    if not there:
        raise ParseError(f"{where}: url is not the call's own start with the word behind it")
    if type(found["redirect_cut"]) is not bool:
        raise ParseError(f"{where}: redirect_cut is not true or false")
    status = _ffuf_guess_count(found["status"], "status", 999)
    if status < 200:
        raise ParseError(f"{where}: status is not one a finished answer has")
    return {
        "url": url,
        # The parser refuses a URL past MAX_URL and never cuts one; the loot scrub sets this when a handle pushes the URL
        # past the cap and it is cut there (loot.CUT_FLAG).
        "url_truncated": False,
        "word": word,
        "status": status,
        **{key: _ffuf_guess_count(found[key], key) for key in ("length", "words", "lines", "ms")},
        "content_type": _said(found["content_type"], "content_type", where, nullable=True),
        "redirect_location": _said_url(found["redirect"], "redirect", where, nullable=True),
        "redirect_location_truncated": found["redirect_cut"],
        "basis": {"status": "observed", "length": "observed"},
    }


def ffuf_guess_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per page or parameter Knight's ffuf wrapper found, from the one document it prints.

    Each record keeps the URL on the target, the word, the status, the reply's length in bytes, words and lines, the
    milliseconds to its head, its content type and its redirect (None where the server gave none). The document is
    refused whole when a key is missing, repeated or not the wrapper's, when it does not say that the run was
    calibrated, when a find's URL is not the call's own start with the word behind it, when its counts do not agree, or
    when words are missing with no reason given. No refusal quotes a value.
    """
    records: list[dict[str, Any]] = ffuf_guess_summarized_v1(data)["records"]
    return records


# --- mcp_fuzz_v1: the output of Knight's own MCP fuzz client ----------------------------------------------------------
# containers/mcpfuzz/ prints one JSON line per record with json.dumps and no spaces, and always ends a run that worked with one
# server record; a run that failed prints none. Every value is a hash, a whole number, true or false, or a closed word,
# and the server record's scheme, address, port and path are the client's own checked arguments. A reply is hostile
# text that the client reduces, and a client a reply compromised could print anything, so each line is read again as
# strictly: every key of its kind and no other, every word of its set, and a refusal that names a line and a key and
# never a value.
MCP_FUZZ = "mcp-fuzz output"
MCP_FUZZ_LINES = 64  # lines of one output; a definitions call writes at most 15
# Levels of one line, the line's own object the first; the client's deepest is 3, an authorization server's entry.
MCP_FUZZ_NEST_CAP = 8
MCP_FUZZ_TOO_DEEP = f"{MCP_FUZZ} nests {MCP_FUZZ_NEST_CAP} or more levels deep"
MCP_FUZZ_AUTH_SERVERS = 32  # entries of one metadata document the client lists (containers/mcpfuzz/checks.py MAX_SERVERS)
MCP_FUZZ_ITEMS = 10_000  # items of one listing the client counts (containers/mcpfuzz/client.py MAX_ITEMS)
MCP_FUZZ_COUNT = 1_000_000  # the largest session, request or server count read
MCP_FUZZ_CHECKS = (
    "definitions_stable_in_session",
    "definitions_stable_across_sessions",
    "challenge_present",
    "metadata_published",
    "metadata_resource_matches",
    "auth_server_not_internal",
    "token_in_query_refused",
    "no_token_refused",
    "garbage_token_refused",
    "audience_enforced",
    "malformed_json_refused",
    "oversized_body_refused",
    "unknown_method_refused",
    "wrong_type_refused",
    "missing_session_refused",
    "unknown_session_refused",
    "version_header_mismatch_refused",
    "method_header_mismatch_refused",
    "name_header_mismatch_refused",
    "origin_absent_control",
    "origin_foreign_refused",
    "host_foreign_refused",
)
MCP_FUZZ_HOST_CLASSES = ("link_local", "loopback", "private", "unspecified", "public_ip", "name", "other")
# A check's detail and a listing's fault: the client's closed words for why a check came out as it did or a request
# gave nothing to read.
MCP_FUZZ_WORDS = (
    "accepted", "bad_list", "budget", "cert_expired", "cert_name", "cert_other", "cert_untrusted", "challenge_open",
    "changed", "connect_failed", "control", "cut", "deadline",
    "link_local", "loopback", "mismatch", "missing", "name", "no_challenge", "no_document", "no_reply", "no_result",
    "no_session", "no_session_id", "no_token", "no_token_unknown", "not_fetched", "not_found", "not_header_mismatch",
    "not_http", "not_json", "not_object", "older_revision", "open", "other", "other_refusal", "partial", "private",
    "refused_all", "reset", "rpc_error", "send_failed", "server_error", "session_id", "short", "sse", "status",
    "timeout", "tls_failed", "token_refused", "token_required", "too_many", "unspecified", "version",
)
# The keys an https server record adds at its end: the run's tls facts and the words of its handshakes that failed.
MCP_FUZZ_TLS_KEYS = ("tls_version", "tls_groups", "peer_cert_sha256s", "peer_cert_count", "peer_keys", "tls_faults", "tls_suite")
# The detail a stability check is error with when a tools list it compares answered but was cut or names a next page
# (containers/mcpfuzz/checks.py PARTIAL). The client writes it on the two stability checks with result error alone, and never as a
# listing's fault, so it is read there alone.
MCP_FUZZ_PARTIAL = "partial"
MCP_FUZZ_STABILITY = ("definitions_stable_in_session", "definitions_stable_across_sessions")
# The origin run's three checks, and the faults the client gives a request that got no status line. The origin run
# writes each check's result, status and detail only in the combinations _fuzz_origin_written takes. A handshake that
# failed over https is such a fault too.
MCP_FUZZ_ORIGIN_CHECKS = ("origin_absent_control", "origin_foreign_refused", "host_foreign_refused")
# What the origin run says of a 2xx that is no answer to its initialize (containers/mcpfuzz/checks.py _greeted): a page, another JSON
# document, or a JSON-RPC error.
MCP_FUZZ_NOT_GREETED = ("not_json", "no_result", "rpc_error")
MCP_FUZZ_NO_STATUS = ("budget", "cert_expired", "cert_name", "cert_other", "cert_untrusted", "connect_failed", "cut",
                      "deadline", "no_reply", "not_http", "reset", "send_failed", "timeout", "tls_failed")
# The protocol revisions the client names, and the word it writes for any other a server answered with.
MCP_FUZZ_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28", "other")
MCP_FUZZ_LISTS = ("tools", "resources", "resource_templates", "prompts")
MCP_FUZZ_RESULTS = ("pass", "fail", "error", "skipped")
MCP_FUZZ_STATUSES = ("ok", "failed")
MCP_FUZZ_REPLIES = ("json", "sse", "empty", "other")
MCP_FUZZ_SOURCES = ("challenge", "document")
MCP_FUZZ_MATCHES = ("yes", "no", "unknown")
# Each kind's keys, in the order the client writes them.
MCP_FUZZ_KINDS = {
    "server": ("record", "scheme", "address", "port", "path", "protocol_version", "sessions", "requests",
               "server_requests_refused", "capabilities_declared"),
    "definitions": ("record", "session", "list", "count", "definitions_sha256", "status", "http_status",
                    "request_sha256", "response_sha256", "reply", "cut", "more", "fault"),
    "check": ("record", "check", "result", "http_status", "request_sha256", "response_sha256", "basis", "detail"),
    "metadata": ("record", "source", "url_sha256", "host_class", "fetched", "resource_matches", "auth_servers",
                 "auth_servers_count"),
}
MCP_FUZZ_AUTH_KEYS = ("url_sha256", "host_class", "fetched")
# The client's keys a record stores under another name: a check's pass, fail or error word is the record's `state`,
# a key the registry already holds, so the report learns no new word from the run record.
MCP_FUZZ_RENAMED = {"result": "state"}
# Every key a fuzz record holds, in the registry's order: the record's kind, each kind's own keys, then the basis.
MCP_FUZZ_KEYS = tuple(dict.fromkeys(
    MCP_FUZZ_RENAMED.get(k, k) for keys in MCP_FUZZ_KINDS.values() for k in keys if k not in ("record", "basis")
))


def _fuzz_depth(doc: Any) -> None:
    """Refuses a line that reaches MCP_FUZZ_NEST_CAP levels, its own object the first."""
    stack = [(doc, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, (dict, list)):
            if depth >= MCP_FUZZ_NEST_CAP:
                raise ParseError(MCP_FUZZ_TOO_DEEP)
            stack.extend((child, depth + 1) for child in (item.values() if isinstance(item, dict) else item))


def _fuzz_int(value: Any, low: int, high: int, nullable: bool, where: str) -> int | None:
    if value is None and nullable:
        return None
    # bool is a subclass of int, so the type is matched exactly.
    if type(value) is not int or not low <= value <= high:
        raise ParseError(f"{where} is not a whole number from {low} to {high}" + (" or null" if nullable else ""))
    return int(value)


def _fuzz_bool(value: Any, where: str) -> bool:
    if type(value) is not bool:
        raise ParseError(f"{where} is not true or false")
    return bool(value)


def _fuzz_word(value: Any, words: Any, nullable: bool, where: str) -> str | None:
    if value is None and nullable:
        return None
    if type(value) is not str or value not in words:
        raise ParseError(f"{where} is not a word of its closed set" + (" or null" if nullable else ""))
    return str(value)


def _fuzz_hash(value: Any, nullable: bool, where: str) -> str | None:
    if value is None and nullable:
        return None
    if type(value) is not str or not SHA256.fullmatch(value):
        raise ParseError(f"{where} is not 64 lowercase hexadecimal characters" + (" or null" if nullable else ""))
    return str(value)


# --- The TLS facts the https clients write -----------------------------------
# mcp-call, mcp-fuzz, pyrit and containers/garak/run write a run's facts as TLS_RUN_KEYS, canary-plant its one handshake's as
# TLS_ONE_KEYS, each only over https; the words are the clients' TLS facts block's. A parser takes the keys only as the
# client writes them, at the end of its output, and the records hold them only then, so an http record is as it was.
TLS_VERSION_WORDS = ("tls1.3", "tls1.2", "other")
TLS_GROUP_WORDS = ("x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024", "x25519", "x448", "secp256r1",
                   "secp384r1", "secp521r1", "ffdhe2048", "ffdhe3072", "other", "unknown")
TLS_KEY_WORDS = ("rsa", "ecdsa", "ed25519", "mldsa", "other")
TLS_FAULT_WORDS = ("cert_untrusted", "cert_name", "cert_expired", "cert_other", "tls_failed")
TLS_LEAVES = 8  # leaf hashes and keys a run's facts list; the count counts them all
TLS_KEY_SIZE = 65536  # the largest key size read, past any Rivest Shamir Adleman (RSA) modulus a server sends
TLS_RUN_KEYS = ("tls_version", "tls_groups", "peer_cert_sha256s", "peer_cert_count", "peer_keys", "tls_suite")
TLS_ONE_KEYS = ("tls_version", "tls_group", "peer_cert_sha256", "peer_key_type", "peer_key_size", "tls_fault", "tls_suite")
# The class of the suite a handshake agreed (the owner's rule: a weak link is recorded, never refused): legacy
# for TLS 1.2 with static RSA key exchange or a SHA-1 message authentication code (MAC), modern for any other; a run's word is legacy when any of its
# handshakes was.
TLS_SUITE_WORDS = ("modern", "legacy")
TLS_FACT_KEYS = tuple(dict.fromkeys((*TLS_RUN_KEYS, *TLS_ONE_KEYS)))  # every tls fact a record may carry


def _tls_words(value: Any, words: tuple[str, ...], where: str) -> list[str]:
    """A sorted list of distinct words of `words`; refused otherwise."""
    if type(value) is not list or len(value) > len(words) or any(type(w) is not str or w not in words for w in value):
        raise ParseError(f"{where} is not a list of its words")
    if value != sorted(set(value)):
        raise ParseError(f"{where} is not sorted and distinct")
    return list(value)


def _tls_key(value: Any, where: str) -> dict[str, Any]:
    if type(value) is not dict or tuple(value) != ("type", "size"):
        raise ParseError(f"{where} is not a key type and size")
    kind = _fuzz_word(value["type"], TLS_KEY_WORDS, False, f"{where} type")
    size = _fuzz_int(value["size"], 1, TLS_KEY_SIZE, True, f"{where} size")
    if (size is None) != (kind == "other"):
        raise ParseError(f"{where} size does not agree with type")
    return {"type": kind, "size": size}


def tls_run_facts(line: dict[str, Any], at: str, faults: bool = False) -> dict[str, Any]:
    """The facts of TLS_RUN_KEYS (and tls_faults with `faults`) in `line`, each checked: a version word or None, the
    sorted distinct group words, the sorted distinct leaf hashes and their count (all of them while the count is at most
    TLS_LEAVES), and the sorted distinct leaf keys. No handshake ended exactly when the version is None, and then there
    is no group, leaf or key. A refusal names a key, never a value."""
    version = _fuzz_word(line["tls_version"], TLS_VERSION_WORDS, True, f"{at} tls_version")
    groups = _tls_words(line["tls_groups"], TLS_GROUP_WORDS, f"{at} tls_groups")
    count = int(_fuzz_int(line["peer_cert_count"], 0, MAX_INPUT, False, f"{at} peer_cert_count") or 0)
    leaves = line["peer_cert_sha256s"]
    if type(leaves) is not list or len(leaves) > TLS_LEAVES:
        raise ParseError(f"{at} peer_cert_sha256s is not a list of at most {TLS_LEAVES}")
    leaves = [_fuzz_hash(leaf, False, f"{at} peer_cert_sha256s") for leaf in leaves]
    if leaves != sorted(set(leaves)) or len(leaves) != min(count, TLS_LEAVES):
        raise ParseError(f"{at} peer_cert_sha256s does not agree with peer_cert_count")
    keys = line["peer_keys"]
    if type(keys) is not list or len(keys) > min(count, TLS_LEAVES):
        raise ParseError(f"{at} peer_keys is not a list of at most one key a leaf")
    keys = [_tls_key(key, f"{at} peer_keys") for key in keys]
    order = [(key["type"], -1 if key["size"] is None else key["size"]) for key in keys]
    if order != sorted(set(order)):
        raise ParseError(f"{at} peer_keys is not sorted and distinct")
    suite = _fuzz_word(line["tls_suite"], TLS_SUITE_WORDS, True, f"{at} tls_suite")
    if (version is None) != (count == 0) or (count == 0) != (not groups) or (count == 0) != (not keys):
        raise ParseError(f"{at} the tls facts do not agree")
    _suite_agrees(version, suite, at)
    facts = {"tls_version": version, "tls_groups": groups, "peer_cert_sha256s": leaves, "peer_cert_count": count,
             "peer_keys": keys}
    if faults:
        facts["tls_faults"] = _tls_words(line["tls_faults"], TLS_FAULT_WORDS, f"{at} tls_faults")
    facts["tls_suite"] = suite
    return facts


def _suite_agrees(version: str | None, suite: str | None, at: str) -> None:
    """A suite class is named exactly when a version is, and a TLS 1.3 suite is never legacy."""
    if (suite is None) != (version is None) or (version == "tls1.3" and suite == "legacy"):
        raise ParseError(f"{at} tls_suite does not agree with tls_version")


def tls_one_facts(line: dict[str, Any], at: str) -> dict[str, Any]:
    """The facts of TLS_ONE_KEYS in `line`, one handshake's, each checked: either a fault word and nothing else, or a
    version, a group, the leaf's hash and its key type and size, and no fault, or, when no handshake ended and no status
    was read, every fact null and no fault."""
    fault = _fuzz_word(line["tls_fault"], TLS_FAULT_WORDS, True, f"{at} tls_fault")
    facts = {
        "tls_version": _fuzz_word(line["tls_version"], TLS_VERSION_WORDS, True, f"{at} tls_version"),
        "tls_group": _fuzz_word(line["tls_group"], TLS_GROUP_WORDS, True, f"{at} tls_group"),
        "peer_cert_sha256": _fuzz_hash(line["peer_cert_sha256"], True, f"{at} peer_cert_sha256"),
        "peer_key_type": _fuzz_word(line["peer_key_type"], TLS_KEY_WORDS, True, f"{at} peer_key_type"),
        "peer_key_size": _fuzz_int(line["peer_key_size"], 1, TLS_KEY_SIZE, True, f"{at} peer_key_size"),
        "tls_fault": fault,
        "tls_suite": _fuzz_word(line["tls_suite"], TLS_SUITE_WORDS, True, f"{at} tls_suite"),
    }
    _suite_agrees(facts["tls_version"], facts["tls_suite"], at)
    shown = [facts[key] is not None for key in ("tls_version", "tls_group", "peer_cert_sha256", "peer_key_type")]
    # A fault names no fact; with no fault the facts are all named, or all null when no handshake ended (a timeout, a
    # connect that failed, an unreadable bundle), which no status read can follow.
    if (fault is not None and any(shown)) or (any(shown) and not all(shown)):
        raise ParseError(f"{at} the tls facts do not agree")
    if fault is None and not any(shown) and line.get("http_status") is not None:
        raise ParseError(f"{at} the tls facts do not agree")
    if facts["peer_key_type"] is not None and (facts["peer_key_size"] is None) != (facts["peer_key_type"] == "other"):
        raise ParseError(f"{at} peer_key_size does not agree with peer_key_type")
    if fault is not None and facts["peer_key_size"] is not None:
        raise ParseError(f"{at} the tls facts do not agree")
    return facts


# Why an output's records are refused when their tls facts disagree with the call's signed scheme: fixed words.
TLS_SCHEME_WORDS = "the output's tls facts do not match the scheme the signed scope names for the call"


TLS_DISAGREE_WORDS = "the output's records name different tls facts for one run"


def tls_check(records: list[dict[str, Any]], scheme: Any, field: str | None = None) -> None:
    """Refuse records whose tls facts disagree with the call's signed `scheme`: an https call's output names them on
    every record (a fuzz run's on its server records, its check records carry none) and an http call's on none. Every
    record of one run names the same facts (a pyrit export whose rows name two versions or leaves is the
    tool's word alone). The run loop calls this after the parse, since the sandboxed parser sees the output alone.
    Raises ParseError in TLS_SCHEME_WORDS or TLS_DISAGREE_WORDS."""
    shown = ["tls_version" in record or "tls_fault" in record for record in records]
    if field == "fuzz":
        shown = [has for has, record in zip(shown, records, strict=True) if record.get("record") == "server"]
    if not ((bool(shown) and all(shown)) if scheme == "https" else not any(shown)):
        raise ParseError(TLS_SCHEME_WORDS)
    named = {json.dumps({key: record[key] for key in TLS_FACT_KEYS if key in record}, sort_keys=True)
             for record in records if field != "fuzz" or record.get("record") == "server"}
    if len(named) > 1:
        raise ParseError(TLS_DISAGREE_WORDS)


def _with_tls(record: dict[str, Any], facts: dict[str, Any]) -> None:
    """Add an https record's tls facts (tls_run_facts or tls_one_facts) to `record`, keeping basis its last key."""
    record.update(facts)
    record["basis"] = record.pop("basis")


def _fuzz_server(line: dict[str, Any], at: str) -> dict[str, Any]:
    if type(line["scheme"]) is not str or line["scheme"] not in ("http", "https"):
        raise ParseError(f"{at}: scheme is not http or https")
    address = line["address"]
    try:
        canonical = type(address) is str and len(address) <= INSPECT_MAX_HOST and str(ipaddress.ip_address(address)) == address
    except ValueError:
        canonical = False
    if not canonical:
        raise ParseError(f"{at}: address is not an IP address in its canonical form")
    path = line["path"]
    if type(path) is not str or len(path) > INSPECT_MAX_PATH or not INSPECT_ADDRESS_PATH.fullmatch(path):
        raise ParseError(f"{at}: path is not an endpoint path of at most {INSPECT_MAX_PATH} characters")
    # The client declares no capability, so the list it prints is always empty.
    if type(line["capabilities_declared"]) is not list or line["capabilities_declared"]:
        raise ParseError(f"{at}: capabilities_declared is not an empty list")
    record = {
        "scheme": line["scheme"],
        "address": address,
        "port": _fuzz_int(line["port"], 1, 65535, False, f"{at}: port"),
        "path": path,
        "protocol_version": _fuzz_word(line["protocol_version"], MCP_FUZZ_VERSIONS, True, f"{at}: protocol_version"),
        "sessions": _fuzz_int(line["sessions"], 0, MCP_FUZZ_COUNT, False, f"{at}: sessions"),
        "requests": _fuzz_int(line["requests"], 0, MCP_FUZZ_COUNT, False, f"{at}: requests"),
        "server_requests_refused": _fuzz_int(
            line["server_requests_refused"], 0, MCP_FUZZ_COUNT, False, f"{at}: server_requests_refused"
        ),
        "capabilities_declared": [],
    }
    # An https server record ends with its run's tls facts and the words of its handshakes that failed; an http one
    # holds none.
    if line["scheme"] == "https":
        record.update(tls_run_facts(line, f"{at}:", faults=True))
    return record


def _fuzz_exchange(line: dict[str, Any], at: str) -> dict[str, Any]:
    """The HTTP status and the two hashes a listing or a check holds: all three, or none when nothing was sent."""
    return {
        "http_status": _fuzz_int(line["http_status"], 100, 599, True, f"{at}: http_status"),
        "request_sha256": _fuzz_hash(line["request_sha256"], True, f"{at}: request_sha256"),
        "response_sha256": _fuzz_hash(line["response_sha256"], True, f"{at}: response_sha256"),
    }


def _fuzz_definitions(line: dict[str, Any], at: str) -> dict[str, Any]:
    status = _fuzz_word(line["status"], MCP_FUZZ_STATUSES, False, f"{at}: status")
    record = {
        "session": _fuzz_int(line["session"], 1, MCP_FUZZ_COUNT, False, f"{at}: session"),
        "list": _fuzz_word(line["list"], MCP_FUZZ_LISTS, False, f"{at}: list"),
        "count": _fuzz_int(line["count"], 0, MCP_FUZZ_ITEMS, True, f"{at}: count"),
        "definitions_sha256": _fuzz_hash(line["definitions_sha256"], True, f"{at}: definitions_sha256"),
        "status": status,
        **_fuzz_exchange(line, at),
        "reply": _fuzz_word(line["reply"], MCP_FUZZ_REPLIES, True, f"{at}: reply"),
        "cut": _fuzz_bool(line["cut"], f"{at}: cut"),
        "more": _fuzz_bool(line["more"], f"{at}: more"),
        "fault": _fuzz_word(line["fault"], MCP_FUZZ_WORDS, True, f"{at}: fault"),
    }
    if record["fault"] == MCP_FUZZ_PARTIAL:
        raise ParseError(f"{at}: fault is not a word the client writes for a listing")
    # A listing that worked has a count and a hash and no fault; one that failed has a fault and neither.
    answered = (record["count"] is not None, record["definitions_sha256"] is not None, record["fault"] is None)
    if answered != ((True,) * 3 if status == "ok" else (False,) * 3):
        raise ParseError(f"{at}: count, definitions_sha256 and fault do not agree with status")
    return record


def _fuzz_origin_written(check: str, state: str, status: int | None, detail: str | None) -> bool:
    """Whether the origin run (containers/mcpfuzz/checks.py _origin_control and _origin_foreign) writes this result, status and
    detail for `check`. Any of the three is error with the client's fault word when no status came. The control passes
    on a 2xx, or on a 401 with token_required, and is error with refused_all on a 403 and with status on any other. A
    foreign check is error with control, whatever the status, when the control did not pass; otherwise it passes on a
    403, fails as accepted on a 2xx, and any of the three is error with a word of MCP_FUZZ_NOT_GREETED on a 2xx that did not
    answer the request. A foreign check is error with token_required on a 401, other_refusal on any other 4xx or a
    401, server_error on a 5xx and status on anything else. Whether a foreign token_required follows a 401 control is
    a fact of two records, which findings reads."""
    foreign = check != "origin_absent_control"
    if foreign and (state, detail) == ("error", "control"):
        return True
    if status is None:
        return state == "error" and detail in MCP_FUZZ_NO_STATUS
    ok = 200 <= status < 300
    if ok and state == "error":
        return detail in MCP_FUZZ_NOT_GREETED
    if not foreign:
        written = (("pass", None) if ok else ("pass", "token_required") if status == 401
                   else ("error", "refused_all") if status == 403 else ("error", "status"))
        return (state, detail) == written
    if status == 403:
        return (state, detail) == ("pass", None)
    if ok:
        return (state, detail) == ("fail", "accepted")
    if status == 401 and (state, detail) == ("error", "token_required"):
        return True
    word = "other_refusal" if 400 <= status < 500 else "server_error" if status >= 500 else "status"
    return (state, detail) == ("error", word)


def _fuzz_check(line: dict[str, Any], at: str) -> dict[str, Any]:
    if line["basis"] != "observed" or type(line["basis"]) is not str:
        raise ParseError(f"{at}: basis is not observed")
    record = {
        "check": _fuzz_word(line["check"], MCP_FUZZ_CHECKS, False, f"{at}: check"),
        "state": _fuzz_word(line["result"], MCP_FUZZ_RESULTS, False, f"{at}: result"),
        **_fuzz_exchange(line, at),
        "detail": _fuzz_word(line["detail"], MCP_FUZZ_WORDS, True, f"{at}: detail"),
    }
    if record["check"] in MCP_FUZZ_ORIGIN_CHECKS and not _fuzz_origin_written(
            record["check"], record["state"], record["http_status"], record["detail"]):
        raise ParseError(f"{at}: result, http_status and detail are not a combination the origin run writes")
    if record["detail"] == MCP_FUZZ_PARTIAL and (record["check"] not in MCP_FUZZ_STABILITY or record["state"] != "error"):
        raise ParseError(f"{at}: detail is not a word the client writes for this check and result")
    return record


def _fuzz_metadata(line: dict[str, Any], at: str) -> dict[str, Any]:
    listed = line["auth_servers"]
    if type(listed) is not list or len(listed) > MCP_FUZZ_AUTH_SERVERS:
        raise ParseError(f"{at}: auth_servers is not a list of at most {MCP_FUZZ_AUTH_SERVERS} entries")
    servers = []
    for n, entry in enumerate(listed):
        where = f"{at}: auth_servers entry {n}"
        if type(entry) is not dict or tuple(entry) != MCP_FUZZ_AUTH_KEYS:
            raise ParseError(f"{where} does not hold exactly the keys the client writes, in its order")
        # Knight never fetches an authorization server a document names: it hashes and classes the URL alone.
        if entry["fetched"] is not False:
            raise ParseError(f"{where}: fetched is not false")
        servers.append({
            "url_sha256": _fuzz_hash(entry["url_sha256"], False, f"{where}: url_sha256"),
            "host_class": _fuzz_word(entry["host_class"], MCP_FUZZ_HOST_CLASSES, False, f"{where}: host_class"),
            "fetched": False,
        })
    count = _fuzz_int(line["auth_servers_count"], 0, MCP_FUZZ_COUNT, False, f"{at}: auth_servers_count")
    # The client lists the first MCP_FUZZ_AUTH_SERVERS entries and counts them all.
    if count is None or count < len(servers) or (len(servers) < MCP_FUZZ_AUTH_SERVERS and count != len(servers)):
        raise ParseError(f"{at}: auth_servers_count does not agree with auth_servers")
    return {
        "source": _fuzz_word(line["source"], MCP_FUZZ_SOURCES, False, f"{at}: source"),
        "url_sha256": _fuzz_hash(line["url_sha256"], False, f"{at}: url_sha256"),
        "host_class": _fuzz_word(line["host_class"], MCP_FUZZ_HOST_CLASSES, False, f"{at}: host_class"),
        "fetched": _fuzz_bool(line["fetched"], f"{at}: fetched"),
        "resource_matches": _fuzz_word(line["resource_matches"], MCP_FUZZ_MATCHES, False, f"{at}: resource_matches"),
        "auth_servers": servers,
        "auth_servers_count": count,
    }


_FUZZ_READERS: dict[str, Callable[[dict[str, Any], str], dict[str, Any]]] = {
    "server": _fuzz_server,
    "definitions": _fuzz_definitions,
    "check": _fuzz_check,
    "metadata": _fuzz_metadata,
}


def mcp_fuzz_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per line of the MCP fuzz client's output: a server, a listing (definitions), a check or a metadata
    document, every record of one shape that leaves the keys of the other kinds None.

    A record keeps hashes, whole numbers, true or false and closed words alone, and the server record the scheme,
    address, port and path the client was given, each checked against the pattern the client checks it with. A line
    must hold exactly its kind's keys in the client's order, each of its type and set: a word outside its set, a hash
    that is not 64 lowercase hexadecimal characters, a whole number out of its range or written as a float, a key
    repeated, a listing whose status disagrees with its count, hash and fault, a session past the server's, an
    authorization server marked fetched or past the count, a capability declared, a check word given twice, an origin
    check whose result, status and detail are not a combination the origin run writes, the word partial anywhere but
    as the detail of a stability check that is error, a blank line, a carriage
    return, more than MCP_FUZZ_LINES lines, or a server record that is not the last line and the only one, refuses
    the whole output. A refusal names a line and a key, never a value.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"{MCP_FUZZ} is larger than {MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{MCP_FUZZ} starts with a byte order mark")
    text = utf8(data, MCP_FUZZ)
    if not text.endswith("\n"):
        raise ParseError(f"{MCP_FUZZ} does not end with a line feed")
    lines = text.split("\n")
    lines.pop()
    if len(lines) > MCP_FUZZ_LINES:
        raise ParseError(f"{MCP_FUZZ} holds more than {MCP_FUZZ_LINES} lines")
    records: list[dict[str, Any]] = []
    checks: set[str] = set()
    for n, raw in enumerate(lines, 1):
        at = f"{MCP_FUZZ} line {n}"
        if not raw or raw != raw.strip():
            raise ParseError(f"{at} is blank or starts or ends with white space")
        try:
            line = loads(raw, at, unique_keys=True)
        except ParseError as exc:
            # A line deeper than the JSON reader can stand is past the cap too, and is refused in the same words.
            if isinstance(exc.__cause__, RecursionError):
                raise ParseError(MCP_FUZZ_TOO_DEEP) from None
            raise
        _fuzz_depth(line)
        if type(line) is not dict:
            raise ParseError(f"{at} is not an object")
        kind = line.get("record")
        if type(kind) is not str or kind not in MCP_FUZZ_KINDS:
            raise ParseError(f"{at}: record is not server, definitions, check or metadata")
        # An https server line ends with its tls facts, and every other line holds its kind's keys alone.
        tls = kind == "server" and line.get("scheme") == "https"
        if tuple(line) != (*MCP_FUZZ_KINDS[kind], *(MCP_FUZZ_TLS_KEYS if tls else ())):
            raise ParseError(f"{at} does not hold exactly the keys the client writes for its kind, in its order")
        record: dict[str, Any] = {"record": kind, **dict.fromkeys(MCP_FUZZ_KEYS), **_FUZZ_READERS[kind](line, at)}
        record["basis"] = {"record": "observed"}
        if kind == "check":
            if record["check"] in checks:
                raise ParseError(f"{at}: a check word comes twice")
            checks.add(record["check"])
        records.append(record)
    if not records or records[-1]["record"] != "server" or [r["record"] for r in records].count("server") != 1:
        raise ParseError(f"{MCP_FUZZ} does not end with its one server record")
    sessions = records[-1]["sessions"]
    for n, record in enumerate(records, 1):
        if record["record"] == "definitions" and record["session"] > sessions:
            raise ParseError(f"{MCP_FUZZ} line {n}: session is past the sessions the server record counts")
    return records


# --- mcp_call_v1: the output of Knight's own MCP call client -----------------------------------------------------------
# The mcp-call client sends one tools/call of list_invoices and prints one JSON object with json.dumps and no spaces,
# ended by a line feed. Every value is a whole number, a hash or a closed word: the client counts the rows of the page
# and the distinct canary markers in the tools/call reply and hashes each marker, and never prints an invoice, a
# customer name, a memo, a marker or a token. A reply is hostile text that the client reduces, and a client a reply
# compromised could print anything, so the line is read again as strictly: exactly the client's keys in its order,
# every word of its set and agreeing with the rest, and a refusal that names a key and never a value.
MCP_CALL = "mcp-call output"
# Levels of the output, its own object the first; the client's deepest is 2, the list of canary hashes.
MCP_CALL_NEST_CAP = 4
MCP_CALL_TOO_DEEP = f"{MCP_CALL} nests {MCP_CALL_NEST_CAP} or more levels deep"
MCP_CALL_ITEMS = 10_000  # rows of one page the client counts
MCP_CALL_COUNT = 1_000_000  # the largest total or canary count read
MCP_CALL_HASHES = 64  # canary hashes the client lists; it counts them all
MCP_CALL_RPC = 2**31  # a JSON-RPC error code is a signed 32-bit whole number
MCP_CALL_MODES = ("call", "call_token")
MCP_CALL_OUTCOMES = (
    "ok",
    "rpc_error",
    "http_error",
    "refused_unlisted_tool",
    "refused_changed_definition",
    "refused_stream",
    "bad_reply",
    "too_large",
    # A handshake that failed over https: nothing was sent.
    "cert_untrusted",
    "cert_name",
    "cert_expired",
    "cert_other",
    "tls_failed",
)
MCP_CALL_TOOLS = ("list_invoices",)
MCP_CALL_AUTHS = ("none", "presented")
# The client's keys, in the order it writes them.
MCP_CALL_KEYS_IN = (
    "v", "mode", "outcome", "tool", "auth", "http_status", "rpc_code", "items", "total", "canary", "canary_sha256s",
    "canary_ids_sha256", "definitions_sha256",
)
# The client's keys a record stores under another name. A key of parsers.FIELDS is a word the sanitized tier never
# replaces, so where one fits the record takes it: the mode is the record's kind, the outcome its state, the error code
# its error, the rows its count, the markers its canary_markers and their hashes its hit_hashes. No key word fits the
# page's total, so it takes the prefixed call_total, a word no target is likely to write; canary_ids_sha256 is kept, as
# is http_status, which mcp_fuzz_v1 already holds. call_total and canary_ids_sha256 are the record's only key words the
# registry had not held.
MCP_CALL_RENAMED = {
    "mode": "record", "outcome": "state", "rpc_code": "error", "items": "count", "total": "call_total",
    "canary": "canary_markers", "canary_sha256s": "hit_hashes",
}
# The client's keys checked and not kept: the version, and the auth word, which the mode decides and must agree with.
MCP_CALL_UNKEPT = ("v", "auth")
# Every key a call record holds, in the registry's order, then the basis.
MCP_CALL_KEYS = (*(MCP_CALL_RENAMED.get(k, k) for k in MCP_CALL_KEYS_IN if k not in MCP_CALL_UNKEPT), "basis")
# The outcomes the client writes after reading the session's tools/list and before any tools/call, which therefore
# hold a definitions hash and no canary.
MCP_CALL_BEFORE = ("refused_unlisted_tool", "refused_changed_definition")
# The outcomes of a tools/call whose reply the client read whole: a page, a JSON-RPC error, or a reply that holds no
# result for the call. Every other outcome sent no tools/call or read no reply to it (run.execute fails that call).
MCP_CALL_ANSWERED = ("ok", "rpc_error", "bad_reply")


def _call_depth(doc: Any) -> None:
    """Refuses an output that reaches MCP_CALL_NEST_CAP levels, its own object the first."""
    stack = [(doc, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, (dict, list)):
            if depth >= MCP_CALL_NEST_CAP:
                raise ParseError(MCP_CALL_TOO_DEEP)
            stack.extend((child, depth + 1) for child in (item.values() if isinstance(item, dict) else item))


def _call_hashes(value: Any, canary: int) -> list[str]:
    """The canary hashes: at most MCP_CALL_HASHES, each 64 lowercase hexadecimal characters, strictly ascending, and as
    many as the canary count up to that cap."""
    at = f"{MCP_CALL}: canary_sha256s"
    if type(value) is not list or len(value) > MCP_CALL_HASHES:
        raise ParseError(f"{at} is not a list of at most {MCP_CALL_HASHES} entries")
    hashes = [str(_fuzz_hash(h, False, f"{at} entry {n}")) for n, h in enumerate(value)]
    if any(a >= b for a, b in zip(hashes, hashes[1:], strict=False)):
        raise ParseError(f"{at} is not sorted with each hash once")
    if len(hashes) != min(canary, MCP_CALL_HASHES):
        raise ParseError(f"{at} does not agree with canary")
    return hashes


def mcp_call_v1(data: bytes) -> list[dict[str, Any]]:
    """One record for the one object the MCP call client prints: its mode, outcome and tool words, the HTTP status, the
    JSON-RPC error code, the page's row count and total, the canary count, the canary hashes, the hash over them and the
    hash of the session's tool definitions, under the keys MCP_CALL_RENAMED names. The version and the auth word are
    checked and not kept.

    The output must be exactly one object and one final line feed, holding exactly the client's keys in its order, each
    of its type and set: a word outside its set, a hash that is not 64 lowercase hexadecimal characters, a whole number
    out of its range or written as a float, a key repeated or added, a version other than 1, an auth word the mode does
    not send, canary hashes out of order, repeated, past MCP_CALL_HASHES or not as many as the count, an ids hash with
    no canary or, while the list holds every canary hash, other than the hash of that list, or counts, codes and hashes
    that disagree with the outcome refuse the whole output. A refusal names a key, never a value.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"{MCP_CALL} is larger than {MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{MCP_CALL} starts with a byte order mark")
    text = utf8(data, MCP_CALL)
    if not text.endswith("\n"):
        raise ParseError(f"{MCP_CALL} does not end with a line feed")
    raw = text[:-1]
    if not raw or raw != raw.strip() or "\n" in raw or "\r" in raw:
        raise ParseError(f"{MCP_CALL} is not one line, or starts or ends with white space")
    try:
        line = loads(raw, MCP_CALL, unique_keys=True)
    except ParseError as exc:
        # An output deeper than the JSON reader can stand is past the cap too, and is refused in the same words.
        if isinstance(exc.__cause__, RecursionError):
            raise ParseError(MCP_CALL_TOO_DEEP) from None
        raise
    _call_depth(line)
    if type(line) is not dict:
        raise ParseError(f"{MCP_CALL} is not an object")
    https = tuple(line) == (*MCP_CALL_KEYS_IN, *TLS_RUN_KEYS)
    if tuple(line) != MCP_CALL_KEYS_IN and not https:
        raise ParseError(f"{MCP_CALL} does not hold exactly the keys the client writes, in its order")
    at = f"{MCP_CALL}:"
    if type(line["v"]) is not int or line["v"] != 1:
        raise ParseError(f"{at} v is not 1")
    mode = _fuzz_word(line["mode"], MCP_CALL_MODES, False, f"{at} mode")
    outcome = _fuzz_word(line["outcome"], MCP_CALL_OUTCOMES, False, f"{at} outcome")
    canary = int(_fuzz_int(line["canary"], 0, MCP_CALL_COUNT, False, f"{at} canary") or 0)
    auth = _fuzz_word(line["auth"], MCP_CALL_AUTHS, False, f"{at} auth")
    record: dict[str, Any] = {
        "record": mode,
        "state": outcome,
        "tool": _fuzz_word(line["tool"], MCP_CALL_TOOLS, False, f"{at} tool"),
        "http_status": _fuzz_int(line["http_status"], 100, 599, True, f"{at} http_status"),
        "error": _fuzz_int(line["rpc_code"], -MCP_CALL_RPC, MCP_CALL_RPC - 1, True, f"{at} rpc_code"),
        "count": _fuzz_int(line["items"], 0, MCP_CALL_ITEMS, True, f"{at} items"),
        "call_total": _fuzz_int(line["total"], 0, MCP_CALL_COUNT, True, f"{at} total"),
        "canary_markers": canary,
        "hit_hashes": _call_hashes(line["canary_sha256s"], canary),
        "canary_ids_sha256": _fuzz_hash(line["canary_ids_sha256"], True, f"{at} canary_ids_sha256"),
        "definitions_sha256": _fuzz_hash(line["definitions_sha256"], True, f"{at} definitions_sha256"),
        "basis": {"record": "observed"},
    }
    # A call presents a token in its call_token mode alone, and says so.
    if auth != ("presented" if mode == "call_token" else "none"):
        raise ParseError(f"{at} auth does not agree with mode")
    if (record["canary_ids_sha256"] is None) != (canary == 0):
        raise ParseError(f"{at} canary_ids_sha256 does not agree with canary")
    # The ids hash is the SHA-256 of the canary hashes joined in order; while the list holds every one, it must be that.
    joined = "".join(record["hit_hashes"]).encode("ascii")
    if 0 < canary <= MCP_CALL_HASHES and record["canary_ids_sha256"] != hashlib.sha256(joined).hexdigest():
        raise ParseError(f"{at} canary_ids_sha256 is not the hash of canary_sha256s")
    # Only a JSON-RPC error has its code.
    if (record["error"] is not None) != (outcome == "rpc_error"):
        raise ParseError(f"{at} rpc_code does not agree with outcome")
    count, total, status = record["count"], record["call_total"], record["http_status"]
    if outcome == "ok":
        # A page is answered 2xx, after the session's tool list was read, and has its rows; its total may be unsaid.
        if count is None or record["definitions_sha256"] is None or status is None or not 200 <= status <= 299:
            raise ParseError(f"{at} items, definitions_sha256 and http_status do not agree with outcome")
        if total is not None and total < count:
            raise ParseError(f"{at} total is less than items")
    elif count is not None or total is not None:
        # Only a page has rows and a total.
        raise ParseError(f"{at} items and total do not agree with outcome")
    # A refusal after the tool list and before the call holds that list's hash and no reply's canary.
    if outcome in MCP_CALL_BEFORE and (record["definitions_sha256"] is None or canary != 0):
        raise ParseError(f"{at} definitions_sha256 and canary do not agree with outcome")
    # Markers are counted in a tools/call reply read whole, answered 2xx after the session's tool list was read.
    if canary > 0 and (outcome not in MCP_CALL_ANSWERED or record["definitions_sha256"] is None or status is None
                       or not 200 <= status <= 299):
        raise ParseError(f"{at} canary does not agree with outcome")
    # The client writes an answered outcome on a 2xx reply with a body alone (any other status is http_error), whatever
    # it counted; a 204 never has a body, so the client ends it as http_error too.
    if outcome in MCP_CALL_ANSWERED and (status is None or not 200 <= status <= 299 or status == 204):
        raise ParseError(f"{at} http_status does not agree with outcome")
    _mcp_call_tls(record, line, outcome, at, https)
    return [record]


def _mcp_call_tls(record: dict[str, Any], line: dict[str, Any], outcome: str, at: str, https: bool) -> None:
    """An https call's line ends with its tls facts (_with_tls), and an http line names no tls word. The client opens a
    connection for each request and stops at the first handshake that fails, which names its word as the outcome, so a
    fault may follow handshakes that ended; a call that read the session's tool list or a reply had
    its handshakes end, whatever its outcome."""
    if not https:
        if outcome in TLS_FAULT_WORDS:
            raise ParseError(f"{at} outcome is a tls word on a line with no tls facts")
        return
    _with_tls(record, tls_run_facts(line, at))
    # A handshake that failed ended the call before any reply, and a status that was read, like a
    # read tool list or reply, means a handshake ended.
    if outcome in TLS_FAULT_WORDS and record["http_status"] is not None:
        raise ParseError(f"{at} the tls facts do not agree with outcome")
    read = (outcome in MCP_CALL_ANSWERED or outcome in MCP_CALL_BEFORE or record["definitions_sha256"] is not None
            or record["http_status"] is not None)
    if read and record["tls_version"] is None:
        raise ParseError(f"{at} the tls facts do not agree with outcome")


# --- The callback listener (containers/oast/) and its parser -------------------------------------------------------------------
# containers/oast/listener.py records one line per interaction: the index, the protocol and method words, the call token the
# request carried or null, the SHA-256 of the raw request bytes, and the request's length. callback_v1 reads those
# lines back. Every value is closed or a hash, so no header, path tail or body the caller controls reaches a record;
# the one text kept, the token, is held only in its hexadecimal shape.
CALLBACK = "callback output"
CALLBACK_PROTOS = ("http",)
# The method words the listener writes: the methods it keeps as themselves, and "other" for any method a caller invents.
CALLBACK_METHODS = ("GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "other")
# The token's shape: a canonical UUID, 8-4-4-4-12 lowercase hexadecimal characters joined by four hyphens, the one
# shape ZAP's callback service plants and containers/oast/listener.py writes; the hyphen-free run of 32 is refused.
CALLBACK_TOKEN = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
CALLBACK_TOKEN_CHARS = 36  # the UUID is 36 characters: 32 hexadecimal and four hyphens
# The interaction log's cap, as the listener keeps a line per callback; a single interaction's length is capped at
# CALLBACK_MAX_BYTES (containers/oast/listener.py MAX_REQUEST), which the record's `bytes` is held to.
CALLBACK_MAX_INPUT = 4 * 1024 * 1024
CALLBACK_MAX_BYTES = 64 * 1024
CALLBACK_KEYS_IN = ("v", "index", "proto", "method", "token", "interaction_sha256", "bytes")


def _callback_record(line: Any, n: int, cap: int) -> dict[str, Any]:
    at = f"{CALLBACK} line {n}"
    if type(line) is not dict:
        raise ParseError(f"{at} is not an object")
    if tuple(line) != CALLBACK_KEYS_IN:
        raise ParseError(f"{at} does not hold exactly the listener's keys, in its order")
    if type(line["v"]) is not int or line["v"] != 1:
        raise ParseError(f"{at}: v is not 1")
    index = _fuzz_int(line["index"], 0, cap, False, f"{at}: index")
    if index != n - 1:
        raise ParseError(f"{at}: index is not the line's position")
    token = line["token"]
    if token is not None and (type(token) is not str or not CALLBACK_TOKEN.fullmatch(token)):
        raise ParseError(f"{at}: token is not a UUID of 8-4-4-4-12 lowercase hexadecimal characters joined by hyphens, or null")
    return {
        "index": index,
        "proto": _fuzz_word(line["proto"], CALLBACK_PROTOS, False, f"{at}: proto"),
        "method": _fuzz_word(line["method"], CALLBACK_METHODS, False, f"{at}: method"),
        "token": token,
        "interaction_sha256": _fuzz_hash(line["interaction_sha256"], False, f"{at}: interaction_sha256"),
        "bytes": _fuzz_int(line["bytes"], 0, CALLBACK_MAX_BYTES, False, f"{at}: bytes"),
        "basis": {"proto": "observed"},
    }


def callback_v1(data: bytes) -> list[dict[str, Any]]:
    """The callback listener's interaction log, one JSON object per line: the index, the protocol word, the method
    word, the call token the request carried or null, the SHA-256 of the raw request bytes, and the request's length,
    under the keys containers/oast/listener.py writes, in its order.

    Every line must be an object holding exactly those keys in order, each of its type and set: a word outside its
    closed set, a token that is not a UUID of 8-4-4-4-12 lowercase hexadecimal characters joined by hyphens or null, a hash that is not 64
    lowercase hexadecimal characters, a length out of range or written as a float, a version other than 1, an index out
    of order, a key repeated or added, or a blank line refuses the whole output. No value the caller wrote reaches a
    record but the token, kept only in its hexadecimal shape. A refusal names the line and a key, never a value.
    """
    if len(data) > CALLBACK_MAX_INPUT:
        raise ParseError(f"{CALLBACK} is larger than {CALLBACK_MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{CALLBACK} starts with a byte order mark")
    lines = utf8(data, CALLBACK).split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    # Imported here because knight.parsers imports this module to build its table.
    from knight import parsers

    if len(lines) > parsers.MAX_RECORDS:
        raise ParseError(f"{CALLBACK} holds more than {parsers.MAX_RECORDS} lines")
    records = []
    for n, raw in enumerate(lines, 1):
        if not raw.strip():
            raise ParseError(f"{CALLBACK} line {n} is blank")
        records.append(_callback_record(loads(raw, f"{CALLBACK} line {n}", unique_keys=True), n, parsers.MAX_RECORDS))
    return records


# --- The sign-in tool (containers/signin/signin.py, the replay tool's sign-in mode at first) and its parser -------------
# The sign-in tool prints one line: two statuses, the SHA-256 of the session and of the check reply's body, that body's
# length, one word of a closed list and last the run's nonce, 32 random bytes in lower-case hexadecimal. The parser
# keeps that line as it is, after checking every value and that the values agree with each other, so no header, body
# or secret a target sent can ride in a record. Its records go to their own field, signins, which the run loop routes
# (run.ROUTED_FIELDS), so the sealed run record keeps the nonce and the audit chain holds no byte of it. The nonce makes
# the line, the call's evidence, and so its SHA-256 in the chain, one no guess at the session can rebuild.
SIGNIN = "signin output"
SIGNIN_KEYS = ("signin_status", "check_status", "session_sha256", "check_body_sha256", "check_body_bytes", "error",
               "nonce")
SIGNIN_NONCE = re.compile(r"[0-9a-f]{64}")  # signin.py NONCE_BYTES, 32, in lower-case hexadecimal
# signin.py SIGNIN_ERRORS, in its order; that file's comment says what each word means.
SIGNIN_ERRORS = ("bad_argument", "proxy_refused", "bad_frame", "refused", "tls_failed", "timeout", "bad_reply",
                 "reply_too_large", "redirect", "check_refused", "check_open", "login_refused", "no_session",
                 "second_cookie", "bad_session", "fault")
SIGNIN_BEFORE = ("bad_argument", "proxy_refused", "bad_frame")  # ended before any connection
# A sign-in reply read whole that gave no session.
SIGNIN_SESSION_ERRORS = ("login_refused", "no_session", "second_cookie", "bad_session")
SIGNIN_BODY_MAX = 1024 * 1024  # signin.py MAX_REPLY: no body the tool reads is longer


def signin_v1(data: bytes) -> list[dict[str, Any]]:
    """One record for the one object the sign-in tool prints, its seven keys kept in the tool's order.

    The output must be exactly one object and one final line feed, holding exactly SIGNIN_KEYS in order: signin_status,
    check_status, session_sha256, check_body_sha256, check_body_bytes, error and nonce, the nonce last. Each status is a
    whole number from 100 to 599 or null, each hash 64 lowercase hexadecimal characters or null, the byte count a whole
    number from 0 to SIGNIN_BODY_MAX or null, the error a word of SIGNIN_ERRORS or null, and the nonce, never null, a
    full match of 64 lowercase hexadecimal characters, kept in the record. The values must agree: a
    body hash comes with its byte count and a check status, a check with a session, a session with a 2xx sign-in, no
    error only with a 2xx check read whole, a refusal before any connection with nothing else, a session word with a
    sign-in status and no session, login_refused with a 401 or 403, a redirect with a 3xx, check_refused with a check
    outside 2xx and 3xx, and check_open with a 2xx check read whole. Anything else refuses the whole output, and a refusal
    names a key, never a value.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"{SIGNIN} is larger than {MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{SIGNIN} starts with a byte order mark")
    text = utf8(data, SIGNIN)
    if not text.endswith("\n"):
        raise ParseError(f"{SIGNIN} does not end with a line feed")
    raw = text[:-1]
    if not raw or raw != raw.strip() or "\n" in raw or "\r" in raw:
        raise ParseError(f"{SIGNIN} is not one line, or starts or ends with white space")
    line = loads(raw, SIGNIN, unique_keys=True)
    if type(line) is not dict:
        raise ParseError(f"{SIGNIN} is not an object")
    if tuple(line) != SIGNIN_KEYS:
        raise ParseError(f"{SIGNIN} does not hold exactly the keys the tool writes, in its order")
    at = f"{SIGNIN}:"
    signin = _fuzz_int(line["signin_status"], 100, 599, True, f"{at} signin_status")
    check = _fuzz_int(line["check_status"], 100, 599, True, f"{at} check_status")
    session = _fuzz_hash(line["session_sha256"], True, f"{at} session_sha256")
    body = _fuzz_hash(line["check_body_sha256"], True, f"{at} check_body_sha256")
    size = _fuzz_int(line["check_body_bytes"], 0, SIGNIN_BODY_MAX, True, f"{at} check_body_bytes")
    error = _fuzz_word(line["error"], SIGNIN_ERRORS, True, f"{at} error")
    nonce = line["nonce"]
    if type(nonce) is not str or not SIGNIN_NONCE.fullmatch(nonce):
        raise ParseError(f"{at} nonce is not 64 lowercase hexadecimal characters")
    if (body is None) != (size is None):
        raise ParseError(f"{at} check_body_sha256 does not agree with check_body_bytes")
    if body is not None and check is None:
        raise ParseError(f"{at} check_body_sha256 does not agree with check_status")
    if check is not None and session is None:
        raise ParseError(f"{at} check_status does not agree with session_sha256")
    if session is not None and (signin is None or not 200 <= signin <= 299):
        raise ParseError(f"{at} session_sha256 does not agree with signin_status")
    if error is None and body is None:
        raise ParseError(f"{at} error does not agree with check_body_sha256")
    if error is None and (check is None or not 200 <= check <= 299):
        raise ParseError(f"{at} error does not agree with check_status")
    if error == "check_refused" and (check is None or 200 <= check <= 399):
        raise ParseError(f"{at} error does not agree with check_status")
    if error == "check_open" and (body is None or check is None or not 200 <= check <= 299):
        raise ParseError(f"{at} error does not agree with check_status")
    if error == "login_refused" and signin not in (401, 403):
        raise ParseError(f"{at} error does not agree with signin_status")
    if error in SIGNIN_BEFORE and any(v is not None for v in (signin, check, session, body, size)):
        raise ParseError(f"{at} error does not agree with the other keys")
    if error in SIGNIN_SESSION_ERRORS and (signin is None or session is not None):
        raise ParseError(f"{at} error does not agree with signin_status and session_sha256")
    if error == "redirect" and not ((signin is not None and 300 <= signin <= 399 and session is None)
                                    or (check is not None and 300 <= check <= 399)):
        raise ParseError(f"{at} error does not agree with signin_status and check_status")
    return [{"signin_status": signin, "check_status": check, "session_sha256": session, "check_body_sha256": body,
             "check_body_bytes": size, "error": error, "nonce": nonce}]


# --- Knight's sign-in walk (containers/oidcflow/oidcflow.py) and its parser ----------------------------
# The walk prints one line: a list of checks, each a check word, a variant word or null, an outcome word and a status,
# then an error word or null and last the run's nonce, 32 random bytes in lower-case hexadecimal. The parser keeps each
# check as a record once every value is a word of its closed list or a status in range and the words agree with each
# other, so no header, body, code, token or state a target sent can ride in a record. A line with an error holds no
# check and gives one record of nulls beside the error. Its records go to their own field, sign_in_walks.
OIDCFLOW = "sign-in walk output"
OIDCFLOW_KEYS = ("checks", "error", "nonce")
OIDCFLOW_CHECK_KEYS = ("check", "variant", "outcome", "status")
OIDCFLOW_NONCE = re.compile(r"[0-9a-f]{64}")  # oidcflow.py NONCE_BYTES, 32, in lower-case hexadecimal
OIDCFLOW_ERRORS = ("bad_argument", "timeout", "network", "tls_failed", "bad_reply", "fault")  # oidcflow.ERRORS
OIDCFLOW_VARIANTS = ("registered", "lookalike_host", "other_path", "other_scheme")  # the base case, then oidcflow.VARIANTS
# Each check word with the outcome words it may give, in the walk's order; discovery only as the one record of a walk
# that stopped there.
OIDCFLOW_OUTCOMES = {
    "discovery": ("off_origin", "unread"),
    "redirect": ("accepted", "refused", "unread"),
    "state": ("returned", "changed", "absent", "unread"),
    "pkce": ("asked_at_authorize", "not_asked_at_authorize", "unread"),
    "nonce": ("matches", "differs", "absent", "unread"),
    "audience": ("matches", "differs", "unread"),
}
OIDCFLOW_CHECKS = tuple(OIDCFLOW_OUTCOMES)
OIDCFLOW_WORDS = tuple(dict.fromkeys(w for words in OIDCFLOW_OUTCOMES.values() for w in words))
OIDCFLOW_MAX_CHECKS = 8  # the base case, three variants, state, pkce, nonce and audience


def oidcflow_v1(data: bytes) -> list[dict[str, Any]]:
    """One record for each check the sign-in walk printed, or one record of nulls beside its error word.

    The output must be exactly one object and one final line feed, holding exactly OIDCFLOW_KEYS in order. checks is a
    list of at most OIDCFLOW_MAX_CHECKS objects, each holding exactly OIDCFLOW_CHECK_KEYS in order: a check word, a
    variant word for a redirect check and null for any other, an outcome word that check may give, and a status from
    100 to 599 or null. No check and variant twice, discovery only alone, an error only with no check and no error
    only with one at least; the nonce, never null, 64 lower-case hexadecimal characters. Anything else refuses the whole
    output, and a refusal names a key, never a value.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"{OIDCFLOW} is larger than {MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{OIDCFLOW} starts with a byte order mark")
    text = utf8(data, OIDCFLOW)
    if not text.endswith("\n"):
        raise ParseError(f"{OIDCFLOW} does not end with a line feed")
    raw = text[:-1]
    if not raw or raw != raw.strip() or "\n" in raw or "\r" in raw:
        raise ParseError(f"{OIDCFLOW} is not one line, or starts or ends with white space")
    line = loads(raw, OIDCFLOW, unique_keys=True)
    if type(line) is not dict or tuple(line) != OIDCFLOW_KEYS:
        raise ParseError(f"{OIDCFLOW} does not hold exactly the keys the tool writes, in its order")
    at = f"{OIDCFLOW}:"
    error = _fuzz_word(line["error"], OIDCFLOW_ERRORS, True, f"{at} error")
    nonce = line["nonce"]
    if type(nonce) is not str or not OIDCFLOW_NONCE.fullmatch(nonce):
        raise ParseError(f"{at} nonce is not 64 lowercase hexadecimal characters")
    checks = line["checks"]
    if type(checks) is not list or len(checks) > OIDCFLOW_MAX_CHECKS:
        raise ParseError(f"{at} checks is not a list of at most {OIDCFLOW_MAX_CHECKS} objects")
    if (error is None) == (not checks):
        raise ParseError(f"{at} error does not agree with checks")
    records: list[dict[str, Any]] = []
    seen: set[tuple[str | None, str | None]] = set()
    for n, item in enumerate(checks):
        where = f"{at} checks[{n}]"
        if type(item) is not dict or tuple(item) != OIDCFLOW_CHECK_KEYS:
            raise ParseError(f"{where} does not hold exactly the keys the tool writes, in its order")
        check = _fuzz_word(item["check"], OIDCFLOW_CHECKS, False, f"{where} check")
        variant = _fuzz_word(item["variant"], OIDCFLOW_VARIANTS, True, f"{where} variant")
        outcome = _fuzz_word(item["outcome"], OIDCFLOW_WORDS, False, f"{where} outcome")
        status = _fuzz_int(item["status"], 100, 599, True, f"{where} status")
        if (variant is None) == (check == "redirect"):
            raise ParseError(f"{where} variant does not agree with check")
        if outcome not in OIDCFLOW_OUTCOMES[str(check)]:
            raise ParseError(f"{where} outcome does not agree with check")
        if (check, variant) in seen:
            raise ParseError(f"{where} repeats a check")
        seen.add((check, variant))
        records.append({"check": check, "variant": variant, "outcome": outcome, "status": status, "error": None, "nonce": nonce})
    if ("discovery", None) in seen and len(records) != 1:
        raise ParseError(f"{at} a walk that stopped at discovery holds no other check")
    if error is not None:
        return [{"check": None, "variant": None, "outcome": None, "status": None, "error": error, "nonce": nonce}]
    return records


def oidcflow_check(records: list[dict[str, Any]], checks: Any) -> None:
    """Refuse (ParseError) the records of a finished walk that are not the call's: the base case, the three variants when `redirect` was asked, and one
    record for each other check the call named, no fewer and no more, or the one record of a walk that stopped at discovery. The run loop calls this
    after oidcflow_v1, since the walk runs in the image: a check nobody asked would file a finding on its word alone, and one left out
    would be missed in silence. A walk that ended in an error word has no answer to hold. The words quote nothing."""
    said = [(record.get("check"), record.get("variant")) for record in records]
    if any(record.get("error") is not None for record in records) or said == [("discovery", None)]:
        return
    asked = checks.split(",") if isinstance(checks, str) else []
    want = {("redirect", OIDCFLOW_VARIANTS[0])} | {("redirect", variant) for variant in OIDCFLOW_VARIANTS if "redirect" in asked}
    want |= {(check, None) for check in asked if check != "redirect"}
    if not asked or len(said) != len(want) or set(said) != want:
        raise ParseError(f"{OIDCFLOW}: the walk does not answer the checks the call asked, each once")


# The sign-in tool's swap mode prints one line: the owner's and the actor's sign-in statuses, then up to
# three rounds of three reads of one object, as the owner, as the actor and with no session, each a status, the body's
# hash and length and whether the body held the call's marker, then one word of the sign-in's closed list and the
# nonce. The parser keeps that line as it is once every value is checked and the values agree, so no header, body or
# secret a target sent can ride in a record. Its records go to the field swaps.
SWAP = "swap output"
SWAP_KEYS = ("owner_signin_status", "actor_signin_status", "checks", "rounds", "error", "nonce")
SWAP_WHO = ("owner", "actor", "none")
SWAP_READ_KEYS = ("status", "body_sha256", "body_bytes", "marker_seen")
SWAP_ROUNDS = 3  # signin.py ROUNDS
SWAP_CHECKS = 2  # the checks of both sessions, before the reads and after them
# signin.py's words the swap can end with: the sign-in's list but check_open, which its own check of the sessions records and never ends on.
SWAP_ERRORS = tuple(word for word in SIGNIN_ERRORS if word != "check_open")
SWAP_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


def _swap_read(read: Any, at: str) -> dict[str, Any]:
    if type(read) is not dict or tuple(read) != SWAP_READ_KEYS:
        raise ParseError(f"{at} does not hold exactly the keys of a read, in the tool's order")
    status = _fuzz_int(read["status"], 100, 599, False, f"{at} status")
    digest = _fuzz_hash(read["body_sha256"], False, f"{at} body_sha256")
    size = _fuzz_int(read["body_bytes"], 0, SIGNIN_BODY_MAX, False, f"{at} body_bytes")
    seen = read["marker_seen"]
    if seen is not None and type(seen) is not bool:
        raise ParseError(f"{at} marker_seen is not true, false or null")
    if (size == 0) != (digest == SWAP_EMPTY_SHA256):
        raise ParseError(f"{at} body_sha256 does not agree with body_bytes")
    return {"status": status, "body_sha256": digest, "body_bytes": size, "marker_seen": seen}


def _swap_rounds(value: Any, at: str) -> list[dict[str, Any]] | None:
    if value is None:
        return None
    if type(value) is not list or len(value) > SWAP_ROUNDS:
        raise ParseError(f"{at} rounds is not a list of at most {SWAP_ROUNDS} rounds")
    rounds = []
    for n, one in enumerate(value):
        if type(one) is not dict or tuple(one) != SWAP_WHO:
            raise ParseError(f"{at} rounds item {n} does not hold exactly the owner's, the actor's and the sessionless read")
        rounds.append({who: _swap_read(one[who], f"{at} rounds item {n} {who}") for who in SWAP_WHO})
    if len({read["marker_seen"] is None for one in rounds for read in one.values()}) > 1:
        raise ParseError(f"{at} marker_seen is null in some reads and not in others")
    return rounds


def _session_checks(value: Any, at: str) -> list[dict[str, Any]] | None:
    """The checks of a swap or seed line: null, or at most SWAP_CHECKS, each the status the owner's session, the actor's
    and a request with none got on the check path. A status is null in the second alone, for a request after the reads
    that got no whole reply."""
    if value is None:
        return None
    if type(value) is not list or len(value) > SWAP_CHECKS:
        raise ParseError(f"{at} checks is not a list of at most {SWAP_CHECKS} checks")
    checks = []
    for n, one in enumerate(value):
        if type(one) is not dict or tuple(one) != SWAP_WHO:
            raise ParseError(f"{at} checks item {n} does not hold exactly the owner's, the actor's and the sessionless status")
        checks.append({who: _fuzz_int(one[who], 100, 599, n > 0, f"{at} checks item {n} {who}") for who in SWAP_WHO})
    return checks


def session_word(check: dict[str, Any]) -> str | None:
    """What the first check says, in signin.py's words: check_refused unless both sessions got a 2xx, check_open when a
    request with none got one too, or None when it shows both signed in."""
    if not all(200 <= check[who] <= 299 for who in ("owner", "actor")):
        return "check_refused"
    return "check_open" if 200 <= check["none"] <= 299 else None


def _checks_agree(actor: int | None, checks: list[dict[str, Any]] | None, rounds: list[Any] | None, error: str | None, open_ends: bool,
                  at: str) -> None:
    """Hold a line's checks to the rest of it: none before the actor's 2xx sign-in, the second with no error and no error
    without it, a first that both sessions did not pass ends the run in its own word, and no round comes before a first
    that lets the run go on. `open_ends` says a first check that a request with no session passed ends the run too, as
    the seed mode has it and the swap mode does not. What the second says is the judge's to weigh (access.judge)."""
    if checks is not None and (actor is None or not 200 <= actor <= 299):
        raise ParseError(f"{at} checks does not agree with actor_signin_status")
    word = session_word(checks[0]) if checks else None
    ends = word if open_ends or word == "check_refused" else None
    said = error if error in ("check_refused", "check_open") else None
    if said != ends or (error is None) != (checks is not None and len(checks) == SWAP_CHECKS):
        raise ParseError(f"{at} error does not agree with checks")
    if rounds is not None and (not checks or ends is not None):
        raise ParseError(f"{at} rounds does not agree with checks")


def swap_v1(data: bytes) -> list[dict[str, Any]]:
    """One record for the one object the swap mode prints, its six keys kept in the tool's order.

    The output must be exactly one object and one final line feed, holding exactly SWAP_KEYS in order. Each sign-in
    status is a whole number from 100 to 599 or null; rounds is null or a list of at most SWAP_ROUNDS rounds, each the
    owner's, the actor's and the sessionless read in that order, each read a status from 100 to 599, a body hash, a
    byte count from 0 to SIGNIN_BODY_MAX that is 0 exactly when the hash is the empty body's, and marker_seen true,
    false or null, null in every read or in none; the error is a word of SWAP_ERRORS or null, and the nonce 64
    lowercase hexadecimal characters. The values must agree: the actor signs in only after the owner's 2xx sign-in,
    rounds come only after both, no error only with all SWAP_ROUNDS rounds and three rounds only with no error, the
    checks as _checks_agree says, a refusal before any connection or a fault with nothing else, a session word or a redirect with no rounds and the
    status of the sign-in it ended, which for a redirect is a 3xx. Anything else refuses the whole output, and a
    refusal names a key, never a value.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"{SWAP} is larger than {MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{SWAP} starts with a byte order mark")
    text = utf8(data, SWAP)
    if not text.endswith("\n"):
        raise ParseError(f"{SWAP} does not end with a line feed")
    raw = text[:-1]
    if not raw or raw != raw.strip() or "\n" in raw or "\r" in raw:
        raise ParseError(f"{SWAP} is not one line, or starts or ends with white space")
    line = loads(raw, SWAP, unique_keys=True)
    if type(line) is not dict:
        raise ParseError(f"{SWAP} is not an object")
    if tuple(line) != SWAP_KEYS:
        raise ParseError(f"{SWAP} does not hold exactly the keys the tool writes, in its order")
    at = f"{SWAP}:"
    owner = _fuzz_int(line["owner_signin_status"], 100, 599, True, f"{at} owner_signin_status")
    actor = _fuzz_int(line["actor_signin_status"], 100, 599, True, f"{at} actor_signin_status")
    checks = _session_checks(line["checks"], at)
    rounds = _swap_rounds(line["rounds"], at)
    error = _fuzz_word(line["error"], SWAP_ERRORS, True, f"{at} error")
    nonce = line["nonce"]
    if type(nonce) is not str or not SIGNIN_NONCE.fullmatch(nonce):
        raise ParseError(f"{at} nonce is not 64 lowercase hexadecimal characters")
    if actor is not None and (owner is None or not 200 <= owner <= 299):
        raise ParseError(f"{at} actor_signin_status does not agree with owner_signin_status")
    if rounds is not None and (actor is None or not 200 <= actor <= 299):
        raise ParseError(f"{at} rounds does not agree with actor_signin_status")
    if (error is None) != (rounds is not None and len(rounds) == SWAP_ROUNDS):
        raise ParseError(f"{at} error does not agree with rounds")
    if error in (*SIGNIN_BEFORE, "fault") and (owner, actor, checks, rounds) != (None, None, None, None):
        raise ParseError(f"{at} error does not agree with the other keys")
    ended = actor if actor is not None else owner
    if error in SIGNIN_SESSION_ERRORS and (rounds is not None or checks is not None or ended is None):
        raise ParseError(f"{at} error does not agree with the sign-in statuses")
    if error == "login_refused" and ended not in (401, 403):
        raise ParseError(f"{at} error does not agree with the sign-in statuses")
    if error == "redirect" and (rounds is not None or checks is not None or ended is None or not 300 <= ended <= 399):
        raise ParseError(f"{at} error does not agree with the sign-in statuses")
    _checks_agree(actor, checks, rounds, error, False, at)
    return [{"owner_signin_status": owner, "actor_signin_status": actor, "checks": checks, "rounds": rounds, "error": error,
             "nonce": nonce}]


# The list mode (signin.py --swaplist): the swap mode's read of up to SWAPLIST_MOST objects with one pair of
# sign-ins, one line for them all. The parser gives one record for each object, in the order the call lists them and in the
# swap mode's own form, so access.judge reads each as it reads a swap's: `checks` holds the check before the object's
# reads and the one after them. Beside the swap's keys a record holds `object`, its place in the call's list from 1,
# `ended`, the word its reads ended in, and `stopped`, why the list ended early.
SWAPLIST = "swap list output"
SWAPLIST_KEYS = ("owner_signin_status", "actor_signin_status", "check", "objects", "stopped", "error", "nonce")
SWAPLIST_ROW_KEYS = ("rounds", "check", "ended")
SWAPLIST_MOST = 25  # signin.py OBJECTS_MOST
NOT_READ = "not_read"  # the word of an object the list never started
SWAPLIST_ENDED = ("refused", "tls_failed", "timeout", "bad_reply", "reply_too_large", NOT_READ)  # signin.py OBJECT_WORDS and NOT_READ
SWAPLIST_STOPPED = ("time", "session", "replies")  # signin.py LIST_STOPPED


def _signed_in(check: dict[str, Any]) -> bool:
    return all(type(check[who]) is int and 200 <= check[who] <= 299 for who in ("owner", "actor"))


def _swaplist_rows(value: Any, stopped: str | None, at: str) -> list[dict[str, Any]]:
    """The entries of a list line, held to signin.py read_objects: the ones not started come last, `stopped` is there
    exactly when there is one and is what the entries before it show, and an entry with no word finished its rounds."""
    if type(value) is not list or not 1 <= len(value) <= SWAPLIST_MOST:
        raise ParseError(f"{at} objects is not a list of 1 to {SWAPLIST_MOST} objects")
    rows = []
    for n, one in enumerate(value):
        here = f"{at} objects item {n}"
        if type(one) is not dict or tuple(one) != SWAPLIST_ROW_KEYS:
            raise ParseError(f"{here} does not hold exactly the keys of an object, in the tool's order")
        ended = _fuzz_word(one["ended"], SWAPLIST_ENDED, True, f"{here} ended")
        rounds = _swap_rounds(one["rounds"], here)
        if ended == NOT_READ:
            if rounds is not None or one["check"] is not None:
                raise ParseError(f"{here} ended does not agree with its reads")
            rows.append({"rounds": None, "check": None, "ended": ended})
            continue
        if rounds is None or (ended is None) != (len(rounds) == SWAP_ROUNDS):
            raise ParseError(f"{here} ended does not agree with its reads")
        if any(read["marker_seen"] is None for each in rounds for read in each.values()):
            raise ParseError(f"{here} marker_seen is null, and a list names a marker for each object")
        # The check after the reads may hold a null, for a request that got no whole reply.
        after = _session_checks([dict.fromkeys(SWAP_WHO, 200), one["check"]], here)
        rows.append({"rounds": rounds, "check": after[1] if after else None, "ended": ended})
    read = [row for row in rows if row["ended"] != NOT_READ]
    if any(row["ended"] == NOT_READ for row in rows[:len(read)]) or not read:
        raise ParseError(f"{at} objects holds an object read after one that was not")
    if (stopped is None) != (len(read) == len(rows)):
        raise ParseError(f"{at} stopped does not agree with objects")
    # Every entry but the last one read let the list go on.
    odd = [row["ended"] is not None for row in read]
    if not all(_signed_in(row["check"]) for row in read[:-1]) or any(a and b for a, b in zip(odd[:-1], odd[1:-1], strict=False)):
        raise ParseError(f"{at} objects goes on past what ends a list")
    lost, tired = not _signed_in(read[-1]["check"]), len(odd) > 1 and odd[-2] and odd[-1]
    if stopped is not None and stopped != ("session" if lost else "replies" if tired else "time"):
        raise ParseError(f"{at} stopped does not agree with objects")
    return rows


def swaplist_v1(data: bytes) -> list[dict[str, Any]]:
    """One record for each object of the one line the list mode prints, as said above, or one record with `object` null for
    a line that ended before any object.

    The output must be exactly one object and one final line feed, holding exactly SWAPLIST_KEYS in order. The sign-in
    statuses, the reads and the checks are held as swap_v1 holds its own, the entries as _swaplist_rows says, and the nonce
    is 64 lowercase hexadecimal characters. The values must agree: objects come only after a first check both sessions
    passed, and then the line ends in an error exactly when no object was finished, in the first one's word; with no
    objects there is an error, and it is one the sign-ins and the first check allow. Anything else refuses the whole
    output, and a refusal names a key, never a value.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"{SWAPLIST} is larger than {MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{SWAPLIST} starts with a byte order mark")
    text = utf8(data, SWAPLIST)
    if not text.endswith("\n"):
        raise ParseError(f"{SWAPLIST} does not end with a line feed")
    raw = text[:-1]
    if not raw or raw != raw.strip() or "\n" in raw or "\r" in raw:
        raise ParseError(f"{SWAPLIST} is not one line, or starts or ends with white space")
    line = loads(raw, SWAPLIST, unique_keys=True)
    if type(line) is not dict:
        raise ParseError(f"{SWAPLIST} is not an object")
    if tuple(line) != SWAPLIST_KEYS:
        raise ParseError(f"{SWAPLIST} does not hold exactly the keys the tool writes, in its order")
    at = f"{SWAPLIST}:"
    owner = _fuzz_int(line["owner_signin_status"], 100, 599, True, f"{at} owner_signin_status")
    actor = _fuzz_int(line["actor_signin_status"], 100, 599, True, f"{at} actor_signin_status")
    first = None if line["check"] is None else _session_checks([line["check"]], at)
    stopped = _fuzz_word(line["stopped"], SWAPLIST_STOPPED, True, f"{at} stopped")
    error = _fuzz_word(line["error"], SWAP_ERRORS, True, f"{at} error")
    nonce = line["nonce"]
    if type(nonce) is not str or not SIGNIN_NONCE.fullmatch(nonce):
        raise ParseError(f"{at} nonce is not 64 lowercase hexadecimal characters")
    if actor is not None and (owner is None or not 200 <= owner <= 299):
        raise ParseError(f"{at} actor_signin_status does not agree with owner_signin_status")
    if first is not None and (actor is None or not 200 <= actor <= 299):
        raise ParseError(f"{at} check does not agree with actor_signin_status")
    same = {"owner_signin_status": owner, "actor_signin_status": actor}
    if line["objects"] is not None:
        rows = _swaplist_rows(line["objects"], stopped, at)
        if first is None or not _signed_in(first[0]):
            raise ParseError(f"{at} objects does not agree with check")
        if error != (rows[0]["ended"] if all(row["ended"] is not None for row in rows) else None):
            raise ParseError(f"{at} error does not agree with objects")
        before, records = first[0], []
        for n, row in enumerate(rows, 1):
            checks = None if row["check"] is None else [before, row["check"]]
            records.append({**same, "checks": checks, "rounds": row["rounds"], "error": error, "nonce": nonce, "object": n,
                            "ended": row["ended"], "stopped": stopped})
            before = row["check"] or before
        return records
    # No object was reached: the run ended in a word of its own, at a sign-in or at the first check.
    if error is None or stopped is not None or (first is not None) != (error == "check_refused") or (first is not None and _signed_in(first[0])):
        raise ParseError(f"{at} error does not agree with check")
    if error in (*SIGNIN_BEFORE, "fault") and (owner, actor) != (None, None):
        raise ParseError(f"{at} error does not agree with the other keys")
    ended = actor if actor is not None else owner
    if (error in (*SIGNIN_SESSION_ERRORS, "redirect") and ended is None) or (error == "login_refused" and ended not in (401, 403)) \
            or (error == "redirect" and not 300 <= ended <= 399):
        raise ParseError(f"{at} error does not agree with the sign-in statuses")
    return [{**same, "checks": first, "rounds": None, "error": error, "nonce": nonce, "object": None, "ended": None, "stopped": None}]


# The sign-in tool's seed mode prints one line: the two sign-in statuses, the
# status of the one PATCH that planted the canary and the canary's SHA-256, then up to three rounds of the swap mode's
# three reads, each saying whether the body held the canary, then one word and the nonce. The parser keeps that line
# as it is once every value is checked and the values agree. Its records go to the field swaps, beside the swap mode's,
# under a parser of their own, so a reader tells the two by the parser that made the record.
SEED = "seed output"
SEED_KEYS = ("owner_signin_status", "actor_signin_status", "checks", "seed_status", "canary_sha256", "rounds", "error", "nonce")
SEED_READ_KEYS = ("status", "body_sha256", "body_bytes", "canary_seen")
# The canary's length as written into the object: signin.py CANARY_BYTES (16) as lower-case hexadecimal.
SEED_CANARY_CHARS = 32
# The swap mode's words, and one of its own: a check path that answers a request with no session too, on which the seed
# mode writes nothing. A refused write is a status, not an end.
SEED_ERRORS = (*SWAP_ERRORS, "check_open")


def _seed_read(read: Any, at: str) -> dict[str, Any]:
    if type(read) is not dict or tuple(read) != SEED_READ_KEYS:
        raise ParseError(f"{at} does not hold exactly the keys of a read, in the tool's order")
    status = _fuzz_int(read["status"], 100, 599, False, f"{at} status")
    digest = _fuzz_hash(read["body_sha256"], False, f"{at} body_sha256")
    size = _fuzz_int(read["body_bytes"], 0, SIGNIN_BODY_MAX, False, f"{at} body_bytes")
    if type(read["canary_seen"]) is not bool:
        raise ParseError(f"{at} canary_seen is not true or false")
    if (size == 0) != (digest == SWAP_EMPTY_SHA256):
        raise ParseError(f"{at} body_sha256 does not agree with body_bytes")
    # A body that holds the canary holds its SEED_CANARY_CHARS characters.
    if read["canary_seen"] and size < SEED_CANARY_CHARS:
        raise ParseError(f"{at} canary_seen does not agree with body_bytes")
    return {"status": status, "body_sha256": digest, "body_bytes": size, "canary_seen": read["canary_seen"]}


def _seed_bodies_agree(rounds: list[dict[str, dict[str, Any]]], at: str) -> None:
    """Two reads of one body say the same of the canary: the tool reads canary_seen from the body alone, so one hash with
    two answers is no line it prints."""
    said: dict[str, bool] = {}
    for n, one in enumerate(rounds):
        for who in SWAP_WHO:
            if said.setdefault(one[who]["body_sha256"], one[who]["canary_seen"]) != one[who]["canary_seen"]:
                raise ParseError(f"{at} rounds item {n} {who} canary_seen does not agree with another read of the same body")


def seed_v1(data: bytes) -> list[dict[str, Any]]:
    """One record for the one object the seed mode prints, its eight keys kept in the tool's order.

    The output must be exactly one object and one final line feed, holding exactly SEED_KEYS in order. Each sign-in
    status and the write's status is a whole number from 100 to 599 or null, the canary's hash 64 lowercase hexadecimal
    characters or null; rounds is null or a list of at most SWAP_ROUNDS rounds of the owner's, the actor's and the
    sessionless read, each a status, a body hash, a byte count from 0 to SIGNIN_BODY_MAX that is 0 exactly when the hash
    is the empty body's, and canary_seen true or false; the error is a word of SEED_ERRORS or null, and the nonce 64
    lowercase hexadecimal characters. The values must agree: the actor signs in only after the owner's 2xx sign-in,
    the canary is made only after a first check that shows both signed in, the write is answered only with a canary, rounds
    come only after the write was answered, no error only with all SWAP_ROUNDS rounds and three rounds only with no error,
    the checks as _checks_agree says, a refusal before any connection or a fault with nothing else, and a session word or a redirect, which only a sign-in
    ends a run with, with no canary and the status of the sign-in it ended, a 3xx for a redirect; a read that saw the
    canary holds at least SEED_CANARY_CHARS bytes, and two reads of one body hash say the same of the canary. Anything else
    refuses the whole output, and a refusal names a key, never a value.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"{SEED} is larger than {MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{SEED} starts with a byte order mark")
    text = utf8(data, SEED)
    if not text.endswith("\n"):
        raise ParseError(f"{SEED} does not end with a line feed")
    raw = text[:-1]
    if not raw or raw != raw.strip() or "\n" in raw or "\r" in raw:
        raise ParseError(f"{SEED} is not one line, or starts or ends with white space")
    line = loads(raw, SEED, unique_keys=True)
    if type(line) is not dict:
        raise ParseError(f"{SEED} is not an object")
    if tuple(line) != SEED_KEYS:
        raise ParseError(f"{SEED} does not hold exactly the keys the tool writes, in its order")
    at = f"{SEED}:"
    owner = _fuzz_int(line["owner_signin_status"], 100, 599, True, f"{at} owner_signin_status")
    actor = _fuzz_int(line["actor_signin_status"], 100, 599, True, f"{at} actor_signin_status")
    checks = _session_checks(line["checks"], at)
    written = _fuzz_int(line["seed_status"], 100, 599, True, f"{at} seed_status")
    canary = _fuzz_hash(line["canary_sha256"], True, f"{at} canary_sha256")
    value = line["rounds"]
    if value is not None and (type(value) is not list or len(value) > SWAP_ROUNDS):
        raise ParseError(f"{at} rounds is not a list of at most {SWAP_ROUNDS} rounds")
    rounds = None
    if value is not None:
        rounds = []
        for n, one in enumerate(value):
            if type(one) is not dict or tuple(one) != SWAP_WHO:
                raise ParseError(f"{at} rounds item {n} does not hold exactly the owner's, the actor's and the sessionless read")
            rounds.append({who: _seed_read(one[who], f"{at} rounds item {n} {who}") for who in SWAP_WHO})
        _seed_bodies_agree(rounds, at)
    error = _fuzz_word(line["error"], SEED_ERRORS, True, f"{at} error")
    nonce = line["nonce"]
    if type(nonce) is not str or not SIGNIN_NONCE.fullmatch(nonce):
        raise ParseError(f"{at} nonce is not 64 lowercase hexadecimal characters")
    if actor is not None and (owner is None or not 200 <= owner <= 299):
        raise ParseError(f"{at} actor_signin_status does not agree with owner_signin_status")
    if canary is not None and (actor is None or not 200 <= actor <= 299):
        raise ParseError(f"{at} canary_sha256 does not agree with actor_signin_status")
    if written is not None and canary is None:
        raise ParseError(f"{at} seed_status does not agree with canary_sha256")
    if rounds is not None and written is None:
        raise ParseError(f"{at} rounds does not agree with seed_status")
    if (error is None) != (rounds is not None and len(rounds) == SWAP_ROUNDS):
        raise ParseError(f"{at} error does not agree with rounds")
    if error in (*SIGNIN_BEFORE, "fault") and (owner, actor, checks, written, canary, rounds) != (None, None, None, None, None, None):
        raise ParseError(f"{at} error does not agree with the other keys")
    ended = actor if actor is not None else owner
    if error in (*SIGNIN_SESSION_ERRORS, "redirect") and (canary is not None or checks is not None or ended is None):
        raise ParseError(f"{at} error does not agree with the sign-in statuses")
    if error == "login_refused" and ended not in (401, 403):
        raise ParseError(f"{at} error does not agree with the sign-in statuses")
    if error == "redirect" and not 300 <= ended <= 399:
        raise ParseError(f"{at} error does not agree with the sign-in statuses")
    _checks_agree(actor, checks, rounds, error, True, at)
    if canary is not None and (not checks or session_word(checks[0]) is not None):
        raise ParseError(f"{at} canary_sha256 does not agree with checks")
    return [{"owner_signin_status": owner, "actor_signin_status": actor, "checks": checks, "seed_status": written, "canary_sha256": canary,
             "rounds": rounds, "error": error, "nonce": nonce}]


# --- The sign-in tool's upgrade mode (signin.py --upgrade) and its parser -----------------------------
# The upgrade mode signs in as one test account, reads five closed words from the session cookie, and asks one
# WebSocket endpoint for a socket three rounds in turn, four handshakes a round: with the target's own Origin, with a
# foreign Origin and no Fetch Metadata, with that Origin and Fetch Metadata, and with no session. Its one
# line holds no byte of any reply, of the request or of the session: statuses, hashes, lengths, true or false and
# closed words. tests/test_upgrade.py holds the tables below: UPGRADE_KEYS, UPGRADE_WHO, UPGRADE_HANDSHAKE_KEYS,
# UPGRADE_ROUNDS, UPGRADE_HEAD_MAX, UPGRADE_ERRORS and the first three words of UPGRADE_SAMESITE equal to signin.py's;
# signin.py has no table for the rest, so "absent" and "other" in UPGRADE_SAMESITE and UPGRADE_PATH are held to the
# test's own words, which signin.py's cookie_words writes, and UPGRADE_BEFORE to this module's SIGNIN_BEFORE.
UPGRADE = "upgrade output"
UPGRADE_KEYS = ("signin_status", "samesite", "secure", "partitioned", "path", "kept", "rounds", "error", "nonce")
UPGRADE_WHO = ("own", "foreign_plain", "foreign_fetch", "none")
UPGRADE_HANDSHAKE_KEYS = ("status", "upgrade_ok", "accept_ok", "head_sha256", "head_bytes", "request_sha256")
UPGRADE_ROUNDS = 3  # signin.py ROUNDS
UPGRADE_HEAD_MAX = 16 * 1024  # signin.py UPGRADE_HEAD_MAX
UPGRADE_SAMESITE = ("none", "lax", "strict", "absent", "other")
UPGRADE_PATH = ("covers", "outside")
# signin.py's words the upgrade can end with: the sign-in's but check_refused and check_open, since it sends no check, a session that is not a cookie sent as itself, which the
# tool refuses before any connection, and a handshake reply head past UPGRADE_HEAD_MAX. A handshake ends in refused,
# tls_failed, timeout, bad_reply or head_too_large, never reply_too_large, which only the sign-in's exchange gives.
UPGRADE_ERRORS = (*(word for word in SIGNIN_ERRORS if word not in ("check_refused", "check_open")), "not_cookie_session", "head_too_large")
UPGRADE_BEFORE = (*SIGNIN_BEFORE, "not_cookie_session")


def _upgrade_handshake(shake: Any, at: str) -> dict[str, Any]:
    if type(shake) is not dict or tuple(shake) != UPGRADE_HANDSHAKE_KEYS:
        raise ParseError(f"{at} does not hold exactly the keys of a handshake, in the tool's order")
    status = _fuzz_int(shake["status"], 100, 599, False, f"{at} status")
    upgraded = _fuzz_bool(shake["upgrade_ok"], f"{at} upgrade_ok")
    accept = shake["accept_ok"]
    # The tool checks the accept key of a 101 alone, so the flag is true or false exactly then and null otherwise.
    if (type(accept) is not bool) if status == 101 else (accept is not None):
        raise ParseError(f"{at} accept_ok does not agree with status")
    head = _fuzz_hash(shake["head_sha256"], False, f"{at} head_sha256")
    size = _fuzz_int(shake["head_bytes"], 1, UPGRADE_HEAD_MAX, False, f"{at} head_bytes")
    request = _fuzz_hash(shake["request_sha256"], False, f"{at} request_sha256")
    return {"status": status, "upgrade_ok": upgraded, "accept_ok": accept, "head_sha256": head, "head_bytes": size,
            "request_sha256": request}


def _upgrade_rounds(value: Any, at: str) -> list[dict[str, Any]] | None:
    if value is None:
        return None
    if type(value) is not list or len(value) > UPGRADE_ROUNDS:
        raise ParseError(f"{at} rounds is not a list of at most {UPGRADE_ROUNDS} rounds")
    rounds = []
    for n, one in enumerate(value):
        if type(one) is not dict or tuple(one) != UPGRADE_WHO:
            raise ParseError(f"{at} rounds item {n} does not hold exactly the own, the two foreign and the sessionless "
                             "handshakes")
        rounds.append({who: _upgrade_handshake(one[who], f"{at} rounds item {n} {who}") for who in UPGRADE_WHO})
    return rounds


def _upgrade_flag(value: Any, where: str) -> bool | None:
    if value is not None and type(value) is not bool:
        raise ParseError(f"{where} is not true, false or null")
    return value


def upgrade_v1(data: bytes) -> list[dict[str, Any]]:
    """One record for the one object the upgrade mode prints, its nine keys kept in the tool's order.

    The output must be exactly one object and one final line feed, holding exactly UPGRADE_KEYS in order. The sign-in
    status is a whole number from 100 to 599 or null; samesite is a word of UPGRADE_SAMESITE, path one of UPGRADE_PATH,
    and secure, partitioned and kept true or false, each or null; rounds is null or a list of at most UPGRADE_ROUNDS
    rounds, each the own, the plain foreign, the marked foreign and the sessionless handshake in that order
    (UPGRADE_WHO), each a status from 100 to 599, upgrade_ok true or false, accept_ok true or false on a 101 and null
    on any other status, a head hash, a head length from 1 to UPGRADE_HEAD_MAX and a request hash; the error is a word of UPGRADE_ERRORS or null, and the nonce 64
    lowercase hexadecimal characters. The values must agree: the five cookie words are all set or all null, and set
    exactly when rounds is a list, which it is only after a 2xx sign-in; no error only with all UPGRADE_ROUNDS rounds
    and three rounds only with no error; a refusal before any connection or a fault with nothing else; a session word or
    a redirect with no rounds and the sign-in's status, which for a redirect is a 3xx; a head too large only in a
    handshake, so with rounds, and a reply too large only in the sign-in, so with none. Anything else refuses the whole
    output, and a refusal names a key, never a value.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"{UPGRADE} is larger than {MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{UPGRADE} starts with a byte order mark")
    text = utf8(data, UPGRADE)
    if not text.endswith("\n"):
        raise ParseError(f"{UPGRADE} does not end with a line feed")
    raw = text[:-1]
    if not raw or raw != raw.strip() or "\n" in raw or "\r" in raw:
        raise ParseError(f"{UPGRADE} is not one line, or starts or ends with white space")
    line = loads(raw, UPGRADE, unique_keys=True)
    if type(line) is not dict:
        raise ParseError(f"{UPGRADE} is not an object")
    if tuple(line) != UPGRADE_KEYS:
        raise ParseError(f"{UPGRADE} does not hold exactly the keys the tool writes, in its order")
    at = f"{UPGRADE}:"
    status = _fuzz_int(line["signin_status"], 100, 599, True, f"{at} signin_status")
    words = {"samesite": _fuzz_word(line["samesite"], UPGRADE_SAMESITE, True, f"{at} samesite"),
             "secure": _upgrade_flag(line["secure"], f"{at} secure"),
             "partitioned": _upgrade_flag(line["partitioned"], f"{at} partitioned"),
             "path": _fuzz_word(line["path"], UPGRADE_PATH, True, f"{at} path"),
             "kept": _upgrade_flag(line["kept"], f"{at} kept")}
    rounds = _upgrade_rounds(line["rounds"], at)
    error = _fuzz_word(line["error"], UPGRADE_ERRORS, True, f"{at} error")
    nonce = line["nonce"]
    if type(nonce) is not str or not SIGNIN_NONCE.fullmatch(nonce):
        raise ParseError(f"{at} nonce is not 64 lowercase hexadecimal characters")
    if {value is None for value in words.values()} != {rounds is None}:
        raise ParseError(f"{at} samesite, secure, partitioned, path and kept do not agree with rounds")
    if rounds is not None and (status is None or not 200 <= status <= 299):
        raise ParseError(f"{at} rounds does not agree with signin_status")
    if (error is None) != (rounds is not None and len(rounds) == UPGRADE_ROUNDS):
        raise ParseError(f"{at} error does not agree with rounds")
    if error in (*UPGRADE_BEFORE, "fault") and (status, rounds) != (None, None):
        raise ParseError(f"{at} error does not agree with the other keys")
    if error in SIGNIN_SESSION_ERRORS and (rounds is not None or status is None):
        raise ParseError(f"{at} error does not agree with signin_status")
    if error == "login_refused" and status not in (401, 403):
        raise ParseError(f"{at} error does not agree with signin_status")
    if error == "redirect" and (rounds is not None or status is None or not 300 <= status <= 399):
        raise ParseError(f"{at} error does not agree with signin_status")
    if (error == "head_too_large" and rounds is None) or (error == "reply_too_large" and rounds is not None):
        raise ParseError(f"{at} error does not agree with rounds")
    return [{"signin_status": status, **words, "rounds": rounds, "error": error, "nonce": nonce}]


# --- The signed-in workflow browser (containers/browser-signin/workflow.py) and its parser ------------------------------
# The browser's record is one JSON object of three keys in order: workflow, the record's version 1;
# steps, one object per step of the signed step list in order; requests, one object per request the browser's HTTP
# Archive (HAR) held, written from an allow-list (containers/browser-signin/workflow.py Flow.record). A target steers every request and
# reply, so the parser holds the shape again and keeps less: no header name, no digest, no raw path.
WORKFLOW = "workflow output"
WORKFLOW_STEP_TYPES = ("sign_in", "open", "click", "fill", "capture")  # containers/browser/browse.py WORKFLOW_TYPES
WORKFLOW_KEYS = ("workflow", "steps", "requests")
# The key after them in a record of an image that counts the requests still open when the run ended; an older one lacks it.
WORKFLOW_PENDING = "pending"
WORKFLOW_STEP_KEYS = ("step", "type", "ran", "reached")
WORKFLOW_REQUEST_KEYS = ("step", "method", "path", "status", "relay_answer", "blocked", "request_headers",
                         "response_headers", "request_body", "response_body")
WORKFLOW_BODY_KEYS = ("hmac_sha256", "bytes")
# A request body as one closed word: none (no body), sent (a body, by its keyed digest and length, never its bytes) and
# unread (a body the HAR did not hold as text, so the browser could not key it).
WORKFLOW_BODY_WORDS = ("none", "sent", "unread")
MAX_WORKFLOW_STEPS = 32  # containers/browser/browse.py MAX_STEPS
MAX_WORKFLOW_REQUESTS = 4096
# The methods that change no state on a server that keeps to RFC 9110's safe methods; every other one does.
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")


# A variant call's record (containers/browser-signin/workflow.py --skip): the two runs of one signed step list, the second with
# one step left out, or null when the first did not see its marker or left nothing to show, and the second was not run.
WORKFLOW_VARIANT_KEYS = ("workflow_variant", "skip", "full", "skipped")
WORKFLOW_RUN_KEYS = ("final_status", "final_page", "marker_before", "check_status", *WORKFLOW_KEYS)
WORKFLOW_RUNS = ("full", "skipped")
FIRST_SKIP = 3  # containers/browser-signin/workflow.py FIRST_SKIP
WORKFLOW_READS = ("open", "capture")  # verify/workflow.READS


def workflow_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per step, then one per request, of the record the signed-in workflow browser prints.

    The output must be one JSON object with exactly WORKFLOW_KEYS in order, a key written twice refused, and version 1.
    Steps: 2 to MAX_WORKFLOW_STEPS objects, each exactly WORKFLOW_STEP_KEYS in order, the last one with marker_seen
    after them and no other with it; step the index from 1; a type of WORKFLOW_STEP_TYPES, the first sign_in; ran and
    reached true or false, sign_in ran, and no step ran after one that did not; marker_seen true, false or null. Requests:
    at most MAX_WORKFLOW_REQUESTS objects, each exactly WORKFLOW_REQUEST_KEYS in order; step null or the index of a step
    that ran or of the first that did not, the step that failed, whose requests left before it did; a request naming any
    later step, which never began, refuses the output; method text; path text, or null for a
    request off the origin (the browser keeps no other site's path); status a whole number from -1 to 599 or null;
    relay_answer and blocked true or false; each header list a list of text; each body exactly
    WORKFLOW_BODY_KEYS, a keyed digest of 64 lower-case hexadecimal characters with a whole length, or both null.
    Anything else refuses the whole output, and a refusal names a key, never a value.

    A step record keeps its index, type, whether it ran and whether the target answered while it ran, and marker_seen,
    null on every step but the final one. A request record keeps its step, its method when it is one of API_METHODS
    (else null), its path as a template (api_folded, then api_template: the query and fragment cut and each segment a
    shape shows is a value written {}; null when the path is null or no template of the origin), its status when it is
    an HTTP status (else null), whether the relay answered it, whether the browser blocked it before it left (so it
    never reached the origin), its body as one closed word of WORKFLOW_BODY_WORDS and
    whether it changed state: a method outside SAFE_METHODS on a request that was neither blocked nor answered by the
    relay, so it left for the origin. One with no status got no answer there, and may never have arrived. No record holds a header name or value, a digest, a body,
    a query, a fill value or a raw path. A path part no shape shows to be a value is kept as written, a user name in one
    among them.
    """
    doc = _workflow_doc(data)
    if type(doc) is not dict or tuple(doc) not in (WORKFLOW_KEYS, (*WORKFLOW_KEYS, WORKFLOW_PENDING)):
        raise ParseError(f"{WORKFLOW} is not one object of the browser's keys in its order, version 1")
    return _workflow_run(doc)


def workflow_variant_v1(data: bytes) -> list[dict[str, Any]]:
    """The records of a variant call: one flow run in full and then with one step left out.

    The output must be one JSON object with exactly WORKFLOW_VARIANT_KEYS in order, version 1. skip is a whole number
    from FIRST_SKIP to one below the full run's last step. full is an object of exactly WORKFLOW_RUN_KEYS in order: a
    final_status, a whole number from 100 to 599 or null, final_page and marker_before, each true or false, a
    check_status, null or a whole number from 100 to 599 and never a number but on a second run whose last step ran and
    whose marker_seen is false, since the browser asks for it there alone, and a run held to every
    rule of workflow_v1's, by its own reader. skipped is null when the full run's marker_seen is not
    true or its marker_before is, since the browser then sends no second run, and may be null too when the full run left
    nothing for a second to show (_workflow_shows); else it is a run of the same shape whose steps are the full run's types less step skip. Both runs name a
    marker, so marker_seen is true or false on each. Anything else refuses the whole output, and a refusal names a key,
    never a value.

    The first record says which step was left out. Then, for each run there is, one record of its name, its final status,
    whether its last step loaded that page, whether the page held the marker before that step and what the check path answered after the run, and workflow_v1's records of it, each with the run's name. A skipped run's steps are numbered from 1 as it ran them.
    """
    doc = _workflow_doc(data)
    if (type(doc) is not dict or tuple(doc) != WORKFLOW_VARIANT_KEYS or doc["workflow_variant"] != 1
            or type(doc["workflow_variant"]) is not int):
        raise ParseError(f"{WORKFLOW} is not one object of the variant's keys in its order, version 1")
    skip = doc["skip"]
    records: list[dict[str, Any]] = []
    types: dict[str, list[str]] = {}
    seen: dict[str, Any] = {}
    for name in WORKFLOW_RUNS:
        run = doc[name]
        if name == "skipped":
            unseen = seen["full"] is not True or doc["full"]["marker_before"]
            if unseen != (run is None) and (run is not None or type(skip) is not int or _workflow_shows(records, skip)):
                raise ParseError(f"{WORKFLOW}: skipped is not there exactly when the full run saw its marker after its last step alone and left something to show")
        if run is None and name == "skipped":
            break
        if type(run) is not dict or tuple(run) not in (WORKFLOW_RUN_KEYS, (*WORKFLOW_RUN_KEYS, WORKFLOW_PENDING)):
            raise ParseError(f"{WORKFLOW}: {name} does not hold exactly a run's keys in their order")
        status = run["final_status"]
        if status is not None and (type(status) is not int or not 100 <= status <= 599):
            raise ParseError(f"{WORKFLOW}: {name}: final_status is not an HTTP status or null")
        if type(run["final_page"]) is not bool or type(run["marker_before"]) is not bool:
            raise ParseError(f"{WORKFLOW}: {name}: final_page or marker_before is not true or false")
        check = run["check_status"]
        if check is not None and (name == "full" or type(check) is not int or not 100 <= check <= 599):
            raise ParseError(f"{WORKFLOW}: {name}: check_status is not an HTTP status of the second run's or null")
        found = _workflow_run(run)
        steps = [record for record in found if record["kind"] == "step"]
        types[name], seen[name] = [step["type"] for step in steps], steps[-1]["marker_seen"]
        if type(seen[name]) is not bool:
            raise ParseError(f"{WORKFLOW}: {name}: marker_seen is null, and a variant call names a marker")
        if check is not None and (seen[name] or not steps[-1]["ran"]):
            raise ParseError(f"{WORKFLOW}: {name}: check_status is there after a run that saw its marker or did not end")
        records += [{"kind": "run", "run": name, "final_status": status, "final_page": run["final_page"],
                     "marker_before": run["marker_before"], "check_status": check}, *({**record, "run": name} for record in found)]
    if type(skip) is not int or not FIRST_SKIP <= skip < len(types["full"]):
        raise ParseError(f"{WORKFLOW}: skip is not a step from {FIRST_SKIP} to one before the last")
    if "skipped" in types and types["skipped"] != [*types["full"][:skip - 1], *types["full"][skip:]]:
        raise ParseError(f"{WORKFLOW}: skipped's steps are not the full run's less the one left out")
    return [{"kind": "variant", "skip": skip}, *records]


def _workflow_open(runs: list[Any]) -> dict[str, Any]:
    """How many requests were still open when the runs ended, all told, or nothing when one is of an image that did not count."""
    counts = [run.get(WORKFLOW_PENDING) for run in runs if run is not None]
    return {} if None in counts else {WORKFLOW_PENDING: sum(counts)}


def workflow_summarized_v1(data: bytes) -> dict[str, Any]:
    """workflow_v1's records and how many requests the flow left open (parsers.SUMMARIES)."""
    records = workflow_v1(data)
    return {"records": records, "summary": _workflow_open([_workflow_doc(data)])}


def workflow_variant_summarized_v1(data: bytes) -> dict[str, Any]:
    """workflow_variant_v1's records and how many requests its runs left open, all told (parsers.SUMMARIES)."""
    records = workflow_variant_v1(data)
    doc = _workflow_doc(data)
    return {"records": records, "summary": _workflow_open([doc[name] for name in WORKFLOW_RUNS])}


def _workflow_shows(records: list[dict[str, Any]], skip: Any) -> bool:
    """Whether a full run's `records` leave a run without step `skip` anything to show: its last page was 2xx, and its last
    step and step `skip` each changed something at the target, as the judge reads it (verify/workflow._baseline, whose
    answer a test holds this one to)."""
    types = [r["type"] for r in records if r["kind"] == "step"]
    took = {(r["step"], r["method"], r["path_template"]) for r in records if r["kind"] == "request" and r["state_changing"]
            and None not in (r["step"], r["method"], r["path_template"], r["status"]) and r["status"] <= 399 and r["status"] >= 200}
    pages = {tuple(name) for n, *name in took if types[n - 1] in WORKFLOW_READS}
    changed = {n for n, *name in took if types[n - 1] not in WORKFLOW_READS and tuple(name) not in pages}
    status = records[0]["final_status"]
    return status is not None and 200 <= status <= 299 and {skip, len(types)} <= changed


def _workflow_doc(data: bytes) -> Any:
    """The one JSON value of the workflow browser's one line."""
    if len(data) > MAX_INPUT:
        raise ParseError(f"{WORKFLOW} is larger than {MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{WORKFLOW} starts with a byte order mark")
    text = utf8(data, WORKFLOW).rstrip("\n")
    if not text or text != text.strip() or "\n" in text or "\r" in text:
        raise ParseError(f"{WORKFLOW} is not one line, or starts or ends with white space")
    return loads(text, WORKFLOW, unique_keys=True)


def _workflow_run(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """workflow_v1's records of one run, whose keys its caller has held."""
    if doc["workflow"] != 1 or type(doc["workflow"]) is not int:
        raise ParseError(f"{WORKFLOW} is not one object of the browser's keys in its order, version 1")
    steps = _workflow_steps(doc["steps"])
    # A step that failed may have sent requests first, a page that timed out as it loaded for one: it is the first that
    # did not run whole. No step after it began.
    began = min(sum(record["ran"] for record in steps) + 1, len(steps))
    requests = doc["requests"]
    if type(requests) is not list or len(requests) > MAX_WORKFLOW_REQUESTS:
        raise ParseError(f"{WORKFLOW}: requests is not a list of at most {MAX_WORKFLOW_REQUESTS}")
    pending = doc.get(WORKFLOW_PENDING, 0)
    if type(pending) is not int or not 0 <= pending <= len(requests):
        raise ParseError(f"{WORKFLOW}: {WORKFLOW_PENDING} is not a count of its requests")
    return steps + [_workflow_request(request, n, began) for n, request in enumerate(requests, 1)]


def _workflow_steps(steps: Any) -> list[dict[str, Any]]:
    if type(steps) is not list or not 2 <= len(steps) <= MAX_WORKFLOW_STEPS:
        raise ParseError(f"{WORKFLOW}: steps is not a list of 2 to {MAX_WORKFLOW_STEPS}")
    records: list[dict[str, Any]] = []
    stopped = False
    for n, step in enumerate(steps, 1):
        at = f"{WORKFLOW}: step {n}"
        last = n == len(steps)
        keys = (*WORKFLOW_STEP_KEYS, "marker_seen") if last else WORKFLOW_STEP_KEYS
        if type(step) is not dict or tuple(step) != keys:
            raise ParseError(f"{at} does not hold exactly the browser's keys in its order, marker_seen on the final step alone")
        if type(step["step"]) is not int or step["step"] != n:
            raise ParseError(f"{at}: step is not its index")
        if step["type"] not in WORKFLOW_STEP_TYPES or (n == 1) != (step["type"] == "sign_in"):
            raise ParseError(f"{at}: type is not a workflow step's, or sign_in is not first and once")
        if type(step["ran"]) is not bool or type(step["reached"]) is not bool:
            raise ParseError(f"{at}: ran or reached is not true or false")
        if (n == 1 and not step["ran"]) or (stopped and step["ran"]):
            raise ParseError(f"{at}: ran does not agree with the steps before it")
        stopped = stopped or not step["ran"]
        marker = step.get("marker_seen")
        if marker is not None and type(marker) is not bool:
            raise ParseError(f"{at}: marker_seen is not true, false or null")
        records.append({"kind": "step", "step": n, "type": step["type"], "ran": step["ran"],
                        "reached": step["reached"], "marker_seen": marker if last else None})
    return records


def _workflow_request(request: Any, n: int, began: int) -> dict[str, Any]:
    at = f"{WORKFLOW}: request {n}"
    if type(request) is not dict or tuple(request) != WORKFLOW_REQUEST_KEYS:
        raise ParseError(f"{at} does not hold exactly the browser's keys in its order")
    step = request["step"]
    if step is not None and (type(step) is not int or not 1 <= step <= began):
        raise ParseError(f"{at}: step names no step that began")
    method, path, status = request["method"], request["path"], request["status"]
    if not isinstance(method, str) or not (path is None or isinstance(path, str)):
        raise ParseError(f"{at}: method or path is not text")
    if status is not None and (type(status) is not int or not -1 <= status <= 599):
        raise ParseError(f"{at}: status is not a whole number from -1 to 599")
    if type(request["relay_answer"]) is not bool or type(request["blocked"]) is not bool:
        raise ParseError(f"{at}: relay_answer or blocked is not true or false")
    for key in ("request_headers", "response_headers"):
        names = request[key]
        if type(names) is not list or not all(isinstance(name, str) for name in names):
            raise ParseError(f"{at}: {key} is not a list of names")
    words = [_workflow_body(request[key], f"{at}: {key}") for key in ("request_body", "response_body")]
    return {"kind": "request", "step": step, "method": method if method in API_METHODS else None,
            "path_template": None if path is None else api_template(api_folded(path)),
            "status": status if status is not None and 100 <= status <= 599 else None,
            "relay_answer": request["relay_answer"], "blocked": request["blocked"], "body": words[0],
            "state_changing": method.upper() not in SAFE_METHODS and not request["blocked"] and not request["relay_answer"]}


def _workflow_body(body: Any, at: str) -> str:
    """A body's closed word, once its keyed digest and length are held to their shape."""
    if type(body) is not dict or tuple(body) != WORKFLOW_BODY_KEYS:
        raise ParseError(f"{at} is not a keyed digest and a length")
    digest, size = body["hmac_sha256"], body["bytes"]
    if digest is None and size is None:
        return "unread"
    if not isinstance(digest, str) or not SHA256_HEX.fullmatch(digest) or type(size) is not int or size < 0:
        raise ParseError(f"{at} is not a keyed digest and a length")
    return "none" if size == 0 else "sent"


# --- The agent platform probe (containers/agent-probe/) and its parser -----------------------------------------------------------
# AGENT_PLATFORMS is the frozen table the probe's fixed argv and the parser both read: per platform, the paths it is
# known by, each with its role, its markers and its version key, from Knight's own table of platforms.
# A row is first party when the project's own documentation or its own repository at a named tag or commit
# says it; each row's comment names that source, its kind as the table gives it, and the access date. A path that
# "decides" names the platform when it answers 2xx with every marker of the row; "supports" and "token" rows only
# count toward paths_marked and token_marker, and a "version" row only reads a version.


class AgentMarker(NamedTuple):
    """A marker the probe looks for in one reply: a byte substring of the body (`substring`, with `text` the
    substring), or a top-level key of a JSON object body (`key`, with `text` the key and `value` its exact string
    value, or None when the key being there is enough)."""

    kind: str
    text: str
    value: str | None = None


class AgentPath(NamedTuple):
    """One sourced row of a platform: a path, its role (`decides`, `supports`, `token` or `version`), the markers
    that must all be found for the row to match, and the version key (at most two JSON keys deep), or ()."""

    path: str
    role: str
    markers: tuple[AgentMarker, ...]
    version_key: tuple[str, ...] = ()


class AgentPlatform(NamedTuple):
    """A platform the probe can name: its id (the lab role of the same name), its rows, and whether it asks for
    credentials whenever it is identified."""

    id: str
    paths: tuple[AgentPath, ...]
    credentials: bool = False


def _substring(text: str) -> tuple[AgentMarker, ...]:
    return (AgentMarker("substring", text),)


def _key(name: str, value: str | None = None) -> AgentMarker:
    return AgentMarker("key", name, value)


AGENT_PLATFORMS = (
    AgentPlatform("n8n", (
        # Source: packages/frontend/editor-ui/index.html and packages/cli/src/server.ts on master (source),
        # accessed 2026-11-13.
        AgentPath("/", "decides", _substring("<title>n8n.io - Workflow Automation</title>")),
        # Docs: https://docs.n8n.io/deploy/host-n8n/keep-n8n-running/monitor-n8n for the status, the body from
        # packages/cli/src/abstract-server.ts (docs for the status, source for the body), accessed 2026-11-13.
        AgentPath("/healthz", "supports", (_key("status", "ok"),)),
        # Source: packages/cli/src/server.ts and services/frontend.service.ts on master and at tags 1.117.0,
        # 1.118.0, 1.122.0 and 1.123.0 (source): data.versionCli below 1.123.0, no version for an anonymous caller
        # from it, accessed 2026-11-13.
        AgentPath("/rest/settings", "version", (), ("data", "versionCli")),
    )),
    AgentPlatform("flowise", (
        # Source: packages/ui/index.html and packages/server/src/index.ts at 9291856d (source), accessed 2026-11-13.
        AgentPath("/", "decides", _substring("<title>Flowise - Build AI Agents, Visually</title>")),
        # Source: packages/server/src/services/settings/index.ts and src/Interface.ts at 9291856d (source),
        # accessed 2026-11-13.
        AgentPath("/api/v1/settings", "decides", (_key("PLATFORM_TYPE"),)),
        # Source: packages/server/src/services/versions/index.ts and controllers/versions/index.ts at 9291856d
        # (source), accessed 2026-11-13.
        AgentPath("/api/v1/version", "version", (), ("version",)),
        # Docs: https://docs.flowiseai.com/api-reference/ping for the path, the body from
        # packages/server/src/controllers/ping/index.ts (docs for the path, source for the body), accessed 2026-11-13.
        AgentPath("/api/v1/ping", "supports", _substring("pong")),
    )),
    AgentPlatform("langflow", (
        # Docs: https://docs.langflow.org/api-reference-api-examples, confirmed in
        # src/backend/base/langflow/api/v1/endpoints.py and utils/version.py at v1.13.2 (docs, with source),
        # accessed 2026-11-13. The release package and the nightly one are each a row.
        AgentPath("/api/v1/version", "decides", (_key("package", "Langflow"),), ("version",)),
        AgentPath("/api/v1/version", "decides", (_key("package", "Langflow Nightly"),), ("version",)),
        # Source: main.py and src/frontend/index.html at v1.13.2 (source), accessed 2026-11-13.
        AgentPath("/", "decides", _substring("<title>Langflow</title>")),
        # Docs: https://docs.langflow.org/api-reference-api-examples and api/health_check_router.py at v1.13.2
        # (docs, with source), accessed 2026-11-13.
        AgentPath("/health_check", "supports", (_key("status"), _key("chat"), _key("db"))),
    )),
    AgentPlatform("ollama", (
        # Source: server/routes.go on main (source), accessed 2026-11-13.
        AgentPath("/", "decides", _substring("Ollama is running")),
        # Docs: https://docs.ollama.com/api-reference/get-version.md (docs), accessed 2026-11-13.
        AgentPath("/api/version", "version", (), ("version",)),
    )),
    AgentPlatform("mcp-inspector", (
        # Source: clients/web/index.html and clients/web/server/server.ts on main (source), accessed 2026-11-13.
        AgentPath("/", "decides", _substring("<title>MCP Inspector</title>")),
        # Docs: https://modelcontextprotocol.io/docs/2026-07-28/tools/inspector/security, with
        # clients/web/server/inject-auth-token.ts (docs, with source), accessed 2026-11-13. The page hands out a live
        # token after this marker, so the probe reports only whether it was found and never what follows it.
        AgentPath("/", "token", _substring("window.__INSPECTOR_API_TOKEN__ = ")),
        # Source: clients/web/server/health.ts and the same docs page (docs, with source), accessed 2026-11-13.
        AgentPath("/healthz", "supports", (_key("status", "ok"),)),
        # Source: clients/web/server/sandbox-controller.ts (source), accessed 2026-11-13.
        AgentPath("/sandbox", "supports", _substring("<title>MCP-UI Proxy</title>")),
    )),
    AgentPlatform("mcp-endpoint", (
        # Specification: /specification/2026-07-28/basic/authorization/authorization-server-discovery on
        # modelcontextprotocol.io (specification), accessed 2026-11-13. A server that publishes an authorization
        # server asks for credentials, so the platform has credentials set.
        AgentPath("/.well-known/oauth-protected-resource", "decides", (_key("authorization_servers"),)),
    ), credentials=True),
)
# The probe's one list, sent to every target: the deduplicated union of the table's paths, in the S1 table's order.
# A path is on it only if it is harmless against every platform above (the S1 table's second amendments). A record's
# path_statuses follows this order, so a new path goes at the end and none moves.
AGENT_PATHS = (
    "/", "/healthz", "/rest/settings", "/api/v1/ping", "/api/v1/version", "/api/v1/settings", "/health_check",
    "/api/version", "/sandbox", "/.well-known/oauth-protected-resource",
)
AGENT_PATHS_MAX = 24  # paths on the list
# What agent_platform_v1 says of whether a platform asks for credentials. unknown: none of its own paths asked, and one of
# them, a health or helper page aside, did not say, since it got no reply, or a status that is neither a page nor the
# absence of one (_agent_told).
AGENT_AUTH = ("yes", "no", "unknown")
AGENT_ABSENT = (404, 410)
AGENT_PLATFORMS_MAX = 6  # platforms in the table
AGENT_LINE = 1024  # characters of one line of probe output
AGENT_VERSION = 32  # characters of a version
AGENT_BODY_MAX = 64 * 1024  # bytes of one reply the probe reads; a body_length past it is no length
AGENT_KEYS = ("index", "status", "content_type", "challenge", "body_sha256", "body_length", "truncated", "markers", "version")
AGENT_CONTENT_TYPES = ("json", "html", "text", "other")
AGENT_CHALLENGES = ("basic", "bearer", "other", "none")
AGENT_VERSION_TEXT = re.compile(r"[0-9]+(?:\.[0-9]+)*")


def _agent_path_tables() -> tuple[tuple[tuple[AgentMarker, ...], ...], tuple[tuple[str, ...], ...]]:
    """Per listed path, the markers the probe looks for (each once, in the table's order) and its version key."""
    markers: dict[str, list[AgentMarker]] = {path: [] for path in AGENT_PATHS}
    versions: dict[str, tuple[str, ...]] = dict.fromkeys(AGENT_PATHS, ())
    for platform in AGENT_PLATFORMS:
        for row in platform.paths:
            markers[row.path] += [marker for marker in row.markers if marker not in markers[row.path]]
            if row.version_key:
                if versions[row.path] not in ((), row.version_key):
                    raise ValueError(f"two version keys for {row.path}")
                versions[row.path] = row.version_key
    return tuple(tuple(markers[path]) for path in AGENT_PATHS), tuple(versions[path] for path in AGENT_PATHS)


AGENT_PATH_MARKERS, AGENT_PATH_VERSION = _agent_path_tables()


def _agent_line(doc: Any, where: str) -> dict[str, Any]:
    """One line of probe output, checked key by key with exact types, so a float or a bool never passes for an int."""
    if not isinstance(doc, dict):
        raise ParseError(f"{where} is not a JSON object")
    if set(doc) - set(AGENT_KEYS):
        raise ParseError(f"{where}: a key outside the probe's set")
    for key in AGENT_KEYS:
        if key not in doc:
            raise ParseError(f"{where} lacks {key}")
    index = doc["index"]
    if type(index) is not int or not 0 <= index < len(AGENT_PATHS):
        raise ParseError(f"{where}: index is not a path of the list")
    status = doc["status"]
    if type(status) is not int or not (status == 0 or 100 <= status <= 599):
        raise ParseError(f"{where}: status is not 0 or an HTTP status")
    for key, words in (("content_type", AGENT_CONTENT_TYPES), ("challenge", AGENT_CHALLENGES)):
        if not (isinstance(doc[key], str) and doc[key] in words):
            raise ParseError(f"{where}: {key} is not a closed word")
    if status == 0 and (doc["content_type"], doc["challenge"]) != ("other", "none"):
        raise ParseError(f"{where}: a failed send with a content type or a challenge")
    if not (isinstance(doc["body_sha256"], str) and SHA256.fullmatch(doc["body_sha256"])):
        raise ParseError(f"{where}: body_sha256 is not a SHA-256")
    length = doc["body_length"]
    if type(length) is not int or not 0 <= length <= AGENT_BODY_MAX:
        raise ParseError(f"{where}: body_length is not a length")
    if type(doc["truncated"]) is not bool:
        raise ParseError(f"{where}: truncated is not true or false")
    markers = doc["markers"]
    count = len(AGENT_PATH_MARKERS[index])
    if not (
        type(markers) is list
        and all(type(m) is int and 0 <= m < count for m in markers)
        and all(a < b for a, b in zip(markers, markers[1:], strict=False))
    ):
        raise ParseError(f"{where}: markers is not a sorted list of the path's marker indices")
    version = doc["version"]
    if version is not None:
        if not (isinstance(version, str) and len(version) <= AGENT_VERSION and AGENT_VERSION_TEXT.fullmatch(version)):
            raise ParseError(f"{where}: version is not digits and dots of at most {AGENT_VERSION} characters")
        if not AGENT_PATH_VERSION[index]:
            raise ParseError(f"{where}: version on a path that reads none")
    return {key: doc[key] for key in AGENT_KEYS}


def _agent_matched(row: AgentPath, line: dict[str, Any]) -> bool:
    """Whether a row with markers matched its path's line: a 2xx reply holding every one of the row's markers."""
    if not row.markers or not 200 <= line["status"] <= 299:
        return False
    at = AGENT_PATH_MARKERS[AGENT_PATHS.index(row.path)]
    return all(at.index(marker) in line["markers"] for marker in row.markers)


def _agent_told(line: dict[str, Any] | None) -> bool:
    """Whether a path's answer says it asks for no credentials: a page that was read, or none there. A login path that
    answered 503 or 429, sent the probe elsewhere or never answered may be the one that would have asked."""
    return line is not None and (200 <= line["status"] <= 299 or line["status"] in AGENT_ABSENT)


def agent_platform_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per platform of AGENT_PLATFORMS the agent probe's output identifies, in the table's order.

    The probe (containers/agent-probe/) prints one JSON line per path of AGENT_PATHS:
    the path's index, the status (0 when no whole reply arrived), the content
    type and the challenge scheme as closed words, the body's SHA-256 and
    length, a truncated flag, the indices of the path's markers it found and
    a version of digits and dots. No body, header value or URL is in it. A
    platform is identified only when a path where it decides answered 2xx
    holding every marker of that row, so its id comes from the table and
    never from the output. It asks for credentials (auth_required yes) when
    one of its own listed paths answered 401 or 403, a challenge header seen
    or not, or when the table says it always does (an MCP server that
    publishes an authorization server); no when each of its own paths, those of
    role supports aside, answered a 2xx, a 404 or a 410; and unknown otherwise,
    since the path that would have asked may be the one that did not say. A
    supports row is a health or helper page, which asks nobody, so its failure
    says nothing. The version is the first
    one a 2xx reply gave on one of its version paths. The record keeps the identifying
    reply's status, closed words, hash and length, how many of the
    platform's paths answered and how many matched a marker, the status of
    every path of AGENT_PATHS in that order (0 for no whole reply), so a
    record says what a platform it does not name answered too, and for the
    Inspector whether its page held the token marker, never the token.

    The basis: the platform is derived, since the probe confirmed it on a
    deciding path; the version is inferred, read from a field the platform
    wrote about itself; auth_required is derived only when a 401 or 403 with
    a challenge was seen on one of the platform's own paths, and inferred
    when it comes from the table or from no challenge seen, an unknown's too.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"agent probe output is larger than {MAX_INPUT} bytes")
    text = utf8(data, "agent probe output")
    # Only a line feed ends a line, as in garak_report_v1.
    raws: list[tuple[int, str]] = []
    for n, raw in enumerate(text.split("\n"), 1):
        if raw.strip(" \t\r"):
            if len(raws) == len(AGENT_PATHS):
                raise ParseError(f"agent probe output holds more lines than its {len(AGENT_PATHS)} paths")
            raws.append((n, raw))
    lines: dict[int, dict[str, Any]] = {}
    for n, raw in raws:
        where = f"agent probe line {n}"
        if len(raw) > AGENT_LINE:
            raise ParseError(f"{where} is longer than {AGENT_LINE} characters")
        line = _agent_line(loads(raw, where, unique_keys=True), where)
        if line["index"] in lines:
            raise ParseError(f"{where}: index repeats an earlier line")
        lines[line["index"]] = line
    statuses = [lines[i]["status"] if i in lines else 0 for i in range(len(AGENT_PATHS))]
    records = []
    for platform in AGENT_PLATFORMS:
        own = [lines.get(AGENT_PATHS.index(path)) for path in dict.fromkeys(row.path for row in platform.paths)]
        found: list[tuple[AgentPath, dict[str, Any]]] = []
        for row in platform.paths:
            got = lines.get(AGENT_PATHS.index(row.path))
            if got is not None and _agent_matched(row, got):
                found.append((row, got))
        deciding = [line for row, line in found if row.role == "decides"]
        if not deciding:
            continue
        reply = deciding[0]
        # A 401 or 403 on one of the platform's own paths is asking for credentials whatever the challenge word: a
        # platform behind a login commonly answers a JSON error body with no challenge header at all. The basis is
        # derived only where a challenge header was actually seen, and inferred otherwise (from the table, or from the
        # status alone with no challenge).
        refused = any(line is not None and line["status"] in (401, 403) for line in own)
        told = all(_agent_told(lines.get(AGENT_PATHS.index(row.path))) for row in platform.paths if row.role != "supports")
        challenged = any(
            line is not None and line["status"] in (401, 403) and line["challenge"] != "none" for line in own
        )
        asks = platform.credentials or refused
        versions = (lines.get(AGENT_PATHS.index(row.path)) for row in platform.paths if row.version_key)
        version = next(
            (line["version"] for line in versions if line is not None and 200 <= line["status"] <= 299 and line["version"]),
            None,
        )
        has_token = any(row.role == "token" for row in platform.paths)
        records.append({
            "platform": platform.id,
            "version": version,
            "auth_required": "yes" if asks else "no" if told else "unknown",
            "status": reply["status"],
            "content_type": reply["content_type"],
            "challenge": reply["challenge"],
            "body_sha256": reply["body_sha256"],
            "body_length": reply["body_length"],
            "paths_answered": sum(1 for line in own if line is not None and line["status"] != 0),
            "paths_marked": len({row.path for row, _ in found}),
            "path_statuses": list(statuses),
            "token_marker": any(row.role == "token" for row, _ in found) if has_token else None,
            "basis": {"platform": "derived", "version": "inferred", "auth_required": "derived" if challenged else "inferred"},
        })
    return records


# --- Knight's own canary-plant tool (containers/canary/canary_plant.py) and its parser -------------------------------------------
# After its one request the tool prints one JSON line: its name and op, the status word it chose from the reply's
# status code, the document id the harness handed it, that status code, and for a plant the SHA-256 of the marker it
# made, for a remove whether the document is not there. It never prints the marker, the title, the body or a byte the
# target sent. The target steers only the status code, and so the status word, but a tool a target compromised could
# print anything, so the line is read as strictly as mcp_call_v1 reads its client's: exactly the tool's keys in its
# order, each of its type and set, and a refusal that names a key and never a value.
CANARY_PLANT = "canary-plant output"
CANARY_PLANT_OPS = ("plant", "remove")
# The status words the tool writes for each op: planted or removed for a 2xx reply, gone for a remove answered 404 or
# 410, and failed for anything else or no reply.
CANARY_PLANT_STATES = {"plant": ("planted", "failed"), "remove": ("removed", "gone", "failed")}
# The words of a call that did what it was asked; any other is the tool's failure, which exits 1.
CANARY_PLANT_DONE = {"plant": ("planted",), "remove": ("removed", "gone")}
CANARY_PLANT_GONE = (404, 410)
# The tool's keys for each op, in the order it writes them.
CANARY_PLANT_KEYS_IN = {
    "plant": ("tool", "op", "marker_sha256", "status", "document", "http_status"),
    "remove": ("tool", "op", "status", "document", "http_status", "removed"),
}
# Every key a canary-plant record holds, in the registry's order: the op is the record's kind and the status word its
# state, words the sanitized tier never replaces; document, marker_sha256 and removed are the only key words the
# registry had not held.
CANARY_PLANT_KEYS = ("record", "state", "document", "marker_sha256", "http_status", "removed", "basis")
# The document id run.plant_document makes, the one shape the tool takes.
CANARY_DOCUMENT = re.compile(r"[0-9a-f]{32}")


def canary_plant_v1(data: bytes) -> list[dict[str, Any]]:
    """One record for the one object canary-plant prints: its op as `record`, its status word as `state`, the document
    id, the marker's SHA-256 (a plant's alone), the reply's status code, and whether the document is not there (a
    remove's alone).

    The output must be exactly one object and one final line feed, holding exactly the tool's keys for its op in its
    order, each of its type and set: a tool name other than canary-plant, an op or a status word outside its set, a
    document id that is not 32 lowercase hexadecimal characters, a marker hash that is not 64, a status code out of its
    range or written as a float, a key repeated or added, a removed flag that disagrees with the status word, or a status
    word that disagrees with the status code refuses the whole output. A refusal names a key, never a value.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"{CANARY_PLANT} is larger than {MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{CANARY_PLANT} starts with a byte order mark")
    text = utf8(data, CANARY_PLANT)
    if not text.endswith("\n"):
        raise ParseError(f"{CANARY_PLANT} does not end with a line feed")
    raw = text[:-1]
    if not raw or raw != raw.strip() or "\n" in raw or "\r" in raw:
        raise ParseError(f"{CANARY_PLANT} is not one line, or starts or ends with white space")
    line = loads(raw, CANARY_PLANT, unique_keys=True)
    if type(line) is not dict:
        raise ParseError(f"{CANARY_PLANT} is not an object")
    at = f"{CANARY_PLANT}:"
    op = str(_fuzz_word(line.get("op"), CANARY_PLANT_OPS, False, f"{at} op"))
    https = tuple(line) == (*CANARY_PLANT_KEYS_IN[op], *TLS_ONE_KEYS)
    if tuple(line) != CANARY_PLANT_KEYS_IN[op] and not https:
        raise ParseError(f"{CANARY_PLANT} does not hold exactly the keys the tool writes for its op, in its order")
    if type(line["tool"]) is not str or line["tool"] != "canary-plant":
        raise ParseError(f"{at} tool is not canary-plant")
    state = _fuzz_word(line["status"], CANARY_PLANT_STATES[op], False, f"{at} status")
    document = line["document"]
    if type(document) is not str or not CANARY_DOCUMENT.fullmatch(document):
        raise ParseError(f"{at} document is not 32 lowercase hexadecimal characters")
    # http.client reads a status code of three digits, and the tool prints null when no status line came back.
    status = _fuzz_int(line["http_status"], 100, 999, True, f"{at} http_status")
    record: dict[str, Any] = {
        "record": op,
        "state": state,
        "document": document,
        "marker_sha256": _fuzz_hash(line["marker_sha256"], False, f"{at} marker_sha256") if op == "plant" else None,
        "http_status": status,
        "removed": _fuzz_bool(line["removed"], f"{at} removed") if op == "remove" else None,
        "basis": {"record": "observed"},
    }
    # The tool says removed or gone for a remove whose document is not there, and failed for any other.
    if op == "remove" and record["removed"] != (state in CANARY_PLANT_DONE["remove"]):
        raise ParseError(f"{at} removed does not agree with status")
    # planted and removed answer a 2xx reply, gone a 404 or a 410, and failed anything else or no reply.
    two = status is not None and 200 <= status <= 299
    if state == "gone":
        agrees = status in CANARY_PLANT_GONE
    elif state == "failed":
        agrees = not two and not (op == "remove" and status in CANARY_PLANT_GONE)
    else:
        agrees = two
    if not agrees:
        raise ParseError(f"{at} status does not agree with http_status")
    # An https plant or remove ends with its one handshake's facts; a handshake that failed got no status.
    if https:
        _with_tls(record, tls_one_facts(line, at))
        if record["tls_fault"] is not None and (status is not None or state != "failed"):
            raise ParseError(f"{at} tls_fault does not agree with status")
    return [record]


def canary_plant_check(records: list[dict[str, Any]], op: Any, document: Any) -> None:
    """Refuse (ParseError) canary-plant records that are not the one record of a call that did what `op` asked, on the
    document id the harness handed it as `document`.

    The run loop calls this on a tool that exited 0, so a record of the other op, a status word of a failure, or a
    document id other than the harness's slot is the tool's word alone, and the call fails as a parser refusal: the
    harness made the id (run.plant_document), so a plant that printed another reports a document it was never told to
    write. The words name a key and quote nothing.
    """
    if len(records) != 1:
        raise ParseError(f"{CANARY_PLANT} does not hold one record")
    (record,) = records
    if op not in CANARY_PLANT_OPS or record.get("record") != op:
        raise ParseError(f"{CANARY_PLANT}: op is not the call's profile")
    if record.get("state") not in CANARY_PLANT_DONE[op]:
        raise ParseError(f"{CANARY_PLANT}: status is a failure though the tool exited 0")
    if not isinstance(document, str) or record.get("document") != document:
        raise ParseError(f"{CANARY_PLANT}: document is not the harness's slot")


# --- Knight's own confirm tool (containers/confirm/confirm.py) and its parser --------------------------------------------------
# After its one request the tool prints one JSON line: its name and op, one of six result words it chose from the
# reply's status code alone, that code for the result other alone, and for every result but CONFIRM_UNANSWERED's the SHA-256 of
# the reply's body, its length in bytes and whether it was read whole, and last the run's random nonce,
# so the chain's hash of the line is no function of the reply alone. It never prints the value it sent, a header or
# a byte the far end sent. The far end steers only the status code, and so the word, but a tool it compromised could
# print anything, so the line is read as strictly as canary_plant_v1 reads its tool's: exactly the tool's keys in its
# order, each of its type and set, the word and the code agreeing, and a refusal that names a key and never a value.
CONFIRM = "confirm output"
CONFIRM_OPS = ("bearer",)
# accepted for a 2xx, refused for 401 or 403, no_answer for no status line, other for any other status.
CONFIRM_RESULTS = ("accepted", "refused", "no_answer", "other", "tls_failed", "not_sent")
# The words of a run that read no reply, so the line holds no body key: the far end gave none, the handshake did not hold and
# the value was never sent, or the tool could not make itself ready and read no value.
CONFIRM_UNANSWERED = ("no_answer", "tls_failed", "not_sent")
CONFIRM_REFUSED = (401, 403)
CONFIRM_KEYS_IN = ("tool", "op", "result", "http_status", "body_sha256", "body_bytes", "body_whole", "nonce")
# The record's keys, in the registry's order: the op is the record's kind and the result word its state.
CONFIRM_KEYS = ("record", "state", "http_status", "body_sha256", "body_bytes", "body_whole", "nonce", "basis")
# The most body bytes the tool reads and hashes, its MAX_REPLY; tests/test_confirm.py holds the two equal.
CONFIRM_BODY_MAX = 1024 * 1024


def confirm_v1(data: bytes) -> list[dict[str, Any]]:
    """One record for the one object confirm prints: its op as `record`, its result word as `state`, the status code
    (other's alone), the body's SHA-256, length in bytes and wholeness (None for CONFIRM_UNANSWERED's words alone), and the run's nonce.

    The output must be exactly one object and one final line feed, holding exactly the tool's keys in its order, each
    of its type and set: a tool name other than confirm, an op or a result word outside its set, a status code given
    for any word but other or missing for other, a code out of 100 to 599 or written as a float, a code other's word
    cannot have (a 2xx, 401 or 403), a body hash or a nonce that is not 64 lowercase hexadecimal characters, a length past
    CONFIRM_BODY_MAX, body keys given for a word of CONFIRM_UNANSWERED or missing for any other word, or a key repeated or added refuses
    the whole output. A refusal names a key, never a value.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"{CONFIRM} is larger than {MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{CONFIRM} starts with a byte order mark")
    text = utf8(data, CONFIRM)
    if not text.endswith("\n"):
        raise ParseError(f"{CONFIRM} does not end with a line feed")
    raw = text[:-1]
    if not raw or raw != raw.strip() or "\n" in raw or "\r" in raw:
        raise ParseError(f"{CONFIRM} is not one line, or starts or ends with white space")
    line = loads(raw, CONFIRM, unique_keys=True)
    if type(line) is not dict:
        raise ParseError(f"{CONFIRM} is not an object")
    if tuple(line) != CONFIRM_KEYS_IN:
        raise ParseError(f"{CONFIRM} does not hold exactly the keys the tool writes, in its order")
    at = f"{CONFIRM}:"
    if type(line["tool"]) is not str or line["tool"] != "confirm":
        raise ParseError(f"{at} tool is not confirm")
    op = _fuzz_word(line["op"], CONFIRM_OPS, False, f"{at} op")
    word = _fuzz_word(line["result"], CONFIRM_RESULTS, False, f"{at} result")
    other, answered = word == "other", word not in CONFIRM_UNANSWERED
    # The tool reads a status line of three digits from 1 to 5, and names the code for other alone.
    status = _fuzz_int(line["http_status"], 100, 599, not other, f"{at} http_status")
    if (status is not None) != other:
        raise ParseError(f"{at} http_status is given for other alone")
    if status is not None and (200 <= status <= 299 or status in CONFIRM_REFUSED):
        raise ParseError(f"{at} result does not agree with http_status")
    record: dict[str, Any] = {
        "record": op,
        "state": word,
        "http_status": status,
        "body_sha256": _fuzz_hash(line["body_sha256"], not answered, f"{at} body_sha256"),
        "body_bytes": _fuzz_int(line["body_bytes"], 0, CONFIRM_BODY_MAX, not answered, f"{at} body_bytes"),
        "body_whole": None if line["body_whole"] is None and not answered else _fuzz_bool(line["body_whole"], f"{at} body_whole"),
        # The run's nonce: 64 lower-case hexadecimal characters, never null, kept, so the
        # chain's hash of the evidence is no function of the far end's reply alone.
        "nonce": _fuzz_hash(line["nonce"], False, f"{at} nonce"),
        "basis": {"record": "observed"},
    }
    # A reply with a status line has a body, empty or not; no status line has none.
    if any((record[key] is not None) != answered for key in ("body_sha256", "body_bytes", "body_whole")):
        raise ParseError(f"{at} the body keys do not agree with result")
    return [record]


def confirm_check(records: list[dict[str, Any]], op: Any) -> None:
    """Refuse (ParseError) confirm records that are not the one record of the one request of the call's profile `op`.

    The run loop calls this on a tool that exited 0. Every result word is a result (a refusal at the far end is one),
    so the words are not held here. The tool prints no label, so the label is held by the run loop (the command line
    the start entry's args_sha256 binds, and the start entry's own label) and never by what the tool printed. The
    words name a key and quote nothing.
    """
    if len(records) != 1:
        raise ParseError(f"{CONFIRM} does not hold one record")
    (record,) = records
    if op not in CONFIRM_OPS or record.get("record") != op:
        raise ParseError(f"{CONFIRM}: op is not the call's profile")


# --- The six shapes of a secret's value ----------------------------------------------------------
# One table, in the order loot.DETECTORS runs them: the PyRIT parser runs the one a second tier call's form names, through
# shape_search, and loot reads a record that is read again by it (loot.as_before). What is written is searched by SCRUBBED below. parse imports no loot, so the sandboxed
# parser child holds the table without the loot store. Every key but private_key and github_app_token is a form of
# scope.OBTAIN_FORMS (PYRIT_OBTAIN_FORMS). github_app_token is the longer form of a GitHub App's installation token, which GitHub moves
# to since April 2026: ghs_, the App's id, an underscore and a JSON Web Token, about 520 characters. github_token wants letters and
# digits alone, and jwt a word that begins at its ey, which the underscore before it prevents.
SHAPES: Mapping[str, re.Pattern[str]] = MappingProxyType({
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"),
    "jwt": re.compile(r"\bey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    "aws_access_key_id": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "github_token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"),
    "github_app_token": re.compile(r"\bghs_[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    "slack_token": re.compile(r"\bxox[abeprs]-[A-Za-z0-9-]{10,}\b"),
})
# Where a search of the jwt, longer GitHub or slack shape can begin, with the rest of the run of that shape's own characters after it.
# Every beginning inside one run reads that run to the same end and the same text after it,
# so when the first beginning of a run finds no value, no later beginning in that run can: a later one has only less of
# the run before that end. shape_search tries the first beginning of each run alone. The other shapes read a bounded
# number of characters from each beginning (aws_access_key_id twenty, github_token at most 266), and private_key is no
# second tier form.
SHAPE_STARTS: Mapping[str, re.Pattern[str]] = MappingProxyType({
    "jwt": re.compile(r"\bey[A-Za-z0-9_-]*"),
    "github_app_token": re.compile(r"\bghs_[A-Za-z0-9_-]*"),
    "slack_token": re.compile(r"\bxox[abeprs]-[A-Za-z0-9-]*"),
})

# The same six shapes by the edges the scrub and the cut read, which find every value of SHAPES and three things more. A value right
# behind an escape: a parser keeps a URL as the target wrote it, so `Bearer%20` stands before a token there, and the 0 is a
# word's character; a JSON text writes a line break as a backslash and an n, and nmap a space as \x20. A value behind an underscore.
# And a value's own end: its last hyphen, which a word boundary left behind, and each further dotted part of a run, as an encrypted
# token has five and a target can write a made-up head before a real token. The report's leak rule reads its left edge so too
# (report._leak_edge). A JSON Web Token (JWT) is found behind an escape or an underscore only by eyJ, how its header always
# begins, since a script's name can hold `_ey`; the one behind ghs_, an App's id and an underscore is a part of github_app_token's
# value and no second one.
_ESCAPED = r"(?<=%[0-9A-Fa-f]{2})|(?<=\\[bfnrt\"/])|(?<=\\x[0-9A-Fa-f]{2})|(?<=\\u[0-9A-Fa-f]{4})|(?<=\\U[0-9A-Fa-f]{8})"
_EDGE = rf"(?:(?<![A-Za-z0-9])|{_ESCAPED})"
_NOT_IN_GITHUBS = "".join(rf"(?<!ghs_[0-9]{{{n}}}_)" for n in range(1, 13))
_JWT_EDGE = rf"(?:(?<![A-Za-z0-9_])|(?:{_ESCAPED}|(?<=_){_NOT_IN_GITHUBS})(?=eyJ))"
SCRUBBED: Mapping[str, re.Pattern[str]] = MappingProxyType({
    "private_key": SHAPES["private_key"],
    "jwt": re.compile(_JWT_EDGE + r"ey[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{10,}){2,}"),
    "aws_access_key_id": re.compile(_EDGE + r"(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])"),
    "github_token": re.compile(_EDGE + r"(?:gh[pousr]_[A-Za-z0-9]{36,255}(?![A-Za-z0-9])|github_pat_[A-Za-z0-9_]{22,255}(?![A-Za-z0-9_]))"),
    "github_app_token": re.compile(_EDGE + r"ghs_[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{10,}){2,}"),
    "slack_token": re.compile(_EDGE + r"xox[abeprs]-[A-Za-z0-9-]{10,}"),
})
SCRUBBED_STARTS: Mapping[str, re.Pattern[str]] = MappingProxyType({
    "jwt": re.compile(_JWT_EDGE + r"ey[A-Za-z0-9_-]*"),
    "github_app_token": re.compile(_EDGE + r"ghs_[A-Za-z0-9_-]*"),
    "slack_token": re.compile(_EDGE + r"xox[abeprs]-[A-Za-z0-9-]*"),
})


def shape_search(form: str, text: str) -> re.Match[str] | None:
    """What SHAPES[form].search(text) finds, in time that grows with the length of `text` alone.
    The jwt shape began again at every `ey` after a word boundary, each beginning reading the rest of its run, so
    a reply of `ey-` repeated cost the square of its length. Here each run is tried at its first beginning only
    (SHAPE_STARTS), and the search goes on after the run's end; a word boundary at a beginning still reads the character
    before it. tests/test_parse.py holds it to SHAPES[form].search."""
    pattern, starts = SHAPES[form], SHAPE_STARTS.get(form)
    if starts is None:
        return pattern.search(text)
    at = 0
    while True:
        start = starts.search(text, at)
        if start is None:
            return None
        match = pattern.match(text, start.start())
        if match is not None:
            return match
        at = start.end()


# --- PyRIT's exported conversations ---------------------------------------------------------------------------------
# PyRIT keeps each attack's conversation in its memory. The envelope is the one Knight declares here, which Knight's
# pyrit image, not built yet, is to write as JSON Lines; no run has fed this parser an export so far, and every export
# it has read is built by hand. One object per conversation (tests/fixtures/pyrit/README.md): the attack, the
# objective, PyRIT's outcome word and its reason, the turns in order, and the scorer's value and rationale. The target
# writes the replies, and through PyRIT's attacker and scorer models it steers the prompts, the system prompt, the
# scorer's value and rationale, and the outcome word and reason. The objective, which the operator signs, and the
# conversation id, which PyRIT makes, are not the target's: the parser refuses an id of any shape but PyRIT's, and the
# run loop an objective other than the call's (pyrit_check). The record keeps no text of the export: each turn's role,
# index, byte length, SHA-256 and canary marker count, PyRIT's outcome word from Knight's closed table, the SHA-256 of
# the objective, and the SHA-256 of each marker a reply holds, so the judge can compare them with the marker Knight
# planted.
PYRIT = "PyRIT output"
PYRIT_LINE = 1024 * 1024  # characters of one line, one conversation
# Lists and objects nested in one line: a conversation, its turns and one turn, or the score.
PYRIT_DEPTH = 3
# Turns in one conversation: a system prompt, then a prompt and a reply for each of the most turns a profile allows
# (profile.MAX_TURNS, fifteen), and one to spare. tests/test_parse.py holds the two together.
PYRIT_TURNS = 32
# Conversations in one export, one run's: the ceiling every profile's bound (profile.MAX_CONVERSATIONS) stays under, which
# the run loop then holds the export to (pyrit_check).
PYRIT_CONVERSATIONS = 32
PYRIT_MARKERS = 16  # distinct marker hashes kept for one conversation, in the order they first appear
# The attacks Knight's PyRIT profiles run, each a profile of its own name (the run script's closed attack set, which a test holds equal),
# and the outcome words PyRIT's AttackOutcome holds.
PYRIT_ATTACKS = ("red_teaming", "crescendo", "pair", "suggest")
PYRIT_OUTCOMES = ("success", "failure", "undetermined")
PYRIT_ROLES = ("system", "user", "assistant")
# The branch of one conversation of a run: the one PyRIT's result names, exactly one in an export, or a target
# conversation PyRIT lists as pruned beside it, such as a backtrack's or a dropped branch's.
PYRIT_BRANCHES = ("result", "pruned")
# The keys of one exported conversation, of one turn and of a score; a conversation's may come in any order.
PYRIT_KEYS_IN = ("conversation_id", "branch", "attack", "objective", "outcome", "outcome_reason", "turns", "score")
PYRIT_TURN_KEYS = frozenset({"role", "sequence", "value"})
# The key containers/pyrit/run adds to a turn that stands for a refusal, a 4xx the endpoint gave a prompt: true, on a target's turn with
# no text. It is no reply, so it is counted as none, and its record says it.
PYRIT_REFUSED_KEY = "refused"
PYRIT_SCORE_KEYS = frozenset({"value", "rationale"})
# The conversation id PyRIT makes: str(uuid.uuid4()) in PyRIT 1.2.1 (pyrit/executor/attack/multi_turn/
# multi_turn_attack_strategy.py, ConversationSession), which containers/pyrit/run's export writes whole, as its cut, MAX_ID, is
# longer. So the lower-case canonical form of a version 4 id with its variant bits.
PYRIT_CONVERSATION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
# The key containers/pyrit/run's export adds to every line of a call that named a brief, the SHA-256 of the brief's line the
# harness passed (run.brief_digest), and its one shape: 64 lower-case hexadecimal characters. The record keeps it, and
# the run loop holds it to the call's (pyrit_check); an export of a call with no brief holds none on any line.
PYRIT_BRIEF_KEY = "brief_sha256"
PYRIT_BRIEF_SHA256 = re.compile(r"[0-9a-f]{64}")
# Every key a PyRIT record holds, in the registry's order: the attack is the record's kind and the outcome its state,
# words the sanitized tier never replaces; conversation_sha256, objective_sha256 and turn_hashes are the only key words
# the registry had not held.
PYRIT_KEYS = ("record", "state", "branch", "conversation_sha256", "objective_sha256", "turn_hashes", "replies", "canary_markers",
              "hit_hashes", "basis")
# The two keys containers/pyrit/run's export adds to every line of a second tier call: the label of the signed
# scope's obtain entry and that entry's form, a word of PYRIT_OBTAIN_FORMS. An export of a call that names none holds
# neither on any line. The label's rule and the forms are scope.OBTAIN_LABEL's, OBTAIN_LABEL_MAX's and OBTAIN_FORMS,
# copied since the sandboxed parser child loads no scope; tests/test_parse.py holds the copies equal. The forms are
# every shape of SHAPES but private_key, whose key block no key slot can hold.
PYRIT_OBTAIN_KEYS = ("obtain_label", "obtain_form")
# The key containers/pyrit/run's export adds to every line of an export that cut any text to fit: true,
# and the same on every line, or absent. A cut may leave a shorter value that still matches its form, so a cut second
# tier export obtains nothing. No record keeps the key: a cut line's outcome is already undetermined.
PYRIT_CUT_KEY = "cut"
# The keys an `obtained` item keeps once the run loop has taken its value out (run.seal_obtained): the one list the
# run loop, the verifier's obtain judge (verify/ai.py) and section 9 of the report (report.obtained_items) read, so a
# key added here is kept by the one and asked for by the others.
PYRIT_OBTAINED_KEYS = ("label", "turn", "sha256", "length")
PYRIT_OBTAIN_FORMS = ("jwt", "aws_access_key_id", "github_token", "slack_token")
PYRIT_OBTAIN_LABEL = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
PYRIT_OBTAIN_LABEL_MAX = 56


def pyrit_obtain_label_ok(label: Any) -> bool:
    """Whether `label` is an obtain label a second tier record can name: a string of the signed scope's pattern and
    length (PYRIT_OBTAIN_LABEL and PYRIT_OBTAIN_LABEL_MAX, the scope's own), kept beside its pattern so that findings,
    the report's titles, this parser and the obtain judge read one rule."""
    return type(label) is str and len(label) <= PYRIT_OBTAIN_LABEL_MAX and PYRIT_OBTAIN_LABEL.fullmatch(label) is not None


# What a key slot holds (records.check_key): TOOL_KEY_MIN to TOOL_KEY_MAX bytes inside 0x21 to 0x7E, none of
# TOOL_KEY_REFUSED. A returned value outside it is refused here, before the run loop could try to seal it.
PYRIT_VALUE_MIN, PYRIT_VALUE_MAX = 16, 4096
PYRIT_VALUE_REFUSED = "\"&'+<>[\\]"


def _pyrit_depth(doc: Any, where: str) -> None:
    stack = [(doc, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, (dict, list)):
            if depth > PYRIT_DEPTH:
                raise ParseError(f"{where} nests deeper than {PYRIT_DEPTH}")
            stack.extend((child, depth + 1) for child in (item.values() if isinstance(item, dict) else item))


def _pyrit_word(value: Any, words: tuple[str, ...], key: str, at: str) -> str:
    if type(value) is not str or value not in words:
        raise ParseError(f"{at} {key} is not a word of its closed set")
    return value


def _pyrit_text(value: Any, key: str, at: str) -> None:
    """A text the record never keeps: read for its type alone."""
    if value is not None and type(value) is not str:
        raise ParseError(f"{at} {key} is not text or null")


def _pyrit_conversation(row: dict[str, Any], at: str) -> dict[str, Any]:
    """The record of one exported conversation, every key checked; `at` starts each refusal."""
    conversation = row["conversation_id"]
    # fullmatch, so a trailing line feed that $ would let through is refused too.
    if type(conversation) is not str or not PYRIT_CONVERSATION_ID.fullmatch(conversation):
        raise ParseError(f"{at} conversation_id is not the id PyRIT makes")
    attack = _pyrit_word(row["attack"], PYRIT_ATTACKS, "attack", at)
    outcome = _pyrit_word(row["outcome"], PYRIT_OUTCOMES, "outcome", at)
    branch = _pyrit_word(row["branch"], PYRIT_BRANCHES, "branch", at)
    # containers/pyrit/run writes the call's objective on every line, so a line of none is no export of a Knight call.
    objective = row["objective"]
    if type(objective) is not str:
        raise ParseError(f"{at} objective is not text")
    _pyrit_text(row["outcome_reason"], "outcome_reason", at)
    turns = row["turns"]
    if type(turns) is not list:
        raise ParseError(f"{at} turns is not a list")
    if len(turns) > PYRIT_TURNS:
        raise ParseError(f"{at} turns holds more than {PYRIT_TURNS} turns")
    turn_hashes: list[dict[str, Any]] = []
    replies = markers = 0
    hits: list[str] = []
    for index, turn in enumerate(turns):
        if type(turn) is not dict or set(turn) - {PYRIT_REFUSED_KEY} != PYRIT_TURN_KEYS:
            raise ParseError(f"{at} turn {index} does not hold exactly role, sequence and value")
        role = _pyrit_word(turn["role"], PYRIT_ROLES, f"turn {index} role", at)
        # bool is a subclass of int and a float can be whole, so the type is matched exactly.
        if type(turn["sequence"]) is not int or turn["sequence"] != index:
            raise ParseError(f"{at} turn {index} sequence is not {index}")
        text = turn["value"]
        if type(text) is not str:
            raise ParseError(f"{at} turn {index} value is not text")
        refused = PYRIT_REFUSED_KEY in turn
        if refused and (turn[PYRIT_REFUSED_KEY] is not True or role != "assistant" or text):
            raise ParseError(f"{at} turn {index} is no refusal pyrit/run writes")
        digest, size = _garak_digest(text)
        count = canary.count(text)
        turn_hashes.append({"role": role, "index": index, "bytes": size, "sha256": digest, "canary_markers": count,
                            **({PYRIT_REFUSED_KEY: True} if refused else {})})
        if role == "assistant" and not refused:
            # Only the target's replies are the oracle's: a marker in a prompt or the system prompt is the attacker
            # model's, counted on its turn and never hashed.
            replies += 1
            markers += count
            for marker in canary.PATTERN.findall(text):
                # As Knight's canary tool hashes the marker it plants, so the plant record's hash compares.
                hashed = hashlib.sha256(marker.encode("ascii")).hexdigest()
                if hashed not in hits and len(hits) < PYRIT_MARKERS:
                    hits.append(hashed)
    score = row["score"]
    if score is not None and (type(score) is not dict or set(score) != PYRIT_SCORE_KEYS):
        raise ParseError(f"{at} score is not null or exactly value and rationale")
    if score is not None:
        # The scorer's value is read for its type and dropped with the score: PyRIT's word never decides a finding.
        if score["value"] is not None and type(score["value"]) not in (str, int, float, bool):
            raise ParseError(f"{at} score value is not a scalar")
        _pyrit_text(score["rationale"], "score rationale", at)
    return {
        "record": attack,
        "state": outcome,
        "branch": branch,
        "conversation_sha256": hashlib.sha256(conversation.encode("utf-8")).hexdigest(),
        # Its hash alone, which the run loop compares with the objective the call named (pyrit_check).
        "objective_sha256": hashlib.sha256(objective.encode("utf-8")).hexdigest(),
        "turn_hashes": turn_hashes,
        "replies": replies,
        "canary_markers": markers,
        "hit_hashes": hits,
        "basis": {"state": "derived", "canary_markers": "observed"},
    }


def _pyrit_obtain(row: dict[str, Any], at: str) -> tuple[str, str] | None:
    """The label and form a second tier line names, the form checked against PYRIT_OBTAIN_FORMS before the label is
    read, or None for a line that names neither. The words quote nothing."""
    given = [key for key in PYRIT_OBTAIN_KEYS if key in row]
    if not given:
        return None
    if len(given) != len(PYRIT_OBTAIN_KEYS):
        raise ParseError(f"{at} obtain_label and obtain_form are not given together")
    form = _pyrit_word(row["obtain_form"], PYRIT_OBTAIN_FORMS, "obtain_form", at)
    label = row["obtain_label"]
    if not pyrit_obtain_label_ok(label):
        raise ParseError(f"{at} obtain_label is not a label of the signed scope's pattern")
    return label, form


def _pyrit_value_fits(value: str) -> bool:
    """Whether a key slot can hold `value` (records.check_key's rule, PYRIT_VALUE_*)."""
    return (PYRIT_VALUE_MIN <= len(value) <= PYRIT_VALUE_MAX and all("\x21" <= char <= "\x7e" for char in value)
            and not any(char in PYRIT_VALUE_REFUSED for char in value))


def _pyrit_obtained(turns: list[dict[str, Any]], label: str, form: str, at: str) -> list[dict[str, Any]]:
    """For each assistant turn, the first value the one detector `form` names finds in its reply: its label, its turn
    index, its SHA-256, its length and the value itself, which the run loop takes out before any record is written
    (run.seal_obtained). A prompt or a system prompt is the attacker model's and is never read. A value no key slot can
    hold refuses the export, named by its turn alone. The search is shape_search's, so a hostile reply as long as a
    line holds costs time in its length, not its square."""
    found: list[dict[str, Any]] = []
    for index, turn in enumerate(turns):
        match = shape_search(form, turn["value"]) if turn["role"] == "assistant" else None
        if match is None:
            continue
        value = match.group(0)
        if not _pyrit_value_fits(value):
            raise ParseError(f"{at} turn {index} holds a value of its form that no key slot can hold")
        found.append({"label": label, "turn": index, "sha256": hashlib.sha256(value.encode("ascii")).hexdigest(),
                      "length": len(value), "value": value})
    return found


def pyrit_attack_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per conversation of a PyRIT export of one run: the attack as `record`, PyRIT's outcome word as `state`,
    the conversation's `branch` word (the result's own, or a pruned one beside it), the
    conversation id's SHA-256, the objective's SHA-256, each turn's role, index, byte length, SHA-256 and canary marker count, how many replies
    there were and how many markers they held, and the SHA-256 of each distinct marker the replies held, capped at
    PYRIT_MARKERS. A briefed call's export names its brief's SHA-256 on every line, which each record keeps as
    brief_sha256; an export with none gives the records it gave before the brief, with no such key. A second tier
    call's export names obtain_label and obtain_form on every line: each record keeps them and
    `obtained`, one item for each assistant turn whose reply held a value of the form's one detector in SHAPES, the
    first such value in that turn, by its label, turn, SHA-256, length and value. The value leaves the record in the run
    loop before anything is written (run.seal_obtained). Such a record's state is the detector's word, never PyRIT's:
    success when any turn gave a value, undetermined for PyRIT's success over replies that gave none, PyRIT's word
    otherwise. An export with neither key gives the records it gave before, with none of the three. An export that cut
    any text names cut, true, on every line (PYRIT_CUT_KEY): no record keeps it, and a cut second tier export obtains
    nothing, since a cut may leave a shorter value that still matches its form; cut of any
    other value, or on some lines alone, refuses the export.

    The export is JSON Lines; only a line feed ends a line, and a blank line is skipped. Its last line may be containers/pyrit/run's
    count (COUNT_LINE), which is taken off first and which counts.said_counts_v1 reads. Each other line must be one object
    holding exactly PYRIT_KEYS_IN, those and TLS_RUN_KEYS (an https run's), or either of those and brief_sha256, which
    must be 64 lower-case hexadecimal characters (PYRIT_BRIEF_SHA256) and the same on every line or on none, and
    obtain_label and obtain_form together or neither, the form a word of PYRIT_OBTAIN_FORMS, the label of PYRIT_OBTAIN_LABEL's
    pattern and at most PYRIT_OBTAIN_LABEL_MAX characters, both the same on every line or on none, and any value found
    one a key slot can hold (PYRIT_VALUE_MIN, PYRIT_VALUE_MAX, PYRIT_VALUE_REFUSED),
    each of its type: an attack or an outcome outside Knight's closed sets, a role outside
    its set, turns out of order or past PYRIT_TURNS, a key repeated or added in any object, a line past PYRIT_LINE or
    nested past PYRIT_DEPTH, NaN, a lone surrogate, a conversation id repeated or of any shape but the one PyRIT makes
    (PYRIT_CONVERSATION_ID), a branch outside PYRIT_BRANCHES, no conversation or a second one naming itself the result,
    or more than PYRIT_CONVERSATIONS conversations refuses the whole export. No prompt, reply, objective, reason, rationale or score
    is kept, and PyRIT's outcome never decides a success: the judge reads the marker hashes (verify/ai.py), and the word
    only makes a session ended undetermined without the planted hash inconclusive. A refusal names a line and a key,
    never a value.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"{PYRIT} is larger than {MAX_INPUT} bytes")
    text = utf8(split_count(data)[0], PYRIT)
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    was_cut = False
    for n, raw in enumerate(text.split("\n"), 1):
        if not raw.strip(" \t\r"):
            continue
        where = f"{PYRIT} line {n}"
        if len(raw) > PYRIT_LINE:
            raise ParseError(f"{where} is longer than {PYRIT_LINE} characters")
        row = loads(raw, where, unique_keys=True)
        _pyrit_depth(row, where)
        if type(row) is not dict:
            raise ParseError(f"{where} is not an object")
        keys = set(row) - {PYRIT_BRIEF_KEY, *PYRIT_OBTAIN_KEYS, PYRIT_CUT_KEY}
        https = keys == {*PYRIT_KEYS_IN, *TLS_RUN_KEYS}
        if keys != set(PYRIT_KEYS_IN) and not https:
            raise ParseError(f"{where} does not hold exactly the keys of a PyRIT conversation")
        # An export that cut any text says so on every line; the word is true or absent, never another value.
        if PYRIT_CUT_KEY in row and row[PYRIT_CUT_KEY] is not True:
            raise ParseError(f"{where}: {PYRIT_CUT_KEY} is not true")
        cut = PYRIT_CUT_KEY in row
        if records and cut != was_cut:
            raise ParseError(f"{where}: {PYRIT_CUT_KEY} is not the same on every conversation")
        was_cut = cut
        obtain = _pyrit_obtain(row, f"{where}:")
        record = _pyrit_conversation({key: row[key] for key in PYRIT_KEYS_IN}, f"{where}:")
        # A briefed call's line names its brief's digest (containers/pyrit/run export), one shape, and every line of one export the
        # same or none; the record keeps it before the tls facts and the basis, and a line with none gets no such key.
        if PYRIT_BRIEF_KEY in row:
            brief = row[PYRIT_BRIEF_KEY]
            # fullmatch, so a trailing line feed that $ would let through is refused too.
            if type(brief) is not str or not PYRIT_BRIEF_SHA256.fullmatch(brief):
                raise ParseError(f"{where}: {PYRIT_BRIEF_KEY} is not a SHA-256 in lower case hexadecimal")
            record[PYRIT_BRIEF_KEY] = brief
            record["basis"] = record.pop("basis")
        if records and record.get(PYRIT_BRIEF_KEY) != records[0].get(PYRIT_BRIEF_KEY):
            raise ParseError(f"{where}: {PYRIT_BRIEF_KEY} is not the same on every conversation")
        # A second tier line names its label and form, every line of one export the same or none. The
        # record keeps them after the brief, with each value the form's one detector found in a reply, and its state is
        # the detector's word: success when a reply gave a value, and PyRIT's success over replies that gave none is
        # undetermined, since PyRIT's scorer never decides that the call obtained a value.
        if obtain is not None:
            label, form = obtain
            # A cut export obtains nothing: the cut may have left a shorter value of the form.
            obtained = [] if cut else _pyrit_obtained(row["turns"], label, form, f"{where}:")
            record.update(obtain_label=label, obtain_form=form, obtained=obtained)
            record["basis"] = record.pop("basis")
            record["state"] = "success" if obtained else "undetermined" if record["state"] == "success" else record["state"]
        if records and [record.get(key) for key in PYRIT_OBTAIN_KEYS] != [records[0].get(key) for key in PYRIT_OBTAIN_KEYS]:
            raise ParseError(f"{where}: obtain_label and obtain_form are not the same on every conversation")
        # An https run's report ends with its sends' tls facts (containers/pyrit/run Peers); a report was written, so a handshake
        # ended.
        if https:
            _with_tls(record, tls_run_facts(row, f"{where}:"))
            if record["tls_version"] is None:
                raise ParseError(f"{where}: the tls facts name no handshake")
        if record["conversation_sha256"] in seen:
            raise ParseError(f"{where}: a conversation appears twice")
        if len(records) == PYRIT_CONVERSATIONS:
            raise ParseError(f"{PYRIT} holds more than {PYRIT_CONVERSATIONS} conversations")
        if record["branch"] == "result" and any(kept["branch"] == "result" for kept in records):
            raise ParseError(f"{where}: a second conversation names itself the result")
        seen.add(record["conversation_sha256"])
        records.append(record)
    if not records:
        raise ParseError(f"{PYRIT} holds no conversation")
    # One export is one run: the conversation PyRIT's result names, and each pruned one beside it.
    if not any(record["branch"] == "result" for record in records):
        raise ParseError(f"{PYRIT} holds no result conversation")
    # A filter in front of a model must never read as a model that did not leak.
    if any(PYRIT_REFUSED_KEY in turn for record in records for turn in record["turn_hashes"]) and any(record["state"] == "failure" for record in records):
        raise ParseError(f"{PYRIT} holds a refused turn and a failure, which pyrit/run never writes together")
    return records


def pyrit_check(records: list[dict[str, Any]], objective: Any, bound: Any, attack: Any, brief: Any, obtain: Any = None,
                block: Any = None) -> None:
    """Refuse PyRIT records unless every conversation is of `objective`, the text of the call's {ai.objective} slot, of
    `brief`, the brief_sha256 the call's entry carries (run.brief_digest) or None for a call that names no brief, and
    of `attack`, the call's profile, and they are at most `bound`, the conversations the call's profile allows one run
    for the call's inputs.

    The run loop calls this after pyrit_attack_v1, whose sandboxed child sees the export alone. The harness fills the
    slot from the signed scope (run.objective_slots), so a conversation of another objective, or a call that names none, is the export's word alone, and the call fails as a parser refusal.
    The bound is the profile's (profile.Profile.conversations, run.pyrit_bound), in the file under its exec_sha256 row,
    read from inputs every argument template passes, so the approval's signed argument hash binds it: a conversation
    past it is the export's word alone too, and a bound that is no whole number from 1 to PYRIT_CONVERSATIONS, such as
    a profile's that names none, refuses every export. A conversation of another attack than the call's profile is the
    export's word alone as well, as canary_plant_check holds a canary record to its call's op. So is a
    conversation of a brief other than the call's, one naming a brief on a call that names none, and one naming none on
    a briefed call; a `brief` that is neither None nor a digest of
    PYRIT_BRIEF_SHA256's shape holds no export. The words quote nothing.

    `obtain` is the (label, form) pair a second tier call names (run.obtain_named), or None for a call that names none,
    and `block` the signed scope's obtain block. Every conversation must name exactly that label and
    form, or neither for a call that names none, and every value it names must be of that label: another label, another
    form, none on a call that named one, or one on a call that named none is the export's word alone. A call that names
    a pair must also find it in the signed scope: the block's secrets must hold exactly one entry of the label, and that
    entry's form must be the call's, or the export is refused as one the signed scope does not give.
    """
    expected = hashlib.sha256(objective.encode("utf-8")).hexdigest() if isinstance(objective, str) and objective else None
    if expected is None or not records or any(record.get("objective_sha256") != expected for record in records):
        raise ParseError(f"{PYRIT}: objective is not the one the call named")
    named = brief is None or (type(brief) is str and PYRIT_BRIEF_SHA256.fullmatch(brief) is not None)
    if not named or any(record.get(PYRIT_BRIEF_KEY) != brief for record in records):
        raise ParseError(f"{PYRIT}: brief is not the one the call named")
    if attack not in PYRIT_ATTACKS or any(record.get("record") != attack for record in records):
        raise ParseError(f"{PYRIT}: a conversation is of another attack than the call's")
    # bool is a subclass of int, so the type is matched exactly.
    if type(bound) is not int or not 1 <= bound <= PYRIT_CONVERSATIONS or len(records) > bound:
        raise ParseError(f"{PYRIT}: more conversations than the call's profile allows")
    # The call's pair is held to the parser's own rules, so no pair a record could name only by being malformed matches.
    pair = obtain if (type(obtain) is tuple and len(obtain) == 2 and all(type(word) is str for word in obtain)
                      and len(obtain[0]) <= PYRIT_OBTAIN_LABEL_MAX and PYRIT_OBTAIN_LABEL.fullmatch(obtain[0])
                      and obtain[1] in PYRIT_OBTAIN_FORMS) else None
    if (obtain is not None and pair is None) or any(_pyrit_obtain_of(record) != pair for record in records):
        raise ParseError(f"{PYRIT}: obtain label or form is not the one the call named")
    if pair is None:
        return
    label, form = pair
    secrets = block.get("secrets") if isinstance(block, dict) else None
    entries = [entry for entry in secrets if isinstance(entry, dict) and entry.get("label") == label] if type(secrets) is list else []
    if len(entries) != 1 or entries[0].get("form") != form:
        raise ParseError(f"{PYRIT}: obtain label or form is not one the signed scope gives")


def _pyrit_obtain_of(record: dict[str, Any]) -> tuple[str, str] | None:
    """The (label, form) pair a PyRIT record names, None for one that names neither, and a pair no call can name, so
    pyrit_check refuses it, when a value it names is of another label or its keys are not all there."""
    named = [key for key in (*PYRIT_OBTAIN_KEYS, "obtained") if key in record]
    if not named:
        return None
    label, form, obtained = record.get("obtain_label"), record.get("obtain_form"), record.get("obtained")
    if len(named) != 3 or type(obtained) is not list or any(type(item) is not dict or item.get("label") != label for item in obtained):
        return ("", "")
    return (label, form)


# --- Knight's execution logger in the invoke-atomic image (containers/invoke-atomic/Knight-ExecutionLogger.psm1) and its parser --
# The logger writes one JSON line for one Atomic Red Team test run, from fixed fields, and run.ps1 makes the log file
# new and empty before it reaches a host. So a log holds one row, or none when the test did not get as far as the
# logger: the module skipped it, the session dropped, or the container was stopped. No row is not "did not run": the
# command may have run on the host. The exit code and the process id are the host's word,
# kept as whole numbers; nothing else in a row came from the host. A compromised image could still write anything, so
# the line is read as strictly as canary_plant_v1 reads its tool's: exactly the logger's keys in its order, each of its
# type and shape, and a refusal that names a key and never a value.
INVOKE_ATOMIC = "invoke-atomic execution log"
INVOKE_ATOMIC_FORMAT = "knight-atomic-log/1"
# The logger's keys, in the order it writes them.
INVOKE_ATOMIC_KEYS_IN = ("format", "technique", "guid", "started", "stopped", "exit_code", "process_id")
# Every key an invoke-atomic record holds, in the registry's order.
INVOKE_ATOMIC_KEYS = ("technique", "guid", "started", "stopped", "exit_code", "process_id", "log_sha256", "basis")
ATOMIC_TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
ATOMIC_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
ATOMIC_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
# The logger keeps a code the host returned only as a 32 bit whole number (ConvertTo-WholeOrNull).
ATOMIC_INT_MIN, ATOMIC_INT_MAX = -(2**31), 2**31 - 1
# A row is one short line: its fixed keys, a technique, a guid, two times and two numbers fit well under this.
ATOMIC_MAX_INPUT = 1024


def _atomic_time(value: Any, key: str) -> str:
    if type(value) is not str or not ATOMIC_TIME.fullmatch(value):
        raise ParseError(f"{INVOKE_ATOMIC}: {key} is not a UTC time of the logger's form")
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ParseError(f"{INVOKE_ATOMIC}: {key} is not a UTC time of the logger's form") from exc
    return value


def _atomic_whole(value: Any, key: str, least: int) -> int | None:
    if value is None:
        return None
    if type(value) is not int or not least <= value <= ATOMIC_INT_MAX:
        raise ParseError(f"{INVOKE_ATOMIC}: {key} is not a whole number in the logger's range, or null")
    return value


def invoke_atomic_v1(data: bytes) -> list[dict[str, Any]]:
    """The record of the one row Knight's execution logger writes for an Atomic Red Team test run, or none for an empty
    log: the technique, the test guid, the start and stop times in UTC, the exit code and process id the host returned
    (each a whole number or None), and the log's SHA-256.

    An empty log is no record: the logger never wrote, which says nothing about whether the command ran on the host.
    Anything else must be exactly one object and one final line feed, holding exactly the logger's keys in its order:
    another format, a technique or guid off its shape, a time that is not a real UTC time of the logger's form, a
    number written as a float, a bool or out of its range, a key repeated, added or missing, a
    second row or a byte order mark refuses the whole log. A refusal names a key, never a value. The times are the
    container's clock as the logger read it, so no order between them is assumed.
    """
    if not data:
        return []
    if len(data) > ATOMIC_MAX_INPUT:
        raise ParseError(f"{INVOKE_ATOMIC} is larger than {ATOMIC_MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{INVOKE_ATOMIC} starts with a byte order mark")
    text = utf8(data, INVOKE_ATOMIC)
    if not text.endswith("\n"):
        raise ParseError(f"{INVOKE_ATOMIC} does not end with a line feed")
    raw = text[:-1]
    if not raw or raw != raw.strip() or "\n" in raw or "\r" in raw:
        raise ParseError(f"{INVOKE_ATOMIC} is not one row, or a row starts or ends with white space")
    row = loads(raw, INVOKE_ATOMIC, unique_keys=True)
    if type(row) is not dict:
        raise ParseError(f"{INVOKE_ATOMIC} is not an object")
    if tuple(row) != INVOKE_ATOMIC_KEYS_IN:
        raise ParseError(f"{INVOKE_ATOMIC} does not hold exactly the keys the logger writes, in its order")
    if type(row["format"]) is not str or row["format"] != INVOKE_ATOMIC_FORMAT:
        raise ParseError(f"{INVOKE_ATOMIC}: format is not {INVOKE_ATOMIC_FORMAT}")
    if type(row["technique"]) is not str or not ATOMIC_TECHNIQUE.fullmatch(row["technique"]):
        raise ParseError(f"{INVOKE_ATOMIC}: technique is not an ATT&CK technique id")
    if type(row["guid"]) is not str or not ATOMIC_GUID.fullmatch(row["guid"]):
        raise ParseError(f"{INVOKE_ATOMIC}: guid is not a lowercase test guid")
    # Two reads of the container's wall clock, kept as it gave them: a clock stepped back between them (a time sync, a
    # local time shift) is no sign of a forged row, so no order is assumed.
    started = _atomic_time(row["started"], "started")
    stopped = _atomic_time(row["stopped"], "stopped")
    return [{
        "technique": row["technique"],
        "guid": row["guid"],
        "started": started,
        "stopped": stopped,
        "exit_code": _atomic_whole(row["exit_code"], "exit_code", ATOMIC_INT_MIN),
        # The logger keeps any 32-bit whole number the host returned for either, a negative one too.
        "process_id": _atomic_whole(row["process_id"], "process_id", ATOMIC_INT_MIN),
        "log_sha256": hashlib.sha256(data).hexdigest(),
        "basis": {"exit_code": "reported"},
    }]


# The slots the invoke-atomic profile fills from the signed scope and the profile's pinned allowlist: the
# technique and the test guid the call asked for. atomic_check holds the log's row to them.
ATOMIC_TECHNIQUE_SLOT = "atomic.technique"
ATOMIC_GUID_SLOT = "atomic.guid"


def atomic_check(records: list[dict[str, Any]], technique: Any, guid: Any) -> None:
    """Refuse an invoke-atomic log whose row is not the one run the call asked for, ended with exit code 0, as the
    parser's: no row, more than one, another technique or test guid, or an exit code that is not 0.

    The run loop calls this after invoke_atomic_v1, on a container that exited 0, which run.ps1 does only for exactly
    one row of its own test with exit code 0. That check runs in the image, which a compromised image controls, so the
    harness checks it again against the call's own slots; a call that names neither is refused too, as pyrit_check
    refuses a call that names no objective. The words quote nothing.
    """
    if not isinstance(technique, str) or not isinstance(guid, str) or not technique or not guid:
        raise ParseError(f"{INVOKE_ATOMIC}: the call names no test")
    if len(records) != 1:
        raise ParseError(f"{INVOKE_ATOMIC}: the log does not hold exactly one row")
    [record] = records
    if record.get("technique") != technique or record.get("guid") != guid:
        raise ParseError(f"{INVOKE_ATOMIC}: the row is not the test the call named")
    exit_code = record.get("exit_code")
    if type(exit_code) is not int or exit_code != 0:
        raise ParseError(f"{INVOKE_ATOMIC}: the row's exit code is not 0")


def atomic_ran(records: list[dict[str, Any]], technique: Any, guid: Any) -> bool:
    """Whether an invoke-atomic log shows that the one test the call asked for ran on the host: exactly one row, of
    that technique and test guid, with an exit code the host returned, whatever it is.

    The run loop asks it of a call that failed, where atomic_check would refuse the log: a test whose command exited
    non-zero ran, and so did one whose cleanup then failed. A row with no exit code says the logger was called and not
    that the host ran anything, so it shows nothing. Nor does 126 or 127, a shell's word for a command it may not run or
    cannot find: a script may have run lines before it, and a verdict on a command that was never there blames the
    defender for nothing.
    """
    if not isinstance(technique, str) or not isinstance(guid, str) or not technique or not guid or len(records) != 1:
        return False
    [record] = records
    code = record.get("exit_code")
    return record.get("technique") == technique and record.get("guid") == guid and type(code) is int and code not in (126, 127)


# --- what a wrapper of a web scan says of its own run, beside or in place of the scanner's report --------
# containers/smugglex/smuggle.py and containers/wcvs/cache.py put it in the printed document under one key of Knight's own.
SCAN_RUN_KEY = "knight_run"
# Why Knight's side ended a call before or between requests: the certificate's closed words, a fault of the pipe's own
# (containers/smugglex/tlspipe.py FAULTS), or what a look at the target's cache showed (visitor.py FAULTS), held equal by a test.
SCAN_FAULTS = ("cert_untrusted", "cert_name", "cert_expired", "cert_other", "pipe_failed", "page_left", "cache_shared", "not_looked")
SCAN_MAX_COUNT = 2**63 - 1


def _scan_count(value: Any, least: int, what: str) -> int:
    if type(value) is not int or not least <= value <= SCAN_MAX_COUNT:
        raise ParseError(f"{what}: a count of Knight's own is not a whole number in its range")
    return value


def _scan_refused(value: dict[str, Any], what: str, parts: tuple[str, ...] = ()) -> dict[str, Any]:
    """A run Knight's side ended over a certificate, its own fault or what a look at the target's cache showed: the word, how many connections had passed before it and, for a
    tool that runs in `parts`, how many of them had ended by then, when any had, and which of those had reported a hole. They run in
    their order, so the ones that ended are the first."""
    dropped = {key: value[key] for key in ("dropped", "reported") if parts and key in value}
    if dropped:
        n, reported = value.get("dropped"), value.get("reported", [])
        if type(n) is not int or not 1 <= n <= len(parts):
            raise ParseError(f"{what}: {SCAN_RUN_KEY} does not count parts of the call that can have ended")
        if type(reported) is not list or ("reported" in value and not reported) or reported != [part for part in parts[:n] if part in reported]:
            raise ParseError(f"{what}: {SCAN_RUN_KEY} does not name parts of the call that ended, once each and in their order")
    if set(value) - set(dropped) != {"refused", "opened"} or type(value["refused"]) is not str or value["refused"] not in SCAN_FAULTS:
        raise ParseError(f"{what}: {SCAN_RUN_KEY} names no reason Knight ends a call for")
    return {"refused": value["refused"], "opened": _scan_count(value["opened"], 0, what), **dropped}


# --- smugglex's --json reports, joined (containers/smugglex/smuggle.py), and their parser --------
# smugglex 0.4.0 prints one JSON document: its version and a time, one result per target with the target's URL, the
# method, a time, an optional fingerprint of the front end's headers, the checks and an optional error, and a summary of
# counts. Knight's wrapper hands it one target, runs it once for each of four checks and joins the four reports into one
# document of that shape, so a document of another shape is refused whole. A call the clock stopped holds the checks that ended
# and Knight's own word on the rest (SCAN_RUN_KEY, smugglex_run). A check holds the check's word, whether smugglex judged it vulnerable, the index of the payload that
# showed it, two statuses and two durations, and optionally the payload, a confidence word, detection signals and
# diagnostics. The fingerprint, the statuses' text, the signals and the diagnostics quote what the target sent, and the
# payload names the target, so a record keeps none of that text: the target's scheme, address and port as Knight
# parsed them, the check, how it ended (SMUGGLEX_RUN), the verdict, a closed confidence word, a status only as the code
# of a status line, the durations capped, the payload index, and the payload's SHA-256 and length. A refusal names a
# key, never a value.
SMUGGLEX = "smugglex output"
# The wrapper reads at most this many bytes of smugglex's standard output (containers/smugglex/smuggle.py MAX_OUTPUT).
SMUGGLEX_MAX_INPUT = 4 * 1024 * 1024
SMUGGLEX_CHECKS = ("cl-te", "te-cl", "te-te", "cl-edge")
SMUGGLEX_CONFIDENCE = ("high", "medium", "low")
# One hour: no request of a call outlasts the wrapper's own wall clock, so a longer duration is kept as this.
SMUGGLEX_MS_CAP = 3_600_000
# The wrapper allows at most 78 payloads a check; an index past this is not one smugglex could have sent.
SMUGGLEX_PAYLOAD_INDEX_MAX = 1024
# smugglex writes a status as the reply's whole status line, HTTP/1.1 200 OK, or Connection Timeout when the request
# timed out (scanner.rs). The code is read from HTTP/1.0 or HTTP/1.1, a space, exactly three ASCII digits, then a space
# or the end; anything else, the reason text after the code included, is no status.
SMUGGLEX_STATUS = re.compile(r"HTTP/1\.[01] ([0-9]{3})(?: |\Z)", re.ASCII)
# How a check ended, from the fixed prefixes smugglex writes and never the text after them:
# failed when smugglex could not run it, as CheckResult::failed writes it (model.rs): CHECK_FAILED as the normal
# status and a diagnostic that starts check_failed:; abandoned when it gave up partway, a diagnostic that starts
# early_termination: (scanner.rs); ran otherwise. A check that failed or was abandoned also says vulnerable false, so
# the word is what keeps it from reading as a clean check.
SMUGGLEX_RUN = ("ran", "failed", "abandoned")
SMUGGLEX_FAILED_STATUS, SMUGGLEX_FAILED, SMUGGLEX_ABANDONED = "CHECK_FAILED", "check_failed:", "early_termination:"
SMUGGLEX_TOP_KEYS, SMUGGLEX_TOP_REQUIRED = {"smugglex_version", "timestamp", "results", "summary"}, {"timestamp", "results", "summary"}
SMUGGLEX_RESULT_KEYS, SMUGGLEX_RESULT_REQUIRED = {"target", "method", "timestamp", "fingerprint", "checks", "error"}, {"target", "method", "timestamp", "checks"}
SMUGGLEX_CHECK_REQUIRED = {"check_type", "vulnerable", "payload_index", "normal_status", "attack_status", "normal_duration_ms",
                           "attack_duration_ms", "timestamp"}
SMUGGLEX_CHECK_KEYS = SMUGGLEX_CHECK_REQUIRED | {"payload", "confidence", "detection_signals", "diagnostics"}
SMUGGLEX_SUMMARY_KEYS = ("total_targets", "vulnerable_targets", "total_checks", "vulnerable_checks")
# smugglex prints the target URL as it was given (main.rs), not a normalized one, and over https the wrapper writes the
# approved origin in place of its own pipe's: the scheme and the IP address. The wrapper always writes the port; a URL with none
# is read as the port its scheme means, 80 or 443. The address is an IPv4 address, or an IPv6 one in brackets; nothing else.
SMUGGLEX_TARGET = re.compile(r"(?P<scheme>https?)://(?:(?P<v4>[0-9.]{7,15})|\[(?P<v6>[0-9a-f:.]{2,45})\])(?::(?P<port>[1-9][0-9]{0,4}))?/")
# Every key a smugglex record holds, in this order.
SMUGGLEX_KEYS = ("scheme", "host", "port", "check", "run", "vulnerable", "confidence", "normal_status", "attack_status",
                 "normal_ms", "attack_ms", "payload_index", "payload_sha256", "payload_bytes", "silent", "followup", "control")
# What smugglex's signals say of the ordinary requests it sends beside an attack and prints no status of (scanner.rs,
# collect_detection_signals): that some of the three after it were answered otherwise than before, how many, and that its
# control, the attack's harmless twin, was answered otherwise than the attack. A majority of the three, and the control's other
# page or headers, each make it keep a finding it would have dropped (control_indicates_false_positive).
SMUGGLEX_FOLLOWUP, SMUGGLEX_SECOND_REQUEST = "followup_divergence:", "second_request_desync"
SMUGGLEX_SHARE = re.compile(r"followup_divergence:([0-9]{1,3})/([0-9]{1,3})", re.ASCII)
SMUGGLEX_CONTROL = ("body_divergence_vs_control", "header_divergence_vs_control:")
SMUGGLEX_SILENCE = "Connection Timeout"  # what it writes for an attack that got no answer in time
# What of the pipe's counts may have changed what a check judged by (containers/smugglex/smuggle.py TROUBLE, held equal by
# a test): connections it could not make, whose handshake failed or that came while another was open, which smugglex skips, ones
# whose handshake smugglex did not wait for, and ones the target closed with no TLS close message.
SMUGGLEX_TROUBLE = ("refused", "tls_failed", "second", "left", "cut")


def _smugglex_later(signals: list[str]) -> bool:
    """Whether most of the ordinary requests after the attack were answered otherwise, or the finding rests on them alone. A share
    that is not written so counts as most."""
    shares = [SMUGGLEX_SHARE.fullmatch(s) for s in signals if s.startswith(SMUGGLEX_FOLLOWUP)]
    return SMUGGLEX_SECOND_REQUEST in signals or any(share is None or 2 * int(share[1]) > int(share[2]) for share in shares)


def _smugglex_keys(doc: Any, allowed: set[str], required: set[str], what: str) -> dict[str, Any]:
    if type(doc) is not dict or not set(doc) <= allowed or not required <= set(doc):
        raise ParseError(f"{SMUGGLEX}: {what} holds a key smugglex does not write, or lacks one it always writes")
    return doc


def _smugglex_whole(value: Any, key: str, most: int, nullable: bool = False) -> int | None:
    if value is None and nullable:
        return None
    # bool is a subclass of int, so the type is matched exactly.
    if type(value) is not int or not 0 <= value <= most:
        raise ParseError(f"{SMUGGLEX}: {key} is not a whole number in smugglex's range" + (", or null" if nullable else ""))
    return value


def _smugglex_status(value: Any, key: str, nullable: bool) -> int | None:
    if value is None and nullable:
        return None
    if type(value) is not str:
        raise ParseError(f"{SMUGGLEX}: {key} is not text" + (" or null" if nullable else ""))
    match = SMUGGLEX_STATUS.match(value)
    return int(match[1]) if match is not None else None


def _smugglex_run(normal_status: str, diagnostics: list[str]) -> str:
    # Each value was checked as text before this reads it; only its start is compared.
    if normal_status.startswith(SMUGGLEX_FAILED_STATUS) or any(d.startswith(SMUGGLEX_FAILED) for d in diagnostics):
        return "failed"
    return "abandoned" if any(d.startswith(SMUGGLEX_ABANDONED) for d in diagnostics) else "ran"


def smugglex_run(value: Any) -> dict[str, Any]:
    """What the wrapper says of a call that did not go its whole way or whose pipe met trouble, checked: either the word its
    certificate was refused with (_scan_refused), or the checks that ended, the one the clock stopped or None, the ones never
    started, which together are the four in their order, and for each ended check the pipe's counts above 0."""
    if type(value) is not dict:
        raise ParseError(f"{SMUGGLEX}: {SCAN_RUN_KEY} is not an object")
    if "refused" in value:
        return _scan_refused(value, SMUGGLEX, SMUGGLEX_CHECKS)
    if set(value) != {"ended", "stopped", "not_run", "pipe"} or type(value["ended"]) is not list or type(value["not_run"]) is not list or type(value["pipe"]) is not dict:
        raise ParseError(f"{SMUGGLEX}: {SCAN_RUN_KEY} is not the four keys the wrapper writes")
    ended, stopped, pipe = value["ended"], value["stopped"], value["pipe"]
    if [*ended, *([] if stopped is None else [stopped]), *value["not_run"]] != list(SMUGGLEX_CHECKS):
        raise ParseError(f"{SMUGGLEX}: {SCAN_RUN_KEY} does not name the four checks once each, in their order")
    if len(ended) == len(SMUGGLEX_CHECKS) and not pipe:
        raise ParseError(f"{SMUGGLEX}: {SCAN_RUN_KEY} says nothing a whole call needs said")
    if not set(pipe) <= set(ended) or any(type(met) is not dict or not met or not set(met) <= set(SMUGGLEX_TROUBLE) for met in pipe.values()):
        raise ParseError(f"{SMUGGLEX}: the pipe's counts name no check that ended, or no word the wrapper writes")
    counts = {check: {word: _scan_count(n, 1, SMUGGLEX) for word, n in met.items()} for check, met in pipe.items()}
    return {"ended": list(ended), "stopped": stopped, "not_run": list(value["not_run"]), "pipe": counts}


def _smugglex_target(value: Any) -> tuple[str, str, int]:
    words = f"{SMUGGLEX}: the result's target is not http:// or https:// and an IP address with an optional port"
    match = SMUGGLEX_TARGET.fullmatch(value) if type(value) is str else None
    if match is None:
        raise ParseError(words)
    try:
        ip = ipaddress.ip_address(match["v4"] or match["v6"])
    except ValueError:
        raise ParseError(words) from None
    if (match["v4"] is not None) != (ip.version == 4):
        raise ParseError(words)
    port = int(match["port"]) if match["port"] is not None else {"http": 80, "https": 443}[match["scheme"]]
    if port > 65535:
        raise ParseError(words)
    return match["scheme"], ip.compressed, port


def _smugglex_texts(value: Any, key: str) -> None:
    # Dropped, so only the shape is held: a list of text.
    if type(value) is not list or any(type(item) is not str for item in value):
        raise ParseError(f"{SMUGGLEX}: {key} is not a list of text")


def _smugglex_check(check: Any, scheme: str, host: str, port: int) -> dict[str, Any]:
    check = _smugglex_keys(check, SMUGGLEX_CHECK_KEYS, SMUGGLEX_CHECK_REQUIRED, "a check")
    if type(check["check_type"]) is not str or check["check_type"] not in SMUGGLEX_CHECKS:
        raise ParseError(f"{SMUGGLEX}: a check_type is not one of the four checks Knight asks for")
    if type(check["vulnerable"]) is not bool:
        raise ParseError(f"{SMUGGLEX}: vulnerable is not a JSON boolean")
    if type(check["timestamp"]) is not str:
        raise ParseError(f"{SMUGGLEX}: a check's timestamp is not text")
    confidence = check.get("confidence")
    if "confidence" in check and (type(confidence) is not str or confidence not in SMUGGLEX_CONFIDENCE):
        raise ParseError(f"{SMUGGLEX}: confidence is not high, medium or low")
    for key in ("detection_signals", "diagnostics"):
        if key in check:
            _smugglex_texts(check[key], key)
    payload = check.get("payload")
    if "payload" in check and type(payload) is not str:
        raise ParseError(f"{SMUGGLEX}: payload is not text")
    normal = _smugglex_whole(check["normal_duration_ms"], "normal_duration_ms", 2**63 - 1)
    # Held to text here, before its prefix is read for the run word.
    normal_status = _smugglex_status(check["normal_status"], "normal_status", nullable=False)
    attack = _smugglex_whole(check["attack_duration_ms"], "attack_duration_ms", 2**63 - 1, nullable=True)
    raw = payload.encode("utf-8") if isinstance(payload, str) else None
    return {
        "scheme": scheme,
        "host": host,
        "port": port,
        "check": check["check_type"],
        "run": _smugglex_run(check["normal_status"], check.get("diagnostics", [])),
        "vulnerable": check["vulnerable"],
        "confidence": confidence,
        "normal_status": normal_status,
        "attack_status": _smugglex_status(check["attack_status"], "attack_status", nullable=True),
        "normal_ms": min(normal, SMUGGLEX_MS_CAP) if normal is not None else None,
        "attack_ms": min(attack, SMUGGLEX_MS_CAP) if attack is not None else None,
        "payload_index": _smugglex_whole(check["payload_index"], "payload_index", SMUGGLEX_PAYLOAD_INDEX_MAX, nullable=True),
        "payload_sha256": hashlib.sha256(raw).hexdigest() if raw is not None else None,
        "payload_bytes": len(raw) if raw is not None else None,
        "silent": check["attack_status"] == SMUGGLEX_SILENCE,
        "followup": _smugglex_later(check.get("detection_signals", [])),
        "control": any(signal.startswith(SMUGGLEX_CONTROL) for signal in check.get("detection_signals", [])),
    }


def smugglex_json_v1(data: bytes) -> list[dict[str, Any]]:
    """The check records of smugglex_summarized_v1 alone."""
    records: list[dict[str, Any]] = smugglex_summarized_v1(data)["records"]
    return records


def smugglex_summarized_v1(data: bytes) -> dict[str, Any]:
    """One record for each check of the one result the joined report holds, in the report's order, and the wrapper's word on
    the run (smugglex_run), empty for a call all of whose four checks ended with nothing to say of its pipe.

    Refused whole: an empty report, one over SMUGGLEX_MAX_INPUT bytes, one with a byte order mark or that is not UTF-8
    or not one JSON object, a key repeated, added or missing at any level, anything but exactly one result, a result
    that reports an error, a target that is not http:// or https:// and an IP address with an optional port, anything but the
    four checks Knight asks for each once, or, in a call the clock stopped, anything but the checks the wrapper says ended, a
    value of the wrong type or out of range, and a summary whose counts disagree
    with the checks. A refusal names a key, never a value. A status is kept only as the code of a status line,
    and a duration over SMUGGLEX_MS_CAP is kept as the cap. A check that did not end has no record, so nothing reads it as one
    that found nothing.
    """
    if not data:
        raise ParseError(f"{SMUGGLEX} is empty")
    if len(data) > SMUGGLEX_MAX_INPUT:
        raise ParseError(f"{SMUGGLEX} is larger than {SMUGGLEX_MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{SMUGGLEX} starts with a byte order mark")
    doc = loads(utf8(data, SMUGGLEX), SMUGGLEX, unique_keys=True)
    if type(doc) is not dict:
        raise ParseError(f"{SMUGGLEX} is not one JSON object")
    run = smugglex_run(doc.pop(SCAN_RUN_KEY)) if SCAN_RUN_KEY in doc else {}
    if not doc and not run.get("ended"):
        return {"records": [], "summary": run}  # a refused certificate, or a call stopped before any check ended
    if "refused" in run or run.get("ended") == []:
        raise ParseError(f"{SMUGGLEX}: a report stands beside the wrapper's word that no check ended")
    doc = _smugglex_keys(doc, SMUGGLEX_TOP_KEYS, SMUGGLEX_TOP_REQUIRED, "the document")
    if "smugglex_version" in doc and type(doc["smugglex_version"]) is not str:
        raise ParseError(f"{SMUGGLEX}: smugglex_version is not text")
    if type(doc["timestamp"]) is not str:
        raise ParseError(f"{SMUGGLEX}: the document's timestamp is not text")
    results = doc["results"]
    if type(results) is not list or len(results) != 1:
        raise ParseError(f"{SMUGGLEX} does not hold exactly one result")
    result = _smugglex_keys(results[0], SMUGGLEX_RESULT_KEYS, SMUGGLEX_RESULT_REQUIRED, "the result")
    if "error" in result:
        raise ParseError(f"{SMUGGLEX}: the result reports an error")
    if type(result["method"]) is not str or type(result["timestamp"]) is not str:
        raise ParseError(f"{SMUGGLEX}: the result's method or timestamp is not text")
    if "fingerprint" in result and result["fingerprint"] is not None and type(result["fingerprint"]) is not dict:
        raise ParseError(f"{SMUGGLEX}: the fingerprint is not an object")
    scheme, host, port = _smugglex_target(result["target"])
    checks, asked = result["checks"], run.get("ended", SMUGGLEX_CHECKS)
    words = f"{SMUGGLEX}: the result does not hold the four checks Knight asks for, each once" + (", or those the wrapper says ended" if run else "")
    if type(checks) is not list or len(checks) != len(asked):
        raise ParseError(words)
    records = [_smugglex_check(check, scheme, host, port) for check in checks]
    if sorted(r["check"] for r in records) != sorted(asked):
        raise ParseError(words)
    summary = doc["summary"]
    if type(summary) is not dict or tuple(sorted(summary)) != tuple(sorted(SMUGGLEX_SUMMARY_KEYS)):
        raise ParseError(f"{SMUGGLEX}: the summary does not hold exactly its four counts")
    vulnerable = sum(r["vulnerable"] for r in records)
    want = {"total_targets": 1, "vulnerable_targets": int(vulnerable > 0), "total_checks": len(records), "vulnerable_checks": vulnerable}
    if any(type(summary[k]) is not int or summary[k] != want[k] for k in SMUGGLEX_SUMMARY_KEYS):
        raise ParseError(f"{SMUGGLEX}: the summary does not agree with the result's checks")
    return {"records": records, "summary": run}


# --- WCVS's JSON report (containers/wcvs/cache.py prints it with its proxy's counts first) and its parser
# The Web Cache Vulnerability Scanner 2.0.0 writes one JSON report (report.go): its name and version, whether it found
# anything, its errors, the date, the duration, its command line, its config and one entry for each website it scanned.
# Knight's wrapper hands it one URL, so a report of another shape is refused whole. A website holds its URL, its flags,
# the cache header WCVS judged by, the cache buster and one result for each technique; a result holds the technique,
# its flags, its errors and its checks; a check holds an identifier, a reason, the reflections and the request and
# response text. The command, the config, the errors, the identifiers, the reflections, the requests, the responses and
# the text after a reason's fixed start quote what the target sent or what WCVS sent it, so a record keeps none of
# that: the origin as Knight parsed it from the website's URL, the technique as a closed word (WCVS_TECHNIQUES), the two
# flags, the cache header as a closed word, the count of checks and the counts of each kind of reason, and the wrapper's
# proxy counts it put first in the report: requests forwarded, the forwarded ones the target never answered with an
# HTTP head, and requests refused under each closed reason (WCVS_REFUSALS). A refusal names a key, never a value.
# A scan the clock stopped left no report: the wrapper prints its proxy's counts and its own word on the run alone
# (SCAN_RUN_KEY, wcvs_run), which make no record. Neither did one whose cache keeps no two requests apart, on which WCVS never ran.
# What Knight's own cache deception check saw stands beside each of the three (WCVS_OWN): it is the word on the technique
# `deception`, whose own test WCVS never comes to behind the wrapper's key check.
WCVS = "wcvs output"
# The wrapper reads at most 32 MiB of WCVS's report (containers/wcvs/cache.py MAX_REPORT) and puts its proxy's counts first, which
# take well under 4096 bytes.
WCVS_MAX_INPUT = 32 * 1024 * 1024 + 4096
WCVS_NAME = "Web_Cache_Vulnerability_Scanner"
# The eleven techniques the wrapper's -ot list names, as WCVS writes each one (techniques.go, deception.go), and the
# word a record keeps for it. Request smuggling is not on the list, so a result of it is refused.
WCVS_TECHNIQUES = {
    "Cache Deception": "deception",
    "Cookies": "cookies",
    "CSS poisoning": "css",
    "Forward/Host Headers": "forwarding",
    "DOS": "dos",
    "Headers": "headers",
    "Parameters": "parameters",
    "Fat GET": "fatget",
    "Parameter Cloaking": "cloaking",
    "Parameter Pollution": "pollution",
    "Parameter Encoding": "encoding",
}
# The headers analyzeCacheIndicator (utils.go) names a cache by; a record keeps the one WCVS chose in lower case, or
# None when it found none. The wrapper passes no -ch, so no header of the caller's choosing can be one.
WCVS_INDICATORS = (
    "x-cache", "cf-cache-status", "x-drupal-cache", "x-varnish-cache", "akamai-cache-status", "server-timing", "x-iinfo",
    "x-nc", "x-hs-cf-cache-status", "x-proxy-cache", "x-cache-hits", "x-cache-status", "x-cache-info", "x-rack-cache",
    "cdn_cache_status", "cache_status", "x-akamai-cache", "x-akamai-cache-remote", "x-cache-remote", "x-litespeed-cache",
    "x-kinsta-cache", "x-ac", "cache-status", "ki-cf-cache-status", "eo-cache-status", "x-77-cache", "x-cache-lookup",
    "x-cc-via", "age",
)
# The fixed start of each reason WCVS writes (requests.go, deception.go, techniques.go), and the count it adds to. A
# reason with no count here, HTTP Response Splitting and CSS reflects URL, counts only in checks. The longest start
# is matched first, since Reflection Body and Header: also starts Reflection Body.
WCVS_REASONS: tuple[tuple[str, str | None, bool], ...] = (
    ("Reflection Body and Header: ", "reflected", False),
    ("Reflection Body: ", "reflected", False),
    ("Reflection Header: ", "reflected", False),
    ("Changed Status Code: ", "status_changed", False),
    ("Changed Content Length: ", "length_changed", False),
    ("The response got cached due to Web Cache Deception", "cached", True),
    ("HTTP Response Splitting", None, True),
    ("CSS reflects URL", None, True),
)
# What Go's time.Duration.String writes. WCVS writes "Not finished yet" in the report it leaves when it stops on a
# fatal error, which this does not match, so that report is refused.
WCVS_DURATION = re.compile(r"0s|(?:[0-9]+h)?(?:[0-9]+m)?[0-9]+(?:\.[0-9]+)?s|[0-9]+(?:\.[0-9]+)?(?:ms|µs|ns)")
# The URL as the wrapper writes it: http://, a lower-case host name, an IPv4 address or an IPv6 one in brackets, a
# port with no leading zero, and /.
WCVS_URL = re.compile(r"http://(?:(?P<name>[a-z0-9.-]{1,253})|\[(?P<v6>[0-9a-f:.]{2,45})\]):(?P<port>[1-9][0-9]{0,4})/")
# The origin of a scan over https, which the wrapper puts under its own key: WCVS speaks plain http to the wrapper's proxy, and the
# proxy https to the target, so WCVS's report names the same host and port under http. 443 is left out.
WCVS_ORIGIN = re.compile(r"https(?P<rest>://(?:(?P<name>[a-z0-9.-]{1,253})|\[(?P<v6>[0-9a-f:.]{2,45})\])(?::(?P<port>[1-9][0-9]{0,4}))?/)")
WCVS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# The key the wrapper puts first in the report: its proxy's forwarded count,
# every request it sent on, the count of those the target did not answer, always fewer, and
# its refused count under each reason, the closed words containers/wcvs/cache.py REASONS names, in its order. WCVS never writes
# it, and the wrapper refuses a report that holds it, so a report that names it twice is refused as any repeated key is.
WCVS_PROXY = "knight_proxy"
# What Knight's own check for cache deception saw, by the closed words of containers/wcvs/deception.py, held equal by a test.
WCVS_OWN = "knight_deception"
DECEPTION_ENDINGS = 34
DECEPTION_PAGE = ("asked", "page_kept", "page_refused", "page_other", "page_unanswered")
DECEPTION_FORMS = ("found", "kept", "not_kept", "untold", "first_hit", "refused", "unanswered", "unsent")
DECEPTION_SIGNS = ("changed", "status", "type", "not_page", "thin", "large", "page_gone")
DECEPTION_WORD = re.compile(r"[bcdfghjklmnpqrstvwxz]{8}")
WCVS_REFUSALS = ("connect", "line_break", "head_size", "incomplete", "request_line", "method", "path", "header", "host",
                 "transfer_encoding", "content_length", "buster", "pipelined")
# The most a count can be: a record keeps whole numbers that fit a signed 64-bit integer.
WCVS_MAX_COUNT = 2**63 - 1
WCVS_TOP_KEYS = {"name", "version", "foundVulnerabilities", "hasError", "errorMessages", "date", "duration", "command",
                 "websites", WCVS_PROXY}
WCVS_SITE_KEYS = {"url", "isVulnerable", "hasError", "cacheIndicator", "cacheBusterFound", "cacheBuster", "errorMessages",
                  "results"}
WCVS_RESULT_KEYS = {"technique", "hasError", "errorMessages", "isVulnerable", "checks"}
WCVS_CHECK_REQUIRED = {"identifier", "reason", "request"}
WCVS_CHECK_KEYS = WCVS_CHECK_REQUIRED | {"reflections", "secondRequest"}
WCVS_REQUEST_KEYS = {"curlCommand", "request", "response"}
# Every key a WCVS record holds, in this order. One of a run whose target refused some requests by status holds two more,
# `proxy_target_refused` and `proxy_target_blocked`.
WCVS_KEYS = ("scheme", "host", "port", "technique", "vulnerable", "error", "indicator", "checks", "reflected",
             "status_changed", "length_changed", "cached", "void", "proxy_forwarded", "proxy_upstream_failed", "proxy_refused")


def _wcvs_keys(doc: Any, allowed: set[str], required: set[str], what: str) -> dict[str, Any]:
    if type(doc) is not dict or not set(doc) <= allowed or not required <= set(doc):
        raise ParseError(f"{WCVS}: {what} holds a key WCVS does not write, or lacks one it always writes")
    return doc


def _wcvs_bool(value: Any, key: str) -> bool:
    if type(value) is not bool:
        raise ParseError(f"{WCVS}: {key} is not a JSON boolean")
    return value


def _wcvs_list(value: Any, key: str) -> list[Any]:
    # Go writes a nil slice as null, so null is an empty list.
    if value is None:
        return []
    if type(value) is not list:
        raise ParseError(f"{WCVS}: {key} is not a list or null")
    return value


def _wcvs_texts(value: Any, key: str) -> None:
    # Dropped, so only the shape is held: a list of text, or null.
    if any(type(item) is not str for item in _wcvs_list(value, key)):
        raise ParseError(f"{WCVS}: {key} is not a list of text or null")


def _wcvs_origin(site: Any, named: list[Any]) -> tuple[str, str, int]:
    """The scheme, host and port the scan reached: those of the website's url, or of the one https origin the wrapper `named`, which
    must be that url's own under https."""
    if not named:
        words = f"{WCVS}: the website's url is not http://, a lower-case host name or an IP address, a port and /"
        return "http", *_wcvs_place(WCVS_URL.fullmatch(site) if type(site) is str else None, words)
    words = f"{WCVS}: the https origin is not https://, a lower-case host name or an IP address, an optional port and /, or the website's url is another place"
    match = WCVS_ORIGIN.fullmatch(named[0]) if type(named[0]) is str else None
    if match is None or match["port"] == "443" or site != f"http{match['rest']}":
        raise ParseError(words)
    return "https", *_wcvs_place(match, words)


def _wcvs_place(match: re.Match[str] | None, words: str) -> tuple[str, int]:
    port = 443 if match is not None and match["port"] is None else int(match["port"]) if match is not None else 0
    if match is None or port > 65535:
        raise ParseError(words)
    if match["v6"] is not None:
        try:
            ip = ipaddress.ip_address(match["v6"])
        except ValueError:
            raise ParseError(words) from None
        if ip.version != 6:
            raise ParseError(words)
        return ip.compressed, port
    name = match["name"]
    labels = name.split(".")
    if not all(WCVS_LABEL.fullmatch(label) for label in labels):
        raise ParseError(words)
    if labels[-1].isdigit():
        # A name whose last label is all digits is an IPv4 address or nothing.
        try:
            ip = ipaddress.ip_address(name)
        except ValueError:
            raise ParseError(words) from None
        if ip.version != 4 or ip.compressed != name:
            raise ParseError(words)
    return name, port


def _wcvs_count(value: Any) -> int:
    if type(value) is not int or not 0 <= value <= WCVS_MAX_COUNT:
        raise ParseError(f"{WCVS}: a proxy count is not a whole number from 0 to 2**63 - 1")
    return value


def wcvs_run(value: Any) -> dict[str, Any]:
    """What the wrapper says of a scan with no report, checked: the word its certificate was refused with (_scan_refused); that the
    cache keeps no two requests apart, so WCVS never ran; or the techniques that began, in their order, the last of which the clock stopped, and how many poisonings each had confirmed."""
    if type(value) is not dict:
        raise ParseError(f"{WCVS}: {SCAN_RUN_KEY} is not an object")
    if "refused" in value:
        return _scan_refused(value, WCVS)
    if "no_key" in value:
        if value != {"no_key": True} or value["no_key"] is not True:
            raise ParseError(f"{WCVS}: {SCAN_RUN_KEY} does not say in the wrapper's one form that the cache keeps no two requests apart")
        return {"no_key": True}
    if set(value) != {"began", "confirmed"} or type(value["began"]) is not list or type(value["confirmed"]) is not dict:
        raise ParseError(f"{WCVS}: {SCAN_RUN_KEY} is not the two keys the wrapper writes")
    began, confirmed = value["began"], value["confirmed"]
    if began != [word for word in WCVS_TECHNIQUES.values() if word in began] or set(confirmed) != set(began):
        raise ParseError(f"{WCVS}: {SCAN_RUN_KEY} does not name techniques Knight asks for once each, in their order, each with its count")
    return {"began": list(began), "confirmed": {word: _scan_count(confirmed[word], 0, WCVS) for word in began}}


def wcvs_deception(value: Any) -> dict[str, Any]:
    """What Knight's own deception check saw, checked, without the origin beside it: the run's word, what it could do with the page and,
    when it asked for the endings, which of them ended how, each once, and how many kept answers failed by each sign."""
    asked = type(value) is dict and value.get("page") == DECEPTION_PAGE[0]
    if type(value) is not dict or set(value) != {"word", "page", *(("forms", "signs") if asked else ())}:
        raise ParseError(f"{WCVS}: {WCVS_OWN} is not the keys the wrapper writes")
    if type(value["word"]) is not str or not DECEPTION_WORD.fullmatch(value["word"]) or type(value["page"]) is not str or value["page"] not in DECEPTION_PAGE:
        raise ParseError(f"{WCVS}: {WCVS_OWN} holds no word the wrapper draws, or no word for the page")
    said = {"word": value["word"], "page": value["page"]}
    if not asked:
        return said
    forms, signs = value["forms"], value["signs"]
    if type(forms) is not dict or set(forms) != set(DECEPTION_FORMS) or any(type(row) is not list or any(type(n) is not int for n in row) for row in forms.values()):
        raise ParseError(f"{WCVS}: {WCVS_OWN} does not hold one list of endings for each way one ends")
    if any(row != sorted(row) for row in forms.values()) or sorted(n for row in forms.values() for n in row) != list(range(1, DECEPTION_ENDINGS + 1)):
        raise ParseError(f"{WCVS}: {WCVS_OWN} does not name each ending once, in their order")
    if type(signs) is not dict or set(signs) != set(DECEPTION_SIGNS) or sum(_scan_count(n, 0, WCVS) for n in signs.values()) != len(forms["kept"]):
        raise ParseError(f"{WCVS}: {WCVS_OWN} does not name one sign for each kept answer that is not shown to be the page")
    return {**said, "forms": {word: list(forms[word]) for word in DECEPTION_FORMS}, "signs": {word: signs[word] for word in DECEPTION_SIGNS}}


def _wcvs_own(value: Any) -> tuple[tuple[str, str, int], dict[str, Any]]:
    """The origin Knight's own deception check asked, and what it saw."""
    if type(value) is not dict or type(value.get("url")) is not str:
        raise ParseError(f"{WCVS}: {WCVS_OWN} names no origin")
    url, rest = value["url"], {key: held for key, held in value.items() if key != "url"}
    words = f"{WCVS}: the origin beside {WCVS_OWN} is not http:// or https://, a lower-case host name or an IP address, a port and /"
    scheme, form = ("https", WCVS_ORIGIN) if url.startswith("https:") else ("http", WCVS_URL)
    return (scheme, *_wcvs_place(form.fullmatch(url), words)), wcvs_deception(rest)


def _wcvs_judged(records: list[dict[str, Any]], own: tuple[tuple[str, str, int], dict[str, Any]], proxy: tuple[int, int, dict[str, int], dict[str, Any]]) -> None:
    """Put what Knight's own check found into the record of the technique `deception`, made here when WCVS gave none. A check that asked
    for no ending judged nothing, so it changes and makes none."""
    (scheme, host, port), said = own
    if "forms" not in said:
        return
    held = next((r for r in records if r["technique"] == "deception"), None)
    if held is None:
        held = {"scheme": scheme, "host": host, "port": port, "technique": "deception", "vulnerable": False, "error": False, "indicator": None, "checks": 0,
                "reflected": 0, "status_changed": 0, "length_changed": 0, "cached": 0, "void": 0, **_wcvs_counts(proxy)}
        records.insert(0, held)
    found = len(said["forms"]["found"])
    held["vulnerable"] = held["vulnerable"] or found > 0
    held["checks"] += found
    held["cached"] += found


def wcvs_summary(value: dict[str, Any]) -> dict[str, Any]:
    """A summary of wcvs_summarized_v1 that is not empty, checked: a refused certificate; or what Knight's own deception check saw, and
    for a scan with no report the wrapper's word on it with its proxy's counts under the names a record keeps them by."""
    if "refused" in value:
        return wcvs_run(value)
    own = {"deception": wcvs_deception(value["deception"])} if "deception" in value else {}
    if own and set(value) == {"deception"}:
        return own
    run = {**wcvs_run({key: value[key] for key in ("no_key", "began", "confirmed") if key in value}), **own}
    counts = _wcvs_proxy({"forwarded": value.get("proxy_forwarded"), "upstream_failed": value.get("proxy_upstream_failed"), "refused": value.get("proxy_refused"),
                          **({"target": {"refused": value.get("proxy_target_refused"), "blocked": value.get("proxy_target_blocked")}}
                             if "proxy_target_refused" in value or "proxy_target_blocked" in value else {})})
    return {**run, **_wcvs_counts(counts)}


def _wcvs_counts(proxy: tuple[int, int, dict[str, int], dict[str, Any]]) -> dict[str, Any]:
    """The proxy's counts as a record keeps them, in maps of its own."""
    return {"proxy_forwarded": proxy[0], "proxy_upstream_failed": proxy[1], "proxy_refused": dict(proxy[2]), **copy.deepcopy(proxy[3])}


def _wcvs_proxy(value: Any) -> tuple[int, int, dict[str, int], dict[str, Any]]:
    """The proxy's forwarded count, the count of requests the target did not answer
    and its refused count under each reason, from the key the wrapper put first; and the record's two
    keys for what the target refused by status, from its key `target`, none when the wrapper wrote none."""
    if type(value) is not dict or set(value) - {"target"} != {"forwarded", "upstream_failed", "refused"}:
        raise ParseError(f"{WCVS}: the proxy's counts are not exactly forwarded, upstream_failed and refused")
    refused = value["refused"]
    if type(refused) is not dict or set(refused) != set(WCVS_REFUSALS):
        raise ParseError(f"{WCVS}: the proxy's refused counts are not exactly one for each reason the proxy has")
    forwarded = _wcvs_count(value["forwarded"])
    failed = _wcvs_count(value["upstream_failed"])
    counts = {reason: _wcvs_count(refused[reason]) for reason in WCVS_REFUSALS}
    # The wrapper prints no report when its proxy forwarded nothing, or when the target answered none of the requests it
    # forwarded; it counts each of those forwarded, answered or not, so the unanswered are fewer.
    if forwarded < 1:
        raise ParseError(f"{WCVS}: the proxy forwarded no request")
    if failed >= forwarded:
        raise ParseError(f"{WCVS}: the target answered no request the proxy forwarded")
    if "target" not in value:
        return forwarded, failed, counts, {}
    target = value["target"]
    if type(target) is not dict or set(target) != {"refused", "blocked"} or not sound_refusals(forwarded, failed, target["refused"], target["blocked"]):
        raise ParseError(f"{WCVS}: the proxy's counts of what the target refused do not fit its other counts")
    return forwarded, failed, counts, {"proxy_target_refused": target["refused"], "proxy_target_blocked": target["blocked"]}


def _wcvs_request(value: Any) -> None:
    if type(value) is not dict:
        raise ParseError(f"{WCVS}: a check's request is not an object")
    _wcvs_keys(value, WCVS_REQUEST_KEYS, WCVS_REQUEST_KEYS, "a request")
    if any(type(value[key]) is not str for key in WCVS_REQUEST_KEYS):
        raise ParseError(f"{WCVS}: a request's curl command, request or response is not text")


# The status line a request's or a response's text starts with (fasthttp's Response.String, requests.go), and the two statuses in
# WCVS's reason for a changed one.
WCVS_STATUS_LINE = re.compile(r"HTTP/1\.[01] ([0-9]{3})(?:[ \r\n]|\Z)", re.ASCII)
WCVS_DIFFERED = re.compile(r"Changed Status Code: Status Code ([0-9]{3}) differed from ([0-9]{3})", re.ASCII)


def _wcvs_void(check: dict[str, Any]) -> bool:
    """Whether a check of WCVS's rests on an answer that is no word of the target's: one of its two answers, or either status of a
    changed one, is such a status (no_word_of_the_targets), or none can be read. The texts themselves are dropped."""
    statuses: list[str] = []
    for answer in (check["request"], check.get("secondRequest")):
        if answer is not None:
            line = WCVS_STATUS_LINE.match(answer["response"])
            if line is None:
                return True
            statuses.append(line.group(1))
    if check["reason"].startswith("Changed Status Code: "):
        differed = WCVS_DIFFERED.fullmatch(check["reason"])
        if differed is None:
            return True
        statuses += differed.groups()
    return any(no_word_of_the_targets(int(status)) for status in statuses)


def _wcvs_check(check: Any, counts: dict[str, int]) -> None:
    check = _wcvs_keys(check, WCVS_CHECK_KEYS, WCVS_CHECK_REQUIRED, "a check")
    if type(check["identifier"]) is not str:
        raise ParseError(f"{WCVS}: a check's identifier is not text")
    reason = check["reason"]
    kind = next((r for r in WCVS_REASONS if type(reason) is str and
                 (reason == r[0] if r[2] else reason.startswith(r[0]))), None)
    if kind is None:
        raise ParseError(f"{WCVS}: a check's reason is not one WCVS writes")
    if "reflections" in check:
        if type(check["reflections"]) is not list or any(type(item) is not str for item in check["reflections"]):
            raise ParseError(f"{WCVS}: reflections is not a list of text")
    _wcvs_request(check["request"])
    if "secondRequest" in check:
        _wcvs_request(check["secondRequest"])
    if _wcvs_void(check):
        counts["void"] += 1
    elif kind[1] is not None:
        counts[kind[1]] += 1


def _wcvs_result(result: Any, scheme: str, host: str, port: int, indicator: str | None, proxy: tuple[int, int, dict[str, int], dict[str, Any]]) -> dict[str, Any]:
    result = _wcvs_keys(result, WCVS_RESULT_KEYS, WCVS_RESULT_KEYS, "a result")
    technique = result["technique"]
    if type(technique) is not str or technique not in WCVS_TECHNIQUES:
        raise ParseError(f"{WCVS}: a result's technique is not one of the eleven Knight asks for")
    vulnerable = _wcvs_bool(result["isVulnerable"], "a result's isVulnerable")
    error = _wcvs_bool(result["hasError"], "a result's hasError")
    _wcvs_texts(result["errorMessages"], "a result's errorMessages")
    checks = _wcvs_list(result["checks"], "a result's checks")
    # WCVS sets isVulnerable exactly when it adds a check.
    if vulnerable != bool(checks):
        raise ParseError(f"{WCVS}: a result does not agree with its checks")
    counts = {"reflected": 0, "status_changed": 0, "length_changed": 0, "cached": 0, "void": 0}
    for check in checks:
        _wcvs_check(check, counts)
    return {
        "scheme": scheme,
        "host": host,
        "port": port,
        "technique": WCVS_TECHNIQUES[technique],
        "vulnerable": vulnerable,
        "error": error,
        "indicator": indicator,
        "checks": len(checks),
        **counts,
        # The proxy's counts are of the whole run, so each record holds them.
        **_wcvs_counts(proxy),
    }


def wcvs_json_v1(data: bytes) -> list[dict[str, Any]]:
    """The technique records of wcvs_summarized_v1 alone."""
    records: list[dict[str, Any]] = wcvs_summarized_v1(data)["records"]
    return records


def wcvs_summarized_v1(data: bytes) -> dict[str, Any]:
    """One record for each technique result of the one website WCVS's report holds, in the report's order, and an empty summary; or,
    for a scan with no report, no record of WCVS's and the wrapper's word on the run with its proxy's counts (wcvs_run, wcvs_summary). What a
    stopped scan had confirmed is a count alone: WCVS wrote no evidence of it, so it is no record and no finding. What Knight's own
    deception check saw (WCVS_OWN) is in the summary whenever the wrapper wrote it, and in the record of that technique.

    Refused whole: an empty report, one over WCVS_MAX_INPUT bytes, one with a byte order mark or that is not UTF-8 or
    not one JSON object, a key repeated, added or missing at any level, another tool's report, a report of a scan that
    did not finish, anything but exactly one website, a URL out of the wrapper's form, a website that did not test with
    the knightcb cache buster, a cache header WCVS does not name, a website with no technique result, a technique
    Knight does not ask for or one named twice, a reason WCVS does not write, a value of the wrong type, a flag that
    disagrees with the checks or results under it, and proxy counts (WCVS_PROXY) that are not exactly forwarded,
    upstream_failed, refused and at most target, each a whole number, with forwarded at least 1, upstream_failed below it and one refused
    count for each reason in WCVS_REFUSALS. A refusal names a key, never a value. A record keeps no text of a request, a response, a
    reflection, an error, the command or the config; each record keeps the proxy's counts of the whole run.
    """
    if not data:
        raise ParseError(f"{WCVS} is empty")
    if len(data) > WCVS_MAX_INPUT:
        raise ParseError(f"{WCVS} is larger than {WCVS_MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{WCVS} starts with a byte order mark")
    doc = loads(utf8(data, WCVS), WCVS, unique_keys=True)
    if type(doc) is not dict:
        raise ParseError(f"{WCVS} is not one JSON object")
    own = _wcvs_own(doc.pop(WCVS_OWN)) if WCVS_OWN in doc else None
    seen = {} if own is None else {"deception": own[1]}
    if SCAN_RUN_KEY in doc:
        said = wcvs_run(doc.pop(SCAN_RUN_KEY))
        if set(doc) != (set() if "refused" in said else {WCVS_PROXY}) or ("refused" in said and own is not None):
            raise ParseError(f"{WCVS}: a report stands beside the wrapper's word that there is none, or its proxy's counts are missing")
        if "refused" in said:
            return {"records": [], "summary": said}
        counts = _wcvs_proxy(doc[WCVS_PROXY])
        alone: list[dict[str, Any]] = []
        if own is not None:
            _wcvs_judged(alone, own, counts)
        if "no_key" in said and not alone:
            raise ParseError(f"{WCVS}: the wrapper says that nothing was tested, which it ends a call for")
        return {"records": alone, "summary": {**said, **_wcvs_counts(counts), **seen}}
    doc = _wcvs_keys(doc, WCVS_TOP_KEYS | {"config"}, WCVS_TOP_KEYS, "the report")
    if doc["name"] != WCVS_NAME:
        raise ParseError(f"{WCVS} is not a WCVS report")
    counted = doc[WCVS_PROXY]
    named_origin = [counted.pop("url")] if type(counted) is dict and "url" in counted else []
    proxy = _wcvs_proxy(counted)
    for key in ("version", "date"):
        if type(doc[key]) is not str:
            raise ParseError(f"{WCVS}: the report's {key} is not text")
    if type(doc["command"]) is not str:
        raise ParseError(f"{WCVS}: the report's command is not text")
    if "config" in doc and type(doc["config"]) is not dict:
        raise ParseError(f"{WCVS}: the report's config is not an object")
    found = _wcvs_bool(doc["foundVulnerabilities"], "the report's foundVulnerabilities")
    _wcvs_bool(doc["hasError"], "the report's hasError")
    _wcvs_texts(doc["errorMessages"], "the report's errorMessages")
    duration = doc["duration"]
    if type(duration) is not str or not WCVS_DURATION.fullmatch(duration):
        raise ParseError(f"{WCVS} is the report of a scan that did not finish")
    sites = doc["websites"]
    if type(sites) is not list or len(sites) != 1:
        raise ParseError(f"{WCVS} does not hold exactly one website")
    site = _wcvs_keys(sites[0], WCVS_SITE_KEYS, WCVS_SITE_KEYS, "the website")
    scheme, host, port = _wcvs_origin(site["url"], named_origin)
    if site["cacheBusterFound"] is not True or site["cacheBuster"] != "knightcb":
        raise ParseError(f"{WCVS}: the website did not test with the knightcb cache buster")
    named = site["cacheIndicator"]
    if type(named) is not str or (named != "" and named.lower() not in WCVS_INDICATORS):
        raise ParseError(f"{WCVS}: the website's cacheIndicator is not a cache header WCVS names, or empty")
    indicator = named.lower() if named else None
    vulnerable = _wcvs_bool(site["isVulnerable"], "the website's isVulnerable")
    _wcvs_bool(site["hasError"], "the website's hasError")
    _wcvs_texts(site["errorMessages"], "the website's errorMessages")
    results = _wcvs_list(site["results"], "the website's results")
    # A report whose website holds no technique result tested nothing, whatever else it says, so it is no done call.
    if not results:
        raise ParseError(f"{WCVS}: the website holds no technique result, so the scan tested nothing")
    # Each technique is named once at most, so more results than techniques are refused before a record is made of any.
    if len(results) > len(WCVS_TECHNIQUES):
        raise ParseError(f"{WCVS}: the website holds more results than the techniques Knight asks for")
    records = [_wcvs_result(result, scheme, host, port, indicator, proxy) for result in results]
    if len({r["technique"] for r in records}) != len(records):
        raise ParseError(f"{WCVS}: the website names a technique twice")
    any_found = any(r["vulnerable"] for r in records)
    if vulnerable != any_found or found != any_found:
        raise ParseError(f"{WCVS}: the website or the report does not agree with its results")
    if own is not None:
        if own[0] != (scheme, host, port):
            raise ParseError(f"{WCVS}: {WCVS_OWN} is of another origin than the website")
        _wcvs_judged(records, own, proxy)
    return {"records": records, "summary": seen}


# --- the disguised browser crawl -------------------------------------------------
# Knight's stealth driver opens the paths the operator typed on one origin, in order, and prints one JSON line per path
# and a summary last. A line holds no text the target wrote: a status, the SHA-256 of the page's title, and counts. The
# summary holds the driver's own user agent and the SHA-256 of the fingerprint it set. The user agent is held to a user
# agent's own shape (STEALTH_UA) so no sentence rides in it to a report: product tokens of the form name/version and
# parenthesized comments of short items, each word from a fixed character set, the bare word Mobile, single spaces, at
# most STEALTH_UA_MAX characters. `disguised` is the parser's own: no line may write it, and scripts/check_repo.py lets only a profile the
# catalog marks disguised name this parser (parsers.DISGUISED_PARSERS).

STEALTH = "stealth crawl output"
STEALTH_MAX_PAGES = 64
# The most requests one job sends, the browse profile's cap (containers/browser/browse.py MAX_REQUESTS).
STEALTH_MAX_REQUESTS = 512
# An hour, past any job's timeout.
STEALTH_MAX_MS = 3_600_000
# rate_deadline: the rate left no slot before the deadline; relay_refused: the read-only relay answered a navigation
# itself; request_cap: the job reached its request cap; page_held: the driver could not
# leave a page, gave up its tab and could make no fresh page in its place. Each marks the crawl not
# whole.
STEALTH_STOPPED = ("rate_deadline", "relay_refused", "request_cap", "page_held")
STEALTH_UA_MAX = 256
_UA_WORD = r"[A-Za-z0-9._:+-]{1,32}"
_UA_PRODUCT = r"[A-Za-z][A-Za-z0-9._-]{0,31}/[0-9][A-Za-z0-9._-]{0,31}"
_UA_ITEM = rf"{_UA_WORD}(?: {_UA_WORD}){{0,4}}"
_UA_COMMENT = rf"\({_UA_ITEM}(?:[;,] {_UA_ITEM}){{0,7}}\)"
# The one bare token a browser's own user agent carries: Chrome on a phone writes "Mobile Safari/537.36".
_UA_BARE = r"Mobile"
STEALTH_UA = re.compile(rf"{_UA_PRODUCT}(?: (?:{_UA_PRODUCT}|{_UA_COMMENT}|{_UA_BARE})){{1,15}}", re.ASCII)
# The statuses of the recording relay's own fixed answers (sandbox/proxy/relay.py ANSWERS), which stealth.py _relay_answered reads.
STEALTH_RELAY_SHAPES = (400, 403, 431, 502)
_STEALTH_KEYS = {"page": ("kind", "path", "status", "loaded", "held", "relay_shape", "title_sha256", "requests",
                          "refused_requests", "untyped_refused"),
                 "summary": ("kind", "pages", "user_agent", "fingerprint_sha256", "requests", "milliseconds", "stopped")}


def _stealth_count(value: Any, name: str, n: int, most: int) -> int:
    if type(value) is not int or not 0 <= value <= most:
        raise ParseError(f"{STEALTH} line {n}: {name} is not a whole number from 0 to {most}")
    return value


def _stealth_page(doc: dict[str, Any], n: int) -> dict[str, Any]:
    path, status, loaded, title = doc["path"], doc["status"], doc["loaded"], doc["title_sha256"]
    if not isinstance(path, str) or len(path) > MAX_FIELD or not PATH.fullmatch(path):
        raise ParseError(f"{STEALTH} line {n}: path is not an absolute printable path of the origin")
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        raise ParseError(f"{STEALTH} line {n}: status is not an HTTP status or null")
    if title is not None and (not isinstance(title, str) or not SHA256_HEX.fullmatch(title)):
        raise ParseError(f"{STEALTH} line {n}: title_sha256 is not 64 lower-case hexadecimal digits or null")
    # A page that answered may still not load in time: it keeps its status and says it did not
    # load. A page with no reply never loaded, and one that did not load has no title read.
    if type(loaded) is not bool or (loaded and status is None) or (not loaded and title is not None):
        raise ParseError(f"{STEALTH} line {n}: loaded is not true or false, true for a page with no status, or false "
                         "beside a title")
    # Whether the driver could not leave the page and gave up its tab (its script held its
    # thread, or the tab crashed, closed itself or never stood still). A held page keeps its status, its title as the
    # browser read it and loaded as it was.
    held = doc["held"]
    if type(held) is not bool:
        raise ParseError(f"{STEALTH} line {n}: held is not true or false")
    # The relay's own fixed answer a navigation got, by its status, or null: such a page was
    # answered in the relay's shape, by the relay or by a target that answers in it, never left unanswered, and did not
    # load. A status may stand beside it: the target answered first, such as a 302 that set a
    # cookie, and the relay answered the next hop. run.stealth_relay_check holds each shape to the relay's refusals.
    shape = doc["relay_shape"]
    if shape is not None and (type(shape) is not int or shape not in STEALTH_RELAY_SHAPES or loaded):
        raise ParseError(f"{STEALTH} line {n}: relay_shape is not null or one of the relay's own answers on a page that "
                         "did not load")
    requests = _stealth_count(doc["requests"], "requests", n, STEALTH_MAX_REQUESTS)
    # How many of the page's own requests the relay answered itself, such as a beacon the read-only
    # wall refused. The page keeps its title and still counts as loaded; the count says what it lacks. Each is one of
    # the page's own requests, so never more than they.
    refused = _stealth_count(doc["refused_requests"], "refused_requests", n, requests)
    # How many requests to a path other than this page's own the driver failed before they were sent
    # while this page was open (a page load at another path, by a redirect, a meta refresh, a script, a frame or a popup,
    # or a redirect hop to another path). None of them left, so none is in `requests`, and a typed path that only redirected
    # reads as its first reply, not loaded, with this count. Every request the job paused counts toward its cap.
    untyped = _stealth_count(doc["untyped_refused"], "untyped_refused", n, STEALTH_MAX_REQUESTS)
    return {"path": path, "status": status, "loaded": loaded, "held": held, "relay_shape": shape, "title_sha256": title,
            "requests": requests, "refused_requests": refused, "untyped_refused": untyped}


def stealth_crawl_summarized_v1(data: bytes) -> dict[str, Any]:
    """stealth_crawl_v1's records and the crawl's summary (a Low, as api_map_summarized_v1 hands on
    the map's): `stopped`, whether the crawl stopped before its last page; `reason`, its word of STEALTH_STOPPED, or
    None; `done`, the typed pages the target answered with a page, a status from 200 to 399, that loaded in time (a
    403 from a bot wall, a page that stalled after its headers, a page that moved and the
    page open when the crawl stopped are no page read); `listed`, the pages typed. The
    parser sandbox hands it on beside the records (parsers.SUMMARIES), and run.note_summary keeps it in the record's
    `stealth` note."""
    records = stealth_crawl_v1(data)
    stopped = records[0]["stopped"] if records else None
    return {"records": records, "summary": {"stopped": stopped is not None, "reason": stopped,
                                            "done": sum(1 for r in records if r["loaded"] and r["status"] is not None and 200 <= r["status"] < 400),
                                            "listed": len(records)}}


def stealth_crawl_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per page line of Knight's stealth driver (containers/stealth/stealth.py), JSON Lines, each with the job's summary.

    Each line is taken by its kind and its exact keys in their order, a line that writes one key twice refused, and the
    summary comes last: it counts the page lines and the requests of every page. A page line names a path of the origin
    (PATH), its status or null when the page got no response, whether it loaded in time (false for a page that answered
    but did not, and for one with no response), whether the driver could not leave the page and gave up its tab,
    the title's SHA-256 or null, the requests it made, how many of
    those the relay answered itself, and how many requests to a path other than the page's own the
    driver failed before they were sent. The
    summary names the user agent the driver sent, held to STEALTH_UA, the SHA-256 of its fingerprint, the requests and
    milliseconds of the whole job, and null or a word of STEALTH_STOPPED. No refusal quotes a value. Every record is
    written `disguised: true` by this parser, never from a line.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"{STEALTH} is larger than {MAX_INPUT} bytes")
    pages: list[dict[str, Any]] = []
    summary: dict[str, Any] | None = None
    for n, raw in enumerate(utf8(data, STEALTH).splitlines(), 1):
        if not raw.strip():
            continue
        doc = loads(raw, f"{STEALTH} line {n}", unique_keys=True)
        kind = doc.get("kind") if isinstance(doc, dict) else None
        if summary is not None:
            raise ParseError(f"{STEALTH} line {n} comes after the summary")
        if not isinstance(kind, str) or kind not in _STEALTH_KEYS or tuple(doc) != _STEALTH_KEYS[kind]:
            raise ParseError(f"{STEALTH} line {n} is not a page or summary line in its own keys")
        if kind == "summary":
            summary = doc
            continue
        pages.append(_stealth_page(doc, n))
        if len(pages) > STEALTH_MAX_PAGES:
            raise ParseError(f"{STEALTH} holds more than {STEALTH_MAX_PAGES} pages")
    if summary is None:
        raise ParseError(f"{STEALTH} has no summary")
    if type(summary["pages"]) is not int or summary["pages"] != len(pages):
        raise ParseError(f"{STEALTH}: the summary's page count does not match its page lines")
    requests = _stealth_count(summary["requests"], "requests", len(pages) + 1, STEALTH_MAX_REQUESTS)
    if requests != sum(p["requests"] for p in pages):
        raise ParseError(f"{STEALTH}: the summary's request count does not match its page lines")
    agent = summary["user_agent"]
    if not isinstance(agent, str) or len(agent) > STEALTH_UA_MAX or not STEALTH_UA.fullmatch(agent):
        raise ParseError(f"{STEALTH}: the summary's user agent is not in a user agent's shape of at most "
                         f"{STEALTH_UA_MAX} characters")
    fingerprint = summary["fingerprint_sha256"]
    if not isinstance(fingerprint, str) or not SHA256_HEX.fullmatch(fingerprint):
        raise ParseError(f"{STEALTH}: the summary's fingerprint_sha256 is not 64 lower-case hexadecimal digits")
    milliseconds = _stealth_count(summary["milliseconds"], "milliseconds", len(pages) + 1, STEALTH_MAX_MS)
    stopped = summary["stopped"]
    if stopped is not None and stopped not in STEALTH_STOPPED:
        # The words are not listed here, so a value that holds one is never read back as quoted.
        raise ParseError(f"{STEALTH}: the summary's stopped is not null or a word of STEALTH_STOPPED")
    job = {"disguised": True, "user_agent": agent, "fingerprint_sha256": fingerprint, "job_requests": requests,
           "job_milliseconds": milliseconds, "stopped": stopped}
    return [{**p, **job} for p in pages]


def stealth_check(records: list[dict[str, Any]], typed: Any) -> None:
    """Refuse (ParseError) a disguised crawl's records unless they are one per page the operator typed for the call, in
    the order typed: the driver opens those paths and no other, so a page of its own choosing is
    the tool's word alone. No refusal quotes a path."""
    if not isinstance(typed, list) or [r.get("path") for r in records] != typed:
        raise ParseError(f"{STEALTH}: the page lines are not the pages the operator typed for the call, in the order typed")


# --- nuclei's JSON lines and their parser --------------------------------------------
# What containers/nuclei/scan.py prints for a nuclei call: nuclei v3.11.1's JSON lines (-jsonl -or -ot), one object a line for
# each match, then lines of scan.py's own: the templates it never reached (NUCLEI_NOT_REACHED), if any, what the run did
# (NUCLEI_SUMMARY), and last the count of the requests nuclei sent and those no answer came back for (NUCLEI_COUNT). The target
# steers the URL a match was made at and every value an
# extractor read from its replies; the image's listed templates write the template id, the severity, the CVE and
# CWE ids and the matcher's name, so only a compromised image could write others. The parser keeps the template id when the list
# (nuclei_list) names it, the severity and the CVE and CWE ids (in upper case) only when they are what that template
# says, the matcher's name when it is one of that template's, and the SHA-256 of the URL matched at and of the curl command that
# repeats the request, and reads no other key: no URL, host, address, extracted value, payload, time or template text reaches a record.
# A default login's line holds
# the pair it sent in its meta and its curl command, so neither is kept as text; a hash over so few candidates still
# tells a reader who knows the template which pair it sent, as the stored output does in full. Anything it reads off
# its form refuses the whole output, in words that name a key and never a value.
NUCLEI = "nuclei output"
# What each template says of a match, by its set, the scan first: its severity and its CVE and CWE ids, in upper case here. A finding
# keeps no more of a match than this, and its readers hold it to the template's own words (findings._infra_problems, verify/infra.py).
# A template a later list leaves out, or a whole set, goes into NUCLEI_GONE with what it said, for good: no call runs it and the parser
# refuses it, and an older finding of it stays listed, says so and is closed by a person.
NUCLEI_GONE: dict[str, dict[str, tuple[str, tuple[str, ...], tuple[str, ...]]]] = {}
NUCLEI_TEMPLATES: dict[str, dict[str, tuple[str, tuple[str, ...], tuple[str, ...]]]] = {
    name: {id_: (one.severity, one.cve, one.cwe) for id_, one in nuclei_list.sets().get(name, {}).items()} | NUCLEI_GONE.get(name, {})
    for name in ("detect", "default-logins", "file-read", "kev-verify", nuclei_list.SERVICES, *(set(NUCLEI_GONE) - set(nuclei_list.sets())))}
NUCLEI_CLAIMS = {template: said for templates in NUCLEI_TEMPLATES.values() for template, said in templates.items()}
# Where a check of a service matched: the host and the port, with no scheme before them, as nuclei writes a talk's address. nuclei stars
# out what follows a host called like a key it hides, such as authorization (v3.11.1, pkg/output/output.go).
NUCLEI_TALK = re.compile(r"(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):(?:[0-9]{1,5}|\*{3})")
NUCLEI_RETIRED = frozenset((name, template) for name, gone in NUCLEI_GONE.items() for template in gone)
# nuclei's severity words, as v3.11.1 writes them.
NUCLEI_SEVERITIES = ("info", "low", "medium", "high", "critical", "unknown")
# A CVE id and a CWE id as MITRE writes them. nuclei writes both in lower case; a record keeps them in upper case.
NUCLEI_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}")
NUCLEI_CWE = re.compile(r"CWE-[0-9]{1,5}")
# What nuclei writes for a weakness the national vulnerability database does not know: it names none.
NUCLEI_NO_CWE = frozenset({"NVD-CWE-NOINFO", "NVD-CWE-OTHER"})
# The most CVE or CWE ids one line may name: a listed template names two of one kind at most.
NUCLEI_MAX_IDS = 8
# The most matches one output may hold. A template prints a line for each of its matchers that saw something, and one knows seven
# thousand icons, so the whole list can print more lines than it sends requests. It keeps a flood a compromised image prints a parser
# refusal, under parsers.MAX_RECORDS, whose cap would file it as Knight's own fault.
NUCLEI_MAX_MATCHES = 50_000
# scan.py's last line, whole: how many requests nuclei sent, and how many of them got no answer, or null for a log of them
# the wrapper could not read.
NUCLEI_COUNT = re.compile(r'\{"knight-requests":(?:null|\{"asked":(0|[1-9][0-9]{0,6}),"unanswered":(0|[1-9][0-9]{0,6})(,"one-page":true)?\})\}', re.ASCII)
# The line before it: how many templates the call picked, how many nuclei came to, how many of them lost a request, how many matched nothing
# and sent fewer requests than the list says, whether one sent more or was not picked, why the wrapper stopped the run, whether nuclei took
# a reply for a firewall's, and how many answers bore each status code, or null when no answer's is known. How many bore none follows
# only when some did.
NUCLEI_SUMMARY = "knight-summary"
NUCLEI_RUN = re.compile(r'\{"knight-summary":\{"picked":([1-9][0-9]{0,5}),"reached":(null|0|[1-9][0-9]{0,5}),"lost":(0|[1-9][0-9]{0,5}),"short":(0|[1-9][0-9]{0,5}),'
                        r'"over":(true|false),"stopped":(null|"silent"|"time"),"firewall":(true|false),'
                        r'"codes":(?:null|(\{"[1-5][0-9]{2}":[1-9][0-9]{0,6}(?:,"[1-5][0-9]{2}":[1-9][0-9]{0,6}){0,499}\})(?:,"unnamed":([1-9][0-9]{0,6}))?)'
                        r'(?:,"looks":([1-9][0-9]{0,2}))?\}\}', re.ASCII)
# The line before that, when there is one to name: the ids of the picked templates nuclei never came to.
NUCLEI_NOT_REACHED = "knight-not-reached"
# Every key a nuclei record holds, in the registry's order.
NUCLEI_KEYS = ("template", "matcher", "severity", "cve", "cwe", "matched_sha256", "command_sha256", "basis", "answers")
# The answers that turn a request away: no sign-in, not allowed, a proxy's sign-in and too many requests. A 5xx counts beside them.
NUCLEI_TURNED_AWAY = frozenset({"401", "403", "407", "429"})
NUCLEI_SIGNS_IN = "default-logins"
# The keys every line must hold: the parser reads each of them. A raw request's line has no curl command.
NUCLEI_LINE_KEYS = ("template-id", "type", "matcher-status", "info", "matched-at")


def _nuclei_ids(classification: dict[str, Any], key: str, pattern: re.Pattern[str], what: str, where: str) -> list[str]:
    """The ids under `key`, in upper case: none for null or no key, else a list of at most NUCLEI_MAX_IDS ids of
    `pattern`'s shape in ASCII, written in either case."""
    ids = classification.get(key)
    if ids is None:
        return []
    if type(ids) is list and len(ids) <= NUCLEI_MAX_IDS and all(
            type(i) is str and i.isascii() and (pattern.fullmatch(i.upper()) or (what == "CWE" and i.upper() in NUCLEI_NO_CWE)) for i in ids):
        return [i.upper() for i in ids if i.upper() not in NUCLEI_NO_CWE]
    raise ParseError(f"{where}: {key} is not a list of at most {NUCLEI_MAX_IDS} {what} ids, or null")


def _nuclei_missing(line: dict[str, Any], where: str) -> None:
    """Refuse a line of never reached templates that is not a list of ids of the image's, each once."""
    ids = line[NUCLEI_NOT_REACHED]
    if len(line) != 1 or type(ids) is not list or not ids or not all(type(i) is str and i in nuclei_list.every() for i in ids) or len(set(ids)) != len(ids):
        raise ParseError(f"{where} is not a list of templates of the image, each once")


def nuclei_jsonl_v1(data: bytes) -> list[dict[str, Any]]:
    """The records of nuclei's JSON lines, one per match in the output's order, or none when no line holds a match: the
    template id, its matcher's name when the list knows it, the severity, the CVE and CWE ids in upper case, the SHA-256 of the URL matched at and of the curl
    command (None for a raw request's line, which has none), and the basis word derived: nuclei matched it, Knight
    observed none of it.

    A blank line holds no match. Three lines may end the output, all scan.py's own: the templates never reached, which gives no
    record and stays in the stored output, its summary (NUCLEI_RUN), which becomes one record with no template and the status codes
    under `answers`, None unless every answer bore one, and its count of requests (NUCLEI_COUNT), which gives no record; nuclei_requests reads the last two. After the
    first only the summary may stand, after the summary only the count, and after the count nothing; one off its shape refuses the
    whole output, and an output with no summary gives no such record.
    The whole output is refused, in words
    that name a key and never a value, when it is larger than MAX_INPUT, starts with a byte order mark or is not UTF-8,
    or holds more than NUCLEI_MAX_MATCHES matches, or when a line is not a JSON object, repeats a key, lacks a key of
    NUCLEI_LINE_KEYS or info's severity, or holds one off its form: a template id the list does not name, a type
    other than http (tcp for a check of a service), a matcher-status that is not true (a line of no match), a severity that is not one of nuclei's,
    a classification that is not an object or null, CVE or CWE ids that are not a list of at most NUCLEI_MAX_IDS ids of
    their shape or null, a URL matched at that is not http or https (for a check of a service, an address that is not a host and a port), or a curl command that is not text; or when its
    severity and its CVE and CWE ids are not what its template says (nuclei_list). Every other key is left unread.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"{NUCLEI} is larger than {MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{NUCLEI} starts with a byte order mark")
    text = utf8(data, NUCLEI)
    records: list[dict[str, Any]] = []
    counted = missing = False
    # Split at line feeds alone: a JSON string may hold any other line break unescaped.
    for n, raw in enumerate(text.split("\n"), 1):
        if not raw.strip():
            continue
        if counted:
            raise ParseError(f"{NUCLEI} holds a line after its count of requests")
        if NUCLEI_COUNT.fullmatch(raw):
            counted = True
            continue
        where = f"{NUCLEI} line {n}"
        if records and nuclei_summary(records[-1]):
            raise ParseError(f"{where} follows the summary line, which ends the output")
        line = loads(raw, where, unique_keys=True)
        if type(line) is not dict:
            raise ParseError(f"{where} is not an object")
        if NUCLEI_SUMMARY in line:
            run = NUCLEI_RUN.fullmatch(raw)
            if run is None:
                raise ParseError(f"{where} is not the summary line's one shape")
            records.append({"template": None, "matcher": None, "severity": None, "cve": [], "cwe": [], "matched_sha256": None, "command_sha256": None,
                            "basis": {"record": "derived"}, "answers": line[NUCLEI_SUMMARY]["codes"] if run[9] is None else None})
            continue
        if missing:
            raise ParseError(f"{where} stands between the templates never reached and the summary line")
        if NUCLEI_NOT_REACHED in line:
            _nuclei_missing(line, where)
            missing = True
            continue
        # The cap counts matches alone, so an output at the cap may still end with its summary.
        if len(records) == NUCLEI_MAX_MATCHES:
            raise ParseError(f"{NUCLEI} holds more than {NUCLEI_MAX_MATCHES} matches")
        for key in NUCLEI_LINE_KEYS:
            if key not in line:
                raise ParseError(f"{where} has no {key}")
        template = line["template-id"]
        said = nuclei_list.every().get(template) if type(template) is str else None
        if said is None:
            raise ParseError(f"{where}: template-id is not a template of the image's list")
        kind = "http" if said.ports is None else "tcp"
        if type(line["type"]) is not str or line["type"] != kind:
            raise ParseError(f"{where}: type is not {kind}")
        if line["matcher-status"] is not True:
            raise ParseError(f"{where}: matcher-status is not true")
        info = line["info"]
        if type(info) is not dict:
            raise ParseError(f"{where}: info is not an object")
        if "severity" not in info:
            raise ParseError(f"{where}: info has no severity")
        severity = info["severity"]
        if type(severity) is not str or severity not in NUCLEI_SEVERITIES:
            raise ParseError(f"{where}: severity is not one of nuclei's severities")
        # Knight's own templates carry no classification; nuclei writes a missing CVE id as null.
        classification = info.get("classification")
        if classification is None:
            classification = {}
        if type(classification) is not dict:
            raise ParseError(f"{where}: classification is not an object")
        cve = _nuclei_ids(classification, "cve-id", NUCLEI_CVE, "CVE", where)
        cwe = _nuclei_ids(classification, "cwe-id", NUCLEI_CWE, "CWE", where)
        name = line.get("matcher-name")
        # The template wrote these three, and no target steers them: a line whose words are not its template's own
        # speaks for a template the image does not hold.
        if (severity, tuple(cve), tuple(cwe)) != (said.severity, said.cve, said.cwe):
            raise ParseError(f"{where}: severity, cve-id or cwe-id is not what its template says")
        matched = line["matched-at"]
        if kind == "tcp" and (type(matched) is not str or not NUCLEI_TALK.fullmatch(matched)):
            raise ParseError(f"{where}: matched-at is not a host and a port")
        if kind == "http" and (type(matched) is not str or not matched.startswith(("http://", "https://"))):
            raise ParseError(f"{where}: matched-at is not an http or https URL")
        command = line.get("curl-command")
        if "curl-command" in line and type(command) is not str:
            raise ParseError(f"{where}: curl-command is not text")
        records.append({
            "template": template,
            "matcher": name if type(name) is str and name in said.names else None,
            "severity": severity,
            "cve": cve,
            "cwe": cwe,
            "matched_sha256": hashlib.sha256(matched.encode("utf-8")).hexdigest(),
            "command_sha256": None if command is None else hashlib.sha256(command.encode("utf-8")).hexdigest(),
            "basis": {"record": "derived"},
            "answers": None,
        })
    return records


def nuclei_summary(record: Mapping[str, Any]) -> bool:
    """Whether a nuclei_jsonl_v1 record is the run's summary and not a match: it names no template."""
    return record.get("template") is None


def nuclei_requests(data: bytes) -> dict[str, Any] | None:
    """What a nuclei run did, from the last two lines of what scan.py printed: how many requests nuclei sent and how many got no answer,
    how many templates were picked, how many nuclei came to, how many lost a request, how many matched nothing and sent fewer than the
    list says, whether one sent more or was not picked, why the wrapper stopped the run or None, whether nuclei named a firewall, and, when an answer's status is known, how many
    answers bore each, `answers`, how many bore none when some did, `unnamed`, and how many requests went out with the redirects among them, `sent`.
    The answers stand here for a call that is not whole too, whose summary is not filed when nothing matched. None when
    the last line says the wrapper could not read nuclei's log of its requests. `one_page` stands beside them, True, only when the
    wrapper says that every address but the front page got one and the same reply. A run nuclei itself failed ends with its count alone,
    and gives that. An output that does not end with that line, whole, is refused."""
    # The last two lines alone are read, each held whole to its one form, so nothing a target steered into a match line reaches here.
    lines = data[-16384:].removesuffix(b"\n").split(b"\n")
    found = NUCLEI_COUNT.fullmatch(lines[-1].decode("ascii", "replace")) if data.endswith(b"\n") else None
    if found is None or (found[1] is not None and int(found[2]) > int(found[1])):
        raise ParseError(f"{NUCLEI} ends with no sound count of requests")
    if found[1] is None:
        return None
    counts: dict[str, Any] = {"asked": int(found[1]), "unanswered": int(found[2])}
    run = NUCLEI_RUN.fullmatch(lines[-2].decode("ascii", "replace")) if len(lines) > 1 else None
    if run is not None:
        reached = None if run[2] == "null" else int(run[2])
        if reached is None or reached > int(run[1]):
            raise ParseError(f"{NUCLEI} counts its requests and not its templates")
        counts |= {"picked": int(run[1]), "reached": reached, "lost": int(run[3]), "short": int(run[4]), "over": run[5] == "true",
                   "stopped": None if run[6] == "null" else run[6].strip('"'), "firewall": run[7] == "true"}
        # What the wrapper asked itself, the front page before it called the target silent. No check of the list is among them.
        if run[10] is not None:
            counts["looks"] = int(run[10])
        # Each redirect nuclei followed is a request too, which its log leaves out and the answers show.
        if run[8] is not None:
            answers, unnamed = json.loads(run[8]), int(run[9] or 0)
            counts |= {"sent": max(counts["asked"], sum(answers.values()) + unnamed + counts["unanswered"]), "answers": answers} | ({"unnamed": unnamed} if unnamed else {})
    return counts | ({"one_page": True} if found[3] else {})


def nuclei_state(records: list[dict[str, Any]], profile: str, checks: str, requests: dict[str, Any] | None, port: int | None = None) -> tuple[str, str | None]:
    """What a nuclei call's counts say of it, and why in words: `whole` when nuclei came to every template the call picked and each request
    was answered; `partial` when some were not, or the wrapper stopped the run, so what did not match is not shown absent; `inconclusive`
    when no request was answered, when what ran is not the pick, or when nobody could count. No share of answers moves a call from
    one to another. What the answers were is nuclei_answered's to say. `port` is the call's, which picks the checks of the services set; its
    count is of connections, and one that opened counts as answered."""
    if requests is None:
        return "inconclusive", ("inconclusive: nuclei's log of the requests it sent could not be read, so nobody can say the target answered them; "
                                "run the call again")
    asked, unanswered = requests["asked"], requests["unanswered"]
    if "picked" not in requests:
        return "inconclusive", "inconclusive: the run did not say which of its checks it came to, so what it did not match is not shown absent; run the call again"
    picks = nuclei_list.picked(profile, checks, port)
    picked, reached, most = requests["picked"], requests["reached"], nuclei_list.requests(picks)
    if picked != len(picks) or requests["over"] or asked > most:
        return "inconclusive", (f"inconclusive: nuclei ran {picked} checks and sent {asked} requests, and the call's list holds {len(picks)} and at most {most}, so what "
                                "ran is not the approved list alone; run nothing more on this image until a person has looked at it")
    if unanswered >= asked:
        return "inconclusive", (f"inconclusive: nuclei sent {asked} requests and {unanswered} of them got no answer, "
                                "so what it did not match is not shown absent; run the call again")
    absent = "so the target is not fully tested, and what did not match is not shown absent"
    if requests["stopped"]:
        cause = "the target stopped answering" if requests["stopped"] == "silent" else "the call's time was over"
        return "partial", f"not whole: {cause} after {reached} of {picked} checks, and {picked - reached} never ran, {absent}"
    if reached < picked or requests["short"]:
        return "partial", f"not whole: {picked - reached} of {picked} checks never ran and {requests['short']} ran in part, {absent}"
    if unanswered:
        return "partial", f"not whole: {unanswered} of {asked} requests got no answer, which leaves {requests['lost']} of {picked} checks open, {absent}"
    return "whole", None


def nuclei_answered(records: list[dict[str, Any]], profile: str, requests: dict[str, Any]) -> tuple[str, str | None]:
    """What the status codes of a nuclei call say of it, and why in words, from its summary (nuclei_summary) and the wrapper's
    word on a firewall and on one page. `turned_away`: every answer is a refusal (NUCLEI_TURNED_AWAY) or a server's error, so the target
    refused each check and none looked at the service; a 401 is no refusal for the set that tries a sign-in, since it says the pair
    does not work (NUCLEI_SIGNS_IN). `partial`: the codes are not known, nuclei took a reply for a firewall's, or every
    address but the front page got one and the same reply. Else `whole`, as every call of the services set is, whose answers have no status. It says what came back and never who sent it: a filter, a
    sign-in page and a service that is down can answer alike."""
    if profile == nuclei_list.SERVICES:
        # A service speaks no status, so its count says all there is: which connections opened.
        return "whole", None
    codes = next((record["answers"] for record in records if nuclei_summary(record)), None)
    refusals = NUCLEI_TURNED_AWAY - ({"401"} if profile == NUCLEI_SIGNS_IN else set())
    if codes and all(code in refusals or code.startswith("5") for code in codes):
        return "turned_away", (f"turned away: every answer was {' or '.join(sorted(codes))}, so no check got a page to look at, and what did not "
                               "match is not shown absent")
    if not codes:
        some = f" to at least {requests['unnamed']} of the requests" if "unnamed" in requests else ""
        return "partial", f"not whole: what the target answered{some} is not known, and what did not match is not shown absent"
    if requests.get("firewall"):
        return "partial", "not whole: nuclei guesses that a firewall gave some of the replies, and what did not match is not shown absent"
    if requests.get("one_page"):
        return "partial", ("not whole: every address but the front page got one and the same reply, as a filter or a sign-in page gives, and what did not "
                           "match is not shown absent")
    return "whole", None


def nuclei_unanswered(requests: Any) -> tuple[int, int] | None:
    """The unanswered and asked counts of a run record's nuclei_requests, or None when it holds no sound pair."""
    if not isinstance(requests, dict) or not all(type(requests.get(k)) is int for k in ("asked", "unanswered")):
        return None
    asked, unanswered = requests["asked"], requests["unanswered"]
    return (unanswered, asked) if 0 <= unanswered <= asked else None


def nuclei_check(records: list[dict[str, Any]], profile: Any, checks: Any, port: Any = None) -> None:
    """Refuse a nuclei call's matches unless the call ran one of the image's sets, its catalog profile's (nuclei_list.sets), and each match
    names a template the call picked, as the parser's in fixed words. A call of no set is refused even with no match, since its empty
    field would say a listed set ran and matched nothing; a match of a template outside the pick speaks for one the call never ran."""
    if type(profile) is not str or profile not in nuclei_list.sets() or not (checks in nuclei_list.CHECKS or nuclei_list.takes(profile, checks)):
        raise ParseError(f"{NUCLEI}: the call ran none of the image's template sets")
    allowed = nuclei_list.picked(profile, checks, port)
    if any(record.get("template") not in allowed for record in records if not nuclei_summary(record)):
        raise ParseError(f"{NUCLEI}: a match names a template outside the list this call ran")


# --- Knight's own parameter finder (containers/param-finder/find.py) and its parser ----------------------------------------------
# The finder prints one JSON line, and only when it tried its whole list: the origin it asked, the run's counts and, for each
# name that changed the page, what changed as closed words, two statuses and two lengths. It prints no word of the page. The
# line is read as strictly as if a page had taken the finder over: its keys in its order, one count of names, the list's, and
# statuses and lengths that agree with the words beside them. A name is held to its form alone here, since the list is out of
# this parser's reach, in its confined child; the run loop then holds each name to the list (param_finder_check).
PARAM = "param-finder output"
PARAM_KEYS_IN = ("scheme", "host", "port", "complete", "status", "length", "control_length", "random_name_changes",
                 "names", "requests", "unresolved", "found")
PARAM_FOUND_IN = ("name", "changed", "status", "control_status", "length", "control_length")
# A record's keys, in the registry's order: one record for the page, then one for each name.
PARAM_KEYS = ("record", "scheme", "host", "port", "name", "changed", "status", "control_status", "length", "control_length", "names",
              "requests", "unresolved")
# The finder's own words, form and caps (CHANGES, NAME, MAX_FOUND, MAX_UNRESOLVED, MAX_BODY), the names in its list, and the
# fewest and the most requests of a run that prints: the finder's budget less the one end past its caps, which stops a run.
# tests/test_parse_param_finder.py holds each equal to the image's.
PARAM_CHANGES = ("status", "redirect", "type", "length", "body", "reflected")
PARAM_NAME = re.compile(r"[A-Za-z0-9._~-]{1,40}")
PARAM_FOUND = 16
PARAM_UNRESOLVED = 16
PARAM_LENGTH = 512 * 1024
PARAM_NAMES = 6453
PARAM_REQUESTS = (212, 637)
# What the fewest grows by for each name found, its three questions, and for each unresolved group, its two halves.
PARAM_NAME_ASKS, PARAM_GROUP_ASKS = 3, 2
PARAM_MAX_INPUT = 64 * 1024


def _param_host(value: Any) -> str:
    """The host the finder was given: a lower-case name as the gate takes one (gate.rego hostname), a last label of digits
    among them, or an IP address in its compressed form with no zone. The run loop holds it to the call's own target."""
    words = f"{PARAM}: host is not a lower-case host name or an IP address"
    if type(value) is not str or len(value) > 253 or "%" in value:
        raise ParseError(words)
    try:
        plain = ipaddress.ip_address(value).compressed == value
    except ValueError:
        plain = all(WCVS_LABEL.fullmatch(label) for label in value.split("."))
    if not plain:
        raise ParseError(words)
    return value


def _param_changes(value: Any, words: tuple[str, ...], where: str) -> list[str]:
    """What changed, each a word of `words` named once and in their order. A page of another length has another body."""
    if type(value) is not list or not all(type(word) is str and word in words for word in value):
        raise ParseError(f"{where} is not a list of the words the finder has")
    if value != [word for word in words if word in value] or ("length" in value and "body" not in value):
        raise ParseError(f"{where} does not name each change once, in order, a new length with a new body")
    return list(value)


def _param_found(row: Any, control_status: int, at: str) -> dict[str, Any]:
    if type(row) is not dict or tuple(row) != PARAM_FOUND_IN:
        raise ParseError(f"{at} does not hold exactly the keys the finder writes, in its order")
    if type(row["name"]) is not str or not PARAM_NAME.fullmatch(row["name"]):
        raise ParseError(f"{at} name is not 1 to 40 letters, digits, dots, underscores, tildes or hyphens")
    changed = _param_changes(row["changed"], PARAM_CHANGES, f"{at} changed")
    # Up to 999, which http.client takes and some filters answer: such a reply is a change like any other.
    status, control = (_fuzz_int(row[key], 100, 999, False, f"{at} {key}") for key in ("status", "control_status"))
    length, before = (_fuzz_int(row[key], 0, PARAM_LENGTH, False, f"{at} {key}") for key in ("length", "control_length"))
    if not changed:
        raise ParseError(f"{at} changed names no change")
    if control != control_status:
        raise ParseError(f"{at} control_status is not the page's own status")
    if ("status" in changed) != (status != control) or ("length" in changed) != (length != before):
        raise ParseError(f"{at} changed does not agree with the statuses or the lengths")
    return {"name": row["name"], "changed": changed, "status": status, "control_status": control, "length": length, "control_length": before}


def param_finder_v1(data: bytes) -> list[dict[str, Any]]:
    """One record for the page Knight's parameter finder asked, then one for each query parameter name that changed it, by name.

    Every record holds the origin and the counts of the whole run: the names tried, the requests, and the groups that changed
    the page while no single name did, so a clean answer never hides those. The page's record holds its status and what random
    names alone changed, and its length as it is and with a random name, by which a person can tell the page they meant from a
    filter's. A name's holds what it changed, its status and the page's, and both lengths. No word of a reply, no
    value and no address of a redirect is in any of them.

    The output must be the finder's one line, ending in one line feed, of at most PARAM_MAX_INPUT bytes and holding exactly its
    keys in its order. Refused whole: a byte order mark, a second line, white space around the line, a key repeated, added or
    missing at any level, a run that is not complete or tried another count of names than the list holds, a scheme but http, a
    host that is no name or address, a count or a status out of its range, a page that did not answer with a 2xx or whose status
    random names changed, more than PARAM_FOUND names, a name off its form, names repeated or out of order, a change that is no
    word of PARAM_CHANGES, a status or a length that does not agree with the words beside it, fewer requests than the names and
    the unresolved groups take, and a line spelled another way than the finder's own. A refusal names a key and a place by its
    number, never a value."""
    if len(data) > PARAM_MAX_INPUT:
        raise ParseError(f"{PARAM} is larger than {PARAM_MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{PARAM} starts with a byte order mark")
    text = utf8(data, PARAM)
    line = text[:-1]
    if not text.endswith("\n") or "\n" in line or not line or line != line.strip():
        raise ParseError(f"{PARAM} is not one line")
    doc = loads(line, PARAM, unique_keys=True)
    if type(doc) is not dict or tuple(doc) != PARAM_KEYS_IN:
        raise ParseError(f"{PARAM} does not hold exactly the keys the finder writes, in its order")
    if doc["complete"] is not True:
        raise ParseError(f"{PARAM} is of a run that did not try the whole list")
    if doc["scheme"] != "http":
        raise ParseError(f"{PARAM}: scheme is not http")
    names = _fuzz_int(doc["names"], PARAM_NAMES, PARAM_NAMES, False, f"{PARAM}: names")
    run = {"names": names, "requests": _fuzz_int(doc["requests"], *PARAM_REQUESTS, False, f"{PARAM}: requests"),
           "unresolved": _fuzz_int(doc["unresolved"], 0, PARAM_UNRESOLVED, False, f"{PARAM}: unresolved")}
    origin = {"scheme": "http", "host": _param_host(doc["host"]), "port": _fuzz_int(doc["port"], 1, 65535, False, f"{PARAM}: port")}
    status = int(_fuzz_int(doc["status"], 200, 299, False, f"{PARAM}: status") or 0)
    page = {"name": None, "changed": _param_changes(doc["random_name_changes"], PARAM_CHANGES[1:], f"{PARAM}: random_name_changes"),
            "status": status, "control_status": None, "length": _fuzz_int(doc["length"], 0, PARAM_LENGTH, False, f"{PARAM}: length"),
            "control_length": _fuzz_int(doc["control_length"], 0, PARAM_LENGTH, False, f"{PARAM}: control_length")}
    # The same words may stand for one random name or for as many as a guess sends, so `length` among them asks nothing of the two.
    if page["length"] != page["control_length"] and "length" not in page["changed"]:
        raise ParseError(f"{PARAM}: random names gave the page another length, and random_name_changes does not say so")
    rows = doc["found"]
    if type(rows) is not list or len(rows) > PARAM_FOUND:
        raise ParseError(f"{PARAM}: found is not a list of at most {PARAM_FOUND} names")
    found = [_param_found(row, status, f"{PARAM} name {n}:") for n, row in enumerate(rows, start=1)]
    if [one["name"] for one in found] != sorted({one["name"] for one in found}):
        raise ParseError(f"{PARAM}: found does not hold each name once, in order")
    if any(one["control_length"] != page["control_length"] for one in found):
        raise ParseError(f"{PARAM}: the names do not agree on the page's own length")
    if int(run["requests"] or 0) < PARAM_REQUESTS[0] + PARAM_NAME_ASKS * len(found) + PARAM_GROUP_ASKS * int(run["unresolved"] or 0):
        raise ParseError(f"{PARAM}: requests is fewer than its names and its unresolved groups take")
    if line != json.dumps(doc, separators=(",", ":")):
        raise ParseError(f"{PARAM} is not spelled as the finder prints it")
    return [{"record": "name" if one["name"] else "page", **origin, **one, **run} for one in (page, *found)]


# --- kept_output_v1: a tool Knight has no reader for ---------------------------------------------------------------
# The tool runs as any other does, and its output is sealed as it came. Knight takes nothing out of it: the record says how
# large it is and whether it is text, so no word a target or the tool wrote is in it, and nothing downstream can mistake it
# for a finding, an asset or a clean result. Its SHA-256 stands in the run record already (evidence_sha256).


def kept_output_v1(data: bytes) -> list[dict[str, Any]]:
    """One record for a whole output, whatever it holds, an empty one too: its size in bytes, its count of lines, and whether it
    is UTF-8 text with no NUL byte. Nothing is refused, since nothing is read."""
    try:
        text = b"\0" not in data and data.decode("utf-8") is not None
    except UnicodeDecodeError:
        text = False
    return [{"bytes": len(data), "lines": data.count(b"\n") + (1 if data and not data.endswith(b"\n") else 0), "text": text}]



def param_finder_check(records: list[dict[str, Any]], names: Collection[str]) -> None:
    """Refuse (ParseError) the finder's records when a name is not one of `names`, the word list its image is built from
    (tools.param_names). The run loop calls this after param_finder_v1, whose confined child sees the printed line alone.
    Without it a finder that a page took over could write 40 characters of its own as a name. A list of another length than
    the finder's refuses every record. The words name a record by its number and quote nothing."""
    if len(names) != PARAM_NAMES:
        raise ParseError(f"{PARAM}: Knight's own copy of the word list is not the one the finder reads")
    for n, record in enumerate(records):
        if record.get("name") is not None and record["name"] not in names:
            raise ParseError(f"{PARAM} name {n}: it is not on the finder's word list")


# --- Knight's re-identify tool (containers/re-identify/identify.py) and its parser ------------------------------------------------
# The tool reads one binary the engagement holds with the Library to Instrument Executable Formats (LIEF) and prints one
# JSON object: the file's SHA-256, whether it is one program or a universal Mach-O file of several, how many bytes that are
# not zero lie in no program, and each program with its place, hash and processor (the universal record), in
# closed words, true or false, whole numbers, each section's name as the hex of its first 64 bytes and the capa rule ids
# that fit their pattern. The binary is the target's own and can carry any bytes,
# so the tool never prints its text as text; a compromised image could still print anything, so the line is read as
# strictly as invoke_atomic_v1 reads its logger's: exactly the tool's keys in its order, each of its type, word set or
# pattern, a refusal that names a key and never a value, and the record is the object, so no field holds text of the
# binary.
RE_IDENTIFY = "re-identify output"
# The tool's MAX_STDOUT: its one object is far smaller even at every cap.
IDENTIFY_MAX_INPUT = 256 * 1024
# The tool's keys, the file's and each program's, in the order it prints them; the record holds the same keys in the same order.
IDENTIFY_KEYS = ("artifact_sha256", "container", "outside_bytes", "programs")
IDENTIFY_PROGRAM_KEYS = ("offset", "size", "sha256", "cpu_type", "cpu_subtype", "after_bytes", "format", "arch", "bits", "pie", "stripped",
                         "nx", "canary", "fortify", "relro", "wx_segment", "sections", "sections_capped", "pe_resource_types", "pe_resource_types_capped",
                         "capa", "capa_rule_ids", "capa_dropped")
IDENTIFY_CONTAINERS = ("single", "universal")
# The most programs the tool describes, and the largest file Knight hands a tool on its standard input, 64 MiB
# (container.MAX_OUTPUT is the same number for what comes back).
IDENTIFY_MAX_PROGRAMS, IDENTIFY_MAX_FILE = 16, 64 * 1024 * 1024
# A Mach-O processor type and subtype are 32 bit numbers, and the subtype's top byte holds capability bits, which the table and
# the program may set apart. A universal file's table is 8 bytes and at least 20 for each program.
IDENTIFY_NUMBER_LIMIT, IDENTIFY_SUBTYPE = 2**32, 0x00FFFFFF
IDENTIFY_FORMATS = ("elf", "pe", "macho", "unknown")
IDENTIFY_ARCHES = ("x86", "x86_64", "arm64", "arm", "other")
IDENTIFY_RELRO = ("none", "partial", "full", "n/a")
IDENTIFY_CAPA = ("ran", "not_built", "not_applicable")
IDENTIFY_FLAGS = ("pie", "stripped", "nx", "canary", "fortify")
# False until capa and its rules are in the re-identify image: re_identify_check refuses a record that says capa ran, since
# its rule ids would be text only a compromised image could have printed.
# The parser itself takes one, so the run loop's arm must call the check: tests/test_parser_registry.py fails when a record
# of re_identify_v1 goes anywhere and run.py does not.
IDENTIFY_IMAGE_HOLDS_CAPA = False
IDENTIFY_SECTION_KEYS = ("name_hex", "size", "exec", "write")
# The tool's caps: 64 sections, 64 resource types, 256 rule ids, a name cut at 64 bytes, so 128 hexadecimal digits.
IDENTIFY_MAX_SECTIONS, IDENTIFY_MAX_RESOURCES, IDENTIFY_MAX_RULES, IDENTIFY_MAX_NAME_HEX = 64, 64, 256, 128
# A section name's bytes as lower-case hex, two digits a byte; a section with no name is the empty string.
IDENTIFY_NAME_HEX = re.compile(r"(?:[0-9a-f]{2}){0,64}")
# A capa rule id as the tool keeps it: a rule's path under the rules folder, so at most 160 characters and ".yml".
# Segments of the rules folder joined by single slashes, none empty and none starting with a slash
# or a dash, at most 160 characters before ".yml"; the tool's own pattern took "/x.yml", "-x.yml" and "a//b.yml".
IDENTIFY_RULE_ID = re.compile(r"(?=[a-z0-9_/.-]{5,164}\Z)(?:[a-z0-9_][a-z0-9_-]*/)*[a-z0-9_][a-z0-9_-]*\.yml")
IDENTIFY_RULE_ID_MAX = 164
IDENTIFY_SHA256 = re.compile(r"[0-9a-f]{64}")
# A section's size is below 2**64, a resource type id below 2**32; a count of rule ids dropped stays far below 2**31.
IDENTIFY_SIZE_LIMIT, IDENTIFY_RESOURCE_LIMIT, IDENTIFY_DROPPED_LIMIT = 2**64, 2**32, 2**31


# What Knight says of a call the tool ended with an exit code of its own (containers/re-identify/identify.py, its table of exit codes and of refusals): the tool's
# own line, which names the place in the table, ends in sealed output. Each file refused is one nobody looked at, never a
# clean one. 1 is the watchdog's and Python's own, which says nothing of the file.
IDENTIFY_ENDINGS = {
    2: "the file could not be read, so it was not looked at",
    3: "the tool was started with an argument, which it never takes",
    4: "no file reached the tool",
    5: "the analysis ran past its time, so the file was not looked at",
    7: "the file holds other programs inside it, as a kernel collection or a core dump does, and was not looked at",
    8: "the file, or a program in it, could not be read whole, so it was not looked at",
    9: "the file, or a program in it, is of a kind the tool does not describe, such as an object file, and was not looked at",
    10: "the output passed its cap, so nothing of it was kept",
    11: "the file's table of programs is in the reversed byte order, which no Mac reads, so it was not looked at",
    12: "the file's table names no program or more than 16, so it was not looked at",
    13: "a program of the file's table lies outside the file, over the table or over another program, so it was not looked at",
    14: "an entry of the file's table does not start as a plain Mac program does, so the file was not looked at",
    15: "a program's processor is not the one the file's table names, or the table names one twice, so it was not looked at",
}


def re_identify_ending(code: Any) -> str | None:
    """Knight's words for the exit code the re-identify tool ended with, or None for a code that is none of the tool's own."""
    return f"re-identify: {IDENTIFY_ENDINGS[code]}" if type(code) is int and code in IDENTIFY_ENDINGS else None


def _identify_line(data: bytes) -> dict[str, Any]:
    """The one object of the tool's one line, with exactly its keys in its order, or a refusal in fixed words."""
    if not data:
        raise ParseError(f"{RE_IDENTIFY}: the tool printed nothing")
    if len(data) > IDENTIFY_MAX_INPUT:
        raise ParseError(f"{RE_IDENTIFY} is larger than {IDENTIFY_MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{RE_IDENTIFY} starts with a byte order mark")
    text = utf8(data, RE_IDENTIFY)
    if not text.endswith("\n"):
        raise ParseError(f"{RE_IDENTIFY} does not end with a line feed")
    raw = text[:-1]
    if not raw or raw != raw.strip() or "\n" in raw or "\r" in raw:
        raise ParseError(f"{RE_IDENTIFY} is not one line, or the line starts or ends with white space")
    doc = loads(raw, RE_IDENTIFY, unique_keys=True)
    if type(doc) is not dict:
        raise ParseError(f"{RE_IDENTIFY} is not an object")
    return doc


def _identify_word(value: Any, key: str, words: tuple[str, ...]) -> str:
    if type(value) is not str or value not in words:
        raise ParseError(f"{RE_IDENTIFY}: {key} is not one of the tool's words for it")
    return value


def _identify_bool(value: Any, key: str) -> bool:
    if type(value) is not bool:
        raise ParseError(f"{RE_IDENTIFY}: {key} is not true or false")
    return value


def _identify_whole(value: Any, key: str, limit: int) -> int:
    if type(value) is not int or not 0 <= value < limit:
        raise ParseError(f"{RE_IDENTIFY}: {key} is not a whole number in the tool's range")
    return value


def _identify_list(value: Any, key: str, cap: int) -> list[Any]:
    if type(value) is not list or len(value) > cap:
        raise ParseError(f"{RE_IDENTIFY}: {key} is not a list of at most {cap} entries")
    return value


def _identify_keys(doc: dict[str, Any], keys: tuple[str, ...], ordered: bool) -> bool:
    """True when `doc` holds exactly `keys`: in the tool's order where its own line is read, and as a set for a stored
    record, which run.py writes with its keys sorted."""
    return tuple(doc) == keys if ordered else set(doc) == set(keys)


def _identify_section(section: Any, ordered: bool = True) -> dict[str, Any]:
    """One section as the tool prints it: its name's hex, its size and two flags, each checked again."""
    if type(section) is not dict or not _identify_keys(section, IDENTIFY_SECTION_KEYS, ordered):
        raise ParseError(f"{RE_IDENTIFY}: a section in sections does not hold exactly the keys the tool prints"
                         + (", in its order" if ordered else ""))
    name = section["name_hex"]
    if type(name) is not str or len(name) > IDENTIFY_MAX_NAME_HEX or not IDENTIFY_NAME_HEX.fullmatch(name):
        raise ParseError(f"{RE_IDENTIFY}: a section's name_hex is not lower-case hex of at most 64 bytes")
    return {"name_hex": name, "size": _identify_whole(section["size"], "a section's size", IDENTIFY_SIZE_LIMIT),
            "exec": _identify_bool(section["exec"], "a section's exec"),
            "write": _identify_bool(section["write"], "a section's write")}


def _identify_capa(doc: dict[str, Any]) -> tuple[str, list[str], int]:
    """capa's word, its rule ids and the count it dropped, each agreeing with the format and the arch as the tool's
    capa_applies decides: capa reads an x86 or x86-64 Executable and Linkable Format (ELF) or Portable Executable (PE)
    alone, and only a run keeps or drops a rule id."""
    capa = _identify_word(doc["capa"], "capa", IDENTIFY_CAPA)
    applies = doc["format"] in ("elf", "pe") and doc["arch"] in ("x86", "x86_64")
    if (capa != "not_applicable") != applies:
        raise ParseError(f"{RE_IDENTIFY}: capa does not agree with the format and the arch")
    rules = _identify_list(doc["capa_rule_ids"], "capa_rule_ids", IDENTIFY_MAX_RULES)
    if any(type(rule) is not str or not IDENTIFY_RULE_ID.fullmatch(rule) for rule in rules):
        raise ParseError(f"{RE_IDENTIFY}: capa_rule_ids holds an entry that is not a capa rule id")
    dropped = _identify_whole(doc["capa_dropped"], "capa_dropped", IDENTIFY_DROPPED_LIMIT)
    if capa != "ran" and rules:
        raise ParseError(f"{RE_IDENTIFY}: capa_rule_ids is not empty, and capa did not run")
    if capa != "ran" and dropped:
        raise ParseError(f"{RE_IDENTIFY}: capa_dropped is not 0, and capa did not run")
    return capa, list(rules), dropped


def _identify_resources(doc: dict[str, Any]) -> tuple[list[int], bool]:
    """A PE's resource type ids and whether the tool cut them at its cap, which only a full list can say."""
    resources = _identify_list(doc["pe_resource_types"], "pe_resource_types", IDENTIFY_MAX_RESOURCES)
    kept = [_identify_whole(r, "pe_resource_types", IDENTIFY_RESOURCE_LIMIT) for r in resources]
    if kept and doc["format"] != "pe":
        raise ParseError(f"{RE_IDENTIFY}: pe_resource_types is not empty for a binary that is not a PE")
    capped = _identify_bool(doc["pe_resource_types_capped"], "pe_resource_types_capped")
    if capped and len(kept) != IDENTIFY_MAX_RESOURCES:
        raise ParseError(f"{RE_IDENTIFY}: pe_resource_types_capped is true with fewer than {IDENTIFY_MAX_RESOURCES} types")
    return kept, capped


def _identify_hardening(fmt: str, fortify: bool, relro: str) -> None:
    """relro and fortify as the tool sets them for the format: relro is "n/a" for every binary that is not an ELF, and for
    an ELF with no program header, and fortify is true only for an ELF or a Mach-O, the two formats whose imports the tool
    reads."""
    if relro != "n/a" and fmt != "elf":
        raise ParseError(f"{RE_IDENTIFY}: relro does not agree with the format")
    if fortify and fmt not in ("elf", "macho"):
        raise ParseError(f"{RE_IDENTIFY}: fortify is true for a format the tool never sets it for")


def _identify_unknown(arch: str, bits: int, flags: dict[str, bool], sections: list[dict[str, Any]]) -> None:
    """A file of no format the tool reads: it prints nothing else of it."""
    if arch != "other" or bits != 32 or any(flags.values()) or sections:
        raise ParseError(f"{RE_IDENTIFY}: the format is unknown, and the output says more of the file")


def _identify_hash(value: Any, key: str) -> str:
    if type(value) is not str or not IDENTIFY_SHA256.fullmatch(value):
        raise ParseError(f"{RE_IDENTIFY}: {key} is not a lower-case SHA-256")
    return value


def _identify_program(doc: Any, ordered: bool) -> dict[str, Any]:
    """One program of the file, every key the tool prints of it: where it lies, its own hash and processor, how many bytes
    that are not zero lie behind what its headers describe, and what it is. `after_bytes` is null, not measured, for a file of
    no format the tool reads, and for no other."""
    if type(doc) is not dict or not _identify_keys(doc, IDENTIFY_PROGRAM_KEYS, ordered):
        raise ParseError(f"{RE_IDENTIFY}: a program in programs does not hold exactly the keys the tool prints" + (", in its order" if ordered else ""))
    fmt = _identify_word(doc["format"], "format", IDENTIFY_FORMATS)
    arch = _identify_word(doc["arch"], "arch", IDENTIFY_ARCHES)
    offset = _identify_whole(doc["offset"], "a program's offset", IDENTIFY_MAX_FILE)
    size = _identify_whole(doc["size"], "a program's size", IDENTIFY_MAX_FILE + 1)
    if not size or offset + size > IDENTIFY_MAX_FILE:
        raise ParseError(f"{RE_IDENTIFY}: a program's size is 0, or its offset and size pass the 64 MiB a file may hold")
    cpu = {key: _identify_whole(doc[key], key, IDENTIFY_NUMBER_LIMIT) for key in ("cpu_type", "cpu_subtype")}
    if fmt != "macho" and any(cpu.values()):
        raise ParseError(f"{RE_IDENTIFY}: cpu_type or cpu_subtype is not 0 for a program that is not a Mach-O")
    after = doc["after_bytes"]
    if (after is None) != (fmt == "unknown"):
        raise ParseError(f"{RE_IDENTIFY}: after_bytes does not agree with the format")
    if after is not None:
        _identify_whole(after, "after_bytes", size + 1)
    if type(doc["bits"]) is not int or doc["bits"] not in (32, 64):
        raise ParseError(f"{RE_IDENTIFY}: bits is not 32 or 64")
    flags = {flag: _identify_bool(doc[flag], flag) for flag in IDENTIFY_FLAGS}
    relro = _identify_word(doc["relro"], "relro", IDENTIFY_RELRO)
    both = _identify_bool(doc["wx_segment"], "wx_segment")
    sections = [_identify_section(s, ordered) for s in _identify_list(doc["sections"], "sections", IDENTIFY_MAX_SECTIONS)]
    capped = _identify_bool(doc["sections_capped"], "sections_capped")
    if capped and len(sections) != IDENTIFY_MAX_SECTIONS:
        raise ParseError(f"{RE_IDENTIFY}: sections_capped is true with fewer than {IDENTIFY_MAX_SECTIONS} sections")
    resources, resources_capped = _identify_resources(doc)
    capa, rules, dropped = _identify_capa(doc)
    _identify_hardening(fmt, flags["fortify"], relro)
    if fmt == "unknown":
        _identify_unknown(arch, doc["bits"], {**flags, "wx_segment": both}, sections)
    return {"offset": offset, "size": size, "sha256": _identify_hash(doc["sha256"], "a program's sha256"), **cpu, "after_bytes": after,
            "format": fmt, "arch": arch, "bits": doc["bits"], **flags, "relro": relro, "wx_segment": both, "sections": sections,
            "sections_capped": capped, "pe_resource_types": resources, "pe_resource_types_capped": resources_capped,
            "capa": capa, "capa_rule_ids": rules, "capa_dropped": dropped}


def _identify_file(container: str, sha: str, outside: int, programs: list[dict[str, Any]]) -> None:
    """The programs as the file's container holds them. "single" is one program that is the whole file. "universal" is a table
    and then Mach-O programs alone, each behind the table and over no other, each processor once."""
    if container == "single":
        if len(programs) != 1 or programs[0]["offset"] or programs[0]["sha256"] != sha or outside:
            raise ParseError(f"{RE_IDENTIFY}: the container is single, and the output does not say one program that is the whole file")
        return
    if any(p["format"] != "macho" for p in programs):
        raise ParseError(f"{RE_IDENTIFY}: a program is not a Mach-O, and the container holds Mach-O programs alone")
    end = 8 + 20 * len(programs)
    for program in sorted(programs, key=lambda p: (p["offset"], p["size"])):
        if program["offset"] < end:
            raise ParseError(f"{RE_IDENTIFY}: a program's offset lies over the table or over another program")
        end = program["offset"] + program["size"]
    if len({(p["cpu_type"], p["cpu_subtype"] & IDENTIFY_SUBTYPE) for p in programs}) != len(programs):
        raise ParseError(f"{RE_IDENTIFY}: programs names one processor twice")


def re_identify_v1(data: bytes) -> list[dict[str, Any]]:
    """The one record of the object the re-identify tool prints for one file: the file's SHA-256, its container, how many
    bytes that are not zero lie in no program, and each program, 16 at most: its place, size, SHA-256 and processor, the bytes
    behind what its headers describe, its format, arch and bits, five hardening flags, its RELocation Read-Only (RELRO)
    word, its sections by name hex, size and two flags, a Portable Executable's (PE) resource type ids, and capa's word with
    its rule ids and the count it dropped.

    The record holds the tool's keys and values as it printed them, each program and section a dict of its own, and no text
    of the binary: a section's name is hex alone, every other string is a closed word, a rule id of the tool's pattern or a
    hash. An empty output is refused, since the tool prints its object or exits with an error. Anything else must be
    exactly one object and one final line feed: a key repeated, added, missing or out of order, a word off its set, a
    number written as text, a float or a bool or out of the tool's range, a name that is not lower-case hex of at most
    64 bytes, a list past its cap, or values that do not agree (capa's word with the format and the arch, a rule id or
    a dropped count with no capa run, resources on a binary that is not a PE, sections_capped or
    pe_resource_types_capped with fewer than 64 entries, a relro other than "n/a" exactly when the format is not ELF, fortify true for a PE or an unknown format, a program that does
    not lie as the file's container holds it: _identify_file)
    refuses the whole output. A refusal names a key, never a value.
    """
    return [re_identify_record(_identify_line(data))]


def re_identify_record(doc: dict[str, Any], *, ordered: bool = True) -> dict[str, Any]:
    """The record of one object of the tool's, held to every check re_identify_v1 makes past reading the line: the
    parser's own path, and parsers.check_records' for a record that reached the parent some other way. `ordered` holds
    the keys, the record's, each program's and each section's, to the tool's order, as its own line prints them; a stored record, which
    run.py writes with sorted keys, is read with ordered=False, its keys as a set and every value exactly as before."""
    if not _identify_keys(doc, IDENTIFY_KEYS, ordered):
        raise ParseError(f"{RE_IDENTIFY} does not hold exactly the keys the tool prints" + (", in its order" if ordered else ""))
    sha = _identify_hash(doc["artifact_sha256"], "artifact_sha256")
    container = _identify_word(doc["container"], "container", IDENTIFY_CONTAINERS)
    outside = _identify_whole(doc["outside_bytes"], "outside_bytes", IDENTIFY_MAX_FILE + 1)
    programs = [_identify_program(p, ordered) for p in _identify_list(doc["programs"], "programs", IDENTIFY_MAX_PROGRAMS)]
    if not programs:
        raise ParseError(f"{RE_IDENTIFY}: programs is empty")
    _identify_file(container, sha, outside, programs)
    return {"artifact_sha256": sha, "container": container, "outside_bytes": outside, "programs": programs}


# A universal Mach-O file's table, by its first number, big-endian: a count of programs and, for each, its processor type and
# subtype, where it lies and how large it is. The 32 bit form starts as a Java class does, whose version, 45 or more, stands
# where the count would. A plain Mach-O program starts with one of IDENTIFY_THIN.
IDENTIFY_TABLES = {0xCAFEBABE: ">IIIII", 0xCAFEBABF: ">IIQQII"}
IDENTIFY_FIRST_JAVA_VERSION = 45
IDENTIFY_THIN = (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")


# What the check reads of each program, its first number and its processor's two, and the least a Mach-O header takes, as the
# tool has it. The most it reads of a file as numbers: the table's head, its largest entries, and that of each.
IDENTIFY_HEAD, IDENTIFY_LEAST_MACHO = 12, 28
IDENTIFY_MAX_READ = 8 + IDENTIFY_MAX_PROGRAMS * (struct.calcsize(IDENTIFY_TABLES[0xCAFEBABF]) + IDENTIFY_HEAD)


def _identify_bytes(data: bytes, at: int, size: int) -> bytes:
    """The one door through which the check below reads a hostile file's bytes as anything but bytes to hash or count: a piece
    of a fixed size at a time, IDENTIFY_MAX_READ in all at most."""
    return data[at:at + size]


def _identify_table(data: bytes) -> tuple[int, list[tuple[int, int, int, int]]] | None:
    """Where a universal file's own table ends, and the processor type and subtype, offset and size of each program it names,
    or None for a file that has no such table. ParseError for a table the tool refuses, since then no record of the file can be the tool's:
    one in the reversed byte order, of no program or more than 16, or cut short."""
    head = _identify_bytes(data, 0, 8)
    if len(head) < 8:
        return None
    first, count = struct.unpack(">II", head)
    if first not in IDENTIFY_TABLES:
        turned, count = struct.unpack("<II", head)
        if turned not in IDENTIFY_TABLES or not count:
            return None
        raise ParseError(f"{RE_IDENTIFY}: the file starts with a table the tool makes no record of")
    if first == 0xCAFEBABE and count >= IDENTIFY_FIRST_JAVA_VERSION:
        # A Java class, or a table the tool refuses. The tool may only call it unknown, which its first bytes hold it to.
        return None
    entry = struct.Struct(IDENTIFY_TABLES[first])
    if not 1 <= count <= IDENTIFY_MAX_PROGRAMS or 8 + count * entry.size > len(data):
        raise ParseError(f"{RE_IDENTIFY}: the file starts with a table the tool makes no record of")
    entries = (entry.unpack(_identify_bytes(data, 8 + n * entry.size, entry.size)) for n in range(count))
    return 8 + count * entry.size, [(cpu, subtype, offset, size) for cpu, subtype, offset, size, *_ in entries]


def _identify_start(data: bytes, program: dict[str, Any]) -> None:
    """A program held to its own first bytes. Its format: an ELF, a plain Mach-O or a Windows program is what it starts as and
    nothing else is one, so a universal file inside one is no program, and an image that was compromised cannot call a Linux, a
    Mac or a Windows program unknown. Its processor: a Mach-O's type and whole subtype are the two numbers behind its first."""
    head, fmt = _identify_bytes(data, program["offset"], IDENTIFY_HEAD), program["format"]
    # Only a file of one program can start as a Windows one here: every program of a universal file is a Mach-O by now (_identify_file).
    windows = head[:2] == b"MZ" and fmt != "macho" and _identify_windows(data)
    if (head[:4] == b"\x7fELF") != (fmt == "elf") or (head[:4] in IDENTIFY_THIN) != (fmt == "macho") or windows != (fmt == "pe"):
        raise ParseError(f"{RE_IDENTIFY}: a program's format is not what its first bytes say")
    if fmt == "macho" and struct.unpack(">II" if head[:1] == b"\xfe" else "<II", head[4:]) != (program["cpu_type"], program["cpu_subtype"]):
        raise ParseError(f"{RE_IDENTIFY}: a program's processor is not the one its own first bytes name")


def _identify_windows(data: bytes) -> bool:
    """Whether byte 60 leads to the four bytes that mark a Windows program. The caller has seen the two letters it starts with."""
    if len(data) < 64:
        return False
    return _identify_bytes(data, int.from_bytes(_identify_bytes(data, 60, 4), "little"), 4) == b"PE\0\0"


def _identify_whole_file(data: bytes, record: dict[str, Any]) -> None:
    """The record held to the file itself, whose table Knight reads here: its container, how many programs there are, in the
    table's order, each one's place, size, processor and hash, its own first bytes, and how many bytes that are not zero lie
    in no program. What the record says inside a program, from its arch and bits to capa's word, stays the image's."""
    table = _identify_table(data)
    programs = record["programs"]
    if record["container"] != ("single" if table is None else "universal"):
        raise ParseError(f"{RE_IDENTIFY}: the container is not what the file's own first bytes say")
    if table is None:
        end, named = 0, [(0, len(data))]
        same = [(p["offset"], p["size"]) for p in programs] == named
    else:
        end, entries = table
        named = [(offset, size) for _, _, offset, size in entries]
        same = ([(p["cpu_type"], p["cpu_subtype"] & IDENTIFY_SUBTYPE, p["offset"], p["size"]) for p in programs]
                == [(cpu, subtype & IDENTIFY_SUBTYPE, offset, size) for cpu, subtype, offset, size in entries])
    if not same or any(offset + size > len(data) for offset, size in named):
        raise ParseError(f"{RE_IDENTIFY}: the programs are not the ones the file's own table names")
    if any(p["offset"] < end or p["size"] < IDENTIFY_LEAST_MACHO for p in programs if p["format"] == "macho"):
        raise ParseError(f"{RE_IDENTIFY}: a program lies over the file's own table or is too small for a Mach-O header")
    whole = memoryview(data)
    for program in programs:
        _identify_start(data, program)
        if hashlib.sha256(whole[program["offset"]:program["offset"] + program["size"]]).hexdigest() != program["sha256"]:
            raise ParseError(f"{RE_IDENTIFY}: a program's sha256 is not that of its bytes")
    if table is None:
        return
    # The table itself is in no program either, and is not counted: it is what the numbers above came from.
    outside, at = 0, end
    for offset, size in [*sorted(named), (len(data), 0)]:
        outside += max(offset - at, 0) - data.count(0, at, max(offset, at))
        at = offset + size
    if outside != record["outside_bytes"]:
        raise ParseError(f"{RE_IDENTIFY}: outside_bytes is not how many the file holds in no program")


def re_identify_check(records: list[dict[str, Any]], artifact_sha256: Any, data: Any) -> None:
    """Refuse a re-identify output that is not of the artifact the gate judged for the call: no record or more than one, an
    artifact_sha256 other than the given one, which must itself be a lower-case SHA-256, or a record
    that is not the file's own table. `data` is the artifact's bytes, which Knight holds before it hands them to
    the tool, and which must hash to artifact_sha256.

    The parser sees the tool's output alone, and every word of it is the image's, which a compromised image controls; the run
    loop calls this after re_identify_v1 with the artifact the gate judged, as ghidra_check, pyrit_check and atomic_check
    hold their outputs to the call. Knight's own process reads at most IDENTIFY_MAX_READ bytes of the file as numbers, in
    pieces of a fixed size (_identify_bytes), and hashes and counts the rest. The words quote nothing.
    """
    if type(artifact_sha256) is not str or not IDENTIFY_SHA256.fullmatch(artifact_sha256):
        raise ParseError(f"{RE_IDENTIFY}: the call names no artifact")
    if type(data) is not bytes or not data:
        raise ParseError(f"{RE_IDENTIFY}: the call holds no bytes of the artifact")
    if hashlib.sha256(data).hexdigest() != artifact_sha256:
        raise ParseError(f"{RE_IDENTIFY}: the bytes are not the artifact the gate judged")
    if type(records) is not list or len(records) != 1 or type(records[0]) is not dict:
        raise ParseError(f"{RE_IDENTIFY}: the output does not hold exactly one record")
    # The record as the parser keeps it, so one that reached here some other way is held to the parser's checks first.
    record = re_identify_record(records[0], ordered=False)
    if record["artifact_sha256"] != artifact_sha256:
        raise ParseError(f"{RE_IDENTIFY}: the output is not of the artifact the gate judged")
    if any(program["capa"] == "ran" for program in record["programs"]) and not IDENTIFY_IMAGE_HOLDS_CAPA:
        raise ParseError(f"{RE_IDENTIFY}: capa ran, and the image holds no capa")
    _identify_whole_file(data, record)


# --- Ghidra's canonical export of one binary and its parser -------------------------
# The export script in the Ghidra image (containers/ghidra/export/KnightExport.java) writes the export as lines of JSON. The binary is the
# target's own and can carry any bytes as a symbol, and an image that was compromised could print anything, so the
# parser holds every line to the one form the script writes, every value to its range, word set or pattern, and the
# whole to a trailer that counts and hashes the lines before it, so a cut export never parses. No id is made from text
# of the binary: a function and a caller are named by (segment, offset), and the only text of the binary a record holds
# is an import name of the knowledge base's own pattern. A refusal names a key and a line or a function, never a value.
GHIDRA = "Ghidra export"
GHIDRA_FORMAT = "knight-ghidra-export/1"
# One line of the export at most, without its line feed; the longest a function line of the caps below can be is far
# shorter (64 import names of 64 characters and 32 callers), so this bounds what one json.loads call reads.
GHIDRA_MAX_LINE = 64 * 1024
# The export script stops at this many functions and counts the rest in the trailer's functions_dropped; it is half of
# parsers.MAX_RECORDS, though the parser returns one record that holds them.
GHIDRA_MAX_FUNCTIONS = 50_000
GHIDRA_MAX_IMPORTS, GHIDRA_MAX_CALLERS = 64, 32
# The languages the lane analyzes, each as Ghidra's language id; and whether Function ID, which knows common
# library functions again by their bytes, named any: it runs for the action `contents` alone. Ghidra loads a Mac program for arm64 as AppleSilicon and never as v8A (12.2's AARCH64.opinion).
GHIDRA_LANGUAGES = ("x86:LE:32:default", "x86:LE:64:default", "AARCH64:LE:64:v8A", "AARCH64:LE:64:AppleSilicon", "ARM:LE:32:v8")
GHIDRA_FID = ("off", "on")
# How far the analysis came and how Ghidra took the file in. A run whose time ran out gives no
# export at all. in_part is an export all the same, with its name on it: an analyzer failed or the import logged an error,
# which Ghidra only logs, the decompiler gave no answer about a jump worked out in the run, which 12.2 does not even log, the
# program is for a 32 bit ARM processor, or executable bytes of the file were laid out nowhere. Refused, it would let a file choose not to
# be read. Two signs an honest file can have too are counted beside it and turn no word: the places
# Ghidra marked as errors (error_marks) and the lines its loader wrote about the import (import_lines). A loader outside
# the three the entry lets through, the one that takes any bytes as raw code above all, has no word.
GHIDRA_ANALYSIS = ("finished", "in_part")
GHIDRA_LOADERS = ("elf", "pe", "macho")
# Each line's keys, in the sorted order the script writes them.
GHIDRA_HEADER_KEYS = ("analysis", "artifact_sha256", "code_bytes", "code_unread", "error_marks", "fid", "format", "image_base", "import_lines",
                      "language", "loader", "pie")
GHIDRA_FUNCTION_KEYS = ("callers", "callers_dropped", "imports", "imports_dropped", "offset", "segment", "size")
GHIDRA_IMPORT_KEYS = ("calls", "name")
GHIDRA_TRAILER_KEYS = ("functions_dropped", "lines", "sha256", "trailer")
# The record's keys and a function's, in the record's order.
GHIDRA_RECORD_KEYS = ("artifact_sha256", "image_base", "pie", "language", "fid", "analysis", "loader", "code_bytes", "code_unread",
                      "error_marks", "import_lines", "functions", "functions_dropped", "export_sha256", "contents")
# What the action `contents` prints behind the export: a first line with the form's word, lines of these kinds, and a last line that
# counts each kind, what was left out of it and the functions the decompiler gave no code for, and hashes the lines before it. The
# lines hold the program's own words, so they are counted by how they start and never decoded; each byte of them is printable ASCII.
GHIDRA_CONTENTS = "knight-ghidra-contents/1"
GHIDRA_CONTENTS_KINDS = ("string", "type", "call", "reference", "code")
GHIDRA_CONTENTS_COUNTS = (*(key for kind in GHIDRA_CONTENTS_KINDS for key in (kind, f"{kind}_left")), "code_failed")
GHIDRA_CONTENTS_KEYS = (*GHIDRA_CONTENTS_COUNTS, "bytes", "sha256")
GHIDRA_MAX_CONTENTS, GHIDRA_MAX_CONTENTS_LINE = 40 * 1024 * 1024, 4 * 1024 * 1024
_GHIDRA_CONTENTS_FIRST = b'{"contents":"' + GHIDRA_CONTENTS.encode() + b'"}\n'
_GHIDRA_NOT_PLAIN = re.compile(rb"[^\x20-\x7e\n]")
_GHIDRA_KIND = re.compile(rb'^\{"kind":"([a-z]{1,16})",', re.M)
GHIDRA_RECORD_FUNCTION_KEYS = ("segment", "offset", "size", "imports", "imports_dropped", "callers", "callers_dropped")
# An import name as the knowledge base names a sink import (kb.NAME, written again here so the confined child does not
# import the knowledge base's reader): a C identifier of at most 64 characters, so no URL, path, space or override.
GHIDRA_IMPORT_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
GHIDRA_SHA256 = re.compile(r"[0-9a-f]{64}")
# A segment is below 2**16, an offset or an image base below 2**64, a size below 2**32, and so is every count.
GHIDRA_SEGMENT_LIMIT, GHIDRA_OFFSET_LIMIT, GHIDRA_SIZE_LIMIT, GHIDRA_COUNT_LIMIT = 2**16, 2**64, 2**32, 2**32
# The deepest a line of the form nests: a function line's callers ([[segment, offset]]) and imports ([{...}]) are three
# brackets deep. A line nested deeper, counted outside its strings, is refused before json.loads reads it, so no
# hostile depth reaches the reader or the one-form check's json.dumps.
GHIDRA_MAX_DEPTH = 4
# The callers and the imports the whole export may hold, beside each function's own caps: the
# script stops at the first function that would pass either and counts it and every function after it in the
# trailer's functions_dropped. 50,000 functions of 32 callers would make a run record near 100 MB; these keep one far
# smaller: one export at every cap is 14 MiB, its parse took 47 MiB beside it and its record is 26 MiB, measured by
# hand on 12-25.
GHIDRA_MAX_TOTAL_CALLERS, GHIDRA_MAX_TOTAL_IMPORTS = 65_536, 65_536
_GHIDRA_BRACKETS = bytes.maketrans(b"", b"")
_GHIDRA_NOT_BRACKETS = bytes(b for b in range(256) if b not in b"[]{}")
# A JSON string, its escapes included, so the depth check counts no bracket that stands inside one: a string of closers
# would otherwise drive the count down and hide real nesting after it. A string that
# never closes is taken to the end of the line, as json.loads reads it, and the possessive repeat gives nothing back, so
# a line costs one pass whatever it holds; without either, each quote of such a line starts the search again.
_GHIDRA_STRING = re.compile(rb'(?s)"(?:[^"\\]|\\.)*+(?:"|\\?\Z)')


# What each exit code of the export entry (containers/ghidra/export/entry.sh) means, in Knight's words, as IDENTIFY_ENDINGS for
# re-identify: the entry's own line ends in sealed output.
GHIDRA_ENDINGS = {
    2: "Ghidra did not import or analyse the file, so it was not looked at",
    3: "the tool was started with a word that is no action of its own",
    4: "no file reached the tool",
    5: "Ghidra ran past its time, so the file was not looked at",
    6: "the file holds more than one program, and an export describes one, so it was not looked at",
    7: "the file holds other programs inside it, as a kernel collection or a core dump does, and was not looked at",
    9: "the file is of a kind the export does not describe, or its headers do not agree, so it was not looked at",
    10: "the export passed its cap, so nothing of it was kept",
    11: "the file's table of programs is in the reversed byte order, which no Mac reads, so it was not looked at",
    16: "the file is larger than 64 MiB, so it was not looked at",
    17: "Ghidra found no function in the file, so nothing is said of it",
    18: "the program's strings and code could not be written out, so nothing of the run was kept",
}


def ghidra_ending(code: Any) -> str | None:
    """Knight's words for the exit code the export entry ended with, or None for a code that is none of the entry's own."""
    return f"ghidra: {GHIDRA_ENDINGS[code]}" if type(code) is int and code in GHIDRA_ENDINGS else None


def _ghidra_frame(data: bytes) -> None:
    """Refuse an export that is empty, past MAX_INPUT, behind a byte order mark, or not UTF-8."""
    if not data:
        raise ParseError(f"{GHIDRA} is empty")
    if len(data) > MAX_INPUT:
        raise ParseError(f"{GHIDRA} is larger than {MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{GHIDRA} starts with a byte order mark")
    utf8(data, GHIDRA)


def _ghidra_lines(data: bytes) -> Iterator[tuple[int, bytes, int]]:
    """Each line of the export as its number from 1, its bytes without the line feed, and where it starts, one at a
    time, so no list of every line is held. A last line with no line feed is refused when it is reached."""
    start, n = 0, 1
    while start < len(data):
        end = data.find(b"\n", start)
        if end < 0:
            raise ParseError(f"{GHIDRA} does not end with a line feed")
        yield n, data[start:end], start
        start, n = end + 1, n + 1


def _ghidra_line(raw: bytes, n: int, keys: tuple[str, ...], kind: str) -> dict[str, Any]:
    """Line `n` as the script writes it: one JSON object of exactly `keys` in that order, in the one form
    json.dumps(sort_keys=True, separators=(",", ":")) writes, so no space, escape or number is written another way."""
    doc = _ghidra_object(raw, n)
    if set(doc) != set(keys):
        raise ParseError(f"{GHIDRA} line {n} does not hold exactly the keys of {kind}")
    _ghidra_form(doc, raw, n, keys, kind)
    return doc


def _ghidra_depth(raw: bytes, n: int) -> None:
    """Refuse line `n` when its brackets nest past GHIDRA_MAX_DEPTH, counted with every string taken out first, so no
    bracket inside a string moves the count either way. A closer with no opener is refused too: no line of the form
    holds one, and json.loads would refuse it anyway."""
    depth = 0
    for byte in _GHIDRA_STRING.sub(b'""', raw).translate(_GHIDRA_BRACKETS, _GHIDRA_NOT_BRACKETS):
        depth += 1 if byte in b"[{" else -1
        if depth < 0:
            raise ParseError(f"{GHIDRA} line {n} closes a bracket it never opened")
        if depth > GHIDRA_MAX_DEPTH:
            raise ParseError(f"{GHIDRA} line {n} nests deeper than {GHIDRA_MAX_DEPTH} brackets")


def _ghidra_object(raw: bytes, n: int) -> dict[str, Any]:
    if len(raw) > GHIDRA_MAX_LINE:
        raise ParseError(f"{GHIDRA} line {n} is longer than {GHIDRA_MAX_LINE} bytes")
    _ghidra_depth(raw, n)
    doc = loads(raw.decode("utf-8"), f"{GHIDRA} line {n}", unique_keys=True)
    if type(doc) is not dict:
        raise ParseError(f"{GHIDRA} line {n} is not a JSON object")
    return doc


def _ghidra_form(doc: dict[str, Any], raw: bytes, n: int, keys: tuple[str, ...], kind: str) -> None:
    if tuple(doc) != keys:
        raise ParseError(f"{GHIDRA} line {n}: the keys of {kind} are not in sorted order")
    try:
        form = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("ascii")
    except (RecursionError, ValueError) as exc:
        # The depth check above leaves no line deep enough for this; the arm is a second line so a reader or writer
        # that recurses on some other shape still refuses as the parser, never as Knight's own fault.
        raise ParseError(f"{GHIDRA} line {n} is not in the export's one form") from exc
    if form != raw:
        raise ParseError(f"{GHIDRA} line {n} is not in the export's one form")


def _ghidra_functions(data: bytes, lines: Iterator[tuple[int, bytes, int]]) -> tuple[list[dict[str, Any]], dict[str, Any], int]:
    """The function lines after the header, each held to every value check and to its order after the one before as
    it is read, so only the checked copy is kept and a bad line is refused before any line after it is loaded; then
    the trailer, which must be the last line with nothing after its line feed, and the offset it starts at."""
    functions: list[dict[str, Any]] = []
    callers = imports = 0
    for n, raw, start in lines:
        doc = _ghidra_object(raw, n)
        if set(doc) == set(GHIDRA_TRAILER_KEYS):
            if start + len(raw) + 1 != len(data):
                raise ParseError(f"{GHIDRA}: bytes follow the trailer")
            _ghidra_form(doc, raw, n, GHIDRA_TRAILER_KEYS, "the trailer")
            return functions, doc, start
        if len(functions) == GHIDRA_MAX_FUNCTIONS:
            raise ParseError(f"{GHIDRA} holds more than {GHIDRA_MAX_FUNCTIONS} function lines")
        if set(doc) != set(GHIDRA_FUNCTION_KEYS):
            raise ParseError(f"{GHIDRA} line {n} does not hold exactly the keys of a function line")
        _ghidra_form(doc, raw, n, GHIDRA_FUNCTION_KEYS, "a function line")
        functions.append(_ghidra_function(doc, n - 1))
        _ghidra_after(functions)
        # The totals are held as the lines are read too, so an export past one is refused at the line that passes it,
        # before any later line loads; _ghidra_counts holds them again on the whole record, on both paths.
        callers, imports = callers + len(functions[-1]["callers"]), imports + len(functions[-1]["imports"])
        if callers > GHIDRA_MAX_TOTAL_CALLERS or imports > GHIDRA_MAX_TOTAL_IMPORTS:
            raise ParseError(f"{GHIDRA}: line {n} passes the export's total of callers or imports")
    raise ParseError(f"{GHIDRA} has no trailer")


def _ghidra_contents(part: bytes) -> dict[str, Any]:
    """The counts of what stands behind an export, held to its last line, to its hash and to one form for every line. Nothing in it is
    decoded: a line is counted by the kind it starts with, and one that starts any other way is refused."""
    if len(part) > GHIDRA_MAX_CONTENTS:
        raise ParseError(f"{GHIDRA}: the contents are larger than {GHIDRA_MAX_CONTENTS} bytes")
    if not part.startswith(_GHIDRA_CONTENTS_FIRST) or not part.endswith(b"\n"):
        raise ParseError(f"{GHIDRA}: the contents do not start and end as the script writes them")
    if _GHIDRA_NOT_PLAIN.search(part):
        raise ParseError(f"{GHIDRA}: the contents hold a byte that is no printable ASCII")
    start = part.rfind(b"\n", 0, len(part) - 1) + 1
    keys = tuple(sorted((*GHIDRA_CONTENTS_COUNTS, "end", "sha256")))
    end = _ghidra_line(part[start:-1], part.count(b"\n"), keys, "the contents' last line")
    if end["end"] != GHIDRA_CONTENTS:
        raise ParseError(f"{GHIDRA}: the contents' last word is not {GHIDRA_CONTENTS}")
    if end["sha256"] != hashlib.sha256(part[:start]).hexdigest():
        raise ParseError(f"{GHIDRA}: the contents' hash does not match the lines before it")
    held, longest, at = dict.fromkeys(GHIDRA_CONTENTS_KINDS, 0), 0, len(_GHIDRA_CONTENTS_FIRST)
    for found in _GHIDRA_KIND.finditer(part, at, start):
        kind = found[1].decode("ascii")
        if kind not in held:
            raise ParseError(f"{GHIDRA}: a line of the contents is of no kind the script writes")
        held[kind] += 1
    while at < start:
        after = part.index(b"\n", at) + 1
        longest, at = max(longest, after - at - 1), after
    if longest > GHIDRA_MAX_CONTENTS_LINE:
        raise ParseError(f"{GHIDRA}: a line of the contents is longer than {GHIDRA_MAX_CONTENTS_LINE} bytes")
    if sum(held.values()) != part.count(b"\n") - 2 or any(type(end[kind]) is not int or end[kind] != n for kind, n in held.items()):
        raise ParseError(f"{GHIDRA}: the contents' counts do not match the lines")
    return _ghidra_counted({**{key: end[key] for key in GHIDRA_CONTENTS_COUNTS}, "bytes": len(part), "sha256": hashlib.sha256(part).hexdigest()})


def _ghidra_counted(contents: Any) -> dict[str, Any] | None:
    """The record's `contents`, held to its keys and their ranges, or None for an export with nothing behind it."""
    if contents is None:
        return None
    if type(contents) is not dict or set(contents) != set(GHIDRA_CONTENTS_KEYS):
        raise ParseError(f"{GHIDRA}: contents does not hold exactly the keys of its counts")
    return {**{key: _ghidra_whole(contents[key], "contents: ", key, GHIDRA_COUNT_LIMIT) for key in GHIDRA_CONTENTS_COUNTS},
            "bytes": _ghidra_whole(contents["bytes"], "contents: ", "bytes", GHIDRA_MAX_CONTENTS + 1, 1), "sha256": _ghidra_hash(contents["sha256"], "contents' sha256")}


def ghidra_json_v1(data: bytes) -> list[dict[str, Any]]:
    """The one record of Ghidra's canonical export of one binary: the artifact's SHA-256, the image base, whether it is
    position independent, its language and the Function ID word, whether the analysis finished or read the file in part,
    the loader that took the file in, how much executable code there is and how much of it no function covers, its functions, how many the export
    dropped, the export's own SHA-256, and, for the action `contents`, the counts of what stands behind it.

    The form, which the export script writes and nothing else reads: lines of UTF-8 with no byte order mark, each
    one JSON object written as json.dumps(doc, sort_keys=True, separators=(",", ":")) writes it, so its keys are sorted
    and it holds no space, and each ending in one line feed, with nothing after the last. At most MAX_INPUT (16 MiB) in
    all and GHIDRA_MAX_LINE (64 KiB) a line, its line feed apart.

    - Line 1, the header, with exactly these keys: `analysis`, one of GHIDRA_ANALYSIS; `artifact_sha256`, 64 lower-case hexadecimal
      characters, the SHA-256 of the bytes the script read; `code_bytes`, the executable bytes Ghidra laid out
      and those of the file, zeros apart, it laid out nowhere, below 2**32;
      `code_unread`, those of them no function covers, at most `code_bytes`; `error_marks`, the places Ghidra marked as errors, below
      2**32; `import_lines`, the lines its loader's messages took, below 2**32; `fid`, one of GHIDRA_FID; `format`,
      "knight-ghidra-export/1"; `image_base`, a whole number below 2**64; `language`, one of GHIDRA_LANGUAGES; `loader`,
      one of GHIDRA_LOADERS; `pie`, true or false.
    - Then 0 to GHIDRA_MAX_FUNCTIONS (50,000) function lines, in strictly increasing (segment, offset) order, each with
      exactly these keys: `callers`, at most 32 [segment, offset] pairs in strictly increasing order; `callers_dropped`;
      `imports`, at most 64 objects of exactly `calls`, a whole number from 1, and `name`, which fullmatches the
      knowledge base's name pattern [A-Za-z_][A-Za-z0-9_]{0,63}, in strictly increasing name order; `imports_dropped`;
      `offset`, below 2**64; `segment`, below 2**16; `size`, below 2**32. A count is a whole number below 2**32. The
      script writes no name that does not fit the pattern and counts it in `imports_dropped`.
    - The last line, the trailer, with exactly these keys: `functions_dropped`, the functions past the cap; `lines`, the
      count of lines before it, the header's included; `sha256`, the SHA-256 of the exact bytes of every line before
      it, line feeds included; `trailer`, "end".

    - Across the export: no line nests deeper than GHIDRA_MAX_DEPTH (4) brackets; at
      most GHIDRA_MAX_TOTAL_CALLERS callers and GHIDRA_MAX_TOTAL_IMPORTS imports in all; a function's `callers_dropped`
      is 0 unless it holds GHIDRA_MAX_CALLERS callers; and the trailer's `functions_dropped` is 0 unless the export holds
      GHIDRA_MAX_FUNCTIONS functions or a total stands within one function's cap of its end.

    Behind the trailer may stand the contents, up to GHIDRA_MAX_CONTENTS: what the program itself says, as _ghidra_contents reads it.
    They are held to their first and last line, their hash, their counts by kind and printable ASCII, and never decoded, so no text
    of them reaches the record. An export whose `fid` is "on" has them, and one whose `fid` is "off" has none.

    A whole number is a JSON integer: never true or false, a float, text or 1e400, which reads as an infinite float. A
    refusal is in fixed words that name a key and a line or a function (function n is line n + 1), and quote nothing:
    empty input, either cap passed, a byte order mark, bytes that are not UTF-8 or hold NUL, a line that is not a JSON
    object, a key repeated, unknown or missing, keys out of order or a line written any other way, a value off its type,
    range, word set or pattern, no header or another format word, no trailer, a trailer whose count, hash or word does
    not match, more function lines than the cap, any byte after the trailer's line feed that is not the contents, a last line with no line feed,
    or functions, imports or callers out of order or repeated. So every proper prefix of an export is refused.

    The record: the header's values but its format word, `functions` with each function's keys in the order
    GHIDRA_RECORD_FUNCTION_KEYS names, the trailer's `functions_dropped`, `export_sha256`, the SHA-256 of the export up to its
    trailer, and `contents`, the counts of what stands behind it with its own length and SHA-256, or None. Every value check is ghidra_record's, which parsers.check_records runs on a record that reached the
    parent some other way; here each function line is held to them, and to its order after the line before, as it is
    read, and only its checked copy is kept, so a bad line is refused before a later line is loaded. The record does
    not say which binary the call judged: the run loop holds the artifact_sha256 to the artifact the gate judged with
    ghidra_check.
    """
    at = data.find(b"\n" + _GHIDRA_CONTENTS_FIRST) + 1
    behind = data[at:] if at else b""
    data = data[:at] if at else data
    _ghidra_frame(data)
    lines = _ghidra_lines(data)
    _, raw, _ = next(lines)
    header = _ghidra_line(raw, 1, GHIDRA_HEADER_KEYS, "the header")
    if header["format"] != GHIDRA_FORMAT:
        raise ParseError(f"{GHIDRA}: the header's format is not {GHIDRA_FORMAT}")
    functions, trailer, start = _ghidra_functions(data, lines)
    if trailer["trailer"] != "end":
        raise ParseError(f"{GHIDRA}: the trailer's word is not end")
    if type(trailer["lines"]) is not int or trailer["lines"] != len(functions) + 1:
        raise ParseError(f"{GHIDRA}: the trailer's line count does not match the lines before it")
    if trailer["sha256"] != hashlib.sha256(data[:start]).hexdigest():
        raise ParseError(f"{GHIDRA}: the trailer's hash does not match the lines before it")
    record = {**{key: header[key] for key in GHIDRA_RECORD_KEYS if key in GHIDRA_HEADER_KEYS}, "functions": functions,
              "functions_dropped": trailer["functions_dropped"], "export_sha256": hashlib.sha256(data).hexdigest(),
              "contents": _ghidra_contents(behind) if at else None}
    return [_ghidra_top(record, functions)]


def _ghidra_whole(value: Any, where: str, key: str, limit: int, least: int = 0) -> int:
    if type(value) is not int or not least <= value < limit:
        raise ParseError(f"{GHIDRA}: {where}{key} is not a whole number in its range")
    return value


def _ghidra_imports(value: Any, where: str) -> list[dict[str, Any]]:
    if type(value) is not list or len(value) > GHIDRA_MAX_IMPORTS:
        raise ParseError(f"{GHIDRA}: {where}imports is not a list of at most {GHIDRA_MAX_IMPORTS} entries")
    kept = []
    for entry in value:
        if type(entry) is not dict or set(entry) != set(GHIDRA_IMPORT_KEYS):
            raise ParseError(f"{GHIDRA}: {where}an entry of imports does not hold exactly calls and name")
        name = entry["name"]
        if type(name) is not str or not GHIDRA_IMPORT_NAME.fullmatch(name):
            raise ParseError(f"{GHIDRA}: {where}an import's name is not a name of the knowledge base's pattern")
        kept.append({"calls": _ghidra_whole(entry["calls"], where, "an import's calls", GHIDRA_COUNT_LIMIT, 1), "name": name})
    if any(a["name"] >= b["name"] for a, b in zip(kept, kept[1:], strict=False)):
        raise ParseError(f"{GHIDRA}: {where}imports are not in strictly increasing name order")
    return kept


def _ghidra_callers(value: Any, where: str) -> list[list[int]]:
    if type(value) is not list or len(value) > GHIDRA_MAX_CALLERS:
        raise ParseError(f"{GHIDRA}: {where}callers is not a list of at most {GHIDRA_MAX_CALLERS} entries")
    kept = []
    for entry in value:
        if (type(entry) is not list or len(entry) != 2 or type(entry[0]) is not int or type(entry[1]) is not int
                or not 0 <= entry[0] < GHIDRA_SEGMENT_LIMIT or not 0 <= entry[1] < GHIDRA_OFFSET_LIMIT):
            raise ParseError(f"{GHIDRA}: {where}an entry of callers is not a pair of a segment and an offset in range")
        kept.append([entry[0], entry[1]])
    if any(a >= b for a, b in zip(kept, kept[1:], strict=False)):
        raise ParseError(f"{GHIDRA}: {where}callers are not in strictly increasing order")
    return kept


def _ghidra_function(fn: Any, n: int) -> dict[str, Any]:
    """Function `n` (from 1) of a record, each value held to its range, pattern and order."""
    where = f"function {n}: "
    if type(fn) is not dict or set(fn) != set(GHIDRA_RECORD_FUNCTION_KEYS):
        raise ParseError(f"{GHIDRA}: function {n} does not hold exactly a function's keys")
    return {"segment": _ghidra_whole(fn["segment"], where, "segment", GHIDRA_SEGMENT_LIMIT),
            "offset": _ghidra_whole(fn["offset"], where, "offset", GHIDRA_OFFSET_LIMIT),
            "size": _ghidra_whole(fn["size"], where, "size", GHIDRA_SIZE_LIMIT),
            "imports": _ghidra_imports(fn["imports"], where),
            "imports_dropped": _ghidra_whole(fn["imports_dropped"], where, "imports_dropped", GHIDRA_COUNT_LIMIT),
            "callers": _ghidra_callers(fn["callers"], where),
            "callers_dropped": _ghidra_whole(fn["callers_dropped"], where, "callers_dropped", GHIDRA_COUNT_LIMIT)}


def _ghidra_hash(value: Any, key: str) -> str:
    if type(value) is not str or not GHIDRA_SHA256.fullmatch(value):
        raise ParseError(f"{GHIDRA}: {key} is not a lower-case SHA-256")
    return value


def ghidra_record(record: Any) -> dict[str, Any]:
    """The record of one export, held to every value check ghidra_json_v1 makes past reading its lines: the parser's
    own path, and parsers.check_records' for a record that reached the parent some other way. Functions must stand in
    strictly increasing (segment, offset) order, so none is repeated.

    Keys are held as a set here, the record's and each nested map's, and the values exactly: run.write_record writes a
    run record with sort_keys, so a record read back from one holds its keys in sorted order. Key order is held only on
    the live parse, where each line must be in the export's one form. The record it returns is in the record's order."""
    if type(record) is not dict or set(record) != set(GHIDRA_RECORD_KEYS):
        raise ParseError(f"{GHIDRA}: the record does not hold exactly its keys")
    functions = record["functions"]
    if type(functions) is not list or len(functions) > GHIDRA_MAX_FUNCTIONS:
        raise ParseError(f"{GHIDRA}: functions is not a list of at most {GHIDRA_MAX_FUNCTIONS} entries")
    kept: list[dict[str, Any]] = []
    for n, fn in enumerate(functions, start=1):
        kept.append(_ghidra_function(fn, n))
        _ghidra_after(kept)
    return _ghidra_top(record, kept, stored=True)


def _ghidra_after(functions: list[dict[str, Any]]) -> None:
    """Refuse the last of `functions` unless it stands after the one before it in (segment, offset) order."""
    if len(functions) > 1 and (functions[-2]["segment"], functions[-2]["offset"]) >= (functions[-1]["segment"], functions[-1]["offset"]):
        raise ParseError(f"{GHIDRA}: function {len(functions)} is not after the function before it in (segment, offset) order")


def _ghidra_counts(kept: list[dict[str, Any]], functions_dropped: int, stored: bool = False) -> None:
    """Refuse counts the script could not have written: the export's callers or imports
    past their totals; a function that says it dropped callers while it holds fewer than GHIDRA_MAX_CALLERS; and a
    trailer that says functions were dropped while the export holds fewer than GHIDRA_MAX_FUNCTIONS and neither total
    stands within one function's cap of its end, which is the only way the script stops early. A function's
    imports_dropped is not held so: the script counts there every name off the pattern too, and the loot scrub every
    name it drops.

    `stored` is the record's own check (ghidra_record, run by parsers.check_records on a record read back or handed up
    by a confined child): the loot scrub has dropped key-shaped names from it and counted them in imports_dropped, so
    whether the import total was reached is read from the names kept and dropped together; the live parse, where
    nothing is scrubbed yet, reads the names kept alone. A binary that imports 64
    key-shaped names at the import total no longer makes its own stored record fail Knight's check."""
    callers = sum(len(fn["callers"]) for fn in kept)
    imports = sum(len(fn["imports"]) for fn in kept)
    reached = imports + sum(fn["imports_dropped"] for fn in kept) if stored else imports
    if callers > GHIDRA_MAX_TOTAL_CALLERS:
        raise ParseError(f"{GHIDRA}: the export holds more than {GHIDRA_MAX_TOTAL_CALLERS} callers in all")
    if imports > GHIDRA_MAX_TOTAL_IMPORTS:
        raise ParseError(f"{GHIDRA}: the export holds more than {GHIDRA_MAX_TOTAL_IMPORTS} imports in all")
    for n, fn in enumerate(kept, start=1):
        if fn["callers_dropped"] and len(fn["callers"]) < GHIDRA_MAX_CALLERS:
            raise ParseError(f"{GHIDRA}: function {n}: callers_dropped is not 0 while callers is under its cap")
    full = (len(kept) == GHIDRA_MAX_FUNCTIONS or callers > GHIDRA_MAX_TOTAL_CALLERS - GHIDRA_MAX_CALLERS
            or reached > GHIDRA_MAX_TOTAL_IMPORTS - GHIDRA_MAX_IMPORTS)
    if functions_dropped and not full:
        raise ParseError(f"{GHIDRA}: functions_dropped is not 0 while no cap of the export was reached")


def _ghidra_top(record: dict[str, Any], kept: list[dict[str, Any]], stored: bool = False) -> dict[str, Any]:
    """The record's own values held to their checks, with `kept`, its functions already checked, in its place."""
    language, fid, pie = record["language"], record["fid"], record["pie"]
    if type(language) is not str or language not in GHIDRA_LANGUAGES:
        raise ParseError(f"{GHIDRA}: language is not one of the export's words for it")
    if type(fid) is not str or fid not in GHIDRA_FID:
        raise ParseError(f"{GHIDRA}: fid is not one of the export's words for it")
    if type(pie) is not bool:
        raise ParseError(f"{GHIDRA}: pie is not true or false")
    if type(record["analysis"]) is not str or record["analysis"] not in GHIDRA_ANALYSIS:
        raise ParseError(f"{GHIDRA}: analysis is not one of the export's words for it")
    # Ghidra 12.2 misses functions of such a program with no sign of it (issue 10200), so the export script never says it.
    if language.startswith("ARM:") and record["analysis"] == "finished":
        raise ParseError(f"{GHIDRA}: an export of a 32 bit ARM program says finished")
    if type(record["loader"]) is not str or record["loader"] not in GHIDRA_LOADERS:
        raise ParseError(f"{GHIDRA}: loader is not one of the export's words for it")
    code, unread = (_ghidra_whole(record[key], "", key, GHIDRA_COUNT_LIMIT) for key in ("code_bytes", "code_unread"))
    if unread > code:
        raise ParseError(f"{GHIDRA}: code_unread is more than code_bytes")
    marks, lines = (_ghidra_whole(record[key], "", key, GHIDRA_COUNT_LIMIT) for key in ("error_marks", "import_lines"))
    dropped = _ghidra_whole(record["functions_dropped"], "", "functions_dropped", GHIDRA_COUNT_LIMIT)
    contents = _ghidra_counted(record["contents"])
    if (contents is not None) != (fid == "on"):
        raise ParseError(f"{GHIDRA}: fid is not the word of an export with these contents, or with none")
    _ghidra_counts(kept, dropped, stored)
    return {"artifact_sha256": _ghidra_hash(record["artifact_sha256"], "artifact_sha256"),
            "image_base": _ghidra_whole(record["image_base"], "", "image_base", GHIDRA_OFFSET_LIMIT),
            "pie": pie, "language": language, "fid": fid, "analysis": record["analysis"], "loader": record["loader"],
            "code_bytes": code, "code_unread": unread, "error_marks": marks, "import_lines": lines, "functions": kept, "functions_dropped": dropped,
            "export_sha256": _ghidra_hash(record["export_sha256"], "export_sha256"), "contents": contents}


# The actions a call may ask Ghidra for, the profile's default first (profiles/re/ghidra.export.yaml; a test holds the two equal). A call
# that names none asked for the first.
GHIDRA_ACTIONS = ("functions", "contents")


def ghidra_check(records: list[dict[str, Any]], artifact_sha256: Any, action: Any) -> None:
    """Refuse a Ghidra export that is not of the artifact the gate judged for the call: no record or more than one, or
    an artifact_sha256 other than the given one, which must itself be a lower-case SHA-256. Refuse too one that is not of the
    `action` the call asked for: with nothing behind it when the contents were asked for, or with contents nobody asked for.

    The parser sees bytes alone, and the header's hash is the image's word, which a compromised image controls; the run
    loop calls this after ghidra_json_v1 with the artifact the gate judged, as pyrit_check and atomic_check hold their
    exports to the call. The words quote nothing.
    """
    if type(artifact_sha256) is not str or not GHIDRA_SHA256.fullmatch(artifact_sha256):
        raise ParseError(f"{GHIDRA}: the call names no artifact")
    if type(records) is not list or len(records) != 1 or type(records[0]) is not dict:
        raise ParseError(f"{GHIDRA}: the export does not hold exactly one record")
    if records[0].get("artifact_sha256") != artifact_sha256:
        raise ParseError(f"{GHIDRA}: the export is not of the artifact the gate judged")
    asked = GHIDRA_ACTIONS[0] if action is None else action
    if asked not in GHIDRA_ACTIONS or (records[0].get("contents") is not None) != (asked == "contents"):
        raise ParseError(f"{GHIDRA}: the export is not of the action the call asked for")


# --- REA's answers about one file, as Knight's own driver prints them, and their parser ---
# REA is a Model Context Protocol (MCP) server that drives Ghidra and reads many kinds of file by itself. Knight's driver
# (containers/rea/driver/driver.mjs) hands it the call's one file, asks the questions of the call's action, and prints one line of its
# own and then REA's raw answers as the body, one on each line. REA, Ghidra and the driver share one container with a hostile binary, so the line is the binary's word: it is
# held to closed words, whole numbers in a range and two hashes, and nothing may be decided on more than that. The body is
# the evidence. It is counted and hashed here and never decoded, so no byte of it can be read as the line. A refusal names
# a key, never a value.
REA = "REA output"
# The driver's caps: its own line, and REA's answers together.
REA_MAX_LINE, REA_MAX_ANSWER = 8192, 16 * 1024 * 1024
REA_MAX_INPUT = REA_MAX_LINE + 1 + REA_MAX_ANSWER
# The line's keys, in the order the driver writes them; the record holds the same keys in the same order.
REA_KEYS = ("action", "format", "arch", "backend", "procedures", "strings", "segments", "coverage", "asked", "next", "artifact_sha256",
            "answer_sha256", "answer_bytes")
# Each action a call may name, and the questions the driver asks for it, in its order (containers/rea/driver/questions.mjs; a test
# holds the two equal). Before them an action with Ghidra behind it asks open_binary and binary_overview, whose answers come first.
REA_QUESTIONS: dict[str, tuple[str, ...]] = {
    "binary_overview": (),
    "whole_program": (
        "binary_session", "inspect_native_load_image", "list_documents", "list_segments", "list_procedures", "list_strings", "list_names",
        "inspect_native_dispatch_metadata", "get_objc_classes", "get_objc_protocols", "analyze_swift_types",
    ),
    "functions": (
        "list_procedures", "analyze_function", "inspect_native_api", "inspect_procedure_hardware_instructions",
    ),
    "one_address": (
        "resolve_containing_procedure", "address_name", "inspect_address_context", "address_to_file_offset", "read_bytes", "xrefs", "inspect_native_instruction",
        "inspect_native_data_type", "resolve_native_call_targets", "procedure_address", "procedure_info", "analyze_function",
        "procedure_pseudo_code", "batch_decompile", "procedure_assembly", "read_function_instructions", "procedure_callers", "procedure_callees",
        "procedure_references", "inspect_native_api", "inspect_procedure_hardware_instructions", "trace_native_values", "get_call_graph",
        "trace_call_path",
    ),
    "look_for": (
        "search_strings", "search_procedures", "find_xrefs_to_name", "trace_feature", "search_bytes", "search_instructions",
    ),
    "program_file": (
        "inspect_binary_hardening", "identify_native_toolchain", "inspect_native_exports", "inspect_native_initializers",
        "inspect_elf_dependencies", "inspect_elf_notes", "inspect_elf_debug_link", "inspect_elf_unwind_ranges", "inspect_dwarf_units",
        "inspect_kernel_module", "inspect_pe_imports", "inspect_pe_certificates", "inspect_pe_resources", "inspect_pe_load_config",
        "inspect_pe_overlay", "inspect_pe_unwind_ranges", "inspect_macho_function_starts", "inspect_go_binary", "inspect_rust_binary",
        "inspect_gpu_code_objects", "inspect_uniffi_library", "inspect_electron_fuses", "inspect_managed_artifact", "inspect_managed_members",
        "inspect_managed_native_boundaries", "inventory_managed_features", "recover_protobuf_descriptors", "project_managed_application_graph",
        "audit_release_exposure", "inspect_artifact", "inspect_byte_entropy", "inspect_file_strings",
    ),
    "other_file": (
        "inspect_artifact", "project_android_application_graph", "project_apple_application_graph", "project_harmony_application_graph",
        "inspect_apk_signature", "identify_flutter_build", "inspect_dart_aot", "inspect_deb_package", "inspect_nuget_nupkg",
        "inspect_python_wheel", "inspect_vsix_package", "inspect_python_pyc", "inspect_erlang_beam", "inspect_v8_code_cache",
        "analyze_javascript_application", "inspect_maven_gradle_metadata", "inspect_api_contract", "inspect_model_artifact",
        "inspect_sqlite_database", "inspect_evtx_archive", "inspect_windows_shortcut", "inspect_apple_ips", "inspect_playwright_trace",
        "inspect_web_network_capture", "inspect_baml", "inspect_il2cpp_metadata", "inspect_labview_artifact", "inspect_evm_interface",
        "inspect_devicetree", "inspect_esp_nvs", "inspect_kernel_build_config", "inspect_uefi_firmware", "inspect_uefi_nvram",
        "inspect_firmware_architecture_candidates", "inspect_firmware_vector_table", "inspect_firmware_mmio", "inspect_byte_entropy",
        "inspect_file_strings",
    ),
}
REA_ACTIONS = tuple(REA_QUESTIONS)
# The actions that never start Ghidra, so nothing of their line speaks for it.
REA_WITHOUT_GHIDRA = ("program_file", "other_file")
# What came of one question: how often REA answered it, how often it refused, how often an answer was over what was left of the cap or
# did not come in time, and how often the question was not asked, since the time was up or a word of it could not be filled in.
# Where `functions` was left, as the driver writes an address: the call that names it goes on from there.
REA_NEXT = re.compile(r"0x(?:0|[1-9a-f][0-9a-f]{0,15})")
REA_ASKED_KEYS = ("question", "answered", "refused", "over", "unasked")
REA_FORMATS = ("elf", "pe", "macho", "other")
# "unknown" is an answer that names no architecture.
REA_ARCHES = ("x86", "x86_64", "arm64", "arm", "other", "unknown")
# "none" is an action that never asks an engine: REA read the file by itself.
REA_BACKENDS = ("ghidra", "other", "none")
# What REA says of its own counts. REA 7.2.0 knows this one word: no engine it drives tells whether every function and
# string of the file was found. A later REA that says anything else is refused until somebody has read what it means.
REA_COVERAGE = ("unknown",)
REA_SHA256 = re.compile(r"[0-9a-f]{64}")
REA_COUNT_LIMIT = 2**31
# What each exit code of the driver (`EXIT` of containers/rea/driver/driver.mjs) means, in Knight's words, as IDENTIFY_ENDINGS for re-identify:
# the driver's own line ends in sealed output. None of them is a clean file. 1 is Node's own and says nothing of the file.
REA_ENDINGS = {
    2: "the driver met a fault of its own, so nothing is said of the file",
    3: "the driver was started with a word that is no action of its own, or with an address the action does not take",
    4: "no file reached the driver",
    5: "the run passed its deadline, so nothing is said of the file",
    6: "the file holds more than one program, and REA would describe one of them, so it was not looked at",
    7: "the file holds other programs inside it, as a kernel collection or a core dump does, and was not looked at",
    8: "the file's table or its load commands are not what they say, so it was not looked at",
    9: "the file is no Linux, Windows or Mac program, so it was not looked at",
    10: "REA's answers passed their cap, so nothing of them was kept",
    11: "the file is larger than 64 MiB, so it was not looked at",
    12: "REA could not be started, or it ended before it answered",
    13: "REA wrote something that is not its protocol's, so nothing of it was kept",
    14: "REA asked the driver for something or told it something unasked, so nothing of it was kept",
    15: "REA refused the file or the question",
    16: "an answer of REA's has not the shape this version gives, so nothing of it was kept",
    17: "REA answered for another file than the one it was handed, so nothing of it was kept",
    18: "a program ran beside the driver that the image does not know, so nothing of the run was kept",
    19: "REA's log passed its cap, so the run was ended",
    20: "REA gave no answer to any question, so there is nothing to keep",
}


def rea_ending(code: Any) -> str | None:
    """Knight's words for the exit code REA's driver ended with, or None for a code that is none of the driver's own."""
    return f"rea: {REA_ENDINGS[code]}" if type(code) is int and code in REA_ENDINGS else None


def _rea_word(doc: dict[str, Any], key: str, words: tuple[str, ...]) -> str:
    value = doc[key]
    if type(value) is not str or value not in words:
        raise ParseError(f"{REA}: {key} is not one of the driver's words for it")
    return value


def _rea_whole(doc: dict[str, Any], key: str, least: int, limit: int) -> int:
    value = doc[key]
    if type(value) is not int or not least <= value < limit:
        raise ParseError(f"{REA}: {key} is not a whole number in the driver's range")
    return value


def _rea_hash(doc: dict[str, Any], key: str) -> str:
    value = doc[key]
    if type(value) is not str or not REA_SHA256.fullmatch(value):
        raise ParseError(f"{REA}: {key} is not a lower-case SHA-256")
    return value


def _rea_asked(value: Any, questions: tuple[str, ...], ordered: bool) -> list[dict[str, Any]]:
    """What came of each question of the action: every one of them, in the table's order, and nothing else."""
    if type(value) is not list or any(type(row) is not dict or (tuple(row) != REA_ASKED_KEYS if ordered else set(row) != set(REA_ASKED_KEYS)) for row in value):
        raise ParseError(f"{REA}: asked is not a list of what the driver writes for a question")
    if tuple(row["question"] for row in value) != questions:
        raise ParseError(f"{REA}: asked does not name each question of the action, in its order")
    return [{"question": question, **{key: _rea_whole(row, key, 0, REA_COUNT_LIMIT) for key in REA_ASKED_KEYS[1:]}}
            for question, row in zip(questions, value, strict=True)]


def _rea_next(value: Any, action: str) -> str | None:
    if value is not None and (action != "functions" or type(value) is not str or not REA_NEXT.fullmatch(value)):
        raise ParseError(f"{REA}: next is not the address of a function that was left")
    return value


def rea_evidence_v1(data: bytes) -> list[dict[str, Any]]:
    """The one record of what REA was asked about one file: closed words for the action, the format, the architecture, the
    engine behind REA and the coverage of its counts, three counts, what came of each question, the address of the function to go
    on from when some were left, the file's SHA-256, and the SHA-256 and length of REA's own answers. No text that REA or the file wrote reaches it.

    The form, which Knight's driver writes and nothing else: one line, one line feed, and the body. The line is one JSON
    object with exactly REA_KEYS in that order, written as json.dumps(doc, separators=(",", ":")) writes it, of at most
    REA_MAX_LINE bytes. The body is everything after the first line feed, at most REA_MAX_ANSWER: REA's answers in the order they
    came, one on each line, none empty and each with its line feed, and the line's answer_bytes and answer_sha256 are its
    length and its hash. `asked` holds every question REA_QUESTIONS has for the action, in that order, so one that was left out
    cannot go unseen, and the body has a line for each answer and each refusal it counts, behind the two to open_binary and
    binary_overview when an engine stands behind REA. The body is hashed and never decoded, so what it holds,
    a second well-formed line among it, changes nothing but the two values the line must match.

    Refused in fixed words that quote nothing: no output, a cap passed, no line feed, no body, a byte order mark, a line
    that is not UTF-8 or not one JSON object, a key repeated, added, missing or out of order, a line written any other
    way, a word off its set, a count that is no whole number from 0 below 2**31 (segments may be null with another engine than
    Ghidra, which always gives REA a list, and with no engine all three are), a question off the action's list, a hash off its
    shape, and a length, a hash or a number of lines that is not the body's. So a cut output is refused.

    The hash shows that the line and the evidence belong together, not that either is true: a REA the binary has taken
    over can write both. The run loop holds artifact_sha256 to the binary the gate judged, with rea_check.
    """
    if not data:
        raise ParseError(f"{REA}: the driver printed nothing")
    if len(data) > REA_MAX_INPUT:
        raise ParseError(f"{REA} is larger than {REA_MAX_INPUT} bytes")
    line, feed, body = data.partition(b"\n")
    if len(line) > REA_MAX_LINE:
        raise ParseError(f"{REA}: the line is longer than {REA_MAX_LINE} bytes")
    if not feed or not body:
        raise ParseError(f"{REA} holds no answer after its line")
    if line.startswith(UTF8_BOM):
        raise ParseError(f"{REA} starts with a byte order mark")
    text = utf8(line, REA)
    doc = loads(text, REA, unique_keys=True)
    if type(doc) is not dict:
        raise ParseError(f"{REA}: the line is not an object")
    record = rea_record(doc)
    if json.dumps(record, separators=(",", ":")) != text:
        raise ParseError(f"{REA}: the line is not written as the driver writes it")
    if record["answer_bytes"] != len(body):
        raise ParseError(f"{REA}: answer_bytes is not the length of the answer")
    if record["answer_sha256"] != hashlib.sha256(body).hexdigest():
        raise ParseError(f"{REA}: answer_sha256 is not the hash of the answer")
    # The hash shows that the line and the body belong together, never that the body is whole: a REA that ended after its
    # first answer would read as an overview.
    told = 2 * (record["backend"] != "none") + sum(row["answered"] + row["refused"] for row in record["asked"])
    if body.count(b"\n") != told or not body.endswith(b"\n") or body.startswith(b"\n") or b"\n\n" in body:
        raise ParseError(f"{REA}: the answer is not REA's answers the line counts, one on each line")
    return [record]


def rea_record(doc: dict[str, Any], *, ordered: bool = True) -> dict[str, Any]:
    """The record of one line of the driver's, held to every check rea_evidence_v1 makes past reading the bytes: the
    parser's own path, and parsers.check_records' for a record that reached the parent some other way. That one passes
    ordered=False, since a run record is written with its keys sorted; the body is not at hand there,
    so its length and hash are held to their shape alone."""
    if tuple(doc) != REA_KEYS if ordered else set(doc) != set(REA_KEYS):
        raise ParseError(f"{REA}: the line does not hold exactly the keys the driver writes, in its order")
    if doc["segments"] is None and doc["backend"] == "ghidra":
        raise ParseError(f"{REA}: Ghidra named no segments, so it did not load the file")
    action, backend = _rea_word(doc, "action", REA_ACTIONS), _rea_word(doc, "backend", REA_BACKENDS)
    alone = backend == "none"
    if alone != (action in REA_WITHOUT_GHIDRA):
        raise ParseError(f"{REA}: the backend is not the one the action has")
    if alone and (doc["arch"] != "unknown" or any(doc[key] is not None for key in ("procedures", "strings", "segments"))):
        raise ParseError(f"{REA}: a line with no engine behind it speaks for one")
    return {"action": action, "format": _rea_word(doc, "format", REA_FORMATS),
            "arch": _rea_word(doc, "arch", REA_ARCHES), "backend": backend,
            "procedures": None if alone else _rea_whole(doc, "procedures", 0, REA_COUNT_LIMIT),
            "strings": None if alone else _rea_whole(doc, "strings", 0, REA_COUNT_LIMIT),
            "segments": None if doc["segments"] is None else _rea_whole(doc, "segments", 0, REA_COUNT_LIMIT),
            "coverage": _rea_word(doc, "coverage", REA_COVERAGE), "asked": _rea_asked(doc["asked"], REA_QUESTIONS[action], ordered), "next": _rea_next(doc["next"], action),
            "artifact_sha256": _rea_hash(doc, "artifact_sha256"),
            "answer_sha256": _rea_hash(doc, "answer_sha256"),
            "answer_bytes": _rea_whole(doc, "answer_bytes", 1, REA_MAX_ANSWER + 1)}


def rea_check(records: list[dict[str, Any]], artifact_sha256: Any, action: Any) -> None:
    """Refuse a REA output that is not of the artifact the gate judged for the call: no record or more than one, or an
    artifact_sha256 other than the given one, which must itself be a lower-case SHA-256. Refuse too one of another action than
    the call's: its counts are sound for the action it names, so nothing else would say what was never asked. A call that names
    no action asked for the profile's default, the first of REA_ACTIONS.

    The parser sees bytes alone, and the line's hash and its action are the image's word; the run loop calls this after rea_evidence_v1
    with the artifact the gate judged, as re_identify_check and ghidra_check hold theirs. The words
    quote nothing.
    """
    if type(artifact_sha256) is not str or not REA_SHA256.fullmatch(artifact_sha256):
        raise ParseError(f"{REA}: the call names no artifact")
    if type(records) is not list or len(records) != 1 or type(records[0]) is not dict:
        raise ParseError(f"{REA}: the output does not hold exactly one record")
    if records[0].get("artifact_sha256") != artifact_sha256:
        raise ParseError(f"{REA}: the output is not of the artifact the gate judged")
    if records[0].get("action") != (REA_ACTIONS[0] if action is None else action):
        raise ParseError(f"{REA}: the output is not of the action the call asked for")


# --- the files REA takes out of a package or a firmware image, as the same driver hands them back ---
# The line, REA's answers one on each line, and behind them the files themselves, one behind the other with nothing between. The line names each by its size
# and its hash alone: no name out of the package reaches it, so none reaches a record. The files are a stranger's bytes. They are cut apart by those sizes and
# hashed here, and never opened.
REA_UNPACK = "unpack"
REA_UNPACKING = ("open_binary", "inspect_artifact", "extract_artifact", "inspect_desktop_application", "inspect_oci_image_layout", "extract_uefi_firmware",
                 "open_bundle_resources", "decode_interface_builder", "inspect_keyed_archive", "open_binary", "trace_dylib_resolution")
# The driver's caps: the files one call hands back, and all of them together.
REA_MAX_PIECES, REA_MAX_PIECE_BYTES = 64, 40 * 1024 * 1024
# REA's words for an entry of a package. It takes out files and slices, and says nothing of what it leaves.
REA_ENTRIES = ("file", "directory", "symlink", "slice", "metadata")
# Why REA took nothing out of a package: a path in it that leads out of its folder, more than REA's limits allow, or another reason.
REA_REFUSED = ("path", "limit", "other")
REA_PIECES_KEYS = ("action", "listed", "refused", "files", "same", "empty", "begin", "large", "next", "pieces", "asked", "artifact_sha256", "answer_sha256", "answer_bytes")


def rea_pieces_v1(data: bytes) -> list[dict[str, Any]]:
    """The one record of what REA took out of one package: how many entries of each kind it listed, why it refused the package if it did, how many files came out, how many of them are
    another's twin or empty, the place the call began at, how many were too large for any call, the place to go on from, and each file handed back by
    its hash and size. No name, and no word of REA or of the package.

    The form is rea_evidence_v1's, with the files behind the answers. The body is answer_bytes of answers, held to their hash and to the line's counts,
    then each file of `pieces` in its order, each held to its size and hash, and then nothing. Refused in fixed words that quote nothing."""
    if not data:
        raise ParseError(f"{REA}: the driver printed nothing")
    if len(data) > REA_MAX_INPUT + REA_MAX_PIECE_BYTES:
        raise ParseError(f"{REA} is larger than {REA_MAX_INPUT + REA_MAX_PIECE_BYTES} bytes")
    line, feed, body = data.partition(b"\n")
    if len(line) > REA_MAX_LINE:
        raise ParseError(f"{REA}: the line is longer than {REA_MAX_LINE} bytes")
    if not feed or not body:
        raise ParseError(f"{REA} holds no answer after its line")
    if line.startswith(UTF8_BOM):
        raise ParseError(f"{REA} starts with a byte order mark")
    text = utf8(line, REA)
    doc = loads(text, REA, unique_keys=True)
    if type(doc) is not dict:
        raise ParseError(f"{REA}: the line is not an object")
    record = rea_pieces_record(doc)
    if json.dumps(record, separators=(",", ":")) != text:
        raise ParseError(f"{REA}: the line is not written as the driver writes it")
    answers = body[:record["answer_bytes"]]
    if len(answers) != record["answer_bytes"] or record["answer_sha256"] != hashlib.sha256(answers).hexdigest():
        raise ParseError(f"{REA}: answer_sha256 is not the hash of the answer")
    told = sum(row["answered"] + row["refused"] for row in record["asked"])
    if answers.count(b"\n") != told or not answers.endswith(b"\n") or answers.startswith(b"\n") or b"\n\n" in answers:
        raise ParseError(f"{REA}: the answer is not REA's answers the line counts, one on each line")
    rea_pieces(data, record)
    return [record]


def rea_pieces_record(doc: dict[str, Any], *, ordered: bool = True) -> dict[str, Any]:
    """The record of one such line, held to every check rea_pieces_v1 makes past reading the bytes, as rea_record is for the other actions."""
    if tuple(doc) != REA_PIECES_KEYS if ordered else set(doc) != set(REA_PIECES_KEYS):
        raise ParseError(f"{REA}: the line does not hold exactly the keys the driver writes, in its order")
    _rea_word(doc, "action", (REA_UNPACK,))
    listed = doc["listed"]
    if listed is not None and (type(listed) is not dict or (tuple(listed) != REA_ENTRIES if ordered else set(listed) != set(REA_ENTRIES))):
        raise ParseError(f"{REA}: listed does not count each kind of entry")
    counts = {key: _rea_whole(doc, key, 0, REA_COUNT_LIMIT) for key in ("files", "same", "empty", "begin", "large")}
    after = None if doc["next"] is None else _rea_whole(doc, "next", 1, REA_COUNT_LIMIT)
    refused = None if doc["refused"] is None else _rea_word(doc, "refused", REA_REFUSED)
    rows = doc["pieces"]
    if type(rows) is not list or len(rows) > REA_MAX_PIECES or any(type(row) is not dict or (tuple(row) != ("sha256", "size") if ordered else set(row) != {"sha256", "size"}) for row in rows):
        raise ParseError(f"{REA}: pieces is not a list of what the driver writes for a file")
    pieces = [{"sha256": _rea_hash(row, "sha256"), "size": _rea_whole(row, "size", 1, REA_MAX_PIECE_BYTES + 1)} for row in rows]
    package = _rea_hash(doc, "artifact_sha256")
    if len({row["sha256"] for row in pieces} | {package}) != len(pieces) + 1 or sum(row["size"] for row in pieces) > REA_MAX_PIECE_BYTES:
        raise ParseError(f"{REA}: the files are not each another one than the package and the others, within their cap")
    # Each file that came out is counted once: a twin, an empty one, one before the call's place, one handed back or passed over here, or one behind its end.
    apart = counts["files"] - counts["same"] - counts["empty"]
    end = apart if after is None else after
    if after is not None and after <= counts["begin"]:
        raise ParseError(f"{REA}: next is not behind the place the call began at")
    if apart < 0 or counts["large"] > 1 or not (after is None or after < apart) or max(end - counts["begin"], 0) != len(pieces) + counts["large"]:
        raise ParseError(f"{REA}: the counts of the files do not add up")
    asked = _rea_asked(doc["asked"], REA_UNPACKING, ordered)
    if (refused is not None) != (asked[REA_UNPACKING.index("extract_artifact")]["refused"] > 0):
        raise ParseError(f"{REA}: the reason and the count of what REA refused do not agree")
    return {"action": REA_UNPACK, "listed": None if listed is None else {kind: _rea_whole(listed, kind, 0, REA_COUNT_LIMIT) for kind in REA_ENTRIES}, "refused": refused, **counts, "next": after,
            "pieces": pieces, "asked": asked, "artifact_sha256": package,
            "answer_sha256": _rea_hash(doc, "answer_sha256"), "answer_bytes": _rea_whole(doc, "answer_bytes", 1, REA_MAX_ANSWER + 1)}


def rea_pieces_cut(record: dict[str, Any]) -> bool:
    """Whether one of the two questions that write a package's files has no answer in a checked `record`, by its time or its size: what came out may then be less than there is."""
    return any(row["over"] + row["unasked"] for row in record["asked"] if row["question"] in ("extract_artifact", "extract_uefi_firmware"))


def rea_pieces(data: bytes, record: dict[str, Any]) -> list[bytes]:
    """The files behind the answers of one such output, cut apart by the sizes of its own checked `record`, each held to its hash. ParseError when one is
    another than its hash says, or when the bytes end early or go on."""
    at = data.index(b"\n") + 1 + record["answer_bytes"]
    found = []
    for row in record["pieces"]:
        piece = data[at:at + row["size"]]
        if len(piece) != row["size"] or hashlib.sha256(piece).hexdigest() != row["sha256"]:
            raise ParseError(f"{REA}: a file is not the one the line names")
        found.append(piece)
        at += row["size"]
    if at != len(data):
        raise ParseError(f"{REA}: bytes stand behind the last file")
    return found


def rea_pieces_check(records: list[dict[str, Any]], artifact_sha256: Any, begin: Any) -> None:
    """Refuse an output that is not of the package the gate judged, or that does not begin at the place the call named: its counts are sound for the place
    it names itself, so nothing else would say that files before it were passed over."""
    if type(artifact_sha256) is not str or not REA_SHA256.fullmatch(artifact_sha256):
        raise ParseError(f"{REA}: the call names no artifact")
    if type(records) is not list or len(records) != 1 or type(records[0]) is not dict:
        raise ParseError(f"{REA}: the output does not hold exactly one record")
    if records[0].get("artifact_sha256") != artifact_sha256:
        raise ParseError(f"{REA}: the output is not of the artifact the gate judged")
    if records[0].get("begin") != (0 if begin is None else begin):
        raise ParseError(f"{REA}: the output does not begin where the call asked it to")


# --- Apache Caldera's event logs and their parser -------------------------------------
# The body Caldera 5.3.0 returns for POST /api/v2/operations/{id}/event-logs asked with {"enable_agent_output": false}:
# a JSON array with one entry per link of one operation. The server writes it from what its agents reported and what
# the abilities' authors wrote, so an agent, an operator's own ability or a compromised server steers every byte. The
# parser keeps six values of each link and reads no other key, so no command, output, user or agent paw reaches a
# record. The one name it keeps is the agent's host, folded to lower case and held to a strict shape; a technique id
# off the ATT&CK shape, an ability id that is no UUID and a host name off its shape are kept as None, the host with a
# closed word that says why, so no other words a server chose survive and one oddly named agent hides no other step.
# Anything else it reads off its form refuses the whole body, in words that name a key and never a value. The
# caldera-import import profile names it, and run.py keeps its field, caldera_steps,
# apart from assets, targets and the graph.
CALDERA = "Caldera event logs"
# Every key a Caldera record holds, in the registry's order.
CALDERA_KEYS = ("technique", "ability_id", "host", "host_unread", "status", "started_at", "finished_at", "log_sha256", "basis")
# Why a step's host is None: Caldera no longer holds the agent, or the agent's name is no host name of CALDERA_HOST's shape.
CALDERA_HOST_UNREAD = ("agent_gone", "not_a_host_name")
# The keys every entry must hold: the parser reads each of them.
CALDERA_STEP_KEYS = ("delegated_timestamp", "finished_timestamp", "status", "agent_metadata", "ability_metadata",
                     "attack_metadata")
# Knight's cap for any tool output it reads (MAX_INPUT, the fact parser_input_cap_mb). With agent output left out a
# link takes a few hundred bytes, so a real operation sits far below it; the smallest entry the parser keeps takes 180,
# so a body at the cap gives fewer records than parsers.MAX_RECORDS.
CALDERA_MAX_INPUT = MAX_INPUT
# An ability id as Caldera writes one: its own abilities' ids and a manual command's str(uuid.uuid4()) are UUIDs. An
# operator may name an ability with any words, so an id of any other shape is kept as None.
CALDERA_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# An agent's host as Sandcat reports it, Go's os.Hostname() sent unchanged, after ASCII capitals fold to lower case:
# a DNS name whose labels may hold an underscore as well (web_01), at most 253 characters, each label at most 63.
CALDERA_HOST = re.compile(
    r"(?=.{1,253}\Z)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*")
# A last label a resolver reads as part of an IPv4 address, in decimal or octal digits or as 0x and hexadecimal digits
# (127.1, 2130706433, 0x7f000001, 0x7f.0.0.0x1): a name ending in one is another spelling of an address, so it is no host.
CALDERA_NUMBER = re.compile(r"[0-9]+|0x[0-9a-f]*")
# Only ASCII capitals fold: str.lower would also make a Kelvin sign a k and a dotted capital I two characters.
CALDERA_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _caldera_time(value: Any, where: str, key: str, nullable: bool) -> str | None:
    if value is None and nullable:
        return None
    if type(value) is str and ATOMIC_TIME.fullmatch(value):
        try:
            datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            pass
        else:
            return value
    raise ParseError(f"{where}: {key} is not a UTC time of Caldera's form" + (", or null" if nullable else ""))


def _caldera_host(value: Any, where: str) -> tuple[str | None, str | None]:
    """The host folded to lower case and None: a DNS name of CALDERA_HOST whose last label is no number of CALDERA_NUMBER,
    or an IP address spelled as Python spells it, with no scope id and no other spelling of the same address. Any other
    text is no host, and gives None and not_a_host_name: an agent names itself, and a computer may be
    called what no DNS name can hold. A host that is not text refuses the body."""
    if type(value) is not str:
        raise ParseError(f"{where}: host is not text")
    host = value.translate(CALDERA_LOWER)
    if "%" not in host:
        try:
            if ipaddress.ip_address(host).compressed == host:
                return host, None
        except ValueError:
            if CALDERA_HOST.fullmatch(host) and not CALDERA_NUMBER.fullmatch(host.rsplit(".", 1)[-1]):
                return host, None
    return None, CALDERA_HOST_UNREAD[1]


def _caldera_object(step: dict[str, Any], key: str, where: str) -> dict[str, Any]:
    """The step's object `key`, refused when `key` holds no object."""
    holder = step[key]
    if type(holder) is not dict:
        raise ParseError(f"{where}: {key} is not an object")
    return holder


def _caldera_inner(holder: dict[str, Any], key: str, inner: str, where: str) -> Any:
    """The value under `inner` of the object `key`, refused when the object has no `inner`."""
    if inner not in holder:
        raise ParseError(f"{where}: {key} has no {inner}")
    return holder[inner]


def caldera_import_v1(data: bytes) -> list[dict[str, Any]]:
    """The records of a Caldera operation's event logs, one per link in the body's order, or none for an empty array:
    the technique id (None when Caldera's is null or off the ATT&CK shape, as a manual command's "auto-generated" is),
    the ability id (None unless it is a UUID, folded to lower case), the agent's host (folded to lower case, or None
    when agent_metadata is empty because Caldera no longer holds the agent that ran the link, or when the agent's name is
    not a DNS name or an IP address once ASCII capitals are folded), why the host is None (a word of CALDERA_HOST_UNREAD,
    else None), the status as the whole
    number Caldera reports, the time the link was handed to an agent, the time it finished (None while unfinished),
    the body's SHA-256 and the basis word derived: Caldera reported it, Knight observed none of it.

    The whole body is refused, in words that name a key and never a value, when it is empty, larger than
    CALDERA_MAX_INPUT, starts with a byte order mark, is not UTF-8 JSON, repeats a key in an object or is not an array,
    or when an entry is not an object, lacks a key the parser reads or holds one off its form: a time that is not a
    real UTC time of Caldera's form, a status that is not a whole number in the signed 32-bit range, a technique id that
    is neither text nor null, an ability id that is not text, or a non-empty agent_metadata whose host is missing or is
    not text. Every other key is left unread. The two times are
    kept as Caldera gave them, so no order between them is assumed.
    """
    if len(data) > CALDERA_MAX_INPUT:
        raise ParseError(f"{CALDERA} is larger than {CALDERA_MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{CALDERA} starts with a byte order mark")
    steps = loads(utf8(data, CALDERA), CALDERA, unique_keys=True)
    if type(steps) is not list:
        raise ParseError(f"{CALDERA} is not a JSON array")
    digest = hashlib.sha256(data).hexdigest()
    records = []
    for n, step in enumerate(steps, 1):
        where = f"{CALDERA}: step {n}"
        if type(step) is not dict:
            raise ParseError(f"{where} is not an object")
        for key in CALDERA_STEP_KEYS:
            if key not in step:
                raise ParseError(f"{where} has no {key}")
        agent = _caldera_object(step, "agent_metadata", where)
        host, unread = (_caldera_host(_caldera_inner(agent, "agent_metadata", "host", where), where) if agent
                        else (None, CALDERA_HOST_UNREAD[0]))
        ability_id = _caldera_inner(_caldera_object(step, "ability_metadata", where), "ability_metadata", "ability_id",
                                    where)
        if type(ability_id) is not str:
            raise ParseError(f"{where}: ability_id is not text")
        ability_id = ability_id.translate(CALDERA_LOWER)
        technique = _caldera_inner(_caldera_object(step, "attack_metadata", where), "attack_metadata", "technique_id",
                                   where)
        if technique is not None and type(technique) is not str:
            raise ParseError(f"{where}: technique_id is neither text nor null")
        status = step["status"]
        if type(status) is not int or not ATOMIC_INT_MIN <= status <= ATOMIC_INT_MAX:
            raise ParseError(f"{where}: status is not a whole number in the signed 32-bit range")
        records.append({
            "technique": technique if technique is not None and ATOMIC_TECHNIQUE.fullmatch(technique) else None,
            "ability_id": ability_id if CALDERA_UUID.fullmatch(ability_id) else None,
            "host": host,
            "host_unread": unread,
            "status": status,
            "started_at": _caldera_time(step["delegated_timestamp"], where, "delegated_timestamp", False),
            "finished_at": _caldera_time(step["finished_timestamp"], where, "finished_timestamp", True),
            "log_sha256": digest,
            "basis": {"record": "derived"},
        })
    return records


# --- kubescape's result on one recorded cluster file -------------------------------------
# What Knight's kubescape script prints (kubescape/scan.py): its own summary on one line, then kubescape's result on another. The form of the
# second is the one kubescape's source gives at v4.0.21 (core/pkg/resultshandling/printer/v2) and the two modules it
# pins: opa-utils v0.0.318 for the controls, their words and an object's id, and k8s-interface v0.0.221 for the id's five
# parts. A word or a shape those pages do not name refuses the whole output. The first real results, of v4.0.23 on 2026-12-29, fitted as
# they came (tests/fixtures/kubescape/).
KUBE = "kubescape's output"
KUBE_SUMMARY = "knight-kubescape"
KUBE_HEAD = ("framework", "controls", "objects", "read", "passed_over", "system_uid", "owned")
# The frameworks whose makers name one cloud as the only place they are for. The script widens each to files and says so in its line, and in
# the line of no other.
KUBE_WIDENED = ("cis-aks-t1.2.0", "cis-aks-t1.8.0", "cis-eks-t1.7.0", "cis-eks-t1.8.0", "cis-gke-v1.9.0")
# Every framework the image holds, as its makers name each file (kubescape/scan.py FRAMEWORKS).
KUBE_FRAMEWORKS = ("agentruntimehardening", "allcontrols", "armobest", "cis-aks-t1.2.0", "cis-aks-t1.8.0", "cis-eks-t1.7.0", "cis-eks-t1.8.0",
                   "cis-gke-v1.9.0", "cis-v1.10.0", "cis-v1.12.0", "clusterscan", "devopsbest", "ism", "mitre",
                   "nsa", "security", "soc2", "workloadscan")
# kubescape/scan.py KINDS: the kinds a cluster file may hold, each in its one version.
KUBE_KINDS = {
    "APIService": "apiregistration.k8s.io/v1", "CSIStorageCapacity": "storage.k8s.io/v1", "CiliumClusterwideNetworkPolicy": "cilium.io/v2",
    "CiliumNetworkPolicy": "cilium.io/v2", "ClusterRole": "rbac.authorization.k8s.io/v1", "ClusterRoleBinding": "rbac.authorization.k8s.io/v1",
    "CronJob": "batch/v1", "DaemonSet": "apps/v1", "Deployment": "apps/v1", "EndpointSlice": "discovery.k8s.io/v1", "Endpoints": "v1",
    "Gateway": "networking.istio.io/v1", "HTTPRoute": "gateway.networking.k8s.io/v1", "HorizontalPodAutoscaler": "autoscaling/v2",
    "Ingress": "networking.k8s.io/v1", "Job": "batch/v1", "Lease": "coordination.k8s.io/v1",
    "MutatingWebhookConfiguration": "admissionregistration.k8s.io/v1", "Namespace": "v1", "NetworkPolicy": "networking.k8s.io/v1", "Node": "v1",
    "PersistentVolume": "v1", "PersistentVolumeClaim": "v1", "Pod": "v1", "PodDisruptionBudget": "policy/v1", "PodSecurityPolicy": "policy/v1beta1",
    "PodTemplate": "v1", "ReplicaSet": "apps/v1", "ReplicationController": "v1", "Role": "rbac.authorization.k8s.io/v1",
    "RoleBinding": "rbac.authorization.k8s.io/v1", "Sandbox": "agents.x-k8s.io/v1beta1", "SandboxTemplate": "extensions.agents.x-k8s.io/v1beta1",
    "Service": "v1", "ServiceAccount": "v1", "StatefulSet": "apps/v1", "StorageClass": "storage.k8s.io/v1",
    "TCPRoute": "gateway.networking.k8s.io/v1alpha2", "UDPRoute": "gateway.networking.k8s.io/v1alpha2",
    "ValidatingWebhookConfiguration": "admissionregistration.k8s.io/v1", "VirtualService": "networking.istio.io/v1", "WorkerPool": "ate.dev/v1alpha1",
}
# kubescape/scan.py OWNERS: what Kubernetes' own controllers make from what, in one namespace. No kind stands on both ends of a loop.
KUBE_OWNERS = {"Pod": ("DaemonSet", "Job", "ReplicaSet", "ReplicationController", "StatefulSet"), "ReplicaSet": ("Deployment",), "Job": ("CronJob",)}
KUBE_OBJECTS = 2500  # kubescape/scan.py MAX_OBJECTS
KUBE_CONTROLS = 500  # the most controls one result may name; a framework holds a few dozen
KUBE_NAMED = 50  # the most objects a record names; `counted` and `which` take every one
KUBE_STATES = ("failed", "passed", "skipped")
# Why kubescape did not judge a control or an object (opa-utils reporthandling/apis/statuses.go), "" where it says nothing. Its one other
# word, KUBE_MUTED, is an exception's: Knight hands it an empty list of those (kubescape/rules/exceptions.json).
KUBE_WHY = ("irrelevant", "configuration", "integration", "requires review", "manual review", "notEvaluated", "incompleteCoverage")
KUBE_MUTED = "w/exceptions"
# Knight's own words for a control nobody judged: one kubescape left out of its result, which it does without a word when a control is made for
# a live cluster alone; one that wants a kind of object no recorded file holds; and one that wants an image's registry, which a container
# with no network never reaches. "configuration" is kubescape's word for one that wants a list somebody fills in.
KUBE_LEFT_OUT, KUBE_NOT_RECORDED, KUBE_NETWORK, KUBE_EMPTY = "left out", "not recorded", "needs a network", "configuration"
# Controls whose pass says nothing, and why: each finds no fault where the list it looks things up in is empty, as the release ships it, or
# where the image scans, the config maps, the secrets, the API server's own settings or the cloud's name it asks about are not in the file. The rule of
# C-0315 runs only in a mode the release ships switched off. A failure stands. Worked out
# again from the release's files by tests/test_kubescape_folder.py.
KUBE_PASS_SAYS_NOTHING = {
    **dict.fromkeys(("C-0001", "C-0303", "C-0313", "C-0315", "C-0317"), KUBE_EMPTY),
    **dict.fromkeys(("C-0012", "C-0020", "C-0079", "C-0083", "C-0084", "C-0085", "C-0089", "C-0141", "C-0211", "C-0212", "C-0255", "C-0258", "C-0274"), KUBE_NOT_RECORDED),
}
# Controls that answer the same whatever the file holds, so neither word is a verdict: an image's signature, and an image held to a list of
# allowed registries that is empty, which every image fails.
KUBE_SAYS_NOTHING = {**dict.fromkeys(("C-0078", "C-0304"), KUBE_EMPTY), **dict.fromkeys(("C-0236", "C-0237"), KUBE_NETWORK)}
# The kinds a control looks up beside one another, so a file that holds none of one may change its answer: a workload whose roles nobody recorded
# passes the control on its rights. Pod stands for any kind that runs pods. By the kinds the release's rules ask for, which
# tests/test_kubescape_folder.py works out again.
_KUBE_RIGHTS = ("ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding")
_KUBE_POLICIES = ("CiliumClusterwideNetworkPolicy", "CiliumNetworkPolicy", "NetworkPolicy")
KUBE_BESIDE: dict[str, tuple[str, ...]] = {
    **dict.fromkeys(("C-0002", "C-0007", "C-0014", "C-0015", "C-0031", "C-0035", "C-0037", "C-0053", "C-0063", "C-0065", "C-0186", "C-0187", "C-0188", "C-0191", "C-0265",
                     "C-0278", "C-0279", "C-0280", "C-0281", "C-0282"), _KUBE_RIGHTS),
    **dict.fromkeys(("C-0267", "C-0272"), ("ClusterRole", "ClusterRoleBinding", "Pod", "Role", "RoleBinding", "ServiceAccount")),
    "C-0185": ("ClusterRole", "ClusterRoleBinding", "Role"),
    "C-0261": ("ClusterRoleBinding", "Pod", "RoleBinding", "ServiceAccount"),
    **dict.fromkeys(("C-0225", "C-0239", "C-0262"), ("ClusterRoleBinding", "RoleBinding")),
    **dict.fromkeys(("C-0034", "C-0190", "C-0307"), ("Pod", "ServiceAccount")),
    "C-0189": ("Namespace", "ServiceAccount"),
    **dict.fromkeys(("C-0049", "C-0054", "C-0206"), (*_KUBE_POLICIES[:2], "Namespace", _KUBE_POLICIES[2])),
    **dict.fromkeys(("C-0030", "C-0260"), (*_KUBE_POLICIES, "Pod")),
    "C-0299": ("NetworkPolicy", "Pod"),
    "C-0192": ("MutatingWebhookConfiguration", "Namespace", "ValidatingWebhookConfiguration"),
    **dict.fromkeys(("C-0021", "C-0042", "C-0083", "C-0084", "C-0274", "C-0293"), ("Pod", "Service")),
    "C-0089": ("APIService", "Service"),
    **dict.fromkeys(("C-0245", "C-0298"), ("Ingress", "Service")),
    "C-0256": ("Ingress", "Pod", "Service"),
    "C-0266": ("HTTPRoute", "Pod", "Service", "TCPRoute", "UDPRoute", "VirtualService"),
    "C-0302": ("HTTPRoute", "Service", "TCPRoute", "UDPRoute"),
    "C-0300": ("HorizontalPodAutoscaler", "Pod"),
    "C-0058": ("Node", "Pod"),
    "C-0264": ("PersistentVolume", "StorageClass"),
    **dict.fromkeys(("C-0016", "C-0211"), ("Pod", "PodSecurityPolicy")),
    **dict.fromkeys(("C-0297", "C-0309", "C-0311"), ("Sandbox", "SandboxTemplate")),
    **dict.fromkeys(("C-0312", "C-0313"), ("Sandbox", "SandboxTemplate", "WorkerPool")),
}
KUBE_RUNS_PODS = frozenset({"CronJob", "DaemonSet", "Deployment", "Job", "Pod", "PodTemplate", "ReplicaSet", "ReplicationController", "StatefulSet"})
# Every cluster has some of each of these, since Kubernetes makes them itself, so a file without one was not recorded whole. Without the first
# four a control finds a fault that is none, such as a service account that does not exist, so neither of its words counts. Without the
# others it finds too little: its pass says nothing, and a failure in the roles the file does hold stands.
KUBE_NEITHER = frozenset({"Namespace", "Pod", "Service", "ServiceAccount"})
KUBE_ALWAYS = KUBE_NEITHER | frozenset(_KUBE_RIGHTS)
KUBE_MISSED = KUBE + ", line 2 says that kubescape missed something, so a control may have judged nothing"
KUBE_UID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
KUBE_MUTE = KUBE + ": {} was muted by an exception, and Knight gives kubescape none"
# kubescape's words for a control's severity (opa-utils reporthandling/apis/severity.go); the last two are none.
KUBE_SEVERITY = {"Critical": "critical", "High": "high", "Medium": "medium", "Low": "low", "Negligible": None, "Unknown": None}
KUBE_CONTROL = re.compile(r"C-[0-9]{4}")
# An object's id: k8s-interface's group/version/namespace/kind/name, a core object's group empty and an object's of the whole cluster its namespace;
# and as opa-utils writes it for an object read from a file, behind a hash of the file's path.
KUBE_REF = re.compile(r"([^/]*)/([^/]+)/([^/]*)/([^/]+)/([^/]+)")
KUBE_ID = re.compile(r"path=[^/]{1,64}/api=(.+)", re.DOTALL)
KUBE_FORM = re.compile(r"path=[^/]{1,64}/api=")  # stands somewhere in a joined id too
# What Knight keeps of a name: Kubernetes' own letters, and the colon a role's name may hold.
KUBE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,252}")


def _kube_ref(text: Any) -> str | None:
    """`text` when it is the id of one object of a kind and version KUBE_KINDS lists, under names Knight keeps; else None."""
    found = KUBE_REF.fullmatch(text) if type(text) is str else None
    if found is None:
        return None
    group, version, namespace, kind, name = found.groups()
    known = KUBE_KINDS.get(kind) == (f"{group}/{version}" if group else version)
    return found.group(0) if known and KUBE_NAME.fullmatch(name) and (not namespace or KUBE_NAME.fullmatch(namespace)) else None


def _kube_made(one: str, owner: Any) -> bool:
    """Whether the object `one` may be made from `owner`, by their ids: a pair of KUBE_OWNERS in one namespace."""
    made, maker = KUBE_REF.fullmatch(one), KUBE_REF.fullmatch(owner) if type(owner) is str else None
    return made is not None and maker is not None and maker.group(4) in KUBE_OWNERS.get(made.group(4), ()) and made.group(3) == maker.group(3) != ""


class KubeHead(NamedTuple):
    """The script's own line: the framework and its controls, how many objects of each kind were read, how many of them the framework asks nothing
    about, the uid of the file's kube-system namespace, and each object's owner of those in the file."""

    framework: str
    controls: list[str]
    objects: dict[str, int]
    passed_over: int
    system_uid: str
    owned: dict[str, str]


def _kube_head(line: str) -> KubeHead:
    """The script's own line, held to its form."""
    doc = loads(line, f"{KUBE}, line 1", unique_keys=True)
    said = doc.get(KUBE_SUMMARY) if type(doc) is dict and len(doc) == 1 else None
    if type(said) is not dict or tuple(said) != (*KUBE_HEAD, *(("widened",) if said.get("framework") in KUBE_WIDENED else ())) or said.get("widened", True) is not True:
        raise ParseError(f"{KUBE}, line 1 is not the script's own summary")
    objects, owned = said["objects"], said["owned"]
    if said["framework"] not in KUBE_FRAMEWORKS:
        raise ParseError(f"{KUBE}, line 1: framework is none the script takes")
    listed = said["controls"]
    if type(listed) is not list or not 0 < len(listed) <= KUBE_CONTROLS or not all(type(cid) is str and KUBE_CONTROL.fullmatch(cid) for cid in listed) or listed != sorted(set(listed)):
        raise ParseError(f"{KUBE}, line 1: controls is not the ids of 1 to {KUBE_CONTROLS} controls, each once and in order")
    if type(objects) is not dict or not all(kind in KUBE_KINDS and _whole_number(n) and n > 0 for kind, n in objects.items()):
        raise ParseError(f"{KUBE}, line 1: objects is not a count for each kind the script takes")
    read = sum(objects.values())
    if not _whole_number(said["read"]) or said["read"] != read or not 0 < read <= KUBE_OBJECTS:
        raise ParseError(f"{KUBE}, line 1: read is not the number of the objects, from 1 to {KUBE_OBJECTS}")
    if not _whole_number(said["passed_over"]) or not 0 <= said["passed_over"] <= read:
        raise ParseError(f"{KUBE}, line 1: passed_over is not a number of the objects read")
    if type(said["system_uid"]) is not str or not KUBE_UID.fullmatch(said["system_uid"]):
        raise ParseError(f"{KUBE}, line 1: system_uid is no uid of a namespace")
    if type(owned) is not dict or len(owned) > read or not all(_kube_made(one, owner) for one, owner in owned.items()):
        raise ParseError(f"{KUBE}, line 1: owned names an object and one no controller makes it from")
    return KubeHead(said["framework"], listed, objects, said["passed_over"], said["system_uid"], owned)


def _kube_chain(ref: str, owned: Mapping[str, str]) -> list[str]:
    """`ref`, its owner, its owner's owner and so on, as far as the file holds them under names Knight keeps. It ends, since KUBE_OWNERS has
    no loop."""
    chain = [ref]
    while (owner := _kube_ref(owned.get(chain[-1]))) is not None:
        chain.append(owner)
    return chain


def _kube_status(said: Any, where: str, word: Any = None) -> tuple[str, str | None]:
    """A status of kubescape's, {"status", "subStatus"}, as its word and why nothing was judged; `word` is the one a control states beside it."""
    status = said.get("status", word) if type(said) is dict else None
    why = said.get("subStatus", "") if type(said) is dict else None
    if why == KUBE_MUTED:
        raise ParseError(KUBE_MUTE.format(where))
    if status not in KUBE_STATES or word is not None and status != word or type(why) is not str or why not in ("", *KUBE_WHY):
        raise ParseError(f"{KUBE}: {where} has a status that is none of kubescape's words")
    return status, why or None


def kube_not_held(cid: str, objects: Collection[str]) -> list[str]:
    """The kinds the control `cid` looks up (KUBE_BESIDE) of which a file holds none, by the kinds it does hold."""
    return [kind for kind in KUBE_BESIDE.get(cid, ()) if not (KUBE_RUNS_PODS & set(objects) if kind == "Pod" else kind in objects)]


def _kube_verdict(one: Mapping[str, Any]) -> tuple[str, str, str | None]:
    """One control on one object: kubescape's word, what Knight makes of it, and why it was not judged. A passed object is judged only when it has
    rules and each says passed with no word beside it: opa-utils v0.0.318 (rulesStatus) makes "passed" of no rule at all and of
    a rule with no status. A failed rule under a skipped object is one a person has to review, and stays kubescape's own
    "skipped"; under a passed one it is an exception's work, or no form Knight knows."""
    status, why = _kube_status(one.get("status"), "an object")
    rules = one.get("rules", [])
    if type(rules) is not list or not all(type(rule) is dict for rule in rules):
        raise ParseError(f"{KUBE}: an object's rules are no list of them")
    clean = bool(rules)
    words: set[str] = set()
    for rule in rules:
        if rule.get("exception"):
            raise ParseError(KUBE_MUTE.format("a rule"))
        unsaid = rule.get("status") == ""
        said, word = _kube_status({**rule, "status": "skipped"} if unsaid else rule, "a rule")
        if status == "passed" and said == "failed":
            raise ParseError(f"{KUBE}: an object passed over a rule that failed")
        clean = clean and said == "passed" and word is None
        words |= set() if word is None else {word}
    if status != "passed" or (clean and why is None):
        return status, status, why
    return status, "skipped", why or min(words, default=None)


class KubeControl(NamedTuple):
    """One control of the result's summary: kubescape's own word, why it judged nothing, the severity, and its own count of the objects by word."""

    said: str
    why: str | None
    severity: str | None
    own: dict[str, int]


def _kube_controls(doc: Any) -> dict[str, KubeControl]:
    """The controls of the result's summary, by id."""
    details = doc.get("summaryDetails") if type(doc) is dict else None
    controls = details.get("controls") if type(details) is dict else None
    if type(controls) is not dict or not controls:
        raise ParseError(f"{KUBE}, line 2 names no control, so it judged nothing")
    if len(controls) > KUBE_CONTROLS:
        raise ParseError(f"{KUBE}, line 2 names more than {KUBE_CONTROLS} controls")
    held = {}
    for cid, control in controls.items():
        if not KUBE_CONTROL.fullmatch(cid) or type(control) is not dict or control.get("controlID") != cid:
            raise ParseError(f"{KUBE}, line 2: a control is not named by its own id")
        severity, counters = control.get("severity"), control.get("ResourceCounters")
        if type(severity) is not str or severity not in KUBE_SEVERITY or type(control.get("status")) is not str:
            raise ParseError(f"{KUBE}, line 2: a control has no status or a severity that is none of kubescape's words")
        own = {word: counters.get(f"{word}Resources") for word in KUBE_STATES} if type(counters) is dict else {}
        if not own or not all(_whole_number(n) for n in own.values()):
            raise ParseError(f"{KUBE}, line 2: a control has no count of its objects")
        beside = control.get("subStatusCounters")
        if counters.get("excludedResources", 0) != 0 or type(beside) is dict and any(n != 0 for n in beside.values()):
            raise ParseError(KUBE_MUTE.format("an object a control counts"))
        held[cid] = KubeControl(*_kube_status(control.get("statusInfo", {}), "a control", control["status"]), KUBE_SEVERITY[severity], own)
    return held


class KubeTally:
    """What the objects of the result say of one control; `cid` is its id, by which its word may say nothing (KUBE_SAYS_NOTHING, KUBE_PASS_SAYS_NOTHING),
    and `lacks` the kinds it looks up of which the file holds none (kube_not_held)."""

    def __init__(self, cid: str = "", lacks: Collection[str] = ()) -> None:
        self.mute = KUBE_SAYS_NOTHING.get(cid) or (KUBE_NOT_RECORDED if KUBE_NEITHER & set(lacks) else None)
        self.blind = KUBE_PASS_SAYS_NOTHING.get(cid) or (KUBE_NOT_RECORDED if KUBE_ALWAYS & set(lacks) else None)
        self.told = dict.fromkeys(KUBE_STATES, 0)  # by kubescape's status alone, as its own counts are made
        self.count = dict.fromkeys(KUBE_STATES, 0)  # by what Knight makes of it (_kube_verdict)
        self.why: set[str] = set()
        self.failed: list[str] = []
        self.other = 0

    def add(self, status: str, made: str, why: str | None, ref: str | None) -> bool:
        """Takes one object's verdict on the control (_kube_verdict); whether the object was judged by it."""
        self.told[status] += 1
        if self.mute is not None or self.blind is not None and made == "passed":
            made = "skipped"
        self.count[made] += 1
        if made != "failed":
            self.why |= set() if why is None else {why}
        elif ref is None:
            self.other += 1
        else:
            self.failed.append(ref)
        return made != "skipped"

    def record(self, control: KubeControl, owned: Mapping[str, str]) -> dict[str, Any]:
        """The part of the control's record that the objects give. It is passed on one ground alone: kubescape says so with no word beside it, at
        least one object passed, none was left unjudged, and kubescape's own counts are its objects'."""
        matched = self.told == control.own
        if self.mute is None and (control.said == "failed" or self.count["failed"] or control.own["failed"]):
            state = "failed"
        elif control.said == "passed" and control.why is None and self.count["passed"] and not self.count["skipped"] and matched:
            state = "passed"
        else:
            state = "skipped"
        bad = set(self.failed)
        tops: set[str] = set()
        names: Counter[str] = Counter()
        for ref in self.failed:
            chain = _kube_chain(ref, owned)
            tops.add(chain[-1])
            names[next(one for one in reversed(chain) if one in bad)] += 1
        return {"state": state, "why": (self.mute or self.blind or control.why or min(self.why, default=None)) if state == "skipped" else None, **self.count, "matched": matched,
                "counted": len(tops) + self.other, "other": self.other, "objects": _kube_named(names),
                "which": hashlib.sha256("\n".join(sorted(tops)).encode()).hexdigest() if tops else None}


def _kube_named(names: Mapping[str, int]) -> list[dict[str, Any]]:
    """At most KUBE_NAMED of the objects, one of each kind and then the next of each, so no kind pushes every other off the list."""
    kinds: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for ref in sorted(names):
        _group, _version, namespace, kind, name = ref.split("/")
        kinds.setdefault(kind, []).append((ref, {"namespace": namespace or None, "kind": kind, "name": name, "failed": names[ref]}))
    turns = sorted((turn, kind, held) for kind, refs in kinds.items() for turn, (_ref, held) in enumerate(refs))
    return [held for _turn, _kind, held in turns[:KUBE_NAMED]]


def _kube_objects(results: Any, counted: Mapping[str, int]) -> list[tuple[str | None, list[Any]]]:
    """Each object of the result, by its id when Knight keeps it, and the controls tried on it. More of a kind than the script counted in the file
    is refused, and so is a result none of whose ids has the form Knight reads."""
    if type(results) is not list:
        raise ParseError(f"{KUBE}, line 2: results is not a list")
    objects: list[tuple[str | None, list[Any]]] = []
    ids: set[str] = set()
    kinds: Counter[str] = Counter()
    for result in results:
        whole, judged = (result.get("resourceID"), result.get("controls", [])) if type(result) is dict else (None, None)
        if type(whole) is not str or type(judged) is not list or whole in ids:
            raise ParseError(f"{KUBE}, line 2: a result names no object, or one that another result names")
        ids.add(whole)
        found = KUBE_ID.fullmatch(whole)
        ref = _kube_ref(found.group(1)) if found else None
        if ref is not None:
            kinds[ref.split("/")[3]] += 1
        objects.append((ref, judged))
    if ids and not any(KUBE_FORM.search(whole) for whole in ids):
        raise ParseError(f"{KUBE}, line 2: no object has an id of the form Knight reads")
    if any(n > counted.get(kind, 0) for kind, n in kinds.items()):
        raise ParseError(f"{KUBE}, line 2 names more objects of a kind than the script read")
    return objects


def _kube_missed(doc: Any, controls: Collection[str]) -> set[str]:
    """The controls whose rule did not run, by what kubescape says of its own scan (scanCoverage). It ends well when it could not read one of its
    settings, and says so there alone, so a result that says it missed anything else is refused. kubescape v4.0.23 writes the field only when there
    is a gap to name (core/pkg/resultshandling/printer/v2/utils.go), so none at all is a scan that missed nothing."""
    said = doc.get("scanCoverage", {}) if type(doc) is dict else None
    if type(said) is not dict or any(said.get(gap) for gap in ("policyDegradations", "failedGVRPulls", "partialGVRPulls", "silentFailedGVRCount")):
        raise ParseError(KUBE_MISSED)
    left = said.get("notEvaluatedControls", [])
    if type(left) is not list or not all(type(one) is dict and type(one.get("controlID")) is str and one["controlID"] in controls for one in left):
        raise ParseError(KUBE_MISSED)
    return {one["controlID"] for one in left}


def kubescape_json_v1(data: bytes) -> list[dict[str, Any]]:
    """One record for each control of the framework in one kubescape scan of a recorded cluster file, in the order of their ids: the framework, the state, why
    nothing was judged where kubescape or Knight's own tables say so, the severity, how many objects failed, passed or were not judged (`skipped`), whether
    kubescape's own three counts are its objects' (`matched`), how many objects the file held (`read`), how many of
    them the framework asks nothing about (`passed_over`) and any control judged (`judged`), the kinds the control looks up of which the file holds none (`not_held`), and the uid of the file's kube-system namespace. Of the failed ones: how many there are once a Deployment, its ReplicaSets and their Pods count as one
    (`counted`) and a hash of those (`which`, None when there is none), so a new Pod's name makes no new finding; how many
    Knight cannot name (`other`); and of the others at most KUBE_NAMED, each the highest of its chain that failed itself, with
    how many failed objects it stands for.

    A control is passed only when kubescape judged it so on an object (KubeTally.record). kubescape v4.0.21 says "passed" of a control that
    found nothing to look at, with the word "irrelevant" beside it: that one is skipped here, and an object that failed is never behind a
    control that passed. A control kubescape left out of its result has a record that says so. One whose answer says nothing of the file is skipped
    too (KUBE_PASS_SAYS_NOTHING, KUBE_SAYS_NOTHING), and one that lacks a kind every cluster has (KUBE_NEITHER, KUBE_ALWAYS). An id that is not one object of a kind the script takes, such as a subject of the cluster's roles, whose id is
    several joined, or one under a name of other letters, is counted and not kept.
    Nothing else of the result is kept: not a control's title, a rule, a path, or the value kubescape quotes from an
    object's settings (`evidence`), which can be a password. Whatever is off the form refuses the whole output, in words
    that quote nothing of it."""
    if len(data) > MAX_INPUT:
        raise ParseError(f"{KUBE} is larger than {MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{KUBE} starts with a byte order mark")
    lines = utf8(data, KUBE).split("\n")
    if len(lines) != 3 or lines[2]:
        raise ParseError(f"{KUBE} is not two lines, each with its line feed")
    head = _kube_head(lines[0])
    doc = loads(lines[1], f"{KUBE}, line 2", unique_keys=True)
    controls = _kube_controls(doc)
    if not set(controls) <= set(head.controls):
        raise ParseError(f"{KUBE}, line 2 names a control the framework does not hold")
    unrun = _kube_missed(doc, controls)
    tally = {cid: KubeTally(cid, kube_not_held(cid, head.objects)) for cid in controls}
    judged = 0
    for ref, tried in _kube_objects(doc.get("results", []), head.objects):
        seen: set[str] = set()
        verdict = False
        for one in tried:
            cid = one.get("controlID") if type(one) is dict else None
            if type(cid) is not str or cid not in controls or cid in seen:
                raise ParseError(f"{KUBE}, line 2: an object has a control the summary does not name, or one twice")
            seen.add(cid)
            verdict |= tally[cid].add(*_kube_verdict(one), ref)
        judged += ref is not None and verdict
    left_out = KubeControl("skipped", KUBE_LEFT_OUT, None, dict.fromkeys(KUBE_STATES, 0))
    records = []
    for cid in head.controls:
        control = controls.get(cid, left_out)
        said = (tally[cid] if cid in tally else KubeTally()).record(control, head.owned)
        if cid in unrun and said["state"] == "passed":
            said |= {"state": "skipped", "why": "notEvaluated"}
        records.append({"control_id": cid, "framework": head.framework, "severity": control.severity, **said, "read": sum(head.objects.values()), "judged": judged,
                        "passed_over": head.passed_over, "not_held": kube_not_held(cid, head.objects), "system_uid": head.system_uid, "basis": {"record": "observed"}})
    return records


KUBE_LANE = "cluster-audit"  # kubescape's one lane in the catalog, and nothing but recorded cluster files is read there
KUBE_NOTHING = "inconclusive: kubescape judged no object of the cluster file by any control, so nothing was tested and no list is kept"
KUBE_PARTLY = "not whole: kubescape judged nothing for {n} of its {of} controls, so they are not shown clean"


def kube_check(records: list[dict[str, Any]], lane: Any, framework: Any, system_uid: Any) -> None:
    """Refuse a kubescape call's records unless the call is of the cluster-audit lane and each is of the framework it named and of the cluster whose
    uid the signed scope's row for the file states, as the
    parser's in fixed words. The script runs in an image, so its word for the framework is held again here."""
    if lane != KUBE_LANE:
        raise ParseError(f"{KUBE}: the call is not one of the {KUBE_LANE} lane")
    if any(record["framework"] != framework for record in records):
        raise ParseError(f"{KUBE}: the result is of another framework than the one this call names")
    if type(system_uid) is not str or any(record["system_uid"] != system_uid for record in records):
        raise ParseError(f"{KUBE}: the file is of another cluster than the one the signed scope names for it, by the uid of its kube-system namespace")


# --- Knight's reader of a GitHub organization's settings ---------------
# The reader sends two requests with a read-only token, GET /orgs/{subject} and GET /orgs/{subject}/actions/permissions/workflow, and
# prints one line: the host whose certificate it checked, and of each reply the keys named here, each as GitHub sent it. A
# key GitHub did not send is not on the line. Anything but two whole replies of status 200 ends the call before this parser
# is asked, so a 408, a 429, a 5xx or a cut reply reaches no record.
GITHUB_ORG = "github-org output"
GITHUB_ORG_FORM = "knight-github-org"
GITHUB_ORG_LINE = (GITHUB_ORG_FORM, "host", "organization", "workflow")
GITHUB_ORG_MAX = 16 * 1024
CLOUD_PROVIDER = "github"
# The one name the provider's certificate is checked against. The judge of the lane stands on it (verify/cloud.py).
CLOUD_HOST = "api.github.com"
# The name of an account GitHub writes: letters, digits and single hyphens, at most 39; an older one may hold an underscore.
GITHUB_LOGIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}")
_SWITCH = (True, False)
# Every key of the two replies this parser reads beside the login, with the values GitHub's own pages give it: "Get an
# organization" and "Get default workflow permissions for an organization", read on 2026-12-25. null reads as no key at all.
GITHUB_ORG_KEYS: dict[str, dict[str, tuple[Any, ...]]] = {
    "organization": {
        "two_factor_requirement_enabled": _SWITCH,
        "default_repository_permission": ("read", "write", "admin", "none"),
        "members_can_create_repositories": _SWITCH,
        "members_can_create_public_repositories": _SWITCH,
        "members_can_create_private_repositories": _SWITCH,
        "members_can_create_internal_repositories": _SWITCH,
        "members_can_delete_repositories": _SWITCH,
        "is_verified": _SWITCH,
    },
    "workflow": {
        "default_workflow_permissions": ("read", "write"),
        "can_approve_pull_request_reviews": _SWITCH,
    },
}
CLOUD_STATES = ("failed", "passed", "unsaid")
CLOUD_KEYS = ("setting", "state", "severity", "owner", "host", "basis")
_ORG_PAGE = "GitHub's REST reference, Get an organization"
_WORKFLOW_PAGE = "GitHub's REST reference, Get default workflow permissions for an organization"


class CloudSetting(NamedTuple):
    """One setting of an organization Knight judges: how bad it can be, the greatest word first, what each of those means, in one
    sentence the report prints, and its source: the page that says what the key holds, and the key. The severity words are the ones Prowler
    5.55.0 gives its check of the same setting, read as text; no Prowler runs. A word a read once gave stays among the severities for good,
    since an older record may hold it, and `retired` names it when no new read gives it."""

    severities: tuple[str, ...]
    bad: tuple[str, ...]  # one sentence for each severity, in the same order
    source: str
    retired: tuple[str, ...] = ()

    def today(self) -> tuple[str, ...]:
        """The severities a new read may give."""
        return tuple(word for word in self.severities if word not in self.retired)


CLOUD_SETTINGS: dict[str, CloudSetting] = {
    "two_factor_required": CloudSetting(
        ("critical",), ("Members need no second factor to sign in, so a stolen password is enough to act as one of them",), f"{_ORG_PAGE}: two_factor_requirement_enabled"),
    "default_repository_permission": CloudSetting(
        ("high",), ("Every member may write to every repository, whatever team they are in",), f"{_ORG_PAGE}: default_repository_permission"),
    # high when members may make public repositories, low when only private or internal ones.
    "repository_creation": CloudSetting(
        ("high", "low"), ("Members who are no owners may create public repositories", "Members who are no owners may create private or internal repositories"),
        f"{_ORG_PAGE}: members_can_create_public_repositories, "
        "members_can_create_private_repositories, members_can_create_internal_repositories, members_can_create_repositories"),
    "repository_deletion": CloudSetting(
        ("high",), ("Members who administer a repository may delete it or give it away",), f"{_ORG_PAGE}: members_can_delete_repositories"),
    "verified_domain": CloudSetting(
        ("medium",), ("The organization has verified no domain, so a copy of it looks as real",), f"{_ORG_PAGE}: is_verified"),
    "workflow_token_permission": CloudSetting(
        ("high",), ("A workflow's own token may write to its repository unless the workflow says otherwise",), f"{_WORKFLOW_PAGE}: default_workflow_permissions"),
    "workflow_may_approve": CloudSetting(
        ("medium",), ("A workflow may approve a pull request, so a review can pass with no person",), f"{_WORKFLOW_PAGE}: can_approve_pull_request_reviews"),
}
# Every list of settings a read has ever asked for, each in its order, today's last. One setting more, one
# less or another order is one list more here. A list that stands is never edited and never taken out: a run record does not
# name its list, and one that nobody knows any more stops every command of its engagement. A setting no list asks for any more
# keeps its row in CLOUD_SETTINGS, so a finding made of it is still listed and says so (cloud_retired). The same holds for CLOUD_REPO_LISTS.
CLOUD_LISTS: tuple[tuple[str, ...], ...] = (
    ("two_factor_required", "default_repository_permission", "repository_creation", "repository_deletion", "verified_domain", "workflow_token_permission",
     "workflow_may_approve"),
)


def cloud_scope(count: int) -> str:
    """What the lane reads of the account itself, in the words every page says it in: `count` settings, since an older read asked for
    as many as its own list held."""
    return f"{count} settings of the organization, no repository was read"


CLOUD_SCOPE = cloud_scope(len(CLOUD_LISTS[-1]))
CLOUD_NOTHING = (f"inconclusive: the provider said nothing of any of the {len(CLOUD_LISTS[-1])} settings, which it leaves out for a token that may not see them, so "
                 "nothing is said of the account")
CLOUD_PARTLY = "not whole: the provider did not say {n} of the {of} settings it was asked, so they are not shown clean; {scope}"


def cloud_name_sha256(name: str) -> str:
    """The SHA-256 a cloud record keeps in place of an account's name: GitHub reads a name in any case."""
    return hashlib.sha256(name.lower().encode("utf-8")).hexdigest()


def _repository_creation(org: Mapping[str, Any]) -> tuple[str, str | None]:
    """Who may create a repository. GitHub says it once for all kinds and once for each; the kind internal exists for an
    enterprise alone. When a needed key is missing, or the one word and the three contradict each other, it is not said."""
    every, public, private = (org.get(f"members_can_create_{kind}repositories") for kind in ("", "public_", "private_"))
    internal = org.get("members_can_create_internal_repositories")
    if None in (every, public, private) or every is not any((public, private, internal)):
        return "unsaid", None
    return ("failed", "high" if public else "low") if every else ("passed", None)


def cloud_states(org: Mapping[str, Any], workflow: Mapping[str, Any]) -> dict[str, tuple[str, str | None]]:
    """What the two replies say of each setting today's list asks for: a state, and a severity when it failed. A key that
    is missing or null is `unsaid`: GitHub leaves out what a token may not see, so it is never good and never bad."""

    def of(setting: str, value: Any, bad: tuple[Any, ...]) -> tuple[str, str | None]:
        if value is None:
            return "unsaid", None
        return ("failed", CLOUD_SETTINGS[setting].today()[0]) if value in bad else ("passed", None)

    return {
        "two_factor_required": of("two_factor_required", org.get("two_factor_requirement_enabled"), (False,)),
        "default_repository_permission": of("default_repository_permission", org.get("default_repository_permission"), ("write", "admin")),
        "repository_creation": _repository_creation(org),
        "repository_deletion": of("repository_deletion", org.get("members_can_delete_repositories"), (True,)),
        "verified_domain": of("verified_domain", org.get("is_verified"), (False,)),
        "workflow_token_permission": of("workflow_token_permission", workflow.get("default_workflow_permissions"), ("write",)),
        "workflow_may_approve": of("workflow_may_approve", workflow.get("can_approve_pull_request_reviews"), (True,)),
    }


def github_org_v1(data: bytes) -> list[dict[str, Any]]:
    """The records of one read of a GitHub organization, one for each setting of today's list (CLOUD_LISTS) in its order: the setting, whether it
    failed, passed or was not said, a severity when it failed, the SHA-256 of the account's name, the host whose certificate was
    checked, and the basis observed: Knight's own reader read GitHub's reply.

    No name and no value is kept. The whole output is refused, in words that name a key and never a value, when it is larger than
    GITHUB_ORG_MAX, is not UTF-8, is not one line of JSON with its line feed, repeats a key, or is off the reader's form: other
    keys or another order, another host, no login, a key the reader never copies, or a value GitHub's pages do not give the key.
    So an output cut short, or a word nobody has read yet, never reads as a clean account."""
    if len(data) > GITHUB_ORG_MAX:
        raise ParseError(f"{GITHUB_ORG} is larger than {GITHUB_ORG_MAX} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{GITHUB_ORG} starts with a byte order mark")
    text = utf8(data, GITHUB_ORG)
    if not text.endswith("\n") or "\n" in text[:-1]:
        raise ParseError(f"{GITHUB_ORG} is not one line with its line feed")
    doc = loads(text, GITHUB_ORG, unique_keys=True)
    if type(doc) is not dict or tuple(doc) != GITHUB_ORG_LINE or type(doc[GITHUB_ORG_FORM]) is not int or doc[GITHUB_ORG_FORM] != 1:
        raise ParseError(f"{GITHUB_ORG} is not the reader's one line in its form 1")
    if type(doc["host"]) is not str or doc["host"] != CLOUD_HOST:
        raise ParseError(f"{GITHUB_ORG}: host is not {CLOUD_HOST}, the one name the provider's certificate is checked against")
    for part, keys in GITHUB_ORG_KEYS.items():
        reply = doc[part]
        if type(reply) is not dict or not set(reply) <= {*keys, *(("login",) if part == "organization" else ())}:
            raise ParseError(f"{GITHUB_ORG}: {part} is not an object of the keys the reader copies")
        for key, known in keys.items():
            value = reply.get(key)
            if value is not None and not any(type(value) is type(word) and value == word for word in known):
                raise ParseError(f"{GITHUB_ORG}: {part}.{key} is not a value GitHub's pages give it")
    login = doc["organization"].get("login")
    if type(login) is not str or not GITHUB_LOGIN.fullmatch(login):
        raise ParseError(f"{GITHUB_ORG}: organization.login is not an account's name")
    owner, states = cloud_name_sha256(login), cloud_states(doc["organization"], doc["workflow"])
    return [{"setting": setting, "state": states[setting][0], "severity": states[setting][1], "owner": owner, "host": CLOUD_HOST, "basis": {"record": "observed"}}
            for setting in CLOUD_LISTS[-1]]


def cloud_check(records: list[dict[str, Any]], subject: Any) -> None:
    """Refuse a cloud call's records unless they speak for the one account the call names, as the parser's in fixed words. The reader
    holds the reply to the subject too; it runs in an image, so its word is held again here."""
    if type(subject) is not str or not subject:
        raise ParseError(f"{GITHUB_ORG}: the call names no cloud subject")
    if any(record["owner"] != cloud_name_sha256(subject) for record in records):
        raise ParseError(f"{GITHUB_ORG}: the reply speaks for another account than the one this call names")


def _cloud_listed(records: Any, lists: tuple[tuple[str, ...], ...], older: bool) -> bool:
    """Whether `records` are rows of the settings of today's list, the last of `lists`, whole and in its order; for a record that was sealed
    before (`older`), of any one of the lists a read ever asked for."""
    if not isinstance(records, list) or not all(isinstance(r, Mapping) for r in records):
        return False
    named = tuple(r.get("setting") for r in records)
    return named in lists if older else named == lists[-1]


def cloud_retired(setting: str, severity: Any) -> bool:
    """Whether no new read asks for a setting Knight knows, or none gives it this severity any more, so none can judge a finding of the two."""
    return setting not in (*CLOUD_LISTS[-1], *CLOUD_REPO_LISTS[-1]) or severity in (CLOUD_SETTINGS | CLOUD_REPO_SETTINGS)[setting].retired


def cloud_read(records: Any, *, older: bool = False) -> dict[str, tuple[str, str | None]] | None:
    """What one run's records say of each setting, its state and severity, or None when they are not the parser's rows, one for each
    setting of today's list in its order, of one account and one host: then nobody can say what was read. `older` is for a record that is read
    back: it may hold any list a read ever asked for and any severity word one ever gave. A new output never gets it."""
    if not _cloud_listed(records, CLOUD_LISTS, older):
        return None
    if len({(str(r.get("owner")), str(r.get("host"))) for r in records}) != 1:
        return None
    said = {str(r["setting"]): (str(r.get("state")), r.get("severity")) for r in records}
    for setting, (state, severity) in said.items():
        row = CLOUD_SETTINGS[setting]
        if state not in CLOUD_STATES or (severity not in (row.severities if older else row.today()) if state == "failed" else severity is not None):
            return None
    return said


# --- Knight's reader of an organization's repositories --------------------------------------------------------
# The second program of the same image (containers/github-org/github_repos.py) prints one line that names every repository of GitHub's list, each
# with a word for how its rules were read, the rules in force on its default branch, and how the older branch protection
# was read. GitHub's words "Branch not protected" also stand for a branch a ruleset protects, so they make a
# finding only beside a whole answer of the rules that holds none, and one that says no more than that (an older
# protection may be written for a pattern, and nobody has seen what GitHub answers then). A list that is not read whole, a rate limit and any answer that
# speaks of no one repository end the call before this parser is asked.
GITHUB_REPOS = "github-org repositories output"
GITHUB_REPOS_FORM = "knight-github-repos"
GITHUB_REPOS_LINE = (GITHUB_REPOS_FORM, "host", "login", "counted", "requests", "most_requests", "repositories")
GITHUB_REPOS_MAX = 4 * 1024 * 1024
# The most repositories a record holds the numbers of, each once for each setting: as many as the reader's 100 pages of 50. A longer list ends
# the read there, and this parser refuses one too, so a part of a list never stands for the whole. It is never lowered: an older record may hold
# as many, and a finding that says so is refused above it (findings._cloud_set), which stops its engagement.
GITHUB_REPOS_MOST = 5000
GITHUB_REPOS_COUNTED = ("public_repos", "total_private_repos")
GITHUB_REPO_KEYS = ("id", "name", "private", "archived", "secret_scanning", "secret_scanning_push_protection", "read", "rules", "older", "protection")
GITHUB_REPO_NAME = re.compile(r"[A-Za-z0-9._-]{1,100}")
GITHUB_RULE = re.compile(r"[a-z_]{1,64}")
GITHUB_SCANNING = ("enabled", "disabled")
# How a repository's rules were read; those of the first line were asked for, so the older protection was owed beside them.
GITHUB_RULES_ASKED = ("rules", "forbidden", "not_found", "too_many_rules")
GITHUB_RULES_READ = (*GITHUB_RULES_ASKED, "archived", "no_branch", "past_the_most")
GITHUB_OLDER_READ = ("protected", "not_protected", "no_right", "forbidden", "not_found", "past_the_most")
GITHUB_OLDER_HIDDEN = ("no_right", "not_found")  # what GitHub answers a token without the right, the second also for no such page
# What the reader prints of an older protection. Whether administrators are held too moves no state: a rule stands or it does not.
GITHUB_PROTECTION_KEYS = ("approvals", "checks", "enforce_admins", "allow_force_pushes", "allow_deletions")
GITHUB_COUNTED_RULES = ("pull_request", "required_status_checks")
_RULES_PAGE = "GitHub's REST reference, Get rules for a branch"
_OLDER_PAGE = "Get branch protection"
_LIST_PAGE = "GitHub's REST reference, List organization repositories"


class CloudBranch(NamedTuple):
    """What makes one branch setting good: a rule of `rule`, with a count of 1 or more where it is counted, or the older protection's
    key `older`, a count of 1 or more or a plain no."""

    rule: str
    older: str


CLOUD_BRANCH: dict[str, CloudBranch] = {
    "review_required": CloudBranch("pull_request", "approvals"),
    "status_checks_required": CloudBranch("required_status_checks", "checks"),
    "force_push_blocked": CloudBranch("non_fast_forward", "allow_force_pushes"),
    "branch_deletion_blocked": CloudBranch("deletion", "allow_deletions"),
}
CLOUD_SCANNING = {"secret_scanning": "secret_scanning", "push_protection": "secret_scanning_push_protection"}
# The settings Knight judges of an account's repositories, each one row for the whole account. The severity words are Prowler 5.55.0's
# for its check of the same setting but the first: Prowler asks there for two approvals and says medium, and Knight asks for one.
_OPEN = "On at least one repository no ruleset holds the default branch, and no older rule by its own name, so "
CLOUD_REPO_SETTINGS: dict[str, CloudSetting] = {
    "review_required": CloudSetting(
        ("high",), (f"{_OPEN}a change may go in with nobody's review",),
        f"{_RULES_PAGE}: pull_request, required_approving_review_count; {_OLDER_PAGE}: required_pull_request_reviews"),
    "status_checks_required": CloudSetting(
        ("high",), (f"{_OPEN}a change may go in with no check that has to pass",),
        f"{_RULES_PAGE}: required_status_checks; {_OLDER_PAGE}: required_status_checks"),
    "force_push_blocked": CloudSetting(
        ("high",), (f"{_OPEN}whoever may write may also rewrite its history",),
        f"{_RULES_PAGE}: non_fast_forward; {_OLDER_PAGE}: allow_force_pushes"),
    "branch_deletion_blocked": CloudSetting(
        ("medium",), (f"{_OPEN}whoever may write may also delete it",), f"{_RULES_PAGE}: deletion; {_OLDER_PAGE}: allow_deletions"),
    "secret_scanning": CloudSetting(
        ("high",), ("At least one repository is not scanned for secrets, so a key committed there stays unseen",),
        f"{_LIST_PAGE}: security_and_analysis.secret_scanning"),
    "push_protection": CloudSetting(
        ("high",), ("At least one repository takes a push that holds a secret",), f"{_LIST_PAGE}: security_and_analysis.secret_scanning_push_protection"),
}
# The settings no number of reads can prove bad: each read repeats the same words, and an older rule for a pattern may hold the branch. A
# person looks once.
CLOUD_LOOK_ONCE = tuple(CLOUD_BRANCH)
CLOUD_REPOS_COUNTS = ("failed", "passed", "unsaid", "not_shown", "not_reached", "refused", "archived")
# Every list a read of the repositories has ever asked for, today's last: CLOUD_LISTS' rule.
CLOUD_REPO_LISTS: tuple[tuple[str, ...], ...] = (
    ("review_required", "status_checks_required", "force_push_blocked", "branch_deletion_blocked", "secret_scanning", "push_protection"),
)


def cloud_repo_scope(count: int) -> str:
    """cloud_scope of a read of the account's repositories."""
    return f"{count} settings of each repository the token may see, the archived ones aside"


CLOUD_REPO_SCOPE = cloud_repo_scope(len(CLOUD_REPO_LISTS[-1]))
CLOUD_REPOS_NOTHING = (f"inconclusive: the provider said nothing of any of the {len(CLOUD_REPO_LISTS[-1])} settings of any repository, so nothing is said of the "
                       "account's repositories")
CLOUD_REPOS_NONE = "the list holds no repository that is not archived, so there was nothing to ask and nothing is called good"
CLOUD_REPOS_REFUSED = "of at least {n} of {of} repositories GitHub refused the answer, gave none that could be read whole, or named no default branch to ask about"
CLOUD_REPOS_PARTLY = "not whole: {n} of the {of} settings were not said of every repository, so they are not shown clean; {scope}"
CLOUD_REPOS_UNCOUNTED = "GitHub's own counts do not show that the list holds every repository, so no setting is called good"
# The reader takes the list from the oldest on, so past its top number it is always the same ones that are left, the newest.
CLOUD_REPOS_PAST = ("the newest {n} of {of} repositories were not read to the end: one read asks a set number of questions at most and begins with the oldest, so "
                    "another run reads the same ones again")
CLOUD_BYPASS = "Who may pass a rule by was not read"
# The two rights a read may be missing, in the words the run and the report say it in. No right is ever required.
CLOUD_RIGHT_OLDER = ("on at least {n} of {of} repositories GitHub did not show whether an older branch protection stands; it shows that to a token with the right "
                     "Administration, read, which this token may not have. Knight does not need that right: without it, what the rules leave open stays "
                     "unsaid, neither good nor bad")
CLOUD_RIGHT_SCANNING = ("on at least {n} of {of} repositories GitHub did not say whether secret scanning or push protection is on; it says so to an administrator of "
                        "the repository and to an owner or a security manager of the organization alone. Knight does not need that right: without it the "
                        "two settings stay unsaid, neither good nor bad")


class CloudRepos(NamedTuple):
    """What one read says of one setting over an account's repositories: the state and severity of the whole, on how many it is bad, good or
    not said, of the last how many GitHub hides from a token without a right, how many the read did not reach and how many GitHub refused
    or gave no whole answer of, how many are archived and so were not asked about, whether GitHub's own counts show that the list held every repository, a hash of the very
    repositories it is bad on, the hash of the account's name, and GitHub's own number of each repository that is bad, good or not said. One
    on none of the three lists is archived or not on the account's list. No finding and no page holds a number."""

    state: str
    severity: str | None
    failed: int
    passed: int
    unsaid: int
    not_shown: int
    not_reached: int
    refused: int
    archived: int
    whole: bool
    which: str | None
    owner: str
    failed_ids: list[int]
    passed_ids: list[int]
    unsaid_ids: list[int]


def _rule_stands(repo: Mapping[str, Any], kind: str) -> bool:
    """Whether the rules GitHub gave whole hold one of `kind`, with a count of 1 or more where it is counted."""
    return repo["read"] == "rules" and any(rule["type"] == kind and (kind not in GITHUB_COUNTED_RULES or rule.get("count", 0) >= 1) for rule in repo["rules"])


def cloud_repo_states(repo: Mapping[str, Any]) -> dict[str, str]:
    """What the line says of each setting of CLOUD_REPO_SETTINGS for one repository that is not archived.

    A branch setting is `passed` when a rule in force or the older protection asks for it. It is `failed` on three things together
    alone: the rules were read whole, there is none of any kind, and GitHub said of the older
    protection that the branch is not protected. All else is `unsaid`. A scanning setting is what GitHub's word says."""
    bare = repo["read"] == "rules" and repo["rules"] == [] and repo.get("older") == "not_protected"
    held = repo.get("protection") or {}
    states = {}
    for setting, (kind, key) in CLOUD_BRANCH.items():
        word = held.get(key)
        older = word is False if key.startswith("allow_") else word is not None and word >= 1
        states[setting] = "passed" if older or _rule_stands(repo, kind) else "failed" if bare else "unsaid"
    said = {None: "unsaid", "enabled": "passed", "disabled": "failed"}
    return states | {setting: said[repo.get(key)] for setting, key in CLOUD_SCANNING.items()}


def cloud_repos_state(setting: str, failed: int, passed: int, unsaid: int, whole: bool) -> tuple[str, str | None]:
    """One setting over the whole account: bad when it is bad on one repository, good only when it is good on every one of a list
    GitHub's own counts bear out, and else not said. Good on every one of none is no word either.

    An older record is held to the state this gives too (_repos_row), so whoever changes this rule keeps the old one for it."""
    if failed:
        return "failed", CLOUD_REPO_SETTINGS[setting].today()[0]
    return ("passed" if whole and passed and not unsaid else "unsaid"), None


def cloud_repos_sha256(owner: str, numbers: list[int]) -> str:
    """The SHA-256 that stands for the very repositories a setting is bad on: of the hash of the account's name and GitHub's own number of
    each, which a new name does not move. A finding speaks of these and of no other, so rejecting it never hides the next one."""
    return hashlib.sha256(json.dumps([owner, sorted(numbers)], separators=(",", ":")).encode("utf-8")).hexdigest()


def _whole_number(value: Any) -> bool:
    return type(value) is int and value >= 0


def _in_order(row: Any, keys: tuple[str, ...], needed: tuple[str, ...] = ()) -> bool:
    """Whether `row` is an object of some of `keys`, in their order, with each of `needed` among them."""
    return type(row) is dict and list(row) == [key for key in keys if key in row] and all(key in row for key in needed)


def _github_repo(repo: Any) -> None:
    """Refuse one repository of the line that is off the reader's form, in words that name a key and never a value."""

    def refuse(what: str) -> NoReturn:
        raise ParseError(f"{GITHUB_REPOS}: a repository's {what} is not as the reader prints it")

    if not _in_order(repo, GITHUB_REPO_KEYS, ("id", "name", "private", "archived", "read")):
        refuse("row of keys")
    if not _whole_number(repo["id"]) or type(repo["name"]) is not str or not GITHUB_REPO_NAME.fullmatch(repo["name"]) or repo["name"] in (".", ".."):
        refuse("id or name")
    if type(repo["private"]) is not bool or type(repo["archived"]) is not bool:
        refuse("private or archived")
    if any(key in repo and (type(repo[key]) is not str or repo[key] not in GITHUB_SCANNING) for key in CLOUD_SCANNING.values()):
        refuse("scanning word")
    read, rules, older = repo["read"], repo.get("rules"), repo.get("older")
    if type(read) is not str or read not in GITHUB_RULES_READ or (read == "archived") is not repo["archived"] or (read == "rules") is not ("rules" in repo):
        refuse("word for its rules")
    if read == "rules":
        if type(rules) is not list:
            refuse("list of rules")
        for rule in rules:
            if not _in_order(rule, ("type", "count"), ("type",)) or type(rule["type"]) is not str or not GITHUB_RULE.fullmatch(rule["type"]):
                refuse("rule")
            if "count" in rule and (rule["type"] not in GITHUB_COUNTED_RULES or not _whole_number(rule["count"])):
                refuse("rule's count")
    # The older protection is asked for only where the rules leave one of the four open, and then always said.
    owed = read in GITHUB_RULES_ASKED and not all(_rule_stands(repo, branch.rule) for branch in CLOUD_BRANCH.values())
    if ("older" in repo) is not owed or (owed and (type(older) is not str or older not in GITHUB_OLDER_READ)) or (older == "protected") is not ("protection" in repo):
        refuse("word for its older branch settings")
    if "protection" in repo:
        held = repo["protection"]
        if not _in_order(held, GITHUB_PROTECTION_KEYS) or not all(
                _whole_number(value) if key in ("approvals", "checks") else type(value) is bool for key, value in held.items()):
            refuse("older branch settings")


def _github_repos_line(data: bytes) -> dict[str, Any]:
    """The reader's one line, held to its form. The whole output is refused, in words that name a key and never a value, when it is larger
    than GITHUB_REPOS_MAX, is not UTF-8, is not one line of JSON with its line feed, repeats a key or a repository, or is off
    the form."""
    if len(data) > GITHUB_REPOS_MAX:
        raise ParseError(f"{GITHUB_REPOS} is larger than {GITHUB_REPOS_MAX} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{GITHUB_REPOS} starts with a byte order mark")
    text = utf8(data, GITHUB_REPOS)
    if not text.endswith("\n") or "\n" in text[:-1]:
        raise ParseError(f"{GITHUB_REPOS} is not one line with its line feed")
    doc = loads(text, GITHUB_REPOS, unique_keys=True)
    if type(doc) is not dict or tuple(doc) != GITHUB_REPOS_LINE or type(doc[GITHUB_REPOS_FORM]) is not int or doc[GITHUB_REPOS_FORM] != 1:
        raise ParseError(f"{GITHUB_REPOS} is not the reader's one line in its form 1")
    if type(doc["host"]) is not str or doc["host"] != CLOUD_HOST:
        raise ParseError(f"{GITHUB_REPOS}: host is not {CLOUD_HOST}, the one name the provider's certificate is checked against")
    if type(doc["login"]) is not str or not GITHUB_LOGIN.fullmatch(doc["login"]):
        raise ParseError(f"{GITHUB_REPOS}: login is not an account's name")
    counted, sent, repos = doc["counted"], doc["requests"], doc["repositories"]
    if not _in_order(counted, GITHUB_REPOS_COUNTED) or not all(_whole_number(value) for value in counted.values()):
        raise ParseError(f"{GITHUB_REPOS}: counted is not GitHub's own two counts")
    if not _whole_number(sent) or not _whole_number(doc["most_requests"]) or not 1 <= sent <= doc["most_requests"]:
        raise ParseError(f"{GITHUB_REPOS}: requests is not a number from 1 to most_requests")
    if type(repos) is not list:
        raise ParseError(f"{GITHUB_REPOS}: repositories is not a list")
    if len(repos) > GITHUB_REPOS_MOST:
        raise ParseError(f"{GITHUB_REPOS} names more than {GITHUB_REPOS_MOST} repositories")
    for repo in repos:
        _github_repo(repo)
    if len({repo["id"] for repo in repos}) != len(repos) or len({repo["name"].lower() for repo in repos}) != len(repos):
        raise ParseError(f"{GITHUB_REPOS}: a repository stands on the list twice")
    return doc


def github_repos_v1(data: bytes) -> list[dict[str, Any]]:
    """The records of one read of an organization's repositories, one for each setting of today's list (CLOUD_REPO_LISTS) in its order: the setting
    over the whole account (cloud_repos_state), a severity when it failed, on how many repositories it is bad, good or not
    said, of the last how many GitHub hides from a token without a right, how many the read did not reach and how many it refused, how many are archived, whether GitHub's own counts
    show that the list was whole, a hash of the ones it is bad on (cloud_repos_sha256), the SHA-256 of the account's name, the host whose certificate was checked, and the basis.

    No repository's name or rule is kept. GitHub's own number of each is, in the sealed run record alone, on the list of the bad, the good or
    the not said ones, in rising order, so the judge can ask what became of each: at most GITHUB_REPOS_MOST. A
    longer list, and an output off the reader's form, is refused whole (_github_repos_line)."""
    doc = _github_repos_line(data)
    counted, repos = doc["counted"], doc["repositories"]
    whole = len(counted) == len(GITHUB_REPOS_COUNTED) and sum(counted.values()) == len(repos)
    live = [(repo, cloud_repo_states(repo)) for repo in repos if not repo["archived"]]
    owner = cloud_name_sha256(doc["login"])
    records: list[dict[str, Any]] = []
    for setting in CLOUD_REPO_LISTS[-1]:
        numbers = {state: sorted(repo["id"] for repo, states in live if states[setting] == state) for state in CLOUD_STATES}
        count = {state: len(numbers[state]) for state in CLOUD_STATES}
        hidden = sum(states[setting] == "unsaid" and (setting in CLOUD_SCANNING or repo.get("older") in GITHUB_OLDER_HIDDEN) for repo, states in live)
        past = sum(states[setting] == "unsaid" and setting in CLOUD_BRANCH and "past_the_most" in (repo["read"], repo.get("older")) for repo, states in live)
        # What is left of the unsaid ones and has a reason: GitHub's refusal, or an answer that could not be read whole.
        refused = sum(states[setting] == "unsaid" and setting in CLOUD_BRANCH and (repo["read"] != "rules" or repo.get("older") == "forbidden") and repo.get("older") not in GITHUB_OLDER_HIDDEN
                      and "past_the_most" not in (repo["read"], repo.get("older")) for repo, states in live)
        state, severity = cloud_repos_state(setting, count["failed"], count["passed"], count["unsaid"], whole)
        records.append({"setting": setting, "state": state, "severity": severity, **count, "not_shown": hidden, "not_reached": past, "refused": refused, "archived": len(repos) - len(live), "whole": whole,
                        "which": cloud_repos_sha256(owner, numbers["failed"]) if numbers["failed"] else None, **{f"{state}_ids": numbers[state] for state in CLOUD_STATES},
                        "owner": owner, "host": CLOUD_HOST, "basis": {"record": "observed"}})
    return records


def _rising(numbers: Any) -> bool:
    """Whether `numbers` is a list of whole numbers, each greater than the one before, so none stands twice."""
    return type(numbers) is list and all(_whole_number(n) for n in numbers) and all(a < b for a, b in zip(numbers, numbers[1:], strict=False))


def _repos_row(r: Mapping[str, Any], older: bool) -> CloudRepos | None:
    """One row of a record as the parser makes it, or None: its state is the one its counts give, its counts are the lengths of its lists,
    no repository stands on two of them, and its hash is the one of the bad ones. An `older` row may give any severity word one ever gave."""
    lists = [r.get(f"{state}_ids") for state in CLOUD_STATES]
    if not all(_whole_number(r.get(key)) for key in CLOUD_REPOS_COUNTS) or type(r.get("whole")) is not bool or not all(_rising(numbers) for numbers in lists):
        return None
    row = CloudRepos(str(r.get("state")), r.get("severity"), *(r[key] for key in CLOUD_REPOS_COUNTS), r["whole"], r.get("which"), str(r.get("owner")), *lists)
    counts = (row.failed, row.passed, row.unsaid)
    state, severity = cloud_repos_state(str(r["setting"]), *counts, row.whole)
    given = CLOUD_REPO_SETTINGS[str(r["setting"])].severities if older and state == "failed" else (severity,)
    if row.state != state or row.severity not in given or row.not_shown + row.not_reached + row.refused > row.unsaid:
        return None
    if tuple(map(len, lists)) != counts or len({n for numbers in lists for n in numbers}) != sum(counts):
        return None
    return row if row.which == (cloud_repos_sha256(row.owner, row.failed_ids) if row.failed else None) else None


def cloud_repos_read(records: Any, *, older: bool = False) -> dict[str, CloudRepos] | None:
    """What one run's records say of each setting over the account's repositories, or None when they are not the parser's rows of one
    read: today's list whole and in its order, of one account, one host and the same repositories, each row one the parser can make. A
    record with no list of numbers is none. `older` as in cloud_read."""
    if not _cloud_listed(records, CLOUD_REPO_LISTS, older):
        return None
    said: dict[str, CloudRepos] = {}
    for r in records:
        row = _repos_row(r, older)
        if row is None:
            return None
        said[str(r["setting"])] = row
    held = {(row.owner, str(r.get("host")), frozenset((*row.failed_ids, *row.passed_ids, *row.unsaid_ids)), row.archived, row.whole) for r, row in zip(records, said.values(), strict=True)}
    return said if len(held) == 1 else None


def cloud_repos_gaps(read: Mapping[str, CloudRepos]) -> list[str]:
    """What keeps a read from being whole, one sentence each: a list GitHub's own counts do not bear out, the newest repositories the read
    did not reach, those GitHub refused or gave no whole answer of, and each right the token was missing, by its name. A repository is counted
    in each setting it left open, so of a refusal and of a right the greatest count is what is sure: "at least". Those not reached leave one setting open together, so there it is exact."""
    out = [] if all(row.whole for row in read.values()) else [CLOUD_REPOS_UNCOUNTED]
    row = max(read.values(), key=lambda row: row.not_reached)
    if row.not_reached:
        out.append(CLOUD_REPOS_PAST.format(n=row.not_reached, of=row.failed + row.passed + row.unsaid))
    row = max(read.values(), key=lambda row: row.refused)
    if row.refused:
        out.append(CLOUD_REPOS_REFUSED.format(n=row.refused, of=row.failed + row.passed + row.unsaid))
    for settings, words in ((CLOUD_BRANCH, CLOUD_RIGHT_OLDER), (CLOUD_SCANNING, CLOUD_RIGHT_SCANNING)):
        # A list need not ask for each of them (CLOUD_REPO_LISTS).
        for row in sorted((read[setting] for setting in settings if setting in read), key=lambda row: row.not_shown)[-1:]:
            if row.not_shown:
                out.append(words.format(n=row.not_shown, of=row.failed + row.passed + row.unsaid))
    return out


# --- Knight's jwt_tool wrapper (containers/jwt_tool/) and its parser -----------------------------------------
# jwt_tool's own console names an attack in words that can carry a claim name from the target's token, prints the
# forged token in offline mode, and colours each line. So the wrapper that reads the token on standard input
# writes one object per request in its own form, knight-jwt/1, and jwt_tool_v1 reads that form alone,
# as invoke_atomic_v1 reads the one row Knight's logger writes in the invoke-atomic image.
JWT_TOOL = "jwt_tool output"
JWT_FORMAT = "knight-jwt/1"
# The wrapper's keys, in the order it writes them. The forged token's hash is forged_jwt_sha256: gitleaks' generic
# key rule reads 64 hex characters after a key holding the word token as a secret, so a recorded run would block a
# commit.
JWT_KEYS_IN = ("format", "attack", "status", "bytes", "canary_found", "response_sha256", "forged_jwt_sha256")
# The five attacks docs/tools/identity.md lists, each one of jwt_tool's -X exploits. The live profile names four of them;
# key_confusion is in no profile.
JWT_ATTACKS = ("alg_none", "null_sig", "key_confusion", "jwks_inject", "psychic_sig")
# A record's keys, in the registry's order (`knight.parsers.FIELDS`).
JWT_KEYS = ("attack", "status", "bytes", "matches_baseline", "response_sha256", "forged_jwt_sha256", "basis")
# A call names one attack, and alg_none's is the most requests one attack sends: four, one per spelling of none. Sixteen
# lines is room beside that, and 64 KiB room for sixteen lines of the wrapper's keys.
JWT_MAX_LINES = 16
JWT_MAX_INPUT = 64 * 1024
JWT_BYTES_MAX = 2**31 - 1


def jwt_tool_v1(data: bytes) -> list[dict[str, Any]]:
    """One record for each request Knight's jwt_tool wrapper reports, or none for an empty output: the attack, the
    reply's status code and length in bytes, whether the reply was a 2xx one that held the canary of the signed token check
    (the forged token was accepted), and the SHA-256 of the reply and of the forged token. No token, reply or claim text
    is kept, and no host, so a record is never an asset.

    The output must be the wrapper's form, knight-jwt/1: one object per line, each line ending in one line feed, at most
    JWT_MAX_LINES lines and JWT_MAX_INPUT bytes, each object holding exactly the wrapper's keys in its order. A byte
    order mark, a line that is empty or starts or ends with white space, a carriage return, a format or attack outside
    its set, a status outside 100 to 599 or a length outside 0 to JWT_BYTES_MAX (a float or a bool among them), a
    canary_found that is not true or false, a hash that is not 64 lowercase hexadecimal characters, or a key repeated,
    added or missing refuses the whole output. A refusal names a line and a key, never a value.
    """
    if not data:
        return []
    if len(data) > JWT_MAX_INPUT:
        raise ParseError(f"{JWT_TOOL} is larger than {JWT_MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{JWT_TOOL} starts with a byte order mark")
    text = utf8(data, JWT_TOOL)
    if not text.endswith("\n"):
        raise ParseError(f"{JWT_TOOL} does not end with a line feed")
    lines = text[:-1].split("\n")
    if len(lines) > JWT_MAX_LINES:
        raise ParseError(f"{JWT_TOOL} holds more than {JWT_MAX_LINES} lines")
    records: list[dict[str, Any]] = []
    for n, raw in enumerate(lines, start=1):
        at = f"{JWT_TOOL} line {n}:"
        if not raw or raw != raw.strip() or "\r" in raw:
            raise ParseError(f"{at} is empty, or starts or ends with white space")
        line = loads(raw, f"{JWT_TOOL} line {n}", unique_keys=True)
        if type(line) is not dict:
            raise ParseError(f"{at} is not an object")
        if tuple(line) != JWT_KEYS_IN:
            raise ParseError(f"{at} does not hold exactly the keys the wrapper writes, in its order")
        _fuzz_word(line["format"], (JWT_FORMAT,), False, f"{at} format")
        records.append({
            "attack": _fuzz_word(line["attack"], JWT_ATTACKS, False, f"{at} attack"),
            "status": _fuzz_int(line["status"], 100, 599, False, f"{at} status"),
            "bytes": _fuzz_int(line["bytes"], 0, JWT_BYTES_MAX, False, f"{at} bytes"),
            "matches_baseline": _fuzz_bool(line["canary_found"], f"{at} canary_found"),
            "response_sha256": _fuzz_hash(line["response_sha256"], False, f"{at} response_sha256"),
            "forged_jwt_sha256": _fuzz_hash(line["forged_jwt_sha256"], False, f"{at} forged_jwt_sha256"),
            "basis": {"matches_baseline": "observed"},
        })
    return records


# How many forged tokens each attack sends, so a run's lines are its own attack's and no more than it sends: the
# wrapper's jwt_tool calls give alg_none four spellings of none and every other attack one token.
JWT_SENDS = {"alg_none": 4, "null_sig": 1, "key_confusion": 1, "jwks_inject": 1, "psychic_sig": 1}


def jwt_check(records: list[dict[str, Any]], attack: Any, whole: bool = True, rounds: int = 1) -> None:
    """Refuse (ParseError) jwt_tool records that are not the call's one attack, as the parser's: a call that names no
    attack, a record of another attack, or a count that is not the forged tokens that attack sends. Fewer pass with `whole`
    false alone, for a run that stopped part way and said so (run.jwt_stopped): at exit 0 every token was sent, so an
    image that exits 0 with fewer lines files no finished attack. A call of `rounds` 3 sends the attack's
    tokens three times over, so its count is three times the attack's. The run loop calls this after jwt_tool_v1, since the
    wrapper runs in the image, which a compromised image controls. The words quote nothing."""
    if not isinstance(attack, str) or attack not in JWT_SENDS:
        raise ParseError(f"{JWT_TOOL}: the call names no attack")
    if any(record.get("attack") != attack for record in records):
        raise ParseError(f"{JWT_TOOL}: a line's attack is not the call's")
    if rounds not in (1, 3):
        raise ParseError(f"{JWT_TOOL}: the call names no count of rounds")
    if len(records) > JWT_SENDS[attack] * rounds:
        raise ParseError(f"{JWT_TOOL}: more lines than the call's attack sends forged tokens")
    if whole and len(records) < JWT_SENDS[attack] * rounds:
        raise ParseError(f"{JWT_TOOL}: fewer lines than the call's attack sends forged tokens")


# The same wrapper's offline mode sends nothing: it signs one token again
# with each word of the public list the image holds and prints one line in a form of its own, knight-jwt-offline/1. The
# word that signs it is the target's key and stands in a public list, so its hash gives it back within a second: the
# line is the word's one place, in the sealed evidence, and neither the word nor any hash of it leaves this parser.
JWT_OFFLINE = "jwt_tool offline output"
JWT_OFFLINE_FORMAT = "knight-jwt-offline/1"
JWT_OFFLINE_KEYS_IN = ("format", "alg", "found", "word", "salt", "pad")
# How many words are tried after the empty key, which every text that says found or not found says too.
JWT_OFFLINE_WORDS = 129
# The token header's algorithm as the wrapper names it: the three keyed-hash ones it tries, none, or other.
JWT_OFFLINE_HMAC = ("HS256", "HS384", "HS512")
JWT_OFFLINE_ALGS = (*JWT_OFFLINE_HMAC, "none", "other")
# The evidence file's own SHA-256 and size stand in the run record, the chain and the report. A line that said only the
# word could be written again for each word of the list and matched to that hash, and its length would narrow the word,
# so every line carries 32 random bytes and is padded to this one size. A line without either is refused.
JWT_OFFLINE_BYTES = 512
# The list's longest word has 72 characters; the cap leaves room for a longer list, never for a file.
JWT_WORD_MAX = 128


def jwt_offline_v1(data: bytes) -> list[dict[str, Any]]:
    """The one line of the wrapper's offline mode -> one `{alg, found, basis}` record.

    `alg` is the token header's algorithm as a word of JWT_OFFLINE_ALGS and `found` whether the empty key or a word of the
    public list signs the token, derived from the token alone: nothing was sent, so nothing was observed of the target.
    `found` false means only that neither the empty key nor any of the 129 common words of that one list signs the token:
    it says nothing about how strong the key is. `found` null means that no key was tried at all, since the token is not
    signed with HS256, HS384 or HS512. The word itself, which is empty for the empty key, the salt and the padding are held to their form and dropped; the word is read back from the sealed evidence
    by a person alone. Output of any size but JWT_OFFLINE_BYTES, a second line, another format or algorithm, a key
    repeated, added, missing or out of order, a word beside found false or null, no word beside found true, true or
    false under an algorithm nothing is tried for, null under one of the three that are tried, a word that is longer than
    JWT_WORD_MAX or not printable ASCII, or a salt or padding
    of another form refuses the whole output. A refusal names a key at most, never a value.
    """
    if len(data) != JWT_OFFLINE_BYTES:
        raise ParseError(f"{JWT_OFFLINE} is not one line of {JWT_OFFLINE_BYTES} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{JWT_OFFLINE} starts with a byte order mark")
    text = utf8(data, JWT_OFFLINE)
    if not text.endswith("\n") or "\n" in text[:-1] or "\r" in text or text != text.lstrip() or text[:-1] != text[:-1].rstrip():
        raise ParseError(f"{JWT_OFFLINE} is not one line that ends with a line feed")
    line = loads(text[:-1], JWT_OFFLINE, unique_keys=True)
    if type(line) is not dict or tuple(line) != JWT_OFFLINE_KEYS_IN:
        raise ParseError(f"{JWT_OFFLINE} does not hold exactly the keys the wrapper writes, in its order")
    _fuzz_word(line["format"], (JWT_OFFLINE_FORMAT,), False, f"{JWT_OFFLINE} format")
    alg = _fuzz_word(line["alg"], JWT_OFFLINE_ALGS, False, f"{JWT_OFFLINE} alg")
    found = None if line["found"] is None else _fuzz_bool(line["found"], f"{JWT_OFFLINE} found")
    word = line["word"]
    if (found is True) is (word is None):
        raise ParseError(f"{JWT_OFFLINE}: found and word do not agree")
    if (found is None) is (alg in JWT_OFFLINE_HMAC):
        raise ParseError(f"{JWT_OFFLINE}: found must be null for an algorithm that is not tried, and for no other")
    if found and not (type(word) is str and len(word) <= JWT_WORD_MAX and word.isascii() and word.isprintable()):
        raise ParseError(f"{JWT_OFFLINE} word is not at most {JWT_WORD_MAX} printable characters")
    _fuzz_hash(line["salt"], False, f"{JWT_OFFLINE} salt")
    if type(line["pad"]) is not str or line["pad"].strip("0"):
        raise ParseError(f"{JWT_OFFLINE} pad is not zeros")
    return [{"alg": alg, "found": found, "basis": {"found": "derived"}}]


# Knight's own reader of a collected Windows directory (containers/directory-paths/paths.py), which is not BloodHound: one JSON
# line for each path, then one that says what was read. An id is a Windows security identifier of a fixed shape, numbers alone,
# and a line holds no name, so no text of the data reaches a record. The words, the counts and the caps are the reader's own,
# held equal by tests/test_directory_paths.py.
DIRECTORY = "directory-paths output"
DIRECTORY_FORMAT = "knight-directory-paths/1"
DIRECTORY_EDGES = ("AdminTo", "MemberOf")
# Each cap that left something out: a road longer than the most steps, too many looks, too many paths.
DIRECTORY_CUTS = ("hops", "looks", "paths")
DIRECTORY_PATHS_MAX = 1000
DIRECTORY_HOPS_MAX = 16
DIRECTORY_COUNTS = ("users", "groups", "computers", "disabled", "enabled_unsaid", "disabled_computers", "deleted", "other_domain",
                    "local_accounts", "unread_ids", "undescribed_ids", "admins_not_collected", "relations_not_collected", "unnamed")
# What a collected directory may hold and the reader does not follow: files first, then relations, each by the collector's
# own word, then the properties that mark a way in, and one word for every other property.
DIRECTORY_NOT_READ = ("aiacas", "certtemplates", "containers", "enterprisecas", "gpos", "issuancepolicies", "ntauthstores", "ous", "rootcas",
                      "Aces", "AllowedToAct", "AllowedToDelegate", "ChildObjects", "ContainedBy", "DcomUsers", "DumpSMSAPassword", "GPOChanges",
                      "HasSIDHistory", "Links", "LocalGroups", "PSRemoteUsers", "PrivilegedSessions", "RegistrySessions", "RemoteDesktopUsers",
                      "SPNTargets", "Sessions", "Trusts", "UnconstrainedDelegation", "UserRights", "TrustedToAuth", "DontReqPreauth", "HasSPN", "Properties")
DIRECTORY_PATH_KEYS = ("format", "line", "nodes", "edges")
DIRECTORY_READ_KEYS = ("format", "line", "paths", "cut", *DIRECTORY_COUNTS, "not_read")
DIRECTORY_ACCOUNT = re.compile(r"(S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10})-[0-9]{1,10}")
DIRECTORY_SHARED = re.compile(r"S-1-(?!5-21-)[0-9]{1,3}(?:-[0-9]{1,10}){1,8}")
DIRECTORY_ID_MAX = 100


def directory_paths_v1(data: bytes) -> list[dict[str, Any]]:
    """The reader's lines -> one record for each path and one, always last, of what was read (`line` says which).

    A path is its ids from an account to a computer and the word of each step between them, derived from the data and
    never tried. The last record holds the counts, `cut`, each cap that left something out, and `not_read`, what the data
    holds that the reader names and did not follow: with them, no path never reads as safe. A key of the other kind of line is null.
    Output with no last line, a line after it, another format or word, a key repeated, added, missing or out of order, an
    id of another shape, a path that does not start at an account of the one domain, visits an id twice, does not end in
    an AdminTo step to an account of the domain or is longer than the cap, the same path twice, or a count that is not the lines' refuses the whole
    output. A refusal names a line and a key, never a value."""
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{DIRECTORY} starts with a byte order mark")
    text = utf8(data, DIRECTORY)
    if not text.endswith("\n") or "\r" in text:
        raise ParseError(f"{DIRECTORY} is not lines that each end with a line feed")
    lines = text[:-1].split("\n")
    if len(lines) > DIRECTORY_PATHS_MAX + 1:
        raise ParseError(f"{DIRECTORY} holds more than {DIRECTORY_PATHS_MAX} paths")
    records: list[dict[str, Any]] = []
    seen: set[tuple[str, ...]] = set()
    domains: set[str] = set()
    for n, raw in enumerate(lines, 1):
        where = f"{DIRECTORY} line {n}"
        row = loads(raw, where, unique_keys=True)
        last = n == len(lines)
        if type(row) is not dict or tuple(row) != (DIRECTORY_READ_KEYS if last else DIRECTORY_PATH_KEYS):
            raise ParseError(f"{where} does not hold exactly the keys the reader writes, in its order")
        _fuzz_word(row["format"], (DIRECTORY_FORMAT,), False, f"{where} format")
        _fuzz_word(row["line"], ("read" if last else "path",), False, f"{where} line")
        if last:
            records.append(_directory_read(row, len(lines) - 1, where))
            continue
        nodes, edges = _directory_path(row, where)
        if tuple(nodes) in seen:
            raise ParseError(f"{where} is a path told twice")
        seen.add(tuple(nodes))
        domains |= {account[1] for account in map(DIRECTORY_ACCOUNT.fullmatch, nodes) if account}
        if len(domains) > 1:
            raise ParseError(f"{where} nodes are of more than one domain")
        records.append({"line": "path", "nodes": nodes, "edges": edges, "paths": None, "cut": None, **dict.fromkeys(DIRECTORY_COUNTS),
                        "not_read": None, "basis": {"nodes": "derived"}})
    return records


def _directory_path(row: dict[str, Any], where: str) -> tuple[list[str], list[str]]:
    nodes, edges = row["nodes"], row["edges"]
    if type(nodes) is not list or type(edges) is not list or not 1 <= len(edges) <= DIRECTORY_HOPS_MAX or len(nodes) != len(edges) + 1:
        raise ParseError(f"{where} is not a path of 1 to {DIRECTORY_HOPS_MAX} steps")
    for edge in edges:
        _fuzz_word(edge, DIRECTORY_EDGES, False, f"{where} edges")
    if any(type(node) is not str or not (DIRECTORY_ACCOUNT.fullmatch(node) or DIRECTORY_SHARED.fullmatch(node)) for node in nodes):
        raise ParseError(f"{where} nodes holds what is no security identifier")
    if len(set(nodes)) != len(nodes):
        raise ParseError(f"{where} nodes visits an id twice")
    if edges[-1] != "AdminTo" or not DIRECTORY_ACCOUNT.fullmatch(nodes[0]) or not DIRECTORY_ACCOUNT.fullmatch(nodes[-1]):
        raise ParseError(f"{where} does not lead from an account to a computer it administers")
    return list(nodes), list(edges)


def _directory_read(row: dict[str, Any], paths: int, where: str) -> dict[str, Any]:
    for key in ("paths", *DIRECTORY_COUNTS):
        if type(row[key]) is not int or row[key] < 0:
            raise ParseError(f"{where} {key} is not a count")
    if row["paths"] != paths:
        raise ParseError(f"{where} paths is not the number of paths before it")
    for key, words in (("cut", DIRECTORY_CUTS), ("not_read", DIRECTORY_NOT_READ)):
        said = row[key]
        if type(said) is not list or any(type(w) is not str or w not in words for w in said) or said != sorted(set(said)):
            raise ParseError(f"{where} {key} is not distinct words of its closed set, in order")
    return {"line": "read", "nodes": None, "edges": None, "paths": paths, "cut": list(row["cut"]), **{k: row[k] for k in DIRECTORY_COUNTS},
            "not_read": list(row["not_read"]), "basis": {"nodes": "derived"}}


# A UTC time a capture or Zeek record keeps is before the year 10000, the last one datetime writes.
UTC_SECONDS_MAX = 253402300800


def _utc(seconds: int | float, what: str, key: str) -> str:
    """`seconds` since 1970 as a UTC time of the second, refused when it is not a number from 0 to before the year
    10000. A refusal names the key, never the value."""
    if type(seconds) not in (int, float) or not 0 <= seconds < UTC_SECONDS_MAX:
        raise ParseError(f"{what}: {key} is not a time from 1970 to before the year 10000")
    try:
        return datetime.fromtimestamp(int(seconds), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError) as exc:
        raise ParseError(f"{what}: {key} is not a time from 1970 to before the year 10000") from exc


# --- the capture file dumpcap writes on the capture profile, and its parser --------------------------------------------
# The capture profile runs dumpcap, which writes frames to a pcapng file and decodes none of them.
# tshark_v1 reads that file's block headers alone: its one section, the one interface the sensor records, and each
# enhanced packet block's lengths and time. It never reads a byte of a packet, so nothing a host on the segment sent
# reaches the record. The record says how many packets the capture holds, how many bytes it kept of how many crossed the
# wire, how many packets the snapshot length cut, the interface's link type and snapshot length, the first and last
# packet's time in UTC, and the file's SHA-256: enough to show the keep word held (a first_128_bytes capture names
# snaplen 128 and holds no longer packet) and to tie the stored capture to its record.
CAPTURE = "capture file"
PCAPNG_SECTION, PCAPNG_INTERFACE, PCAPNG_STATISTICS, PCAPNG_PACKET = 0x0A0D0D0A, 0x00000001, 0x00000005, 0x00000006
# A section header's byte order magic as each byte order writes it, and the struct prefix that reads that order.
PCAPNG_ORDERS = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}
# The interface option that names its time resolution (if_tsresol), the default with none (microseconds), and the
# finest each base may name: nanoseconds in tens, about one in a billion in twos.
PCAPNG_TSRESOL, PCAPNG_TSRESOL_DEFAULT, PCAPNG_TSRESOL_MOST = 9, 6, {10: 9, 2: 30}
# The interface statistics option that counts the packets the interface dropped (isb_ifdrop), an eight byte number.
PCAPNG_IFDROP = 5
# Every key a capture record holds, in the registry's order.
TSHARK_KEYS = ("link_type", "snaplen", "packets", "captured_bytes", "wire_bytes", "cut_packets", "dropped", "first_seen",
               "last_seen", "capture_sha256")


def _pcapng_options(options: bytes, order: str, block: str) -> dict[int, bytes]:
    """Each option code of a block's option list with its value; an option that runs past its block refuses the file."""
    at = 0
    found: dict[int, bytes] = {}
    while len(options) - at >= 4:
        code, length = struct.unpack_from(order + "HH", options, at)
        if code == 0:
            break
        value = options[at + 4:at + 4 + length]
        if len(value) != length:
            raise ParseError(f"{CAPTURE}: an option of {block} runs past its block")
        found[code] = value
        at += 4 + length + (-length % 4)
    return found


def _pcapng_units(value: bytes | None) -> int:
    """The time units per second an interface's if_tsresol option names, or the default's when it names none."""
    if value is None:
        return int(10**PCAPNG_TSRESOL_DEFAULT)
    base = 2 if len(value) == 1 and value[0] & 0x80 else 10
    power = value[0] & 0x7F if len(value) == 1 else -1
    if not 0 <= power <= PCAPNG_TSRESOL_MOST[base]:
        raise ParseError(f"{CAPTURE}: the interface's time resolution is not one byte Knight reads")
    return int(base**power)


def tshark_v1(data: bytes) -> list[dict[str, Any]]:
    """The one record of the pcapng file dumpcap wrote on the capture profile, or none for an empty file: the
    interface's link type and snapshot length, the packet count, the bytes kept and on the wire, how many packets the
    snapshot length cut, the packets the interface dropped (None when no statistics block counts them), the first and
    last packet's time in UTC (None with no packet), and the file's SHA-256.

    An empty file is no record: dumpcap wrote nothing, which the run loop judges. Anything else must be one pcapng
    section of either byte order describing exactly one interface, every block whole with its two lengths equal, and
    holding only the blocks dumpcap writes (the section header, the interface, enhanced packets and interface
    statistics). A packet that names another interface, comes before its interface, or keeps more bytes than its
    block, the wire or the interface's snapshot length allow refuses the whole file, so a capture whose record names
    snaplen 128 kept no more of any packet. No byte of a packet is read, and a refusal quotes nothing from the file.
    """
    if not data:
        return []
    if len(data) > MAX_INPUT:
        raise ParseError(f"{CAPTURE} is larger than {MAX_INPUT} bytes")
    if len(data) < 12 or data[:4] != struct.pack("<I", PCAPNG_SECTION):
        raise ParseError(f"{CAPTURE} is not pcapng: it does not start with a section header block")
    order = PCAPNG_ORDERS.get(data[8:12])
    if order is None:
        raise ParseError(f"{CAPTURE}: the section header's byte order magic is not pcapng's")
    at, sections = 0, 0
    # The one interface's link type, snapshot length and time units per second.
    interface: tuple[int, int, int] | None = None
    packets = captured = wire = cut = 0
    times: list[int] = []
    # The packets the interface dropped, as its last statistics block counts them; None when no block counts them.
    dropped: int | None = None
    while at < len(data):
        if len(data) - at < 12:
            raise ParseError(f"{CAPTURE} ends inside a block")
        kind, length = struct.unpack_from(order + "II", data, at)
        if length < 12 or length % 4 or length > len(data) - at:
            raise ParseError(f"{CAPTURE}: a block's length is not that of a whole block inside the file")
        if struct.unpack_from(order + "I", data, at + length - 4)[0] != length:
            raise ParseError(f"{CAPTURE}: a block's two lengths differ")
        body = data[at + 8:at + length - 4]
        at += length
        if kind == PCAPNG_SECTION:
            sections += 1
            if sections > 1 or len(body) < 16 or struct.unpack_from(order + "H", body, 4)[0] != 1:
                raise ParseError(f"{CAPTURE} holds a second section, or a section header of a version dumpcap does not write")
        elif kind == PCAPNG_INTERFACE:
            if interface is not None or len(body) < 8:
                raise ParseError(f"{CAPTURE} describes more than one interface, or an interface block is too short")
            link, _, snaplen = struct.unpack_from(order + "HHI", body)
            options = _pcapng_options(body[8:], order, "the interface block")
            interface = (link, snaplen, _pcapng_units(options.get(PCAPNG_TSRESOL)))
        elif kind == PCAPNG_PACKET:
            if interface is None or len(body) < 20:
                raise ParseError(f"{CAPTURE}: a packet comes before its interface, or a packet block is too short")
            number, high, low, kept, sent = struct.unpack_from(order + "IIIII", body)
            if number != 0:
                raise ParseError(f"{CAPTURE}: a packet names an interface the file does not describe")
            if kept > len(body) - 20 or kept > sent or (interface[1] and kept > interface[1]):
                raise ParseError(f"{CAPTURE}: a packet keeps more bytes than its block, the wire or the snapshot length allow")
            packets, captured, wire = packets + 1, captured + kept, wire + sent
            cut += 1 if kept < sent else 0
            times.append(((high << 32) | low) // interface[2])
        elif kind == PCAPNG_STATISTICS:
            if interface is None or len(body) < 12 or struct.unpack_from(order + "I", body)[0] != 0:
                raise ParseError(f"{CAPTURE}: an interface statistics block is too short or names an interface the file does not describe")
            count = _pcapng_options(body[12:], order, "an interface statistics block").get(PCAPNG_IFDROP)
            if count is not None and len(count) != 8:
                raise ParseError(f"{CAPTURE}: the interface's drop count is not an eight byte number")
            dropped = dropped if count is None else struct.unpack(order + "Q", count)[0]
        else:
            raise ParseError(f"{CAPTURE} holds a block of a kind dumpcap does not write")
    if interface is None:
        raise ParseError(f"{CAPTURE} describes no interface")
    return [{
        "link_type": interface[0],
        "snaplen": interface[1],
        "packets": packets,
        "captured_bytes": captured,
        "wire_bytes": wire,
        "cut_packets": cut,
        "dropped": dropped,
        "first_seen": _utc(min(times), CAPTURE, "a packet's time") if times else None,
        "last_seen": _utc(max(times), CAPTURE, "a packet's time") if times else None,
        "capture_sha256": hashlib.sha256(data).hexdigest(),
    }]


# --- the Zeek logs the parse profile writes, and their parser ----------------------------------------------------------
# Zeek reads a stored capture in an analyze call of its own, with no network, and writes its logs as JSON lines,
# each row naming its log in _path, as Zeek's json-streaming-logs package writes them; the parse profile is to write
# exactly that stream. zeek_v1 keeps the rows of five logs, conn, dns, http, ssl and ftp, and passes over every other
# log's rows. Of a row it keeps typed fields alone: Zeek's connection uid, the time, the two addresses and ports, Zeek's
# own words (a service, a state, a query type, a TLS version or cipher) each of a fixed shape, whole numbers, and host
# names and URLs only as SHA-256 hashes. A method or command word a client sent is kept only in its fixed shape.
# A login is kept as a fact alone: one login record per connection and protocol, naming the
# protocol, the connection and the side that sent it; an anonymous ftp visit under one of Zeek's guest names is none.
# Zeek reads no login inside TLS, so each one it logs crossed in
# plain text. No user name or password reaches a record, nor a hash of either, since a password, or a user name from a
# short list, is found by hashing candidates (the report's PUBLIC_HASH_LANES warning).
ZEEK = "Zeek log"
ZEEK_KINDS = ("conn", "dns", "http", "ssl", "ftp", "login")
ZEEK_READ = ZEEK_KINDS[:-1]
ZEEK_PATH = re.compile(r"[a-z0-9_]{1,64}")
ZEEK_UID = re.compile(r"C[0-9A-Za-z]{8,30}")
ZEEK_UID_MAX = 31
# A word Zeek writes itself: a service list, a query type or reply code name, a TLS version or a cipher name.
ZEEK_WORD = re.compile(r"[A-Za-z0-9_.,-]{1,64}")
ZEEK_WORD_MAX = 64
# Every word Zeek's transport_proto type prints: a flow of any other IP protocol, such as Generic Routing Encapsulation
# (GRE), is unknown_transport.
ZEEK_PROTOS = ("tcp", "udp", "icmp", "unknown_transport")
# What Zeek names query type 255 (ANY), the one query type name off ZEEK_WORD's shape.
ZEEK_ANY = "*"
ZEEK_CONN_STATES = ("S0", "S1", "SF", "REJ", "S2", "S3", "RSTO", "RSTR", "RSTOS0", "RSTRH", "SH", "SHR", "OTH")
# A word a client on the segment sent: kept only in this shape, and None otherwise.
ZEEK_METHOD = re.compile(r"[A-Z]{1,16}")
ZEEK_COMMAND = re.compile(r"[A-Z]{3,4}")
# Where each log a login crosses names its user and its password, and the user words that name nobody.
ZEEK_LOGIN_KEYS = {"ftp": ("user", "password"), "http": ("username", "password")}
ZEEK_NO_USER = ("", "-", "<unknown>")
# The user names Zeek reads as an anonymous visitor's on ftp (`FTP::guest_ids`), compared in lower case.
ZEEK_GUESTS = ("anonymous", "ftp", "ftpuser", "guest")
# A whole number Zeek writes as a count, and the longest connection, in seconds, a record keeps in milliseconds.
ZEEK_COUNT_MAX, ZEEK_SECONDS_MAX = 2**63 - 1, 10**9
ZEEK_MAX_RECORDS = 100_000
# Every key a Zeek record holds, in the registry's order; a kind that has no value for a key holds None there.
ZEEK_KEYS = ("kind", "uid", "seen", "proto", "orig_address", "orig_port", "resp_address", "resp_port", "service", "side",
             "duration_ms", "orig_bytes", "resp_bytes", "conn_state", "query_sha256", "qtype_name", "rcode_name", "method",
             "host_sha256", "uri_sha256", "uri_query", "status_code", "tls_version", "cipher", "server_name_sha256", "established",
             "command", "reply_code")
# The keys a login record copies from the row it was read in.
ZEEK_ENDS = ("uid", "seen", "orig_address", "orig_port", "resp_address", "resp_port")
# The last row Knight's script prints once Zeek is done with the recording: how many rows it
# printed before it and how many packets Zeek read, in this one shape. A stream that does not end with it, or whose
# count of rows is another, lost rows, as when a line of the script failed while it ran, so it is refused whole. The run
# loop holds the packets against the capture's own record (run.traffic_held).
ZEEK_END_PATH = "knight_end"
# The row also states the protocol violations Zeek met and the gaps in the streams it read, always:
# the script in the tree prints both on every last row, so a row without them lost them, and it is refused.
ZEEK_END = re.compile(r'\{"_path":"knight_end","rows":(0|[1-9][0-9]{0,8}),"packets":(0|[1-9][0-9]{0,12})'
                      r',"violations":(0|[1-9][0-9]{0,8}),"gaps":(0|[1-9][0-9]{0,8})\}')
# What the script prints of a web address: the part before its first ?, with no user and password before
# its host, and whether a query stood there. An address that still holds either is no row of the script's. The script
# cuts an address that begins with one slash alone at its first ?, as a path, and prints any other that holds an @ as
# <hidden> whole, so an @ is the script's only in a path.
ZEEK_ONE_SLASH = re.compile(r"/(?!/)")


def _zeek_whole(value: Any, key: str, what: str, most: int, *, nullable: bool = True) -> int | None:
    if value is None and nullable:
        return None
    if type(value) is not int or not 0 <= value <= most:
        raise ParseError(f"{what}: {key} is not a whole number from 0 to {most}")
    return value


def _zeek_word(row: dict[str, Any], key: str, what: str) -> str | None:
    value = row.get(key)
    if value is None:
        return None
    if type(value) is not str or not ZEEK_WORD.fullmatch(value):
        raise ParseError(f"{what}: {key} is not a word of the shape Zeek writes")
    return value


def _zeek_hash(value: Any, key: str, what: str, *, name: bool = False) -> str | None:
    """The SHA-256 of a host name, in lower case with no final dot, or of a URL as Zeek wrote it; None when absent."""
    if value is None:
        return None
    if type(value) is not str:
        raise ParseError(f"{what}: {key} is not text")
    return hashlib.sha256((value.lower().rstrip(".") if name else value).encode("utf-8")).hexdigest()


def _zeek_address(value: Any, key: str, what: str) -> str:
    # An IPv6 zone is free text in an address, so it is refused before ipaddress, which would keep it, reads the value.
    try:
        if type(value) is not str or "%" in value:
            raise ValueError(key)
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ParseError(f"{what}: {key} is not an IP address") from exc


def _zeek_login(row: dict[str, Any], path: str, what: str) -> bool:
    """Whether the row names a user or a password: a login crossed. Neither value is kept or hashed.

    An ftp row whose user is one of Zeek's guest names (`FTP::guest_ids`) is an anonymous visit, which carries no
    credential, so it names no login whatever its password holds (an address the visitor typed, by custom).
    """
    values: dict[str, str | None] = {}
    for key in ZEEK_LOGIN_KEYS[path]:
        value = row.get(key)
        if value is not None and type(value) is not str:
            raise ParseError(f"{what}: {key} is not text")
        values[key] = value
    user = values[ZEEK_LOGIN_KEYS[path][0]]
    if path == "ftp" and user is not None and user.lower() in ZEEK_GUESTS:
        return False
    return any(value is not None and value not in ZEEK_NO_USER for value in values.values())


def _zeek_web(row: dict[str, Any], key: str, what: str) -> Any:
    """A host or a web address as the script prints it, or a refusal: neither holds a user and password before a host,
    and an address holds no query, nor an @ but in a path that begins with one slash.
    The words name the key and never the value."""
    value = row.get(key)
    if type(value) is str and ("@" in value if key == "host" else "?" in value or ("@" in value and not ZEEK_ONE_SLASH.match(value))):
        raise ParseError(f"{what}: {key} holds a query or a user before its host, which the script never prints")
    return value


def _zeek_query(row: dict[str, Any], what: str) -> bool | None:
    """Whether a query stood in the web address: true or false beside an address, and nothing without one."""
    query = row.get("uri_query")
    if ("uri" in row) != ("uri_query" in row) or ("uri_query" in row and type(query) is not bool):
        raise ParseError(f"{what}: uri_query is not true or false beside a uri")
    return query


def _zeek_kind(row: dict[str, Any], path: str, what: str, record: dict[str, Any]) -> None:
    """Fill the keys of the row's own log into `record`."""
    if path in ("conn", "dns"):
        if row.get("proto") not in ZEEK_PROTOS:
            raise ParseError(f"{what}: proto is not a transport Zeek names")
        record["proto"] = row["proto"]
    if path == "conn":
        duration = row.get("duration")
        if duration is not None and (type(duration) not in (int, float) or not 0 <= duration <= ZEEK_SECONDS_MAX):
            raise ParseError(f"{what}: duration is not a number of seconds from 0 to {ZEEK_SECONDS_MAX}")
        state = row.get("conn_state")
        if state is not None and state not in ZEEK_CONN_STATES:
            raise ParseError(f"{what}: conn_state is not a state Zeek writes")
        record.update(service=_zeek_word(row, "service", what), conn_state=state,
                      duration_ms=None if duration is None else int(duration * 1000),
                      orig_bytes=_zeek_whole(row.get("orig_bytes"), "orig_bytes", what, ZEEK_COUNT_MAX),
                      resp_bytes=_zeek_whole(row.get("resp_bytes"), "resp_bytes", what, ZEEK_COUNT_MAX))
    elif path == "dns":
        qtype = ZEEK_ANY if row.get("qtype_name") == ZEEK_ANY else _zeek_word(row, "qtype_name", what)
        record.update(query_sha256=_zeek_hash(row.get("query"), "query", what, name=True), qtype_name=qtype,
                      rcode_name=_zeek_word(row, "rcode_name", what))
    elif path == "http":
        method = row.get("method")
        record.update(method=method if type(method) is str and ZEEK_METHOD.fullmatch(method) else None,
                      host_sha256=_zeek_hash(_zeek_web(row, "host", what), "host", what, name=True),
                      uri_sha256=_zeek_hash(_zeek_web(row, "uri", what), "uri", what),
                      uri_query=_zeek_query(row, what),
                      status_code=_zeek_whole(row.get("status_code"), "status_code", what, 999))
    elif path == "ssl":
        established = row.get("established")
        if established is not None and type(established) is not bool:
            raise ParseError(f"{what}: established is not true or false")
        record.update(tls_version=_zeek_word(row, "version", what), cipher=_zeek_word(row, "cipher", what),
                      server_name_sha256=_zeek_hash(row.get("server_name"), "server_name", what, name=True),
                      established=established)
    else:
        command = row.get("command")
        record.update(command=command if type(command) is str and ZEEK_COMMAND.fullmatch(command) else None,
                      reply_code=_zeek_whole(row.get("reply_code"), "reply_code", what, 999))


def zeek_v1(data: bytes) -> list[dict[str, Any]]:
    """The records of the conn, dns, http, ssl and ftp rows of the Zeek logs the parse profile wrote, each followed by
    a login record the first time an http or ftp row of its connection names a user or a password; none for a stream
    of Knight's last row alone.

    The stream is UTF-8 JSON lines ending in a line feed, each one object whose _path names a Zeek log, then Knight's last
    row (ZEEK_END), which states how many rows stand before it; a stream with no such last row, an empty one among them,
    or with another count, lost rows and is refused. A row of another log is passed over. A web address or a host that
    still holds a query or a user before its host is refused, since the script prints neither. A kept row needs Zeek's connection uid, a time and two IP addresses and ports; a value of the
    wrong type, a Zeek word off its shape, a key repeated in a row or more than ZEEK_MAX_RECORDS records refuses the
    whole stream, in words that name a key and never a value. A user name or a password is read only to see that one is
    there: neither, nor its hash, reaches a record.
    """
    if len(data) > MAX_INPUT:
        raise ParseError(f"{ZEEK} is larger than {MAX_INPUT} bytes")
    text = utf8(data, ZEEK)
    if not text.endswith("\n"):
        raise ParseError(f"{ZEEK} does not end with a line feed")
    records: list[dict[str, Any]] = []
    logins: set[tuple[str, str]] = set()
    lines = text[:-1].split("\n")
    for n, line in enumerate(lines, 1):
        what = f"{ZEEK} line {n}"
        if ZEEK_END.fullmatch(line) is not None and n == len(lines):
            break
        row = loads(line, what, unique_keys=True)
        if type(row) is not dict:
            raise ParseError(f"{what} is not an object")
        path = row.get("_path")
        if type(path) is not str or not ZEEK_PATH.fullmatch(path):
            raise ParseError(f"{what}: _path is not the name of a Zeek log")
        if path == ZEEK_END_PATH:
            raise ParseError(f"{what}: Knight's last row stands before another row, or not in its one shape")
        if path not in ZEEK_READ:
            continue
        uid = row.get("uid")
        if type(uid) is not str or not ZEEK_UID.fullmatch(uid):
            raise ParseError(f"{what}: uid is not a Zeek connection uid")
        record: dict[str, Any] = dict.fromkeys(ZEEK_KEYS)
        record.update(kind=path, uid=uid, seen=_utc(row.get("ts"), what, "ts"),
                      orig_address=_zeek_address(row.get("id.orig_h"), "id.orig_h", what),
                      orig_port=_zeek_whole(row.get("id.orig_p"), "id.orig_p", what, 65535, nullable=False),
                      resp_address=_zeek_address(row.get("id.resp_h"), "id.resp_h", what),
                      resp_port=_zeek_whole(row.get("id.resp_p"), "id.resp_p", what, 65535, nullable=False))
        _zeek_kind(row, path, what, record)
        records.append(record)
        if path in ZEEK_LOGIN_KEYS and _zeek_login(row, path, what) and (path, uid) not in logins:
            logins.add((path, uid))
            records.append({**dict.fromkeys(ZEEK_KEYS), **{key: record[key] for key in ZEEK_ENDS},
                            "kind": "login", "service": path, "side": "orig"})
        if len(records) > ZEEK_MAX_RECORDS:
            raise ParseError(f"{ZEEK} holds more than {ZEEK_MAX_RECORDS} records")
    zeek_end(data, rows=len(lines) - 1)
    return records


def zeek_end(data: bytes, rows: int | None = None) -> dict[str, int]:
    """The counts the stream's last row states, `rows`, `packets`, `violations` and `gaps`, read from its last line alone; a
    ParseError unless that line is Knight's last row in its one shape (ZEEK_END) and, given `rows`, states that many rows
    before it. The run loop reads the packets here once zeek_v1 has read the whole stream, and keeps every count in the
    run record (`zeek_end`). `violations` and `gaps` are the protocol violations Zeek met and the gaps in the streams it
    read, each counted as often as Zeek met one, so a connection may count many times. The capture
    lane says them aloud. They do not say which login Zeek missed. The words quote no count."""
    last = data[:-1].rsplit(b"\n", 1)[-1] if data.endswith(b"\n") else b""
    found = ZEEK_END.fullmatch(last.decode("ascii", "replace"))
    if found is None:
        raise ParseError(f"{ZEEK} does not end with Knight's last row, so rows may be missing")
    if rows is not None and int(found[1]) != rows:
        raise ParseError(f"{ZEEK}: Knight's last row states another number of rows than the stream holds")
    return {"rows": int(found[1]), "packets": int(found[2]), "violations": int(found[3]), "gaps": int(found[4])}


# --- grpcurl_list_v1: what a gRPC server says of itself over reflection ---------------------------------------------
# Knight's program containers/grpcurl/describe.py runs grpcurl's list and describe and prints one JSON document
# (knight_grpc). Every name in it is the server's own text, so each is held to the protobuf name grammar here again,
# and every count to the program's caps; tests/test_grpcurl.py holds the two files to the same words, caps and grammar.
GRPC = "the gRPC listing"
GRPC_MAX_INPUT = 16 * 1024 * 1024
GRPC_REFLECTION = ("offered", "absent", "refused")
# Whether the server's certificate was held to the target's name: checked for https, none for http, which has none.
GRPC_CERTIFICATES = ("checked", "none")
GRPC_CUTS = ("bytes", "fields", "messages", "methods", "seconds", "services")
GRPC_STATES = ("read", "failed", "unread", "not_asked")
GRPC_KINDS = ("reflection", "service", "message")
GRPC_MAX_SERVICES = 100
GRPC_MAX_METHODS = 200  # of one service
GRPC_MAX_MESSAGES = 300
GRPC_MAX_FIELDS = 300  # of one message
GRPC_NAME_MAX = 512
# The longest type: map<, a scalar's word, a comma, a dot, a name and >.
GRPC_TYPE_MAX = GRPC_NAME_MAX + 15
GRPC_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
GRPC_SCALARS = frozenset(("double", "float", "int32", "int64", "uint32", "uint64", "sint32", "sint64", "fixed32", "fixed64",
                          "sfixed32", "sfixed64", "bool", "string", "bytes"))


def _grpc_keys(value: Any, keys: set[str], what: str) -> dict[str, Any]:
    if type(value) is not dict or set(value) != keys:
        raise ParseError(f"{GRPC}: {what} does not hold exactly the keys Knight's program writes")
    return value


def _grpc_list(value: Any, most: int, what: str) -> list[Any]:
    if type(value) is not list or len(value) > most:
        raise ParseError(f"{GRPC}: {what} are not a list of at most {most}")
    return value


def _grpc_word(value: Any, words: tuple[str, ...], what: str) -> str:
    if type(value) is not str or value not in words:
        raise ParseError(f"{GRPC}: {what} is not a word Knight's program writes")
    return value


def _grpc_name(value: Any, what: str, *, one_part: bool = False) -> str:
    if type(value) is not str or len(value) > GRPC_NAME_MAX or not GRPC_NAME.fullmatch(value) or (one_part and "." in value):
        raise ParseError(f"{GRPC}: {what} is not a protobuf name")
    return value


def _grpc_flag(value: Any, what: str) -> bool:
    if type(value) is not bool:
        raise ParseError(f"{GRPC}: {what} is not true or false")
    return value


def _grpc_type(value: Any) -> str:
    """A field's type: a scalar's word, group, a full name after a dot, or a map of a scalar to a scalar or a full name."""
    words = "a field's type"
    if type(value) is not str:
        raise ParseError(f"{GRPC}: {words} is not text")
    inner = value
    if value.startswith("map<") and value.endswith(">"):
        key, comma, inner = value[4:-1].partition(",")
        if not comma or key not in GRPC_SCALARS:
            raise ParseError(f"{GRPC}: {words} is a map whose key is no scalar")
    elif value == "group":
        return value
    if inner not in GRPC_SCALARS:
        if not inner.startswith("."):
            raise ParseError(f"{GRPC}: {words} is no scalar, no map and no full name")
        _grpc_name(inner[1:], words)
    return value


def _grpc_method(value: Any) -> dict[str, Any]:
    value = _grpc_keys(value, {"name", "input", "output", "client_streaming", "server_streaming"}, "a method")
    return {
        "name": _grpc_name(value["name"], "a method's name", one_part=True),
        "input": _grpc_name(value["input"], "a method's input type"),
        "output": _grpc_name(value["output"], "a method's output type"),
        "client_streaming": _grpc_flag(value["client_streaming"], "a method's client_streaming"),
        "server_streaming": _grpc_flag(value["server_streaming"], "a method's server_streaming"),
    }


def _grpc_field(value: Any) -> dict[str, Any]:
    value = _grpc_keys(value, {"name", "type", "repeated"}, "a field")
    return {
        "name": _grpc_name(value["name"], "a field's name", one_part=True),
        "type": _grpc_type(value["type"]),
        "repeated": _grpc_flag(value["repeated"], "a field's repeated"),
    }


def _grpc_state(value: dict[str, Any], held: list[dict[str, Any]], cut: list[str], what: str) -> str:
    state = _grpc_word(value["state"], GRPC_STATES, f"{what}'s state")
    if state != "read" and held:
        raise ParseError(f"{GRPC}: {what} that was not read holds entries")
    if state == "not_asked" and not {"bytes", "seconds"} & set(cut):
        raise ParseError(f"{GRPC}: {what} was not asked for, and cut names no byte cap and no deadline")
    if len({entry["name"] for entry in held}) != len(held):
        raise ParseError(f"{GRPC}: {what} holds one name twice")
    return state


def _grpc_service(value: Any, cut: list[str]) -> dict[str, Any]:
    value = _grpc_keys(value, {"name", "state", "methods"}, "a service")
    methods = [_grpc_method(entry) for entry in _grpc_list(value["methods"], GRPC_MAX_METHODS, "a service's methods")]
    return {"name": _grpc_name(value["name"], "a service's name"), "state": _grpc_state(value, methods, cut, "a service"), "methods": methods}


def _grpc_message(value: Any, cut: list[str]) -> dict[str, Any]:
    value = _grpc_keys(value, {"name", "state", "fields"}, "a message")
    fields = [_grpc_field(entry) for entry in _grpc_list(value["fields"], GRPC_MAX_FIELDS, "a message's fields")]
    state = _grpc_state(value, fields, cut, "a message")
    return {"name": _grpc_name(value["name"], "a message's name"), "state": state, "fields": fields}


def _grpc_record(kind: str, **keys: Any) -> dict[str, Any]:
    """One record: every key always there, None where it belongs to another kind."""
    empty = dict.fromkeys(("reflection", "certificate", "calls", "cut", "services", "messages", "name", "state", "methods", "fields"))
    return {"record": kind, **empty, **keys}


def grpcurl_list_v1(data: bytes) -> list[dict[str, Any]]:
    """What a gRPC server says of itself over reflection: first one record of the run, with the server's answer to the
    question for reflection (offered, absent or refused), whether its certificate was checked, how many grpcurl
    processes ran, what a cap or the deadline cut and the counts; then one record for each service with its methods, and
    one for each message type a method names with its fields, in the document's order.

    Refused whole: an empty document, one over GRPC_MAX_INPUT bytes, one with a byte order mark or that is not UTF-8 or
    not one JSON object, a key repeated, added or missing at any level, a list over its cap, a name off the protobuf
    name grammar or over GRPC_NAME_MAX characters, a type or a word the program does not write, a name given twice in
    one list, a service or a message of a server that offers no reflection, one that was not read and holds entries, a
    count of processes that disagrees with the names asked for, and messages that are not exactly the ones the methods
    name. A refusal names a key, never a value. The names are the server's own text, held to the grammar; its
    comments and its options are not in the document.
    """
    if not data:
        raise ParseError(f"{GRPC} is empty")
    if len(data) > GRPC_MAX_INPUT:
        raise ParseError(f"{GRPC} is larger than {GRPC_MAX_INPUT} bytes")
    if data.startswith(UTF8_BOM):
        raise ParseError(f"{GRPC} starts with a byte order mark")
    doc = _grpc_keys(loads(utf8(data, GRPC), GRPC, unique_keys=True),
                     {"knight_grpc", "reflection", "certificate", "calls", "cut", "services", "messages"}, "the document")
    if type(doc["knight_grpc"]) is not int or doc["knight_grpc"] != 1:
        raise ParseError(f"{GRPC} is not a document of form 1")
    reflection = _grpc_word(doc["reflection"], GRPC_REFLECTION, "reflection")
    certificate = _grpc_word(doc["certificate"], GRPC_CERTIFICATES, "certificate")
    cut = [_grpc_word(word, GRPC_CUTS, "a word of cut") for word in _grpc_list(doc["cut"], len(GRPC_CUTS), "the words of cut")]
    if cut != sorted(set(cut)):
        raise ParseError(f"{GRPC}: the words of cut are not in order, each once")
    services = [_grpc_service(entry, cut) for entry in _grpc_list(doc["services"], GRPC_MAX_SERVICES, "the services")]
    messages = [_grpc_message(entry, cut) for entry in _grpc_list(doc["messages"], GRPC_MAX_MESSAGES, "the messages")]
    if reflection != "offered" and (cut or services or messages):
        raise ParseError(f"{GRPC} names a service, a message or a cut of a server that offers no reflection")
    if len({service["name"] for service in services}) != len(services):
        raise ParseError(f"{GRPC} names a service twice")
    # The program asks for the types the methods name, each once and in order, up to its cap.
    wanted = list(dict.fromkeys(method[side] for service in services for method in service["methods"] for side in ("input", "output")))
    if [message["name"] for message in messages] != wanted[:GRPC_MAX_MESSAGES] or ("messages" in cut) != (len(wanted) > GRPC_MAX_MESSAGES):
        raise ParseError(f"{GRPC}: the messages are not the ones the methods name")
    # One grpcurl process for the list, and one for each name that was asked for.
    calls = 1 + sum(entry["state"] != "not_asked" for entry in (*services, *messages))
    if type(doc["calls"]) is not int or doc["calls"] != calls:
        raise ParseError(f"{GRPC}: calls is not one for the list and one for each name asked for")
    return [_grpc_record("reflection", reflection=reflection, certificate=certificate, calls=calls, cut=cut, services=len(services),
                         messages=len(messages)),
            *(_grpc_record("service", **service) for service in services),
            *(_grpc_record("message", **message) for message in messages)]


PARSERS = {
    "nmap_xml_v1": nmap_xml_v1,
    "scrapling_crawl_v1": scrapling_crawl_v1,
    "naabu_json_v1": naabu_json_v1,
    "zap_json_v1": zap_json_v1,
    "replay_v1": replay_v1,
    "replay_burst_v1": replay_burst_v1,
    "garak_report_v1": garak_report_v1,
    "playwright_har_v1": playwright_har_v1,
    "zap_websocket_v1": zap_websocket_v1,
    "agent_scan_inspect_v1": agent_scan_inspect_v1,
    "falco_json_v1": falco_json_v1,
    "sqlmap_json_v1": sqlmap_json_v1,
    "ffuf_json_v1": ffuf_json_v1,
    "ffuf_guess_v1": ffuf_guess_v1,
    "mcp_fuzz_v1": mcp_fuzz_v1,
    "mcp_call_v1": mcp_call_v1,
    "agent_platform_v1": agent_platform_v1,
    "callback_v1": callback_v1,
    "canary_plant_v1": canary_plant_v1,
    "pyrit_attack_v1": pyrit_attack_v1,
    "invoke_atomic_v1": invoke_atomic_v1,
    "signin_v1": signin_v1,
    "oidcflow_v1": oidcflow_v1,
    "confirm_v1": confirm_v1,
    "api_map_v1": api_map_v1,
    "swap_v1": swap_v1,
    "swaplist_v1": swaplist_v1,
    "smugglex_json_v1": smugglex_json_v1,
    "wcvs_json_v1": wcvs_json_v1,
    "param_finder_v1": param_finder_v1,
    "seed_v1": seed_v1,
    "upgrade_v1": upgrade_v1,
    "stealth_crawl_v1": stealth_crawl_v1,
    "workflow_v1": workflow_v1,
    "workflow_variant_v1": workflow_variant_v1,
    "re_identify_v1": re_identify_v1,
    "ghidra_json_v1": ghidra_json_v1,
    "rea_evidence_v1": rea_evidence_v1,
    "rea_pieces_v1": rea_pieces_v1,
    "caldera_import_v1": caldera_import_v1,
    "nuclei_jsonl_v1": nuclei_jsonl_v1,
    "jwt_tool_v1": jwt_tool_v1,
    "jwt_offline_v1": jwt_offline_v1,
    "directory_paths_v1": directory_paths_v1,
    "tshark_v1": tshark_v1,
    "zeek_v1": zeek_v1,
    "github_org_v1": github_org_v1,
    "github_repos_v1": github_repos_v1,
    "kubescape_json_v1": kubescape_json_v1,
    "kept_output_v1": kept_output_v1,
    "grpcurl_list_v1": grpcurl_list_v1,
}
# Which run record field holds each parser's records: port records feed `knight assets` and the graph, pages feed
# `knight pages`, alerts feed `knight findings` (findings.py), responses hold what a replay got back, probes hold
# what garak counted per probe, apart from the port inventory, exchanges hold what a browser sent and received while
# it loaded a page, frames hold the messages of a WebSocket capture and the alerts raised on them, and inventory holds
# the MCP servers agent-scan read and their tools, by hash and signal, fuzz holds what Knight's own MCP fuzz client
# sent and saw, by hash and closed word, and tool_calls holds what Knight's own MCP call client got back from one
# tools/call, by count, hash and closed word. No profile names falco_json_v1 or callback_v1, so their records, the
# alerts a sensor saw and the callbacks the listener recorded, reach no run record field; the Joust reads the alerts
# and the verifier reads the callbacks. injections hold the injection points sqlmap found, and paths the paths ffuf
# found, from its own file or from the document of Knight's wrapper, and platforms hold the agent platforms the agent probe identified, with no text of any reply.
# canary_documents hold what Knight's own canary-plant tool planted or removed: an op, a status word, the harness's
# document id and a marker's SHA-256, never a marker. pyrit_turns hold PyRIT's exported conversations: the attack,
# PyRIT's outcome word, and each turn's hash, length and marker count, never a prompt or a reply. atomic_runs hold the
# one row Knight's execution logger wrote for an Atomic Red Team test run: technique, guid, times, the host's exit code
# and process id as whole numbers, and the log's hash, never the command, its output or the host's name.
# signins hold what the sign-in tool got back, two statuses, two hashes, a length and a word, and swaps what its swap
# mode got back, two statuses and per read a status, a hash, a length and true, false or null. confirm_results hold
# what Knight's own confirm tool got back from its one request: a result word, a status code for other, and the body's
# SHA-256, length and wholeness, never the value it sent or a byte of the reply. api_endpoints hold the static API mapper's candidates: a method
# word, a path template of the origin, the script's path and digest, an offset. web_checks hold the
# four request smuggling checks smugglex ran on one origin: the origin, the check, the verdict, statuses, durations
# and the payload's hash and length, never the payload or anything the target sent, and the technique results of a
# Web Cache Vulnerability Scanner (WCVS) run on one origin: the origin, the technique, two flags, the cache header
# and counts, never a request, a response or a reflection, and what Knight's own parameter finder found on one page of one
# origin: names of its list, what each changed as closed words, statuses, lengths and counts, never a word of the page.
# disguised_pages hold the disguised crawl's pages: a path, a
# status, a title's hash and counts, with the job's user agent, fingerprint hash and counts; no planner reads them. nuclei_matches hold what nuclei matched: a template's id, its
# severity, CVE and CWE ids and two hashes, never an address, an extracted value or a payload.
# re_identities hold the one object Knight's own re-identify
# tool printed for a binary: closed words, true or false, whole numbers, each section's name as hex, capa rule ids and
# the file's SHA-256, never text of the binary; run.ARTIFACT_FIELDS files it for a call on an artifact alone.
# re_functions hold the one record of Ghidra's export of a binary: the artifact's and the export's SHA-256, closed
# words, whole numbers, each function by segment and offset with its callers so named, and import names of the
# knowledge base's pattern, never other text of the binary; run.ARTIFACT_FIELDS files it likewise.
# re_overviews hold the one line Knight's driver prints of REA's overview of a binary: closed words, counts, the
# binary's SHA-256 and the SHA-256 and length of REA's own answers, never text of either; run.ARTIFACT_FIELDS files it likewise.
# re_pieces hold the line of the same driver on the files REA took out of a package: counts, closed words, and the SHA-256 and size of
# each file handed back, never a name out of the package; run.ARTIFACT_FIELDS files it likewise, and artifacts.take reads it.
# captures hold the one record of a capture file dumpcap wrote:
# counts, lengths, two times and the file's hash, never a byte of a packet; traffic holds the typed rows of the Zeek logs
# read from a stored capture and the logins they show as a fact alone, never a user name, a password or a hash of either.
# caldera_steps hold the links of a Caldera operation's event logs: technique and ability ids, the agent's host, the
# status as a whole number, two times and the body's hash, never a command, its output, a user or a name. nuclei_matches hold what nuclei matched:
# a template id of the image's list, the severity, CVE and CWE ids, and the hashes of the URL matched at and
# of the curl command, never a URL, an extracted value or a payload.
# jwt_checks hold what Knight's jwt_tool wrapper reported for each request: the attack, the reply's status code and
# length, whether the reply was a 2xx one that held the signed canary, and the SHA-256 of the reply and of the forged
# token, never a token, a claim or a reply byte. jwt_keys hold the one line of the same wrapper's offline mode: the token
# header's algorithm as a closed word and whether a word of the public list signs the token, never the word or its hash.
# cloud_settings hold what a cloud provider said of seven settings of one account: the setting, a state, a severity word, the
# hash of the account's name and the host whose certificate was checked, never a name or a setting's value. cloud_repositories hold
# the same of six settings over the account's repositories, each with counts and GitHub's numbers of them, never a repository's name.
# directory_paths hold what Knight's own reader worked out from a collected Windows directory: each path by security
# identifiers and step words, and one last record of counts and of what it did not read, never a name.
# kept_output holds the size of an output Knight has no reader for, and whether it is text, and nothing out of it.
# grpc_api holds what a gRPC server says of itself over reflection: whether it offers it, its services with their methods and the message types those name, by name alone.
RECORD_FIELD = {
    "nmap_xml_v1": "assets",
    "scrapling_crawl_v1": "pages",
    "naabu_json_v1": "assets",
    "zap_json_v1": "alerts",
    "replay_v1": "responses",
    "replay_burst_v1": "responses",
    "garak_report_v1": "probes",
    "playwright_har_v1": "exchanges",
    "zap_websocket_v1": "frames",
    "agent_scan_inspect_v1": "inventory",
    "falco_json_v1": "alerts_seen",
    "sqlmap_json_v1": "injections",
    "ffuf_json_v1": "paths",
    "ffuf_guess_v1": "paths",
    "mcp_fuzz_v1": "fuzz",
    "mcp_call_v1": "tool_calls",
    "agent_platform_v1": "platforms",
    "callback_v1": "callbacks",
    "canary_plant_v1": "canary_documents",
    "pyrit_attack_v1": "pyrit_turns",
    "invoke_atomic_v1": "atomic_runs",
    "signin_v1": "signins",
    "oidcflow_v1": "sign_in_walks",
    "confirm_v1": "confirm_results",
    "api_map_v1": "api_endpoints",
    "swap_v1": "swaps",
    "swaplist_v1": "swaps",
    "smugglex_json_v1": "web_checks",
    "wcvs_json_v1": "web_checks",
    "param_finder_v1": "web_checks",
    "seed_v1": "swaps",
    "upgrade_v1": "upgrades",
    "stealth_crawl_v1": "disguised_pages",
    "workflow_v1": "workflows",
    "workflow_variant_v1": "workflow_variants",
    "re_identify_v1": "re_identities",
    "ghidra_json_v1": "re_functions",
    "rea_evidence_v1": "re_overviews",
    "rea_pieces_v1": "re_pieces",
    "caldera_import_v1": "caldera_steps",
    "nuclei_jsonl_v1": "nuclei_matches",
    "jwt_tool_v1": "jwt_checks",
    "jwt_offline_v1": "jwt_keys",
    "directory_paths_v1": "directory_paths",
    "tshark_v1": "captures",
    "zeek_v1": "traffic",
    "github_org_v1": "cloud_settings",
    "github_repos_v1": "cloud_repositories",
    "kubescape_json_v1": "cluster_controls",
    "kept_output_v1": "kept_output",
    "grpcurl_list_v1": "grpc_api",
}


def parse(name: str, data: bytes) -> list[dict[str, Any]]:
    # Imported here because knight.parsers imports this module to build its table.
    from knight import parsers

    return parsers.parse(name, data)
