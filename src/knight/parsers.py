"""The parser registry: one table naming every parser Knight runs on tool output.

An entry gives a parser's name, its kind, the function that reads the output,
the run record field its records go to, the injection corpus family that
tests it, or None while it has none, and the fields its records hold. The
function bodies stay in parse.py; this module only names them. It imports
parse, so parse imports it only inside parse.parse, since a load-time import
back would be circular. The OSINT parsers in osint_parse.py are not in the
table yet.

Every record a tool parser returns is checked against its declared fields
before anything else reads it: each key is declared, each declared key is
there, and each value has its kind. Each top-level text value and each
`basis` value is checked for its cap and for the control and override
characters parse.clean strips, which holds the third property under point 4
of ADR 0016 ("every parsed field is free of control and override characters
and within its cap") for those values on every call at run time. A list is
checked for its length where its declaration gives one, and a list of text
for each item's length. The parsers clean list items themselves, except
replay_v1's markers, which are Knight's own criteria table values, checked
only for item length.

For the confined parser child: each parser is a top-level
function, so the child can import it by its module and name. replay_v1 reads
the verifier's criteria table, which the harness has to hand the child. The
OSINT parsers need the redaction key, which stays with the harness, outside
the child.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

from knight.parse import CONTROL, MAX_FIELD, MAX_ITEMS, MAX_URL, PARSERS, RECORD_FIELD, REPLAY_HEADERS_MAX, ParseError, clean
from knight.verify.web import VALUE_MAX


class FieldError(ParseError):
    """A parser returned a record its declaration does not allow: Knight's own fault, whatever the target sent."""


@dataclass(frozen=True)
class Field:
    kind: Literal["text", "int", "bool", "list", "map"]
    cap: int | None = None  # text: the most characters; list: the most items, or None when the parser bounds them otherwise
    nullable: bool = False  # the parser writes None when it found nothing
    item_cap: int | None = None  # a list of text: the most characters of one item
    keys: Mapping[str, Field] | None = None  # map: its declared keys


def _text(cap: int = MAX_FIELD, nullable: bool = False) -> Field:
    return Field("text", cap, nullable)


def _basis(*keys: str) -> Field:
    return Field("map", keys={key: _text() for key in keys})


INT, BOOL = Field("int"), Field("bool")

# Copied from the dict literals each parser builds in parse.py. Every key is always written; a nullable one may be None.
FIELDS: dict[str, dict[str, Field]] = {
    "nmap_xml_v1": {
        "address": _text(),
        "host_state": _text(nullable=True),
        "port": INT,
        "protocol": _text(),
        "state": _text(nullable=True),
        "reason": _text(nullable=True),
        "service": _text(nullable=True),
        "service_method": _text(nullable=True),
        "product": _text(nullable=True),
        "version": _text(nullable=True),
        "conf": Field("int", nullable=True),
        "fingerprint_unmatched": BOOL,
        "basis": _basis("state", "service", "version"),
    },
    "naabu_json_v1": {"address": _text(), "port": INT, "protocol": _text(), "state": _text(), "basis": _basis("state")},
    "scrapling_crawl_v1": {
        "path": _text(),
        "status": INT,
        "content_type": _text(nullable=True),
        "server": _text(nullable=True),
        "powered_by": _text(nullable=True),
        "location": _text(nullable=True),
        "title": _text(nullable=True),
        "forms": Field("list", MAX_ITEMS),
        "scripts": Field("list", MAX_ITEMS, item_cap=MAX_FIELD),
        "truncated": BOOL,
        "basis": _basis("status", "content_type", "title", "forms"),
    },
    # One record per alert instance: the alert's keys, then _zap_location's, then the instance's own.
    "zap_json_v1": {
        "plugin_id": INT,
        "alert_ref": _text(),
        "alert": _text(),
        "risk": _text(),
        "confidence": _text(),
        "cwe": Field("int", nullable=True),
        "wasc": Field("int", nullable=True),
        "scheme": _text(),
        "host": _text(),
        "port": INT,
        "path": _text(MAX_URL),
        "path_truncated": BOOL,
        "method": _text(),
        "param": _text(nullable=True),
        "attack": _text(nullable=True),
        "evidence": _text(nullable=True),
        "basis": _basis("alert", "location"),
    },
    "replay_v1": {
        "send": INT,
        "request_sha256": _text(nullable=True),
        "status": Field("int", nullable=True),
        "headers": Field("list", REPLAY_HEADERS_MAX),
        "body_sha256": _text(),
        "body_bytes": INT,
        "body_truncated": BOOL,
        # Markers from the criteria table, each at most its value cap; the table bounds how many.
        "markers": Field("list", item_cap=VALUE_MAX),
        "started": _text(nullable=True),
        "error": _text(nullable=True),
        "basis": _basis("status", "headers"),
    },
}


@dataclass(frozen=True)
class Parser:
    name: str
    kind: Literal["tool", "osint"]
    function: Callable[[bytes], list[dict[str, Any]]]
    record_field: str
    family: str | None
    fields: Mapping[str, Field]


# The injection corpus family under tests/injection/corpus/ for each parser; the rest get one in a later slice.
_FAMILIES = {"nmap_xml_v1": "banners", "scrapling_crawl_v1": "pages"}

REGISTRY: dict[str, Parser] = {
    name: Parser(name, "tool", function, RECORD_FIELD[name], _FAMILIES.get(name), FIELDS[name]) for name, function in PARSERS.items()
}


def get(name: str) -> Parser:
    """The entry for `name`, or ParseError when no parser has that name."""
    try:
        return REGISTRY[name]
    except KeyError as exc:
        raise ParseError(f"no parser named {name!r}") from exc


def parse(name: str, data: bytes) -> list[dict[str, Any]]:
    """The records the named tool parser reads from `data`, each checked against its declared fields (FieldError)."""
    entry = get(name)
    records = entry.function(data)
    for n, record in enumerate(records):
        _check(record, entry.fields, f"{name} record {n}")
    return records


def _check(record: Any, fields: Mapping[str, Field], where: str) -> None:
    if not isinstance(record, dict):
        raise FieldError(f"{where} is not a mapping")
    # Keys come from Knight's own parser code, but the reason reaches the run record and the chain, so it is cleaned.
    undeclared = sorted(clean(repr(key)) or "" for key in record if key not in fields)
    if undeclared:
        raise FieldError(f"{where} has a field no declaration names: {', '.join(undeclared)}")
    for key, field in fields.items():
        if key not in record:
            raise FieldError(f"{where} lacks its declared field {key!r}")
        _value(record[key], field, f"{where} field {key!r}")


def _value(value: Any, field: Field, where: str) -> None:
    if value is None:
        if not field.nullable:
            raise FieldError(f"{where} is None")
    elif field.kind == "text":
        if not isinstance(value, str):
            raise FieldError(f"{where} is not text")
        if field.cap is not None and len(value) > field.cap:
            raise FieldError(f"{where} is longer than its cap of {field.cap} characters")
        if CONTROL.search(value):
            raise FieldError(f"{where} holds a control or override character")
    elif field.kind in ("int", "bool"):
        # bool is a subclass of int, so the type is matched exactly.
        if type(value) is not (int if field.kind == "int" else bool):
            raise FieldError(f"{where} is not {'a whole number' if field.kind == 'int' else 'true or false'}")
    elif field.kind == "list":
        if not isinstance(value, list) or (field.cap is not None and len(value) > field.cap):
            raise FieldError(f"{where} is not a list" + ("" if field.cap is None else f" of at most {field.cap} items"))
        if field.item_cap is not None and not all(isinstance(item, str) and len(item) <= field.item_cap for item in value):
            raise FieldError(f"{where} holds an item that is not text of at most {field.item_cap} characters")
    else:
        _check(value, field.keys or {}, where)
