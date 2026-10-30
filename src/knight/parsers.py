"""The parser registry: one table naming every parser Knight runs on tool output.

An entry gives a parser's name, its kind, the function that reads the output,
the run record field its records go to and the injection corpus family that
tests it, or None while it has none. The function bodies stay in parse.py and
osint_parse.py; this module only names them. It imports parse and parse never
imports it at load time, since osint_parse.py imports parse too and a back
import would be circular.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

from knight.parse import PARSERS, RECORD_FIELD, ParseError


@dataclass(frozen=True)
class Parser:
    name: str
    kind: Literal["tool", "osint"]
    function: Callable[[bytes], list[dict[str, Any]]]
    record_field: str
    family: str | None


# The injection corpus family under tests/injection/corpus/ for each parser; the rest get one in a later slice.
_FAMILIES = {"nmap_xml_v1": "banners", "scrapling_crawl_v1": "pages"}

REGISTRY: dict[str, Parser] = {
    name: Parser(name, "tool", function, RECORD_FIELD[name], _FAMILIES.get(name)) for name, function in PARSERS.items()
}


def get(name: str) -> Parser:
    """The entry for `name`, or ParseError when no parser has that name."""
    try:
        return REGISTRY[name]
    except KeyError as exc:
        raise ParseError(f"no parser named {name!r}") from exc


def parse(name: str, data: bytes) -> list[dict[str, Any]]:
    """The records the named tool parser reads from `data`."""
    return get(name).function(data)
