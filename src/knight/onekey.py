"""YAML in which every key is written once in its mapping.

YAML forbids a key written twice, and PyYAML keeps the last and says nothing. A person who reviews or signs over such a
file reads one value while Knight uses the other. `load` is yaml.safe_load that refuses it, with the key and both lines,
as a yaml.YAMLError, so a reader that already refuses a file that is not YAML refuses this one in the same place. It
refuses a merge key (<<) too: a doubled key inside one is never built as a mapping of its own, and PyYAML 6.0.4 changed
which of two merged mappings wins.

`calls` reads the JSON files of calls (`knight run --calls`, `knight ci`) the same way, so the two cannot come apart. `value`
reads one JSON value that a person writes: an image waiver, and a phone callback's answers. What carries a signature
has its own strict reader, signer.loads.

A scope has a stricter reader of its own (scope.ScopeReader), as the catalog (tools.CatalogReader), the trust table
(supply.trust_rows), the knowledge base (kb) and the emulation screen (emulate_screen.Reader) do.
"""

from __future__ import annotations

import json
from collections.abc import Hashable
from typing import Any

import yaml


class NotOnce(yaml.YAMLError):
    """One mapping writes one key twice, or takes in another by a merge key."""


class FieldTwice(Exception):
    """One JSON object names one field twice. No ValueError, so `calls` never takes it for a file of JSON Lines."""


class _Reader(yaml.SafeLoader):
    """PyYAML's safe loader, refusing a key its mapping already holds, compared as the mapping holds it."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        lines: dict[Hashable, int] = {}
        for key_node, _ in node.value:
            line = key_node.start_mark.line + 1
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise NotOnce(f"line {line} writes a YAML merge key (<<), which two releases of a YAML library read in two ways: write the keys out")
            key = self.construct_object(key_node, deep=deep)
            if isinstance(key, Hashable):
                if key in lines:
                    raise NotOnce(f"line {line} writes the key {str(key)[:64]!r} again, which line {lines[key]} of the same mapping holds; "
                                   "a YAML library keeps the last and says nothing: write it once")
                lines[key] = line
        mapping: dict[Any, Any] = super().construct_mapping(node, deep=deep)
        return mapping


def load(text: str | bytes) -> Any:
    """The one YAML document in `text`, as yaml.safe_load reads it, or a yaml.YAMLError, NotOnce among them."""
    reader = _Reader(text)
    try:
        return reader.get_single_data()
    finally:
        reader.dispose()  # type: ignore[no-untyped-call]


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found = dict(pairs)
    if len(found) != len(pairs):
        raise FieldTwice("one object names one field twice")
    return found


def value(text: str | bytes) -> Any:
    """The one JSON value in `text`, as json.loads reads it, or FieldTwice when an object in it names a field twice."""
    return json.loads(text, object_pairs_hook=_once)


def calls(text: str) -> list[Any]:
    """The entries of a JSON array, one JSON value alone, or JSON Lines with one value per line. FieldTwice when an object
    names a field twice, of which json keeps the last in silence; json.JSONDecodeError when it is neither."""
    try:
        doc = json.loads(text, object_pairs_hook=_once)
    except ValueError:
        return [json.loads(line, object_pairs_hook=_once) for line in text.splitlines() if line.strip()]
    return doc if isinstance(doc, list) else [doc]
