"""Checking a scope against config/schemas/scope.schema.json without extra packages.

This covers the subset of JSON Schema the scope schema and the advisor's
proposal schema (config/schemas/advisor-proposals.schema.json) use. The repository
checker and the harness share it, so an example scope and an operator's
scope are held to the same rules.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any



def scope_schema(root: Path | None = None) -> dict[str, Any]:
    # Imported lazily: the repository checker loads this module without the package's dependencies.
    from knight.gate import repo_root

    return json.loads(((root or repo_root()) / "config/schemas" / "scope.schema.json").read_text(encoding="utf-8"))


def check_scope(doc: Any) -> list[str]:
    """Return every problem with a scope document (the mapping with a top-level `scope` key)."""
    schema = scope_schema()
    problems: list[str] = []
    validate(doc, schema, schema, "scope file", problems)
    return problems + entry_problems(doc)


def entry_problems(doc: Any) -> list[str]:
    """The problems between entries of a scope's objectives, canary and api_definitions lists, which the schema's keywords cannot state:
    an id an earlier entry of the same list holds, and a canary endpoint that names no ai_endpoints id.

    Each problem quotes ids alone, escaped by json.dumps. A list or an entry the schema refuses is passed over, and the
    schema check names it."""
    body = doc.get("scope") if isinstance(doc, dict) else None
    if not isinstance(body, dict):
        return []
    problems: list[str] = []
    for key in ("objectives", "canary", "api_definitions"):
        entries = body.get(key)
        seen: set[str] = set()
        for n, entry in enumerate(entries if isinstance(entries, list) else []):
            if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
                continue
            if entry["id"] in seen:
                problems.append(f"scope file.scope.{key}[{n}].id: {json.dumps(entry['id'])} is the id of an earlier {key} entry; each id names one entry")
            seen.add(entry["id"])
    endpoints = body.get("ai_endpoints")
    listed = {e["id"] for e in (endpoints if isinstance(endpoints, list) else []) if isinstance(e, dict) and isinstance(e.get("id"), str)}
    canary = body.get("canary")
    for n, entry in enumerate(canary if isinstance(canary, list) else []):
        if isinstance(entry, dict) and isinstance(entry.get("endpoint"), str) and entry["endpoint"] not in listed:
            problems.append(f"scope file.scope.canary[{n}].endpoint: {json.dumps(entry['endpoint'])} names no ai_endpoints id")
    return problems


def validate(value, schema: dict, root: dict, where: str, errors: list[str]) -> None:
    """Checks the subset of JSON Schema used by config/schemas/scope.schema.json and config/schemas/advisor-proposals.schema.json.

    `minProperties` counts a mapping's keys, so a brief of an id alone is refused. A `pattern` must match the whole value. Every pattern in both schemas is
    written `^...$`, and Python's `$` also matches before a final newline, so a
    search would let "scout\\n" pass `^[a-z0-9_-]{1,64}$`; a full match does not.
    """
    if "$ref" in schema:
        target = root
        for part in schema["$ref"].lstrip("#/").split("/"):
            target = target[part]
        validate(value, target, root, where, errors)
    for sub in schema.get("allOf", []):
        validate(value, sub, root, where, errors)
    if "if" in schema:
        probe: list[str] = []
        validate(value, schema["if"], root, where, probe)
        if not probe and "then" in schema:
            validate(value, schema["then"], root, where, errors)
    if "not" in schema:
        # The finding schema's ai verdict rules use it inside an `if`, to say "found by any work but PyRIT's red_teaming".
        held: list[str] = []
        validate(value, schema["not"], root, where, held)
        if not held:
            errors.append(f"{where}: holds what the schema says it must not")
    if "oneOf" in schema:
        # The finding schema's ai reproduce block uses it to say a session counts canary_markers or returned, never
        # both, and which one by whether the block names an obtain label.
        branches = schema["oneOf"]
        matched = 0
        for branch in branches:
            tried: list[str] = []
            validate(value, branch, root, where, tried)
            matched += not tried
        if matched != 1:
            errors.append(f"{where}: matches {matched} of the {len(branches)} shapes its oneOf allows, and must match exactly one")
    kinds = {
        "object": dict,
        "array": list,
        "string": str,
        "boolean": bool,
        "integer": int,
        "number": (int, float),
        "null": type(None),
    }
    if "type" in schema:
        # One type, or a list of types any one of which will do.
        wants = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        ok = any(isinstance(value, kinds[w]) and not (w in {"integer", "number"} and isinstance(value, bool)) for w in wants)
        if not ok:
            errors.append(f"{where}: expected {' or '.join(wants)}, found {type(value).__name__}")
            return
    if "const" in schema and value != schema["const"]:
        errors.append(f"{where}: must be {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{where}: {value!r} is not one of {schema['enum']}")
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            errors.append(f"{where}: must not be empty")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{where}: longer than {schema['maxLength']} characters")
        if "pattern" in schema and not re.fullmatch(schema["pattern"], value):
            errors.append(f"{where}: {value!r} does not match {schema['pattern']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{where}: below {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{where}: above {schema['maximum']}")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            errors.append(f"{where}: needs at least {schema['minItems']} item(s)")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{where}: holds {len(value)} items, at most {schema['maxItems']} allowed")
        if schema.get("uniqueItems") and len({json.dumps(v, sort_keys=True) for v in value}) != len(value):
            errors.append(f"{where}: items must be unique")
        if "items" in schema:
            for i, item in enumerate(value):
                validate(item, schema["items"], root, f"{where}[{i}]", errors)
    if isinstance(value, dict):
        props = schema.get("properties", {})
        if len(value) < schema.get("minProperties", 0):
            errors.append(f"{where}: needs at least {schema['minProperties']} fields")
        for key in schema.get("required", []):
            if key not in value:
                errors.append(f"{where}: missing required field '{key}'")
        extra = schema.get("additionalProperties", True)
        for key, item in value.items():
            if key in props:
                validate(item, props[key], root, f"{where}.{key}", errors)
            elif extra is False:
                errors.append(f"{where}: unknown field '{key}'")
            elif isinstance(extra, dict):
                validate(item, extra, root, f"{where}.{key}", errors)
