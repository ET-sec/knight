"""Checking a scope against schemas/scope.schema.json without extra packages.

This covers the subset of JSON Schema the scope schema uses. The repository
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

    return json.loads(((root or repo_root()) / "schemas" / "scope.schema.json").read_text(encoding="utf-8"))


def check_scope(doc: Any) -> list[str]:
    """Return every problem with a scope document (the mapping with a top-level `scope` key)."""
    schema = scope_schema()
    problems: list[str] = []
    validate(doc, schema, schema, "scope file", problems)
    return problems


def validate(value, schema: dict, root: dict, where: str, errors: list[str]) -> None:
    """Checks the subset of JSON Schema used by schemas/scope.schema.json."""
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
    kinds = {
        "object": dict,
        "array": list,
        "string": str,
        "boolean": bool,
        "integer": int,
        "number": (int, float),
    }
    if "type" in schema:
        want = schema["type"]
        ok = isinstance(value, kinds[want]) and not (want in {"integer", "number"} and isinstance(value, bool))
        if not ok:
            errors.append(f"{where}: expected {want}, found {type(value).__name__}")
            return
    if "const" in schema and value != schema["const"]:
        errors.append(f"{where}: must be {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{where}: {value!r} is not one of {schema['enum']}")
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            errors.append(f"{where}: must not be empty")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{where}: {value!r} does not match {schema['pattern']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{where}: below {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{where}: above {schema['maximum']}")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            errors.append(f"{where}: needs at least {schema['minItems']} item(s)")
        if schema.get("uniqueItems") and len({json.dumps(v, sort_keys=True) for v in value}) != len(value):
            errors.append(f"{where}: items must be unique")
        if "items" in schema:
            for i, item in enumerate(value):
                validate(item, schema["items"], root, f"{where}[{i}]", errors)
    if isinstance(value, dict):
        props = schema.get("properties", {})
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
