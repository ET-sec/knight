"""Read GitHub Actions workflows the way the required-check tests need them.

A workflow's `on:` key, left unquoted, loads through `yaml.safe_load` as the
boolean true, since YAML 1.1 reads `on` as a boolean; `load` puts it back
under "on". The rest reads what a pull request waits on: the triggers of each
workflow, and every place a ci.yml job is switched by the schedule.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import yaml

# The only triggers a workflow other than ci.yml may have, as tool-freshness.yml has.
SCHEDULED = frozenset({"schedule", "workflow_dispatch"})
EXPRESSION = re.compile(r"\$\{\{.*?\}\}", re.DOTALL)


def load(path: Path) -> dict[Any, Any]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError(f"{path}: a workflow is a mapping")
    if True in doc:
        if "on" in doc:
            raise ValueError(f"{path}: the triggers are given twice")
        doc["on"] = doc.pop(True)
    return doc


def triggers(doc: dict[Any, Any]) -> set[str]:
    """The events that start a workflow, from an `on:` written as one name, a list or a mapping."""
    on = doc["on"] if "on" in doc else doc.get(True)
    if isinstance(on, str):
        return {on}
    if isinstance(on, list | dict):
        return {str(event) for event in on}
    raise ValueError(f"a workflow's triggers are a name, a list or a mapping, not {on!r}")


def found(folder: Path) -> list[Path]:
    return sorted(p for p in folder.iterdir() if p.is_file() and p.suffix in (".yml", ".yaml"))


def outside_schedule(path: Path) -> set[str]:
    """The triggers of one workflow other than the schedule and a run by hand."""
    return triggers(load(path)) - SCHEDULED


def schedule_switches(doc: dict[Any, Any]) -> list[tuple[str, str]]:
    """Each job or step `if`, and each other `${{ }}` expression, that names the schedule, as (job, text)."""
    out: list[tuple[str, str]] = []
    for job_id, job in doc["jobs"].items():
        out += [(job_id, text) for text in _expressions(job) if "schedule" in text]
    return out


def _expressions(value: Any) -> Iterator[str]:
    """An `if` whole, since GitHub reads it as an expression without `${{ }}`; elsewhere each `${{ }}`."""
    if isinstance(value, dict):
        for key, v in value.items():
            if key == "if" and isinstance(v, str):
                yield v
            else:
                yield from _expressions(v)
    elif isinstance(value, list):
        for v in value:
            yield from _expressions(v)
    elif isinstance(value, str):
        yield from EXPRESSION.findall(value)


def pytest_runs(doc: dict[Any, Any], job_id: str) -> list[str]:
    """The `run:` lines of one job that start pytest."""
    return [line.strip() for step in doc["jobs"][job_id].get("steps", []) if isinstance(step, dict)
            for line in str(step.get("run", "")).splitlines() if "-m pytest" in line]
