"""Read GitHub Actions workflows the way the required-check tests need them.

A workflow's `on:` key, left unquoted, loads through `yaml.safe_load` as the
boolean true, since YAML 1.1 reads `on` as a boolean; `load` puts it back
under "on". The rest reads what a pull request waits on: the triggers of each
workflow, every place a ci.yml job can be switched by the event that started
the run, the jobs a matrix turns into more than one check, and the jobs that
call a reusable workflow, whose checks are named after its jobs.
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
# The event that started the run, as an expression reads it: its name, any field of its payload, the branches a pull
# request carries, or the github context by index. github.ref names the branch or tag of every run alike.
EVENT = re.compile(r"github\.(event|event_name|head_ref|base_ref)\b|github\s*\[")
# The same, as a step's shell reads it from the variables the runner sets.
EVENT_VARIABLE = re.compile(r"\bGITHUB_(EVENT_NAME|HEAD_REF|BASE_REF)\b")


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


# The keys at the top of a workflow whose expressions reach every job.
TOP = ("env", "defaults", "concurrency")


def _reads_the_event(text: str) -> bool:
    return "schedule" in text or EVENT.search(text) is not None


def schedule_switches(doc: dict[Any, Any]) -> list[tuple[str, str]]:
    """Each `if` and each other `${{ }}` expression that names the schedule or reads the event that started the run,
    as (place, text): first the top-level env, defaults and concurrency, by key, then each job, by its id, and after
    a job's expressions each of its steps' `run:` scripts that reads the event from the runner's variables."""
    out: list[tuple[str, str]] = []
    for key in TOP:
        out += [(key, text) for text in _expressions(doc.get(key)) if _reads_the_event(text)]
    for job_id, job in doc["jobs"].items():
        out += [(job_id, text) for text in _expressions(job) if _reads_the_event(text)]
        out += [(job_id, run) for run in _runs(job) if EVENT_VARIABLE.search(run)]
    return out


def matrix_jobs(doc: dict[Any, Any]) -> list[str]:
    """The jobs with a `strategy`, whose matrix makes one check per entry under one job id."""
    return [job_id for job_id, job in doc["jobs"].items() if isinstance(job, dict) and "strategy" in job]


def called_jobs(doc: dict[Any, Any]) -> list[str]:
    """The jobs with a job-level `uses`, which call a reusable workflow, in this repository or another, whose checks
    are named after the callee's jobs."""
    return [job_id for job_id, job in doc["jobs"].items() if isinstance(job, dict) and "uses" in job]


def _runs(job: Any) -> Iterator[str]:
    """The `run:` script of each step of a job."""
    steps = job.get("steps") if isinstance(job, dict) else None
    for step in steps if isinstance(steps, list) else []:
        if isinstance(step, dict) and isinstance(step.get("run"), str):
            yield step["run"]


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
