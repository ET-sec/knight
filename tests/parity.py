"""What one call leaves behind, captured so a refactor of the runner can be checked byte for byte.

A parity test runs a few calls against the fake Docker fixtures with the
clock, the container names and the monotonic timer held still, then compares
the docker commands, the guard starts and stops, the run or facts records and
the audit chain with a file under tests/fixtures/runner/. That file was
written before run.py and osint.py moved onto one container pipeline, so a
difference is a change in what a call does, not in how the code is laid out.

A change that means to alter what a call leaves behind regenerates the file
rather than editing it: the chain is hash linked JSON lines, so a hand edit
cannot keep it whole. Run the parity tests with KNIGHT_PARITY_WRITE=1 and
`check` writes what it captured in place of comparing it; then review the
diff against the entries the change says it changes, and nothing else. The
writer refuses while CI is set, so a fixture is never rewritten by the run
that is meant to check it.
"""

from __future__ import annotations

import json
import os
import secrets
import time
from datetime import datetime
from pathlib import Path
from typing import Any

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "runner"
WRITE = "KNIGHT_PARITY_WRITE"
GUARD_ARGS = ("address", "network", "name", "run_id", "engagement", "lane", "port")


class Frozen(datetime):
    """A clock that always reads the same instant."""

    @classmethod
    def now(cls, tz=None):  # noqa: ANN001, ANN206 - the signature datetime.now has
        return datetime(2026, 10, 16, 12, 0, 0, 123456, tzinfo=tz)


def freeze(monkeypatch, *modules: Any) -> None:
    """Hold the wall clock in each module, number container names in order, fix the keys, and stop the monotonic timer."""
    for module in modules:
        monkeypatch.setattr(module, "datetime", Frozen)
    count = iter(range(10_000))
    monkeypatch.setattr(secrets, "token_hex", lambda n=32: f"{next(count):0{2 * n}x}")
    monkeypatch.setattr(secrets, "token_bytes", lambda n=32: bytes([7]) * n)
    monkeypatch.setattr(time, "monotonic", lambda: 1000.0)


class GuardLog:
    """Stands in for guard.start and guard.stop and keeps what each was asked, by the names guard.start gives its arguments."""

    def __init__(self, on_start=None) -> None:
        self.events: list[Any] = []
        self.on_start = on_start

    def start(self, *args: Any, **kwargs: Any) -> str:
        got = dict(zip(GUARD_ARGS, args, strict=False))
        got.update({k: v for k, v in kwargs.items() if k in GUARD_ARGS})
        got.setdefault("lane", "")
        got.setdefault("port", None)
        # Kept only for a name lookup's guard, so every tool guard's entry keeps the shape it was written with.
        if kwargs.get("resolve"):
            got["resolve"] = True
        # Kept only for a guard started for a call, so a guard of a call with no id keeps its shape; with
        # the time it drops all traffic (`until`).
        if kwargs.get("call_id") is not None:
            got.update(call_id=kwargs["call_id"], attempt=kwargs.get("attempt"), deadline=None if kwargs.get("deadline") is None else kwargs["deadline"].isoformat())
            got.update(until=None if kwargs.get("until") is None else kwargs["until"].isoformat())
        self.events.append({"start": got})
        if self.on_start:
            self.on_start(got)
        return got["name"]

    def stop(self, name: str, **_: Any) -> None:
        # The daemon the guard runs on is the backend's, the same for every call here, so it is not kept.
        self.events.append({"stop": name})


def check(name: str, captured: dict[str, Any]) -> None:
    """Compare what was captured with the file written before the refactor, or write it when KNIGHT_PARITY_WRITE=1."""
    got = json.loads(json.dumps(captured))
    if os.environ.get(WRITE) == "1":
        write(name, got)
        return
    expected = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
    assert got == expected


def write(name: str, captured: dict[str, Any]) -> None:
    """Write what was captured as the fixture `name`, laid out as the committed files are, so a diff shows only what changed."""
    if os.environ.get(WRITE) != "1":
        raise AssertionError(f"parity.write runs only with {WRITE}=1, so no test rewrites a fixture by accident")
    if "CI" in os.environ:
        raise AssertionError(f"{WRITE}=1 is refused while CI is set: a fixture is rewritten on a developer's machine and its diff reviewed, never by the run that checks it")
    (FIXTURES / f"{name}.json").write_text(json.dumps(captured, indent=1, sort_keys=True) + "\n", encoding="utf-8")
