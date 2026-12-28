"""nuclei's detect set against the bundled lab: one known template finds, a target that holds none of the seven products gives
none, and a host the scope does not name is refused before anything starts.

The lab's agents profile runs a small static server that answers as Ollama does (lab/agents/server.py), so Knight's own
template knight-agent-ollama must name it and no other template may. Juice Shop is in scope and none of the seven products, so
its call ends done and whole with no match. The lab's sink has a name the scope does not list; the gate refuses a call to it, and
the sink, which logs every connection it gets, logs none.

One exercise makes the three calls through `knight run`, from one lab up. The first live test that runs makes it and keeps what
it read for the others; one that failed is not made again. What the target heard comes from the server's own log, one line a
request: the 14 requests of the reviewed templates, each a GET, and nothing beside them, so no update check, no second look and
no other template's request reached it.

Each live test has a counterpart in process, on the real gate, run loop and parser, with the fake backend for Docker and the lines
nuclei's image printed against a listener of its own (tests/fixtures/nuclei/detect-ollama.jsonl) for the server.

Opt in with KNIGHT_LAB_TESTS=1. livelab.agents_profile removes the agents services in a finally.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

import fakebackend
import livelab
from knight import audit, cli, lab, parse, records
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from opabin import needs_opa

ROOT = Path(__file__).resolve().parents[2]
SERVER = ROOT / "lab" / "agents" / "server.py"
TEMPLATES = ROOT / "containers" / "nuclei" / "templates" / "detect"
OLLAMA_LINES = ROOT / "tests" / "fixtures" / "nuclei" / "detect-ollama.jsonl"

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)

FOUND, ABSENT, OUTSIDE = ("ollama.lab.test", 8080), ("juice-shop.lab.test", 3000), ("offscope.lab.test", 80)
RUNS = {FOUND: "nuclei-ollama", ABSENT: "nuclei-shop", OUTSIDE: "nuclei-outside"}
TEMPLATE = "knight-agent-ollama"


def responders() -> ModuleType:
    spec = importlib.util.spec_from_file_location("knight_lab_agents_nuclei", SERVER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def asked_paths() -> list[str]:
    """Every path the detect set's templates ask for, in the files' own words."""
    paths = []
    for file in sorted(TEMPLATES.rglob("*.yaml")):
        for request in yaml.safe_load(file.read_text(encoding="utf-8"))["http"]:
            assert request["method"] == "GET", file.name
            paths += [path.replace("{{RootURL}}", "").replace("{{BaseURL}}", "") for path in request["path"]]
    return paths


def expected_lines(role: str) -> Counter[str]:
    """What the role's server logs for one detect call: its own table's row for each path it knows, `none` for the rest."""
    table = [route.path for route in responders().TABLES[role]]
    return Counter(f"REQUEST {role} GET {table.index(path) if path in table else 'none'}" for path in asked_paths())


@dataclass
class Exercise:
    codes: dict[str, int]
    calls: dict[str, dict[str, Any]] = field(default_factory=dict)
    bodies: dict[str, dict[str, Any]] = field(default_factory=dict)
    logged: list[str] = field(default_factory=list)
    hits: list[str] = field(default_factory=list)


def exercise(tmp: Path, eng: str, path: Path, public: Path) -> Exercise:
    codes = {}
    for (host, port), run_id in RUNS.items():
        file = tmp / f"{run_id}.json"
        file.write_text(json.dumps({"engagement": eng, "run_id": run_id, "lane": "infra", "tool": "nuclei", "profile": "detect", "target": host,
                                    "inputs": {"scheme": "http", "port": port}}), encoding="utf-8")
        codes[run_id] = cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(file)])
    done = Exercise(codes)
    done.calls = {e["data"]["run_id"]: e["data"] for e in audit.entries(eng) if e["kind"] == "call"}
    for _entry, _data, body in records.open(eng).vouched_records()[1]:
        done.bodies[body["call"]["run_id"]] = body
    return done


# --- what every test reads, judged the same way live and in process -------------------------------------------------


def check_found(done: Exercise) -> None:
    run_id = RUNS[FOUND]
    body = done.bodies[run_id]
    assert done.codes[run_id] == 0 and done.calls[run_id]["status"] == "done", done.calls[run_id]
    matches = [m for m in body["nuclei_matches"] if m["template"] is not None]
    assert matches and {m["template"] for m in matches} == {TEMPLATE}, matches
    assert all(m["severity"] == "info" and m["target"] == FOUND[0] for m in matches), matches
    assert body["origin"] == {"scheme": "http", "port": FOUND[1]} and body["assets"] is None
    assert body["nuclei_requests"] == {"asked": parse.NUCLEI_REQUESTS["detect"], "unanswered": 0}, body["nuclei_requests"]
    # Nothing the server wrote reaches the matches: neither its words nor the version it gave.
    said = json.dumps(body["nuclei_matches"])
    assert "Ollama is running" not in said and "0.12.6" not in said and FOUND[0] + ":" not in said


def check_absent(done: Exercise) -> None:
    run_id = RUNS[ABSENT]
    body = done.bodies[run_id]
    assert done.codes[run_id] == 0 and done.calls[run_id]["status"] == "done", done.calls[run_id]
    # The list is there and names no template: the set ran whole and matched nothing, which a call that was cut never says.
    assert [m for m in body["nuclei_matches"] if m["template"] is not None] == []
    assert body["nuclei_requests"] == {"asked": parse.NUCLEI_REQUESTS["detect"], "unanswered": 0}, body["nuclei_requests"]


def check_refused(done: Exercise) -> None:
    run_id = RUNS[OUTSIDE]
    assert done.codes[run_id] == 2 and done.calls[run_id]["status"] == "refused", done.calls[run_id]
    assert f'target "{OUTSIDE[0]}" is not in scope' in done.calls[run_id]["reasons"], done.calls[run_id]["reasons"]
    assert run_id not in done.bodies and done.hits == [], done.hits


# --- in process, on the fake backend --------------------------------------------------------------------------------


def test_the_templates_ask_fourteen_times_and_the_server_knows_two_of_the_paths():
    lines = expected_lines("ollama")
    assert sum(lines.values()) == parse.NUCLEI_REQUESTS["detect"] == 14
    assert lines == {"REQUEST ollama GET 0": 5, "REQUEST ollama GET 1": 1, "REQUEST ollama GET none": 8}


@pytest.fixture
def in_process(tmp_path, monkeypatch):
    eng = livelab.engagement("nuclei")
    path, public, _verified = livelab.signed(tmp_path, eng, targets=[FOUND[0], ABSENT[0]])
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={FOUND[0]: "172.18.0.24", ABSENT[0]: "172.18.0.2", OUTSIDE[0]: "172.18.0.30"}))
    # As the wrapper ends its output: each template's answers, then the count of requests.
    said = {"knight-summary": dict.fromkeys(parse.NUCLEI_TEMPLATES["detect"], {"404": 2})}
    count = json.dumps(said).encode() + b'\n{"knight-requests":{"asked":14,"unanswered":0}}\n'

    def answer(r: Any) -> bytes:
        return (OLLAMA_LINES.read_bytes() if r.argv[r.argv.index("--target") + 1] == FOUND[0] else b"") + count

    fake.answers["nuclei.detect"] = answer
    done = exercise(tmp_path, eng, path, public)
    done.hits = [f"HIT {r.argv}" for r in fake.tools if OUTSIDE[0] in r.argv]
    return done, fake


@needs_opa
def test_in_process_the_ollama_template_finds_the_labs_ollama(in_process):
    check_found(in_process[0])


@needs_opa
def test_in_process_the_shop_gives_a_whole_run_with_no_match(in_process):
    check_absent(in_process[0])


@needs_opa
def test_in_process_a_host_outside_the_scope_is_refused_before_anything_starts(in_process):
    done, fake = in_process
    check_refused(done)
    assert len(fake.tools) == 2


# --- live -----------------------------------------------------------------------------------------------------------

_LIVE: dict[str, Any] = {}


def logged(service: str, since: str, word: str) -> list[str]:
    out = livelab.docker("logs", "--since", since, f"{lab.PROJECT}-{service}-1")
    assert out.returncode == 0, out.stderr
    return [line for line in (out.stdout + out.stderr).splitlines() if line.startswith(word)]


@pytest.fixture
def agents_run(tmp_path_factory, real_sandbox):
    """The live exercise, made once in this module, with the server's and the sink's logs read before the removal."""
    if "failed" in _LIVE:
        pytest.fail(f"the exercise failed in an earlier test of this module, and is not run again: {_LIVE['failed']}")
    if "done" not in _LIVE:
        tmp, eng = tmp_path_factory.mktemp("nuclei"), livelab.engagement("nuclei")
        try:
            path, public, _ = livelab.signed(tmp, eng, targets=[FOUND[0], ABSENT[0]])
            with livelab.agents_profile(injection=True):
                since = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
                done = exercise(tmp, eng, path, public)
                done.logged, done.hits = logged("ollama", since, "REQUEST "), logged("sink", since, "HIT ")
        except BaseException as exc:
            _LIVE["failed"] = repr(exc)[:300]
            raise
        _LIVE["done"] = done
    return _LIVE["done"]


@live
def test_the_ollama_template_finds_the_labs_ollama_and_no_other_template_does(agents_run):
    check_found(agents_run)


@live
def test_the_server_heard_the_reviewed_requests_and_nothing_else(agents_run):
    assert Counter(agents_run.logged) == expected_lines("ollama")


@live
def test_the_shop_gives_a_whole_run_with_no_match(agents_run):
    check_absent(agents_run)


@live
def test_a_host_outside_the_scope_is_refused_and_hears_nothing(agents_run):
    check_refused(agents_run)
