"""nuclei's detect list against the bundled lab: it finds what stands there, it stops at a port nobody answers, and a host the
scope does not name is refused before anything starts.

The lab's agents profile runs a small static server that answers as Ollama does (lab/agents/server.py), so Knight's own template
knight-agent-ollama must name it. Juice Shop is what the makers' template owasp-juice-shop-detect looks for, so that one must match
there. On a port of the Ollama host where nothing listens every request is lost, so the run must end after 20 of them, long before the
list is through, and never read as clean. The lab's sink has a name the scope does not list; the gate refuses a call to it, and
the sink, which logs every connection it gets, logs none.

One exercise makes the four calls through `knight run`, from one lab up. The first live test that runs makes it and keeps what
it read for the others; one that failed is not made again. What the target heard comes from the server's own log, one line a
request: exactly as many as Knight's record says nuclei sent, so no update check, no second look and no other request reached it.

Each live test has a counterpart in process, on the real gate, run loop and parser, with the fake backend for Docker and the lines
nuclei's image printed against a listener of its own (tests/fixtures/nuclei/detect-ollama.jsonl) for the server.

Opt in with KNIGHT_LAB_TESTS=1. livelab.agents_profile removes the agents services in a finally.
"""

from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

import fakebackend
import livelab
from knight import audit, cli, lab, nuclei_list, records
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from opabin import needs_opa

ROOT = Path(__file__).resolve().parents[2]
OLLAMA_LINES = ROOT / "tests" / "fixtures" / "nuclei" / "detect-ollama.jsonl"

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)

FOUND, SHOP, CLOSED, OUTSIDE = ("ollama.lab.test", 8080), ("juice-shop.lab.test", 3000), ("ollama.lab.test", 8099), ("offscope.lab.test", 80)
RUNS = {FOUND: "nuclei-ollama", SHOP: "nuclei-shop", CLOSED: "nuclei-closed", OUTSIDE: "nuclei-outside"}
TEMPLATE, SHOP_TEMPLATE = "knight-agent-ollama", "owasp-juice-shop-detect"
PICKED = len(nuclei_list.picked("detect", "all"))
IDS_RUN = "nuclei-ids"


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
    for _entry, _data, body in records.open(eng).vouched_records(statuses=("done", "failed"))[1]:
        done.bodies[body["call"]["run_id"]] = body
    return done


def by_ids(tmp: Path, eng: str, path: Path, public: Path, done: Exercise) -> None:
    """One more call at the shop, for two templates by their ids: what a fresh call of knight verify asks."""
    file = tmp / f"{IDS_RUN}.json"
    file.write_text(json.dumps({"engagement": eng, "run_id": IDS_RUN, "lane": "infra", "tool": "nuclei", "profile": "detect", "target": SHOP[0],
                                "inputs": {"scheme": "http", "port": SHOP[1], "checks": f"{SHOP_TEMPLATE},{TEMPLATE}"}}), encoding="utf-8")
    done.codes[IDS_RUN] = cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(file)])
    done.bodies |= {body["call"]["run_id"]: body for _entry, _data, body in records.open(eng).vouched_records(statuses=("done", "failed"))[1]}


# --- what every test reads, judged the same way live and in process -------------------------------------------------


def matched(body: dict[str, Any]) -> set[str]:
    return {m["template"] for m in body["nuclei_matches"] if m["template"] is not None}


def check_whole(done: Exercise, place: tuple[str, int], template: str) -> None:
    run_id = RUNS[place]
    body = done.bodies[run_id]
    assert done.codes[run_id] == 0 and done.calls[run_id]["status"] == "done", done.calls[run_id]
    assert template in matched(body), matched(body)
    assert all(m["target"] == place[0] for m in body["nuclei_matches"])
    assert body["origin"] == {"scheme": "http", "port": place[1]} and body["assets"] is None
    # Every check of the list came to its turn, and every request got an answer.
    said = body["nuclei_requests"]
    assert (said["picked"], said["reached"], said["unanswered"], said["over"], said["stopped"]) == (PICKED, PICKED, 0, False, None), said
    # Nothing the server wrote reaches the matches, neither its words nor its address.
    text = json.dumps(body["nuclei_matches"])
    assert "Ollama is running" not in text and "0.12.6" not in text and place[0] + ":" not in text and "http://" not in text


def check_closed(done: Exercise) -> None:
    run_id = RUNS[CLOSED]
    body = done.bodies[run_id]
    assert done.codes[run_id] != 0 and done.calls[run_id]["status"] == "failed", done.calls[run_id]
    assert any(reason.startswith("inconclusive: nuclei sent ") for reason in body["reasons"]), body["reasons"]
    said = body["nuclei_requests"]
    # Twenty in a row, and the few nuclei sent before it was stopped; nothing like the whole list.
    assert said["stopped"] == "silent" and 20 <= said["asked"] == said["unanswered"] < 500 and said["reached"] < PICKED, said
    assert body.get("nuclei_matches") is None


def check_refused(done: Exercise) -> None:
    run_id = RUNS[OUTSIDE]
    assert done.codes[run_id] == 2 and done.calls[run_id]["status"] == "refused", done.calls[run_id]
    assert f'target "{OUTSIDE[0]}" is not in scope' in done.calls[run_id]["reasons"], done.calls[run_id]["reasons"]
    assert run_id not in done.bodies and done.hits == [], done.hits


# --- in process, on the fake backend --------------------------------------------------------------------------------


@pytest.fixture
def in_process(tmp_path, monkeypatch):
    eng = livelab.engagement("nuclei")
    path, public, _verified = livelab.signed(tmp_path, eng, targets=[FOUND[0], SHOP[0]])
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={FOUND[0]: "172.18.0.24", SHOP[0]: "172.18.0.2", OUTSIDE[0]: "172.18.0.30"}))

    def answer(r: Any) -> bytes:
        def ends(asked: int, unanswered: int, reached: int, stopped: str | None, codes: dict[str, int] | None) -> bytes:
            run = {"picked": PICKED, "reached": reached, "lost": unanswered, "short": 0, "over": False, "stopped": stopped, "firewall": False, "codes": codes}
            lines = [{"knight-summary": run}, {"knight-requests": {"asked": asked, "unanswered": unanswered}}]
            return b"".join(json.dumps(line, separators=(",", ":")).encode() + b"\n" for line in lines)

        target, port = (r.argv[r.argv.index(flag) + 1] for flag in ("--target", "--port"))
        if int(port) == CLOSED[1]:
            return ends(22, 22, 22, "silent", None)
        line = json.loads(OLLAMA_LINES.read_bytes().splitlines()[0])
        shop = line | {"template-id": SHOP_TEMPLATE, "matched-at": "http://juice-shop.lab.test:3000/"}
        said = OLLAMA_LINES.read_bytes() if target == FOUND[0] else json.dumps(shop).encode() + b"\n"
        return said + ends(4500, 0, PICKED, None, {"200": 10, "404": 4490})

    fake.answers["nuclei.detect"] = answer
    done = exercise(tmp_path, eng, path, public)
    done.hits = [f"HIT {r.argv}" for r in fake.tools if OUTSIDE[0] in r.argv]
    return done, fake


@needs_opa
def test_in_process_the_ollama_template_finds_the_labs_ollama(in_process):
    check_whole(in_process[0], FOUND, TEMPLATE)


@needs_opa
def test_in_process_the_shops_own_template_finds_the_shop(in_process):
    check_whole(in_process[0], SHOP, SHOP_TEMPLATE)


@needs_opa
def test_in_process_a_port_nobody_answers_ends_the_run_early_and_is_never_clean(in_process):
    check_closed(in_process[0])


@needs_opa
def test_in_process_a_host_outside_the_scope_is_refused_before_anything_starts(in_process):
    done, fake = in_process
    check_refused(done)
    assert len(fake.tools) == 3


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
            path, public, _ = livelab.signed(tmp, eng, targets=[FOUND[0], SHOP[0]])
            with livelab.agents_profile(injection=True):
                since = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
                done = exercise(tmp, eng, path, public)
                by_ids(tmp, eng, path, public, done)
                done.logged, done.hits = logged("ollama", since, "REQUEST "), logged("sink", since, "HIT ")
        except BaseException as exc:
            _LIVE["failed"] = repr(exc)[:300]
            raise
        _LIVE["done"] = done
    return _LIVE["done"]


@live
def test_the_ollama_template_finds_the_labs_ollama(agents_run):
    check_whole(agents_run, FOUND, TEMPLATE)


@live
def test_the_server_heard_what_the_record_counts_and_nothing_else(agents_run):
    asked = agents_run.bodies[RUNS[FOUND]]["nuclei_requests"]["asked"]
    assert len(agents_run.logged) == asked > 4000, (len(agents_run.logged), asked)
    # Nearly all are GET; the server writes any other method as `other`, and the list's only other one is HEAD.
    assert all(line.startswith(("REQUEST ollama GET ", "REQUEST ollama other ")) for line in agents_run.logged)


@live
def test_the_shops_own_template_finds_the_shop(agents_run):
    check_whole(agents_run, SHOP, SHOP_TEMPLATE)


@live
def test_a_call_for_two_templates_by_their_ids_runs_those_two_and_no_other(agents_run):
    body = agents_run.bodies[IDS_RUN]
    said, most = body["nuclei_requests"], nuclei_list.requests(nuclei_list.picked("detect", f"{SHOP_TEMPLATE},{TEMPLATE}"))
    assert agents_run.codes[IDS_RUN] == 0 and matched(body) == {SHOP_TEMPLATE}, body
    assert (said["picked"], said["reached"], said["unanswered"], said["over"]) == (2, 2, 0, False) and 0 < said["asked"] <= most, said


@live
def test_a_port_nobody_answers_ends_the_run_early_and_is_never_clean(agents_run):
    check_closed(agents_run)


@live
def test_a_host_outside_the_scope_is_refused_and_hears_nothing(agents_run):
    check_refused(agents_run)
