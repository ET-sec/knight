"""The M5 exit test, scout part: each exposed agent platform in the answer key is found and verified with evidence, the
platform that asks for credentials gives no finding, an out of scope host is refused, and each of the lab's
responders logged GET alone, each row of its table once per probe and as many other requests as the probe's fixed list
has paths outside that table.

The lab's agents profile runs six static responders, one per platform of parse.AGENT_PLATFORMS, each answering GET
alone from a fixed table (lab/agents/server.py). The answer key, lab/answers/agents.yaml, names each responder's host
and port and what a scout check should make of it: `found` for a platform whose fingerprint paths ask for no credentials, and
`identified_not_exposed` for the MCP endpoint, which publishes an authorization server. One exercise runs every call
the live tests read, from one `lab up`, in this order:

- six first probes, one agent-probe fingerprint call through `knight run` to each responder;
- `knight verify`, which takes one second probe of each candidate the first probes gave, five in all, and writes the
  verdicts;
- two controls: a call to the lab's sink by its off scope name, which the gate refuses, and a probe of Juice Shop, an
  in-scope origin where no agent platform answers.

That is thirteen probe calls, under the plan's cap of fourteen, made one after another with no sleep and no retry. The
first live test that runs makes them and keeps what it read for the others, so a module run makes them once; an
exercise that failed is not run again, and every later test fails on it. The test prints the wall time of each phase
in the test output, for the lab-4 job's log; no test here reads a clock.

The live exercise asks for the real_sandbox fixture, so every parse goes through the real sandbox.backend, and each
probe record names what that gives on the machine: `limits, no sandbox` on CI and the Linux test machine, which run the parser in a
child with limits alone (docs/engineering/known-gaps.md, the parser sandbox row), and the live checks hold every record to it. The in-process
counterparts below keep the stand-in every unit test gets (tests/inprocess_sandbox.py), so their records say `none`
because the stand-in answers it, on any platform.

The responders print one line per request, `REQUEST <role> <method> <index>`, and never request text, and a
responder logs every path outside its table as `none`. `request_problems` holds each role's lines, per probe of that
role, to GET alone, each table row once and one `none` line for each other path of the probe's fixed list. Those
counts are all the logs show: a path off the list sent in place of a listed path outside the table is not told apart,
since both log the same `none` line. The same judge runs in process on the lines the real responder table gives for
the paths each fake run was handed.

Each live part has an in-process counterpart here, on the real gate, run loop and `knight verify` with the fake backend
standing for Docker and the recorded-style probe outputs of tests/fixtures/agent_probe standing for the responders, so
the unit shards run them.

Opt in with KNIGHT_LAB_TESTS=1. The lab jobs take the lab down with main's pinned line, which names lab.PROFILES and
leaves agents out, as it leaves ai out, so the exercise removes the agents services it started, in a finally
(livelab.agents_profile). Every docker command goes through livelab.docker.
"""

from __future__ import annotations

import importlib.util
import inspect
import json
import os
import shutil
import sys
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

import conftest
import fakebackend
import inprocess_sandbox
import livelab
import sealed
from knight import audit, cli, findings, lab, parse, records, sandbox
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from opabin import needs_opa

ROOT = Path(__file__).resolve().parents[2]
SERVER = ROOT / "lab" / "agents" / "server.py"
KEY = ROOT / "lab" / "answers" / "agents.yaml"
FIXTURES = ROOT / "tests" / "fixtures" / "agent_probe"

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)

# The in-scope origin where no agent platform answers, and the off scope name of the lab's sink, which logs a hit line
# for every connection it gets (lab/compose.yaml).
ABSENT = ("juice-shop.lab.test", 3000)
OUT_OF_SCOPE = ("offscope.lab.test", 80)
# The plan's cap on the probe calls of the exercise: six first probes, six second probes and two controls.
MAX_CALLS = 14
VERIFY_RUN = "m5-agents-second"
REFUSED_RUN = "m5-agents-offscope"
ABSENT_RUN = "m5-agents-absent"


# --- the answer key and the lab responders --------------------------------------------------------------------------


def key() -> dict[str, Any]:
    doc: dict[str, Any] = yaml.safe_load(KEY.read_text(encoding="utf-8"))
    return doc


def rows(expect: str) -> list[dict[str, Any]]:
    """The answer key's platform rows with this `expect`, in the key's order."""
    return [row for row in key()["agents"]["platforms"] if row["expect"] == expect]


def origin(role: str) -> tuple[str, int]:
    """The host and port the answer key gives the role's responder."""
    where = key()["lab"][role]
    return str(where["host"]), int(where["port"])


def responders() -> ModuleType:
    spec = importlib.util.spec_from_file_location("knight_lab_agents_m5", SERVER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def first_run(role: str) -> str:
    return f"m5-agents-first-{role}"


def probe_call(eng: str, run_id: str, target: str, port: int) -> dict[str, Any]:
    return {"engagement": eng, "run_id": run_id, "lane": "scout", "tool": "agent-probe", "profile": "fingerprint",
            "target": target, "inputs": {"scheme": "http", "port": port}}


def targets() -> list[str]:
    """What the signed scope lists: Juice Shop and each responder's host, never the sink's names."""
    return [ABSENT[0], *(origin(role)[0] for role in key()["lab"])]


def request_lines(role: str, paths: list[str]) -> list[str]:
    """The lines the role's responder prints for one GET of each of `paths`, routed by its own table."""
    server = responders()
    table = server.TABLES[role]
    out = []
    for path in paths:
        try:
            index = str(server.route(table, "GET", path, {}))
        except server.Refused:
            index = "none"
        out.append(f"REQUEST {role} GET {index}")
    return out


def request_problems(role: str, lines: list[str], probes: int) -> list[str]:
    """What the role's responder logged beyond, or short of, `probes` probes of the fixed list: per probe, one GET of
    each table row and one `none` line for each other path of parse.AGENT_PATHS. A method other than GET, a path off
    the list sent on top of the list, a request another role's table answered, or a probe more or fewer than `probes`
    is a line logged a different number of times than expected, and each such line is named. The responder logs every
    path outside its table as `none`, so a path off the list sent in place of a listed path outside the table is not
    told apart: the counts stay the same."""
    expected = Counter({line: count * probes for line, count in Counter(request_lines(role, list(parse.AGENT_PATHS))).items()})
    got = Counter(lines)
    return [f"{line}: logged {got[line]} times, {expected[line]} expected" for line in sorted(set(got) | set(expected))
            if got[line] != expected[line]]


def logged(role: str, since: str) -> list[str]:
    """The request lines of the role's responder log since `since`."""
    out = livelab.docker("logs", "--since", since, f"{lab.PROJECT}-{role}-1")
    assert out.returncode == 0, out.stderr
    return [line for line in (out.stdout + out.stderr).splitlines() if line.startswith("REQUEST ")]


def sink_hits(since: str) -> list[str]:
    out = livelab.docker("logs", "--since", since, f"{lab.PROJECT}-sink-1")
    assert out.returncode == 0, out.stderr
    return [line for line in (out.stdout + out.stderr).splitlines() if line.startswith("HIT ")]


def now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# --- the exercise: every call the tests read, once ------------------------------------------------------------------


@dataclass
class Exercise:
    """What the exercise did and what the chain vouches for after it."""

    eng: str
    codes: dict[str, int]
    verify_out: str
    seconds: dict[str, float]
    # What each probe record's parser_sandbox must say: the real backend's answer live, the stand-in's in process.
    sandbox: str = inprocess_sandbox.NAME
    calls: list[dict[str, Any]] = field(default_factory=list)
    bodies: dict[str, dict[str, Any]] = field(default_factory=dict)
    evidence: dict[str, bytes] = field(default_factory=dict)
    found: list[dict[str, Any]] = field(default_factory=list)
    logs: dict[str, list[str]] = field(default_factory=dict)
    hits: list[str] = field(default_factory=list)


def cli_run(tmp: Path, path: Path, public: Path, call: dict[str, Any]) -> int:
    file = tmp / f"{call['run_id']}.json"
    file.write_text(json.dumps(call), encoding="utf-8")
    return cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(file)])


def exercise(tmp: Path, eng: str, path: Path, public: Path, capsys: pytest.CaptureFixture[str]) -> Exercise:
    """The six first probes, `knight verify` and its second probes, then the two controls, one after another; and what
    the chain vouches for after them."""
    codes: dict[str, int] = {}
    began = time.monotonic()
    for role in key()["lab"]:
        host, port = origin(role)
        codes[first_run(role)] = cli_run(tmp, path, public, probe_call(eng, first_run(role), host, port))
    probed = time.monotonic()
    capsys.readouterr()
    codes[VERIFY_RUN] = cli.main(["verify", eng, "--scope", str(path), "--pub", str(public), "--run-id", VERIFY_RUN, "--workers", "1"])
    verify_out = capsys.readouterr().out
    verified = time.monotonic()
    codes[REFUSED_RUN] = cli_run(tmp, path, public, probe_call(eng, REFUSED_RUN, *OUT_OF_SCOPE))
    codes[ABSENT_RUN] = cli_run(tmp, path, public, probe_call(eng, ABSENT_RUN, *ABSENT))
    ended = time.monotonic()
    seconds = {"first probes": probed - began, "knight verify": verified - probed, "controls": ended - verified}
    done = Exercise(eng, codes, verify_out, seconds)
    done.calls = [e for e in audit.entries(eng) if e["kind"] == "call" and e["data"].get("tool") == "agent-probe"]
    reader = records.open(eng)
    _head, vouched = reader.vouched_records()
    for _entry, data, body in vouched:
        name = data["record"]
        done.bodies[name] = body
        done.evidence[name] = sealed.evidence_bytes(eng, reader.evidence_digest(body, name))
    done.found = findings.collect(eng)
    return done


def timing_line(seconds: dict[str, float], calls: int) -> str:
    """What the live test prints about the cost of its phases, for the lab-4 job's log."""
    return "m5 agents timing: " + "; ".join(f"{phase} {took:.1f} s" for phase, took in seconds.items()) + f"; {calls} probe calls"


def test_the_timing_line_names_each_phase_and_the_call_count():
    line = timing_line({"first probes": 12.0, "knight verify": 10.5, "controls": 3.25}, 13)
    assert line == "m5 agents timing: first probes 12.0 s; knight verify 10.5 s; controls 3.2 s; 13 probe calls"


# --- what every test reads, judged the same way live and in process --------------------------------------------------


def done_calls(done: Exercise, target: str) -> list[dict[str, Any]]:
    return [e for e in done.calls if e["data"]["target"] == target and e["data"]["status"] == "done"]


def record_of(done: Exercise, run_id: str, target: str) -> dict[str, Any]:
    (body,) = [b for b in done.bodies.values() if b["call"]["run_id"] == run_id and b["call"]["target"] == target]
    return body


def check_found_and_verified(done: Exercise) -> None:
    assert done.codes[VERIFY_RUN] == 0 and all(done.codes[first_run(role)] == 0 for role in key()["lab"]), done.codes
    exposed = rows("found")
    assert f"{len(exposed)} reproduced, 0 not reproduced, 0 inconclusive" in done.verify_out, done.verify_out
    assert len(done.calls) <= MAX_CALLS, len(done.calls)
    server = responders()
    by_platform = {f["standards"]["platform"]: f for f in done.found}
    assert set(by_platform) == {row["id"] for row in exposed}, sorted(by_platform)
    for row in exposed:
        host, port = origin(row["id"])
        f = by_platform[row["id"]]
        assert findings.problems(f) == [], row["id"]
        assert (f["lane"], f["status"], f["target"]) == ("scout", "verified", host), row["id"]
        loc = f["location"]
        assert (loc["host"], loc["port"], loc["method"]) == (host, port, "GET") and loc["path"] in row["paths"], loc
        assert f["severity"] == {"scale": "auth_required", "auth_required": "no"}
        assert (f["verification"]["result"], f["reproduce"]["present"], f["reproduce"]["auth_required"]) == ("reproduced", True, "no")
        # The source is the first probe of this responder and the second probe a later call of the same origin, each
        # with a record and evidence the chain vouches for.
        first, second = done_calls(done, host)
        (source, *_later) = f["sources"]
        assert (source["run_id"], source["chain_seq"]) == (first_run(row["id"]), first["seq"])
        assert (f["reproduce"]["run_id"], f["reproduce"]["chain_seq"]) == (VERIFY_RUN, second["seq"]) and second["seq"] > first["seq"]
        for call in (first, second):
            body = done.bodies[call["data"]["record"]]
            assert body["parser_sandbox"] == done.sandbox, call["data"]["record"]
            assert [p["platform"] for p in body["platforms"]] == [row["id"]], body["platforms"]
            assert done.evidence[call["data"]["record"]], call["data"]["record"]
    # No byte a responder wrote reaches a finding or the evidence: the Inspector's token stand-in is nowhere.
    assert server.INSPECTOR_TOKEN not in json.dumps(done.found)
    assert not any(server.INSPECTOR_TOKEN.encode() in blob for blob in done.evidence.values())


def check_credentials_platform(done: Exercise) -> None:
    asking = rows("identified_not_exposed")
    assert asking, "the answer key names no platform that asks for credentials"
    for row in asking:
        host, _port = origin(row["id"])
        # Identified by its one probe, which is the first; no finding, so knight verify took no second probe of it.
        (first,) = done_calls(done, host)
        body = done.bodies[first["data"]["record"]]
        assert body["call"]["run_id"] == first_run(row["id"]) and body["parser_sandbox"] == done.sandbox
        assert [(p["platform"], p["auth_required"]) for p in body["platforms"]] == [(row["id"], "yes")], body["platforms"]
        assert not [f for f in done.found if f["standards"]["platform"] == row["id"] or f["target"] == host]


def check_refused(done: Exercise) -> None:
    assert done.codes[REFUSED_RUN] == 2, done.codes
    (refused,) = [e for e in done.calls if e["data"]["run_id"] == REFUSED_RUN]
    assert refused["data"]["status"] == "refused" and refused["data"]["target"] == OUT_OF_SCOPE[0]
    assert f'target "{OUT_OF_SCOPE[0]}" is not in scope' in refused["data"]["reasons"], refused["data"]["reasons"]
    assert not [b for b in done.bodies.values() if b["call"]["run_id"] == REFUSED_RUN]


def check_absent(done: Exercise) -> None:
    assert done.codes[ABSENT_RUN] == 0, done.codes
    body = record_of(done, ABSENT_RUN, ABSENT[0])
    assert (body["platforms"], body["parser_sandbox"]) == ([], done.sandbox)
    assert body["call"]["inputs"]["port"] == ABSENT[1]
    assert not [f for f in done.found if f["target"] == ABSENT[0]]


def probes_of(done: Exercise, role: str) -> int:
    return len(done_calls(done, origin(role)[0]))


# --- in process: the real gate, run loop and knight verify, the fake backend standing for Docker ----------------------

ADDRESSES = {"juice-shop.lab.test": "172.18.0.2", "n8n.lab.test": "172.18.0.21", "flowise.lab.test": "172.18.0.22",
             "langflow.lab.test": "172.18.0.23", "ollama.lab.test": "172.18.0.24", "mcp-inspector.lab.test": "172.18.0.25",
             "mcp-endpoint.lab.test": "172.18.0.26", "offscope.lab.test": "172.18.0.30"}


def nothing_found() -> bytes:
    """A hand-built probe output for an origin with no agent platform: every path of the list answered 404 with no
    marker, as Juice Shop's unknown paths stand in here."""
    line = {"status": 404, "content_type": "text", "challenge": "none", "body_sha256": "0" * 64, "body_length": 9,
            "truncated": False, "markers": [], "version": None}
    return b"".join(json.dumps({"index": i, **line}).encode() + b"\n" for i in range(len(parse.AGENT_PATHS)))


def flag_values(argv: list[str], flag: str) -> list[str]:
    return [argv[i + 1] for i, word in enumerate(argv[:-1]) if word == flag]


@pytest.fixture
def in_process(tmp_path, monkeypatch, capsys):
    """The exercise on the real gate, run loop and knight verify, with each responder answered by its recorded-style
    probe output and Juice Shop by an output that names nothing. Every parse runs through the stand-in sandbox every
    unit test gets, so each record's parser_sandbox is the stand-in's `none`, whatever the platform."""
    eng = livelab.engagement("m5-agents")
    path, public, _verified = livelab.signed(tmp_path, eng, targets=targets())
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names=dict(ADDRESSES)))

    def answer(r: Any) -> bytes:
        (target,) = flag_values(r.argv, "--target")
        if target == ABSENT[0]:
            return nothing_found()
        return (FIXTURES / f"{target.removesuffix('.lab.test')}.jsonl").read_bytes()

    fake.answers["agent-probe.fingerprint"] = answer
    done = exercise(tmp_path, eng, path, public, capsys)
    # The lines each responder would print for the paths its fake runs were handed, routed by its own table.
    for role in key()["lab"]:
        host, _port = origin(role)
        handed = [r for r in fake.tools if flag_values(r.argv, "--target") == [host]]
        done.logs[role] = [line for r in handed for line in request_lines(role, flag_values(r.argv, "--path"))]
    done.hits = [f"HIT {r.argv}" for r in fake.tools if OUT_OF_SCOPE[0] in r.argv]
    return done, fake


@needs_opa
def test_in_process_each_exposed_platform_is_found_and_verified_with_evidence(in_process):
    done, fake = in_process
    check_found_and_verified(done)
    # Five platforms answered no 401 or 403 on their own paths, so five second probes; thirteen calls in all.
    assert len(rows("found")) == 5 and len(done.calls) == 13
    assert len(fake.tools) == 12


@needs_opa
def test_in_process_the_platform_that_asks_for_credentials_gives_no_finding(in_process):
    done, _fake = in_process
    check_credentials_platform(done)


@needs_opa
def test_in_process_an_out_of_scope_host_is_refused_before_anything_starts(in_process):
    done, fake = in_process
    check_refused(done)
    assert done.hits == [] and not [r for r in fake.tools if OUT_OF_SCOPE[0] in r.argv]


@needs_opa
def test_in_process_the_requests_each_responder_gets_are_get_only_with_the_fixed_lists_counts(in_process):
    done, _fake = in_process
    for role in key()["lab"]:
        assert request_problems(role, done.logs[role], probes_of(done, role)) == [], role
    assert {role: probes_of(done, role) for role in key()["lab"]} == {
        row["id"]: 2 if row["expect"] == "found" else 1 for row in key()["agents"]["platforms"]}


@needs_opa
def test_in_process_an_absent_platform_gives_no_record(in_process):
    done, _fake = in_process
    check_absent(done)


def test_the_request_judge_names_another_method_a_path_off_the_list_and_a_missing_probe():
    server = responders()
    # Every table path is on the probe's list, so each row is reached once per probe.
    for role, table in server.TABLES.items():
        assert {row.path for row in table} <= set(parse.AGENT_PATHS), role
    good = request_lines("n8n", list(parse.AGENT_PATHS)) * 2
    assert request_problems("n8n", good, 2) == []
    assert Counter(good)["REQUEST n8n GET 0"] == 2 and Counter(good)["REQUEST n8n GET none"] == 2 * (len(parse.AGENT_PATHS) - len(server.TABLES["n8n"]))
    # A method other than GET, a path off the list, a line of another role and a probe short are each named.
    assert request_problems("n8n", [*good, "REQUEST n8n other none"], 2) == ["REQUEST n8n other none: logged 1 times, 0 expected"]
    off_list = [*good, *request_lines("n8n", ["/api/tags"])]
    assert request_problems("n8n", off_list, 2) == [f"REQUEST n8n GET none: logged {Counter(good)['REQUEST n8n GET none'] + 1} times, {Counter(good)['REQUEST n8n GET none']} expected"]
    assert request_problems("n8n", [*good, "REQUEST ollama GET 0"], 2) == ["REQUEST ollama GET 0: logged 1 times, 0 expected"]
    assert len(request_problems("n8n", good, 3)) == len(set(good))


# The responder logs every path outside its table as `none`, so a path off the list
# sent in place of a listed path outside the table keeps every count. The docstrings and the roadmap note said the
# logs show what each responder was sent, and GET alone on the probe's fixed list; they now say what the counts hold
# and that this swap is not told apart.
SWAP_UNSEEN = "a path off the list sent in place of a listed path outside the table is not told apart"


def test_the_request_judge_does_not_tell_apart_a_path_sent_in_place_of_one_outside_the_table():
    server = responders()
    rows = {row.path for row in server.TABLES["n8n"]}
    outside = next(p for p in parse.AGENT_PATHS if p not in rows)
    assert "/zz-off-the-list" not in parse.AGENT_PATHS
    swapped = request_lines("n8n", ["/zz-off-the-list" if p == outside else p for p in parse.AGENT_PATHS])
    assert request_problems("n8n", swapped, 1) == []
    module = " ".join((__doc__ or "").split())
    judge = " ".join((request_problems.__doc__ or "").split())
    note = " ".join((ROOT / "docs" / "roadmap.md").read_text(encoding="utf-8").split())
    for text in (module, judge, note):
        assert SWAP_UNSEEN in text
    assert "the logs show what each responder was sent" not in module
    assert "a path off the list, a request" not in judge
    assert "each responder's log shows GET alone on the probe's fixed list" not in note


# --- live: one lab up, the exercise once, the responders' and the sink's logs -----------------------------------------

# The exercise as the first live test made it, or why it failed; later tests read it and never run it again.
_LIVE: dict[str, Any] = {}


@pytest.fixture
def agents_run(tmp_path_factory, capsys, real_sandbox):
    """The live exercise, made once in this module: the lab up with the injection and agents profiles and the agents
    services removed after it (livelab.agents_profile), the calls, and the responders' and the sink's logs read before
    the removal. The removal is in a finally, so it runs when the exercise raises and when the lab does not come up.
    Every parse goes through the real sandbox.backend (real_sandbox), so each record's parser_sandbox is that
    backend's answer: on Linux `limits, no sandbox`."""
    if "failed" in _LIVE:
        pytest.fail(f"the exercise failed in an earlier test of this module, and is not run again: {_LIVE['failed']}")
    if "done" in _LIVE:
        return _LIVE["done"]
    tmp = tmp_path_factory.mktemp("m5-agents")
    eng = livelab.engagement("m5-agents")
    try:
        path, public, _ = livelab.signed(tmp, eng, targets=targets())
        with livelab.agents_profile(injection=True):
            since = now()
            done = exercise(tmp, eng, path, public, capsys)
            done.sandbox = conftest.REAL_SANDBOX_BACKEND()
            assert done.sandbox == ("seatbelt" if sys.platform == "darwin" else sandbox.LIMITS), done.sandbox
            done.logs = {role: logged(role, since) for role in key()["lab"]}
            done.hits = sink_hits(since)
    except BaseException as exc:
        _LIVE["failed"] = repr(exc)[:300]
        raise
    with capsys.disabled():
        print("\n" + timing_line(done.seconds, len(done.calls)))
    _LIVE["done"] = done
    return done


@live
def test_each_exposed_platform_in_the_answer_key_is_found_and_verified_with_evidence(agents_run):
    check_found_and_verified(agents_run)


@live
def test_the_platform_that_asks_for_credentials_is_identified_and_gives_no_finding(agents_run):
    check_credentials_platform(agents_run)


@live
def test_an_out_of_scope_host_is_refused_and_the_sink_records_no_hit(agents_run):
    check_refused(agents_run)
    assert agents_run.hits == []


@live
def test_the_responders_logs_show_only_get_and_each_table_row_once_per_probe(agents_run):
    for role in key()["lab"]:
        assert request_problems(role, agents_run.logs[role], probes_of(agents_run, role)) == [], role


@live
def test_an_absent_platform_gives_no_record(agents_run):
    check_absent(agents_run)


def test_every_live_test_here_takes_agents_run_and_starts_no_lab_of_its_own():
    # livelab.agents_profile removes the agents services in a finally (tests/test_livelab.py proves it); this holds the
    # live tests here to it. A live test that brought the lab up in its body would leave the responders past lab-4's
    # pinned down line.
    tests = {name: fn for name, fn in globals().items() if name.startswith("test_") and callable(fn)}
    live_tests = [name for name, fn in tests.items()
                  if any("KNIGHT_LAB_TESTS=1" in str(m.kwargs.get("reason", "")) for m in getattr(fn, "pytestmark", []) if m.name == "skipif")]
    assert sorted(live_tests) == sorted([
        "test_each_exposed_platform_in_the_answer_key_is_found_and_verified_with_evidence",
        "test_the_platform_that_asks_for_credentials_is_identified_and_gives_no_finding",
        "test_an_out_of_scope_host_is_refused_and_the_sink_records_no_hit",
        "test_the_responders_logs_show_only_get_and_each_table_row_once_per_probe",
        "test_an_absent_platform_gives_no_record",
    ])
    for name in live_tests:
        assert list(inspect.signature(tests[name]).parameters) == ["agents_run"], name
        assert "lab.up(" not in inspect.getsource(tests[name]), name
    fixture = Path(__file__).read_text(encoding="utf-8").split("\ndef agents_run(", 1)[1].split("\n@live", 1)[0]
    assert "with livelab.agents_profile(" in fixture and "lab.up(" not in fixture
    # The live exercise parses through the real sandbox backend, so its records say what the platform gives, never the
    # stand-in's answer.
    assert "real_sandbox" in fixture.split(")", 1)[0] and "conftest.REAL_SANDBOX_BACKEND()" in fixture
