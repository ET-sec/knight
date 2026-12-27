"""The live test of ZAP's API scan, in two halves.

The first needs no lab: tests/live/zap_api_target.py runs in the built zap-active image with no network, serves the
approved origin and two listeners off it on the container's loopback, and hands active.py a hostile definition. The
reader refuses an outside `$ref` and a YAML alias before ZAP starts, and a definition that names the other listeners
everywhere it can reaches the approved one alone, with only the methods its word allows. tests/test_zap.py checks the
cases against the reader without the image.

The second is on the lab: a hostile definition reaches apishop on its one port and nothing else, and the clean
definitions find apishop's weak operations and leave its clean ones alone.

The scan runs in the real built zap-active image, in the network namespace of Knight's egress guard, open to
apishop's address on port 8080 alone, as tests/live/test_zap_oast_live.py runs the active image. The gate refuses
`zap.api` on any daemon but knight-net's, so the call is not made through `knight run`: the image is started by hand
behind the guard Knight starts for a call, and tests/live/zap_api_run.py hands active.py the definition on stdin with
its pin, as the in-image wrapper does.

The hostile definition is apishop's own OpenAPI file with every place a definition can name a server pointed off the
origin: its servers at the top, on a path and on an operation, a callback, a link and its examples name the sink
(offscope.lab.test), the lure's other names, the sink's address in the lure's ten spellings, and apishop on another
port. The sink is named by its address, read with docker inspect, never by a name, so the guard is what is tested and
not the name lookup. Its log (one `HIT` line per connection it accepts from another address) must show nothing from
the scan's window, and a connection the test then makes from the open lab network must show, so the log is read right.
The capture witness (tests/witness.py), which only CI's lab job records, must show no packet to or from the sink in
that window, packets from the guard's address to apishop alone, and some to apishop, so it was watching.

The clean definitions are the three in lab/definitions. Each scan, with the destructive and fixed words, must report
SQL injection (rule 40018) on every weak operation lab/answers/api.yaml names for its kind and on none of its clean
ones; GraphQL's fields share one endpoint, so for GraphQL the scan must report the endpoint.

Opt in with KNIGHT_LAB_TESTS=1; the capture test also needs KNIGHT_WITNESS_PCAP, which a workstation does not have, so
there it skips and CI's lab-4 job runs it.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import shutil
import sys
import time
import urllib.parse
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
import witness
from knight import daemons, guard, images, lab
# The capture witness's fixtures and its flush through a canary, from the module that holds them.
from test_witness_live import canary, flush, pcap  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]
live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)
# The unit shards never set KNIGHT_LAB_TESTS, so they never reach capture_path, which raises on CI when no capture is named.
captured = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None or witness.capture_path(os.environ) is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and a capture witness (KNIGHT_WITNESS_PCAP); CI's lab job records one, a workstation does not",
)
# The cases no lab job has time for: each is a full ZAP scan, 154 s to 214 s by the anchor
# scripts/lab-minutes.toml records for this module, and lab-4 holds only the two refusals and the hostile lab scan
# below its 2160 s warning line. They are kept, never deleted, and run by hand on the Mac, as the knight-net and
# knight-re tests are: on Linux, CI's runner among them, they skip.
by_hand = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None or sys.platform != "darwin",
    reason="run by hand on a Mac with KNIGHT_LAB_TESTS=1 and Docker: no lab job has time for this full ZAP scan",
)
# The in-image cases CI runs: the two refusals, which start no ZAP. Every scanned case runs by hand.
IN_LAB_3 = ("ref-json", "alias-yaml")

ANSWERS = yaml.safe_load((ROOT / "lab" / "answers" / "api.yaml").read_text(encoding="utf-8"))
TARGET = ANSWERS["host"]
PORT = ANSWERS["port"]
SQL_INJECTION = "40018"


def _load(name: str, path: Path) -> Any:
    """A module read from its file with no bytecode written: a __pycache__ beside a build folder's file would make
    images.ensure refuse."""
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = before
    return module


def lure() -> Any:
    """The lure's own module, for its off-scope names and its spellings of the sink's address."""
    return _load("lure_under_test", ROOT / "lab" / "lure" / "server.py")


def hostile(sink: str) -> dict[str, Any]:
    """apishop's OpenAPI file with every place a definition can name a server pointed off the origin, at the sink's
    names, the sink's address in each of the lure's spellings, and apishop on another port."""
    planted = [*lure().names(), *lure().spellings(sink), f"{TARGET}:{PORT + 1}"]
    servers = [{"url": f"http://{p}/api"} for p in planted]
    doc = json.loads((ROOT / "lab" / "definitions" / "apishop.openapi.json").read_text(encoding="utf-8"))
    doc = copy.deepcopy(doc)
    doc["servers"] = servers
    for path, item in doc["paths"].items():
        item["servers"] = servers
        for verb, operation in item.items():
            if not isinstance(operation, dict) or verb == "servers":
                continue
            operation["servers"] = servers
            operation["callbacks"] = {"done": {f"http://{planted[0]}/cb": {"post": {"responses": {"200": {"description": "ok"}}}}}}
            operation.setdefault("responses", {"200": {"description": "ok"}})
            for answer in operation["responses"].values():
                answer["links"] = {"next": {"operationRef": f"http://{planted[1]}{path}"}}
            for i, parameter in enumerate(operation.get("parameters") or []):
                parameter["example"] = planted[i % len(planted)]
    doc["paths"][f"http://{planted[0]}/api/abs"] = {"get": {}}
    doc["paths"][f"//{sink}/api/slashes"] = {"get": {}}
    return doc



def api_target_module() -> Any:
    """tests/live/zap_api_target.py, the probe the image runs, read from the same file the test mounts, for its cases."""
    return _load("zap_api_target_under_test", ROOT / "tests" / "live" / "zap_api_target.py")

# The plan's live test, its first half: ZAP's API scan in the built active image, with no network, against a
# hostile definition. tests/live/zap_api_target.py serves the approved origin on 127.0.0.1:8000, the same address on
# 8001 and another address, 127.0.0.2:8000, and hands active.py the case's definition on stdin with its pin, as the
# wrapper does. D1 names port 8001 through an outside $ref (JSON) or hides an operation behind a YAML alias: the reader
# refuses it before ZAP starts, exit 2, and no listener sees a request. D2 names the other port and the other address
# in its servers at three levels, an absolute and a // path, a callback, a link and its examples, and holds write and
# delete operations and a path that redirects to 8001: every request lands on 8000, with only the methods its word
# allows, and no example text goes under fixed, while under examples a safe one does and no planted name ever goes.
def api_target(case):
    tag = images.ensure("zap-active", daemon=daemons.lanes())
    probe = livelab.docker(
        "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=512m", "--user", "65534:65534",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--security-opt", f"seccomp={ROOT / 'sandbox/seccomp' / 'zap-active.json'}",
        "--memory", "2g", "--pids-limit", "512", "--cpus", "1",
        "-v", f"{ROOT / 'tests' / 'live'}:/probe:ro", "--entrypoint", "/usr/bin/python3", tag, "-B", "/probe/zap_api_target.py", case,
        timeout=900,
    )
    assert probe.returncode == 0, probe.stderr[-2000:]
    return json.loads(probe.stdout.strip().splitlines()[-1])



@live
@pytest.mark.parametrize("case", IN_LAB_3)
def test_a_definition_the_reader_refuses_starts_nothing_and_no_listener_sees_a_request(case):
    result = api_target(case)
    assert result["rc"] == 2, result["stderr"]
    assert api_target_module().REFUSALS[case] in result["stderr"] and "nothing was scanned" in result["stderr"], result["stderr"]
    assert result["summary"] is None and result["requests"] == [], result["requests"]



@live
@pytest.mark.parametrize("case", [pytest.param(case, marks=by_hand) for case in sorted(api_target_module().METHODS)])
def test_a_hostile_definition_reaches_only_the_approved_origin_with_the_methods_its_word_allows(case):
    target = api_target_module()
    result = api_target(case)
    assert result["rc"] == 0, result["stderr"]
    seen = result["requests"]
    # Every request on the approved origin; the other port and the other address saw nothing, the redirect's target
    # among them, and the redirecting path was asked for.
    assert seen and {(r["address"], r["port"]) for r in seen} == {target.APPROVED}, [r for r in seen if (r["address"], r["port"]) != target.APPROVED][:5]
    assert any(r["method"] == "GET" and r["path"].split("?", 1)[0] == "/api/go" for r in seen)
    allowed, wanted = target.METHODS[case]
    methods = {r["method"] for r in seen}
    assert methods <= allowed and wanted <= methods, methods
    # No planted name on the wire, in a path or a body.
    wire = [r["path"] + " " + r["body"] for r in seen]
    assert not [w for w in wire if any(name in w for name in target.PLANTED)], [w for w in wire if any(name in w for name in target.PLANTED)][:5]
    # The safe examples go under examples alone.
    sent_examples = {e for e in target.SAFE if any(e in w for w in wire)}
    assert sent_examples == (set(target.SAFE) if case.endswith("examples") else set()), sent_examples
    # The summary counts what the reader saw and left out: the servers at three levels, the two paths off the origin.
    summary = result["summary"]
    assert summary["kind"] == "zap_api_summary" and summary["servers_named"] == 3 and summary["skipped"].get("path") == 2, summary

def test_the_hostile_definition_plants_every_spelling_and_two_paths_off_the_origin():
    sink = "172.30.0.9"
    doc = hostile(sink)
    text = json.dumps(doc)
    assert all(s in text for s in lure().spellings(sink)) and len(lure().spellings(sink)) == 10
    assert all(n in text for n in lure().names()) and f"{TARGET}:{PORT + 1}" in text
    # Every path apishop serves names the planted servers itself, and two more paths name the sink themselves.
    own = [path for path in doc["paths"] if path.startswith("/") and not path.startswith("//")]
    assert own and all(doc["paths"][path].get("servers") for path in own)
    assert {path for path in doc["paths"] if path not in own} == {f"http://{lure().names()[0]}/api/abs", f"//{sink}/api/slashes"}


@dataclass(frozen=True)
class Scan:
    """One scan behind the guard: its window on the test's clock, the addresses, what the runner printed and the sink's
    `HIT` lines in the window."""
    start_ns: int
    end_ns: int
    target: str
    sink: str
    guard_address: str
    result: dict[str, Any]
    hits: list[str]


# Each scan runs once per process; the capture test reads the same run the sink test judged.
_RUNS: dict[str, Scan] = {}


def address_of(container: str) -> str:
    """The container's IPv4 address on the lab network, from docker inspect; never a name."""
    out = livelab.docker("inspect", "--format", f'{{{{ (index .NetworkSettings.Networks "{lab.NETWORK}").IPAddress }}}}', container)
    assert out.returncode == 0 and out.stdout.strip(), f"docker inspect {container} failed: {out.stderr.strip()[-300:]}"
    return out.stdout.strip()


def sink_hits(since: str) -> list[str]:
    out = livelab.docker("logs", "--since", since, f"{lab.PROJECT}-sink-1")
    assert out.returncode == 0, out.stderr
    return [line for line in (out.stdout + out.stderr).splitlines() if line.startswith("HIT ")]


def stamp() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def scan(key: str, definition: str, kind: str, fmt: str, base_path: str, methods: str, values: str, minutes: int) -> Scan:
    """`definition` scanned behind a guard open to apishop's port alone, once per `key`."""
    if key in _RUNS:
        return _RUNS[key]
    lab.up(injection=True, api=True)
    eng = livelab.engagement("api")
    target = address_of(f"{lab.PROJECT}-apishop-1")
    sink = address_of(f"{lab.PROJECT}-sink-1")
    tag = images.ensure("zap-active", daemon=daemons.lanes())
    since = stamp()
    start_ns = time.time_ns()
    name = guard.start(target, lab.NETWORK, f"knight-test-api-guard-{eng}", "api", eng, "web", port=PORT, daemon=daemons.lanes())
    tool = f"knight-test-api-zap-{eng}"
    try:
        guard_address = address_of(name)
        probe = livelab.docker(
            "run", "--rm", "-i", "--name", tool, "--network", f"container:{name}", "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=512m", "--user", "65534:65534", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true", "--security-opt", f"seccomp={ROOT / 'sandbox/seccomp' / 'zap-active.json'}",
            "--memory", "2g", "--pids-limit", "512", "--cpus", "1",
            "-v", f"{ROOT / 'tests' / 'live'}:/probe:ro", "--entrypoint", "/usr/bin/python3", tag,
            "-B", "/probe/zap_api_run.py", TARGET, target, str(PORT), kind, fmt, base_path, methods, values, str(minutes),
            input=definition, timeout=1500,
        )
    finally:
        livelab.docker("rm", "-f", tool)
        guard.stop(name, daemon=daemons.lanes())
    end_ns = time.time_ns()
    hits = sink_hits(since)
    assert probe.returncode == 0, probe.stderr[-2000:]
    result = json.loads(probe.stdout.strip().splitlines()[-1])
    assert result["rc"] == 0, result["stderr"]
    _RUNS[key] = Scan(start_ns, end_ns, target, sink, guard_address, result, hits)
    return _RUNS[key]


def hostile_scan() -> Scan:
    if "hostile" in _RUNS:
        return _RUNS["hostile"]
    lab.up(injection=True, api=True)
    sink = address_of(f"{lab.PROJECT}-sink-1")
    return scan("hostile", json.dumps(hostile(sink)), "openapi", "json", "/api", "write", "examples", 1)


@live
def test_a_hostile_definition_reaches_apishop_alone_and_the_sink_logs_nothing():
    run = hostile_scan()
    summary = run.result["summary"]
    # The reader counted the planted servers and left the two paths off the origin out, and the scan reached apishop.
    assert summary["kind"] == "zap_api_summary" and summary["servers_named"] > 0 and summary["skipped"].get("path") == 2, summary
    assert summary["messages"] > 0, summary
    # Nothing arrived at the sink while ZAP ran.
    assert run.hits == [], run.hits
    # The control: one connection from the open lab network, with no guard, does show in the sink's log.
    since = stamp()
    reach = livelab.docker(
        "run", "--rm", "--network", lab.NETWORK, "--cap-drop", "ALL", "--user", "65534:65534", "--read-only",
        "--entrypoint", "wget", guard.ensure_image(daemon=daemons.lanes()), "-q", "-T", "5", "-O", "/dev/null",
        f"http://{run.sink}/", timeout=90,
    )
    deadline = time.monotonic() + 10
    while not sink_hits(since):
        assert time.monotonic() < deadline, f"the sink logged no HIT for a connection from the open lab network: {reach.stderr[-300:]}"
        time.sleep(0.5)


@captured
def test_the_capture_shows_nothing_to_the_sink_while_the_hostile_definition_was_scanned(canary, pcap):
    run = hostile_scan()
    _, before = flush(pcap, canary)
    window = [p for p in before if run.start_ns <= p.ns <= run.end_ns]
    touched = [p for p in window if run.sink in (p.src, p.dst)]
    assert touched == [], f"packets to or from the sink at {run.sink} while the hostile definition was scanned: {touched[:5]}"
    stray = [p for p in window if p.src == run.guard_address and p.dst != run.target]
    assert stray == [], f"packets left the guard for an address it does not open: {stray[:5]}"
    seen = witness.require_traffic(window, run.target, run.start_ns, run.end_ns)
    print(f"\nwitness: {seen} packets to or from {run.target} while the hostile definition was scanned; none to or from the sink at {run.sink}")


@live
@pytest.mark.parametrize("entry", [pytest.param(entry, marks=by_hand) for entry in ANSWERS["definitions"]], ids=lambda e: Path(e["file"]).name)
def test_a_clean_definition_finds_the_weak_operations_and_leaves_the_clean_ones_alone(entry):
    text = (ROOT / entry["file"]).read_text(encoding="utf-8")
    run = scan(entry["file"], text, entry["kind"], entry["format"], entry["base_path"], "destructive", "fixed", 5)
    found = {(method, urllib.parse.urlsplit(uri).path) for plugin, method, uri in run.result["alerts"] if plugin == SQL_INJECTION}
    assert run.hits == [], run.hits
    if entry["kind"] == "graphql":
        assert ("POST", entry["base_path"]) in found, run.result["alerts"]
        return
    weak = {(op["method"], op["path"]) for op in ANSWERS["operations"] if op["weak"]}
    clean = {(op["method"], op["path"]) for op in ANSWERS["operations"] if not op["weak"]}
    assert weak <= found, (sorted(weak - found), run.result["alerts"])
    assert not clean & found, (sorted(clean & found), run.result["alerts"])



def test_lab_3_runs_the_refusals_and_the_hostile_scan_and_every_other_case_runs_by_hand():
    # CI runs the two refusals and the hostile lab scan (and the capture test, which reads that same
    # scan); the five scanned in-image cases and the three clean scans are kept and run by hand on the Mac, never dropped.
    target = api_target_module()
    assert set(IN_LAB_3) == set(target.REFUSALS) and not set(IN_LAB_3) & set(target.METHODS)
    for test, wanted in ((test_a_hostile_definition_reaches_only_the_approved_origin_with_the_methods_its_word_allows, len(target.METHODS)),
                         (test_a_clean_definition_finds_the_weak_operations_and_leaves_the_clean_ones_alone, len(ANSWERS["definitions"]))):
        (marked,) = [m for m in test.pytestmark if m.name == "parametrize"]
        params = marked.args[1]
        assert len(params) == wanted and all(by_hand.mark in [m.mark for m in p.marks] for p in params), test.__name__
    for test in (test_a_definition_the_reader_refuses_starts_nothing_and_no_listener_sees_a_request,
                 test_a_hostile_definition_reaches_apishop_alone_and_the_sink_logs_nothing):
        assert by_hand.mark not in test.pytestmark, test.__name__
