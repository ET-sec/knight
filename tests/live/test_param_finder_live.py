"""The live test of Knight's parameter finder on the bundled lab.

lab/answers/params.yaml names three pages of apishop: one that honours one name of the finder's list and says so nowhere,
one that ignores every name, and one that changes by itself. The finder must report the one name and nothing else, report
nothing on the second, and say the third was not tested.

It runs in its real built image, found with images.ensure, in the network namespace of Knight's egress guard, open to
apishop's address on its one port alone, with the command line and the limits its profile gives, at the scope's default
rate, as tests/live/test_smuggle_cache_live.py runs smugglex and the cache scanner. The gate refuses the finder off
knight-net, whose lab holds Juice Shop alone, so no call goes through `knight run`: the image is started by hand. The run
path is proven without Docker: the staging refusal, the signed approval, knight-net and the one port by
policy/gate_staging_test.rego, the change log's entry by tests/test_changelog.py, and the run record and the word list's
hold by tests/test_run.py.

The guard's own address sends nothing anywhere but to apishop: its IPv4 `DROP` policy takes no packet while the finder
runs, and where a capture witness runs (each of CI's lab jobs) no packet leaves for another address. Each run's counts go
to the job's log through pytest's terminal reporter, and each document stays in the test's own reports folder, so a run on
a workstation leaves the bytes tests/fixtures/param_finder/ is recorded from.

The last tests need no lab. They hold the same check to the finder's own code run in this process on the answers apishop's
own code gives, with no socket opened, and show that the check refuses a run that does not hold the key.

Opt in with KNIGHT_LAB_TESTS=1; the capture test also needs KNIGHT_WITNESS_PCAP. This module runs in lab-3.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
import realknight
import witness
from knight import anchor, lab, parse, profile, tools
from test_smuggle_cache_live import Run, address_of, run_tool, sent_nowhere_else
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
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and a capture witness (KNIGHT_WITNESS_PCAP); CI's lab jobs record one, a workstation does not",
)

ANSWERS = yaml.safe_load((ROOT / "lab" / "answers" / "params.yaml").read_text(encoding="utf-8"))
PAGES = {row["path"]: row for row in ANSWERS["pages"]}
PROFILE = profile.load("web", "param-finder", catalog_profile="guess")
# The scope's default rate: livelab's scopes set no limits.
RATE = profile.DEFAULT_RATE
NOT_TESTED = "param-finder: not tested: the page changes by itself"


def flags(page: str, address: str) -> list[str]:
    """The finder's arguments for one page, as the profile's own template gives them."""
    slots = {"resolved_ip": address, "target": ANSWERS["host"], "limits.requests_per_second_per_target": str(RATE),
             "timeout_seconds": str(PROFILE.timeout_seconds)}
    return PROFILE.argv({"scheme": ANSWERS["scheme"], "port": ANSWERS["port"], "page": page}, slots)[1:]


def held_to_the_key(page: str, rc: int, stdout: bytes, stderr: str) -> list[dict[str, Any]]:
    """Hold one run to the answer key's row for `page`, and give its records, read as the run loop reads them."""
    row = PAGES[page]
    if row["result"] == "not_tested":
        assert (rc, stdout) == (3, b""), (rc, stdout[:200], stderr[-500:])
        assert stderr.strip().splitlines()[-1] == NOT_TESTED, stderr[-500:]
        return []
    assert rc == 0, (rc, stderr[-2000:])
    records = parse.param_finder_v1(stdout)
    parse.param_finder_check(records, tools.param_names())
    assert {(r["scheme"], r["host"], r["port"]) for r in records} == {(ANSWERS["scheme"], ANSWERS["host"], ANSWERS["port"])}, records
    assert [r["name"] for r in records if r["record"] == "name"] == row["found"], records
    # The pages echo nothing, so random names change neither, and every group that changes one is explained.
    assert records[0]["changed"] == [] and records[0]["unresolved"] == 0, records
    # So the page as it is has the length each name is held against, and is no filter's empty answer.
    assert records[0]["length"] > 0 and {r["control_length"] for r in records} == {records[0]["length"]}, records
    assert all((r["changed"], r["status"], r["control_status"]) == (["length", "body"], 200, 200) for r in records[1:]), records
    return records


@pytest.fixture(scope="module")
def shop(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    """apishop's IPv4 address, with the lab's api profile up, and that profile's services removed after the module.

    A module fixture is set up before tests/conftest.py's private home, anchor seams and tripwire, so it sets its own for
    its run, as tests/live/test_crash_points_live.py's counter does: daemons.lanes reads the home's knight.toml, and the
    operator's must not decide the daemon here. Each test's own seams and tripwire sit inside these while it runs.
    """
    base = tmp_path_factory.getbasetemp()
    with realknight.untouched(realknight.REAL_ROOTS), pytest.MonkeyPatch.context() as m:
        m.setenv("KNIGHT_HOME", str(tmp_path_factory.mktemp("param-finder-home")))
        m.setattr(anchor, "anchor_path", lambda: base / "no-anchor" / "anchor.toml")
        m.setattr(anchor, "STOP_AT", base)
        try:
            lab.up(api=True)
            yield address_of(f"{lab.PROJECT}-apishop-1")
        finally:
            livelab.remove_services(lab.API)


@pytest.fixture(scope="module")
def reports(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("reports")


@pytest.fixture
def record(request: pytest.FixtureRequest) -> Callable[[str], None]:
    """Write one line of a run's record to the job's log, which keeps no passing test's print."""
    reporter = request.config.pluginmanager.get_plugin("terminalreporter")
    return lambda line: reporter.write_line(f"param finder live: {line}") if reporter is not None else None


def key(page: str) -> str:
    return "param-finder-" + page.rsplit("/", 1)[1]


def guessed(page: str, address: str, reports: Path) -> Run:
    """The finder's image run once on `page`, behind a guard open to apishop's one port."""
    return run_tool(key(page), "param-finder", {**PROFILE.data, "tmp_mb": PROFILE.tmp_mb}, address, ANSWERS["port"], flags(page, address), reports)


@live
@pytest.mark.parametrize("page", PAGES)
def test_the_live_finder_matches_the_params_answer_key(shop, reports, record, page):
    run = guessed(page, shop, reports)
    records = held_to_the_key(page, run.rc, run.stdout, run.stderr)
    record(f"{key(page)}: exit {run.rc}, {records[0]['requests'] if records else 'no'} requests in its document, "
           f"{(run.end_ns - run.start_ns) / 1e9:.1f} s with its guard")


@live
@pytest.mark.parametrize("page", PAGES)
def test_the_finder_sends_to_apishop_alone(shop, reports, record, page):
    run = guessed(page, shop, reports)
    sent_nowhere_else(run, key(page), reports, record)
    if run.rc == 0:
        # One connection a request, so the guard let out at least as many as the document says were sent.
        assert run.after.v4 - run.before.v4 >= json.loads(run.stdout)["requests"]


@captured
def test_the_capture_shows_nothing_from_the_guard_but_to_apishop(shop, reports, canary, pcap):  # noqa: F811
    runs = [guessed(page, shop, reports) for page in PAGES]
    _, before = flush(pcap, canary)
    for run in runs:
        window = [p for p in before if run.start_ns <= p.ns <= run.end_ns]
        stray = [p for p in window if p.src == run.guard_address and p.dst != shop]
        assert stray == [], f"packets left the guard for an address it does not open: {stray[:5]}"
        witness.require_traffic(window, shop, run.start_ns, run.end_ns)


# --- with no lab: the finder's own code on apishop's own answers ------------------------------------------------------


def _module(name: str, path: Path) -> Any:
    """A module read from its file with no bytecode written: images.ensure refuses a build folder that holds any."""
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    before, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    sys.modules[name] = module  # its dataclasses look their module up by name while it loads
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = before
    return module


@pytest.fixture
def here(monkeypatch, capsys) -> Callable[[str], tuple[int, bytes, str]]:
    """Run the finder in this process on one page: its real list and command line, and apishop's code for the network."""
    find = _module("param_finder_on_the_lab", ROOT / "containers/param-finder" / "find.py")
    server = _module("apishop_for_the_param_finder", ROOT / "lab" / "apishop" / "server.py")

    def fetch(args: Any, target: str, seconds: float) -> Any:
        said = server.answer("GET", target, b"")
        return find.Reply(said.status, "application/json", "", json.dumps(said.body).encode(), False)

    monkeypatch.setattr(find, "fetch", fetch)
    monkeypatch.setattr(find, "CACHE_WAIT", 0.0)

    def run(page: str) -> tuple[int, bytes, str]:
        argv = flags(page, "192.0.2.10")
        argv[argv.index("--rate") + 1] = "100000"  # no socket is opened, so there is no target to go slowly for
        rc = find.main(argv)
        said = capsys.readouterr()
        return rc, said.out.encode(), said.err

    return run


@pytest.mark.parametrize("page", PAGES)
def test_the_finders_own_code_on_apishops_own_answers_holds_the_key(here, page):
    records = held_to_the_key(page, *here(page))
    assert [r["name"] for r in records] == ([None, *PAGES[page]["found"]] if records else [])


def test_the_check_refuses_a_run_that_does_not_hold_the_key(here):
    hidden, clean, drift = PAGES
    found, nothing, untested = here(hidden), here(clean), here(drift)
    doc = json.loads(found[1])

    def line(**over: Any) -> tuple[int, bytes, str]:
        return 0, (json.dumps({**doc, **over}, separators=(",", ":")) + "\n").encode(), ""

    named = {**doc["found"][0], "name": "a-name-no-list-holds"}
    for page, run in ((hidden, nothing), (clean, found), (drift, nothing), (hidden, untested), (drift, (4, b"", untested[2])),
                      (drift, (3, b"", "param-finder: not tested: a shared cache ignores the query\n")), (hidden, line(host="other.lab.test")),
                      (hidden, line(port=8081)), (hidden, line(unresolved=1)), (hidden, line(random_name_changes=["body"])),
                      (clean, line(found=[], length=0, control_length=0))):
        with pytest.raises(AssertionError):
            held_to_the_key(page, *run)
    with pytest.raises(parse.ParseError, match="random names gave the page another length"):
        held_to_the_key(hidden, *line(length=doc["length"] + 1))
    with pytest.raises(parse.ParseError, match="not on the finder's word list"):
        held_to_the_key(hidden, *line(found=[named]))


def test_the_answer_key_holds_the_three_cases_this_module_asserts():
    assert [(row["result"], row["found"]) for row in PAGES.values()] == [("found", ["debug"]), ("found", []), ("not_tested", [])]
    assert flags("/params/hidden", "192.0.2.10")[-6:] == ["--page", "/params/hidden", "--rate", str(RATE), "--timeout", "900"]
