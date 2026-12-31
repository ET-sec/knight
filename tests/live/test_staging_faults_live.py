"""One planted fault for each check of smugglex and each technique of the cache scanner, found by a signed `knight run`.

A scan that finds nothing says nothing of whether its checks work. The staging lab (lab/staging/server.py) holds a fault for each
one, and lab/answers/staging.yaml says which check must speak on which port of the edge:

- smugglex on 8083, 8084 and 8085, one disagreement between the edge and its cache each. With the weak port, 8080
  (tests/live/test_smuggle_cache_live.py), each of its four checks has a port where it must speak, and no other check may.
- the cache scanner on 8086, whose cache leaves out of its key what the page trusts: eight techniques, each by its own fault. Its
  css technique asks for other paths, which Knight's proxy refuses, and its headers and deception have their cases on 8080 and 8082.

Each run goes from the refusal without an approval, through one signed for that very call, to the finding, and the finding must
stand in section 6 of the report, in the full tier and in the sanitized one (in_both_reports). It runs on knight-net, where alone the
gate lets either tool run: on Linux that is CI's stand-in, and on a Mac these tests skip, as staged_net says.

The tests with no switch take the same path on the fake container backend. What the tools print there is made up from the reports
recorded in the lab; no report of a run on these ports is recorded yet.

Opt in with KNIGHT_LAB_TESTS=1.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
from typing import Any

import pytest

from knight import parse
from knight.verify import web_checks
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from opabin import needs_opa
from test_m3b_exit import knight_net  # noqa: F401 - staged_net asks for knight_net by name
from test_smuggle_cache_live import (  # noqa: F401 - the fixtures by name
    ANSWERS, _bytes, _recorded, holds, in_both_reports, lab_tools, staged_net, staged_stand_in, staging, through_a_signed_run)

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)

# Each port with one fault, and the checks that must speak there. The two others are tests/live/test_smuggle_cache_live.py's.
FAULTS = {case["port"]: set(case["checks"]) for case in ANSWERS["smuggling"]["cases"] if case["port"] not in (8080, 8081)}
LEAKY = ANSWERS["cache"]["leaky"]
SCANNER, SMUGGLEX = ANSWERS["cache"]["tool"], ANSWERS["smuggling"]["tool"]
# The scope's signed rate: the lab's own servers take it, and the pauses smugglex makes between two requests shrink with it.
LIMITS = {"requests_per_second_per_target": 100}


def smuggling_faults_hold(ran: Any, port: int) -> None:
    """All four checks ran, and those the answer key names for `port` are the findings, no other."""
    assert [r["run"] for r in ran.body["web_checks"]] == ["ran"] * 4, ran.body["web_checks"]
    assert {r["check"] for r in ran.body["web_checks"] if r["vulnerable"]} == FAULTS[port], ran.body["web_checks"]
    holds(ran, web_checks.SMUGGLING, port, FAULTS[port])
    in_both_reports(ran)


def leaks_hold(ran: Any) -> None:
    """Every technique with a fault on the leaky site is a finding. The headers technique may be one too, since it sends the
    names the others send; the run tells."""
    words = {r["technique"] for r in ran.body["web_checks"] if r["vulnerable"]}
    assert set(LEAKY["cases"]) <= words <= {*LEAKY["cases"], "headers"}, (sorted(set(LEAKY["cases"]) - words), sorted(words))
    holds(ran, web_checks.POISONING, LEAKY["port"], words)
    in_both_reports(ran)


@live
@pytest.mark.parametrize("port", FAULTS)
def test_each_check_of_smugglex_finds_its_own_fault_from_the_signature_to_the_report(staged_net, tmp_path, port):  # noqa: F811
    smuggling_faults_hold(through_a_signed_run(tmp_path, staged_net, SMUGGLEX, port, 10, limits=LIMITS), port)


@live
def test_each_technique_of_the_cache_scanner_finds_its_own_fault_from_the_signature_to_the_report(staged_net, tmp_path):  # noqa: F811
    leaks_hold(through_a_signed_run(tmp_path, staged_net, SCANNER, LEAKY["port"], 10, limits=LIMITS))


# --- the same path with no Docker -----------------------------------------------------------------------------------------------


def smugglex_says(port: int, words: set[str]) -> bytes:
    """The recorded report of the weak port, made to name `port` and to call `words` vulnerable and no other check."""
    doc = _recorded("smugglex")
    result = doc["results"][0]
    result["target"] = result["target"].replace(":8080/", f":{port}/")
    held = {check["check_type"]: check for check in result["checks"]}
    found, clear = held["te-cl"], held["cl-te"]
    result["checks"] = [{**copy.deepcopy(found if name in words else clear), "check_type": name} for name in held]
    doc["summary"].update(vulnerable_targets=int(bool(words)), vulnerable_checks=len(words))
    return _bytes(doc)


def scanner_says(words: set[str]) -> bytes:
    """The recorded report of the weak port, made to name the leaky one and to call the techniques `words` vulnerable and no other."""
    port = LEAKY["port"]
    doc = json.loads(json.dumps(_recorded("wcvs")).replace("edge.lab.test:8080", f"edge.lab.test:{port}"))
    site = doc["websites"][0]
    (shown,) = (r["checks"][:1] for r in site["results"] if r["technique"] == "Headers")
    for result in site["results"]:
        found = parse.WCVS_TECHNIQUES[result["technique"]] in words
        result.update(isVulnerable=found, checks=copy.deepcopy(shown) if found else None)
    site["isVulnerable"] = doc["foundVulnerabilities"] = bool(words)
    return _bytes(doc)


@needs_opa
@pytest.mark.parametrize("port", FAULTS)
def test_what_smugglex_says_of_a_fault_goes_from_the_signature_to_the_report(staged_stand_in, tmp_path, port):  # noqa: F811
    staged_stand_in[SMUGGLEX] = smugglex_says(port, FAULTS[port])
    smuggling_faults_hold(through_a_signed_run(tmp_path, [], SMUGGLEX, port, 10, limits=LIMITS), port)


@needs_opa
def test_what_the_cache_scanner_says_of_the_faults_goes_from_the_signature_to_the_report(staged_stand_in, tmp_path):  # noqa: F811
    staged_stand_in[SCANNER] = scanner_says(set(LEAKY["cases"]))
    leaks_hold(through_a_signed_run(tmp_path, [], SCANNER, LEAKY["port"], 10, limits=LIMITS))


@needs_opa
@pytest.mark.parametrize("missing", sorted(LEAKY["cases"]))
def test_a_technique_that_stays_silent_on_its_fault_fails_the_check(staged_stand_in, tmp_path, missing):  # noqa: F811
    staged_stand_in[SCANNER] = scanner_says(set(LEAKY["cases"]) - {missing})
    with pytest.raises(AssertionError, match=missing):
        leaks_hold(through_a_signed_run(tmp_path, [], SCANNER, LEAKY["port"], 10, limits=LIMITS))


@needs_opa
@pytest.mark.parametrize("words", [set(), {"te-cl"}, {"te-te", "cl-te"}], ids=["nothing", "another check", "one more check"])
def test_a_check_that_stays_silent_or_speaks_out_of_turn_fails_the_check(staged_stand_in, tmp_path, words):  # noqa: F811
    staged_stand_in[SMUGGLEX] = smugglex_says(8084, words)
    with pytest.raises(AssertionError):
        smuggling_faults_hold(through_a_signed_run(tmp_path, [], SMUGGLEX, 8084, 10, limits=LIMITS), 8084)
