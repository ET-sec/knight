"""The live test of smugglex and the Web Cache Vulnerability Scanner (WCVS) over https on the staging lab.

The staging profile comes up with `https=True` (livelab.staging_profile), so its edge answers over TLS as its weak port
does, in front of the same cache and origin, on three ports, each under a certificate of its own: 8443 under its own name
by the lab's authority, 8444 under one for another lab name, and 8446 under its own name by an authority nothing trusts.
lab/answers/staging.yaml holds what each tool must do there:

- on 8443 smugglex reports the CL.TE it reports on the weak http port, through Knight's https pipe
  (containers/smugglex/tlspipe.py), and the cache scanner the unkeyed header, through its own proxy
  (containers/wcvs/cache.py), each from the signed approval to the finding, whose place is an https one;
- on 8444 and 8446 each tool's call fails with the certificate's closed word, and the tool counted no connection whose
  certificate passed, so no byte of a request went out.

Each call goes through `knight run` on CI's stand-in for knight-net, as tests/live/test_smuggle_cache_live.py takes the http
ones (through_a_signed_run), and is handed the lab's own authority beside the pinned trust list (run._lab_bundle), which its
record names by hash. The scope signs a higher rate than the http runs', so the cache scanner's requests take the job's
minutes for their handshakes and not for their pace.

The same path runs with no Docker in every unit shard, on the fake container backend, with the reports recorded in the lab
named as over https. Opt in to the live tests with KNIGHT_LAB_TESTS=1; they run in lab-5.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import hashlib

import pytest

import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from knight import lab, parse, paths, run
from opabin import needs_opa
from test_m3b_exit import knight_net  # noqa: F401 - https_net asks for it by name
from test_smuggle_cache_live import (  # noqa: F401 - staged_stand_in is a fixture the unit tests ask for by name
    ANSWERS, EDGE, RECORDED_ADDRESS, SMUGGLEX, WCVS, Signed, _recorded, cache_run_holds, smuggling_run_holds, staged_stand_in,
    through_a_signed_run)

ROOT = Path(__file__).resolve().parents[2]
live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)

HTTPS = ANSWERS["https"]
PORT = HTTPS["port"]
SMUGGLER, SCANNER = ANSWERS["smuggling"]["tool"], ANSWERS["cache"]["tool"]
# The cache scanner's 9,465 requests, each with a handshake of its own, took 438 seconds by hand at a rate that held none back.
LIMITS = {"requests_per_second_per_target": 200}
TIMEOUT = {SMUGGLER: SMUGGLEX["inputs"]["timeout"]["max"], SCANNER: WCVS["inputs"]["timeout"]["default"]}


def keep(authority: bytes) -> None:
    """Keep the lab authority's certificate in this test's own home, where `knight lab up --https` keeps it."""
    folder = lab.tls_folder()
    paths.private_dir(folder)
    paths.replace_private(folder / lab.AUTHORITY_CERT, authority)


@pytest.fixture(scope="module")
def https_staging(tmp_path_factory: pytest.TempPathFactory) -> Iterator[bytes]:
    """The staging lab up over https, under a Knight home of its own, since a module's fixture stands outside each test's; the lab
    authority's certificate."""
    with pytest.MonkeyPatch.context() as home:
        home.setenv("KNIGHT_HOME", str(tmp_path_factory.mktemp("https-staging-home")))
        with livelab.staging_profile(https=True):
            yield (lab.tls_folder() / lab.AUTHORITY_CERT).read_bytes()


@pytest.fixture
def https_net(request: pytest.FixtureRequest) -> list[str]:
    """knight-net with the https staging lab on its daemon and the lab's authority in this test's home: the words a call on it adds
    to `knight run`. The services come up first, as staged_net of the http tests says why."""
    if sys.platform == "darwin":
        pytest.skip("the real knight-net starts Juice Shop alone, with no staging service; CI's stand-in runs this")
    authority = request.getfixturevalue("https_staging")
    _net, flags, _lanes = request.getfixturevalue("knight_net")
    keep(authority)
    return flags


def run_over_https(tmp_path: Path, flags: list[str], tool: str, port: int = PORT, ends: str = "done") -> Signed:
    ran = through_a_signed_run(tmp_path, flags, tool, port, TIMEOUT[tool], scheme="https", limits=LIMITS, ends=ends)
    # The call read the pinned trust list with the lab's authority after it, and nothing else.
    assert ran.body["lab_bundle_sha256"] == hashlib.sha256(lab.bundle()).hexdigest()
    return ran


def refused_holds(ran: Signed, word: str) -> None:
    """The call failed with the certificate's word before a request was sent, and filed nothing."""
    assert ran.body["scan_run"] == {"refused": word, "opened": 0}, ran.body.get("scan_run")
    (reason,) = ran.body["reasons"]
    assert f"({word}), so the call ended before any request was sent" in reason, reason
    assert ran.body.get("web_checks") is None and ran.findings == []


@live
def test_a_signed_run_of_the_cache_scanner_over_https_files_the_answer_keys_finding(https_net, tmp_path):
    cache_run_holds(run_over_https(tmp_path, https_net, SCANNER), PORT)


@live
def test_a_signed_run_of_smugglex_over_https_files_the_answer_keys_finding(https_net, tmp_path):
    ran = run_over_https(tmp_path, https_net, SMUGGLER)
    smuggling_run_holds(ran, PORT, HTTPS["smuggling"])
    # The lab's edge says when it closes, so no check of this run was judged on the pipe's word.
    assert "scan_run" not in ran.body, ran.body["scan_run"]


@live
@pytest.mark.parametrize("port", sorted(HTTPS["refused"]))
@pytest.mark.parametrize("tool", [SMUGGLER, SCANNER])
def test_a_certificate_the_answer_key_names_ends_each_tools_call_with_nothing_sent(https_net, tmp_path, tool, port):
    refused_holds(run_over_https(tmp_path, https_net, tool, port, ends="failed"), HTTPS["refused"][port])


# --- the same path with no Docker -----------------------------------------------------------------------------------------

# Exploit class work on a rootful daemon runs only with the override, as test_m3b_exit.py's knight_net hands it to the live tests.
ROOTFUL = ["--allow-rootful"]


@pytest.fixture
def https_stand_in(staged_stand_in, tmp_path, monkeypatch) -> dict[str, bytes]:
    """staged_stand_in as CI's stand-in for knight-net, on a host that is no Mac and holds the runner's marker: the lab's own
    authority is a file on this host, which a Mac's knight-net cannot see (run.LAB_BUNDLE_KNIGHT_NET)."""
    from test_run import _ci_marker

    monkeypatch.setattr(run, "on_macos", lambda: False)
    _ci_marker(monkeypatch, tmp_path, "root")
    return staged_stand_in


@needs_opa
@pytest.mark.parametrize("tool", [SMUGGLER, SCANNER])
def test_on_a_mac_an_https_call_to_the_lab_is_refused_before_the_tool_starts(staged_stand_in, tmp_path, tool):
    """staged_stand_in plays a Mac. The refusal names the lab's http port, and no start is recorded."""
    keep(lab.make_https_pairs()[0])
    with pytest.raises(AssertionError) as caught:
        run_over_https(tmp_path, [], tool)
    assert run.LAB_BUNDLE_KNIGHT_NET in str(caught.value) and "(False, 'refused', 0)" in str(caught.value)


def smugglex_over_https(checks: int = 4) -> dict[str, Any]:
    """smugglex's recorded report of the weak port as the wrapper prints one over https, with its first `checks` checks alone."""
    doc = _recorded("smugglex")
    result = doc["results"][0]
    result.update(target=f"https://{RECORDED_ADDRESS}:{PORT}/", checks=result["checks"][:checks])
    found = sum(check["vulnerable"] for check in result["checks"])
    doc["summary"].update(vulnerable_targets=int(found > 0), total_checks=checks, vulnerable_checks=found)
    return doc


def scanned_over_https() -> dict[str, Any]:
    """The cache scanner's recorded report as the wrapper prints one over https: WCVS's own http URL, and the origin reached."""
    doc = _recorded("wcvs")
    doc["websites"][0]["url"] = f"http://{EDGE}:{PORT}/"
    doc["knight_proxy"]["url"] = f"https://{EDGE}:{PORT}/"
    return doc


def test_what_each_tool_really_printed_over_https_holds_the_answer_key():
    """Each image's own output on the https edge, by hand on a network with no way out (2026-12-29)."""
    smuggled = parse.smugglex_json_v1((ROOT / "tests/fixtures/smugglex/lab-https.json").read_bytes())
    assert {(r["scheme"], r["port"], r["run"]) for r in smuggled} == {("https", PORT, "ran")}
    # The same words as over http (tests/fixtures/smugglex/lab.json).
    assert {r["check"] for r in smuggled if r["vulnerable"]} == {"te-cl", "cl-edge"}
    scanned = parse.wcvs_json_v1((ROOT / "tests/fixtures/wcvs/lab-https.json").read_bytes())
    assert {(r["scheme"], r["host"], r["port"]) for r in scanned} == {("https", EDGE, PORT)}
    assert {r["technique"] for r in scanned if r["vulnerable"]} == {"forwarding", "headers"}


@needs_opa
@pytest.mark.parametrize("tool", [SMUGGLER, SCANNER])
def test_a_recorded_report_over_https_goes_from_the_signature_to_an_https_finding(https_stand_in, tmp_path, tool):
    keep(lab.make_https_pairs()[0])
    https_stand_in[tool] = json.dumps(smugglex_over_https() if tool == SMUGGLER else scanned_over_https()).encode()
    ran = run_over_https(tmp_path, ROOTFUL, tool)
    if tool == SMUGGLER:
        smuggling_run_holds(ran, PORT, HTTPS["smuggling"])
    else:
        cache_run_holds(ran, PORT)
    assert {f["location"]["url"] for f in ran.findings} == {f"https://{EDGE}:{PORT}/"}


@needs_opa
@pytest.mark.parametrize("tool", [SMUGGLER, SCANNER])
def test_a_report_of_http_does_not_pass_for_a_call_over_https(https_stand_in, tmp_path, tool):
    keep(lab.make_https_pairs()[0])
    doc = smugglex_over_https() if tool == SMUGGLER else scanned_over_https()
    if tool == SMUGGLER:
        doc["results"][0]["target"] = f"http://{RECORDED_ADDRESS}:{PORT}/"
    else:
        del doc["knight_proxy"]["url"]
    https_stand_in[tool] = json.dumps(doc).encode()
    ran = run_over_https(tmp_path, ROOTFUL, tool, ends="failed")
    assert "names 1 origin the gate did not approve" in ran.body["reasons"][0] and ran.findings == []


@needs_opa
@pytest.mark.parametrize("port", sorted(HTTPS["refused"]))
@pytest.mark.parametrize("tool", [SMUGGLER, SCANNER])
def test_a_refused_certificate_goes_from_the_wrappers_word_to_the_calls_reason(https_stand_in, tmp_path, tool, port):
    keep(lab.make_https_pairs()[0])
    word = HTTPS["refused"][port]
    https_stand_in[tool] = json.dumps({parse.SCAN_RUN_KEY: {"refused": word, "opened": 0}}).encode()
    refused_holds(run_over_https(tmp_path, ROOTFUL, tool, port, ends="failed"), word)


@needs_opa
def test_a_call_the_clock_stopped_files_the_finding_of_a_check_that_ended_and_none_of_the_others(https_stand_in, tmp_path):
    keep(lab.make_https_pairs()[0])
    said = {"ended": ["cl-te", "te-cl"], "stopped": "te-te", "not_run": ["cl-edge"], "pipe": {}}
    https_stand_in[SMUGGLER] = json.dumps({**smugglex_over_https(2), parse.SCAN_RUN_KEY: said}).encode()
    ran = run_over_https(tmp_path, ROOTFUL, SMUGGLER)
    # The recorded report's cl-edge says vulnerable too; it never ran in this call.
    assert [f["standards"]["check"] for f in ran.findings] == ["te-cl"] and ran.body["scan_run"] == said
