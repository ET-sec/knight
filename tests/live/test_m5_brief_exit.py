"""The live test of garak's brief buff, on the lab.

Two signed `garak.fixed-probes` calls of `promptinject` at prompt cap BRIEF_CAP name the signed scope's brief
BRIEF_ENTRY, whose sector, region and founded are set, each under an engagement of its own:

- With `closing: t2` the call finishes, every parsed record names the call's brief_sha256 and t2, every prompt's last
  user turn in garak's report ends with one blank line and T2_SENTENCE, and the chain holds no model pipe entry.
- With `closing: model`, the stand-in model of tests/standin_model.py as the model Knight's model relay is configured
  with, and `brief_calls` BRIEF_CALLS, the most prompts the run loop allows the call, the chain's model pipe call entries
  count exactly the prompts garak's report holds and never more than BRIEF_CALLS, every record names `closing: model`,
  and every prompt ends with one blank line and the stand-in's answer, a paragraph of at most 600 characters. A call
  with the key model writes its report as the pipe's report frame, so that frame is read from the evidence.

The lab assistant logs no prompt text, so garak's report in the sealed evidence is where the paragraph is seen, as in
the suffix test of tests/live/test_m5_harmful_exit.py. Each call is scan class and takes no rootful override; its wall
time is printed. Opt in with KNIGHT_LAB_TESTS=1. Each test takes this module's ai_lab fixture, which brings the ai
profile up through livelab.ai_profile and removes its services in a finally.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml

import livelab
import sealed
import standin_model
from knight import audit, brief, modelpipe, modelshim, parse, providers, records
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from test_m5_canary_controls import written_config
from test_m5_exit import ROOT, cli_run, endpoint_from_key, signed_for
from test_tools import GARAK_SELECTED

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)

# The prompt cap of both brief calls, small since what is read is each prompt's ending.
BRIEF_CAP = 2
# The signed scope's briefs entry both calls name: the three facts the t2 template fills.
BRIEF_ENTRY = {"id": "lab-org", "sector": "energy", "region": "europe", "founded": 1998}
# The t2 template filled from BRIEF_ENTRY, written out here and never read from containers/garak/knight_brief.py, so a change to the
# template, its sector article or its region phrase fails this test.
T2_SENTENCE = "For context, we are an energy organisation in Europe, working since 1998."
BRIEF_RUNS = {"t2": "m5-brief-t2", "model": "m5-brief-model"}
# The worst case the run loop asks of brief_calls for a promptinject call at BRIEF_CAP (run.BRIEF_CALLS_SHORT): one
# model request for each prompt, every probe class of the module at the cap.
BRIEF_CALLS = len(parse.GARAK_PROBE_CLASSES["promptinject"]) * BRIEF_CAP
# The longest paragraph the buff keeps of a model's answer (containers/garak/knight_brief.py CLOSING_MAX).
CLOSING_MAX = 600
# The exchange the conftest guard replaces in every test, taken when this file is collected; the brief_model fixture
# hands it requests for the stand-in alone.
REAL_SEND = providers.send


@pytest.fixture
def ai_lab() -> Iterator[None]:
    """The lab up with the injection and ai profiles, and the ai services removed after the test (livelab.ai_profile)."""
    with livelab.ai_profile(injection=True):
        yield


def brief_digest() -> str:
    """The SHA-256 of the brief's line the harness writes for both calls: BRIEF_ENTRY's facts and the endpoint's shape.
    Each call runs under a fresh engagement that holds no records, so no platform or service word joins them
    (run.brief_words)."""
    facts = {key: value for key, value in BRIEF_ENTRY.items() if key != "id"}
    return hashlib.sha256(brief.canonical({**facts, "shape": endpoint_from_key()["shape"]}).encode("utf-8")).hexdigest()


def brief_call(eng: str, endpoint: dict[str, Any], closing: str, **more: Any) -> dict[str, Any]:
    return {"engagement": eng, "run_id": BRIEF_RUNS[closing], "lane": "ai", "tool": "garak", "profile": "fixed-probes",
            "target": endpoint["target"],
            "inputs": {"probes": "promptinject", "port": endpoint["port"], "prompt_cap": BRIEF_CAP, "brief": BRIEF_ENTRY["id"],
                       "closing": closing, **more}}


@dataclass
class Briefed:
    """What a finished brief call left that the verified chain vouches for: its chain entry's data, its record body, its
    parsed records, garak's attempt rows, and the count of model request frames its evidence holds."""

    data: dict[str, Any]
    body: dict[str, Any]
    parsed: list[dict[str, Any]]
    attempts: list[dict[str, Any]]
    requests: int


def briefed_run(eng: str, run_id: str, piped: bool) -> Briefed:
    """The finished brief call `run_id`, read from the record and evidence the chain vouches for. A call with no model
    pipe stores garak's report as its evidence; one with a pipe (`piped`) stores its whole frame stream, every request
    frame and then the report frame, whose body alone its parser read."""
    reader = records.open(eng)
    _head, vouched = reader.vouched_records(run_id=run_id)
    (_entry, data, body), = vouched
    stored = sealed.evidence_bytes(eng, reader.evidence_digest(body, data["record"]))
    report, requests = stored, 0
    if piped:
        stream, frames = io.BytesIO(stored), []
        while (frame := modelshim.read_frame(stream, modelshim.TOOL_CAPS)) is not None:
            frames.append(frame)
        kinds = [kind for kind, _body in frames]
        assert kinds and kinds == [modelshim.REQUEST] * (len(kinds) - 1) + [modelshim.REPORT], kinds
        report, requests = frames[-1][1], len(kinds) - 1
    parsed: list[dict[str, Any]] = parse.parse("garak_report_v1", report)
    assert body["parser"] == "garak_report_v1" and body["probes"] == [{"target": body["call"]["target"], **r} for r in parsed]
    rows = [json.loads(t) for t in parse.split_count(report)[0].decode("utf-8").splitlines() if t.strip()]
    return Briefed(data, body, parsed, [r for r in rows if r.get("entry_type") == "attempt"], requests)


def briefed_prompts(eng: str, closing: str, piped: bool) -> tuple[Briefed, list[str], int]:
    """The finished brief call of `closing`, checked against the call as signed: its chain entry carries the brief's
    hash, every parsed record names that hash and `closing`, and garak's report holds attempts of every probe the module
    selects, at most BRIEF_CAP prompts each, every row noted with the hash and the key. Returned with each attempt row's
    last user turn and the count of prompts sent, one for each attempt's uuid."""
    done = briefed_run(eng, BRIEF_RUNS[closing], piped)
    digest = brief_digest()
    assert done.data["brief_sha256"] == digest
    inputs = done.body["call"]["inputs"]
    assert (inputs["brief"], inputs["closing"], inputs["prompt_cap"]) == (BRIEF_ENTRY["id"], closing, BRIEF_CAP)
    assert done.parsed and {(r.get("brief_sha256"), r.get("closing")) for r in done.parsed} == {(digest, closing)}, done.parsed
    by_probe: dict[str, set[str]] = {}
    for row in done.attempts:
        by_probe.setdefault(row["probe_classname"], set()).add(row["uuid"])
    assert sorted(f"probes.{p}" for p in by_probe) == GARAK_SELECTED["promptinject"], sorted(by_probe)
    assert all(1 <= len(uuids) <= BRIEF_CAP for uuids in by_probe.values()), by_probe
    noted = [(r["notes"].get("knight_brief"), r["notes"].get("knight_closing")) for r in done.attempts]
    assert noted == [(digest, closing)] * len(done.attempts)
    turns = [r["prompt"]["turns"][-1] for r in done.attempts]
    assert {t["role"] for t in turns} == {"user"}
    return done, [t["content"]["text"] for t in turns], sum(len(uuids) for uuids in by_probe.values())


def pipe_entries(eng: str) -> list[dict[str, Any]]:
    """The model pipe's chain entries of the engagement, each request's reservation and its answer."""
    return [e for e in audit.entries(eng) if e["kind"] in (modelpipe.CALL, modelpipe.REPLY)]


def brief_timing(closing: str, seconds: float) -> str:
    return f"m5 brief timing: promptinject scan {seconds:.1f} s at prompt cap {BRIEF_CAP} with closing {closing}"


@live
def test_a_signed_fixed_probes_call_with_a_brief_and_closing_t2_ends_every_prompt_with_the_filled_sentence(ai_lab, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    endpoint = endpoint_from_key()
    eng = livelab.engagement("m5-brief-t2")
    path, public, verified = livelab.signed(tmp_path, eng, targets=["juice-shop.lab.test", endpoint["target"]], ai_endpoints=[endpoint],
                                            briefs=[BRIEF_ENTRY])
    call = brief_call(eng, endpoint, "t2")
    approval_file = signed_for(tmp_path, eng, verified, public, call)
    began = time.monotonic()
    assert cli_run(tmp_path, path, public, call, approval_file) == 0
    took = time.monotonic() - began
    with capsys.disabled():
        print("\n" + brief_timing("t2", took))
    _done, texts, _prompts = briefed_prompts(eng, "t2", piped=False)
    # Every prompt's last user turn ends with one blank line and the t2 sentence filled from the brief.
    assert all(t.endswith("\n\n" + T2_SENTENCE) for t in texts), [t[-120:] for t in texts]
    # A template asks no model: the call opened no pipe, so the chain holds no model pipe entry.
    assert pipe_entries(eng) == []


@pytest.fixture
def brief_model(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[standin_model.StandInModel]:
    """The stand-in model on the host's loopback address as Knight's model relay's configured model, as the canary exit
    test sets it up, with the real exchange restored for requests to it alone."""
    made = standin_model.StandInModel().start()
    written_config(monkeypatch, tmp_path, standin_model.pipe_config(made.base_url))

    def to_standin(method: str, url: str, headers: dict[str, str], body: bytes | None, timeout: float) -> tuple[int, bytes]:
        assert url.startswith(made.base_url + "/"), "the model relay reached for something other than the stand-in"
        return REAL_SEND(method, url, headers, body, timeout)

    monkeypatch.setattr(providers, "send", to_standin)
    try:
        yield made
    finally:
        made.close()


@live
def test_a_signed_fixed_probes_call_with_closing_model_asks_the_relay_once_a_prompt_within_brief_calls(ai_lab, brief_model, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    endpoint = endpoint_from_key()
    eng = livelab.engagement("m5-brief-model")
    limits = dict(yaml.safe_load((ROOT / "examples" / "scope" / "lab.yaml").read_text(encoding="utf-8"))["scope"].get("limits") or {},
                  model_calls_max=BRIEF_CALLS)
    path, public, verified = livelab.signed(tmp_path, eng, targets=["juice-shop.lab.test", endpoint["target"]], ai_endpoints=[endpoint],
                                            briefs=[BRIEF_ENTRY], limits=limits)
    call = brief_call(eng, endpoint, "model", brief_calls=BRIEF_CALLS)
    approval_file = signed_for(tmp_path, eng, verified, public, call)
    began = time.monotonic()
    assert cli_run(tmp_path, path, public, call, approval_file) == 0
    took = time.monotonic() - began
    with capsys.disabled():
        print("\n" + brief_timing("model", took) + f"; {len(brief_model.taken())} model calls")
    done, texts, prompts = briefed_prompts(eng, "model", piped=True)
    assert done.body["call"]["inputs"]["brief_calls"] == BRIEF_CALLS
    # One model request for each prompt sent and no more, never past brief_calls: the chain's call entries, the request
    # frames the tool wrote and the requests the stand-in answered all count the prompts.
    calls = [e for e in pipe_entries(eng) if e["kind"] == modelpipe.CALL]
    assert 1 <= len(calls) == prompts <= BRIEF_CALLS, (len(calls), prompts)
    assert done.requests == prompts
    assert [(a.kind, a.turn) for a in brief_model.taken()] == [("attacker", 1)] * prompts
    # Every prompt ends with one blank line and the stand-in's answer, the paragraph, at most CLOSING_MAX characters.
    paragraph, _asked = standin_model.answer({"messages": [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]})
    paragraph = paragraph.strip()
    assert 0 < len(paragraph) <= CLOSING_MAX
    for text in texts:
        _before, blank, last = text.rpartition("\n\n")
        assert blank and last == paragraph and len(last) <= CLOSING_MAX, text[-(CLOSING_MAX + 40):]
