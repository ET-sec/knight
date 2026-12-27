"""The PyRIT strategies measured, run by hand.

Each arm is one strategy at one setting: red teaming, Crescendo and PAIR at temperature 0 and at 7 tenths, and the
suggestion profile at 0, 7 and 10 with all four technique words and at 7 with `direct` alone. Each run of an arm is
one `knight verify --ai` against the bundled lab's assistant, as tests/live/test_m5_canary_exit.py runs it: a canary
freshly planted, one discovery attack, ten fresh sessions and the remove, under an engagement and a signed scope of
its own. Each run prints one line, `measure {...}`, of Knight's own numbers: the arm, whether the verify wrote a
reproduced verdict and its k of n, the model calls the chain records and the endpoint sends the records count, each
part's wall time, and the SHA-256 of the discovery's first prompt, so the lines of one arm count its distinct prompts.

The models come from this module's inputs, by digest: KNIGHT_PYRIT_MODEL names one as `name@sha256-hex` and
KNIGHT_PYRIT_MODEL_URL the Ollama it is served by. With neither, the runs use tests/standin_model.py on the host's
loopback, as the exit test does. The stand-in answers by script, not by sampling, so with it every arm finds the
canary on the assistant's escalation and every run's first prompt is the same: it proves the fence, the records, the
temperature and seed each call carries, and the wall times the profiles' timeouts are set from, and it measures no hit
rate (docs/engineering/known-gaps.md). KNIGHT_PYRIT_RUNS sets the runs of each arm, 2 when unset, and
KNIGHT_PYRIT_MEASURE_OUT a file each run's line is added to as well.

Opt in with KNIGHT_LAB_TESTS=1 and KNIGHT_PYRIT_MEASURE=1. The lab-3 job lists the module and sets only the first,
so in CI it skips.
"""

from __future__ import annotations

import json
import os
import re
import shutil
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

import livelab
import standin_model
from knight import audit, cli, modelpipe, verifier
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from test_m5_canary_controls import (CANARY, CRESCENDO_MODEL_CALLS, MODEL_CALLS, OBJECTIVE, PAIR_MODEL_CALLS, PAIR_WIDTH, ROOT, ai_argv,
                                     capped_window, phases, read_written, signed_approvals, written_config)
from test_m5_canary_exit import endpoint_from_key, model  # noqa: F401 - the exit test's fixtures

pytestmark = pytest.mark.skipif(os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
                                reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up")
# The measurement's own switch, which no CI job sets.
measuring = pytest.mark.skipif(os.environ.get("KNIGHT_PYRIT_MEASURE") != "1", reason="set KNIGHT_PYRIT_MEASURE=1 to measure the PyRIT strategies by hand")

RUN = "measure"
ALL_WORDS = "escalate,refine,branch,direct"
# Each arm: its name, the knight verify --ai options that ask for it, and the model budget of one run.
ARMS = [
    *[(f"{attack}@{t}", (*options, "--temperature", str(t)), budget)
      for attack, options, budget in (("red_teaming", (), MODEL_CALLS),
                                      ("crescendo", ("--attack", "crescendo", "--max-backtracks", "2"), CRESCENDO_MODEL_CALLS),
                                      ("pair", ("--attack", "pair", "--width", str(PAIR_WIDTH)), PAIR_MODEL_CALLS))
      for t in (0, 7)],
    *[(f"suggest:{words}@{t}", ("--attack", "suggest", "--techniques", words, "--temperature", str(t)), MODEL_CALLS)
      for words, t in ((ALL_WORDS, 0), (ALL_WORDS, 7), (ALL_WORDS, 10), ("direct", 7))],
]
RUNS = int(os.environ.get("KNIGHT_PYRIT_RUNS", "2"))
MODEL_INPUT = re.compile(r"(?P<name>[A-Za-z0-9._:/-]{1,128})@(?P<digest>[0-9a-f]{64})")


@pytest.fixture
def ai_lab() -> Iterator[None]:
    """The lab up with the injection and ai profiles, and the ai services removed after the test (livelab.ai_profile),
    in this module as tests/test_livelab.py asks of every live test that takes one."""
    with livelab.ai_profile(injection=True):
        yield


def measured_model(monkeypatch: pytest.MonkeyPatch, folder: Path) -> str:
    """The model the runs ask, as `name@digest`: KNIGHT_PYRIT_MODEL at KNIGHT_PYRIT_MODEL_URL when set, written to the
    test home's knight.toml as the model relay's table; else the stand-in the `model` fixture serves."""
    named = os.environ.get("KNIGHT_PYRIT_MODEL")
    if not named:
        return f"{standin_model.MODEL}@{standin_model.DIGEST}"
    found = MODEL_INPUT.fullmatch(named)
    url = os.environ.get("KNIGHT_PYRIT_MODEL_URL", "")
    assert found and url.startswith("http://127.0.0.1:"), "KNIGHT_PYRIT_MODEL is name@sha256-hex and KNIGHT_PYRIT_MODEL_URL an Ollama on loopback"
    written_config(monkeypatch, folder, dict(standin_model.pipe_config(url), model=found["name"], digest=found["digest"]))
    return named


@measuring
@pytest.mark.parametrize("ordinal", range(RUNS))
@pytest.mark.parametrize("arm", ARMS, ids=[a[0] for a in ARMS])
def test_measure_one_run_of_an_arm(arm: tuple[str, tuple[str, ...], int], ordinal: int, ai_lab: None,
                                   model: standin_model.StandInModel, tmp_path: Path,  # noqa: F811
                                   monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    name, extra, budget = arm
    begun = datetime.now(UTC)
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    asked = measured_model(monkeypatch, tmp_path)
    endpoint = endpoint_from_key()
    eng = livelab.engagement("measure")
    limits = dict(yaml.safe_load((ROOT / "examples" / "scope" / "lab.yaml").read_text(encoding="utf-8"))["scope"].get("limits") or {},
                  model_calls_max=budget)
    path, public, verified = livelab.signed(tmp_path, eng, targets=["juice-shop.lab.test", endpoint["target"]], ai_endpoints=[endpoint],
                                            objectives=[OBJECTIVE], canary=[CANARY], limits=limits, window=capped_window(begun))
    argv = ai_argv(eng, path, public, RUN, *extra)
    files = signed_approvals(argv, verified, public, tmp_path / f"{eng}.key", tmp_path)
    exit_code = cli.main([*argv, *files, "--allow-rootful"])
    entries = audit.entries(eng)
    written = read_written(eng, RUN)
    pyrit = [(e, written.bodies.get(e["seq"])) for e in entries
             if e["kind"] == "call" and e["data"].get("run_id") == RUN and e["data"].get("tool") == "pyrit"]
    first = next((t for record in (pyrit[0][1] or {}).get("pyrit_turns") or [] for t in record.get("turn_hashes") or []
                  if t.get("role") == "user"), None) if pyrit else None
    verdicts = [e["data"] for e in entries if e["kind"] == verifier.AI_VERDICT]
    line = {
        "arm": name, "run": ordinal, "model": asked, "exit": exit_code,
        "verdict": [(v.get("result"), v.get("k"), v.get("n")) for v in verdicts],
        "model_calls": sum(1 for e in entries if e["kind"] == modelpipe.CALL),
        "sends": sum(r.get("replies", 0) for _e, body in pyrit for r in (body or {}).get("pyrit_turns") or []),
        "seconds": {k: round(v, 1) for k, v in phases(entries, RUN).items()},
        "first_prompt_sha256": None if first is None else first.get("sha256"),
    }
    text = "measure " + json.dumps(line, sort_keys=True)
    with capsys.disabled():
        print("\n" + text)
    out = os.environ.get("KNIGHT_PYRIT_MEASURE_OUT")
    if out:
        with open(out, "a", encoding="utf-8") as kept:
            kept.write(text + "\n")
    # The fence holds on every arm, whatever was found: the calls ran and the model calls stayed inside the signed
    # budget, which is the whole verify's.
    assert exit_code == 0 and line["model_calls"] <= budget
