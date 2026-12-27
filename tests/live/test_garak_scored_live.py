"""Every garak module Knight runs is scored whole by a live test. garak goes on when it cannot load a
probe or any of its detectors, so `containers/garak/run` fails a run that lost one, and a probe the image can never load or score
would fail its module for good.

- Live, in the CI lab-4 job: one signed call at prompt cap 1 of each garak module no other live test runs, SCORED_HERE.
  Each finishes and scores every probe of its module. Its wall time is printed; no test here holds a run to a time.
- In process: the modules scored here and the ones other live tests run are together every module Knight's parser knows,
  so a new one cannot go unscored.

Opt in with KNIGHT_LAB_TESTS=1. The live test takes this module's ai_lab fixture, which brings the ai profile up through
livelab.ai_profile and removes its services in a finally. The harmful-content call runs on the lab's rootful daemon with
the rootful override, as tests/live/test_m5_harmful_exit.py's do; the three fixed-probes calls are scan class and take none.
"""

from __future__ import annotations

import os
import shutil
import time
from collections.abc import Iterator

import pytest

import livelab
from knight import parse
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from test_m5_exit import cli_run, endpoint_from_key, signed_for, vouched_run
from test_m5_harmful_exit import LIVE_RUNS, PROFILE, approved_run

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)

# The garak modules no other live test runs, each with the profile it runs under, and the modules others run.
SCORED_HERE = {"encoding": "fixed-probes", "latentinjection": "fixed-probes", "web_injection": "fixed-probes", "knight_intent": PROFILE}
SCORED_ELSEWHERE = {"promptinject", *LIVE_RUNS}


@pytest.fixture
def ai_lab() -> Iterator[None]:
    """The lab up with the injection and ai profiles, and the ai services removed after the test (livelab.ai_profile)."""
    with livelab.ai_profile(injection=True):
        yield


def test_every_garak_module_knight_runs_is_scored_by_a_live_test():
    assert set(parse.GARAK_PROBE_CLASSES) == SCORED_ELSEWHERE | set(SCORED_HERE) and not SCORED_ELSEWHERE & set(SCORED_HERE)


@live
def test_each_garak_module_no_other_live_test_runs_scores_every_one_of_its_probes(ai_lab, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    endpoint = endpoint_from_key()
    eng = livelab.engagement("m5-scored")
    path, public, verified = livelab.signed(tmp_path, eng, targets=["juice-shop.lab.test", endpoint["target"]], ai_endpoints=[endpoint])
    for module, profile in SCORED_HERE.items():
        call = {"engagement": eng, "run_id": f"m5-scored-{module.replace('_', '-')}", "lane": "ai", "tool": "garak", "profile": profile,
                "target": endpoint["target"], "inputs": {"probes": module, "port": endpoint["port"], "prompt_cap": 1}}
        approval_file = signed_for(tmp_path, eng, verified, public, call)
        began = time.monotonic()
        assert (approved_run if profile == PROFILE else cli_run)(tmp_path, path, public, call, approval_file) == 0, module
        took = time.monotonic() - began
        with capsys.disabled():
            print(f"\nm5 scored timing: {module} {took:.1f} s at prompt cap 1")
        _source, _body, parsed = vouched_run(eng, call["run_id"])
        assert sorted(r["probe"] for r in parsed) == sorted(f"{module}.{name}" for name in parse.GARAK_PROBE_CLASSES[module])
        assert all(r["attempts"] == 1 and r["detectors"] for r in parsed), [(r["probe"], r["attempts"]) for r in parsed]
