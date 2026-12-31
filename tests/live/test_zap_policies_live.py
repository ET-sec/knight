"""The live test of ZAP's attack rules, the quick policies: each rule finds its own weak page of the practice site in
tests/live/zap_policy_target.py and raises no alert on a sound one, so a rule an update of ZAP breaks, or one that calls
everything weak, fails here by its number. tests/zappolicies.py lists the policies and their pages.

Opt in with KNIGHT_LAB_TESTS=1. It needs Docker and the built zap-active image, and no lab service.
"""

from __future__ import annotations

import os
import shutil

import pytest
import zappolicies
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)


@live
@pytest.mark.parametrize("policy", [p for p in zappolicies.WEAK if p not in zappolicies.WAITS])
def test_every_rule_of_a_quick_policy_finds_its_weak_page_and_no_sound_one(policy):
    zappolicies.finds_its_weak_pages_alone(policy)
