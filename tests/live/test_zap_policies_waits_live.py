"""The live test of ZAP's attack rules, the policies with rules that wait fifteen seconds a request: as
tests/live/test_zap_policies_live.py, in a file of its own for its minutes. tests/zappolicies.py lists the pages.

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
@pytest.mark.parametrize("policy", zappolicies.WAITS)
def test_every_rule_of_a_waiting_policy_finds_its_weak_page_and_no_sound_one(policy):
    zappolicies.finds_its_weak_pages_alone(policy)
