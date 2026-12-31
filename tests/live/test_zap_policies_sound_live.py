"""The live test of ZAP's attack rules over the practice site with none of its holes: no rule raises an alert there,
but for the one false alarm tests/zappolicies.py names. It is for
the policies whose rules ask for known addresses or for a whole page, which have no sound twin beside each weak page.
tests/zappolicies.py lists them.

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
@pytest.mark.parametrize("policy", zappolicies.BARE)
def test_no_rule_of_a_policy_raises_an_alert_on_the_same_site_without_its_holes(policy):
    assert zappolicies.scan(policy, "bare")["raised"] == zappolicies.BARE[policy]
