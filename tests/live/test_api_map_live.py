"""The static API mapper against the bundled lab: a crawl of Juice Shop, then a map of the scripts that crawl kept.

The map takes its script list from the crawl's sealed record alone (run.api_map_scripts), so the crawl comes first, under
the same engagement. Opt in with KNIGHT_LAB_TESTS=1, in CI's lab-6 job.
"""

from __future__ import annotations

import os
import shutil

import pytest

import livelab
from knight import lab, run
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from test_run import home, verified  # noqa: F401 - fixtures

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

TARGET = "juice-shop.lab.test"
ORIGIN = {"target": TARGET, "inputs": {"scheme": "http", "port": 3000}}
CRAWL = {"run_id": "map", "lane": "web", "tool": "scrapling", "profile": "fetch", **ORIGIN}
MAP = {"run_id": "map", "lane": "web", "tool": "api-map", "profile": "static", **ORIGIN}


@live
def test_a_static_map_after_a_crawl_names_juice_shops_api_paths_at_the_crawls_address(verified, home):  # noqa: F811
    lab.up()
    eng = livelab.engagement("apimap")
    _, public, scope_doc = livelab.signed(home.parent, eng)
    crawl = run.execute(dict(CRAWL, engagement=eng), scope_doc, public)
    assert crawl.status == "done", crawl.reasons
    # The command opens the reader the map reads the crawl's sealed records with (run.replay_reader); a test must too.
    reader = run.replay_reader([dict(MAP, engagement=eng)], eng)
    result = run.execute(dict(MAP, engagement=eng), scope_doc, public, reader=reader)
    assert result.status == "done", result.reasons
    assert result.call["api_map_scripts"], "the crawl kept no same-origin script"
    paths = [c["path_template"] for c in result.api_endpoints or []]
    # Juice Shop's own scripts name its routes under /rest/ and /api/.
    assert any(p.startswith(("/rest/", "/api/")) for p in paths), paths
    assert result.call["resolved_address"] == crawl.call["resolved_address"]
