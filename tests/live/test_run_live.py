"""The run loop against the bundled lab: one real scan, and the image ids its record holds.

Both tests stood in tests/test_run.py, whose other tests are offline and run in the unit shards, so the lab job that
ran that module spent about 850 s on them again, one after another (run 51338108382). Opt in with KNIGHT_LAB_TESTS=1,
in CI's lab-4 job.
"""

from __future__ import annotations

import json
import os
import shutil

import pytest

import livelab
import sealed
from knight import container, lab, run
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from test_run import SCAN, home, verified  # noqa: F401 - fixtures

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)


@live
def test_real_scan_of_the_lab_finds_juice_shop(verified, home):  # noqa: F811
    lab.up()
    eng = livelab.engagement("scan")
    _, public, scope_doc = livelab.signed(home.parent, eng)
    result = run.execute(dict(SCAN, engagement=eng), scope_doc, public)
    assert result.status == "done", result.reasons
    xml = sealed.evidence_bytes(eng, result.evidence_sha256).decode()
    assert 'portid="3000"' in xml and 'state="open"' in xml
    assert any(a["port"] == 3000 and a["state"] == "open" for a in result.assets)


@live
def test_the_recorded_image_ids_match_docker_image_inspect(verified, home, monkeypatch):  # noqa: F811
    # The exit sentence: run records carry image ids that docker image inspect matches. A lab name scan readies nmap's
    # image for the lookup and the scan and the guard's image; each id the record holds is the one docker image
    # inspect gives that image on the lanes daemon.
    lab.up()
    guards = []
    real = container.Docker.guard_image
    monkeypatch.setattr(container.Docker, "guard_image", lambda self, *a, **k: guards.append(real(self, *a, **k)) or guards[-1])
    eng = livelab.engagement("image-ids")
    _, public, scope_doc = livelab.signed(home.parent, eng)
    result = run.execute(dict(SCAN, engagement=eng), scope_doc, public)
    assert result.status == "done", result.reasons
    record = json.loads(sealed.text(result.record))
    (guard_image,) = guards
    for key, name in (("image_id", record["image"]), ("resolve_image_id", record["resolve_image"]), ("guard_image_id", guard_image)):
        inspected = livelab.docker("image", "inspect", "--format", "{{.Id}}", name)
        assert inspected.returncode == 0, inspected.stderr
        assert record[key] == inspected.stdout.strip(), key
