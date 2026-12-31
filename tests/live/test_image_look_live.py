"""A look inside each image `knight tools install` builds: no shell, no package manager, no pip.

The probes are tests/test_tools.py's, which looks into Knight's own images and the lab's. These stand apart because a
lab job builds the tools its own tests start (scripts/lab-minutes.toml `[images]`), and a look into every tool's image
belongs in the one job that installs every tool. The browser images are looked into by tests/live/test_browser_egress_live.py.
"""

from __future__ import annotations

import io
import os
import shutil
import tarfile

import livelab
import pytest
import test_tools
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home

from knight import daemons, images, supply, tools

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)


@live
@pytest.mark.parametrize("name", test_tools.INSTALLED_IMAGES)
def test_each_installed_python_image_has_no_shell_no_pip_no_ensurepip_and_no_pip_wheel(name):
    if supply.not_for_here(tools.catalog().get(name)):
        # The install leaves a tool of lane re alone out by name on a machine that is no Mac, so no image of it is here to
        # probe; on a Mac it is installed and probed. Said in the skip's reason, never passed over in silence.
        pytest.skip(f"{name}: a call to {name} runs on a Mac alone, in knight-re, and this machine is none, so the install "
                    "left it out and no image of it is here to probe")
    test_tools.look(name)


@live
@pytest.mark.parametrize("folder", ["naabu", "nmap"])
def test_the_built_scout_images_have_no_shell_and_no_package_manager(folder):
    tag = images.ensure(folder, daemon=daemons.lanes())
    create = livelab.docker("create", tag)
    assert create.returncode == 0, create.stderr
    created = create.stdout.strip()
    try:
        export = livelab.docker("export", created, text=False)
        assert export.returncode == 0, export.stderr
        listing = export.stdout
    finally:
        livelab.docker("rm", created)
    names = set(tarfile.open(fileobj=io.BytesIO(listing)).getnames())
    assert not names & {"bin/sh", "bin/busybox", "sbin/apk", "usr/bin/ssl_client"}
    # apk's record of what is installed stays, so a scanner still sees the packages left.
    assert "lib/apk/db/installed" in names
