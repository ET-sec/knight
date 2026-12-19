"""Build hook: bundle the gate, catalog, profiles, guard, browser, crawler, both zap folders, the seccomp
profiles, garak, osint fetcher, replay tool, lab, schemas, example scopes, config, the recorded
demo bundle and the stand-alone bundle checker into the package.

These files live at the top of the repository so they are easy to read and
review. An installed knight needs them too, so the build copies them into
knight/_resources, and knight.gate.repo_root() finds them there.
"""

import shutil
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py

RESOURCES = ["policy", "catalog", "profiles", "guard", "broker", "egress", "browser", "crawler", "zap", "zap-active", "seccomp", "garak", "osint", "replay", "lab", "schemas", "examples/scope", "config", "demo", "checker"]


class BundleResources(build_py):
    def run(self):
        super().run()
        root = Path(__file__).resolve().parent
        dest = Path(self.build_lib) / "knight" / "_resources"
        for name in RESOURCES:
            target = dest / name
            if target.exists():
                shutil.rmtree(target)
            shutil.copytree(root / name, target)


setup(cmdclass={"build_py": BundleResources})
