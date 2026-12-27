"""Build hook: bundle the gate, catalog, profiles, guard, both browser folders, crawler, both zap folders, the seccomp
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

RESOURCES = ["policy", "catalog", "profiles", "sandbox/guard", "sandbox/broker", "sandbox/egress", "containers/browser", "containers/browser-signin", "containers/crawler", "containers/zap",
             "containers/zap-active", "sandbox/seccomp", "containers/garak", "containers/osint", "containers/replay", "lab", "examples/scope", "config",
             "demo", "checker"]
# In config/ and in no installed package: the knowledge base, which no released lane reads, and the registry of the
# documents' facts, which only the repository's own checks read.
LEFT_OUT = {"config": ("kb", "facts.yaml")}


class BundleResources(build_py):
    def run(self):
        super().run()
        root = Path(__file__).resolve().parent
        dest = Path(self.build_lib) / "knight" / "_resources"
        for name in RESOURCES:
            target = dest / name
            if target.exists():
                shutil.rmtree(target)
            shutil.copytree(root / name, target, ignore=shutil.ignore_patterns(*LEFT_OUT.get(name, ())))


setup(cmdclass={"build_py": BundleResources})
