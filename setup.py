"""Build hook: an installed Knight carries the folders it reads at the top of the repository.

They live there so they are easy to read and review. An installed knight needs them too, so the build copies them
into knight/_resources, where knight.gate.repo_root() finds them, the folders Docker builds from in one archive that
knight.packed reads. Which files those are is scripts/release_files.py's to say, from git, or from the list a source
package carries. An editable install copies none: it reads the clone.
"""

import importlib.util
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py
from setuptools.command.sdist import sdist

ROOT = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("knight_release_files", ROOT / "scripts" / "release_files.py")
release_files = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(release_files)


class BundleResources(build_py):
    def run(self):
        super().run()
        if self.editable_mode:
            return
        built = Path(self.build_lib)
        try:
            # The folders first: they replace what an older build laid there, and are left out of the question after it.
            release_files.lay(ROOT, built / "knight" / release_files.RESOURCES)
            release_files.check_package(ROOT, built)
        except release_files.ReleaseError as exc:
            raise SystemExit(f"error: {exc}") from None


class SourcePackage(sdist):
    def make_release_tree(self, base_dir, files):
        try:
            kept = release_files.released(ROOT, files)
            listing = release_files.listing(ROOT, kept)
        except release_files.ReleaseError as exc:
            raise SystemExit(f"error: {exc}") from None
        own = {name for name in files if release_files.written(ROOT, name)} - {release_files.LIST}
        super().make_release_tree(base_dir, sorted({*kept, *own}))
        # setuptools hard links the files it lays, so the list is made new and never written through a link.
        target = Path(base_dir) / release_files.LIST
        target.unlink(missing_ok=True)
        target.write_bytes(listing.encode("utf-8"))


setup(cmdclass={"build_py": BundleResources, "sdist": SourcePackage})
