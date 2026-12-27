import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Folders the code reads through gate.repo_root() that the packaging tests hold to setup.py `RESOURCES` and MANIFEST.in;
# build folders (broker, egress, osint, replay, zap-active) are held by `RESOURCES` alone.
NEEDED = ("policy", "catalog", "profiles", "sandbox/guard", "containers/crawler", "containers/zap", "sandbox/seccomp", "containers/garak", "lab", "examples/scope", "config", "demo", "checker")


def _resources():
    tree = ast.parse((ROOT / "setup.py").read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "RESOURCES":
            return ast.literal_eval(node.value)
    raise AssertionError("setup.py has no RESOURCES list")


def test_every_bundled_resource_exists_and_ships_in_the_sdist():
    manifest = (ROOT / "MANIFEST.in").read_text().split("\n")
    for name in _resources():
        assert (ROOT / name).is_dir(), name
        assert f"graft {name}" in manifest, name
    for name in NEEDED:
        assert f"graft {name}" in manifest, name


def test_everything_the_code_reads_from_repo_root_is_bundled():
    bundled = set(_resources())
    for needed in NEEDED:
        assert needed in bundled, needed


def test_the_browser_build_folders_are_bundled():
    # images.ensure builds an image from its folder under repo_root, so an installed knight needs containers/browser/ there too, and
    # containers/browser-signin/, the signed-in browser's.
    assert "containers/browser-signin" in _resources() and (ROOT / "containers/browser-signin" / "Dockerfile").is_file()
    assert "containers/browser" in _resources()
    assert "graft containers/browser" in (ROOT / "MANIFEST.in").read_text().split("\n")
    assert (ROOT / "containers/browser" / "Dockerfile").is_file() and (ROOT / "containers/browser" / "browse.py").is_file()
