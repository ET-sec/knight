"""scripts/pins.py finds every pin in a repository tree and flags the ones that are not pins, and
scripts/check_repo.py fails on them."""

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
FIXTURE = REPO / "tests" / "fixtures" / "pins"


def load(name):
    sys.path.insert(0, str(REPO / "scripts"))
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", REPO / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # dataclasses look their module up by name
    spec.loader.exec_module(mod)
    return mod


pins = load("pins")


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "repo"
    shutil.copytree(FIXTURE, root)
    # Folders the walk must skip: dependencies, virtual environments and tests. Made here, since git ignores two of them.
    for skip in ("node_modules/pkg", ".venv/lib", "tests/inner"):
        (root / skip).mkdir(parents=True)
        (root / skip / "Dockerfile").write_text("FROM example/ignored:latest\n")
    return root


def found(root):
    return {(p.file, p.line, p.kind, p.ref, p.pinned) for p in pins.discover(root)}


D1, D2, D3 = ("sha256:" + c * 64 for c in "123")


def test_every_pin_in_the_tree_is_found(tree):
    assert found(tree) == {
        ("profiles/scout/pinned.yaml", 3, "image", f"example/probe:1.2.3@{D1}", True),
        ("profiles/web/tag_only.yaml", 3, "image", "ghcr.io/example/loose:2.0.0", False),
        ("app/Dockerfile", 2, "image", f"golang:1.25-bookworm@{D2}", True),
        ("app/Dockerfile", 5, "image", "alpine:3.22.6", False),
        ("built/Dockerfile", 2, "image", "${BASE}", False),
        ("lab/compose.yaml", 3, "image", f"registry.example.test:5000/team/target:v1.0.0@{D3}", True),
        ("lab/compose.yaml", 5, "image", "example/loose-target:latest", False),
        (".github/workflows/ci.yml", 8, "release", "open-policy-agent/opa@1.15.2", True),
        (".github/workflows/ci.yml", 11, "release", "example/checked@8.30.1", True),
        (".github/workflows/ci.yml", 16, "release", "example/unchecked@0.9.0", False),
    }


def test_unpinned_pins_say_why(tree):
    why = {p.ref: p.problem for p in pins.unpinned(pins.discover(tree))}
    assert why == {
        "ghcr.io/example/loose:2.0.0": "not pinned by digest",
        "alpine:3.22.6": "not pinned by digest",
        "${BASE}": "set by a variable, so nothing can check what runs",
        "example/loose-target:latest": "not pinned by digest",
        "example/unchecked@0.9.0": "downloaded without a SHA256 to check it against",
    }


def test_a_new_profile_is_picked_up_with_no_edits(tree):
    (tree / "profiles" / "osint").mkdir()
    (tree / "profiles" / "osint" / "new.yaml").write_text("tool: new\nimage: example/new:0.1.0\n")
    new = [p for p in pins.discover(tree) if p.file == "profiles/osint/new.yaml"]
    assert [(p.name, p.pinned) for p in new] == [("new", False)]


def test_a_new_build_folder_is_picked_up_with_no_edits(tree):
    (tree / "zap").mkdir()
    (tree / "zap" / "Dockerfile").write_text(f"FROM ghcr.io/zaproxy/zaproxy:2.17.0@{D1}\n")
    new = [p for p in pins.discover(tree) if p.file == "zap/Dockerfile"]
    assert [(p.registry, p.repository, p.tag, p.digest, p.pinned) for p in new] == [
        ("ghcr.io", "zaproxy/zaproxy", "2.17.0", D1, True)]


@pytest.mark.parametrize("ref, want", [
    ("python:3.12-slim", ("docker.io", "library/python", "3.12-slim", "")),
    (f"instrumentisto/nmap:7.98-r2@{D1}", ("docker.io", "instrumentisto/nmap", "7.98-r2", D1)),
    (f"ghcr.io/zaproxy/zaproxy@{D2}", ("ghcr.io", "zaproxy/zaproxy", "", D2)),
    ("localhost:5000/team/app:1", ("localhost:5000", "team/app", "1", "")),
])
def test_image_references_split_the_way_docker_reads_them(ref, want):
    assert pins.parse_image(ref) == want


def test_a_digest_that_is_not_sha256_is_not_a_pin():
    assert pins.image_pin("x", "f", 1, "example/x:1@sha256:abc").problem.startswith("digest is not sha256")


def test_pins_written_twice_collapse_into_one_row(tree):
    (tree / "lure").mkdir()
    (tree / "lure" / "Dockerfile").write_text(f"FROM golang:1.25-bookworm@{D2}\n")
    rows = [p for p in pins.grouped(pins.discover(tree)) if p.repository == "library/golang"]
    assert len(rows) == 1
    assert rows[0].used_in == ["app/Dockerfile:2", "lure/Dockerfile:1"]
    assert rows[0].name == "app base, lure base"


def test_the_real_repository_has_no_unpinned_image():
    assert pins.unpinned(pins.discover(REPO)) == []


def test_the_command_line_check_fails_on_an_unpinned_tree(tree):
    run = subprocess.run([sys.executable, str(REPO / "scripts" / "pins.py"), "--root", str(tree), "--check"],
                         capture_output=True, text=True)
    assert run.returncode == 1
    assert "profiles/web/tag_only.yaml:3: ghcr.io/example/loose:2.0.0 is not pinned by digest" in run.stderr


def test_check_repo_fails_on_a_profile_image_without_a_digest(tmp_path, monkeypatch):
    check_repo = load("check_repo")
    root = tmp_path / "repo"
    shutil.copytree(REPO / "profiles", root / "profiles")
    monkeypatch.setattr(check_repo, "ROOT", root)
    errors = []
    check_repo.check_pins(errors)
    assert errors == []
    nmap = root / "profiles" / "scout" / "nmap.yaml"
    text = nmap.read_text()
    nmap.write_text(text.replace(text.split("image: ", 1)[1].split("\n", 1)[0], "instrumentisto/nmap:7.98-r2"))
    check_repo.check_pins(errors)
    assert len(errors) == 1
    assert errors[0].startswith("profiles/scout/nmap.yaml:")
    assert "instrumentisto/nmap:7.98-r2 is not pinned by digest" in errors[0]
