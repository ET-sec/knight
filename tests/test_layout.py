"""src/knight/layout.py is the one place that says where a build folder, or a part of Knight's own sandbox, stands."""
from __future__ import annotations

import ast
import datetime
import re
import sys
from pathlib import Path

import pytest
import yaml

from knight import images, layout, netrelay, profile, supply, tools

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import make_seccomp  # noqa: E402
import pins  # noqa: E402

CONTAINERS = ["agent-probe", "agent-scan", "api-map", "browser", "browser-signin", "caldera-import", "canary", "confirm", "crawler", "directory-paths",
              "dnsx", "ffuf", "garak", "ghidra", "github-org", "graphql-cop", "grpcurl", "invoke-atomic", "jwt_tool", "kubescape", "mcp-call", "mcpfuzz", "metasploit", "naabu", "nmap", "nuclei", "oast",
              "oidcflow", "osint", "param-finder", "pyrit", "re-identify", "rea", "replay", "s3scanner", "signin", "smugglex", "sqlmap", "stealth", "subfinder", "tshark", "wcvs", "zap", "zap-active", "zeek"]
SANDBOX = ["broker", "egress", "guard", "holder", "proxy", "seccomp", "vm", "wrapper"]


def _tree(root: Path, *files: str) -> Path:
    for file in files:
        (root / file).parent.mkdir(parents=True, exist_ok=True)
        (root / file).write_text("FROM scratch\n", encoding="utf-8")
    return root


def test_every_folder_stands_in_its_place_and_no_other_folder_stands_beside_it():
    assert sorted(p.name for p in (ROOT / "containers").iterdir() if p.is_dir()) == CONTAINERS
    assert sorted(p.name for p in (ROOT / "sandbox").iterdir() if p.is_dir()) == SANDBOX == sorted(layout.SANDBOX_NAMES)
    for name in CONTAINERS + SANDBOX:
        assert layout.folder(name, ROOT).is_dir() and layout.short(layout.place(name)) == name


def test_a_profile_names_its_folder_by_the_short_name_and_the_folder_is_there():
    named = {data["build"] for path in sorted((ROOT / "profiles").rglob("*.yaml")) if "build" in (data := yaml.safe_load(path.read_text(encoding="utf-8")))}
    assert len(named) >= 20 and all(layout.NAME.fullmatch(name) and (layout.folder(name, ROOT) / "Dockerfile").is_file() for name in named)
    assert set(tools.folders()) <= set(layout.holding(ROOT))


def test_holding_finds_every_build_file_the_pin_check_finds_outside_the_lab():
    # The two lists are made apart: pins.py walks the tracked files at any depth, and holding looks in the two places alone.
    walked = sorted(Path(folder).name for folder, _ in pins.build_files(ROOT) if not folder.startswith("lab/"))
    assert layout.holding(ROOT) == walked and len(walked) == 50
    assert layout.strays(ROOT) == [] and layout.strays(ROOT, supply.LOCK) == []


@pytest.mark.parametrize("path", ["Dockerfile", "nmap/Dockerfile", "extra/Dockerfile", "containers/guard/Dockerfile", "sandbox/nmap/Dockerfile", "containers/Bad.Name/Dockerfile"])
def test_a_build_folder_anywhere_else_is_a_stray_and_no_name_reaches_it(tmp_path, path):
    root = _tree(tmp_path, path, "containers/naabu/Dockerfile", "sandbox/broker/Dockerfile", "lab/lure/Dockerfile")
    assert layout.strays(root) == [path]
    assert layout.holding(root) == ["broker", "naabu"]


def test_lock_problems_names_a_stray_lock_and_a_stray_dockerfile(tmp_path):
    root = _tree(tmp_path, "nmap/Dockerfile", "extra/tool.lock")
    for name in ("catalog", "config"):
        (root / name).symlink_to(ROOT / name)
    found = supply.lock_problems(root)
    assert [f.split(": ", 1)[0] for f in found if supply._STRAY_TEXT in f] == ["extra/tool.lock", "nmap/Dockerfile"]


@pytest.mark.parametrize("name", ["../nmap", "containers/nmap", "/nmap", ".", "", "nmap/", "Nmap"])
def test_a_name_with_a_slash_or_no_plain_name_is_refused_before_it_is_placed(name):
    with pytest.raises(images.ImageError, match="must be one folder name"):
        images.source_sha256(name, ROOT)


@pytest.mark.parametrize("path", ["nmap", "containers/guard", "sandbox/nmap", "containers/nmap/x", "containers/", "/containers/nmap", "lab/lure", ""])
def test_a_path_that_is_no_name_s_place_has_no_short_name(path):
    assert layout.short(path) is None and layout.short("containers/nmap") == "nmap"


@pytest.mark.parametrize(("name", "link"), [("nmap", "containers"), ("nmap", "containers/nmap"), ("guard", "sandbox"), ("guard", "sandbox/guard")])
def test_a_link_in_place_of_the_folder_or_of_the_one_that_holds_it_is_refused(tmp_path, name, link):
    root = _tree(tmp_path / "root", "README.md")
    real = _tree(tmp_path / "away", f"{layout.place(name)}/Dockerfile")
    (root / link).parent.mkdir(exist_ok=True)
    (root / link).symlink_to(real / link)
    assert layout.linked(name, root) == link
    with pytest.raises(images.ImageError, match="is a symbolic link"):
        images.source_sha256(name, root)
    with pytest.raises(supply.LockError, match="is a symbolic link"):
        supply.read_lock(name, root)


@pytest.mark.parametrize("link", ["sandbox", "sandbox/seccomp"])
def test_a_seccomp_profile_is_never_read_through_a_linked_folder(tmp_path, link):
    root = _tree(tmp_path / "root", "README.md")
    (root / link).parent.mkdir(exist_ok=True)
    (root / link).symlink_to(ROOT / link)
    with pytest.raises(profile.ProfileError, match=rf"^{link} is a symbolic link"):
        profile.seccomp_path("replay", root)


def test_no_build_context_is_staged_through_a_linked_folder(tmp_path):
    root = _tree(tmp_path / "root", "README.md")
    for name in ("catalog", "config", "containers", "sandbox"):
        (root / name).symlink_to(ROOT / name)
    lock = supply.canonical_lock_bytes(supply.read_lock("naabu", ROOT))
    (tmp_path / "work").mkdir()
    with pytest.raises(supply.FetchError, match=r"^cannot stage naabu: containers is a symbolic link"):
        supply.stage("naabu", lock, tmp_path / "work", root=root, today=datetime.date(2026, 12, 27))
    assert list((tmp_path / "work").iterdir()) == []


def test_the_folder_of_the_knight_home_keeps_its_name_when_the_repositorys_moves():
    from knight import container

    assert container.SECCOMP_COPIES == "seccomp" and profile.seccomp_path("replay", ROOT) == ROOT / "sandbox/seccomp/replay.json"
    assert make_seccomp.FOLDER == layout.place("seccomp")
    assert (layout.folder(netrelay.PROFILE[0], ROOT) / netrelay.PROFILE[1]).is_file()


def test_no_other_module_of_knight_joins_a_path_to_one_of_the_two_places():
    # A second place that finds a folder would keep the old answer the day this one changes.
    joined = re.compile(rf"(containers|sandbox)(/({'|'.join(CONTAINERS + SANDBOX)})(/.*)?)?")
    found = []
    for path in sorted((ROOT / "src/knight").rglob("*.py")):
        if path.name == "layout.py":
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div) and isinstance(node.right, ast.Constant) and joined.fullmatch(str(node.right.value)):
                found.append(f"{path.relative_to(ROOT)}:{node.lineno}")
    assert found == []
