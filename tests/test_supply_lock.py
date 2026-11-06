"""The tool lock: each third-party build folder carries a tool.lock that names what Knight builds it from.

A lock names the tool, its version, every artifact with its address and SHA-256 (or the image digest, the Go module's
h1: hash or the wheel's SHA-256), the signer copied from the tool's trust row, the signature's address, the upstream
release date and the folder. It is canonical JSON, `knight-tool-lock/1`, and sits in the build folder, so the folder
hash (images.source_sha256) covers it and a lock edit moves the exec_sha256 of every call built from the folder
(tests/test_binding.py). `supply.lock_problems` holds each lock to its trust row and to the pins its folder builds
from, and scripts/check_repo.py `check_tool_locks` refuses the same locks.
"""

import datetime
import hashlib
import importlib.util
import json
import re
import shutil
from pathlib import Path

import fakebackend
import gitrepo
import pytest
import yaml

from knight import binding, supply

REPO = Path(__file__).resolve().parents[1]
# Each third-party build folder and the trust row its lock answers to.
LOCKED = {"nmap": "nmap", "naabu": "naabu", "zap": "zap", "crawler": "scrapling"}


def copy_repo(root: Path) -> Path:
    """The parts of the checkout the locks are checked against: the trust table, the catalog and every build folder,
    with the wrapper tree nmap and naabu build from."""
    shutil.copytree(REPO / "config" / "supply", root / "config" / "supply")
    shutil.copytree(REPO / "catalog", root / "catalog")
    for dockerfile in REPO.glob("*/Dockerfile"):
        shutil.copytree(dockerfile.parent, root / dockerfile.parent.name, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(REPO / "wrapper", root / "wrapper")
    return root


@pytest.fixture
def repo(tmp_path):
    return copy_repo(tmp_path / "repo")


def lock(root: Path, folder: str) -> dict:
    return json.loads((root / folder / supply.LOCK).read_bytes())


def write_lock(root: Path, folder: str, entry: dict) -> None:
    (root / folder / supply.LOCK).write_bytes(supply.canonical_lock_bytes(entry))


def edit_lock(root: Path, folder: str, change) -> None:
    entry = lock(root, folder)
    change(entry)
    write_lock(root, folder, entry)


def replace(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == 1, f"{old!r} must appear once in {path}"
    path.write_text(text.replace(old, new), encoding="utf-8")


def test_every_folder_with_a_trust_row_has_a_tool_lock_that_matches_its_pins():
    assert supply.lock_problems(REPO) == []
    rows = {row.tool: row for row in supply.trust_rows(REPO)}
    assert supply.locked_folders(REPO) == LOCKED
    for folder, tool in LOCKED.items():
        raw = (REPO / folder / supply.LOCK).read_bytes()
        entry = supply.read_lock(folder, REPO)
        assert raw == supply.canonical_lock_bytes(entry)
        assert entry["format"] == supply.LOCK_FORMAT == "knight-tool-lock/1"
        assert (entry["tool"], entry["folder"], entry["tier"]) == (tool, folder, "repo")
        assert entry["signer"] == {"kind": rows[tool].kind, "identity": rows[tool].identity}
    # Each lock names the very pin its folder builds from today.
    nmap = supply.read_lock("nmap", REPO)
    [tarball] = nmap["artifacts"]
    dockerfile = (REPO / "nmap" / "Dockerfile").read_text(encoding="utf-8")
    # Knight fetches and verifies the tarball on the host (supply.fetch); the image build copies it and fetches nothing.
    assert f"\nCOPY artifacts/{tarball['name']} /src/nmap.tar.bz2\n" in dockerfile
    assert "\nADD " not in dockerfile and "https://nmap.org/dist/" not in dockerfile
    assert nmap["signature"] == tarball["url"].replace("/dist/", "/dist/sigs/") + ".asc"
    [module] = supply.read_lock("naabu", REPO)["artifacts"]
    assert f"{module['path']} {module['version']} {module['h1']}\n" in (REPO / "naabu" / "go.sum").read_text(encoding="utf-8")
    [image] = supply.read_lock("zap", REPO)["artifacts"]
    assert f"FROM {image['ref']}\n" in (REPO / "zap" / "Dockerfile").read_text(encoding="utf-8")
    [wheel] = supply.read_lock("crawler", REPO)["artifacts"]
    assert wheel["name"].endswith("-py3-none-any.whl")
    assert f"--hash=sha256:{wheel['sha256']}" in (REPO / "crawler" / "requirements.txt").read_text(encoding="utf-8")


def test_the_lock_hash_is_the_sha256_of_its_canonical_bytes_as_binding_encodes_them():
    for folder in LOCKED:
        entry = supply.read_lock(folder, REPO)
        assert supply.canonical_lock_bytes(entry) == binding.canonical_bytes(entry)
        assert supply.lock_sha256(entry) == hashlib.sha256((REPO / folder / supply.LOCK).read_bytes()).hexdigest()


def test_a_lock_not_written_canonically_is_refused(repo):
    entry = lock(repo, "nmap")
    (repo / "nmap" / supply.LOCK).write_text(json.dumps(entry, indent=2), encoding="utf-8")
    with pytest.raises(supply.LockError, match=r"^nmap/tool\.lock: not canonical JSON"):
        supply.read_lock("nmap", repo)


def test_a_folder_with_a_trust_row_and_no_lock_fails(repo):
    (repo / "zap" / supply.LOCK).unlink()
    assert supply.lock_problems(repo) == ["zap/tool.lock: missing; zap has a trust row, so its build folder needs a "
                                          "tool lock"]


def test_a_lock_naming_another_signer_than_its_trust_row_fails(repo):
    other = "0" * 40
    edit_lock(repo, "nmap", lambda e: e["signer"].update(identity=other))
    assert supply.lock_problems(repo) == [
        f"nmap/tool.lock: signer is {{'identity': '{other}', 'kind': 'openpgp'}}, and nmap's trust row pins "
        "{'identity': '436D66AB9A798425FDA0E3F801AF9F036B9355D0', 'kind': 'openpgp'}"]
    edit_lock(repo, "nmap", lambda e: e["signer"].update(kind="none", identity=""))
    assert supply.lock_problems(repo)[0].startswith("nmap/tool.lock: signer is {'identity': '', 'kind': 'none'}")


def test_no_lock_names_opa(repo):
    # A build folder named for OPA with a lock of its own.
    shutil.copytree(repo / "nmap", repo / "opa")
    edit_lock(repo, "opa", lambda e: e.update(tool="opa", folder="opa"))
    found = supply.lock_problems(repo)
    assert "opa/tool.lock: opa has no trust row with a build folder in catalog/tools.yaml, so it takes no tool lock" in found
    assert any(p.startswith("opa/tool.lock: OPA is Knight's judge") for p in found), found
    # A lock in a third-party folder that names OPA as its tool.
    shutil.rmtree(repo / "opa")
    edit_lock(repo, "nmap", lambda e: e.update(tool="open-policy-agent"))
    [problem] = supply.lock_problems(repo)
    assert problem.startswith("nmap/tool.lock: OPA is Knight's judge")


def test_a_lock_in_an_in_house_folder_fails(repo):
    shutil.copy(repo / "nmap" / supply.LOCK, repo / "guard" / supply.LOCK)
    assert "guard/tool.lock: guard has no trust row with a build folder in catalog/tools.yaml, so it takes no tool lock" in supply.lock_problems(repo)


PIN_EDITS = {
    "nmap tarball": ("nmap", "Dockerfile", "COPY artifacts/nmap-7.993.tar.bz2 ", "COPY artifacts/nmap-7.992.tar.bz2 ",
                     "nmap/tool.lock: artifact nmap-7.993.tar.bz2 is not a file nmap/Dockerfile copies from artifacts/"),
    "naabu module": ("naabu", "go.sum", "naabu/v2 v2.7.0 h1:Qx", "naabu/v2 v2.7.0 h1:Rx",
                     "naabu/tool.lock: artifact module github.com/projectdiscovery/naabu/v2 v2.7.0 is not a line of naabu/go.sum"),
    "zap image": ("zap", "Dockerfile", "zaproxy:2.17.0@sha256:9624", "zaproxy:2.17.0@sha256:8624",
                  "zap/tool.lock: artifact image ghcr.io/zaproxy/zaproxy:2.17.0@sha256:9624"),
    "scrapling wheel": ("crawler", "requirements.txt", "sha256:ae66bde9", "sha256:be66bde9",
                        "crawler/tool.lock: artifact scrapling-0.4.15-py3-none-any.whl is not a hash crawler/requirements.txt pins"),
}


@pytest.mark.parametrize("edit", sorted(PIN_EDITS))
def test_a_lock_that_no_longer_matches_its_folders_pin_fails(repo, edit):
    folder, name, old, new, message = PIN_EDITS[edit]
    replace(repo / folder / name, old, new)
    found = supply.lock_problems(repo)
    assert len(found) == 1 and found[0].startswith(message), found


def test_an_artifact_on_a_host_its_trust_row_does_not_name_fails(repo):
    def move(entry):
        entry["artifacts"][0]["url"] = entry["artifacts"][0]["url"].replace("https://nmap.org/", "https://mirror.example.com/")

    edit_lock(repo, "nmap", move)
    assert supply.lock_problems(repo) == ["nmap/tool.lock: mirror.example.com is not one of the hosts nmap's trust row "
                                          "names (nmap.org)"]


def test_an_openpgp_locks_version_must_be_in_its_artifact_and_signature_names(repo):
    # Findings-C row 14: a lock that names version 7.993 but fetches, builds and reports the 7.80 tarball. Every
    # other field agrees with 7.80, so the only disagreement is the version the operator would consent to. Before
    # the fix this passes lock_problems and _fetchable; the consent screen, manifest and report would then name a
    # version the installed tool is not.
    def to_780(e):
        e["artifacts"][0].update(name="nmap-7.80.tar.bz2", url="https://nmap.org/dist/nmap-7.80.tar.bz2")
        e["signature"] = "https://nmap.org/dist/sigs/nmap-7.80.tar.bz2.asc"

    edit_lock(repo, "nmap", to_780)
    replace(repo / "nmap" / "Dockerfile", "COPY artifacts/nmap-7.993.tar.bz2 /src/nmap.tar.bz2",
            "COPY artifacts/nmap-7.80.tar.bz2 /src/nmap.tar.bz2")
    assert supply.lock_problems(repo) == [
        "nmap/tool.lock: artifact nmap-7.80.tar.bz2 does not carry the lock's version 7.993 in its file name",
        "nmap/tool.lock: the detached signature nmap-7.80.tar.bz2.asc does not carry the lock's version 7.993 in its "
        "file name"]
    # The fetch path refuses the same mismatch, naming the version and the artifact.
    entry = lock(repo, "nmap")
    row = {r.tool: r for r in supply.trust_rows(repo)}["nmap"]
    with pytest.raises(supply.FetchError, match=r"nmap-7\.80\.tar\.bz2 does not carry the lock's version 7\.993"):
        supply._fetchable(entry, row, datetime.date(2026, 11, 5))
    # A correct lock, version in both names, still passes both paths.
    assert supply.lock_problems(REPO) == []
    good = supply.read_lock("nmap", REPO)
    assert supply._fetchable(good, row, datetime.date(2026, 11, 5)) == good["artifacts"]


def _versions(version: str, name: str) -> list[str]:
    entry = {"tool": "nmap", "version": version, "artifacts": [{"name": name}],
             "signature": f"https://nmap.org/dist/sigs/{name}.asc"}
    return supply._file_versions("nmap/tool.lock", entry)


@pytest.mark.parametrize(("version", "name"), [("7.993", "nmap-7.993.tar.bz2"), ("7.80", "nmap-7.80.tar.bz2"),
                                               ("1.2.3", "nmap-1.2.3.tar.gz")])
def test_an_openpgp_file_name_carries_the_version_right_after_the_tool_name(version, name):
    # The version is the token after `<tool>-`, and a dot and a non-digit follow it, so
    # nmap-<version>.tar.bz2 and its .asc pass.
    assert _versions(version, name) == []


@pytest.mark.parametrize(("version", "name"), [
    ("1", "nmap-7.80-1.src.rpm"), ("7.993", "nmap-7.80-7.993.tar.bz2"), ("win32", "nmap-7.80-win32.zip"),
    ("7", "nmap-7.993.tar.bz2"), ("7.99", "nmap-7.99.1.tar.bz2"), ("7.8", "nmap-7.80.tar.bz2"),
    ("7.993", "7.993.tar.bz2"), ("7.993", "foo7.993.tar.bz2"), ("7.993", "zenmap-7.993.tar.bz2"),
    ("7.993", "nmap-7x993.tar.bz2")])
def test_an_openpgp_file_name_with_the_version_anywhere_but_after_the_tool_name_fails(version, name):
    # The check before this matched the version as any token after a hyphen and before a dot,
    # so version 1 passed for the 7.80 source rpm, 7.993 for a name that ends in it, and 7 or 7.99 for a longer
    # dotted version: the screen and the manifest would name a version the build is not. The name must also start
    # with the tool's, so another tool's file, zenmap's for nmap, does not pass. The version is matched as text, so
    # the dot in 7.993 matches only a dot, never the x of nmap-7x993.
    assert _versions(version, name) == [
        f"nmap/tool.lock: artifact {name} does not carry the lock's version {version} in its file name",
        f"nmap/tool.lock: the detached signature {name}.asc does not carry the lock's version {version} in its file "
        "name"]


def test_an_openpgp_file_name_that_ends_at_the_version_fails():
    # A dot must follow the version, so an artifact named nmap-7.993, with nothing after the
    # version, fails even when its signature, nmap-7.993.tar.bz2.asc, passes.
    entry = {"tool": "nmap", "version": "7.993", "artifacts": [{"name": "nmap-7.993"}],
             "signature": "https://nmap.org/dist/sigs/nmap-7.993.tar.bz2.asc"}
    assert supply._file_versions("nmap/tool.lock", entry) == [
        "nmap/tool.lock: artifact nmap-7.993 does not carry the lock's version 7.993 in its file name"]


def test_an_openpgp_lock_whose_version_is_a_dotted_prefix_of_the_files_fails(repo):
    # Version 7 against the 7.993 tarball passed check_repo and the fetch.
    edit_lock(repo, "nmap", lambda e: e.update(version="7"))
    assert supply.lock_problems(repo) == [
        "nmap/tool.lock: artifact nmap-7.993.tar.bz2 does not carry the lock's version 7 in its file name",
        "nmap/tool.lock: the detached signature nmap-7.993.tar.bz2.asc does not carry the lock's version 7 in its "
        "file name"]
    row = {r.tool: r for r in supply.trust_rows(repo)}["nmap"]
    with pytest.raises(supply.FetchError, match=r"nmap-7\.993\.tar\.bz2 does not carry the lock's version 7 "):
        supply._fetchable(lock(repo, "nmap"), row, datetime.date(2026, 11, 5))


def test_a_signed_folder_whose_dockerfile_fetches_its_tool_itself_fails(repo):
    # The image build must not fetch the tarball: only the host fetch checks its signature against the pinned key.
    replace(repo / "nmap" / "Dockerfile", "COPY artifacts/nmap-7.993.tar.bz2 /src/nmap.tar.bz2",
            "ADD --checksum=sha256:270e55f04915bfcecb5db8feb959d4c5ba86a48c094520a4f1c07571e1c79c59 "
            "https://nmap.org/dist/nmap-7.993.tar.bz2 /src/nmap.tar.bz2")
    assert supply.lock_problems(repo) == [
        "nmap/tool.lock: artifact nmap-7.993.tar.bz2 is not a file nmap/Dockerfile copies from artifacts/",
        "nmap/Dockerfile: ADD fetches https://nmap.org/dist/nmap-7.993.tar.bz2 during the build; Knight fetches and "
        "verifies each artifact on the host (supply.fetch) and the Dockerfile copies it from artifacts/"]


MALFORMED = {
    "unknown key": (lambda e: e.update(extra=1), "unknown key extra"),
    "missing key": (lambda e: e.pop("released"), "missing released"),
    "format": (lambda e: e.update(format="knight-tool-lock/2"), "format must be knight-tool-lock/1"),
    "tier": (lambda e: e.update(tier="nightly"), "tier must be one of repo, latest"),
    "plain http": (lambda e: e["artifacts"][0].update(url="http://nmap.org/dist/nmap-7.993.tar.bz2"), "must be https://"),
    "short sha256": (lambda e: e["artifacts"][0].update(sha256="ab"), "sha256 must be 64 lower-case hexadecimal digits"),
    "size": (lambda e: e["artifacts"][0].update(size=-1), "size must be a whole number of bytes above 0, or null"),
    "released": (lambda e: e.update(released="2026-13-40"), "released must be a date, YYYY-MM-DD"),
    "folder": (lambda e: e.update(folder="naabu"), "names folder naabu, and it sits in nmap"),
    "no artifacts": (lambda e: e.update(artifacts=[]), "artifacts must be a list of one or more"),
    "no signature": (lambda e: e.update(signature=""), "signer kind openpgp needs a signature address"),
}


@pytest.mark.parametrize("case", sorted(MALFORMED))
def test_a_malformed_lock_is_refused(repo, case):
    change, message = MALFORMED[case]
    edit_lock(repo, "nmap", change)
    with pytest.raises(supply.LockError, match=r"^nmap/tool\.lock: ") as raised:
        supply.read_lock("nmap", repo)
    assert message in str(raised.value)
    assert any(message in p for p in supply.lock_problems(repo))


def test_a_lock_holding_one_key_twice_or_a_symbolic_link_is_refused(repo):
    raw = (repo / "nmap" / supply.LOCK).read_bytes()
    (repo / "nmap" / supply.LOCK).write_bytes(raw[:-1] + b',"tool":"nmap"}')
    with pytest.raises(supply.LockError, match="duplicate key 'tool'"):
        supply.read_lock("nmap", repo)
    (repo / "nmap" / supply.LOCK).unlink()
    (repo / "nmap" / supply.LOCK).symlink_to(repo / "naabu" / supply.LOCK)
    with pytest.raises(supply.LockError, match="is a symbolic link"):
        supply.read_lock("nmap", repo)


def load_check_repo(root: Path, monkeypatch):
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "ROOT", root)
    return mod


def test_check_tool_locks_refuses_what_lock_problems_refuses_and_an_untracked_lock(repo, monkeypatch):
    gitrepo.init(repo)
    gitrepo.stage(repo, ".")
    mod = load_check_repo(repo, monkeypatch)
    errors: list[str] = []
    mod.check_tool_locks(errors)
    assert errors == []
    edit_lock(repo, "zap", lambda e: e.update(version="2.17.1"))
    (repo / "naabu" / supply.LOCK).unlink()
    gitrepo.stage(repo, ".")
    shutil.copy(REPO / "naabu" / supply.LOCK, repo / "naabu" / supply.LOCK)
    errors = []
    mod.check_tool_locks(errors)
    assert errors == ["naabu/tool.lock: not tracked by git; commit it with the folder it locks",
                      "zap/tool.lock: version 2.17.1 is not the tag of the image it names, 2.17.0"]


def test_a_lock_in_a_folder_the_catalog_no_longer_names_for_its_tool_fails(repo):
    # The trust row a lock answers to is found through the catalog's wrapper folder; a catalog that moves the
    # wrapper leaves the folder with a lock no row claims.
    path = repo / "catalog" / "tools.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    doc["catalog"]["tools"]["zap"]["wrapper"] = "zap2/"
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    assert "zap/tool.lock: zap has no trust row with a build folder in catalog/tools.yaml, so it takes no tool lock" in supply.lock_problems(repo)


# --- the machine lock: a row in the Knight home replaces a folder's committed lock ---------------
#
# `supply.machine_lock_path()` is `paths.home() / "tools" / "lock.json"`, a map of tool to lock entry. A row for the
# folder's tool replaces the committed tool.lock in the context Knight hashes and builds (`supply.effective_lock`),
# so exec_sha256 names the version installed on this machine (tests/test_binding.py).


def machine_row(root: Path, folder: str, **change) -> dict:
    """The folder's committed lock as a machine lock row at the latest tier, with `change` applied."""
    entry = lock(root, folder)
    entry.update(tier="latest", version=entry["version"] + ".1")
    entry.update(change)
    return entry


def write_machine(rows: dict) -> Path:
    supply.write_machine_lock(rows)
    return supply.machine_lock_path()


def test_the_machine_lock_lives_only_under_the_pinned_home_and_replaces_its_folders_lock(repo):
    from knight import paths

    assert supply.machine_lock_path() == paths.home() / "tools" / "lock.json"
    assert supply.effective_lock("nmap", repo) is None
    row = machine_row(repo, "nmap")
    path = write_machine({"nmap": row})
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    assert supply.machine_lock() == {"nmap": row}
    assert supply.effective_lock("nmap", repo) == supply.canonical_lock_bytes(row)
    # Another tool's folder, and a folder with no tool.lock, keep their committed bytes.
    assert supply.effective_lock("naabu", repo) is None
    assert supply.effective_lock("guard", repo) is None


def _unsafe(path: Path, case: str) -> None:
    if case == "writable_by_others":
        path.chmod(0o666)
    elif case == "group_readable":
        path.chmod(0o640)
    elif case == "symbolic_link":
        target = path.with_name("elsewhere.json")
        path.rename(target)
        path.symlink_to(target)
    elif case == "folder":
        path.unlink()
        path.mkdir(mode=0o700)
    elif case == "not_json":
        path.write_bytes(b"{not json")
    elif case == "malformed_row":
        path.write_bytes(json.dumps({"nmap": {"tool": "nmap"}}).encode())
    elif case == "shared_folder":
        path.parent.chmod(0o777)


@pytest.mark.parametrize("case", ["writable_by_others", "group_readable", "symbolic_link", "folder", "not_json",
                                  "malformed_row", "shared_folder"])
def test_a_machine_lock_writable_by_others_refuses(repo, case):
    path = write_machine({"nmap": machine_row(repo, "nmap")})
    _unsafe(path, case)
    try:
        # Every call to a third-party tool refuses, naming the file, whichever tool's row it reads.
        for folder in LOCKED:
            with pytest.raises(supply.MachineLockError, match=re.escape(str(path))):
                supply.effective_lock(folder, repo)
        with pytest.raises(binding.BindingError, match=re.escape(str(path))):
            binding.exec_sha256("scout", "nmap", None, {}, root=repo_with_profiles(repo))
        # A folder with no tool.lock never reads the machine lock, so the guard and the in-house tools are not refused.
        assert supply.effective_lock("guard", repo) is None
        assert supply.effective_lock("osint", repo) is None
    finally:
        path.parent.chmod(0o700)


def repo_with_profiles(repo: Path) -> Path:
    if not (repo / "profiles").exists():
        shutil.copytree(REPO / "profiles", repo / "profiles")
    return repo


@pytest.mark.parametrize("change", ["folder", "tool", "key"])
def test_a_machine_lock_row_for_another_folder_refuses(repo, change):
    row = machine_row(repo, "nmap")
    if change == "folder":
        rows = {"nmap": dict(row, folder="naabu")}
        want = "names folder naabu"
    elif change == "tool":
        # The row's tool is not the tool of the folder's committed lock.
        rows = {"nmap": dict(row, tool="naabu")}
        want = "is listed under nmap and names tool naabu"
    else:
        # A row filed under another tool than the committed lock's, which names the folder.
        rows = {"naabu": dict(row, tool="naabu")}
        want = "names folder nmap"
    path = write_machine(rows) if change != "tool" else _write_raw(rows)
    with pytest.raises(supply.MachineLockError, match=re.escape(str(path)) + ".*" + re.escape(want)):
        supply.effective_lock("nmap" if change != "key" else "naabu", repo)


def _write_raw(rows: dict) -> Path:
    from knight import paths

    path = supply.machine_lock_path()
    paths.private_dir(path.parent)
    paths.replace_private(path, json.dumps(rows).encode())
    return path


def test_a_machine_lock_that_moved_after_the_hash_was_taken_refuses_before_any_build(repo, monkeypatch):
    import subprocess

    from knight import daemons, images

    root = repo_with_profiles(repo)
    write_machine({"nmap": machine_row(repo, "nmap")})
    bound = binding.members("scout", "nmap", None, {}, root=root)["image"]
    assert bound == images.build_ref("nmap", images.source_sha256("nmap", root, lock=supply.effective_lock("nmap", root)))
    assert bound != images.build_ref("nmap", images.source_sha256("nmap", root))
    full = bound.split("@", 1)[1]
    # knight tools install built nmap under the machine lock and recorded the image's id in the manifest.
    image = "sha256:" + "d" * 64
    row = json.loads(supply.effective_lock("nmap", root))
    fakebackend._write_manifest({"nmap": {
        "tool": "nmap", "version": row["version"], "lock_entry_sha256": supply.lock_sha256(row), "context_sha256": full,
        "tag": f"knight-nmap:{full[:16]}", "image_id": image, "daemon": {"name": "test", "host": "unix:///knight-test/docker.sock"},
        "built": fakebackend.INSTALLED_AT}})

    def labelled(cmd, **kw):
        # The daemon holds the image install recorded under the bound hash: nothing builds.
        return subprocess.CompletedProcess(cmd, 0, image + "\n", "")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", labelled)
    # The call's image is found under the machine lock it was bound with.
    assert images.ensure("nmap", root, daemon=daemons.lanes(), bound=bound) == f"knight-nmap:{full[:16]}"
    # The machine lock moves after the hash was taken: nothing is asked of Docker, and the call refuses.
    write_machine({"nmap": machine_row(repo, "nmap", released="2099-01-01")})
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **kw: pytest.fail("docker ran for a moved machine lock"))
    with pytest.raises(images.SourceMoved, match=r"^build folder nmap changed after the call's exec_sha256 was taken"):
        images.ensure("nmap", root, daemon=daemons.lanes(), bound=bound)
    # So does a machine lock removed after the hash was taken.
    supply.machine_lock_path().unlink()
    with pytest.raises(images.SourceMoved):
        images.ensure("nmap", root, daemon=daemons.lanes(), bound=bound)
