"""Installing the consented tools: each one built from Knight's build folder and its verified artifacts, its image id
kept in the manifest beside the machine lock under the pinned home.

No test here reaches the network or a Docker daemon. The fetch is a stand-in that keeps a known body for nmap's tarball
through the real SHA-256 check, and every docker command goes to an image store held in memory, which fails the test
on any command that would remove an image.
"""

import hashlib
import json
import os
import subprocess
import warnings
from pathlib import Path

import pytest

import dockerargv
from knight import daemons, images, paths, supply
from test_supply_lock import copy_repo, edit_lock, lock

# What the stand-in fetch keeps for nmap's tarball; the copied checkout's nmap lock names its SHA-256.
BODY = b"nmap source tarball, a stand-in\n"
BODY_SHA = hashlib.sha256(BODY).hexdigest()
TARBALL = "nmap-7.993.tar.bz2"
# The tools the consent screen lists, in catalog order, with each one's build folder.
FOLDERS = {"nmap": "nmap", "naabu": "naabu", "zap": "zap", "scrapling": "crawler"}
ROW_KEYS = {"tool", "version", "lock_entry_sha256", "context_sha256", "tag", "image_id", "daemon", "built"}
FAILED_KEYS = {"tool", "version", "stage", "reason"}
REAL_FETCH = supply.fetch


def tree(path: Path) -> dict[str, bytes]:
    return {str(f.relative_to(path)): f.read_bytes() for f in sorted(path.rglob("*")) if f.is_file()}


class Store:
    """A Docker daemon's images, by tag, each with its knight.src label and id. It records every build context and
    fails the test on any command that removes an image or one Knight's install has no reason to send."""

    def __init__(self) -> None:
        self.images: dict[str, tuple[str, str]] = {}
        self.contexts: list[tuple[str, dict[str, bytes]]] = []
        self.sent: list[list[str]] = []
        self.fail_build: str | None = None
        self.forget_after_build = False

    def run(self, cmd, **kw):
        args = dockerargv.args(cmd)
        self.sent.append(args)
        if args[0] in ("rmi", "prune") or args[:2] in (["image", "rm"], ["image", "prune"], ["system", "prune"]):
            pytest.fail(f"docker {args} would remove an image, and an install never removes one")
        if args[:2] == ["image", "inspect"]:
            wanted = args[-1]
            if wanted not in self.images:
                return subprocess.CompletedProcess(cmd, 1, "", f"Error: No such image: {wanted}\n")
            label, image = self.images[wanted]
            return subprocess.CompletedProcess(cmd, 0, (image if args[3] == "{{.Id}}" else label) + "\n", "")
        if args[0] == "build":
            wanted = args[args.index("-t") + 1]
            label = args[args.index("--label") + 1].removeprefix("knight.src=")
            self.contexts.append((wanted, tree(Path(args[-1]))))
            if self.fail_build is not None:
                return subprocess.CompletedProcess(cmd, 1, "", self.fail_build)
            image = "sha256:" + hashlib.sha256(f"{wanted} {label}".encode()).hexdigest()
            if not self.forget_after_build:
                self.images[wanted] = (label, image)
            return subprocess.CompletedProcess(cmd, 0, image + "\n", "")
        pytest.fail(f"an install sent docker {args}")

    def built(self) -> list[str]:
        return [wanted for wanted, _ in self.contexts]


@pytest.fixture
def store(monkeypatch):
    found = Store()
    monkeypatch.setattr(images.subprocess, "run", found.run)
    monkeypatch.setattr(images.shutil, "which", lambda name, *a, **k: f"/usr/bin/{name}")
    return found


def keep(body: bytes = BODY):
    """A stand-in for supply.fetch: nmap's tarball is `body`, kept where the verified fetch keeps it once the real
    SHA-256 check passes; naabu's module is fetched by its Go builder, so nothing is kept; any other tool fails the
    test, since the install must refuse it before it fetches."""

    def fetch(entry, row, *, today=None):
        if row.kind == "gosumdb":
            return REAL_FETCH(entry, row, today=today)
        assert row.tool == "nmap", f"{row.tool} reached the fetch, and it pins no identity"
        (artifact,) = entry["artifacts"]
        path = supply.artifact_path(artifact["sha256"])
        paths.private_dir(path.parent)
        temp = path.parent / ".fetching"
        temp.write_bytes(body)
        supply.verify_sha256(temp, artifact["sha256"], f"nmap artifact {artifact['name']}")
        os.replace(temp, path)
        return {artifact["name"]: path}

    return fetch


@pytest.fixture
def repo(tmp_path, monkeypatch):
    root = copy_repo(tmp_path / "repo")
    edit_lock(root, "nmap", lambda entry: entry["artifacts"][0].update(sha256=BODY_SHA))
    monkeypatch.setattr(supply, "fetch", keep())
    return root


def never(question: str) -> bool:
    pytest.fail("a person was asked, and nobody may be asked here")


def consent(repo: Path) -> dict:
    """A yes typed at a terminal; tests/test_supply_consent.py holds the flag, which only CI mode takes."""
    return supply.consent(at_terminal=True, confirm=lambda question: True, accept_lock=None, show=lambda text: None,
                          root=repo)


def install(repo: Path) -> dict[str, dict]:
    return {r["tool"]: r for r in supply.install(consent(repo), repo, docker=daemons.lanes())}


def context_of(repo: Path, folder: str) -> str:
    return images.source_sha256(folder, repo, lock=supply.canonical_lock_bytes(lock(repo, folder)))


def install_entries() -> list[dict]:
    return [e for e in supply.tools_entries() if e["kind"] in (supply.INSTALLED, supply.INSTALL_FAILED)]


def test_a_consented_install_records_each_image_id_in_the_manifest(repo, store):
    daemon = daemons.lanes()
    found = install(repo)
    assert list(found) == list(FOLDERS)
    assert found["nmap"]["status"] == found["naabu"]["status"] == "installed"
    # ZAP and Scrapling pin no identity yet: each fails alone with the screen's reason, and nothing of theirs is built.
    for tool in ("zap", "scrapling"):
        assert (found[tool]["status"], found[tool]["stage"]) == ("failed", "fetch"), found[tool]
        assert f"Knight pins no identity for {tool}'s upstream" in found[tool]["reason"]
    assert sorted(store.built()) == sorted(f"knight-{f}:{context_of(repo, f)[:16]}" for f in ("nmap", "naabu"))
    rows = supply.manifest()
    assert set(rows) == {"nmap", "naabu"}
    for tool in ("nmap", "naabu"):
        row, entry = rows[tool], lock(repo, FOLDERS[tool])
        context = context_of(repo, FOLDERS[tool])
        assert (row.tool, row.version, row.lock_entry_sha256) == (tool, entry["version"], supply.lock_sha256(entry))
        assert (row.context_sha256, row.tag) == (context, f"knight-{FOLDERS[tool]}:{context[:16]}")
        assert row.image_id == store.images[row.tag][1]
        assert row.docker == {"name": daemon.name, "host": daemon.host}
        # The folder hashed through the machine lock now written is the context the manifest names, as a run reads it.
        assert images.source_sha256(FOLDERS[tool], repo, lock=supply.effective_lock(FOLDERS[tool], repo)) == context
    assert supply.machine_lock() == {"nmap": lock(repo, "nmap"), "naabu": lock(repo, "naabu")}
    entries = install_entries()
    assert [(e["kind"], e["data"]["tool"]) for e in entries] == [
        (supply.INSTALLED, "nmap"), (supply.INSTALLED, "naabu"), (supply.INSTALL_FAILED, "zap"), (supply.INSTALL_FAILED, "scrapling")]
    for e in entries[:2]:
        assert set(e["data"]) == ROW_KEYS and e["data"] == rows[e["data"]["tool"]].as_dict()
    for e in entries[2:]:
        assert set(e["data"]) == FAILED_KEYS and e["data"]["stage"] == "fetch"


def test_the_build_context_holds_only_artifacts_that_rehash_to_the_lock(repo, store, monkeypatch):
    install(repo)
    contexts = dict(store.contexts)
    nmap = contexts[supply.manifest()["nmap"].tag]
    assert nmap[f"artifacts/{TARBALL}"] == BODY
    assert nmap["tool.lock"] == supply.canonical_lock_bytes(lock(repo, "nmap"))
    assert set(nmap) == set(tree(repo / "nmap")) | {f"artifacts/{TARBALL}"}
    naabu = contexts[supply.manifest()["naabu"].tag]
    assert not [name for name in naabu if name.startswith("artifacts/")]
    before = supply.manifest()["nmap"]
    # A kept artifact swapped after it verified: the build re-hashes it against the lock and builds nothing.
    planted = keep()

    def swapped(entry, row, *, today=None):
        kept = planted(entry, row, today=today)
        for path in kept.values():
            path.write_bytes(b"planted\n")
        return kept

    monkeypatch.setattr(supply, "fetch", swapped)
    (repo / "nmap" / "NOTICE").write_text("a new file, so the folder needs a new image\n")
    count = len(store.contexts)
    found = install(repo)
    assert (found["nmap"]["status"], found["nmap"]["stage"]) == ("failed", "build")
    assert f"artifact {TARBALL}" in found["nmap"]["reason"] and BODY_SHA in found["nmap"]["reason"]
    assert len(store.contexts) == count
    assert supply.manifest()["nmap"] == before


def test_a_failed_build_keeps_the_previous_install_and_says_why(repo, store):
    install(repo)
    rows, locked, held = supply.manifest(), supply.machine_lock(), dict(store.images)
    (repo / "nmap" / "NOTICE").write_text("a new file, so the folder needs a new image\n")
    store.fail_build = "failed to fetch the base image: network unreachable"
    found = install(repo)
    assert (found["nmap"]["status"], found["nmap"]["stage"]) == ("failed", "build")
    assert "cannot build nmap: failed to fetch the base image: network unreachable" in found["nmap"]["reason"]
    # A failed tool fails alone: naabu's image is still there, so it is installed again without a build.
    assert found["naabu"]["status"] == "installed"
    assert supply.manifest() == rows and supply.machine_lock() == locked and store.images == held
    last = [e for e in install_entries() if e["data"]["tool"] == "nmap"][-1]
    assert last["kind"] == supply.INSTALL_FAILED
    assert last["data"] == {"tool": "nmap", "version": "7.993", "stage": "build", "reason": found["nmap"]["reason"]}
    # A build Docker reports as done, with no image to show for it, fails at the id and keeps the install too.
    store.fail_build, store.forget_after_build = None, True
    found = install(repo)
    assert (found["nmap"]["status"], found["nmap"]["stage"]) == ("failed", "id")
    assert supply.manifest() == rows and supply.machine_lock() == locked


def test_install_never_removes_an_image(repo, store):
    install(repo)
    first = supply.manifest()["nmap"]
    (repo / "nmap" / "NOTICE").write_text("a new file, so the folder needs a new image\n")
    install(repo)
    second = supply.manifest()["nmap"]
    assert second.tag != first.tag and second.image_id != first.image_id
    # The previous image is kept beside the new one; the store fails the test on any command that removes one.
    assert store.images[first.tag][1] == first.image_id and store.images[second.tag][1] == second.image_id
    assert {tuple(args[:2]) if args[0] == "image" else (args[0],) for args in store.sent} == {("image", "inspect"), ("build",)}


def test_the_manifest_is_owner_only_under_the_pinned_home(repo, store):
    assert supply.manifest_path() == paths.home() / "tools" / "manifest.json"
    assert supply.manifest() == {}
    install(repo)
    path = supply.manifest_path()
    assert path.stat().st_mode & 0o777 == 0o600 and path.parent.stat().st_mode & 0o777 == 0o700
    good = path.read_bytes()
    assert set(json.loads(good)) == {"nmap", "naabu"}
    path.chmod(0o644)
    with pytest.raises(supply.ManifestError, match="is not owner-only"):
        supply.manifest()
    path.chmod(0o600)
    path.parent.chmod(0o777)
    with pytest.raises(supply.ManifestError, match="writable by other users"):
        supply.manifest()
    path.parent.chmod(0o700)
    path.unlink()
    path.symlink_to(path.parent / "elsewhere.json")
    with pytest.raises(supply.ManifestError, match="is a symbolic link"):
        supply.manifest()
    path.unlink()
    doc = json.loads(good)
    doc["nmap"]["image_id"] = "latest"
    paths.replace_private(path, json.dumps(doc).encode())
    with pytest.raises(supply.ManifestError, match="image_id"):
        supply.manifest()
    doc = json.loads(good)
    doc["nmap"]["extra"] = 1
    paths.replace_private(path, json.dumps(doc).encode())
    with pytest.raises(supply.ManifestError, match="extra"):
        supply.manifest()


def _dies(fn, code):
    """Run `fn` in a child process that must leave by os._exit(code), as tests/test_reconcile.py does."""
    with warnings.catch_warnings():
        # The child runs only Knight's own code and leaves by os._exit, so a thread of the parent's is never waited on.
        warnings.simplefilter("ignore", DeprecationWarning)
        pid = os.fork()
    if pid == 0:
        try:
            fn()
        finally:
            os._exit(3)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == code


@pytest.mark.parametrize(("name", "when", "installed"), [
    ("install.json", "before", False),
    ("manifest.json", "after", True),
    ("lock.json", "after", True),
])
def test_manifest_and_machine_lock_move_together_or_not_at_all(repo, store, monkeypatch, name, when, installed):
    entry = consent(repo)
    real = paths.replace_private

    def dying(path, data):
        if Path(path).name == name and when == "before":
            os._exit(21)
        real(path, data)
        if Path(path).name == name:
            os._exit(21)

    def child():
        monkeypatch.setattr(paths, "replace_private", dying)
        supply.install(entry, repo, docker=daemons.lanes())

    _dies(child, 21)
    # Killed between the writes, a reader sees both files as they were or both as the install meant them.
    rows, locked = supply.manifest(), supply.machine_lock()
    assert set(rows) == set(locked) == ({"nmap"} if installed else set())
    if installed:
        assert rows["nmap"].lock_entry_sha256 == supply.lock_sha256(locked["nmap"])
    # The next install settles what the dead one left and installs the rest.
    install(repo)
    assert set(supply.manifest()) == set(supply.machine_lock()) == {"nmap", "naabu"}
    assert not (supply.machine_lock_path().parent / "install.json").exists()
