"""src/knight/packed.py: an installed Knight's build folders are read from its archive, and no edit on disk gets past.

Each test stands a small bundle in for the package's own, laid by the build's own function. tests/test_installed.py asks
a whole installed copy instead. The faults here are: an edit while a copy is laid, an
archive replaced under a running Knight, a temporary folder that is full, shared or missing."""
import ast
import datetime
import errno
import os
import shutil
import tempfile
import types
from pathlib import Path

import pytest

from knight import binding, failure, gate, images, lab, layout, supply
from test_binding import inputs_for
from test_packaging import release_files

try:
    from knight import packed
except ImportError:   # the code before the archive: the file still loads there, and each test fails by itself
    packed = None  # type: ignore[assignment]

ROOT = Path(__file__).resolve().parents[1]
LOOK = 0o777


@pytest.fixture(scope="module")
def laid(tmp_path_factory) -> Path:
    """This repository's bundle, as the build lays it."""
    bundle = tmp_path_factory.mktemp("package") / "_resources"
    release_files().lay(ROOT, bundle)
    return bundle


@pytest.fixture
def bundle(laid, monkeypatch) -> Path:
    """`laid`, taken for this running package's own bundle, as it is in an installed copy."""
    own = laid / packed.ARCHIVE
    monkeypatch.setattr(packed, "_OWN", own)
    monkeypatch.setattr(packed, "_BORN", packed._key(own.stat()))
    monkeypatch.setattr(gate, "_installed_bundle", lambda root: Path(root) == laid)
    for module in (images, lab):
        monkeypatch.setattr(module, "repo_root", lambda: laid)
    return laid


@pytest.fixture
def daemon():
    """A daemon that is asked nothing: a test that reaches a build reads the words it was given."""
    return types.SimpleNamespace(argv=lambda *words: ["docker", *words], env=dict, name="test")


@pytest.fixture
def builds(monkeypatch) -> list[Path]:
    """The folders docker build was handed, each kept as a copy beside the test's own files, since the real one goes."""
    seen: list[Path] = []

    def run(argv, **_kw):
        seen.append(Path(argv[-1]))
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(images, "_run_build", run)
    return seen


def test_the_archives_name_is_one_name():
    assert packed.ARCHIVE == release_files().ARCHIVE


def test_every_folder_hashes_from_the_archive_as_it_does_in_the_clone(bundle):
    folders = layout.holding(ROOT)
    assert len(folders) > 20 and not [name for name in folders if (layout.folder(name, bundle) / "Dockerfile").exists()]
    assert {name: images.source_sha256(name, bundle) for name in folders} == {name: images.source_sha256(name, ROOT) for name in folders}
    # With another lock in place of the committed one, as an installed machine lock is hashed.
    assert images.source_sha256("nmap", bundle, lock=b"{}") == images.source_sha256("nmap", ROOT, lock=b"{}") != images.source_sha256("nmap", ROOT)


def test_every_tools_pins_are_checked_from_the_archives_own_bytes(bundle):
    assert supply.lock_problems(bundle) == supply.lock_problems(ROOT) == []
    # The pin check reads what it is handed: the same lock against another folder's files is refused.
    rows = {row.tool: row for row in supply.trust_rows(bundle)}
    assert supply.pin_problems(packed.tree(bundle, "containers/naabu"), supply.read_lock("nmap", bundle), rows["nmap"])


def test_the_days_an_npm_tools_packages_came_out_are_read_from_the_archive_as_in_the_clone(bundle):
    # In an installed Knight REA's package dates lie in the archive alone, so the cooldown reads them there, as the pin check
    # reads REA's package-lock.json.
    # Failed before: an installed Knight looked for the dates on disk, found none, and said that the days REA's packages came
    # out could not be read.
    day = datetime.date(2031, 1, 1)
    assert not (layout.folder("rea", bundle) / supply.NPM_DATES).exists()
    assert supply.lock_problems(bundle, day) == supply.lock_problems(ROOT, day) == []


def test_a_clone_and_every_other_root_read_their_folders_where_they_lie(tmp_path, monkeypatch):
    # An archive planted at the top of a clone changes nothing: the gate says whether a root is this package's bundle.
    assert packed.tree(ROOT, "sandbox/guard") == ROOT / "sandbox/guard"
    (tmp_path / packed.ARCHIVE).write_bytes(b"planted")
    monkeypatch.setattr(packed, "_OWN", tmp_path / packed.ARCHIVE)
    assert packed.tree(tmp_path, "sandbox/guard") == tmp_path / "sandbox/guard"


def test_an_edit_to_the_copy_a_build_makes_is_never_built(bundle, daemon, builds, monkeypatch):
    # The plan's long-lived copy noted a file's size and times after writing it, so an edit in between passed
    # every later check. Each build's copy is held to the hash of the archive's bytes instead.
    full, real = images.source_sha256("guard", bundle), packed.copy

    def edited(source, target):
        real(source, target)
        (target / "Dockerfile").write_text("FROM scratch\n")

    monkeypatch.setattr(packed, "copy", edited)
    with pytest.raises(images.SourceMoved, match="build folder guard changed after its hash was taken"):
        images._build("guard", bundle, full, f"knight-guard:{full[:16]}", daemon, {})
    assert builds == []
    monkeypatch.setattr(packed, "copy", real)
    images._build("guard", bundle, full, f"knight-guard:{full[:16]}", daemon, {})
    assert len(builds) == 1 and builds[0].name == "guard" and not builds[0].parent.exists()


def test_an_archive_replaced_under_a_running_knight_is_refused_with_the_words_to_restart(bundle, daemon, builds, tmp_path, monkeypatch):
    # An upgrade under a running knightd would give the new archive's folders to the old code.
    new = tmp_path / packed.ARCHIVE
    shutil.copyfile(bundle / packed.ARCHIVE, new)
    monkeypatch.setattr(packed, "_OWN", new)
    for asked in (lambda: images.source_sha256("guard", bundle), lambda: images._build("guard", bundle, "0" * 64, "knight-guard:0", daemon, {})):
        with pytest.raises(images.ImageError, match="was replaced while this one runs.*restart it, knightd too"):
            asked()
    with pytest.raises(lab.LabError, match="was replaced while this one runs"):
        with lab._files(True):
            pass
    assert builds == [] and any("was replaced" in problem for problem in supply.lock_problems(bundle))
    # Given a day, as the repository check gives one, the lock check reads the package dates from the archive too, and lists
    # the replaced archive as a problem. Failed before: it looked for the dates on disk and listed them as missing, in a
    # problem that did not say the archive was replaced.
    assert any(supply.NPM_DATES in problem and "was replaced" in problem for problem in supply.lock_problems(bundle, datetime.date(2031, 1, 1)))


def test_a_knight_replaced_while_it_runs_is_the_operators_doing_and_no_run_credential_counts_it(bundle, tmp_path, monkeypatch):
    # Failed before: the refusal was policy, so an upgrade under a running knightd paused its runs at renewal.
    new = tmp_path / packed.ARCHIVE
    shutil.copyfile(bundle / packed.ARCHIVE, new)
    monkeypatch.setattr(packed, "_OWN", new)
    with pytest.raises(binding.BindingError, match="restart it, knightd too") as caught:
        binding.members("scout", "nmap", None, inputs_for("scout", "nmap", None), bundle)
    said = failure.of_error(caught.value, failure.POLICY)
    assert said == failure.OPERATOR and not failure.counted({"status": "refused", "failure_class": said})
    # An archive that does not read may be tampering, and stays counted.
    new.write_bytes(b"")
    monkeypatch.setattr(packed, "_BORN", packed._key(new.stat()))
    with pytest.raises(binding.BindingError, match="cannot be read") as caught:
        binding.members("scout", "nmap", None, inputs_for("scout", "nmap", None), bundle)
    assert failure.of_error(caught.value, failure.POLICY) == failure.POLICY


@pytest.mark.parametrize("fault", ["gone", "one byte", "a link", "added"])
def test_a_folder_whose_plain_tool_lock_is_not_the_archives_is_refused(laid, tmp_path, monkeypatch, fault):
    # Failed before: with the plain file gone the tool no longer counted as a third party's, and its hash, read
    # from the archive, did not move, so it would have run with no consent and no install record.
    own = tmp_path / "_resources"
    shutil.copytree(laid, own)
    monkeypatch.setattr(packed, "_OWN", own / packed.ARCHIVE)
    monkeypatch.setattr(packed, "_BORN", packed._key((own / packed.ARCHIVE).stat()))
    monkeypatch.setattr(gate, "_installed_bundle", lambda root: Path(root) == own)
    name = "guard" if fault == "added" else "nmap"
    lock = layout.folder(name, own) / "tool.lock"
    assert images.source_sha256(name, own) == images.source_sha256(name, ROOT)
    if fault == "gone":
        lock.unlink()
    elif fault == "one byte":
        lock.write_bytes(lock.read_bytes() + b"\n")
    elif fault == "a link":
        lock.rename(tmp_path / "elsewhere")
        lock.symlink_to(tmp_path / "elsewhere")
    else:
        lock.parent.mkdir()
        lock.write_text("{}")
    with pytest.raises(images.ImageError, match=f"build folder {name}'s tool.lock in the installed package is not the one.*install Knight again"):
        images.source_sha256(name, own)


def test_an_archive_that_does_not_read_is_a_plain_refusal(bundle, tmp_path, monkeypatch):
    broken = tmp_path / packed.ARCHIVE
    whole = (bundle / packed.ARCHIVE).read_bytes()
    at = whole.index(b"FROM ")
    for data in (b"", whole[:-200], whole[:at] + b"FRAM " + whole[at + 5:]):   # empty, cut short, one word changed
        broken.write_bytes(data)
        monkeypatch.setattr(packed, "_OWN", broken)
        monkeypatch.setattr(packed, "_BORN", packed._key(broken.stat()))
        refused = []
        for name in layout.holding(ROOT):
            try:
                images.source_sha256(name, bundle)
            except images.ImageError as exc:
                refused.append(str(exc))
        assert refused and all("folders.zip cannot be read" in why and "install Knight again" in why for why in refused)


# --- the temporary folder ---------------------------------------------------------------------------


def _roads(bundle: Path, daemon) -> list[tuple[type[Exception], object]]:
    """Each road that lays a folder from the archive, with the error its callers answer for."""
    full = images.source_sha256("guard", bundle)

    def compose() -> None:
        with lab._files(True):
            pass

    return [(images.ImageError, lambda: images._build("guard", bundle, full, "knight-guard:0", daemon, {})),
            (images.ImageError, lambda: images.bake("guard", bundle, daemon=types.SimpleNamespace(on_knight_net=False))),
            (lab.LabError, compose)]


def test_a_full_temporary_folder_is_a_plain_refusal_and_leaves_nothing(bundle, daemon, builds, tmp_path, monkeypatch):
    # Each failed try left half a copy until the process ended, so a long knightd filled the disk it needs.
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    real, wrote = packed.write, []

    def full_disk(place, data):
        wrote.append(place)
        if len(wrote) % 2 == 0:
            raise OSError(errno.ENOSPC, "No space left on device")
        real(place, data)

    roads = _roads(bundle, daemon)
    monkeypatch.setattr(packed, "write", full_disk)
    for error, road in roads:
        for _again in range(3):
            with pytest.raises(error, match="No space left on device"):
                road()
    assert builds == [] and len(wrote) == 18 and list(tmp_path.iterdir()) == []


def test_no_temporary_folder_at_all_is_a_plain_refusal(bundle, daemon, builds, monkeypatch):
    roads = _roads(bundle, daemon)

    def none():
        raise FileNotFoundError(errno.ENOENT, "No usable temporary directory found")

    monkeypatch.setattr(tempfile, "gettempdir", none)
    for error, road in roads:
        with pytest.raises(error, match="no temporary folder can be made.*set TMPDIR"):
            road()
    assert builds == []


def test_only_the_compose_words_that_build_lay_the_labs_folder(bundle, monkeypatch):
    # Failed before: down, the rm that drops a failed start's key, ps and cp wrote the whole folder first.
    asked = []

    def none():
        raise FileNotFoundError(errno.ENOENT, "No usable temporary directory found")

    def run(argv, **_kw):
        asked.append(argv)
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(tempfile, "gettempdir", none)
    monkeypatch.setattr(lab.daemons, "lanes", lambda: types.SimpleNamespace(argv=lambda *words: ["docker", *words], env=dict))
    monkeypatch.setattr(lab.subprocess, "run", run)
    for word in ("down", "rm", "ps", "cp"):
        lab._compose(word, ipv6=True)
        files = [argv for argv in asked.pop() if argv.endswith(".yaml")]
        assert files == [str(bundle / "lab" / "compose.yaml"), str(bundle / "lab" / "compose.ipv6.yaml")], word
        assert all(Path(file).is_file() for file in files)
    for word in ("up", "build", "run"):
        with pytest.raises(lab.LabError, match="the lab's files cannot be laid"):
            lab._compose(word)
    assert asked == []


def test_a_clones_build_with_no_temporary_folder_is_a_plain_refusal_too(daemon, builds, monkeypatch):
    # Failed before its fix: a traceback, in a clone as well, since the folder was made outside the build's own try.
    full = images.source_sha256("guard", ROOT)

    def none(*_a, **_kw):
        raise FileNotFoundError(errno.ENOENT, "No usable temporary directory found")

    monkeypatch.setattr(tempfile, "TemporaryDirectory", none)
    with pytest.raises(images.ImageError, match="no temporary folder can be made"):
        images._build("guard", ROOT, full, "knight-guard:0", daemon, {})
    assert builds == []


def test_a_temporary_folder_another_user_can_write_is_refused_and_the_current_folder_is_never_taken(bundle, daemon, builds, tmp_path, monkeypatch):
    # With TMPDIR in a shared folder with no sticky bit, another user renames the copy and puts theirs there.
    shared, here = tmp_path / "shared", tmp_path / "here"
    shared.mkdir()
    shared.chmod(0o777)
    here.mkdir()
    roads = _roads(bundle, daemon)
    monkeypatch.setattr(tempfile, "tempdir", str(shared))
    monkeypatch.setenv("TMPDIR", str(shared))
    for error, road in roads:
        with pytest.raises(error, match="not safe to build from: .*, above Knight's temporary folder, .*set TMPDIR to a folder that only you can write") as caught:
            road()
        assert "knightd" not in str(caught.value), "a plain build has no knightd in it"
    # Python's last choice, when it can write no temporary folder, is the folder it runs in.
    monkeypatch.chdir(here)
    monkeypatch.setattr(tempfile, "tempdir", str(here))
    for error, road in roads:
        with pytest.raises(error, match="no temporary folder can be written"):
            road()
    assert builds == [] and list(shared.iterdir()) == [] == list(here.iterdir())


def test_a_folder_laid_from_the_archive_is_readable_to_all_whatever_the_umask(bundle, tmp_path):
    before = os.umask(0o077)
    try:
        packed.copy(packed.tree(bundle, "containers/zap-active"), tmp_path / "zap-active")
        images.stage_wrapper("zap-active", bundle, tmp_path / "zap-active")
    finally:
        os.umask(before)
    modes = {path.relative_to(tmp_path).as_posix(): (path.is_dir(), path.stat().st_mode & LOOK) for path in tmp_path.rglob("*")}
    assert set(modes.values()) == {(True, 0o755), (False, 0o644)}
    assert {"zap-active/harden.py", "zap-active/wrapper/main.go", "zap-active/Dockerfile"} <= modes.keys()


# --- no road past the module -------------------------------------------------------------------------------


def _joined(node: ast.AST) -> list[str] | None:
    """The literal names `node` joins to a path, first to last, when it is a chain of `/` whose names are all literal
    from some point on; None when its last name is not."""
    names: list[str] = []
    while isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        if not (isinstance(node.right, ast.Constant) and isinstance(node.right.value, str)):
            break
        names.insert(0, node.right.value)
        node = node.left
    # layout.folder names a build folder by its short name.
    if names and isinstance(node, ast.Call) and ast.unparse(node.func) == "layout.folder" and isinstance(node.args[0], ast.Constant):
        names = [*layout.place(node.args[0].value).split("/"), *names]
    return names or None


def test_no_code_joins_a_build_folders_name_to_the_root_by_hand_but_for_a_file_that_ships_plain():
    # In an installed copy such a path finds nothing, and no test in a clone would say so. A name held in a variable is
    # not seen here; the walks of tests/test_installed.py take those roads.
    module = release_files()
    names = module.names(ROOT)
    folders, plain = {name.split("/")[0] for name in module.archived(names)}, set(module.plain(names))
    found, stray = 0, []
    for path in sorted((ROOT / "src" / "knight").rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            chain = _joined(node)
            if chain and len(chain) > 1 and chain[0] in folders and chain[:2] != ["sandbox", "vm"]:
                found += 1
                if "/".join(chain) not in plain:
                    stray.append(f"{path.name}:{node.lineno}: {'/'.join(chain)}")
    assert not stray, f"read these through packed.tree, or ship them plain (scripts/release_files.py PLAIN): {stray}"
    assert found >= 3, "the walk found none of the joins it is known to hold"
