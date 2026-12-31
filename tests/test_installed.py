"""An installed Knight, laid out as the build lays it out, answers as the clone does.

Until this module nothing asked an installed copy to do anything: setup.py and MANIFEST.in each held a list of folders,
the two agreed, and sixteen folders the code reads were on neither. An installed copy could hash none of the profiles,
so it could run no tool. Here the package is laid out by setup.py itself, with a stand-in for setuptools whose two
commands do what the real ones do, and a child Python that sees only that copy is asked.

pip compiles every .py file as it installs a wheel, and Knight refuses a build folder that holds a compiled file. So the
copy here is compiled too, and the folders Docker builds from lie in one archive pip leaves alone (src/knight/packed.py).
"""
import compileall
import hashlib
import io
import json
import os
import resource
import shutil
import subprocess
import sys
import types
import zipfile
from pathlib import Path

import gitrepo
import pytest

from childenv import NOANCHOR, child_env
from test_binding import golden_rows, inputs_for, runnable

ROOT = Path(__file__).resolve().parents[1]
CHILD = ROOT / "tests" / "installed_child.py"
STANDIN = ROOT / "tests" / "standin_docker.py"
ARCHIVE = "folders.zip"
LIST = "RELEASE-FILES"
MODULE = "src/knight/gate.py"
BUILD = ("LICENSE", "NOTICE", "README.md", "pyproject.toml", "setup.py", "scripts/release_files.py", "scripts/tracked.py")
TEST = "tests/test_app.py"   # setuptools hands every tests/test*.py to a source package by itself
SECONDS = 300


class BuildPy:
    """setuptools' build_py as far as setup.py uses it: it lays every package under src/ in build_lib, beside whatever
    an older build left there, and an editable install lays nothing."""
    editable_mode = False

    def __init__(self, root: Path, build_lib: Path):
        self.root, self.build_lib = root, str(build_lib)

    def run(self) -> None:
        if not self.editable_mode:
            shutil.copytree(self.root / "src", self.build_lib, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("__pycache__", "_resources", "*.egg-info"))


class Sdist:
    """setuptools' sdist as far as setup.py uses it: make_release_tree hard links each file into the release folder, as
    the real one does wherever the system can, and leaves out a name that is no file."""

    def make_release_tree(self, base_dir: str, files: list[str]) -> None:
        Path(base_dir).mkdir(parents=True, exist_ok=True)
        for name in files:
            if os.path.isfile(name):
                target = Path(base_dir) / name
                target.parent.mkdir(parents=True, exist_ok=True)
                os.link(name, target)


def commands(root: Path) -> dict[str, type]:
    """The commands `root`'s setup.py hands to setuptools, by name. It is read and run as setuptools' own build backend
    runs it: from its text, with `__file__` set."""
    given: dict[str, dict[str, type]] = {}
    modules = {name: types.ModuleType(name) for name in ("setuptools", "setuptools.command", "setuptools.command.build_py",
                                                       "setuptools.command.sdist")}
    modules["setuptools"].setup = lambda **said: given.update(said)
    modules["setuptools.command.build_py"].build_py = BuildPy
    modules["setuptools.command.sdist"].sdist = Sdist
    script = root / "setup.py"
    with pytest.MonkeyPatch.context() as patch:
        for name, module in modules.items():
            patch.setitem(sys.modules, name, module)
        exec(compile(script.read_text(encoding="utf-8"), str(script), "exec"), {"__file__": str(script), "__name__": "__main__"})
    return given["cmdclass"]


def lay(root: Path, into: Path, editable: bool = False) -> Path:
    """Build `root` into the folder `into` with its own build_py command, and give the bundle's place."""
    command = commands(root)["build_py"](root, into)
    command.editable_mode = editable
    command.run()
    return into / "knight" / "_resources"


def plain(bundle: Path) -> dict[str, bytes]:
    """The files that lie in the bundle, but for the archive."""
    return {path.relative_to(bundle).as_posix(): path.read_bytes() for path in bundle.rglob("*") if path.is_file() and path.name != ARCHIVE}


def archived(bundle: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO((bundle / ARCHIVE).read_bytes())) as held:
        return {info.filename: held.read(info) for info in held.infolist()}


def shipped(bundle: Path) -> dict[str, bytes]:
    """Every file the bundle carries, the archive's by their names in it."""
    return {**plain(bundle), **archived(bundle)}


# --- the whole package, asked --------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def site(tmp_path_factory) -> Path:
    """A folder that holds this repository's package as the build lays it out, compiled as pip compiles what it installs,
    and nothing else of the repository."""
    into = tmp_path_factory.mktemp("installed") / "site"
    bundle = lay(ROOT, into)
    assert compileall.compile_dir(into, quiet=1)
    assert list(bundle.rglob("*.pyc")), "nothing in the bundle was compiled, so this copy is not what pip leaves"
    return into


def ask(site: Path, place: Path, *argv: str, said: str = "", docker: bool = False, umask: int = -1,
        full: bool = False) -> subprocess.CompletedProcess[str]:
    """Run Python with `argv` and `said` on its standard input: it imports knight from `site` alone, with the no-anchor
    shim, a home of its own under `place` and no program on its PATH, Docker included, or with `docker` the stand-in
    alone, which writes what it is asked to `place`/docker.log. With `full`, no byte it writes to a file is taken, as on
    a full disk. -P keeps the script's own folder and the current one off the import path."""
    home, programs, temp = place / "home", place / "programs", place / "temp"
    home.mkdir(mode=0o700)
    programs.mkdir()
    temp.mkdir()
    if docker:
        (programs / "docker").write_text(f"#!{sys.executable}\n" + STANDIN.read_text(encoding="utf-8"))
        (programs / "docker").chmod(0o755)
    (home / "knight.toml").write_text('[evidence]\ncustody = "file"\n')
    hard = resource.getrlimit(resource.RLIMIT_FSIZE)[1]
    run = subprocess.run([sys.executable, "-P", *argv], input=said, preexec_fn=(lambda: resource.setrlimit(resource.RLIMIT_FSIZE, (0, hard))) if full else None, cwd=place, capture_output=True, text=True, timeout=SECONDS, check=False, umask=umask,
                         env=child_env(home, PATH=str(programs), HOME=str(home), TMPDIR=str(temp), KNIGHT_STANDIN_LOG=str(place / "docker.log"),
                                       PYTHONPATH=os.pathsep.join([str(site), str(NOANCHOR)])))
    assert not list(temp.iterdir()), "Knight left something in its temporary folder"
    return run


def asked(place: Path) -> list[dict]:
    """What the stand-in docker was asked, in order."""
    return [json.loads(line) for line in (place / "docker.log").read_text(encoding="utf-8").splitlines()]


@pytest.fixture(scope="module")
def answers(site, tmp_path_factory) -> dict:
    """What the copy says to every call the golden file holds, and to the other questions of tests/installed_child.py."""
    calls = [[*call, inputs_for(*call)] for call in runnable()]
    run = ask(site, tmp_path_factory.mktemp("answers"), str(CHILD), said=json.dumps(calls))
    assert run.returncode == 0, run.stderr[-3000:]
    return json.loads(run.stdout)


def test_the_child_reads_the_laid_out_copy_and_nothing_of_the_checkout(site, answers):
    assert answers["package"] == str(site / "knight" / "__init__.py")
    assert answers["root"] == str(site / "knight" / "_resources") and answers["installed"] is True


def test_every_profile_hashes_in_an_installed_copy_as_it_does_in_a_clone(answers):
    # Failed before its fix: 0 of 41. Each call's hash binds the holder image, and holder/ was on neither list. With
    # every folder there and plain, still only the profiles of nmap and naabu: every other call's folders were compiled.
    recorded = golden_rows()
    said = answers["hashes"]
    same = [key for key in recorded if said.get(key) == recorded[key]]
    other = {key: said.get(key) for key in recorded if key not in same}
    assert len(same) == len(recorded) and said.keys() == recorded.keys(), (
        f"{len(same)} of {len(recorded)} profiles hash as recorded; the first others: {dict(list(other.items())[:3])}")


def test_an_installed_copy_shows_the_consent_screen_the_clone_shows(answers):
    # Failed before its fix: seven of the eleven tool locks were missing, and one missing lock stops the whole screen.
    from knight import supply

    assert answers["screen"] == supply.screen().lock_sha256


def test_every_folder_knight_builds_is_in_an_installed_copy_and_hashes_as_in_the_clone(answers):
    from knight import images, tools

    assert answers["folders"] == {name: images.source_sha256(name) for name in tools.folders()}


def test_an_installed_copy_holds_the_labs_two_compose_files(answers):
    assert answers["compose"] == [True, True]


def test_an_installed_copy_reads_the_parameter_finders_word_list(answers):
    # Failed before its fix: the list lies in the archive and was looked for as a plain file, so no name was read and the run
    # loop refused every result of the tool.
    from knight import tools

    assert len(answers["param_names"]) > 6000 and answers["param_names"] == sorted(tools.param_names())


def test_an_installed_copy_reads_the_knowledge_base_a_plan_of_re_2_is_made_from(answers):
    # Failed before its fix: "KbError: kb: missing", so an installed Knight refused every plan under rule set re-2.
    from knight import kb

    entries, files = kb.read()
    assert len(entries) == len(files) >= 5 and answers["knowledge"] == files


def test_knight_demo_runs_from_an_installed_copy(site, tmp_path):
    # The demo reads the recorded bundle, the lab's answer key, the schemas and the example scope from the copy.
    out = tmp_path / "out"
    run = ask(site, tmp_path, "-m", "knight.cli", "demo", "--out", str(out))
    assert run.returncode == 0, run.stdout[-1500:] + run.stderr[-1500:]
    assert (out / "metrics.json").is_file()


# --- the roads that hand Docker a folder -----------------------------------------------------------------------------


def test_knight_tools_build_hands_docker_each_folder_whole_from_an_installed_copy(site, tmp_path):
    # Under umask 077 too: Docker's COPY keeps a file's mode, and the tool in the image runs as another user.
    from knight import images, layout, supply, tools

    # A tool's second image waits for the operator's yes to the tool.
    run = ask(site, tmp_path, "-m", "knight.cli", "tools", "build", docker=True, umask=0o077)
    assert run.returncode == 0, run.stdout[-1500:] + run.stderr[-1500:]
    built = {next(word for word in call["words"] if word.startswith("knight-")).split(":")[0].removeprefix("knight-"): call
             for call in asked(tmp_path) if call["words"][0] == "build"}
    own = [name for name in tools.folders() if name not in tools.third_party() and name not in supply.SECOND_IMAGES]
    assert sorted(built) == own and "guard" in own and "holder" in own
    for name, call in built.items():
        # What the checkout hands Docker: the folder, and the wrapper and staged files beside it where it takes them.
        folder = tmp_path / "want" / name
        shutil.copytree(layout.folder(name, ROOT), folder, symlinks=True, ignore=shutil.ignore_patterns("__pycache__"))
        images.stage_wrapper(name, ROOT, folder)
        assert f"knight.src={images.source_sha256(name)}" in call["words"], name
        want = {path.relative_to(folder).as_posix() for path in folder.rglob("*")}
        assert {path for path in call["context"] if path != "."} == want, name
        assert {mode for path, mode in call["context"].items() if path == "." or (folder / path).is_dir()} == {"0o755"}, name
        assert {mode for path, mode in call["context"].items() if (folder / path).is_file()} == {"0o644"}, name


def test_knight_lab_up_hands_compose_the_labs_files_beside_their_build_folders_from_an_installed_copy(site, tmp_path):
    run = ask(site, tmp_path, "-m", "knight.cli", "lab", "up", "--injection", docker=True, umask=0o077)
    assert run.returncode == 0, run.stdout[-1500:] + run.stderr[-1500:]
    (call,) = [each for each in asked(tmp_path) if each["words"][0] == "compose"]
    assert [Path(file).name for file in call["files"]] == ["compose.yaml", "compose.ipv6.yaml"]
    assert len(call["builds"]) > 5 and all(call["builds"].values()), call["builds"]
    assert all(str(tmp_path / "temp") in file for file in call["files"]), "the folder is a temporary one, gone when the call ends"
    assert set(call["modes"].values()) == {"0o644", "0o755"}


def test_knight_lab_down_stops_the_lab_from_an_installed_copy_on_a_full_disk(site, tmp_path):
    # Failed before: each compose call laid the lab's folder first, so a full disk kept a weak lab running.
    for name in ("up", "down", "status"):
        (tmp_path / name).mkdir()
    up = ask(site, tmp_path / "up", "-m", "knight.cli", "lab", "up", docker=True, full=True)
    assert up.returncode != 0 and "the lab's files cannot be laid for docker compose" in up.stderr and "Traceback" not in up.stderr, up.stderr[-1500:]
    log = tmp_path / "up" / "docker.log"
    assert not log.exists() or "compose" not in [each["words"][0] for each in asked(tmp_path / "up")]
    for name, words in (("down", ["down", "--remove-orphans", "--volumes"]), ("status", ["ps", "--all"])):
        run = ask(site, tmp_path / name, "-m", "knight.cli", "lab", name, docker=True, full=True)
        assert "cannot be laid" not in run.stderr and "Traceback" not in run.stderr, run.stderr[-1500:]
        (call,) = [each for each in asked(tmp_path / name) if each["words"][0] == "compose"]
        assert all(word in call["words"] for word in words), call["words"]
        assert call["files"] == {str(site / "knight" / "_resources" / "lab" / "compose.yaml"): True}
        assert run.returncode == 0 or name == "status", run.stderr[-1500:]


def test_knight_doctor_reads_every_row_from_an_installed_copy(site, tmp_path):
    run = ask(site, tmp_path, "-m", "knight.cli", "doctor", "--role", "lanes", docker=True)
    assert run.returncode in (0, 1) and not run.stderr, run.stderr[-1500:]
    rows = [line for line in run.stdout.splitlines() if "  lab  " in line]
    assert len(rows) == 1 and "not running; `knight lab up` starts it" in rows[0], run.stdout[-3000:]
    assert "the installed package's" not in run.stdout and "is missing: " not in run.stdout, run.stdout[-3000:]
    # The lab's row and the sensor's each ask compose for its services, from a folder that is there for the call.
    calls = [each for each in asked(tmp_path) if each["words"][0] == "compose"]
    assert calls and all(each["files"] and all(each["files"].values()) for each in calls), calls


# --- which files the build takes ------------------------------------------------------------------------------------

# Every folder setup.py's list named before this module stands here, so its build of the small repository below ran to
# its end, and a test that failed on it failed for what it says.
KEPT = {*(f"{folder}/{name}" for folder in ("sandbox/broker", "containers/browser", "containers/crawler", "sandbox/egress", "containers/garak", "sandbox/guard", "containers/osint",
                                             "containers/replay", "containers/zap", "containers/zap-active")
          for name in ("Dockerfile", "run.sh")),
        "containers/newtool/Dockerfile", "containers/newtool/sub/run.py", "containers/newtool/tool.lock", "containers/pyrit/Dockerfile", "containers/pyrit/techniques.yaml",
        "sandbox/wrapper/main.go", "lab/compose.yaml", "lab/compose.ipv6.yaml", "lab/answer-key.yaml", "lab/lure/Dockerfile",
        "policy/gate.rego", "catalog/tools.yaml", "profiles/web/zap.yaml", "actors/lab-discovery.yaml", "sandbox/seccomp/zap.json", "config/schemas/scope.schema.json",
        "examples/scope/lab.yaml", "config/knight.toml", "demo/manifest.json", "checker/knight_check.py"}


@pytest.fixture
def clone(tmp_path) -> Path:
    """A small repository with this one's build files, a file in each folder an installed Knight reads, a tool's folder
    that no list names, and two folders no installed copy needs."""
    root = gitrepo.init(tmp_path / "clone")
    held = {name: f"{name}\n" for name in (MODULE, TEST, "docs/page.md", "tests/fixtures/app/Dockerfile", *KEPT)}
    for name, text in held.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    build_files = [name for name in BUILD if (ROOT / name).is_file()]
    for name in build_files:
        (root / name).parent.mkdir(exist_ok=True)
        shutil.copyfile(ROOT / name, root / name)
    gitrepo.stage(root, *held, *build_files)
    return root


def source_package(root: Path, into: Path) -> Path:
    """The release folder `root`'s sdist command makes, from the names setuptools itself puts in one: the build's own
    file, each module, each tests/test*.py, a setup.cfg that lies there and its egg-info."""
    info = root / "src" / "knightsec.egg-info" / "SOURCES.txt"
    info.parent.mkdir(exist_ok=True)
    info.write_text("written by setuptools\n")
    picked = [path.relative_to(root).as_posix() for pattern in ("setup.py", "setup.cfg", "src/knight/*.py", "tests/test*.py", LIST)
              for path in root.glob(pattern)]
    command = commands(root).get("sdist")
    assert command is not None, "setup.py makes no source package of its own, so one would lack the folders' list"
    here = Path.cwd()
    os.chdir(root)   # the real command runs in the folder of setup.py, with names relative to it
    try:
        command().make_release_tree(str(into), [*picked, info.relative_to(root).as_posix()])
    finally:
        os.chdir(here)
    assert (into / info.relative_to(root)).is_file()
    (into / "setup.cfg").write_text("[egg_info]\n")   # the real command writes this one into every source package
    return into


def test_a_folder_is_in_the_build_from_the_day_git_tracks_its_dockerfile_and_no_list_names_it(clone, tmp_path):
    # Failed before its fix: newtool/ was left out without a word, as sixteen of this repository's folders were.
    assert shipped(lay(clone, tmp_path / "build")).keys() == KEPT


def test_what_docker_builds_from_lies_in_the_archive_and_what_knight_decides_from_lies_plain(clone, tmp_path):
    # A plain build folder is what pip spoils; a decision read from an unpacked copy is one its user could edit.
    bundle = lay(clone, tmp_path / "build")
    decided = {"containers/newtool/tool.lock", "containers/pyrit/techniques.yaml", "lab/compose.yaml", "lab/compose.ipv6.yaml", "lab/answer-key.yaml"}
    folders = {"policy", "catalog", "profiles", "actors", "sandbox/seccomp", "examples", "config", "demo", "checker"}
    of_docker = {name for name in KEPT if not any(name.startswith(f"{folder}/") for folder in folders)}
    assert archived(bundle).keys() == of_docker and list(archived(bundle)) == sorted(of_docker)
    assert plain(bundle).keys() == (KEPT - of_docker) | decided
    assert all(plain(bundle)[name] == archived(bundle)[name] for name in decided)


def test_an_executable_file_in_a_folder_docker_builds_from_stops_the_build(clone, tmp_path):
    # The archive's files are laid readable and never executable, so a mode git keeps would be lost in installed copies.
    (clone / "sandbox/guard" / "run.sh").chmod(0o755)
    gitrepo.stage(clone, "sandbox/guard/run.sh")
    with pytest.raises(SystemExit, match="sandbox/guard/run.sh is executable in git.*--chmod on each COPY that takes the file"):
        lay(clone, tmp_path / "build")


@pytest.mark.parametrize("folder", ["sandbox/guard", "lab/lure"])
@pytest.mark.parametrize("ships, lines", [
    (True, "COPY --chmod=0555 run.sh /opt/run.sh"),
    (True, "ADD --checksum=sha256:0 https://example.com/a /a\nCOPY other.py /opt/\nCOPY --chmod=0555 other.py \\\n  ./run.sh /opt/"),
    (True, "COPY --from=build /out /out\nCOPY --chmod=0444 . /all/\ncopy --chmod=0555 run.sh /opt/run.sh"),
    (False, "COPY run.sh /opt/run.sh"),
    (False, "COPY --chmod=0555 run.sh /opt/run.sh\nCOPY run.sh /opt/again.sh"),
    (False, "COPY --chmod=0555 run.sh /opt/run.sh\nCOPY . /all/"),
    (False, "COPY --chmod=0555 run.sh /opt/run.sh\nCOPY *.sh /all/"),
    (False, "COPY --chmod=0555 run.sh /opt/run.sh\nCOPY $WHAT /all/"),
    (False, "COPY --chmod=0555 run.sh /opt/run.sh\nCOPY [\"run.sh\", \"/opt/again.sh\"]"),
    (False, "COPY --from=build --chmod=0555 run.sh /opt/run.sh"),
    (False, "# COPY --chmod=0555 run.sh /opt/run.sh"),
])
def test_an_executable_file_ships_when_the_dockerfile_beside_it_gives_its_mode(clone, tmp_path, folder, ships, lines):
    # A lab service's script is executable in git, and its Dockerfile's COPY --chmod makes the same image of it
    # whatever mode it is laid with. One COPY that would keep the laid mode, or could, stops the build.
    (clone / folder / "Dockerfile").write_text(f"FROM scratch\n{lines}\n")
    (clone / folder / "run.sh").write_text("#!/bin/sh\n")
    (clone / folder / "run.sh").chmod(0o755)
    gitrepo.stage(clone, f"{folder}/Dockerfile", f"{folder}/run.sh")
    if ships:
        assert archived(lay(clone, tmp_path / "build"))[f"{folder}/run.sh"] == b"#!/bin/sh\n"
    else:
        with pytest.raises(SystemExit, match=f"{folder}/run.sh is executable in git"):
            lay(clone, tmp_path / "build")


def test_an_untracked_file_in_a_build_folder_never_ships(clone, tmp_path):
    # Failed before its fix: the build copied whatever the disk held, and one stray file moves the folder's hash.
    (clone / "sandbox/guard" / "stray.txt").write_text("a note nobody added\n")
    (clone / "sandbox/guard" / "__pycache__").mkdir()
    (clone / "sandbox/guard" / "__pycache__" / "holder.pyc").write_bytes(b"compiled")
    assert shipped(lay(clone, tmp_path / "build")).keys() == KEPT


@pytest.mark.parametrize("draft", ["src/knight/draft.py", "src/knight/sub/draft.py", "src/knight/draft.pyi", "src/draft/__init__.py"])
def test_a_module_nobody_added_to_git_stops_the_wheel_and_the_source_package_and_is_named(clone, tmp_path, draft):
    # Failed before: git was asked for the folders alone, so the draft shipped, and a source package that held
    # one did not build for anybody who got it.
    (clone / draft).parent.mkdir(exist_ok=True)
    (clone / draft).write_text("# a draft\n")
    with pytest.raises(SystemExit, match=f"{draft} is not a file git tracks"):
        lay(clone, tmp_path / "build")
    with pytest.raises(SystemExit, match=f"{draft} is not a file git tracks"):
        source_package(clone, tmp_path / "source")
    assert not (tmp_path / "source").exists()


@pytest.mark.parametrize("draft", ["tests/test_draft.py", "setup.cfg"])
def test_a_file_setuptools_picks_up_by_itself_is_held_to_gits_names_too(clone, tmp_path, draft):
    # Failed before: setuptools takes tests/test*.py and setup.cfg from the disk, and a setup.cfg moves the build.
    (clone / draft).write_text("# a draft\n")
    with pytest.raises(SystemExit, match=f"{draft} is not a file git tracks"):
        source_package(clone, tmp_path / "source")
    assert not (tmp_path / "source").exists()


def test_a_setup_cfg_nobody_added_stops_the_wheel_and_the_one_in_a_source_package_does_not(clone, tmp_path):
    # Failed before: setuptools reads its settings for a wheel too, and they can add files to it.
    source = source_package(clone, tmp_path / "source")
    assert (source / "setup.cfg").is_file() and shipped(lay(source, tmp_path / "a")).keys() == KEPT
    (clone / "setup.cfg").write_text("[options.package_data]\n* = *\n")
    with pytest.raises(SystemExit, match="setup.cfg is not a file git tracks"):
        lay(clone, tmp_path / "b")


@pytest.mark.parametrize("left", ["knight/removed.py", "draft/__init__.py"])
def test_what_an_older_build_left_in_the_build_folder_stops_the_wheel_and_is_named_where_it_lies(clone, tmp_path, left):
    # Failed before: setuptools packs whatever lies in its build folder.
    old = tmp_path / "build" / left
    old.parent.mkdir(parents=True)
    old.write_text("# from an older build\n")
    with pytest.raises(SystemExit, match=f"error: {left} lies in the build folder .*an older build left it there.*delete the build folder"):
        lay(clone, tmp_path / "build")


def test_what_setuptools_never_takes_stops_nothing(clone, tmp_path):
    # Compiled files, hidden ones and the egg-info lie in every clone that was worked in.
    for name in ("src/knight/__pycache__/gate.pyc", "src/knight/.DS_Store", "src/knightsec.egg-info/PKG-INFO"):
        (clone / name).parent.mkdir(exist_ok=True)
        (clone / name).write_text("not ours\n")
    assert shipped(lay(clone, tmp_path / "build")).keys() == KEPT
    assert not (source_package(clone, tmp_path / "source") / "src/knight/.DS_Store").exists()


def test_a_build_folder_left_from_before_is_replaced_whole(clone, tmp_path):
    old = tmp_path / "build" / "knight" / "_resources" / "containers" / "oldtool" / "gone.sh"
    old.parent.mkdir(parents=True)
    old.write_text("from an older build\n")
    assert shipped(lay(clone, tmp_path / "build")).keys() == KEPT


def test_an_editable_install_lays_no_copy(clone, tmp_path):
    # Failed before its fix: it left a copy in the build folder that nothing reads, since a clone reads the clone.
    assert not lay(clone, tmp_path / "build", editable=True).exists()


@pytest.mark.parametrize("damage, why", [
    ("missing", "sandbox/guard/run.sh is no regular file"),
    ("link", "sandbox/guard/run.sh is no regular file"),
])
def test_a_tracked_file_the_disk_does_not_hold_as_a_file_stops_the_build(clone, tmp_path, damage, why):
    # Failed before its fix: a package without the file was built, or with what the link points at.
    (clone / "sandbox/guard" / "run.sh").unlink()
    if damage == "link":
        (tmp_path / "elsewhere.sh").write_text("#!/bin/sh\n")
        (clone / "sandbox/guard" / "run.sh").symlink_to(tmp_path / "elsewhere.sh")
    with pytest.raises(SystemExit, match=why):
        lay(clone, tmp_path / "build")


def test_a_source_package_names_each_file_by_its_hash_and_builds_the_same_bundle(clone, tmp_path):
    # Failed before its fix: a source package had no list, and MANIFEST.in lacked the folders setup.py lacked.
    first = source_package(clone, tmp_path / "source")
    rows = [line.split("  ", 1) for line in (first / LIST).read_text(encoding="utf-8").splitlines()]
    assert {name for _digest, name in rows} == KEPT | {MODULE, TEST, *BUILD}
    assert [name for _digest, name in rows] == sorted(name for _digest, name in rows)
    assert all(digest == hashlib.sha256((clone / name).read_bytes()).hexdigest() for digest, name in rows)
    assert not (first / ".git").exists() and not (clone / LIST).exists()
    from_clone = shipped(lay(clone, tmp_path / "a"))
    assert shipped(lay(first, tmp_path / "b")) == from_clone
    assert len({(tmp_path / each / "knight" / "_resources" / ARCHIVE).read_bytes() for each in ("a", "b")}) == 1
    # A source package made from a source package is the same again, and the list it was made from is not written to.
    before = (first / LIST).read_bytes()
    second = source_package(first, tmp_path / "again")
    assert (second / LIST).read_bytes() == before == (first / LIST).read_bytes()
    assert not (second / LIST).samefile(first / LIST)
    assert shipped(lay(second, tmp_path / "c")) == from_clone


@pytest.mark.parametrize("damage, why", [
    ("edited", "sandbox/guard/run.sh is not the file RELEASE-FILES names"),
    ("module edited", "src/knight/gate.py is not the file RELEASE-FILES names"),
    ("module added", "src/knight/extra.py is not on RELEASE-FILES"),
    ("data added", "src/knight/extra.json is not on RELEASE-FILES"),
    ("page edited", "LICENSE is not the file RELEASE-FILES names"),
    ("removed", "sandbox/guard/run.sh is no regular file"),
    ("cut short", "no file under policy/ is named"),
    ("words gone", "containers/pyrit/techniques.yaml is not named"),
    ("line", "RELEASE-FILES line 1 is not a SHA-256 and a name"),
    ("outside", "RELEASE-FILES line 1 is not a SHA-256 and a name"),
])
def test_a_source_package_that_differs_from_its_list_does_not_build(clone, tmp_path, damage, why):
    # Failed before its fix: nothing held a source package's files to anything.
    source = source_package(clone, tmp_path / "source")
    held = source / "sandbox/guard" / "run.sh"
    if damage in ("edited", "removed"):
        held.unlink()   # a hard link to the clone's own file, so it is replaced and never written through
    if damage == "edited":
        held.write_text("echo edited\n")
    if damage == "module edited":
        (source / MODULE).unlink()
        (source / MODULE).write_text("# not the gate\n")
    if damage == "module added":
        (source / "src/knight/extra.py").write_text("# setuptools would take it\n")
    if damage == "data added":
        (source / "src/knight/extra.json").write_text("{}\n")
    if damage == "page edited":
        (source / "LICENSE").unlink()
        (source / "LICENSE").write_text("another licence\n")
    listing = (source / LIST).read_text(encoding="utf-8")
    first = {"line": "no hash at all\n", "outside": "0" * 64 + "  policy/../../out.rego\n"}.get(damage, "")
    if gone := {"cut short": "  policy/", "words gone": "  containers/pyrit/techniques.yaml"}.get(damage):
        listing = "".join(line for line in listing.splitlines(keepends=True) if gone not in line)
    (source / LIST).unlink()
    (source / LIST).write_text(first + listing, encoding="utf-8")
    with pytest.raises(SystemExit, match=why):
        lay(source, tmp_path / "build")


def test_in_a_clone_git_names_the_files_whatever_list_lies_there(clone, tmp_path):
    # Failed before: a list left in a clone was taken in git's place, and an old one ships old names.
    (clone / LIST).write_text("not even a list\n")
    assert shipped(lay(clone, tmp_path / "build")).keys() == KEPT
    assert (source_package(clone, tmp_path / "source") / LIST).read_text(encoding="utf-8") != "not even a list\n"
    assert (clone / LIST).read_text() == "not even a list\n"


def test_a_clone_git_refuses_to_read_does_not_build_and_says_what_git_said(clone, tmp_path):
    # Failed before: it was built from the list beside it, and with no list the refusal named the wrong cause.
    listing = (source_package(clone, tmp_path / "source") / LIST).read_bytes()
    shutil.rmtree(clone / ".git")
    (clone / ".git").write_text("gitdir: nowhere\n")
    (clone / LIST).write_bytes(listing)
    # Git's own words differ between its versions, so they are asked of the git at hand.
    git = subprocess.run(["git", "-C", str(clone), "ls-files"], capture_output=True, text=True, check=False)
    said = git.stderr.strip().splitlines()[0]
    assert git.returncode != 0 and said
    with pytest.raises(SystemExit) as refused:
        lay(clone, tmp_path / "build")
    assert "git does not name the files of this clone: " in str(refused.value) and said in str(refused.value)


def test_a_folder_with_neither_git_nor_the_list_does_not_build(clone, tmp_path):
    # Failed before its fix: a copy of the files with no record of which ones belong was built all the same.
    source = tmp_path / "source"
    shutil.copytree(clone, source, ignore=shutil.ignore_patterns(".git"))
    with pytest.raises(SystemExit, match="Knight builds from a clone, or from its source package, which carries RELEASE-FILES"):
        lay(source, tmp_path / "build")


def test_a_folder_inside_another_repository_does_not_build_from_that_repositorys_names(clone, tmp_path):
    outer = gitrepo.init(tmp_path / "outer")
    shutil.copytree(clone, outer / "knight", ignore=shutil.ignore_patterns(".git"))
    gitrepo.stage(outer, "knight")
    with pytest.raises(SystemExit, match="Knight builds from a clone"):
        lay(outer / "knight", tmp_path / "build")
