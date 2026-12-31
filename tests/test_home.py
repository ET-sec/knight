"""One Knight home: `paths.home` is the only place that reads KNIGHT_HOME (step 3B/1).

Every folder Knight keeps, the approvals ledger, the audit chains and halts,
the records, the operator's settings file, comes from `paths.home`, so a later
change that pins the home to the root-owned anchor (step 3B/5) has one
function to change. `scripts/check_repo.py` `check_home_reads` keeps the
variable out of every other module (tests/test_check_repo_home.py).
"""

import ast
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import anchorfix
import childenv
import conftest
import realknight

from knight import anchor, approval, audit, cli, daemons, knightd, passkey, paths, records, run

# Each test below failed before its fix: paths.home did not exist, and passkey.home and approval.default_ledger
# each read the variable on their own.


def test_the_home_is_the_folder_knight_home_names(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "elsewhere"))
    assert paths.home() == tmp_path / "elsewhere"


def test_with_no_knight_home_the_home_is_dot_knight_in_the_user_folder(tmp_path, monkeypatch):
    # Scoped, so the private home stands again for the teardowns and conftest's seam check.
    with monkeypatch.context() as m:
        m.delenv("KNIGHT_HOME", raising=False)
        m.setenv("HOME", str(tmp_path))
        assert paths.home() == Path(tmp_path) / ".knight"


def test_every_folder_knight_keeps_comes_from_the_one_home(tmp_path, monkeypatch):
    # The variable names one folder and paths.home answers another: every resolver follows paths.home, so none of
    # them reads the variable itself.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "environment"))
    # raising=False lets this run on a tree with no paths.home, where it fails on the first resolver instead.
    monkeypatch.setattr(paths, "home", lambda strict=True: tmp_path / "one", raising=False)
    one = tmp_path / "one"
    assert passkey.home() == one
    assert approval.default_ledger() == one / "approvals.db"
    assert audit._home() == one
    assert records.home() == one
    assert run.knight_home() == one
    assert daemons.config_path() == one / "knight.toml"


# D4 of row B14 (2026-11-14): `KNIGHT_HOME=home-main knight plan ...` ran, then the gate started OPA from a temporary
# folder at the relative path home-main/bin/opa-1.22.0 and the command died with a FileNotFoundError traceback. A
# relative or empty KNIGHT_HOME is refused by name for every command but the kill switch, and never resolved against
# the working folder. The kill switch still halts: in the pinned folder of a trusted anchor, or
# in ~/.knight, reported as incomplete. Each test below failed before its fix.
RELATIVE_HOMES = ["home-main", "./home", "../home", "~/.knight", ""]


@pytest.mark.parametrize("named", RELATIVE_HOMES)
def test_a_strict_read_of_a_knight_home_that_is_not_absolute_is_refused_by_name(named, tmp_path, monkeypatch):
    with monkeypatch.context() as m:
        m.chdir(tmp_path)
        m.setenv("KNIGHT_HOME", named)
        for read in (paths.named_home, paths.home):
            with pytest.raises(paths.HomeError, match=r"^KNIGHT_HOME is .* which is not an absolute path") as refused:
                read()
            assert repr(named) in str(refused.value) and isinstance(refused.value, anchor.AnchorError)
    assert list(tmp_path.iterdir()) == []


def test_a_refusal_echoes_at_most_80_characters_of_the_value(tmp_path, monkeypatch):
    with monkeypatch.context() as m:
        m.setenv("KNIGHT_HOME", "x" * 500)
        problem = paths.home_problem()
    assert problem is not None and "x" * 80 + "..." in problem and "x" * 81 not in problem


@pytest.mark.parametrize("named", ["home-main", ""])
def test_with_a_trusted_anchor_the_halt_reads_the_pinned_folder_under_a_relative_home(named, tmp_path, monkeypatch):
    # (a): as on main, and as for another absolute folder: the pinned folder, with nothing more to say.
    pinned = tmp_path / "pinned"
    anchorfix.install(tmp_path, monkeypatch, anchorfix.text(pinned))
    work = tmp_path / "work"
    work.mkdir()
    with monkeypatch.context() as m:
        m.chdir(work)
        m.setenv("KNIGHT_HOME", named)
        assert paths.home(strict=False) == pinned
        assert audit.halt_path("lab-001", strict=False).parent == pinned / "halt"
        assert paths.home_fallback() is None
        with pytest.raises(paths.HomeError):
            paths.home()
    assert list(work.iterdir()) == []


def test_with_a_trusted_anchor_knight_halt_under_a_relative_home_halts_in_the_pinned_folder(tmp_path, monkeypatch, capsys, idle_daemons):
    pinned = tmp_path / "pinned"
    anchorfix.install(tmp_path, monkeypatch, anchorfix.text(pinned))
    work = tmp_path / "work"
    work.mkdir()
    with monkeypatch.context() as m:
        # An engagement Knight has worked for: a halt of a name it never saw says so and exits 1.
        m.setenv("KNIGHT_HOME", str(pinned))
        audit.append("lab-001", "call", {})
        m.chdir(work)
        m.setenv("KNIGHT_HOME", "home-main")
        code = cli.main(["halt", "lab-001", "--reason", "test"])
    err = capsys.readouterr().err
    assert (pinned / "halt" / "lab-001.json").exists()
    assert "KNIGHT_HOME is not an absolute path" not in err and "refuse:" not in err
    assert list(work.iterdir()) == []
    assert code == 0, err


@pytest.mark.parametrize("named", ["home-main", ""])
def test_with_no_anchor_knight_halt_under_a_relative_home_halts_in_the_default_home_and_says_it_is_incomplete(named, tmp_path, monkeypatch, capsys, idle_daemons):
    # The halt never exits before its sweep. It writes its halt file in ~/.knight,
    # sweeps from there, and exits 1 naming the folder it used.
    user = tmp_path / "user"
    user.mkdir()
    work = tmp_path / "work"
    work.mkdir()
    swept = []
    real = audit.sweep
    monkeypatch.setattr(audit, "sweep", lambda *a, **k: swept.append(a) or real(*a, **k))
    with monkeypatch.context() as m:
        m.chdir(work)
        m.setenv("HOME", str(user))
        m.setenv("KNIGHT_HOME", named)
        assert paths.home_fallback() == user / ".knight" == paths.home(strict=False)
        code = cli.main(["halt", "lab-001", "--reason", "test"])
    err = capsys.readouterr().err
    assert code == 1 and swept
    assert (user / ".knight" / "halt" / "lab-001.json").exists()
    assert f"INCOMPLETE: KNIGHT_HOME is not an absolute path, so this halt used {user / '.knight'}" in err
    assert "is not halted until KNIGHT_HOME names that home" in err and "refuse:" not in err
    assert list(work.iterdir()) == []


@pytest.mark.parametrize(
    "command",
    [
        ["plan", "lab-001", "--scope", "scope.yaml", "--pub", "operator.pub"],
        ["status", "lab-001"],
        ["reconcile", "lab-001"],
        ["doctor"],
        ["ci", "--scope", "scope.yaml", "--pub", "operator.pub", "--calls", "calls.jsonl"],
    ],
)
def test_every_command_but_halt_under_a_relative_knight_home_refuses_in_a_sentence_and_makes_nothing(command, tmp_path, monkeypatch, capsys):
    # (d): refused in cli.main before any command reads a setting or state, daemons.config_path's non-strict read
    # included.
    with monkeypatch.context() as m:
        m.chdir(tmp_path)
        m.setenv("KNIGHT_HOME", "home-main")
        code = cli.main(command)
    err = capsys.readouterr().err
    # knight ci exits 1 on a refusal to start, as it does for every other (cli.main).
    assert "Traceback" not in err
    assert err.startswith("refuse: KNIGHT_HOME is 'home-main', which is not an absolute path")
    assert code == (1 if command[0] == "ci" else 2)
    assert list(tmp_path.iterdir()) == []


def test_knightd_under_a_relative_knight_home_refuses_in_a_sentence(tmp_path, monkeypatch, capsys):
    # knightd has its own entry point; its start reads the home strictly, so the refusal is the same sentence.
    with monkeypatch.context() as m:
        m.chdir(tmp_path)
        m.setenv("KNIGHT_HOME", "home-main")
        code = knightd.main([])
    err = capsys.readouterr().err
    assert code == 2 and "KNIGHT_HOME is 'home-main', which is not an absolute path" in err and "Traceback" not in err
    assert list(tmp_path.iterdir()) == []


# --- the VM script's folder -------------------------------------


@pytest.mark.parametrize("named", [None, "elsewhere"])
def test_the_vm_scripts_folder_is_the_users_own_whatever_knight_home_names(tmp_path, monkeypatch, named):
    # sandbox/vm/knight-re.sh writes under the account's own home, which it reads from the password database as
    # paths.account_home does, and reads neither KNIGHT_HOME nor $HOME, so a reader that followed either variable would
    # look for its files where they never are. Only the path is asked; nothing under any home is read or written.
    with monkeypatch.context() as m:
        m.setenv("HOME", str(tmp_path))
        m.delenv("KNIGHT_HOME") if named is None else m.setenv("KNIGHT_HOME", str(tmp_path / named))
        assert conftest.REAL_VM_STATE() == paths.account_home() / ".knight" / "knight-re"
    script = (Path(__file__).resolve().parents[1] / "sandbox/vm" / "knight-re.sh").read_text(encoding="utf-8")
    assert [line for line in script.splitlines() if line.startswith("STATE=")] == ['STATE="$ACCOUNT_HOME/.knight/knight-re"']


def test_the_way_to_the_vms_own_folder_opens_that_folder_and_no_neighbour(tmp_path):
    # A live test of knight-re runs real calls, and each opens the VM's generation file and writes its stamp beside it. Failed
    # before: the tripwire knew no folder it leaves alone, so every such call was stopped.
    root = tmp_path / ".knight"
    vm, beside = root / "knight-re", root / "knight-re-old"
    for folder in (vm, beside):
        folder.mkdir(parents=True)
        (folder / "generation").write_text("one", encoding="utf-8")
    (root / "knight.toml").write_text("", encoding="utf-8")
    roots, but = (str(root),), (str(vm),)
    with realknight.untouched(roots, but):
        (vm / "stamp").write_text((vm / "generation").read_text(encoding="utf-8"), encoding="utf-8")
    for other in (root / "knight.toml", beside / "generation", vm / ".." / "knight.toml", root / "approvals.db"):
        with pytest.raises(AssertionError, match="reached this machine's real Knight state"), realknight.untouched(roots, but):
            with pytest.raises(realknight.RealKnightTouched):
                other.open("rb")
    with pytest.raises(AssertionError, match="reached this machine's real Knight state"), realknight.untouched(roots, but):
        with pytest.raises(realknight.RealKnightTouched):
            (vm / "stamp").rename(root / "moved")


def vm_folder_and_roads(at):
    """A stand-in for the real state at `at`: the VM's own folder, what lies beside it, and links in it, beside it and outside."""
    root, vm, volume = at / ".knight", at / ".knight" / "knight-re", at / "volume"
    for folder in (vm / "sub", root / "keys" / "a" / "b" / "c", root / "knight-re-old", volume):
        folder.mkdir(parents=True)
    for file in (vm / "generation", root / "knight.toml", root / "keys" / "scope.key", root / "knight-re-old" / "generation", volume / "disk"):
        file.write_text("kept", encoding="utf-8")
    for link, to in ((vm / "to-keys", root / "keys"), (vm / "to-a-key", "../keys/scope.key"), (vm / "deep", root / "keys" / "a" / "b" / "c"),
                     (vm / "to-a-volume", volume), (vm / "to-its-own", vm / "generation"), (root / "beside", vm / "generation"),
                     (at / "in", vm / "sub"), (at / "in-a-file", vm / "generation")):
        link.symlink_to(to)
    return (str(root),), (str(vm),)


def kept(at):
    return {str(p.relative_to(at)): p.readlink() if p.is_symlink() else p.is_dir() or p.read_text(encoding="utf-8") for p in sorted(at.rglob("*"))}


@pytest.mark.parametrize("road", [".knight/knight-re/generation", ".knight/knight-re/new", ".knight/knight-re/sub/new",
                                  ".knight/knight-re/to-its-own", ".knight/knight-re/./generation", "in/new"])
def test_a_plain_path_whose_real_place_is_in_the_vms_own_folder_is_open(tmp_path, road):
    roots, but = vm_folder_and_roads(tmp_path)
    with realknight.untouched(roots, but), open(f"{tmp_path}/{road}", "a", encoding="utf-8") as f:
        f.write("more")
    assert Path(f"{tmp_path}/{road}").read_text(encoding="utf-8") in ("more", "keptmore")


# Each path below is written as a test would give it, from the folder that holds .knight. What the system opens by it lies beside the
# VM's own folder, or cannot be told by the path alone. The first six were stopped by the first form of the guard too; each other one was open.
@pytest.mark.parametrize("road", [
    ".knight/knight.toml", ".knight/approvals.db", ".knight/knight-re-old/generation", ".knight/knight-re/../knight.toml",
    ".knight/knight-re/none/../../knight.toml", ".knight/keys/../knight.toml",
    ".knight/knight-re/to-keys/scope.key", ".knight/knight-re/to-keys/new", ".knight/knight-re/to-a-key",
    ".knight/knight-re/to-keys/../knight.toml",
    ".knight/knight-re/deep/../../../scope.key", ".knight/knight-re/deep/../../../../knight.toml",
    "in/../../knight.toml", "in/../../keys/scope.key",
    ".knight/knight-re/to-a-volume/disk", ".knight/knight-re/sub/../generation", "in/../generation", "in-a-file",
])
def test_every_other_road_from_the_vms_own_folder_is_refused_and_opens_nothing(tmp_path, road):
    roots, but = vm_folder_and_roads(tmp_path)
    before = kept(tmp_path)
    with pytest.raises(AssertionError, match="reached this machine's real Knight state"), realknight.untouched(roots, but):
        with pytest.raises(realknight.RealKnightTouched):
            open(f"{tmp_path}/{road}", "ab").close()
    assert kept(tmp_path) == before


# Open with the first form of the guard: the folder removed, moved and its mode, and a link out by dots. The others hold what was shut.
@pytest.mark.parametrize("act", [
    lambda at, vm: shutil.rmtree(vm), lambda at, vm: vm.rename(at / "gone"), lambda at, vm: vm.chmod(0o777),
    lambda at, vm: (vm / "generation").rename(vm.parent / "moved"), lambda at, vm: (at / "volume" / "disk").replace(vm.parent / "beside"),
    lambda at, vm: (vm.parent / "beside").unlink(), lambda at, vm: (vm / "new").symlink_to("../keys"),
    lambda at, vm: (vm / "new").symlink_to(vm.parent / "keys"), lambda at, vm: os.link(vm.parent / "knight.toml", vm / "new"),
], ids=["the folder removed", "the folder moved", "the folder's mode", "a file moved out", "a link beside it replaced",
        "a link beside it removed", "a link out by dots", "a link out by its name", "a second name for a file"])
def test_the_vms_own_folder_stays_and_gives_no_hold_on_what_lies_beside_it(tmp_path, act):
    roots, but = vm_folder_and_roads(tmp_path)
    before = kept(tmp_path)
    with pytest.raises(AssertionError, match="reached this machine's real Knight state"), realknight.untouched(roots, but):
        with pytest.raises(realknight.RealKnightTouched):
            act(tmp_path, Path(but[0]))
    assert kept(tmp_path) == before


@pytest.mark.parametrize("to", ["keys", "../volume"])
def test_a_vm_folder_that_is_itself_a_link_opens_nothing(tmp_path, to):
    root, vm = tmp_path / ".knight", tmp_path / ".knight" / "knight-re"
    for folder in (root / "keys", tmp_path / "volume"):
        folder.mkdir(parents=True)
    vm.symlink_to(to)
    for path in (vm / "new", vm):
        with pytest.raises(AssertionError, match="reached this machine's real Knight state"), realknight.untouched((str(root),), (str(vm),)):
            with pytest.raises(realknight.RealKnightTouched):
                path.open("ab")


def test_dots_from_the_working_folder_or_a_folders_handle_are_refused(tmp_path, monkeypatch):
    # A handle's folder is no part of what the hook is told, so where such dots lead cannot be asked.
    roots, but = vm_folder_and_roads(tmp_path)
    handle = os.open(but[0], os.O_RDONLY)
    try:
        for name, at in (("../knight.toml", None), ("../knight.toml", handle)):
            with monkeypatch.context() as m:
                m.chdir(but[0] if at is None else tmp_path / "volume")
                with pytest.raises(AssertionError, match="reached this machine's real Knight state"), realknight.untouched(roots, but):
                    with pytest.raises(realknight.RealKnightTouched):
                        os.close(os.open(name, os.O_RDONLY, dir_fd=at))
    finally:
        os.close(handle)


def test_conftest_hands_the_vms_own_folder_to_a_test_that_asks_and_to_no_other(request, monkeypatch):
    # Both lines that hand it over, driven by hand on the real roots; nothing is opened there. It passes on the first form of the guard too.
    assert realknight._armed[0][2] == ()
    mark = pytest.mark.skipif(False, reason="set KNIGHT_RE_TESTS=1 on a Mac").mark
    armed_by, seams_by = (request._fixturemanager.getfixturedefs(name, request.node)[-1].func for name in ("_armed_tripwire", "_seams_stand"))
    for asks, but in ((("real_vm_state",), (str(conftest.REAL_VM_STATE()),)), (("tmp_path",), ())):
        node = SimpleNamespace(node=SimpleNamespace(fixturenames=asks, iter_markers=lambda name: [mark], path=Path("test_x.py")))
        with monkeypatch.context() as m:
            m.setenv("KNIGHT_RE_TESTS", "1")
            tripwire, seams = armed_by(node), seams_by(None, None, node)
            next(tripwire)
            assert (realknight._armed[-1][0], realknight._armed[-1][2]) == (realknight.REAL_ROOTS, but)
            assert next(tripwire, None) is None
            next(seams)
            m.setattr(paths, "vm_state", conftest.REAL_VM_STATE)
            if but:
                assert next(seams, None) is None
            else:
                with pytest.raises(AssertionError, match=r"lost its isolation: paths\.vm_state\(\) names"):
                    next(seams, None)


def test_the_live_look_at_the_runtimes_asks_for_the_machines_own_folder():
    # Doctor's row on the runtimes reads the mark sandbox/vm/knight-re.sh build leaves in that folder, and every
    # test has an empty one of its own, so this live test could never be green on the Mac, and Linux skips it and says nothing.
    tree = ast.parse((Path(__file__).parent / "live" / "test_isolation_live.py").read_text(encoding="utf-8"))
    asked = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and "doctor.re_runtimes()" in ast.unparse(node):
            asked[node.name] = [arg.arg for arg in node.args.args]
    assert list(asked) == ["test_doctor_reports_confined_vm_and_both_runtimes"]
    assert "real_vm_state" in asked["test_doctor_reports_confined_vm_and_both_runtimes"]


@pytest.mark.parametrize(("switch", "reason", "asks", "opened"), [
    ("1", "set KNIGHT_RE_TESTS=1 on a Mac", ("real_vm_state",), True),
    ("0", "set KNIGHT_RE_TESTS=1 on a Mac", ("real_vm_state",), False),
    (None, "set KNIGHT_RE_TESTS=1 on a Mac", ("real_vm_state",), False),
    ("1", "set KNIGHT_LAB_TESTS=1", ("real_vm_state",), False),
    ("1", None, ("real_vm_state",), False),
    ("1", "set KNIGHT_RE_TESTS=1 on a Mac", ("tmp_path",), False),
])
def test_only_a_live_test_of_knight_re_that_asks_for_it_gets_the_vms_own_folder(monkeypatch, switch, reason, asks, opened):
    monkeypatch.delenv("KNIGHT_RE_TESTS", raising=False) if switch is None else monkeypatch.setenv("KNIGHT_RE_TESTS", switch)
    marks = [] if reason is None else [pytest.mark.skipif(False, reason=reason).mark]
    node = SimpleNamespace(fixturenames=asks, iter_markers=lambda name: [m for m in marks if m.name == name])
    assert conftest.vm_folder_of(node) == ((str(conftest.REAL_VM_STATE()),) if opened else ())


def test_the_seam_check_still_names_a_vm_folder_handed_back_by_a_test_that_was_given_none(tmp_path, monkeypatch):
    vm = tmp_path / ".knight" / "knight-re"
    monkeypatch.setattr(paths, "vm_state", lambda: vm)
    roots = (str(tmp_path / ".knight"),)
    assert any("paths.vm_state()" in lost for lost in realknight.lost_seams(roots))
    assert realknight.lost_seams(roots, (str(vm),)) == []


def test_a_test_and_a_python_it_spawns_never_get_the_real_vm_folder(tmp_path):
    assert paths.vm_state is not conftest.REAL_VM_STATE
    assert not realknight.under(str(paths.vm_state()), realknight.REAL_ROOTS) and not paths.vm_state().exists()
    # child_env hands the child no HOME, so the real function would answer the home the password database names.
    child = subprocess.run([sys.executable, "-c", "from knight import paths; print(paths.vm_state())"], env=childenv.child_env(tmp_path),
                           capture_output=True, text=True, timeout=60, check=True)
    assert child.stdout == f"{tmp_path / 'vm-state' / 'knight-re'}\n"


def test_the_seam_check_fails_a_test_that_ends_with_the_real_vm_folder_back(monkeypatch):
    # Stood in, so the test holds on a machine whose HOME is not the watched one.
    real = os.path.join(realknight.REAL_ROOTS[-1], "knight-re")
    with monkeypatch.context() as m:
        m.setattr(paths, "vm_state", lambda: Path(real))
        with pytest.raises(AssertionError, match="lost its isolation: paths.vm_state\\(\\) names .*, under a watched folder"):
            realknight.check_seams(realknight.REAL_ROOTS)
    realknight.check_seams(realknight.REAL_ROOTS)
