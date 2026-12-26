"""One Knight home: `paths.home` is the only place that reads KNIGHT_HOME (step 3B/1).

Every folder Knight keeps, the approvals ledger, the audit chains and halts,
the records, the operator's settings file, comes from `paths.home`, so a later
change that pins the home to the root-owned anchor (step 3B/5) has one
function to change. `scripts/check_repo.py` `check_home_reads` keeps the
variable out of every other module (tests/test_check_repo_home.py).
"""

from pathlib import Path

import pytest

import anchorfix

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
