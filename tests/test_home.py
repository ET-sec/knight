"""One Knight home: `paths.home` is the only place that reads KNIGHT_HOME (step 3B/1).

Every folder Knight keeps, the approvals ledger, the audit chains and halts,
the records, the operator's settings file, comes from `paths.home`, so a later
change that pins the home to the root-owned anchor (step 3B/5) has one
function to change. `scripts/check_repo.py` `check_home_reads` keeps the
variable out of every other module (tests/test_check_repo_home.py).
"""

from pathlib import Path

from knight import approval, audit, daemons, passkey, paths, records, run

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
