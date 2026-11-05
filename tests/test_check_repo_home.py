"""scripts/check_repo.py keeps every read of KNIGHT_HOME in src/knight/paths.py (step 3B/1).

The Knight home holds the audit chains, the halts and the approvals ledger.
`paths.home` is the one function that resolves it, so the step that pins it
to the root-owned anchor changes one place and no module keeps a resolver of
its own that follows the environment. `check_home_reads` finds the literal
"KNIGHT_HOME" in the code of every tracked src/knight module but paths.py; a
docstring or comment that names `$KNIGHT_HOME/...` is not a read. Tests and
the evals set the variable for a private home, so they are not checked.

`check_monkeypatch_undo` keeps that private home in force for the whole of
every test. `monkeypatch.undo()` restores every patch the test's one
monkeypatch made, tests/conftest.py's private home and anchor seams and the
fixtures' patches with the test's own, so the code after it read the
operator's ~/.knight and /etc/knight/anchor.toml (tests/test_report.py and
tests/test_cli_knightd.py did). The check refuses `monkeypatch.undo` in every
tracked Python file under tests/; a test scopes its own patches in
`with monkeypatch.context() as m:` or sets a value back with setattr.
"""

import importlib.util
from pathlib import Path

import gitrepo

REPO = Path(__file__).resolve().parents[1]
UNDO = ("names monkeypatch.undo, which also undoes tests/conftest.py's private home and anchor seams and every"
        " fixture's patches; scope the test's own patches in `with monkeypatch.context() as m:` or set each back"
        " with monkeypatch.setattr")
WHY = "reads KNIGHT_HOME outside src/knight/paths.py; take the Knight home from paths.home so it is resolved in one place"


def load():
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Each test below failed before its fix: the check did not exist, and passkey.py and approval.py read the variable.


def test_knight_home_read_outside_the_paths_module_is_an_error(tmp_path):
    body = (
        '"""Files live under $KNIGHT_HOME/audit."""\n'
        "import os\n"
        "\n"
        'a = os.environ.get("KNIGHT_HOME")\n'
        'b = os.environ["KNIGHT_HOME"]\n'
        'c = os.getenv("KNIGHT_HOME", "~/.knight")\n'
        'd = "KNIGHT_HOME" in os.environ\n'
    )
    fine = '"""The ledger is $KNIGHT_HOME/approvals.db."""\nhelp = "default $KNIGHT_HOME/approvals.db"\n# KNIGHT_HOME\n'
    mod = load()
    mod.ROOT = tmp_path
    gitrepo.init(tmp_path)
    files = {"src/knight/stray.py": body, "src/knight/paths.py": body, "src/knight/fine.py": fine,
             "tests/conftest.py": body, "evals/advisor/make_cases.py": body}
    for name, text in {**files, "src/knight/loose.py": body}.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    gitrepo.stage(tmp_path, *files)
    errors: list[str] = []
    mod.check_home_reads(errors)
    assert errors == [f"src/knight/stray.py:{line}: {WHY}" for line in (4, 5, 6, 7)]


def test_the_repository_reads_knight_home_only_in_the_paths_module():
    mod = load()
    errors: list[str] = []
    mod.check_home_reads(errors)
    assert errors == []


# Each test below failed before its check existed: check_repo.py had no check_monkeypatch_undo.


def test_monkeypatch_undo_under_tests_is_an_error(tmp_path):
    body = (
        '"""Never monkeypatch.undo() here."""\n'
        "def test_one(monkeypatch):\n"
        "    monkeypatch.setattr(x, 'y', 1)\n"
        "    monkeypatch.undo()\n"
        "\n"
        "\n"
        "def test_two(monkeypatch):\n"
        "    try:\n"
        "        pass\n"
        "    finally:\n"
        "        restore = monkeypatch.undo\n"
        "        restore()\n"
    )
    fine = (
        "# monkeypatch.undo() would drop conftest's patches too.\n"
        "def test_three(monkeypatch):\n"
        "    with monkeypatch.context() as m:\n"
        "        m.setattr(x, 'y', 1)\n"
        "    m.undo()\n"
        "    history.undo()\n"
        "    monkeypatch.setattr(x, 'y', 0)\n"
        '    text = "monkeypatch.undo()"\n'
    )
    mod = load()
    gitrepo.init(tmp_path)
    files = {"tests/test_one.py": body, "tests/helpers/stand_in.py": body, "tests/test_fine.py": fine, "src/knight/stray.py": body,
             "scripts/tool.py": body}
    for name, text in {**files, "tests/test_untracked.py": body}.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    gitrepo.stage(tmp_path, *files)
    errors: list[str] = []
    mod.check_monkeypatch_undo(errors, mod.facts.Tree(tmp_path))
    assert errors == [f"{name}:{line}: {UNDO}" for name in ("tests/helpers/stand_in.py", "tests/test_one.py") for line in (4, 11)]


def test_the_repository_never_undoes_a_tests_whole_monkeypatch():
    mod = load()
    errors: list[str] = []
    mod.check_monkeypatch_undo(errors)
    assert errors == []
    run = (REPO / "scripts" / "check_repo.py").read_text(encoding="utf-8")
    assert "    check_monkeypatch_undo(errors)\n" in run
