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
tests/test_cli_knightd.py did). The check refuses, in every tracked Python
file under tests/, an `undo` attribute on anything but a name that
`with <x>.context() as <name>:` bound in the same function, and
`getattr(<x>, "undo")`, so an alias, a helper's argument or the fixture
fetched by name is refused too; a test scopes its own patches in
`with monkeypatch.context() as m:` or sets a value back with setattr.
"""

import importlib.util
from pathlib import Path

import gitrepo

REPO = Path(__file__).resolve().parents[1]
UNDO = ("names undo outside the body of a `with <x>.context() as <name>:` that bound its object, and a test's monkeypatch"
        " undone that way also undoes tests/conftest.py's private home and anchor seams and every fixture's patches;"
        " scope the test's own patches in `with monkeypatch.context() as m:` or set each back with monkeypatch.setattr")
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
        "        m.undo()\n"
        "    monkeypatch.setattr(x, 'y', 0)\n"
        '    text = "monkeypatch.undo()"\n'
    )
    # The same monkeypatch reached under another name: each is refused (lines 5, 9 to 12, 16, 17, 20, 24, 28).
    aliases = (
        "import pytest\n"
        "\n"
        "\n"
        "def reset(mp):\n"
        "    mp.undo()\n"
        "\n"
        "\n"
        "def test_aliases(monkeypatch, request):\n"
        '    getattr(monkeypatch, "undo")()\n'
        "    pytest.MonkeyPatch.undo(monkeypatch)\n"
        '    request.getfixturevalue("monkeypatch").undo()\n'
        "    history.undo()\n"
        "    with monkeypatch.context() as m, open(f) as n:\n"
        "        def inner():\n"
        "            pass\n"
        "        n.undo()\n"
        "        (lambda: m.undo())()\n"
        "\n"
        "    def nested():\n"
        "        m.undo()\n"
        "\n"
        "\n"
        "def test_other(monkeypatch):\n"
        "    m.undo()\n"
        "\n"
        "\n"
        "with pytest.MonkeyPatch.context() as m:\n"
        "    m.undo()\n"
    )
    # The name a context bound, reached where the context does not hold it, or a context in name only: refused at
    # lines 8, 12, 19, 24, 30, 37 and 43. Lines 35 and 44 are inside the body of the With that bound the name.
    bodies = (
        "import contextlib\n"
        "\n"
        "\n"
        "def test_rebound(monkeypatch):\n"
        "    with monkeypatch.context() as m:\n"
        "        pass\n"
        "    m = monkeypatch\n"
        "    m.undo()\n"
        "\n"
        "\n"
        "def helper(m):\n"
        "    m.undo()\n"
        "    with m.context() as m:\n"
        "        pass\n"
        "\n"
        "\n"
        "def test_entered(monkeypatch, stack):\n"
        "    m = stack.enter_context(monkeypatch.context())\n"
        "    m.undo()\n"
        "\n"
        "\n"
        "def test_null(monkeypatch):\n"
        "    with contextlib.nullcontext(monkeypatch) as mp:\n"
        "        mp.undo()\n"
        "\n"
        "\n"
        "def test_after(monkeypatch):\n"
        "    with monkeypatch.context() as m:\n"
        "        pass\n"
        "    m.undo()\n"
        "\n"
        "\n"
        "async def test_async(monkeypatch):\n"
        "    with monkeypatch.context() as m:\n"
        "        m.undo()\n"
        "    async with monkeypatch.context() as n:\n"
        "        n.undo()\n"
        "\n"
        "\n"
        "def test_class(monkeypatch):\n"
        "    with monkeypatch.context() as m:\n"
        "        class Helper:\n"
        "            m.undo()\n"
        "        m.undo()\n"
        "\n"
        "\n"
        "def test_imported(monkeypatch):\n"
        "    with monkeypatch.context() as m:\n"
        "        from os import path as m\n"
        "        m.undo()\n"
        "\n"
        "\n"
        "def test_caught(monkeypatch):\n"
        "    with monkeypatch.context() as m:\n"
        "        try:\n"
        "            pass\n"
        "        except OSError as m:\n"
        "            m.undo()\n"
        "\n"
        "\n"
        "def test_captured(monkeypatch, value):\n"
        "    with monkeypatch.context() as m:\n"
        "        match value:\n"
        "            case m:\n"
        "                m.undo()\n"
        "\n"
        "\n"
        "def test_starred(monkeypatch, value):\n"
        "    with monkeypatch.context() as m:\n"
        "        match value:\n"
        "            case [*m]:\n"
        "                m.undo()\n"
        "\n"
        "\n"
        "def test_rest(monkeypatch, value):\n"
        "    with monkeypatch.context() as m:\n"
        "        match value:\n"
        "            case {**m}:\n"
        "                m.undo()\n"
        "\n"
        "\n"
        "def test_dotted(monkeypatch):\n"
        "    with monkeypatch.context() as os:\n"
        "        import os.path\n"
        "        os.undo()\n"
    )
    mod = load()
    gitrepo.init(tmp_path)
    files = {"tests/test_bodies.py": bodies, "tests/test_one.py": body, "tests/helpers/stand_in.py": body, "tests/test_fine.py": fine, "src/knight/stray.py": body,
             "scripts/tool.py": body, "tests/test_aliases.py": aliases}
    for name, text in {**files, "tests/test_untracked.py": body}.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    gitrepo.stage(tmp_path, *files)
    errors: list[str] = []
    mod.check_monkeypatch_undo(errors, mod.facts.Tree(tmp_path))
    assert errors == ([f"tests/helpers/stand_in.py:{line}: {UNDO}" for line in (4, 11)]
                      + [f"tests/test_aliases.py:{line}: {UNDO}" for line in (5, 9, 10, 11, 12, 16, 17, 20, 24, 28)]
                      + [f"tests/test_bodies.py:{line}: {UNDO}" for line in (8, 12, 19, 24, 30, 37, 43, 50, 58, 65, 72, 79, 85)]
                      + [f"tests/test_one.py:{line}: {UNDO}" for line in (4, 11)])


def test_the_repository_never_undoes_a_tests_whole_monkeypatch():
    mod = load()
    errors: list[str] = []
    mod.check_monkeypatch_undo(errors)
    assert errors == []
    run = (REPO / "scripts" / "check_repo.py").read_text(encoding="utf-8")
    assert "    check_monkeypatch_undo(errors)\n" in run
