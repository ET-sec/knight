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

`check_test_isolation` keeps the rest of conftest's guard whole. A Python a
test starts with sys.executable gets tests/childenv.py `child_env`, or puts
tests/noanchor on its `PYTHONPATH`, and runs without -I, -E or -S, so it loads
the shim that sets the anchor seams (the live halt test's child did not); a
module or a nested conftest defines or parametrizes no fixture with the name
of conftest's tripwire, seam check, private home or seams; and only tests/realknight.py
and tests/test_report.py write realknight._armed, the tripwire's stack, or any other
global of realknight or conftest, but for a monkeypatch of one MODULE_WRITERS names.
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


# Each test below failed before its check existed: check_repo.py had no check_test_isolation. A planted line that ends
# in "# refused" is one the check must name; every other line must pass.
CHILD_ENV = ("starts a Python child whose env is neither built by tests/childenv.py child_env nor puts tests/noanchor on"
             " its PYTHONPATH, so the child loads no sitecustomize shim and reads this machine's root-owned anchor and the"
             " Knight home it pins; pass env=childenv.child_env(home, ...)")


CHANGED_ARGV = ("starts a Python child from an argv the code changes after it binds it, so the check cannot read its"
                " options for -I, -E or -S; write the whole argv where it is bound")


def child_reason(line: str) -> str:
    """What the check says of a planted line: a `# flag -X` or `# changed` comment before `# refused` names it."""
    if "# flag " in line:
        return child_flag(line.split("# flag ")[1].split()[0])
    return CHANGED_ARGV if "# changed" in line else CHILD_ENV


def child_flag(flag: str) -> str:
    return (f"starts a Python child with {flag}, which skips PYTHONPATH or site, so the child loads no tests/noanchor"
            " shim whatever its env and reads this machine's root-owned anchor and the Knight home it pins; drop the"
            " flag and pass env=childenv.child_env(home, ...)")


def replaced(name: str) -> str:
    return (f"defines {name}, which replaces tests/conftest.py's fixture of that name for every test it reaches and"
            " can take the tripwire, the private home or the anchor seams away from them; only tests/conftest.py"
            " defines it")


def parametrized(name: str) -> str:
    return (f"parametrizes {name}, so pytest gives the tests it marks the parameter in place of tests/conftest.py's"
            " fixture of that name and its body never runs, which takes the tripwire, the private home or the anchor"
            " seams away from them; parametrize another name")


COMPUTED_NAME = ("names a fixture with a name= that is no string written there, so the check cannot tell whether it"
                 " replaces tests/conftest.py's tripwire, seam check, private home or anchor seams; write the name as"
                 " a string")
COMPUTED_ARGNAMES = ("parametrizes names that are no string or list of strings written there, so the check cannot tell"
                     " whether they replace tests/conftest.py's tripwire, seam check, private home or anchor seams;"
                     " write the names as a string")


ARMED = ("writes realknight._armed, the tripwire's stack, so a test can run disarmed or drop what the tripwire saw;"
         " only tests/realknight.py and tests/test_report.py change it")


def refused(text: str) -> list[int]:
    return [n for n, line in enumerate(text.splitlines(), 1) if line.endswith("# refused")]


def isolation(tmp_path, files: dict[str, str], allowed: dict[tuple[str, str], str] | None = None,
              writers: dict[tuple[str, str], str] | None = None) -> list[str]:
    mod = load()
    mod.UNSHIMMED_CHILDREN = allowed or {}
    mod.MODULE_WRITERS = writers or {}
    gitrepo.init(tmp_path)
    for name, text in {**files, "tests/test_untracked.py": files[next(iter(files))]}.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    gitrepo.stage(tmp_path, *files)
    errors: list[str] = []
    mod.check_test_isolation(errors, mod.facts.Tree(tmp_path))
    return errors


CHILDREN = '''\
import os
import subprocess
import subprocess as sp
import sys
from subprocess import Popen as P

from sys import executable as exe

import childenv
from childenv import NOANCHOR, child_env


def none():
    subprocess.run([sys.executable, "-c", "pass"])  # refused
    sp.check_call((sys.executable, "x.py"), cwd="/")  # refused


def inherited():
    env = dict(os.environ)
    subprocess.run([sys.executable, "-m", "knight.cli"], env=env)  # refused
    P([sys.executable, "x.py"], env={"PYTHONPATH": "src"})  # refused
    subprocess.call(args=[sys.executable, "-c", "pass"], env=os.environ)  # refused
    subprocess.Popen(["python3"], executable=sys.executable)  # refused


def named_argv(home):
    argv = [sys.executable, "-c", "pass"]
    subprocess.check_output(argv, env={"PATH": "/bin"})  # refused


def overridden(home, extra):
    subprocess.run([sys.executable], env={**child_env(home), "PYTHONPATH": "src"})  # refused
    subprocess.run([sys.executable], env={**child_env(home), **os.environ})  # refused
    subprocess.run([sys.executable], env=child_env(home, PYTHONPATH="src"))  # refused
    subprocess.run([sys.executable], env=child_env(home) | {"PYTHONPATH": "src"})  # refused


def rebound(home):
    env = child_env(home)
    env = dict(os.environ)
    subprocess.run([sys.executable], env=env)  # refused


def path_set_after(home):
    env = child_env(home)
    env["PYTHONPATH"] = "src"
    subprocess.run([sys.executable], env=env)  # refused


def popped(home):
    env = child_env(home)
    env.pop("PYTHONPATH")
    subprocess.run([sys.executable], env=env)  # refused


def bound_in_another_function(home):
    env = child_env(home)

    def inner():
        subprocess.run([sys.executable], env=env)  # refused
    return inner


def flags(home):
    subprocess.run([sys.executable, "-I", "-c", "pass"], env=child_env(home))  # flag -I  # refused
    subprocess.run([sys.executable, "-B", "-E", "x.py"], env=child_env(home))  # flag -E  # refused
    subprocess.run([sys.executable, "-IB", "x.py"], env=child_env(home))  # flag -IB  # refused
    subprocess.run([sys.executable, "-W", "ignore", "-S", "x.py"], env=child_env(home))  # flag -S  # refused


# Each line below passed before its fix.
def unread_mappings(home, shell, extra):
    subprocess.run([sys.executable, "-m", "knight.cli"], env=child_env(home, **{"PYTHONPATH": "src"}))  # refused
    subprocess.run([sys.executable], env=child_env(home, **extra))  # refused
    subprocess.run([sys.executable], env={**child_env(home), **shell})  # refused
    subprocess.run([sys.executable], env={**child_env(home), **(extra or {})})  # refused
    subprocess.run([sys.executable], env=child_env(home) | extra)  # refused


def environ_by_name(home):
    shell = dict(os.environ)
    subprocess.run([sys.executable, "-m", "knight.cli", "halt"], env={**child_env(home), **shell})  # refused


def other_spellings(home):
    py = sys.executable
    subprocess.run([py, "-m", "knight.cli", "halt"])  # refused
    subprocess.run([py, "-I", "x.py"], env=child_env(home))  # flag -I  # refused
    subprocess.run([exe, "-m", "knight.cli"])  # refused
    cmd = [sys.executable] + ["-m", "knight.cli", "halt"]
    subprocess.run(cmd)  # refused
    subprocess.run([sys.executable] + ["-E", "x.py"], env=child_env(home))  # flag -E  # refused
    subprocess.run(f"{sys.executable} -m knight.cli halt", shell=True)  # refused
    subprocess.run(f"{sys.executable} -S x.py", shell=True, env=child_env(home))  # flag -S  # refused
    subprocess.run(sys.executable + " -m knight.cli halt", shell=True)  # refused
    subprocess.run(["env", sys.executable, "-m", "knight.cli"])  # refused


def aliased_env(home):
    env = child_env(home)
    e = env
    e["PYTHONPATH"] = "src"
    subprocess.run([sys.executable], env=env)  # refused
    subprocess.run([sys.executable], env=e)  # refused


def changed_after_alias(home):
    env = child_env(home)
    e = env
    env["PYTHONPATH"] = "src"
    subprocess.run([sys.executable], env=e)  # refused


def changed_argv(home):
    argv = [sys.executable]
    argv += ["-I", "-m", "knight.cli"]
    subprocess.run(argv, env=child_env(home))  # changed  # refused
    more = [sys.executable, "x.py"]
    more.insert(1, "-E")
    subprocess.run(more, env=child_env(home))  # changed  # refused
    sliced = [sys.executable, "x.py"]
    sliced[1:1] = ["-S"]
    subprocess.run(sliced, env=child_env(home))  # changed  # refused


def shimmed(home):
    subprocess.run([sys.executable, "-c", "pass"], env=child_env(home))
    subprocess.Popen([sys.executable, "-B", "-X", "dev", "-W", "ignore", "x.py", "-I"], env=childenv.child_env(home, HOME="/h"))
    env = childenv.child_env(home)
    subprocess.run([sys.executable], env=env)
    merged = {**os.environ, **childenv.child_env(home)}
    merged["KNIGHT_TEST_OPA"] = ""
    merged |= {"LANG": "C"}
    P([sys.executable], env=merged)
    sp.run([sys.executable], env=os.environ.copy() | child_env(home))
    subprocess.run([sys.executable], env={"PYTHONPATH": os.pathsep.join(["src", str(NOANCHOR)])})
    subprocess.run([sys.executable], env={"PATH": "/bin", "PYTHONPATH": "src:tests/noanchor"})
    later = dict(os.environ)
    later["PYTHONPATH"] = str(childenv.NOANCHOR)
    subprocess.run([sys.executable], env=later)
    subprocess.run(["git", "status"])
    subprocess.run([os.path.realpath(sys.executable), "-c", "pass"], env=child_env(home))
    lima = {"LIMA_HOME": "/l"} if home else {}
    subprocess.run([sys.executable], env=child_env(home, HOME="/h", **lima))
    subprocess.run([sys.executable], env={**child_env(home), **lima, **{"LANG": "C"}})
    subprocess.run([exe, "-c", "pass"], env=child_env(home))
    py = sys.executable
    subprocess.run([py] + ["-m", "knight.cli"], env=child_env(home))
    subprocess.run(f"{py} -m knight.cli", shell=True, env=child_env(home))
    argv = [sys.executable, "-m", "knight.cli"]
    subprocess.run(argv, env=child_env(home))
'''


def test_a_python_child_that_loads_no_noanchor_shim_is_an_error(tmp_path):
    allowed = CHILDREN.replace("def none():", "def kept():")
    errors = isolation(tmp_path, {"tests/test_children.py": CHILDREN, "tests/helpers/spawn.py": CHILDREN,
                                  "tests/test_allowed.py": allowed, "tests/childenv.py": CHILDREN,
                                  "tests/fixtures/spawn.py": CHILDREN, "src/knight/stray.py": CHILDREN,
                                  "scripts/tool.py": CHILDREN},
                       allowed={("tests/test_allowed.py", "kept"): "planted"})
    want = [f"{line}: {child_reason(CHILDREN.splitlines()[line - 1])}" for line in refused(CHILDREN)]
    assert errors == ([f"tests/helpers/spawn.py:{w}" for w in want]
                      + [f"tests/test_allowed.py:{w}" for w in want[2:]]
                      + [f"tests/test_children.py:{w}" for w in want])


def test_an_allowed_child_the_tree_no_longer_starts_is_an_error(tmp_path):
    errors = isolation(tmp_path, {"tests/test_one.py": "def run():\n    pass\n"},
                       allowed={("tests/test_one.py", "run"): "planted", ("tests/test_gone.py", "run"): "planted"})
    assert errors == [f"scripts/check_repo.py UNSHIMMED_CHILDREN: {name} run starts no unshimmed Python child; remove"
                      " its entry" for name in ("tests/test_gone.py", "tests/test_one.py")]


FIXTURES = '''\
import pytest
from conftest import _no_anchor  # refused
from pytest import fixture as fx


@pytest.fixture(autouse=True)
def _armed_tripwire():  # refused
    yield


@pytest.fixture
async def _seams_stand():  # refused
    yield


class TestOwn:
    @pytest.fixture
    def _private_knight_home(self):  # refused
        pass


@pytest.fixture(name="_no_admin_file")  # refused
def stand_in():
    pass


_no_anchor = pytest.fixture(lambda: None)  # refused
NAME = "_armed_tripwire"
NAMES = ("_no_anchor",)


@pytest.mark.parametrize("_armed_tripwire", [None])  # refused
def test_parametrized(_armed_tripwire):
    pass


pytestmark = pytest.mark.parametrize("_seams_stand,  _no_anchor", [(None, None)])  # refused


@pytest.mark.parametrize(("x", "_private_knight_home"), [(1, None)])  # refused
@pytest.mark.parametrize(argvalues=[None], argnames=["_no_admin_file"])  # refused
@pytest.mark.parametrize(NAMES, [(None,)])  # refused
@pytest.mark.parametrize("value, other", [(1, 2)])
def test_more(x, _private_knight_home, _no_admin_file, value, other):
    pass


def pytest_generate_tests(metafunc):
    metafunc.parametrize("x, _no_anchor", [(1, None)])  # refused
    metafunc.parametrize(["y"], [(1,)])


@pytest.fixture(name=NAME)  # refused
def computed():
    pass


@pytest.fixture(name=f"_seams{'_stand'}")  # refused
def formatted():
    pass


@pytest.fixture(**{"name": "_no_anchor"})  # refused
def spread():
    pass


@fx(name=NAME)  # refused
def aliased():
    pass


@pytest.fixture(name="own_name")
def own():
    pass


def test_calls_a_fixture_function(given):
    fixture = own.__wrapped__
    fixture(**given)


def test_reads_them(request):
    request.getfixturevalue("_armed_tripwire")
    tripwire = "_seams_stand"
    assert tripwire
'''


def test_a_fixture_that_replaces_the_tripwire_or_a_seam_outside_the_root_conftest_is_an_error(tmp_path):
    errors = isolation(tmp_path, {"tests/test_own.py": FIXTURES, "tests/live/conftest.py": FIXTURES,
                                  "tests/conftest.py": FIXTURES, "tests/fixtures/plugin.py": FIXTURES,
                                  "src/knight/stray.py": FIXTURES})
    # A direct parametrization takes a fixture's place as a definition does, and a name the check
    # cannot read is refused with it.
    names = ["_no_anchor", "_armed_tripwire", "_seams_stand", "_private_knight_home", "_no_admin_file", "_no_anchor",
             ("_armed_tripwire",), ("_no_anchor", "_seams_stand"), ("_private_knight_home",), ("_no_admin_file",),
             None, ("_no_anchor",), COMPUTED_NAME, COMPUTED_NAME, COMPUTED_NAME, COMPUTED_NAME]
    want = []
    for line, name in zip(refused(FIXTURES), names, strict=True):
        if name is None:
            want.append(f"{line}: {COMPUTED_ARGNAMES}")
        elif isinstance(name, tuple):
            want += [f"{line}: {parametrized(n)}" for n in name]
        else:
            want.append(f"{line}: {name if name == COMPUTED_NAME else replaced(name)}")
    assert errors == [f"tests/live/conftest.py:{w}" for w in want] + [f"tests/test_own.py:{w}" for w in want]


ARMED_WRITES = '''\
"""Nothing here writes realknight._armed: a docstring is no write."""
import realknight
import realknight as rk
from realknight import _armed  # refused


def test_writes():
    realknight._armed.clear()  # refused
    realknight._armed[:] = []  # refused
    del realknight._armed[0]  # refused
    realknight._armed = []  # refused
    realknight._armed += [((), [])]  # refused
    rk._armed.append(((), []))  # refused
    realknight._armed[-1][1].clear()  # refused
    realknight._armed[-1][1][0] = "x"  # refused
    list.clear(realknight._armed)  # refused
    setattr(realknight, "_armed", [])  # refused
    alias = realknight._armed  # refused
    pop = realknight._armed.pop  # refused
    held = (realknight._armed,)  # refused


def test_reads():
    count = len(realknight._armed)
    top = realknight._armed[-1:]
    same = realknight._armed[-1][0] == realknight.REAL_ROOTS
    copied = list(realknight._armed)
    if not realknight._armed:
        pass
    where = realknight._armed.index(top[0]) if top else realknight._armed.count(None)
    for roots, hits in realknight._armed:
        pass
    assert (count, same, copied, where, [r for r, _ in realknight._armed])
'''


def test_a_write_to_the_tripwires_stack_outside_its_own_tests_is_an_error(tmp_path):
    errors = isolation(tmp_path, {"tests/test_writes.py": ARMED_WRITES, "tests/live/test_x.py": ARMED_WRITES,
                                  "tests/realknight.py": ARMED_WRITES, "tests/test_report.py": ARMED_WRITES,
                                  "tests/fixtures/armed.py": ARMED_WRITES, "src/knight/stray.py": ARMED_WRITES})
    want = [f"{line}: {ARMED}" for line in refused(ARMED_WRITES)]
    assert errors == [f"tests/live/test_x.py:{w}" for w in want] + [f"tests/test_writes.py:{w}" for w in want]


def module_write(target: str) -> str:
    return (f"changes {target}, which tests/realknight.py's tripwire or tests/conftest.py's guards read while tests run,"
            " so the tests after it can run disarmed, outside the private home or past the anchor seams; only a"
            " monkeypatch of an attribute MODULE_WRITERS names may change one")


def module_held(name: str) -> str:
    return (f"holds the {name} module as a value, so the check cannot tell what is written through it and a write"
            " could take the tripwire or the seams away from every test after it; use its attributes by name")


# Rebinding any other global the tripwire or conftest reads on every test disarmed the session as a
# write to _armed did, and the check guarded only _armed. Each line below passed before its fix.
MODULE_WRITES = '''\
"""A docstring that says realknight.under = None writes nothing."""
import conftest
import conftest as cf
import realknight
import realknight as rk

realknight.REAL_ROOTS = ()  # refused


def test_writes(monkeypatch, helper):
    monkeypatch.setattr("realknight._armed", [])  # refused
    realknight.under = lambda *a: False  # refused
    realknight.EVENTS = frozenset()  # refused
    rk.untouched = None  # refused
    conftest.real_anchor_test = lambda node: True  # refused
    cf.LIVE = True  # refused
    del realknight.lost_seams  # refused
    realknight.REAL_ROOTS += ("/x",)  # refused
    setattr(conftest, "LIVE", True)  # refused
    monkeypatch.setattr(realknight, "under", None)  # refused
    monkeypatch.delattr(conftest, "LIVE")  # refused
    monkeypatch.setattr("conftest.LIVE", True)  # refused
    monkeypatch.setattr(cf, "LIVE", False)  # refused
    monkeypatch.setattr(conftest, "LI" + "VE", True)  # refused
    conftest.LIVE_SWITCHES[0] = "x"  # refused
    held = realknight  # refused
    helper(conftest)  # refused
    for realknight.REAL_ROOTS in [()]:  # refused
        pass


def test_reads(monkeypatch, other):
    with realknight.untouched(realknight.REAL_ROOTS):
        pass
    assert conftest.live_test is not None and getattr(realknight, "EVENTS") and hasattr(conftest, "LIVE")
    monkeypatch.setattr(other, "under", None)
    monkeypatch.setattr("os.sep", "/")
    realknight._armed.index(None)
'''
MODULE_TARGETS = ["realknight.REAL_ROOTS", "realknight._armed", "realknight.under", "realknight.EVENTS",
                  "realknight.untouched", "conftest.real_anchor_test", "conftest.LIVE", "realknight.lost_seams",
                  "realknight.REAL_ROOTS", "conftest.LIVE", "realknight.under", "conftest.LIVE", "conftest.LIVE",
                  "conftest.LIVE", "an attribute of conftest", "conftest.LIVE_SWITCHES", ("held", "realknight"), ("held", "conftest"),
                  "realknight.REAL_ROOTS"]


def module_want(text: str) -> list[str]:
    return [f"{line}: {module_held(t[1]) if isinstance(t, tuple) else module_write(t)}"
            for line, t in zip(refused(text), MODULE_TARGETS, strict=True)]


def test_a_write_to_a_global_of_the_tripwire_or_conftest_outside_its_own_tests_is_an_error(tmp_path):
    errors = isolation(tmp_path, {"tests/test_writes.py": MODULE_WRITES, "tests/live/test_x.py": MODULE_WRITES,
                                  "tests/conftest.py": MODULE_WRITES, "tests/realknight.py": MODULE_WRITES,
                                  "tests/test_report.py": MODULE_WRITES, "tests/fixtures/armed.py": MODULE_WRITES,
                                  "src/knight/stray.py": MODULE_WRITES})
    want = module_want(MODULE_WRITES)
    assert errors == ([f"tests/conftest.py:{w}" for w in want] + [f"tests/live/test_x.py:{w}" for w in want]
                      + [f"tests/test_writes.py:{w}" for w in want])


def test_only_a_monkeypatch_of_an_allowed_global_passes_and_an_unused_entry_is_an_error(tmp_path):
    # tests/test_audit.py sets conftest.LIVE through its monkeypatch to test live_test, and teardown sets it back; a
    # plain store or setattr of the same name stays refused, since nothing sets it back.
    errors = isolation(tmp_path, {"tests/test_audit.py": MODULE_WRITES},
                       writers={("tests/test_audit.py", "conftest.LIVE"): "planted",
                                ("tests/test_audit.py", "conftest.GONE"): "planted"})
    allowed = ('    monkeypatch.setattr("conftest.LIVE", True)  # refused', '    monkeypatch.setattr(cf, "LIVE", False)  # refused')
    kept = [w for w, line in zip(module_want(MODULE_WRITES), refused(MODULE_WRITES), strict=True)
            if MODULE_WRITES.splitlines()[line - 1] not in allowed]
    assert len(kept) == len(refused(MODULE_WRITES)) - 2
    assert errors == [f"tests/test_audit.py:{w}" for w in kept] + [
        "scripts/check_repo.py MODULE_WRITERS: tests/test_audit.py conftest.GONE is set by no monkeypatch there;"
        " remove its entry"]


def test_the_repository_starts_every_python_child_shimmed_and_keeps_the_tripwire_and_seams_whole():
    mod = load()
    errors: list[str] = []
    mod.check_test_isolation(errors)
    assert errors == []
    run = (REPO / "scripts" / "check_repo.py").read_text(encoding="utf-8")
    assert "    check_test_isolation(errors)\n" in run


def test_the_halt_child_before_its_fix_is_refused(tmp_path):
    # Commit 1's failing-first proof: tests/live/test_halt_live.py as main had it, before its child took child_env.
    before = ('import os, subprocess, sys\n'
              'def test_halt(shell, home, eng):\n'
              '    env = {**shell, "KNIGHT_HOME": str(home), "PYTHONPATH": str(ROOT / "src"), **({"LIMA_HOME":'
              ' os.environ["LIMA_HOME"]} if os.environ.get("LIMA_HOME") else {})}\n'
              '    halted = subprocess.run([sys.executable, "-m", "knight.cli", "halt", eng, "--reason", "live"],'
              ' capture_output=True, text=True, timeout=120, check=False, env=env)  # refused\n')
    assert isolation(tmp_path, {"tests/live/test_halt_live.py": before}) == [
        f"tests/live/test_halt_live.py:{refused(before)[0]}: {CHILD_ENV}"]
