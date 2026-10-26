"""The live lab tests never reach into another run on the same Docker host (tests/livelab.py)."""

import ast
import shutil
import subprocess
import sys
import types
from pathlib import Path

import pytest

import conftest
import livelab
from knight import daemons

TESTS = Path(__file__).resolve().parent
# Engagement ids a live test must never name: halting one kills that engagement's containers on the whole host.
SHARED = ("lab-001", "lab-inject")
# The functions in tests/ that may start docker without livelab.docker, each with why. Every other docker command a
# test starts goes through livelab.docker, so it reaches the lanes daemon Knight uses (ledger row GA-247).
OWN_DAEMON = {
    "live/test_halt_live.py::test_halt_from_a_docker_desktop_shell_kills_a_running_knight_re_container":
        "reads the shell's own context on purpose: its precondition is that a bare docker reaches Docker Desktop",
    "live/test_isolation_live.py::docker": "knight-re's socket, named with --host",
    "test_runsc.py::docker": "the runsc daemon KNIGHT_RUNSC_DOCKER_HOST names, with --host",
    "test_confine.py::test_a_pull_through_docker_env_sends_no_registry_credentials": "a stand-in daemon on a socket the test made, with --host",
}
# The ways a test file can start a process.
STARTERS = {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput", "create_subprocess_exec",
            "create_subprocess_shell", "system", "popen"}


def _live_functions():
    """Every test function that runs only with KNIGHT_LAB_TESTS=1, by its marker or its module's."""
    for path in sorted(TESTS.rglob("test_*.py")):
        tree = ast.parse(path.read_text())
        module_live = any(isinstance(n, ast.Assign) and any(getattr(t, "id", "") == "pytestmark" for t in n.targets) and "KNIGHT_LAB_TESTS" in ast.unparse(n.value) for n in tree.body)
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
                marked = any(ast.unparse(d) == "live" for d in node.decorator_list)
                if marked or module_live:
                    yield path, node, tree


def test_no_live_test_names_a_shared_engagement():
    found = []
    for path, node, tree in _live_functions():
        # The test and the module level fixtures it may use.
        fixtures = [n for n in tree.body if isinstance(n, ast.FunctionDef) and any("fixture" in ast.unparse(d) for d in n.decorator_list)]
        text = ast.unparse(node) + "".join(ast.unparse(f) for f in fixtures if f.name in {a.arg for a in node.args.args})
        for shared in SHARED:
            if f"'{shared}'" in text or f'"{shared}"' in text:
                found.append(f"{path.relative_to(TESTS)}::{node.name} names {shared}")
    assert found == []
    assert len(list(_live_functions())) >= 12


def test_every_live_test_gets_an_engagement_of_its_own():
    ids = {livelab.engagement("x") for _ in range(50)}
    assert len(ids) == 50 and all(i.startswith("x-") and i not in SHARED for i in ids)


# Each test below failed before its fix: the helpers ran a bare `docker`, which reaches the shell's current context.


def test_live_helpers_build_docker_commands_from_knights_own_daemon(monkeypatch):
    # A helper that polled another daemon than the one Knight's own halt reached would see no containers and pass.
    lanes = daemons.Daemon("lanes-test", "unix:///knight-test/lanes.sock")
    monkeypatch.setattr(daemons, "lanes", lambda path=None: lanes)
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setenv("DOCKER_HOST", "unix:///knight-test/shell.sock")
    sent = []

    def daemon(cmd, **kwargs):
        sent.append((cmd, kwargs.get("env")))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", daemon)
    livelab.tool_running("x-1")
    livelab.attached()
    assert len(sent) == 2 and all(cmd[:3] == ["/usr/bin/docker", "--host", lanes.host] for cmd, _ in sent)
    assert all(env is not None and "DOCKER_HOST" not in env for _, env in sent)


def _docker_starts(path: Path) -> list[str]:
    """`function:line` for each process a test file starts whose command mentions docker, by its own text or by an
    assignment to a name it uses, in the same function or at module level. A module or starter imported under
    another name is followed, and the command is read from the first argument or from args=."""
    tree = ast.parse(path.read_text())
    modules = {"subprocess", "os", "asyncio"}
    modules |= {a.asname for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names if a.name in modules and a.asname}
    # Each local name a starter was imported under, mapped to the starter's own name.
    imported = {a.asname or a.name: a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module in ("subprocess", "os", "asyncio")
                for a in n.names}

    def assigned(scope: ast.AST, names: set[str]) -> str:
        return " ".join(ast.unparse(n.value) for n in ast.walk(scope) if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None
                        and any(isinstance(t, ast.Name) and t.id in names for t in (n.targets if isinstance(n, ast.Assign) else [n.target])))

    found = []
    scopes = [(n.name, n) for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    for name, scope in [("<module>", tree), *scopes]:
        inner = {id(c) for _, f in scopes if f is not scope for c in ast.walk(f)} if scope is tree else set()
        for call in ast.walk(scope):
            if not isinstance(call, ast.Call) or id(call) in inner:
                continue
            command = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "args"), None)
            if command is None:
                continue
            func = call.func
            starts = (isinstance(func, ast.Attribute) and func.attr in STARTERS and ast.unparse(func.value) in modules) or (
                isinstance(func, ast.Name) and imported.get(func.id) in STARTERS)
            if not starts:
                continue
            names = {n.id for n in ast.walk(command) if isinstance(n, ast.Name)}
            text = ast.unparse(command) + " " + assigned(scope, names) + " " + " ".join(
                ast.unparse(n.value) for n in tree.body if isinstance(n, ast.Assign) and any(getattr(t, "id", None) in names for t in n.targets))
            if "docker" in text.lower():
                found.append(f"{name}:{call.lineno}")
    return found


def test_no_test_starts_docker_except_through_livelab():
    # Failed before its fix: only literal ["docker", ...] lists in four named files were looked at, so a helper that
    # built [shutil.which("docker"), ...], split "docker ps" or wrote [DOCKER, ...] reached the shell's context unseen.
    found = []
    for path in sorted(TESTS.rglob("*.py")):
        rel = path.relative_to(TESTS).as_posix()
        if rel.startswith("fixtures/"):
            continue
        found += [f"{rel}::{site}" for site in _docker_starts(path) if f"{rel}::{site.split(':')[0]}" not in OWN_DAEMON]
    assert found == []
    # Every allowed function still exists and still starts docker, so the list holds no stale entry.
    for key in OWN_DAEMON:
        rel, func = key.split("::")
        assert any(site.split(":")[0] == func for site in _docker_starts(TESTS / rel)), key


@pytest.mark.parametrize("source", [
    'import shutil, subprocess\n\ndef probe():\n    subprocess.run([shutil.which("docker"), "ps"], timeout=5)\n',
    'import shlex, subprocess\n\ndef probe():\n    cmd = "docker ps"\n    subprocess.run(shlex.split(cmd), timeout=5)\n',
    'import subprocess\n\nDOCKER = "/usr/bin/docker"\n\ndef probe():\n    subprocess.run([DOCKER, "ps"], timeout=5)\n',
    'from subprocess import Popen\n\ndef probe():\n    argv = ["docker", "ps"]\n    Popen(argv)\n',
    # Failed before its fix: an aliased module or name, or a command passed as args=, was not read.
    'import subprocess as sp\n\ndef probe():\n    sp.run(["docker", "ps"], timeout=5)\n',
    'from subprocess import run as go\n\ndef probe():\n    go(["docker", "ps"], timeout=5)\n',
    'import subprocess\n\ndef probe():\n    subprocess.run(args=["docker", "ps"], timeout=5)\n',
], ids=["which", "shlex", "constant", "imported-popen", "aliased-module", "aliased-name", "args-keyword"])
def test_the_docker_scan_finds_a_command_built_without_a_literal_list(tmp_path, source):
    (tmp_path / "test_x.py").write_text(source)
    assert [site.split(":")[0] for site in _docker_starts(tmp_path / "test_x.py")] == ["probe"]


# Each test below pins behavior this slice must keep.


def test_a_docker_ps_that_fails_fails_every_helper_that_reads_it(monkeypatch):
    # A helper that read a failed ps as "nothing runs" would let a halt that stopped nothing pass.
    monkeypatch.setattr(daemons, "lanes", lambda path=None: daemons.Daemon("lanes-test", "unix:///knight-test/lanes.sock"))
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "", "Cannot connect to the Docker daemon"))
    for helper in (lambda: livelab.ps("-q"), lambda: livelab.tool_running("x-1"), livelab.attached):
        with pytest.raises(AssertionError, match="^docker ps .*failed: Cannot connect to the Docker daemon$"):
            helper()


def test_the_lab_lock_is_exclusive_across_processes(tmp_path):
    lock = tmp_path / "lab.lock"
    probe = [sys.executable, "-c", f"import fcntl,sys; f=open({str(lock)!r},'a+'); fcntl.flock(f, fcntl.LOCK_EX|fcntl.LOCK_NB)"]
    with livelab.hold(lock):
        assert subprocess.run(probe, capture_output=True, check=False).returncode != 0
    assert subprocess.run(probe, capture_output=True, check=False).returncode == 0


def test_the_lock_is_one_fixed_path_per_user_whatever_tmpdir_says():
    # TMPDIR differs between shells and tools on one machine; two sessions must still find the same lock.
    import os

    assert livelab.LOCK == Path(f"/tmp/knight-lab-tests-{os.getuid()}.lock")


def test_the_lab_down_test_runs_last():
    items = [types.SimpleNamespace(name=n) for n in ("test_a", livelab.LAB_DOWN_TEST, "test_b")]
    conftest.pytest_collection_modifyitems(None, items)
    assert [i.name for i in items] == ["test_a", "test_b", livelab.LAB_DOWN_TEST]
    assert any(n.name == livelab.LAB_DOWN_TEST for _, n, _ in _live_functions())


def test_the_lab_down_test_skips_while_another_runs_tools_are_attached():
    source = (TESTS / "test_lab.py").read_text()
    body = source[source.index(f"def {livelab.LAB_DOWN_TEST}") :]
    assert "livelab.attached()" in body.split("lab.down()")[0] and "pytest.skip" in body.split("lab.down()")[0]
