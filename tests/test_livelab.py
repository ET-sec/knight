"""The live lab tests never reach into another run on the same Docker host (tests/livelab.py)."""

import ast
import shutil
import subprocess
import sys
import types
from pathlib import Path

import conftest
import livelab
from knight import daemons

TESTS = Path(__file__).resolve().parent
# Engagement ids a live test must never name: halting one kills that engagement's containers on the whole host.
SHARED = ("lab-001", "lab-inject")
# The files whose helpers poll and probe the lab with docker commands of their own (ledger row GA-247).
HELPER_FILES = ("livelab.py", "test_audit.py", "test_m1_exit.py", "test_guard.py")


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
    # Every other helper and probe in these files goes through livelab, so none builds a docker command of its own.
    built = [f"{name}:{node.lineno}" for name in HELPER_FILES for node in ast.walk(ast.parse((TESTS / name).read_text()))
             if isinstance(node, (ast.List, ast.Tuple)) and node.elts and isinstance(node.elts[0], ast.Constant) and node.elts[0].value == "docker"]
    assert built == []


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
