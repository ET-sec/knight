"""scripts/check_repo.py refuses a docker command built anywhere under src/knight but daemons.py (06-build-review).

A command built elsewhere would leave out `--host`, and reach whatever
daemon the shell names. The static check catches the two ways that happens
in source: a lookup of the docker binary, and a list or tuple literal that
starts with "docker". A command rebuilt from another command's first word
(`[cmd[0], "kill", name]`) is caught by tests/test_daemons.py instead,
which watches every command a call sends.
"""

import importlib.util
from pathlib import Path

import gitrepo
import pytest

REPO = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def check(tmp_path, monkeypatch):
    mod = load()
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    gitrepo.init(tmp_path)
    (tmp_path / "src" / "knight").mkdir(parents=True)

    def run(files: dict[str, str]) -> list[str]:
        for name, text in files.items():
            (tmp_path / "src" / "knight" / name).write_text(text)
            gitrepo.stage(tmp_path, f"src/knight/{name}")
        errors: list[str] = []
        mod.check_docker_calls(errors)
        return errors

    return run


# Each test below failed before its fix: the check did not exist, and the tree held ten such sites.


def test_docker_run_outside_the_daemon_module_is_an_error(check):
    # Each of these reached the shell's daemon; the same lines in daemons.py are where commands are meant to be built.
    body = 'import shutil, subprocess\n\nsubprocess.run(["docker", "ps"])\npath = shutil.which("docker")\ncmd = ("docker", "kill", "x")\n'
    errors = check({"stray.py": body, "daemons.py": body, "fine.py": 'subprocess.run(["opa", "test"])\nname = "docker"\n'})
    why = "runs docker outside src/knight/daemons.py; build the command with a Daemon so the daemon is named (docs/research/06-build-review.md)"
    assert errors == [f"src/knight/stray.py:3: {why}", f"src/knight/stray.py:4: {why}", f"src/knight/stray.py:5: {why}"]


def test_the_repository_runs_docker_only_through_the_daemon_module():
    # The check above proves the rule catches a stray command; this runs it on the tree itself, so a docker command
    # added outside daemons.py fails the suite and not only check_repo in the hook.
    mod = load()
    errors: list[str] = []
    mod.check_docker_calls(errors)
    assert errors == []
