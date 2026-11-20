"""scripts/check_repo.py refuses a docker command built anywhere under src/knight but daemons.py (06-build-review).

A command built elsewhere would leave out `--host`, and reach whatever
daemon the shell names. The static check catches the two ways that happens
in source: a lookup of the docker binary, and a list or tuple literal that
starts with "docker". A command rebuilt from another command's first word
(`[cmd[0], "kill", name]`) is caught by tests/test_daemons.py instead,
which watches every command a call sends.

The same module holds the runsc rule (decision 0020, as amended): no
`container_argv` call under src/knight passes a runtime with a network
that may not be `NONE`, since a gVisor tool behind a guard would be an
unguarded tool.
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


def planted(tmp_path, monkeypatch, rule: str):
    """Run check_repo's `rule` on src/knight files written and staged in a scratch repository."""
    mod = load()
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    gitrepo.init(tmp_path)
    (tmp_path / "src" / "knight").mkdir(parents=True)

    def run(files: dict[str, str]) -> list[str]:
        for name, text in files.items():
            (tmp_path / "src" / "knight" / name).write_text(text)
            gitrepo.stage(tmp_path, f"src/knight/{name}")
        errors: list[str] = []
        getattr(mod, rule)(errors)
        return errors

    return run


@pytest.fixture
def check(tmp_path, monkeypatch):
    return planted(tmp_path, monkeypatch, "check_docker_calls")


@pytest.fixture
def runsc_check(tmp_path, monkeypatch):
    return planted(tmp_path, monkeypatch, "check_runsc_network")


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


# Each test below failed before its fix: check_runsc_network did not exist, and the one runsc call site computed its
# runtime from the class alone, beside a network that names the guard when the spec is guarded.

RUNSC_WHY = ("passes a runtime to container_argv with a network that may not be NONE: a gVisor tool behind a guard would be"
             " an unguarded tool, so a runtime call passes NONE as its network or computes its runtime under a `not guarded`"
             " test, with None otherwise (decision 0020, as amended)")


def test_a_runsc_runtime_on_a_guarded_container_argv_call_fails(runsc_check):
    # Lines 3 to 8 each could run runsc behind a guard: a literal runtime on a guard's network, a runtime from a name, a
    # class test with no guard test, a network by keyword, a `not guarded` test that still names runsc otherwise, and
    # one under `or`. Line 9 hides its keywords, so it cannot be read and fails too. Lines 10 to 15 pass: the name `NONE`
    # by itself or through its module, the runtime under a `not guarded` test alone or joined by `and`, no runtime, and
    # None.
    body = (
        "from knight import container\n"
        "from knight.container import NONE, container_argv\n"
        'container_argv(prof, argv, f"container:{guard}", name, run_id, eng, runtime="runsc")\n'
        "container.container_argv(prof, argv, network, name, run_id, eng, runtime=rt)\n"
        'container_argv(prof, argv, "bridge", name, run_id, eng, runtime="runsc" if gvisor else None)\n'
        'container_argv(prof, argv, network="host", name=name, run_id=run_id, engagement=eng, runtime="runsc")\n'
        'container_argv(prof, argv, net, name, run_id, eng, runtime="runsc" if not guarded else "runsc")\n'
        'container_argv(prof, argv, net, name, run_id, eng, runtime="runsc" if not guarded or gvisor else None)\n'
        "container_argv(prof, argv, net, name, run_id, eng, **extra)\n"
        'container_argv(prof, argv, NONE, name, run_id, eng, runtime="runsc")\n'
        'container.container_argv(prof, argv, container.NONE, name, run_id, eng, runtime="runsc")\n'
        'container_argv(prof, argv, net, name, run_id, eng, runtime="runsc" if not guarded else None)\n'
        'container_argv(prof, argv, net, name, run_id, eng, runtime="runsc" if not guarded and gvisor else None)\n'
        "container_argv(prof, argv, net, name, run_id, eng)\n"
        "container_argv(prof, argv, net, name, run_id, eng, runtime=None)\n"
    )
    errors = runsc_check({"stray.py": body})
    assert errors == [f"src/knight/stray.py:{line}: {RUNSC_WHY}" for line in range(3, 10)]


def test_the_real_tree_passes_the_runsc_rule():
    # The planted cases prove the rule; this runs it on the tree, so a runsc call behind a guard added to src/knight
    # fails the suite and not only check_repo in the hook. The tree holds at least the one call site the rule reads.
    mod = load()
    errors: list[str] = []
    mod.check_runsc_network(errors)
    assert errors == []
    source = (REPO / "src" / "knight" / "container.py").read_text(encoding="utf-8")
    assert 'runtime="runsc" if not guarded and isolation.isolation == "gvisor" else None' in source
