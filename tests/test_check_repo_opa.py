"""scripts/check_repo.py keeps every OPA run behind src/knight/opa.py, and every workflow on the version it pins.

Knight runs only the OPA it installed and checked by hash. A lookup of the
`opa` binary or an argv list that starts with "opa" anywhere else under
src/knight would run whatever OPA the shell finds, so `check_opa_calls`
refuses both outside opa.py. `check_opa_versions` holds the `version` of
every setup-opa step in a workflow to `opa.VERSION`, read from the source
with the AST reader scripts/facts.py uses, since the repo-checks job cannot
import opa.py.
"""

import importlib.util
from pathlib import Path

import gitrepo
import pytest

REPO = Path(__file__).resolve().parents[1]
SETUP_OPA = "open-policy-agent/setup-opa@b2b258e089860efaadaaf71bf6e3aecb4a3eeff1"


def load():
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def tree(tmp_path, monkeypatch):
    mod = load()
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    gitrepo.init(tmp_path)

    def write(files: dict[str, str]):
        for name, text in files.items():
            (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / name).write_text(text)
            gitrepo.stage(tmp_path, name)
        return mod

    return write


def workflow(*versions):
    steps = "".join(f"      - uses: {SETUP_OPA} # v2.4.0\n        with:\n          version: {v}\n" for v in versions)
    return f"name: w\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n{steps}"


# Each test below failed before its fix: neither rule existed.


def test_opa_named_outside_the_opa_module_is_an_error(tree):
    body = 'import shutil, subprocess\n\nsubprocess.run(["opa", "eval"])\npath = shutil.which("opa")\ncmd = ("opa", "test")\nname = "opa"\n'
    mod = tree({"src/knight/stray.py": body, "src/knight/opa.py": body, "src/knight/fine.py": 'run(opa.argv("eval"))\nlabel = ["opa version"]\n'})
    errors: list[str] = []
    mod.check_opa_calls(errors)
    why = "runs the opa binary outside src/knight/opa.py; build the command with opa.argv so only the installed, checked OPA runs"
    assert errors == [f"src/knight/stray.py:3: {why}", f"src/knight/stray.py:4: {why}", f"src/knight/stray.py:5: {why}"]


def test_a_workflow_opa_version_that_differs_from_opa_py_is_an_error(tree):
    mod = tree({
        "src/knight/opa.py": 'VERSION = "1.21.2"\n',
        ".github/workflows/a.yml": workflow("1.21.2", "1.20.0"),
        ".github/workflows/b.yml": workflow("1.21.2"),
        ".github/workflows/c.yml": f"name: c\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: {SETUP_OPA}\n",
    })
    errors: list[str] = []
    mod.check_opa_versions(errors)
    assert errors == [
        ".github/workflows/a.yml: job a installs OPA 1.20.0 with setup-opa, and src/knight/opa.py VERSION is 1.21.2",
        ".github/workflows/c.yml: job a installs OPA with setup-opa and no version, and src/knight/opa.py VERSION is 1.21.2",
    ]


def test_the_repository_runs_opa_only_through_the_opa_module_and_pins_one_version():
    mod = load()
    errors: list[str] = []
    mod.check_opa_calls(errors)
    mod.check_opa_versions(errors)
    assert errors == []
