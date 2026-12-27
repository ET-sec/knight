"""scripts/check_repo.py keeps METRICS.md what scripts/make_metrics.py writes from the golden run.

`check_metrics` reads only the files git tracks: METRICS.md, the golden tests/fixtures/demo/golden-metrics.json and the
answer key it names must each be tracked, the golden must be one the script can write, and the committed file must equal
the script's output, so a golden re-recorded without METRICS.md, or a METRICS.md edited by hand, fails the repo-checks
job, the one CI run of these checks on a pull request. Each error names the command that rewrites the file.
"""

import ast
import importlib.util
import json
import shutil
from pathlib import Path

import gitrepo

REPO = Path(__file__).resolve().parents[1]


def load():  # noqa: ANN201 - a module
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def tree(tmp_path: Path, mod, stage=True, metrics=None, change=None):  # noqa: ANN001, ANN201 - the module, what to write
    """A tracked tree holding the golden, the answer key and METRICS.md, as the repository holds them unless changed."""
    mm = mod.make_metrics
    gitrepo.init(tmp_path)
    doc = json.loads(REPO.joinpath(*mm.GOLDEN).read_bytes())
    if change is not None:
        change(doc)
    golden = tmp_path.joinpath(*mm.GOLDEN)
    golden.parent.mkdir(parents=True)
    golden.write_text(json.dumps(doc, sort_keys=True, indent=2) + "\n")
    key = tmp_path.joinpath(*mm.ANSWER_KEY)
    key.parent.mkdir(parents=True)
    shutil.copyfile(REPO.joinpath(*mm.ANSWER_KEY), key)
    (tmp_path / mm.OUTPUT).parent.mkdir()
    (tmp_path / mm.OUTPUT).write_bytes(metrics if metrics is not None else (REPO / mm.OUTPUT).read_bytes())
    names = ["/".join(mm.GOLDEN), "/".join(mm.ANSWER_KEY), mm.OUTPUT]
    staged = [n for n in names if stage is True or n not in stage]
    if staged:
        gitrepo.stage(tmp_path, *staged)
    mod.ROOT = tmp_path
    return mm


def errors_of(mod) -> list[str]:  # noqa: ANN001 - the module
    errors: list[str] = []
    mod.check_metrics(errors)
    return errors


# Each test below failed before its fix: scripts/check_repo.py had no check_metrics.


def test_a_metrics_md_that_differs_from_the_script_output_by_one_number_is_an_error(tmp_path):
    mod = load()
    edited = (REPO / "docs/METRICS.md").read_text(encoding="utf-8").replace("| Verified | 10 |", "| Verified | 11 |")
    tree(tmp_path, mod, metrics=edited.encode("utf-8"))
    assert errors_of(mod) == ["docs/METRICS.md: differs from what python scripts/make_metrics.py writes from"
                              " tests/fixtures/demo/golden-metrics.json; run python scripts/make_metrics.py"]


def test_a_matching_metrics_md_gives_no_error(tmp_path):
    mod = load()
    tree(tmp_path, mod)
    assert errors_of(mod) == []


def test_a_metrics_md_that_git_does_not_track_is_an_error(tmp_path):
    mod = load()
    tree(tmp_path, mod, stage={"docs/METRICS.md"})
    (error,) = errors_of(mod)
    assert error.startswith("docs/METRICS.md: git does not track it") and "run python scripts/make_metrics.py" in error


def test_a_golden_that_git_does_not_track_is_an_error(tmp_path):
    mod = load()
    tree(tmp_path, mod, stage={"tests/fixtures/demo/golden-metrics.json"})
    (error,) = errors_of(mod)
    assert error.startswith("tests/fixtures/demo/golden-metrics.json: git does not track it") and "run python scripts/make_demo.py" in error


def test_a_golden_naming_another_answer_key_hash_is_an_error(tmp_path):
    mod = load()

    def other(d: dict) -> None:
        d["answer_key"]["sha256"] = "0" * 64

    tree(tmp_path, mod, change=other)
    (error,) = errors_of(mod)
    assert "names an answer key other than lab/answer-key.yaml" in error


def test_an_unreadable_golden_is_an_error_in_fixed_words_and_the_check_does_not_raise(tmp_path):
    mod = load()
    mm = tree(tmp_path, mod)
    tmp_path.joinpath(*mm.GOLDEN).write_text("{ CANARY not json")
    (error,) = errors_of(mod)
    assert "cannot be read (JSONDecodeError)" in error and "CANARY" not in error


def test_each_error_names_the_command_that_rewrites_the_file(tmp_path):
    mod = load()
    tree(tmp_path / "a", mod, stage={"docs/METRICS.md", "tests/fixtures/demo/golden-metrics.json", "lab/answer-key.yaml"})
    found = errors_of(mod)
    assert len(found) == 3
    assert all("run python scripts/make_metrics.py" in e or "run python scripts/make_demo.py" in e for e in found), found
    tree(tmp_path / "b", mod, metrics=b"stale\n")
    assert all("run python scripts/make_metrics.py" in e for e in errors_of(mod))


def test_run_calls_check_metrics():
    source = (REPO / "scripts" / "check_repo.py").read_text(encoding="utf-8")
    (run,) = [node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef) and node.name == "run"]
    called = {node.func.id for node in ast.walk(run) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert "check_metrics" in called


def test_the_real_repository_passes_the_check():
    mod = load()
    assert errors_of(mod) == []
