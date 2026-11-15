"""scripts/check_repo.py checks on config/models.toml, the recommended local model list (decision 0017, point 5)."""

import importlib.util
import shutil
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
DIGEST = "a" * 64
REV = "b" * 40


@pytest.fixture
def check(tmp_path, monkeypatch):
    (tmp_path / "config").mkdir()
    shutil.copy(REPO / "config" / "models.toml", tmp_path / "config" / "models.toml")
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "ROOT", tmp_path)

    def run(text=None):
        if text is not None:
            (tmp_path / "config" / "models.toml").write_text(text)
        errors = []
        mod.check_models(errors)
        return errors

    return run


def tiers(**fills):
    """A models.toml with the four tiers, each empty unless given its own body."""
    out = ["format = 1"]
    for name in ("cpu_laptop", "apple_silicon", "single_gpu", "multi_gpu"):
        out.append(f"[tier.{name}]")
        out.append(fills.get(name, 'description = "a machine"\nstatus = "to be filled by the benchmark"'))
    return "\n".join(out) + "\n"


OLLAMA = f'''description = "a laptop"
status = "to be filled by the benchmark"
[[tier.cpu_laptop.models]]
name = "Small Model"
license = "Apache-2.0"
gated = false
parameters = "8B"
download_gb = 5.2
runners = ["ollama"]
benchmark = "not yet benchmarked"
[tier.cpu_laptop.models.source]
ollama = "small-model:8b@sha256:{DIGEST}"
'''


def hf(files=None, gated="true", rev=REV, repo="org/model", runners='["vllm", "sglang"]'):
    files = files or {"model.safetensors": DIGEST}
    listed = ", ".join(f'"{k}" = "{v}"' for k, v in files.items())
    return f'''description = "a server"
status = "to be filled by the benchmark"
[[tier.single_gpu.models]]
name = "Big Model"
license = "Llama Community License"
gated = {gated}
parameters = "70B"
download_gb = 40
runners = {runners}
benchmark = "not yet benchmarked"
[tier.single_gpu.models.source]
huggingface = "{repo}"
revision = "{rev}"
files = {{ {listed} }}
'''


def test_the_shipped_list_passes(check):
    assert check() == []


def test_pinned_ollama_and_hugging_face_entries_pass(check):
    assert check(tiers(cpu_laptop=OLLAMA, single_gpu=hf())) == []
    assert check(tiers(single_gpu=hf(files={"Q4_K_M/model-00001-of-00002.gguf": DIGEST, "Q4_K_M/model-00002-of-00002.gguf": DIGEST}, gated="false", runners='["ollama", "lm_studio"]'))) == []
    side = {"model-00001-of-00002.safetensors": DIGEST, "model-00002-of-00002.safetensors": DIGEST, "model.safetensors.index.json": DIGEST, "Config.JSON": DIGEST, "tokenizer.model": DIGEST, "spiece.spm.model": DIGEST}
    assert check(tiers(single_gpu=hf(files=side))) == []
    for repo in ("o/mm", "org/m_", "Org_/m", "Qwen/Qwen3-8B"):
        assert check(tiers(single_gpu=hf(repo=repo))) == [], repo


@pytest.mark.parametrize(
    "text, expected",
    [
        ("format = 1\n[tier.cpu_laptop\n", "config/models.toml: cannot be read"),
        ("format = 2\n[tier.cpu_laptop]\n", "must hold exactly format = 1 and the [tier] tables"),
        ("format = true\n[tier.cpu_laptop]\n", "must hold exactly format = 1 and the [tier] tables"),
        ("format = 1.0\n[tier.cpu_laptop]\n", "must hold exactly format = 1 and the [tier] tables"),
        ("format = 1\nextra = 1\n[tier.cpu_laptop]\n", "must hold exactly format = 1 and the [tier] tables"),
        ("format = 1\n[tier.cpu_laptop]\ndescription = \"x\"\n", "tiers must be exactly cpu_laptop, apple_silicon, single_gpu, multi_gpu"),
        ("format = 1\ntier = 3\n", "tiers must be exactly"),
    ],
)
def test_the_file_shape_is_checked(check, text, expected):
    assert expected in check(text)[0]


@pytest.mark.parametrize(
    "body, expected",
    [
        ('description = "x"\nstatus = "to be filled by the benchmark"\ncolour = "red"', "may hold only description, status and models"),
        ('status = "to be filled by the benchmark"', "[tier.cpu_laptop] needs a description"),
        ('description = "x"', 'has no benchmarked model, so its status must say "to be filled by the benchmark"'),
        ('description = "x"\nstatus = 3', "status must be text"),
        ('description = "x"\nmodels = 3', "models must be a list of tables"),
    ],
)
def test_each_tier_is_checked(check, body, expected):
    assert expected in check(tiers(cpu_laptop=body))[0]


def test_a_tier_that_is_not_a_table_is_refused(check):
    text = tiers().replace('[tier.cpu_laptop]\ndescription = "a machine"\nstatus = "to be filled by the benchmark"\n', "")
    text = text.replace("format = 1\n", "format = 1\ntier.cpu_laptop = 7\n")
    assert "may hold only description, status and models" in check(text)[0]


def test_a_model_listed_twice_is_refused(check):
    twice = OLLAMA + OLLAMA[OLLAMA.index("[[tier"):]
    assert check(tiers(cpu_laptop=twice)) == ["config/models.toml: [tier.cpu_laptop] lists Small Model twice"]


@pytest.mark.parametrize(
    "change, expected",
    [
        (("gated = false\n", ""), "fields: missing gated"),
        (("gated = false\n", "gated = false\ncolour = 1\n"), "fields: unknown colour"),
        (('parameters = "8B"', 'parameters = "lots"'), "parameters must give a size"),
        (("download_gb = 5.2", "download_gb = nan"), "download_gb must be a positive number"),
        (("download_gb = 5.2", "download_gb = inf"), "download_gb must be a positive number"),
        (("download_gb = 5.2", "download_gb = " + "9" * 400), "download_gb must be a positive number of at most 10000"),
        (('runners = ["ollama"]', 'runners = [["ollama"]]'), "runners must list some of"),
        (('runners = ["ollama"]', 'runners = ["ollama", "ollama"]'), "each once"),
        (('runners = ["ollama"]', 'runners = ["vllm"]'), "runners vllm cannot all load an Ollama library tag; use ollama"),
        ((f"small-model:8b@sha256:{DIGEST}", f"user/model:8b@sha256:{DIGEST}"), "source ollama must be a library tag pinned by digest"),
        (('license = "Apache-2.0"', 'license = ""'), "license must be text"),
        (("gated = false", 'gated = "no"'), "gated must be true or false"),
        (("download_gb = 5.2", "download_gb = 0"), "download_gb must be a positive number"),
        (("download_gb = 5.2", "download_gb = true"), "download_gb must be a positive number"),
        (('runners = ["ollama"]', 'runners = ["llamafile"]'), "runners must list some of lm_studio, ollama, sglang, vllm"),
        (('runners = ["ollama"]', "runners = []"), "runners must list some of"),
        ((f"@sha256:{DIGEST}", ":latest"), "source ollama must be a library tag pinned by digest"),
        (("gated = false", "gated = true"), "is gated, which only a Hugging Face model can be"),
        ((f'ollama = "small-model:8b@sha256:{DIGEST}"', 'url = "https://example.com"'), "source must be either ollama alone, or huggingface with revision and files"),
        (("[tier.cpu_laptop.models.source]\n", "source = 5\n"), "source must be a table"),
    ],
)
def test_each_model_field_is_checked(check, change, expected):
    old, new = change
    body = OLLAMA.replace(old, new, 1)
    if old.startswith("[tier.cpu_laptop.models.source]"):
        body = body.replace(f'ollama = "small-model:8b@sha256:{DIGEST}"\n', "")
    errors = check(tiers(cpu_laptop=body))
    assert any(expected in e for e in errors), errors


def test_a_model_that_is_not_a_table_is_refused(check):
    body = 'description = "x"\nmodels = ["one"]'
    assert "model 1 must be a table" in " ".join(check(tiers(cpu_laptop=body)))


@pytest.mark.parametrize(
    "kwargs, expected",
    [
        ({"files": {"pytorch_model.bin": DIGEST}}, "lists pytorch_model.bin, a pickle format that can run code when loaded"),
        ({"files": {"model.ckpt": DIGEST}}, "a pickle format"),
        ({"files": {"config.json": DIGEST}}, "must list weights in exactly one format"),
        ({"files": {"a.safetensors": DIGEST, "b.gguf": DIGEST}}, "must list weights in exactly one format"),
        ({"files": {"model.safetensors": DIGEST, "run.py": DIGEST}}, "lists run.py; list safetensors or GGUF weights and the JSON, text or SentencePiece tokenizer files"),
        ({"files": {"model.PT": DIGEST}}, "a pickle format"),
        ({"files": {"../../etc/model.safetensors": DIGEST}}, "must be a relative path of plain names"),
        ({"files": {"/etc/model.gguf": DIGEST}}, "must be a relative path of plain names"),
        ({"files": {"..gguf": DIGEST}}, "must be a relative path of plain names"),
        ({"files": {".gguf": DIGEST}}, "must be a relative path of plain names"),
        ({"files": {"x\\\\y.gguf": DIGEST}}, "must be a relative path of plain names"),
        ({"files": {"model.gguf": DIGEST}}, "runners vllm, sglang cannot all load GGUF weights; use lm_studio, ollama"),
        ({"files": {"model.safetensors": DIGEST, "run.model": DIGEST}}, "lists run.model;"),
        ({"files": {"model.gguf": DIGEST, "config.json": DIGEST}, "runners": '["ollama"]'}, "lists config.json beside GGUF weights"),
        ({"files": {"model.safetensors": DIGEST, "MODEL.safetensors": DIGEST}}, "would land on the same path"),
        ({"files": {"model.safetensors": DIGEST, "a.json": DIGEST, "a.json/b.json": DIGEST}}, "would land on the same path"),
        ({"repo": "org/m.git"}, "source huggingface must name <org>/<repo>"),
        ({"repo": "org/model."}, "source huggingface must name <org>/<repo>"),
        ({"repo": "org/model--x"}, "source huggingface must name <org>/<repo>"),
        ({"files": {"model.safetensors": "abc"}}, "file model.safetensors needs its SHA-256"),
        ({"rev": "main"}, "source revision must be a 40-character commit hash"),
        ({"repo": "just-a-name"}, "source huggingface must name <org>/<repo>"),
    ],
)
def test_hugging_face_sources_are_pinned_and_free_of_pickle(check, kwargs, expected):
    errors = check(tiers(single_gpu=hf(**kwargs)))
    assert any(expected in e for e in errors), errors


def test_a_hugging_face_source_with_no_files_is_refused(check):
    body = hf().replace('files = { "model.safetensors" = "' + DIGEST + '" }', "files = {}")
    assert any("source files must map each file name to its SHA-256" in e for e in check(tiers(single_gpu=body)))


def test_a_tier_with_unmeasured_models_keeps_the_unfilled_status(check):
    unfilled = 'status = "to be filled by the benchmark"\n'
    assert check(tiers(cpu_laptop=OLLAMA.replace(unfilled, ""))) == ['config/models.toml: [tier.cpu_laptop] has no benchmarked model, so its status must say "to be filled by the benchmark"']
    measured = OLLAMA.replace(unfilled, "").replace('benchmark = "not yet benchmarked"', 'benchmark = "promptfoo 2026-11: 48 of 50 assertions"')
    assert check(tiers(cpu_laptop=measured)) == []
    assert check(tiers(cpu_laptop=measured + "")) == []
    still = OLLAMA.replace('benchmark = "not yet benchmarked"', 'benchmark = "promptfoo 2026-11: 48 of 50 assertions"')
    assert check(tiers(cpu_laptop=still)) == ['config/models.toml: [tier.cpu_laptop] has a benchmarked model, so its status can no longer say "to be filled by the benchmark"']
    shouted = OLLAMA.replace(unfilled, "").replace('benchmark = "not yet benchmarked"', 'benchmark = "Not yet benchmarked"')
    assert "has no benchmarked model" in check(tiers(cpu_laptop=shouted))[0]


def test_a_refused_path_is_not_also_blamed_on_the_format(check):
    errors = check(tiers(single_gpu=hf(files={"../x.safetensors": DIGEST})))
    assert len(errors) == 1 and "relative path" in errors[0]


# --- Benchmarks name their suite, and a list keeps older measurements --------


def checker(tmp_path, monkeypatch, current):
    (tmp_path / "config").mkdir(exist_ok=True)
    spec = importlib.util.spec_from_file_location("check_repo_suites", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    monkeypatch.setattr(mod, "current_suite_id", lambda: current)

    def run(text):
        (tmp_path / "config" / "models.toml").write_text(text)
        errors, warnings = [], []
        mod.check_models(errors)
        mod.check_benchmark_suites(warnings)
        return errors, warnings

    return run


def measured(benchmark: str) -> str:
    unfilled = 'status = "to be filled by the benchmark"\n'
    return tiers(cpu_laptop=OLLAMA.replace(unfilled, 'status = "measured"\n').replace('benchmark = "not yet benchmarked"', f"benchmark = {benchmark}"))


LINE = '"advisor eval suite {}, promptfoo 0.124.1, 2026-10-15: 6 of 7 cases passed"'


def test_a_benchmark_on_another_suite_is_a_warning_never_an_error(tmp_path, monkeypatch):
    run = checker(tmp_path, monkeypatch, "bbbbbbbbbbbb")
    errors, warnings = run(measured(LINE.format("aaaaaaaaaaaa")))
    assert errors == []
    assert warnings == ["config/models.toml: [tier.cpu_laptop] Small Model was benchmarked on advisor eval suite aaaaaaaaaaaa, and the suite is now bbbbbbbbbbbb; measure it again and add the new line (evals/advisor/README.md)"]
    assert run(measured(LINE.format("bbbbbbbbbbbb"))) == ([], [])


def test_a_list_keeps_older_measurements_and_the_newest_one_counts(tmp_path, monkeypatch):
    run = checker(tmp_path, monkeypatch, "bbbbbbbbbbbb")
    both = "[" + LINE.format("aaaaaaaaaaaa") + ", " + LINE.format("bbbbbbbbbbbb") + "]"
    assert run(measured(both)) == ([], [])
    reversed_ = "[" + LINE.format("bbbbbbbbbbbb") + ", " + LINE.format("aaaaaaaaaaaa") + "]"
    assert run(measured(reversed_))[1]
    wrong = "config/models.toml: [tier.cpu_laptop] model 1 benchmark must be text, or a list of measurements as text, oldest first"
    assert wrong in run(measured("[]"))[0] and run(measured('["x", 3]'))[0] == [wrong]


def test_a_suite_that_cannot_be_computed_is_a_warning(tmp_path, monkeypatch):
    run = checker(tmp_path, monkeypatch, None)
    assert run(measured(LINE.format("aaaaaaaaaaaa")))[1] == ["config/models.toml: the advisor eval suite id cannot be computed here, so benchmark suites were not compared"]


def test_the_shipped_file_names_the_suite_it_was_measured_on():
    import tomllib

    doc = tomllib.loads((REPO / "config" / "models.toml").read_text())
    (gemma,) = doc["tier"]["cpu_laptop"]["models"]
    lines = gemma["benchmark"] if isinstance(gemma["benchmark"], list) else [gemma["benchmark"]]
    # The first measurement stays as it was taken, on the suite before rule set web-1 changed the prompt.
    assert lines[0].startswith("advisor eval suite a1c0d5fd742d, promptfoo 0.124.1, 2026-10-15: 6 of 7 cases passed")


# --- the suite id the warning compares is the advisor evaluation's own ------------------------


def test_current_suite_id_is_the_advisor_evaluations_own_suite_id(tmp_path, monkeypatch):
    # check_benchmark_suites compares each benchmark's suite with current_suite_id(); every other test stands in for
    # it, so a current_suite_id that returned None, or the id of another file, warned of nothing and no test failed.
    import re
    import subprocess
    import sys

    import childenv

    monkeypatch.setattr(sys, "path", list(sys.path))
    spec = importlib.util.spec_from_file_location("check_repo_suite_id", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    found = mod.current_suite_id()
    # The evaluation's own suite_id, from a separate interpreter, so nothing this process loaded stands in for it.
    own = subprocess.run(
        [sys.executable, "-c",
         "import importlib.util, sys\n"
         "spec = importlib.util.spec_from_file_location('advisor_eval_own', sys.argv[1])\n"
         "mod = importlib.util.module_from_spec(spec)\n"
         "spec.loader.exec_module(mod)\n"
         "print(mod.suite_id())",
         str(REPO / "evals" / "advisor" / "advisor_eval.py")],
        cwd=REPO, env=childenv.child_env(tmp_path / "home"), capture_output=True, text=True, timeout=120, check=False)
    assert own.returncode == 0, own.stderr
    assert re.fullmatch(r"[0-9a-f]{12}", found or ""), found
    assert found == own.stdout.strip()
