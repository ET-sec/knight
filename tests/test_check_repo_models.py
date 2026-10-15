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
[[tier.cpu_laptop.models]]
name = "Small Model"
license = "Apache-2.0"
gated = false
parameters = "8B"
download_gb = 5.2
runners = ["ollama", "lm_studio"]
benchmark = "not yet benchmarked"
[tier.cpu_laptop.models.source]
ollama = "small-model:8b@sha256:{DIGEST}"
'''


def hf(files=None, gated="true", rev=REV, repo="org/model"):
    files = files or {"model.safetensors": DIGEST}
    listed = ", ".join(f'"{k}" = "{v}"' for k, v in files.items())
    return f'''description = "a server"
[[tier.single_gpu.models]]
name = "Big Model"
license = "Llama Community License"
gated = {gated}
parameters = "70B"
download_gb = 40
runners = ["vllm", "sglang"]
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
    assert check(tiers(single_gpu=hf(files={"model-q4.gguf": DIGEST}, gated="false"))) == []


@pytest.mark.parametrize(
    "text, expected",
    [
        ("format = 1\n[tier.cpu_laptop\n", "config/models.toml: cannot be read"),
        ("format = 2\n[tier.cpu_laptop]\n", "must hold exactly format = 1 and the [tier] tables"),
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
        ('description = "x"', 'lists no model, so its status must say "to be filled by the benchmark"'),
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
    twice = OLLAMA + OLLAMA.split("\n", 1)[1]
    assert check(tiers(cpu_laptop=twice)) == ["config/models.toml: [tier.cpu_laptop] lists Small Model twice"]


@pytest.mark.parametrize(
    "change, expected",
    [
        (("gated = false\n", ""), "must hold exactly benchmark, download_gb, gated, license, name, parameters, runners, source"),
        (('license = "Apache-2.0"', 'license = ""'), "license must be text"),
        (("gated = false", 'gated = "no"'), "gated must be true or false"),
        (("download_gb = 5.2", "download_gb = 0"), "download_gb must be a positive number"),
        (("download_gb = 5.2", "download_gb = true"), "download_gb must be a positive number"),
        (('runners = ["ollama", "lm_studio"]', 'runners = ["llamafile"]'), "runners must list some of lm_studio, ollama, sglang, vllm"),
        (('runners = ["ollama", "lm_studio"]', "runners = []"), "runners must list some of"),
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
    assert "model 1 must hold exactly" in check(tiers(cpu_laptop=body))[0]


@pytest.mark.parametrize(
    "kwargs, expected",
    [
        ({"files": {"pytorch_model.bin": DIGEST}}, "lists pytorch_model.bin, a pickle format that can run code when loaded"),
        ({"files": {"model.ckpt": DIGEST}}, "a pickle format"),
        ({"files": {"config.json": DIGEST}}, "lists config.json; only safetensors and GGUF weights are listed"),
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
