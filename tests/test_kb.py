"""The knowledge base (KB) of milestone M7: five weakness classes as typed data, read by `knight.kb` alone.

Each test copies the repository's config/kb/ into its own folder and reads the copy with `kb.load`, so a test that breaks
an entry breaks only its copy. Every refusal is held to its file name and its fixed reason, so a test that wants one
refusal cannot pass on another.

The schema check uses jsonschema, a dev requirement, and fails when it is missing, so it always counts in its shard.

Acronyms: Common Weakness Enumeration (CWE), YAML Ain't Markup Language (YAML).
"""

from __future__ import annotations

import importlib
import json
import os
import shutil
from pathlib import Path
from types import ModuleType

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
KB = REPO / "config/kb"
SCHEMA = REPO / "config/schemas" / "kb.schema.json"
IDS = ["kb-cwe-125", "kb-cwe-134", "kb-cwe-190", "kb-cwe-416", "kb-cwe-787"]


@pytest.fixture
def kb() -> ModuleType:
    return importlib.import_module("knight.kb")


@pytest.fixture
def root(tmp_path: Path) -> Path:
    """A copy of the repository's config/kb/ under its own root, for `kb.load(root)`."""
    shutil.copytree(KB, tmp_path / "config/kb")
    return tmp_path


def edit(root: Path, name: str, old: str, new: str) -> None:
    """Replace one line of a copied entry, failing if the line is not there exactly once."""
    path = root / "config/kb" / name
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == 1, f"{name} holds {old!r} {text.count(old)} times"
    path.write_text(text.replace(old, new), encoding="utf-8")


def refused(kb: ModuleType, root: Path, message: str) -> None:
    with pytest.raises(kb.KbError) as caught:
        kb.load(root)
    assert str(caught.value) == message


def test_the_five_entries_load_with_their_cwes(kb: ModuleType, root: Path) -> None:
    entries = kb.load(root)
    assert sorted(entries) == IDS
    for key, entry in entries.items():
        assert entry.id == key
        assert key == f"kb-cwe-{entry.cwe}"
        assert type(entry.cwe) is int
        assert type(entry.sink_imports) is tuple
    assert entries["kb-cwe-787"] == kb.Entry(
        id="kb-cwe-787",
        cwe=787,
        title="Out-of-bounds write",
        klass="out_of_bounds_write",
        sink_imports=("memcpy", "memmove", "strcpy", "strncpy", "strcat", "strncat", "sprintf", "vsprintf", "gets",
                      "read", "fread"),
        oracle_id="oracle-heap-write",
        policy_id="policy-re-analyze",
        harness_template_id="harness-stdin-blob",
        build_recipe_id="recipe-c-make",
    )
    assert {key: (entry.title, entry.klass, entry.oracle_id) for key, entry in entries.items()} == {
        "kb-cwe-125": ("Out-of-bounds read", "out_of_bounds_read", "oracle-heap-read"),
        "kb-cwe-134": ("Format string", "format_string", "oracle-format-string"),
        "kb-cwe-190": ("Integer overflow", "integer_overflow", "oracle-int-overflow"),
        "kb-cwe-416": ("Use after free", "use_after_free", "oracle-use-after-free"),
        "kb-cwe-787": ("Out-of-bounds write", "out_of_bounds_write", "oracle-heap-write"),
    }
    assert {(entry.policy_id, entry.harness_template_id, entry.build_recipe_id) for entry in entries.values()} == {
        ("policy-re-analyze", "harness-stdin-blob", "recipe-c-make")}


def test_the_default_root_is_the_checkout(kb: ModuleType) -> None:
    assert kb.folder() == REPO / "config/kb"
    assert sorted(kb.load()) == IDS


def test_by_sink_maps_memcpy_to_787_and_125(kb: ModuleType, root: Path) -> None:
    sinks = kb.by_sink(kb.load(root))
    assert sinks["memcpy"] == ("kb-cwe-125", "kb-cwe-787")
    assert sinks["realloc"] == ("kb-cwe-190", "kb-cwe-416")
    assert sinks["sprintf"] == ("kb-cwe-134", "kb-cwe-787")
    assert sinks["gets"] == ("kb-cwe-787",)
    assert list(sinks) == sorted(sinks)
    assert "system" not in sinks


def test_an_unknown_key_is_refused(kb: ModuleType, root: Path) -> None:
    with (root / "config/kb" / "cwe-416.yaml").open("a", encoding="utf-8") as handle:
        handle.write("exploit: x\n")
    refused(kb, root, "config/kb/cwe-416.yaml: an unknown key")


def test_a_missing_key_is_refused(kb: ModuleType, root: Path) -> None:
    edit(root, "cwe-190.yaml", "build_recipe_id: recipe-c-make\n", "")
    refused(kb, root, "config/kb/cwe-190.yaml: a missing key")


def test_an_id_that_differs_from_its_file_name_is_refused(kb: ModuleType, root: Path) -> None:
    edit(root, "cwe-787.yaml", "id: kb-cwe-787\n", "id: kb-cwe-788\n")
    edit(root, "cwe-787.yaml", "cwe: 787\n", "cwe: 788\n")
    refused(kb, root, "config/kb/cwe-787.yaml: an id other than kb- and the file name")


def test_a_cwe_that_differs_from_its_id_is_refused(kb: ModuleType, root: Path) -> None:
    edit(root, "cwe-787.yaml", "cwe: 787\n", "cwe: 788\n")
    refused(kb, root, "config/kb/cwe-787.yaml: a cwe other than its id's number")


def test_two_files_with_one_id_are_refused(kb: ModuleType, root: Path) -> None:
    shutil.copyfile(root / "config/kb" / "cwe-787.yaml", root / "config/kb" / "cwe-9999.yaml")
    refused(kb, root, "config/kb/cwe-9999.yaml: an id another file holds")


@pytest.mark.parametrize("name", ["mem cpy", "‮memcpy", "mémcpy"], ids=["space", "bidi", "non-ascii"])
def test_a_sink_name_with_a_space_bidi_or_non_ascii_is_refused(kb: ModuleType, root: Path, name: str) -> None:
    edit(root, "cwe-125.yaml", "[memcpy, ", f"[{json.dumps(name)}, ")
    assert yaml.safe_load((root / "config/kb" / "cwe-125.yaml").read_text(encoding="utf-8"))["sink_imports"][0] == name
    refused(kb, root, "config/kb/cwe-125.yaml: a value off its pattern")


@pytest.mark.parametrize("text", ["- format\n- knight-kb/1\n", "knight-kb/1\n", "787\n", "null\n", ""],
                         ids=["list", "string", "number", "null", "empty"])
def test_non_mapping_yaml_is_refused(kb: ModuleType, root: Path, text: str) -> None:
    (root / "config/kb" / "cwe-134.yaml").write_text(text, encoding="utf-8")
    refused(kb, root, "config/kb/cwe-134.yaml: not a mapping")


def test_duplicate_yaml_keys_are_refused(kb: ModuleType, root: Path) -> None:
    edit(root, "cwe-134.yaml", "policy_id: policy-re-analyze\n",
         "policy_id: policy-re-analyze\npolicy_id: policy-re-analyze\n")
    refused(kb, root, "config/kb/cwe-134.yaml: a key held twice")


def test_an_oversize_file_and_a_symlink_are_refused(kb: ModuleType, root: Path) -> None:
    path = root / "config/kb" / "cwe-416.yaml"
    text = path.read_text(encoding="utf-8")
    path.write_text(text + "#" * (kb.MAX_BYTES - len(text.encode())) + "\n", encoding="utf-8")
    assert path.stat().st_size == kb.MAX_BYTES + 1
    refused(kb, root, "config/kb/cwe-416.yaml: over 16384 bytes")
    path.write_text(text + "#" * (kb.MAX_BYTES - len(text.encode()) - 1) + "\n", encoding="utf-8")
    assert path.stat().st_size == kb.MAX_BYTES
    assert sorted(kb.load(root)) == IDS

    outside = root / "cwe-416.yaml"
    path.rename(outside)
    os.symlink(outside, path)
    refused(kb, root, "config/kb/cwe-416.yaml: a symlink")


def test_a_file_that_is_not_yaml_is_refused_and_the_readme_is_not(kb: ModuleType, root: Path) -> None:
    assert (root / "config/kb" / "README.md").is_file()
    assert sorted(kb.load(root)) == IDS
    (root / "config/kb" / "notes.txt").write_text("x\n", encoding="utf-8")
    refused(kb, root, "config/kb/notes.txt: not a .yaml file")


def test_a_value_off_its_pattern_is_refused(kb: ModuleType, root: Path) -> None:
    for old, new in [("format: knight-kb/1\n", "format: knight-kb/2\n"),
                     ("cwe: 190\n", "cwe: '190'\n"),
                     ("cwe: 190\n", "cwe: true\n"),
                     ("title: Integer overflow\n", "title: Integer overflow; see\n"),
                     ("class: integer_overflow\n", "class: Integer_overflow\n"),
                     ("oracle_id: oracle-int-overflow\n", "oracle_id: -oracle\n"),
                     ("policy_id: policy-re-analyze\n", "policy_id: [policy-re-analyze]\n"),
                     ("sink_imports: [malloc, calloc, realloc, reallocarray, alloca]\n", "sink_imports: []\n"),
                     ("sink_imports: [malloc, calloc, realloc, reallocarray, alloca]\n",
                      "sink_imports: [malloc, malloc]\n"),
                     ("sink_imports: [malloc, calloc, realloc, reallocarray, alloca]\n",
                      "sink_imports: [" + ", ".join(f"f{n}" for n in range(33)) + "]\n")]:
        shutil.rmtree(root / "config/kb")
        shutil.copytree(KB, root / "config/kb")
        edit(root, "cwe-190.yaml", old, new)
        refused(kb, root, "config/kb/cwe-190.yaml: a value off its pattern")


def validator():
    """A JSON Schema draft 2020-12 validator over config/schemas/kb.schema.json. jsonschema is a dev requirement; without it
    the test fails, so it can never pass by skipping the check."""
    try:
        import jsonschema
    except ImportError:
        pytest.fail("jsonschema is not installed: install the dev requirements, pip install --require-hashes -r requirements-dev.txt")
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def test_every_entry_validates_against_the_schema() -> None:
    check = validator()
    names = sorted(path.name for path in KB.glob("*.yaml"))
    assert names == [f"{key[3:]}.yaml" for key in IDS]
    for name in names:
        entry = yaml.safe_load((KB / name).read_text(encoding="utf-8"))
        assert list(check.iter_errors(entry)) == [], name
        assert not check.is_valid({**entry, "exploit": "x"}), name
        assert not check.is_valid({**entry, "sink_imports": ["mem cpy"]}), name
        assert not check.is_valid({key: value for key, value in entry.items() if key != "policy_id"}), name
