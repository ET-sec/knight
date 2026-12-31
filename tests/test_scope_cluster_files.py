"""A signed scope's cluster_files list: the recorded cluster files a cluster-audit call may read, each by its SHA-256.

A self_owned scope alone lists one, each file once, and a scope that lists a file needs no target. verify, scope.sign and knight
scope sign refuse any other. The summary prints every field, so the signer reads what each file is and on whose word."""

import copy
import json
from pathlib import Path

import pytest
import yaml

from knight import scope, schema

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "scope" / "lab.yaml"
ROW = {"sha256": "4" * 64, "cluster": "shop-cluster.example.test", "owner_consent_ref": "own cluster, 2026-12-29", "recorded": "2026-12-29",
       "system_uid": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"}
MODE = "cluster_files lists a recorded cluster, and a self_owned scope alone may"


def body(*rows, mode="self_owned", targets=()) -> dict:
    doc = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))["scope"]
    doc = {key: doc[key] for key in ("engagement", "operator", "halted", "window", "authorization") if key in doc}
    doc["authorization"] = {**doc["authorization"], "mode": mode}
    return {**doc, "targets": list(targets), "excluded": [], "flagged_decoys": [], "cluster_files": [copy.deepcopy(r) for r in rows]}


@pytest.fixture
def keys(tmp_path):
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    return private, public


def test_a_scope_of_one_file_and_no_target_signs_and_verifies(tmp_path, keys):
    path = tmp_path / "s.yaml"
    path.write_text(yaml.safe_dump({"scope": body(ROW)}), encoding="utf-8")
    scope.sign(path, keys[0])
    assert scope.verify(path, keys[1])["cluster_files"] == [ROW]


@pytest.mark.parametrize("doc, said", [
    (body(ROW, mode="letter"), MODE), (body(ROW, mode="internal"), MODE),
    (body(ROW, dict(ROW, cluster="another.example.test")), "cluster_files entry 2 names the SHA-256 of an earlier entry"),
    (body(), "the scope lists no target, no artifact and no recorded cluster file")], ids=["letter", "internal", "twice", "nothing"])
def test_what_a_scope_may_not_list_is_refused_before_it_is_signed(tmp_path, keys, doc, said):
    path = tmp_path / "s.yaml"
    path.write_text(yaml.safe_dump({"scope": doc}), encoding="utf-8")
    with pytest.raises(scope.ScopeError, match=said):
        scope.sign(path, keys[0])
    assert not path.with_name(path.name + ".sig").exists()


def test_the_schema_holds_a_row_to_its_five_fields_and_their_forms():
    item = json.loads((ROOT / "config/schemas/scope.schema.json").read_text(encoding="utf-8"))["$defs"]["scope"]["properties"]["cluster_files"]["items"]
    assert set(item["required"]) == set(item["properties"]) == set(scope.CLUSTER_PRINTED) and item["additionalProperties"] is False
    assert schema.check_scope({"scope": body(ROW)}) == []
    for change in ({"sha256": "A" * 64}, {"sha256": "4" * 63}, {"recorded": "yesterday"}, {"system_uid": "0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0"},
                   {"system_uid": ""}, {"owner_consent_ref": ""}, {"cluster": ""}, {"bytes": 4}):
        assert schema.check_scope({"scope": body(ROW | change)}), change
    for key in ROW:
        assert schema.check_scope({"scope": body({k: v for k, v in ROW.items() if k != key})}), key


def test_the_summary_prints_every_field_and_no_text_of_a_row_passes_for_a_part_of_it():
    base = {"engagement": "e", "operator": "o", "targets": [], "window": {"start": "s", "end": "x"}}
    shown = scope.summary(base | {"cluster_files": [ROW]})
    for value in ROW.values():
        assert repr(value) in shown, value
    assert "consent as the operator states it" in shown and "cluster files" not in scope.summary(base)
    assert "cluster files none" in scope.summary(base | {"cluster_files": []}) and "cluster files 'x'" in scope.summary(base | {"cluster_files": "x"})
    for key in ROW:
        assert "cluster_files" in str(scope.separator_problem(base | {"cluster_files": [ROW | {key: "a; b"}]})), key
    assert scope.separator_problem(base | {"cluster_files": ["a; b"]}) is not None and scope.separator_problem(base | {"cluster_files": [ROW]}) is None


@pytest.mark.parametrize(("name", "refused"), [("other.example.test", True), ("shop-cluster.example.test", False), ("SHOP-cluster.example.test.", False)])
def test_one_cluster_under_two_names_is_refused(name: str, refused: bool) -> None:
    """Failed before: two rows gave one uid two names, and excluding the one left the other open."""
    first = {"sha256": "4" * 64, "cluster": "shop-cluster.example.test", "system_uid": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"}
    doc = {"authorization": {"mode": "self_owned"}, "cluster_files": [first, {**first, "sha256": "5" * 64, "cluster": name}]}
    why = scope.cluster_files_problem(doc)
    assert (why is not None and "entry 2 gives the cluster of an earlier entry another name" in why and "example" not in why) if refused else why is None
