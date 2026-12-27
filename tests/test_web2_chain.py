"""A planned two-account read waits for a signature and does not stop the plan.

The plan's preflight asks the real gate about every candidate. With the sign-in tool current, as the catalog lists it,
a swap candidate whose accounts the signed gray_box scope lists for
its target, on one sign-in step, is every check but the approval: the gate answers needs_signature, preflight lists
its rank for knight approve --plan, and every other candidate is asked as before. While the tool is proposed the same
candidate is a plain refusal, which stops the plan. The swap candidate is the shape web-2 plans (common_v2 carries its
accounts): lane web, tool signin, profile swap, inputs scheme, port, method, object and marker.

Preflight hands the gate the catalog bytes the run loop hands it (binding.read_catalog(), read once), so a configured
catalog, as the fixture makes one, is the one both judge against.

What follows a signature, knight approve --plan binding owner_account into the batch and knight run --calls taking the
call, needs a plan recorded under a registered rule set; tests/test_web2_plan.py holds it, on web-2's own plans.
"""

import copy

import pytest
import yaml
from opabin import needs_opa
from test_decision import EXAMPLE, home, keys, planned  # noqa: F401 - fixtures

from knight import binding, gate, plan, scope, tools

TARGET = "juice-shop.lab.test"
STEP = {"kind": "json", "path": "/api/login", "username_field": "name", "password_field": "password",
        "session": {"kind": "bearer", "name": "token"}, "check_path": "/api/session", "port": 3000, "scheme": "http"}
OWNER = {"id": "owner", "target": TARGET, "role": "owner", "credential_ref": "lab-owner", "signin": STEP}
ACTOR = {"id": "other", "target": TARGET, "role": "other", "credential_ref": "lab-other", "signin": STEP}
SWAP = {"key": f"web/signin/http/{TARGET}/swap", "lane": "web", "tool": "signin", "profile": "swap", "target": TARGET,
        "inputs": {"scheme": "http", "port": 3000, "method": "GET", "object": "/api/notes/1", "marker": "knight-note-of-owner"},
        "origin": "rule", "rule": "web2.swap", "account": "other", "owner_account": "owner"}


def listing_signin_as(status: str, tmp_path, monkeypatch) -> None:
    """Every catalog read with no root of its own reads a copy of the checkout's catalog, written anew, with signin's status set."""
    real = tools.catalog_path
    doc = yaml.safe_load(real().read_text(encoding="utf-8"))
    doc["catalog"]["tools"]["signin"]["status"] = status
    path = tmp_path / "configured" / "tools.yaml"
    path.parent.mkdir()
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    monkeypatch.setattr(tools, "catalog_path", lambda root=None: path if root is None else real(root))


def with_swap(doc: dict, **change) -> dict:
    """The plan with a swap candidate after its own, at the next rank."""
    return {**doc, "candidates": [*doc["candidates"], dict(copy.deepcopy(SWAP), rank=len(doc["candidates"]) + 1, **change)]}


def gray_box(tmp_path, keys, capsys):
    # Each account its own copy of the step: one object written twice is a YAML anchor, which a scope refuses.
    return planned(tmp_path, keys, capsys, accounts=[copy.deepcopy(OWNER), copy.deepcopy(ACTOR)], knowledge={"level": "gray_box"})


@needs_opa
def test_a_planned_swap_waits_for_a_signature_and_the_plan_forms(home, tmp_path, keys, capsys):
    path, doc, _ = gray_box(tmp_path, keys, capsys)
    more = with_swap(doc)
    answer = plan.preflight(more, scope.verify(path, keys[1]))
    assert answer["needs_signature"] == [len(more["candidates"])]
    assert answer["candidates_allowed"] == len(doc["candidates"])


@needs_opa
@pytest.mark.parametrize("change", [{"owner_account": "other"}, {"owner_account": "nobody"}, {"account": "nobody"}],
                         ids=["owner-is-account", "owner-unlisted", "account-unlisted"])
def test_a_planned_swap_the_gate_refuses_for_its_accounts_stops_the_plan(home, tmp_path, keys, capsys, change):
    path, doc, _ = gray_box(tmp_path, keys, capsys)
    with pytest.raises(plan.PlanError, match=r"^the gate refuses candidate web/signin/http/juice-shop\.lab\.test/swap, so the planner and the gate disagree") as refused:
        plan.preflight(with_swap(doc, **change), scope.verify(path, keys[1]))
    # Refused for its accounts, with the tool runnable: the gate names a test account and not the tool's lane.
    assert "test account" in str(refused.value) and 'may not use "signin"' not in str(refused.value), str(refused.value)


@needs_opa
def test_while_signin_is_proposed_a_planned_swap_stops_the_plan(home, tmp_path, keys, capsys, monkeypatch):
    listing_signin_as("proposed", tmp_path, monkeypatch)
    path, doc, _ = gray_box(tmp_path, keys, capsys)
    with pytest.raises(plan.PlanError, match=r"^the gate refuses candidate web/signin/http/juice-shop\.lab\.test/swap"):
        plan.preflight(with_swap(doc), scope.verify(path, keys[1]))


@needs_opa
def test_preflight_hands_the_gate_the_configured_catalog_read_once(home, tmp_path, keys, capsys, monkeypatch):
    # The run loop judges a call against binding.read_catalog(), the bytes its exec_sha256 covers; preflight
    # asked the gate with none, so the gate read the checkout's file. With a configured catalog that differs from the
    # checkout's, every ask carries the configured bytes, one read for the whole preflight.
    listing_signin_as("current", tmp_path, monkeypatch)
    path, doc, _ = gray_box(tmp_path, keys, capsys)
    configured = tools.catalog_path().read_bytes()
    assert configured != (gate.repo_root() / "catalog" / "tools.yaml").read_bytes()
    asked, reads = [], []
    real_read = binding.read_catalog
    monkeypatch.setattr(binding, "read_catalog", lambda *a, **k: reads.append(1) or real_read(*a, **k))
    monkeypatch.setattr(gate, "ask", lambda call, s, *a, **k: asked.append(k.get("catalog")) or gate.Decision(True, []))
    plan.preflight(with_swap(doc), scope.verify(path, keys[1]))
    assert len(asked) == len(doc["candidates"]) + 1 and all(c == configured for c in asked)
    assert len(reads) == 1


def test_a_catalog_preflight_cannot_read_stops_planning_before_any_ask(home, tmp_path, keys, capsys, monkeypatch):
    # The except arm of the one read, a gap mutation testing found: no candidate is asked about with no catalog.
    path, doc, _ = gray_box(tmp_path, keys, capsys)
    asked = []

    def unread(*a, **k):
        raise binding.BindingError("cannot read the catalog: gone")

    monkeypatch.setattr(binding, "read_catalog", unread)
    monkeypatch.setattr(gate, "ask", lambda call, s, *a, **k: asked.append(call) or gate.Decision(True, []))
    with pytest.raises(plan.PlanError, match=r"^the gate could not be asked: cannot read the catalog: gone$"):
        plan.preflight(doc, scope.verify(path, keys[1]))
    assert asked == []
