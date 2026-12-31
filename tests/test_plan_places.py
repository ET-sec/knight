"""Rule set re-2 on its whole road (milestone M7): a binary is identified, its functions are exported, and
the next plan ranks the places worth reading. The profiles, the knowledge base, the graph and the parsers are the shipped
ones; two words of the catalog are changed, since both tools are proposed, and a stand-in for knight-re answers.

Every test failed before: no rule set planned an export and no plan held a place.
"""
import json

import pytest

from knight import audit, binding, cli, confine, decision, kb, parsers, plan, profile, tools
from opabin import needs_opa
from test_artifact import BINARY, ENGAGEMENT, SHA256, binary, exported, identified, lab, vm  # noqa: F401 - fixtures

# What Knight ships, taken before a fixture stands in: test_artifact's `vm` gives every call of the lane a stand-in's profile.
SHIPPED_CATALOG, SHIPPED_PROFILE = binding.read_catalog, profile.read


@pytest.fixture
def both(monkeypatch):
    """re-identify and ghidra current in the catalog, by one word each, and a record of a memory kill ruled."""
    changed = SHIPPED_CATALOG()
    for tool in (b"    ghidra:\n", b"    re-identify:\n"):
        at = changed.index(tool)
        end = changed.index(b"status: proposed", at)
        assert changed[at:end].count(b"lanes:") == 1
        changed = changed[:end] + b"status: current" + changed[end + len(b"status: proposed"):]
    monkeypatch.setattr(binding, "read_catalog", lambda root=None: changed)
    # A plan hashes what a call runs from the catalog parsed, and the run from its bytes: one file, so one change for both.
    monkeypatch.setattr(tools, "catalog", lambda root=None: tools.parse_catalog(changed))
    monkeypatch.setattr(profile, "read", SHIPPED_PROFILE)
    monkeypatch.setattr(confine, "MEMORY_RECORD", "oom_killed")


def _planned(lab):  # noqa: F811 - a fixture's value
    doc = plan.make(ENGAGEMENT, lab[0], lab[1], rules="re-2")
    written, _ = plan.write(doc)
    decision.record_plan(doc, written.name)
    return doc


@needs_opa
def test_the_places_go_from_the_export_to_the_plan_the_chain_and_the_printed_lines(vm, lab, both, capsys):  # noqa: F811
    vm.fake.answers = {"re-identify.identify": lambda call: identified(), "ghidra.export": lambda call: exported()}
    for tool in ("re-identify", "ghidra"):
        doc = _planned(lab)
        [call] = plan.calls(doc, f"r-{tool}")
        assert (call["tool"], call["artifact"], doc["places"]) == (tool, SHA256, [])
        result = vm.go(call)
        assert result.status == "done", (result.reasons, result.detail)
    last = _planned(lab)
    assert last["candidates"] == [] and last["selected"] is None

    # What the export holds of the knowledge base's imports, worked out here by hand from the parser's own record.
    rows, [export] = kb.by_sink(kb.load()), parsers.parse("ghidra_json_v1", exported())
    found = []
    for fn in export["functions"]:
        known = [one for one in fn["imports"] if one["name"] in rows]
        if known:
            found.append((sorted({i for one in known for i in rows[one["name"]]}), sum(one["calls"] for one in known), fn["segment"], fn["offset"]))
    found.sort(key=lambda f: (-len(f[0]), -f[1], f[2], f[3]))
    assert found and last["places"] == [{"artifact": SHA256, "rank": n, "segment": segment, "address": f"0x{offset:x}", "kb_ids": ids, "calls": calls}
                                        for n, (ids, calls, segment, offset) in enumerate(found, start=1)]
    entry = [e for e in audit.read(ENGAGEMENT) if e["kind"] == decision.PLAN][-1]
    assert entry["data"]["places"] == last["places"] and plan.check(last, lab[1]) == []
    against = plan.against_chain(last)
    assert against is not None and against["problems"] == []
    # No import's name is in the plan's places, its notes or the chain; the recorded knowledge base alone holds Knight's own list.
    said = json.dumps([last["places"], last["skipped"], entry])
    assert not any(f'"{one["name"]}"' in said for fn in export["functions"] for one in fn["imports"])
    capsys.readouterr()
    cli.main(["plan", ENGAGEMENT, "--scope", str(lab[0]), "--pub", str(lab[1]), "--rules", "re-2"])
    out = capsys.readouterr().out
    assert f"place  1  0x{found[0][3]:x} of {SHA256[:12]}: {', '.join(found[0][0])}, {found[0][1]} call sites; to read, not a call" in out
    assert "this list never says that the binary was looked at whole" in out


@needs_opa
def test_the_gate_judges_the_export_as_it_judges_any_call_on_a_binary(vm, lab, both, monkeypatch):  # noqa: F811
    # With ghidra proposed again the export is a candidate the gate refuses, so no plan is made, in the gate's words.
    vm.fake.answers = {"re-identify.identify": lambda call: identified()}
    [call] = plan.calls(_planned(lab), "r1")
    assert vm.go(call).status == "done"
    changed = binding.read_catalog()
    at = changed.index(b"    ghidra:\n")
    end = changed.index(b"status: current", at)
    back = changed[:end] + b"status: proposed" + changed[end + len(b"status: current"):]
    monkeypatch.setattr(binding, "read_catalog", lambda root=None: back)
    monkeypatch.setattr(tools, "catalog", lambda root=None: tools.parse_catalog(back))
    with pytest.raises(plan.PlanError, match=f"^the gate refuses candidate re/ghidra/export/{SHA256}"):
        plan.make(ENGAGEMENT, lab[0], lab[1], rules="re-2")
