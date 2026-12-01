"""Forward test for the `isolation_basis` key of a `call` entry: a chain whose call entries hold
the key still builds, renders and lints under every report format this tree renders, knight.report/1 first."""

import importlib

import pytest

from knight import audit, run, scope
from test_findings import ENGAGEMENT, csp_at_root, scan, three, three_verdict
from test_report import NOTES, keys, signed  # noqa: F401
from test_run import home  # noqa: F401

report = importlib.import_module("knight.report")
# The formats written before the key existed: none of them reads it, so none of them names it.
BEFORE_THE_KEY = ("knight.report/1", "knight.report/2", "knight.report/3", "knight.report/4")


@pytest.mark.parametrize("basis", ["confined_vm_runc", "ci_stand_in"])
@pytest.mark.parametrize("renderer", report.RENDERERS)
def test_a_chain_whose_call_entries_hold_isolation_basis_builds_renders_and_lints(home, signed, monkeypatch, renderer, basis):
    # Every call below is written by run.write_record with the basis in its extra, as run.execute writes a call on
    # knight-net's daemon: a scan, three replays of one finding and the verdict that verifies it on them.
    real = run.write_record
    monkeypatch.setattr(run, "write_record", lambda result, extra, may_run=None: real(result, {**extra, "isolation_basis": basis}, may_run))
    scan()
    finding = csp_at_root()
    three_verdict("finding_replayed", finding, three(finding, "10038-positive.jsonl"))
    calls = [e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"]
    assert len(calls) == 4 and all(d["isolation_basis"] == basis for d in calls)
    path, pub = signed
    model = report.build(ENGAGEMENT, scope.verify(path, pub), None, report.load_notes(NOTES), renderer=renderer)
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        assert f"Renderer\\: `{renderer}`".encode() in raw
        if renderer in BEFORE_THE_KEY:
            assert b"isolation_basis" not in raw and basis.encode() not in raw
        kept, entry = report.write(m, tier, raw)
        assert entry["data"]["renderer"] == renderer
        assert report.lint(kept, ENGAGEMENT, pub=pub, scope=path, notes=NOTES) == [], tier
