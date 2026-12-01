"""Two of the three dry runs that ask the gate, knight run --calls --dry-run and knight plan --dry-run, under a scope
that plans knight-net for its web calls. The third, knight ci --dry-run, prints each call through the same _dry_blocks
as knight run --calls --dry-run. knight gate check, which reaches no daemon either, prints the same line after its allow.

This file imports knight.cli, knight.audit, knight.scope and the test helpers, never knight.run, knight.admission or
knight.container."""

import json
import re
from pathlib import Path

import pytest
import yaml
from opabin import needs_opa

from knight import audit, cli, scope

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "scope" / "lab.yaml"
ZAP = {"engagement": "lab-001", "run_id": "z1", "lane": "web", "tool": "zap", "profile": "baseline", "target": "juice-shop.lab.test",
       "inputs": {"scheme": "http", "port": 3000, "spider_minutes": 1, "max_depth": 3}}
# A host under the lab's domain that the lab scope does not name, so the gate refuses a call on it.
OUTSIDE = "outside.lab.test"
NMAP = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test", "inputs": {"port_profile": "top100"}}
# The line a dry run prints for a call whose planned daemon is knight-net, written out here so a change to it is seen.
NET_LINE = "  daemon: knight-net; the daemon and its confinement are checked only when the call runs\n"


@pytest.fixture
def net_scope(tmp_path):
    """The lab scope with web_daemon knight-net, signed: (scope path, public key)."""
    path = tmp_path / "net.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["web_daemon"] = "knight-net"
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "net.key", tmp_path / "net.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return path, public


def _blocks(out, heading):
    """The text a dry run printed under each `heading` line, in order, the last one cut at the closing count line."""
    return re.split(rf"^(?:{heading} \d+: |dry run: )", out, flags=re.M)[1:]


@needs_opa
def test_run_calls_dry_run_says_a_knight_net_call_is_checked_on_its_daemon_only_when_it_runs(net_scope, tmp_path, capsys):
    # Failed before its fix: a batch dry run under a scope naming knight-net as the
    # web daemon printed the gate's allow for the ZAP call and said nothing of knight-net, whose daemon and confinement
    # a dry run never checks, so the allow read as the whole answer. The ZAP call's block now says so in one line;
    # the scout call, which runs on the lanes daemon, gets no such line.
    path = tmp_path / "calls.jsonl"
    path.write_text("".join(json.dumps(c) + "\n" for c in (ZAP, NMAP)))
    assert cli.main(["run", "--scope", str(net_scope[0]), "--pub", str(net_scope[1]), "--calls", str(path), "--dry-run"]) == 0
    out = capsys.readouterr().out
    zap, nmap = _blocks(out, "call")[:2]
    assert zap.startswith("web/zap/baseline on juice-shop.lab.test\n")
    assert "  gate, before the name lookup: allow\n" in zap
    assert zap.count(NET_LINE) == 1
    assert zap.index("  gate, before the name lookup: allow\n") < zap.index(NET_LINE)
    assert nmap.startswith("scout/nmap on juice-shop.lab.test\n")
    assert "  gate, before the name lookup: allow\n" in nmap
    assert "knight-net" not in nmap
    assert out.endswith("dry run: 2 calls, 2 allowed, 0 refused; nothing ran and nothing was written\n")
    assert audit.entries("lab-001") == []


@needs_opa
def test_run_calls_dry_run_prints_the_knight_net_line_beside_a_call_the_gate_refuses(net_scope, tmp_path, capsys):
    # The line goes beside whatever answer the gate prints. A ZAP call on a host the scope does not name is refused by
    # the gate, and its block ends with the line, once, after the refusal and its reasons.
    path = tmp_path / "calls.jsonl"
    path.write_text(json.dumps(ZAP | {"target": OUTSIDE}) + "\n")
    assert cli.main(["run", "--scope", str(net_scope[0]), "--pub", str(net_scope[1]), "--calls", str(path), "--dry-run"]) == 2
    out = capsys.readouterr().out
    outside = _blocks(out, "call")[0]
    assert outside.startswith(f"web/zap/baseline on {OUTSIDE}\n")
    assert "  gate, before the name lookup: refuse\n" in outside
    assert outside.count(NET_LINE) == 1
    assert outside.index("  gate, before the name lookup: refuse\n") < outside.index(NET_LINE)
    assert outside.endswith(NET_LINE)
    assert out.endswith("dry run: 1 calls, 0 allowed, 1 refused; nothing ran and nothing was written\n")
    assert audit.entries("lab-001") == []


@needs_opa
def test_plan_dry_run_says_a_knight_net_candidate_is_checked_on_its_daemon_only_when_it_runs(net_scope, monkeypatch, capsys):
    # Failed before its fix: knight plan --dry-run, which asks the gate through
    # _dry_candidates where knight run and knight ci ask it through _dry_blocks, said nothing of knight-net either.
    # The rules' candidates are stood in for, a ZAP baseline and an nmap scan, so the test reads only how the dry run
    # prints them. The gate allows both, and the test holds its allow and the exit code, so the line the allow branch
    # prints is the one pinned here.
    candidates = [{"rank": 1, "key": "web/zap/baseline/juice-shop.lab.test", **{k: ZAP[k] for k in ("lane", "tool", "profile", "target", "inputs")}},
                  {"rank": 2, "key": "scout/nmap/juice-shop.lab.test", **{k: NMAP[k] for k in ("lane", "tool", "target", "inputs")}}]
    monkeypatch.setattr(cli.plan, "make", lambda *a, **k: {"engagement": "lab-001", "rules": "web-1", "candidates": candidates})
    assert cli.main(["plan", "lab-001", "--scope", str(net_scope[0]), "--pub", str(net_scope[1]), "--dry-run"]) == 0
    out = capsys.readouterr().out
    zap, nmap = _blocks(out, "rank")[:2]
    assert zap.startswith("web/zap/baseline/juice-shop.lab.test\n")
    assert "  gate, before the name lookup: allow\n" in zap
    assert zap.count(NET_LINE) == 1
    assert zap.index("  gate, before the name lookup: allow\n") < zap.index(NET_LINE)
    assert nmap.startswith("scout/nmap/juice-shop.lab.test\n")
    assert "  gate, before the name lookup: allow\n" in nmap
    assert "knight-net" not in nmap
    assert out.endswith("dry run: 2 candidates, 2 allowed, 0 refused; nothing ran and nothing was written\n")
    assert audit.entries("lab-001") == []


@needs_opa
def test_plan_dry_run_prints_the_knight_net_line_beside_a_candidate_the_gate_refuses(net_scope, monkeypatch, capsys):
    # The refuse branch of knight plan --dry-run prints the line on a path of its own, which the allowed candidates
    # above never reach. A ZAP baseline on a host the scope does not name is refused by the gate, and its block ends
    # with the line, once, after the refusal and its reasons.
    candidates = [{"rank": 1, "key": f"web/zap/baseline/{OUTSIDE}", **{k: ZAP[k] for k in ("lane", "tool", "profile", "inputs")}, "target": OUTSIDE}]
    monkeypatch.setattr(cli.plan, "make", lambda *a, **k: {"engagement": "lab-001", "rules": "web-1", "candidates": candidates})
    assert cli.main(["plan", "lab-001", "--scope", str(net_scope[0]), "--pub", str(net_scope[1]), "--dry-run"]) == 2
    out = capsys.readouterr().out
    outside = _blocks(out, "rank")[0]
    assert outside.startswith(f"web/zap/baseline/{OUTSIDE}\n")
    assert "  gate, before the name lookup: refuse\n" in outside
    assert outside.count(NET_LINE) == 1
    assert outside.index("  gate, before the name lookup: refuse\n") < outside.index(NET_LINE)
    assert outside.endswith(NET_LINE)
    assert out.endswith("dry run: 1 candidates, 0 allowed, 1 refused; nothing ran and nothing was written\n")
    assert audit.entries("lab-001") == []


@needs_opa
def test_gate_check_names_the_knight_net_line_after_its_allow_and_a_lanes_call_prints_allow_alone(net_scope, tmp_path, capsys):
    # Failed before its fix: knight gate check printed a bare allow for a ZAP call
    # whose planned daemon is knight-net, where the three dry runs print the line that the daemon and its confinement
    # are checked only when the call runs. It now prints that line once, after the allow. The scout call, which runs on
    # the lanes daemon under the same scope, still prints allow and nothing more.
    outputs = []
    for call in (ZAP, NMAP):
        path = tmp_path / f"{call['tool']}.json"
        path.write_text(json.dumps(call))
        assert cli.main(["gate", "check", "--scope", str(net_scope[0]), "--pub", str(net_scope[1]), "--call", str(path)]) == 0
        outputs.append(capsys.readouterr().out)
    assert outputs == ["allow\n" + NET_LINE, "allow\n"]
    assert audit.entries("lab-001") == []
