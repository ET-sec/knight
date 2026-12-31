"""What an agent can call never reaches the plan's inputs.

The plan reads the graph, and the graph reads chain entries of kind `call` alone (tests/test_graph_channels.py holds
that for an entry written straight to the chain). This module holds it end to end, through the real writers: a
verdict and a pull `knight joust ingest` writes, the alert file it seals, a Navigator layer and an activity log
`knight joust navigator` and `knight audit attempts` export, the per-profile score `knight joust score` prints, a
rejection `knight findings reject` signs, and what
`knight plan --dry-run` and a batch dry run print. One chain holds all of those beside a set of calls; a control chain, in a Knight home of its own, holds the
same calls and nothing else. Every call goes through the run loop on the fake Docker (tests/test_run.py) or through
run.write_record, the writer knight run ends in, as the graph tests write one, with the chain's clock held and set
back for the second chain, so both chains record each call at the same time.

The two exports refuse a path in the Knight home (ci.write_bytes), so each is written outside it and its exact bytes
are then put beside the engagement's records, where a reader that walked the home would find them. The dry runs'
output goes there too.

Each chain then gives a plan under web-1, ai-1 and mcp-1 (plan.make with dry_run, which reads the chain, verifies the
scope read only and writes nothing), and the advisor's view and prompt hashes of the web-1 plan's inputs; each pair is
compared byte for byte. The recorded inputs are compared whole but for `chain_head`, which names the chain's last
entry and so differs by construction. A stand-in graph reader that takes every entry kind is the control: run through
the same pair of chains, the comparison must report it.

That comparison is the guarantee. The import check beside it is narrower, and says so: it reads the direct imports of
the graph, each rule set module and the advisor, one level deep. It does not follow them further, and could not hold
the stronger claim if it did: graph.py imports parse.py and parsers.py, which import knight.verify for the judges and
constants the parsers are built on, by design.
"""

from __future__ import annotations

import hashlib
import itertools
import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from opabin import needs_opa

import fakebackend

from knight import advisor, audit, cli, findings, graph, joust, plan, records, rules, scope
from test_graph_channels import fingerprint, garak, inspect
from test_graph_web import CRAWL_FIXTURE, crawl
from test_joust_cli import NAABU, falco, ingest, known
from test_joust_match import BASE, FORMAT, committed, edges, inside, line
from test_plan import GARAK_ENDPOINT, MCP_SERVER
from test_rules_registry import _imports
from test_run import EXAMPLE, ROOT, SCAN, TEST_TAG, docker, home  # noqa: F401 - fixtures

ENGAGEMENT = "lab-001"
# Every set the registry holds that plans from the chain, read from it. verify-ai-1 plans the calls one knight verify --ai
# request names, and plan.make refuses it without one (tests/test_verifier.py holds its inputs); emulate-1 plans the
# steps of the actor knight plan --emulate names, and plan.make refuses it without one (tests/test_plan.py holds its
# inputs).
RULE_SETS = tuple(sorted(r for r in rules.RULE_SETS if r not in ("verify-ai-1", "emulate-1", "actor-1")))
SRC = ROOT / "src" / "knight"
# The modules no planner module may import directly: the writers of a verdict or a pull (joust), a Navigator layer or an
# activity log (defender), a report, the other exports (knight ci, Static Analysis Results Interchange Format (SARIF),
# the event log), the readers of verdict and rejection entries (metrics, findings), and the finding verifier's judges
# (knight.verify, a package; the others are single files). The parsers import knight.verify's judges and constants by
# design, so the graph reaches it through them; this list is held to direct imports alone.
FORBIDDEN = ("knight.joust", "knight.defender", "knight.report", "knight.ci", "knight.sarif", "knight.eventlog", "knight.verify", "knight.metrics", "knight.findings")
# What a plan records as its inputs, every key of it. A key a verdict, a pull, an export or a dry run's output could
# fill would have to be added here.
RECORDED_KEYS = {"scope", "scope_signature", "graph", "done", "failed", "chain_head", "weights", "advisor_proposals", "exec_sha256"}
# The two sets that record a key more: re-2 ranks the places of a binary by Knight's own knowledge base (config/kb/), read from the
# checkout. Every other set's plan holds no such key, so its hash is the one it had before re-2 (plan._kb_input refuses it).
# all-1 records the jobs a call tried and did not finish (graph.unfinished), read from the chain's call entries and their records alone.
RECORDED_MORE = {"re-2": {plan.KB_INPUT}, "all-1": {plan.UNFINISHED}}


def lab_scope(tmp_path: Path) -> tuple[Path, Path]:
    """The lab scope with a joust block, one ai endpoint and one MCP server of the lab target, signed: (scope, public key)."""
    folder = tmp_path / "scope"
    folder.mkdir()
    doc = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    doc["scope"].update(joust={"alert_priority": "Warning"}, ai_endpoints=[GARAK_ENDPOINT], mcp_servers=[dict(MCP_SERVER, port=8000)])
    path = folder / "lab.yaml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    private, public = folder / "op.key", folder / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return path, public


def fresh_home(mp, folder: Path) -> None:
    """A Knight home of its own, the fake daemon's tools installed in it as the docker fixture installs them, and the
    chain's clock held from the same instant for each chain: each entry one second after the one before."""
    mp.setenv("KNIGHT_HOME", str(folder))
    fakebackend.installed(tag=TEST_TAG)
    ticks = itertools.count()
    mp.setattr(audit, "_now", lambda: (BASE + timedelta(seconds=next(ticks))).strftime(FORMAT))


def calls(verified: tuple) -> None:
    """The same calls for each chain: an nmap scan and a naabu sweep through the run loop, then a crawl, a garak run,
    an mcp-scan inspect and an agent-probe fingerprint through run.write_record."""
    committed(verified, SCAN)
    committed(verified, NAABU)
    crawl(CRAWL_FIXTURE.read_bytes(), run_id="c1")
    garak()
    inspect()
    fingerprint()


def kept(home_dir: Path, name: str, raw: bytes) -> Path:
    """Bytes put beside the engagement's records in the Knight home, where a reader that walked it would find them."""
    path = records.engagement_dir(ENGAGEMENT) / "kept" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    assert path.is_relative_to(home_dir)
    return path


def everything_else(tmp_path: Path, home_dir: Path, path: Path, pub: Path, capsys) -> dict[str, Any]:
    """The first chain's extras, each through its real writer: a pull and a verdict for each step with the alert file
    sealed, a finding the tester of record rejects, the two exports, and both dry runs. Returns what the checks below
    read of them."""
    one, two = joust.steps(audit.entries(ENGAGEMENT))[0]
    alerts = falco(tmp_path, line(inside(one), "Warning"), *edges(one, two), known(two), name="alerts.jsonl")
    verified = (scope.verify(path, pub), None, pub, path)
    assert ingest(verified, alerts) == 0
    # The first finding the calls gave, rejected through knight findings reject with the operator's key file, as the
    # tester of record drops one.
    listed = findings.collect(ENGAGEMENT)
    assert listed, "the calls gave no finding, so no rejection is written"
    capsys.readouterr()
    assert cli.main(["findings", "reject", ENGAGEMENT, listed[0]["id"], "--reason", "the reply came from the lab's own stand-in model",
                     "--scope", str(path), "--key", str(pub.with_name("op.key")), "--pub", str(pub)]) == 0
    assert f"rejected finding {listed[0]['id']}" in capsys.readouterr().out
    entries = audit.entries(ENGAGEMENT)
    pulls = [e for e in entries if e["kind"] == joust.PULL]
    verdicts = [e for e in entries if e["kind"] == joust.VERDICT]
    rejected = [e for e in entries if e["kind"] == findings.REJECTED]
    assert len(pulls) == 1 and len(verdicts) == 2 and len(rejected) == 1
    assert entries[-1] == rejected[0]
    # The pull names the sealed file by the hash of its bytes.
    assert pulls[0]["data"]["file_sha256"] == hashlib.sha256(alerts.read_bytes()).hexdigest()
    files = {"alerts.jsonl": alerts.read_bytes()}
    capsys.readouterr()
    layer = tmp_path / "exports" / "layer.json"
    assert cli.main(["joust", "navigator", ENGAGEMENT, "--out", str(layer)]) == 0
    log = tmp_path / "exports" / "log.csv"
    assert cli.main(["audit", "attempts", ENGAGEMENT, "--format", "csv", "--out", str(log)]) == 0
    files |= {"layer.json": layer.read_bytes(), "log.csv": log.read_bytes()}
    # The per-profile Joust score prints and writes nothing; its output is kept beside
    # the records as the exports are, and appended nothing to the chain.
    capsys.readouterr()
    assert cli.main(["joust", "score", ENGAGEMENT, "--technique", "T1046", "--technique", "T1595.001", "--json"]) == 0
    scored = capsys.readouterr().out
    assert json.loads(scored)["with_verdict"] >= 1 and audit.entries(ENGAGEMENT)[-1] == rejected[0]
    files |= {"profile-score.json": scored.encode()}
    capsys.readouterr()
    # The dry runs, each against the chain as it stands; neither may append to it.
    before = audit.chain_path(ENGAGEMENT).read_bytes()
    cli.main(["plan", ENGAGEMENT, "--scope", str(path), "--pub", str(pub), "--dry-run"])
    plan_out = capsys.readouterr().out
    assert plan_out.startswith(f"dry run of a plan for {ENGAGEMENT}: ") and "nothing ran and nothing was written" in plan_out
    batch = tmp_path / "calls.jsonl"
    batch.write_text("".join(json.dumps(dict(c, run_id=f"d{n}")) + "\n" for n, c in enumerate((SCAN, NAABU), start=1)), encoding="utf-8")
    cli.main(["run", "--scope", str(path), "--pub", str(pub), "--calls", str(batch), "--dry-run"])
    batch_out = capsys.readouterr().out
    assert batch_out.rstrip().endswith("nothing ran and nothing was written")
    after = audit.chain_path(ENGAGEMENT).read_bytes()
    files |= {"plan-dry-run.txt": plan_out.encode(), "batch-dry-run.txt": batch_out.encode()}
    for name, raw in files.items():
        kept(home_dir, name, raw)
    hashes = [e["hash"] for e in [*pulls, *verdicts, *rejected]]
    assert all(isinstance(h, str) and len(h) == 64 for h in hashes)
    return {"before": before, "after": after, "files": files, "kinds": {e["kind"] for e in entries}, "entry hashes": hashes}


def inputs(path: Path, pub: Path) -> dict[str, Any]:
    """What the planner and the advisor take from the chain in the current Knight home, each as bytes."""
    out: dict[str, Any] = {}
    for r in RULE_SETS:
        doc = plan.make(ENGAGEMENT, path, pub, dry_run=True, rules=r)
        recorded = doc["recorded"]
        assert set(recorded) == RECORDED_KEYS | RECORDED_MORE.get(r, set()), (r, sorted(recorded))
        # What that key holds is the checkout's files and nothing of the chain, so no call and no writer can fill it.
        assert recorded.get(plan.KB_INPUT) == (plan._kb_read() if plan.KB_INPUT in RECORDED_MORE.get(r, set()) else None)
        out[f"{r} recorded"] = recorded
        out[f"{r} recorded bytes"] = json.dumps({k: v for k, v in recorded.items() if k != "chain_head"}, sort_keys=True).encode()
        out[f"{r} candidates"] = json.dumps({k: v for k, v in doc.items() if k in ("candidates", "skipped", "selected", "places")}, sort_keys=True).encode()
        out[f"{r} compute"] = json.dumps(plan.compute(recorded, r), sort_keys=True).encode()
        if r == "web-1":
            v = advisor.view(recorded)
            out["shown"] = json.dumps(v["shown"], sort_keys=True).encode()
            out["prompt hashes"] = json.dumps(advisor.prompt_hashes(v), sort_keys=True).encode()
    return out


def differences(first: dict[str, Any], second: dict[str, Any]) -> list[str]:
    """Every pair of the two chains' inputs that is not equal byte for byte, by name."""
    return [name for name, value in first.items() if isinstance(value, bytes) and value != second[name]]


def every_kind(real):
    """A stand-in graph reader that takes every entry kind: the real graph, then one node for each chain entry of any
    kind other than call, with the whole numbers its data holds."""

    def build(engagement: str, upto: int | None = None, lanes: tuple[str, ...] | None = ("web",), **more_of: Any) -> dict[str, Any]:
        g = real(engagement, upto, lanes, **more_of)
        _, entries = records.counted(engagement, upto)
        more = [{"id": f"entry:{e['seq']}", "kind": e["kind"], **{k: v for k, v in (e.get("data") or {}).items() if type(v) is int}}
                for e in entries if e.get("kind") != "call"]
        return dict(g, nodes=[*g["nodes"], *more])

    return build


def two_chains(tmp_path: Path, monkeypatch, capsys, path: Path, pub: Path) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """The first chain with everything, the control chain with the calls alone; each one's inputs, and the extras."""
    verified = (scope.verify(path, pub), None, pub, path)
    with monkeypatch.context() as mp:
        fresh_home(mp, tmp_path / "home-a")
        calls(verified)
        extras = everything_else(tmp_path, tmp_path / "home-a", path, pub, capsys)
        first = inputs(path, pub)
        first["stand-in"] = stand_in(monkeypatch, path, pub)
    with monkeypatch.context() as mp:
        fresh_home(mp, tmp_path / "home-b")
        calls(verified)
        kinds = {e["kind"] for e in audit.entries(ENGAGEMENT)}
        second = inputs(path, pub)
        second["stand-in"] = stand_in(monkeypatch, path, pub)
    extras["control kinds"] = kinds
    return first, second, extras


def stand_in(monkeypatch, path: Path, pub: Path) -> dict[str, Any]:
    with monkeypatch.context() as mp:
        mp.setattr(graph, "build", every_kind(graph.build))
        return inputs(path, pub)


@needs_opa
def test_nothing_an_agent_can_call_hands_a_verdict_an_export_the_activity_log_or_a_dry_runs_answers_back_to_the_plan(tmp_path, home, docker, monkeypatch, capsys):  # noqa: F811
    path, pub = lab_scope(tmp_path)
    first, second, extras = two_chains(tmp_path, monkeypatch, capsys, path, pub)
    # The first chain holds a pull, verdicts and a rejection the control does not; both hold the same calls.
    assert {joust.PULL, joust.VERDICT, findings.REJECTED} <= extras["kinds"]
    assert not {joust.PULL, joust.VERDICT, findings.REJECTED} & extras["control kinds"]
    assert first["web-1 recorded"]["chain_head"] != second["web-1 recorded"]["chain_head"]
    assert first["web-1 recorded"]["done"], "the chains hold no finished call"
    # Each pair equal byte for byte: the recorded inputs but the chain head, the candidates, each set's compute, the
    # advisor's shown view and its prompt hashes.
    assert differences(first, second) == []
    names = {"shown", "prompt hashes", *(f"{r} {what}" for r in RULE_SETS for what in ("recorded bytes", "candidates", "compute"))}
    assert names <= set(first)
    # The graph holds the channel nodes of the calls, so the equal views are of a graph with them.
    kinds = {n["kind"] for n in first["web-1 recorded"]["graph"]["nodes"]}
    assert {"service", "web_app", "ai_endpoint", "mcp_server", "agent_platform"} <= kinds
    # (a) Neither dry run appended a chain entry.
    assert extras["before"] == extras["after"]
    # (b) The graph, every rule set module and the advisor import directly no verdict, pull, Navigator, activity log,
    # report, rejection reader or finding verifier module. Only the direct imports are read (the module docstring says
    # why); the byte for byte comparison above is what holds the planner to the calls alone.
    for name in FORBIDDEN:
        module = SRC / name.removeprefix("knight.")
        assert module.with_suffix(".py").is_file() or (module / "__init__.py").is_file(), name
    walked = [SRC / "graph.py", *sorted((SRC / "rules").glob("*.py")), SRC / "advisor.py"]
    assert {"__init__.py", "common.py", "web_1.py", "ai_1.py", "mcp_1.py", "agents.py"} <= {f.name for f in walked}
    found = {f.relative_to(SRC).as_posix(): sorted(m for m in _imports(f) if m in FORBIDDEN or m.startswith(tuple(x + "." for x in FORBIDDEN))) for f in walked}
    assert {f: m for f, m in found.items() if m} == {}
    # The walk sees imports these modules have, so an empty answer is not a walk that read nothing.
    assert "knight.records" in _imports(SRC / "graph.py") and "knight.plan" in _imports(SRC / "advisor.py")
    # (c) The recorded inputs hold no key those files could fill (inputs() holds every set's keys to RECORDED_KEYS), and
    # none of their bytes: no hash of any of them, and no pull, verdict or rejection entry's hash. The chain head is the
    # one exception by construction: it names the chain's last entry, which here is the rejection, by its sequence
    # number and hash alone, and plan.check reads it only to find that entry in the chain.
    head = first["web-1 recorded"]["chain_head"]
    assert set(head) == {"seq", "hash"} and head["hash"] == extras["entry hashes"][-1]
    recorded = json.dumps({k: v for k, v in first["web-1 recorded"].items() if k != "chain_head"}, sort_keys=True)
    for name, raw in extras["files"].items():
        assert hashlib.sha256(raw).hexdigest() not in recorded, name
    for digest in extras["entry hashes"]:
        assert digest not in recorded
    # The control: a graph reader that takes every entry kind gives the first chain inputs the control chain lacks.
    leaked = differences(first["stand-in"], second["stand-in"])
    assert leaked and {f"{r} recorded bytes" for r in RULE_SETS} <= set(leaked), leaked


def test_a_garak_record_filed_before_the_suffix_field_stops_a_plan_under_every_rule_set(tmp_path, home, docker):  # noqa: F811
    # known-gaps.md says so of knight plan, and only the graph alone was asked (tests/test_graph_channels.py). Every set reads one
    # graph of every lane, a set for binaries too, so none plans past a record its parser would not write.
    # verify-ai-1, the one set left out of RULE_SETS here, is refused without a request to verify before any graph is read.
    path, pub = lab_scope(tmp_path)
    garak()
    for r in RULE_SETS:
        assert plan.make(ENGAGEMENT, path, pub, dry_run=True, rules=r)["rules"] == r
    garak(run_id="g2", change=lambda rs: [{k: v for k, v in one.items() if k != "suffix"} for one in rs])
    for r in RULE_SETS:
        with pytest.raises(plan.PlanError, match="holds probes that garak_report_v1 does not write$"):
            plan.make(ENGAGEMENT, path, pub, dry_run=True, rules=r)
