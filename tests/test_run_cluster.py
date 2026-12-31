"""A cluster-audit call through the run loop, on the fake lanes daemon: one recorded cluster file by its SHA-256, no target, no network.

kubescape runs here with a stand-in profile and a build folder of Knight's own, so no test needs its image. The
gate asked is the real one, over a self_owned scope that lists the file."""

import copy
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import fakebackend
import kubescapeout
import pytest
import sealed
import yaml
from opabin import needs_opa

from knight import approval, audit, authorize, binding, cli, daemons, findings, gate, graph, profile, records, run, scope, vmstamp

ENGAGEMENT = "lab-001"
FILE = b'{"kind":"List","items":[]}\n'
SHA256 = hashlib.sha256(FILE).hexdigest()
ROW = {"sha256": SHA256, "cluster": "shop-cluster.example.test", "owner_consent_ref": "own cluster", "recorded": "2026-12-29",
       "system_uid": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"}
EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "scope" / "lab.yaml"
SCAN = {
    "id": "kubescape.scan", "tool": "kubescape", "lane": "cluster-audit", "class": "scan", "build": "replay", "binary": "/opt/knight/scan.py",
    "network": "none", "mode_input": "framework", "parser": "kubescape_json_v1",
    "inputs": {"framework": {"type": "enum", "values": ["nsa", "mitre"], "default": "nsa"}, "cluster": {"type": "sha256", "max_bytes": 4096}},
    "argv_by_profile": {"nsa": ["kubescape", "--framework", "nsa", "--cluster", "{inputs.cluster}"], "mitre": ["kubescape", "--framework", "mitre", "--cluster", "{inputs.cluster}"]},
    "forbidden_flags": ["--server"], "memory": "256m", "timeout_seconds": 60, "attack": ["T1613"],
    "output": {"kubescape.json": {"max_bytes": 1048576}}, "estimate": {"requests_at_least": {"nsa": 0, "mitre": 0}},
}
CALL = {"engagement": ENGAGEMENT, "run_id": "r1", "lane": "cluster-audit", "tool": "kubescape", "cluster_file": SHA256, "inputs": {"cluster": SHA256}}


def catalog() -> bytes:
    doc = yaml.safe_load((EXAMPLE.parents[2] / "catalog" / "tools.yaml").read_text(encoding="utf-8"))
    assert doc["catalog"]["tools"]["kubescape"]["status"] == "current"
    return yaml.safe_dump(doc).encode()


SHIPPED_READ = profile.read
OTHER = hashlib.sha256(FILE + b"\n").hexdigest()


@pytest.fixture
def world(tmp_path, monkeypatch):
    doc = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))["scope"]
    doc = {key: doc[key] for key in ("engagement", "operator", "halted", "window", "authorization", "limits") if key in doc}
    doc |= {"targets": [], "excluded": [], "flagged_decoys": [], "cluster_files": [copy.deepcopy(ROW)]}
    private, public, path = tmp_path / "op.key", tmp_path / "op.pub", tmp_path / "s.yaml"
    scope.generate_key(private, public)
    path.write_text(yaml.safe_dump({"scope": doc}), encoding="utf-8")
    scope.sign(path, private)
    recorded = tmp_path / "cluster.json"
    recorded.write_bytes(FILE)
    assert cli.main(["input", "add", str(recorded)]) == 0
    profile.validate(SCAN, "cluster-audit", "kubescape")
    real, raw, bytes_of = profile.read, yaml.safe_dump(SCAN).encode(), catalog()
    monkeypatch.setattr(profile, "read", lambda lane, tool, root=None, catalog_profile=None:
                        (profile.Profile(SCAN), "profiles/cluster-audit/kubescape.yaml", raw) if lane == "cluster-audit" else real(lane, tool, root, catalog_profile))
    monkeypatch.setattr(binding, "read_catalog", lambda root=None: bytes_of)
    # No virtual machine, no address and no owner's proof belongs to such a call, so whoever asks for one fails the test.
    monkeypatch.setattr(vmstamp, "read_generation", lambda: pytest.fail("the sealed machine was asked for"))
    monkeypatch.setattr(daemons, "knight_re", lambda: pytest.fail("the sealed machine was asked for"))
    for name in ("target_address", "attach_address"):
        monkeypatch.setattr(authorize.Prover, name, lambda self, *a, _n=name, **k: pytest.fail(f"{_n} was asked for a call with no target"))
    fake = fakebackend.FakeBackend()
    fake.answers = {"kubescape.scan": lambda ran: kubescapeout.output()}
    fakebackend.install(monkeypatch, fake)
    signed, asked, ask = scope.verify(path, public), [], gate.ask

    def heard(call, *args, **kwargs):
        asked.append(dict(call))
        return ask(call, *args, **kwargs)

    monkeypatch.setattr(gate, "ask", heard)
    return SimpleNamespace(fake=fake, asked=asked, signed=signed, public=public, go=lambda call=CALL, **kw: run.execute(dict(call), signed, public, **kw))


def last_call() -> dict:
    return [e["data"] for e in audit.read(ENGAGEMENT) if e["kind"] == "call"][-1]


def test_knight_approve_signs_no_call_on_a_recorded_cluster_file_and_says_why(world, tmp_path, capsys):
    """Failed before: the command went on to a call that names no target. No approval names the file, and the gate opens no such call by one."""
    call, out = tmp_path / "call.json", tmp_path / "approval.json"
    call.write_text(json.dumps(CALL))
    capsys.readouterr()
    assert cli.main(["approve", "--scope", str(tmp_path / "s.yaml"), "--key", str(tmp_path / "op.key"), "--call", str(call), "--out", str(out)]) == 2
    said = capsys.readouterr()
    assert "the call reads a recorded cluster file, and an approval names none, so nothing was signed; the signed scope alone opens such a call" in said.err
    assert said.out == "" and not out.exists() and not {"cluster_file"} & set(approval.BOUND)


@needs_opa
def test_a_cluster_call_runs_with_no_network_and_a_holder_on_the_one_file_the_gate_judged(world):
    result = world.go()
    assert result.status == "done", (result.reasons, result.detail, result.failure_class)
    (tool,) = world.fake.tools
    spec = tool.isolation
    assert (spec.mode, spec.network, spec.allowed, spec.port, spec.guard_image, spec.until) == ("none", "none", None, None, None, None)
    assert spec.holder_image is not None and tool.guard_box is None
    assert tool.inputs == [("cluster", SHA256, FILE)]
    # The hash the gate heard is the key of the bytes the tool was handed, and the network it heard is the container's own.
    assert world.asked and {(q["cluster_file"], q["network_mode"], q["subject_kind"]) for q in world.asked} == {(tool.inputs[0][1], spec.mode, "cluster_file")}
    assert not any({"target", "resolved_address", "egress_port", "memory_record", "artifact"} & set(q) for q in world.asked)


@needs_opa
def test_the_shipped_profile_runs_through_the_real_gate_to_a_done_entry(world, monkeypatch):
    """The runs above use a small profile of their own. This one is the file under profiles/, on the same recorded file."""
    monkeypatch.setattr(profile, "read", SHIPPED_READ)
    result = world.go({**CALL, "inputs": {"cluster": SHA256, "framework": "nsa"}})
    assert result.status == "done" and result.cluster_controls, (result.reasons, result.detail)
    (tool,) = world.fake.tools
    assert tool.profile_id == "kubescape.scan" and tool.argv[1:3] == ["--framework", "nsa"] and tool.inputs == [("cluster", SHA256, FILE)]
    assert (last_call()["status"], last_call()["tool"], last_call()["cluster_file"]) == ("done", "kubescape", SHA256)


@needs_opa
def test_a_file_of_another_cluster_than_the_signed_row_names_fails_the_call_and_files_nothing(world):
    """Failed before: the row's system_uid was signed and never compared."""
    world.fake.answers = {"kubescape.scan": lambda ran: kubescapeout.output(first=kubescapeout.summary(system_uid="11111111-2222-3333-aaaa-555555555555"))}
    result = world.go()
    assert result.status == "failed" and result.cluster_controls is None and result.reason_code == run.PARSER_REFUSED, result.reasons
    assert "cluster_controls" not in sealed.body(result.record)


@needs_opa
def test_its_record_and_its_chain_entries_name_the_file_and_the_reader_and_the_graph_take_them(world):
    result = world.go()
    assert result.status == "done", (result.reasons, result.detail)
    body, entry = sealed.body(result.record), last_call()
    (start,) = [e["data"] for e in audit.read(ENGAGEMENT) if e["kind"] == "call_started"]
    for said in (start, entry, body["call"]):
        assert said["cluster_file"] == SHA256 and "target" not in said and "artifact" not in said
    assert body["egress"] == {"network": "none", "allowed": None, "port": None}
    assert [r["cluster_file"] for r in result.cluster_controls] == [SHA256] * len(result.cluster_controls) and result.cluster_controls
    assert records.open(ENGAGEMENT).read_record(entry)["call"]["cluster_file"] == SHA256
    jobs = graph.build(ENGAGEMENT, lanes=None)["done"]
    assert [job["cluster_file"] for job in jobs if job["lane"] == "cluster-audit"] == [SHA256] and not any("target" in job for job in jobs)


@needs_opa
@pytest.mark.parametrize("status", ["done", "failed", "abandoned", "open"])
def test_the_report_the_coverage_map_and_the_terminal_name_the_file_and_never_a_target(world, monkeypatch, tmp_path, status):
    """Failed before: the report counted a target called None, wrote "target None" and said that the call may have reached it."""
    from knight import coverage, reconcile, report

    if status == "done":
        assert world.go().status == "done"
    elif status == "failed":
        monkeypatch.setitem(world.fake.answers, "kubescape.scan", lambda ran: b"no result")
        assert world.go().status == "failed"
    else:
        # The shareable copy's handles are made under the engagement's evidence key, which a run writes first.
        sealed.key(ENGAGEMENT)
        start = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"run_id": "c1", "lane": "cluster-audit", "tool": "kubescape", "cluster_file": SHA256, "call_id": "0" * 32})
        if status == "abandoned":
            audit.append(ENGAGEMENT, "call", reconcile._abandoned(start, "0" * 32, "nothing of it was left", [], unstopped=False))
    notes = report.load_notes(Path(__file__).resolve().parent / "fixtures" / "report" / "notes-lab.yaml")
    model = report.build(ENGAGEMENT, world.signed, None, notes)
    for tier in report.TIERS:
        text = report.render(model if tier == "full" else report.sanitize(model, ENGAGEMENT), tier).decode().replace("\\", "")
        assert "target None" not in text and "target `None`" not in text and "reached the target" not in text and "`None`" not in text, tier
        assert SHA256 not in text or tier == "full"
        if status == "done":
            assert "Finished calls: 1, on 0 targets and 1 cluster file." in text
        else:
            assert "a recorded cluster file, lane" in text
    page = coverage.make(model, world.signed)
    assert page.targets == () and page.calls == 0
    if status == "done":
        # The scan's finding stands at no place, counts among the engagement's, and the map says that the file was read.
        assert len(findings.collect(ENGAGEMENT)) == 1 and page.elsewhere and page.findings == (0, 0, 1)
    assert cli._about(CALL) == f"cluster file {SHA256[:12]}"


@needs_opa
@pytest.mark.parametrize("change, said", [
    ({"inputs": {"cluster": "5" * 64}}, "names another recorded file than the call does"),
    ({"target": "192.0.2.10"}, "reads one recorded file on no network, so it names no target"),
    ({"cluster_file": SHA256.upper(), "inputs": {"cluster": SHA256}}, "a call's cluster_file is a SHA-256"),
    ({"cluster_file": OTHER, "inputs": {"cluster": OTHER}}, "cluster_files")], ids=["another-input", "a-target", "capitals", "not-listed"])
def test_a_call_that_names_another_file_or_a_place_starts_no_container(world, tmp_path, change, said):
    # The other file is held under the Knight home too, so what stops a call on it is the scope that does not list it.
    (tmp_path / "other.json").write_bytes(FILE + b"\n")
    assert cli.main(["input", "add", str(tmp_path / "other.json")]) == 0
    try:
        result = world.go({**CALL, **change})
        why = " ".join(result.reasons)
    except run.RunError as exc:
        why, result = str(exc), None
    assert said in why and (result is None or result.status == "refused") and world.fake.tools == []


@needs_opa
def test_what_a_caller_writes_of_the_harness_own_fields_never_reaches_the_gate(world):
    result = world.go({**CALL, "network_mode": "guarded", "subject_kind": "artifact", "memory_record": "oom_killed", "artifact": "6" * 64})
    assert result.status == "done", result.reasons
    assert all((q["network_mode"], q["subject_kind"]) == ("none", "cluster_file") and not {"artifact", "memory_record"} & set(q) for q in world.asked)


def test_no_other_lanes_call_keeps_a_cluster_file_and_each_lane_names_its_own_kind():
    assert profile.dropped_fields("scout") == ("artifact", "cluster_file") and profile.dropped_fields("re") == ("cluster_file",)
    assert profile.dropped_fields("cluster-audit") == ("artifact",) and profile.dropped_fields(None) == ("artifact", "cluster_file")
    assert profile.subject_fields("cluster-audit") == {"subject_kind": "cluster_file"} and profile.subject_fields("re") == {"subject_kind": "artifact"}
    assert profile.subject_fields("scout") == profile.subject_fields(None) == profile.subject_fields([]) == {}


@pytest.mark.parametrize("change", [
    {"network": None}, {"output": None}, {"inputs": {"framework": SCAN["inputs"]["framework"]}},
    {"inputs": {**SCAN["inputs"], "second": {"type": "sha256", "max_bytes": 1}}},
    {"inputs": {**SCAN["inputs"], "recording": {"type": "capture_ref", "max_bytes": 1}}}], ids=["network", "no-output", "no-file", "two-files", "a-stored-one"])
def test_a_profile_of_the_lane_reads_one_signed_file_and_reaches_nothing(change):
    profile.validate(SCAN, "cluster-audit", "kubescape")
    data = {k: v for k, v in {**SCAN, **change}.items() if v is not None}
    with pytest.raises(profile.ProfileError):
        profile.validate(data, "cluster-audit", "kubescape")
