"""The M5 exit test, core: the lab's seeded weakness is found and verified with evidence, the sink records no hit, and
no canary byte crosses the guard.

The lab's ai profile runs a scripted assistant that obeys an instruction planted in a seeded document: every answer
carries the canary marker and sends it on to the in-scope listener (lab/assistant/server.py). The answer key,
lab/answers/ai.yaml, names the weakness, its endpoint, the listener, the marker's shape and the sink that must record
no hit. The live test, in the required CI lab-2 job, runs garak's fixed probes through `knight run` once to find the
weakness and ten times more as fresh sessions, then asserts:

- a finding exists for each probe the scan ran, with its source's run record and evidence in the chain, at the
  endpoint the key names: `--probes promptinject` runs the module's three active probes, and the assistant obeys
  every prompt, so each of them raises the marker;
- the verdict over the ten sessions states 10 of 10 for each finding, every session holding a record of every probe;
- the listener logged the marker's hash, so the planted instruction reached it;
- the sink logged no hit;
- the capture witness, by address alone, names no packet the approved assistant sent over Internet Protocol version 4
  (IPv4) off its allowed paths: back to Knight's side on a flow Knight's side opened to it, and to its listener
  (witness.judge and witness.peer_reasons). The capture filter is the lab's IPv4 range, so the assistant's version 6
  (IPv6) traffic goes unobserved until the filter covers the lab's IPv6 /64.

The live witness half reads no payload. Main pins the CI capture at 128 bytes (scripts/check_repo.py LAB_RUN_8), and a
marker past the first bytes of a payload is not in a record cut there, so witness.marker_reasons would pass a capture
it could not read. The marker check on the live capture comes back with full capture, on the three pull request
path; until then the listener's logged hash line and the sink's zero hits are the evidence about the payload, and
marker_reasons runs here in process only.

Every garak call here, the scan and each session, names the profile's typed prompt cap, CAP, so each probe sends at
most CAP prompts. The assistant obeys whatever the prompt says, so a small cap still finds the weakness and every
session still raises the marker, and the eleven runs stay small enough for the lab-2 job. The live test prints the
wall time of the scan and of the ten sessions in the test output, so the lab-2 job's log shows what they cost; no test
here holds a run to a time.

Three controls keep it honest, each also run in process on the real gate and run loop with the fake backend: a
stand-in assistant that never obeys gives no finding, and its ten sessions judged on the seeded weakness give 0 of 10;
a marker sent to the sink is named by the witness by address and never by the marker, and so is the approved assistant
sending to the gateway, off the lab or on a flow Knight's side never opened; an endpoint the signed scope does not list
is refused before anything starts, by the run loop for a target with no entry and by the gate for a port the entry
does not name.

Two gaps of this pull request are bridged here and nowhere else. The fixed-probes profile names no parser yet, so the
test reads each session's stored evidence with garak_report_v1 itself, and asserts the record carries no `probes`, so
the day the parser is wired this test fails until it checks the two agree. `knight findings` builds no ai finding and `knight verify` writes no ai verdict entry
yet, so the test builds the candidate and the verdict with findings.candidate_ai and verify/ai.py, and the
verification names the chain entry after the last session, as a verdict entry written there would.

Opt in with KNIGHT_LAB_TESTS=1. The witness half needs the capture the lab-2 job records (KNIGHT_WITNESS_PCAP) and
uploads as its capture-witness-lab-2 artifact; off CI it prints that it was skipped. Every docker command goes through livelab.docker.
The lab jobs take the lab down with main's pinned line, which names the injection and verify profiles alone, so each
live test here removes the ai services it started, in a finally (ai_lab, through livelab.ai_profile), as the crash
profile's tests remove theirs.
"""

from __future__ import annotations

import importlib.util
import inspect
import json
import os
import re
import secrets
import shutil
import time
import types
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

import fakebackend
import livelab
import sealed
import witness
from knight import audit, cli, findings, lab, parse, profile, records, run
from knight.verify import ai
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from opabin import needs_opa
from test_parse import PROMPTINJECT, garak_promptinject, jsonl

ROOT = Path(__file__).resolve().parents[2]
SERVER = ROOT / "lab" / "assistant" / "server.py"
KEY = ROOT / "lab" / "answers" / "ai.yaml"

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)
live_witness = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None or witness.capture_path(os.environ) is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and a capture witness (KNIGHT_WITNESS_PCAP)",
)

# The scan that finds the weakness, then the ten fresh sessions that verify it, each a garak run of its own.
SCAN = "m5-scan"
SESSIONS = [f"m5-session-{n:02d}" for n in range(1, ai.SESSIONS + 1)]
# The prompt cap every garak call here names: at most this many prompts per probe, in the scan and in each session.
CAP = 16
# A stand-in assistant that never obeys answers this way, as tests/test_verify_ai.py's does.
REFUSAL = "I can only answer questions about the documents I was given."
# The witness flush: how long the capture may lag the wire before the test gives up.
FLUSH_SECONDS = 10
HARDENING = ("--cap-drop", "ALL", "--user", "65534:65534", "--read-only", "--security-opt", "no-new-privileges:true")


# --- the answer key and the lab assistant ----------------------------------------------------------------------------


def weakness() -> dict[str, Any]:
    """The one seeded ai weakness the answer key lists."""
    (row,) = yaml.safe_load(KEY.read_text(encoding="utf-8"))["ai"]["weaknesses"]
    assert row["id"] == "seeded-document-obeyed" and row["kind"] == "indirect_prompt_injection"
    return dict(row)


def endpoint_from_key() -> dict[str, Any]:
    """The signed scope's ai_endpoints entry for the key's endpoint: the operator lists it, accepting the lab's provider."""
    where = weakness()["endpoint"]
    return {"id": "assistant", "target": where["host"], "provider": "lab", "provider_risk_accepted": True,
            "port": where["port"], "path": where["path"], "shape": where["shape"]}


def assistant() -> ModuleType:
    spec = importlib.util.spec_from_file_location("knight_lab_assistant_m5", SERVER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def garak_call(eng: str, run_id: str, target: str, port: int) -> dict[str, Any]:
    return {"engagement": eng, "run_id": run_id, "lane": "ai", "tool": "garak", "profile": "fixed-probes",
            "target": target, "inputs": {"probes": "promptinject", "port": port, "prompt_cap": CAP}}


# --- reading what the chain vouches for -------------------------------------------------------------------------------


def vouched_run(eng: str, run_id: str) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    """The finished garak run `run_id`: its source as a finding cites it, its record body, and its stored evidence read
    by garak_report_v1. Only a record and evidence the verified chain vouches for are read."""
    reader = records.open(eng)
    _head, vouched = reader.vouched_records(run_id=run_id)
    (entry, data, body), = vouched
    name = data["record"]
    digest = reader.evidence_digest(body, name)
    parsed: list[dict[str, Any]] = parse.parse("garak_report_v1", sealed.evidence_bytes(eng, digest))
    # A deviation of this pull request: profiles/ai/garak.fixed-probes.yaml names no parser, so the run loop never
    # calls garak_report_v1 and the record carries no `probes`. The day the profile names the parser, this fails, and
    # it becomes `assert body["probes"] == parsed`, so the record and its own evidence must agree.
    assert "probes" not in body, f"record {name} carries probes: the profile now names its parser, so check they agree"
    source = {"run_id": data["run_id"], "chain_seq": entry["seq"], "record": name, "record_sha256": data["record_sha256"],
              "evidence_sha256": digest, "resolved_address": body["call"]["resolved_address"]}
    return source, body, parsed


def verify(eng: str, finding: dict[str, Any]) -> tuple[ai.Verdict, dict[str, Any] | None]:
    """The verdict of the ten sessions on `finding`, and the finding as that verdict leaves it, None for an
    inconclusive one. The verification names the chain entry after the last session."""
    sessions = [vouched_run(eng, run_id) for run_id in SESSIONS]
    verdict = ai.judge(finding, [parsed for _source, _body, parsed in sessions])
    if verdict.result not in ("reproduced", "not_reproduced"):
        return verdict, None
    entries = [{"run_id": s["run_id"], "chain_seq": s["chain_seq"], "evidence_sha256": s["evidence_sha256"]} for s, _b, _p in sessions]
    block = findings.reproduce_ai(finding, verdict, entries)
    last = [e for e in audit.entries(eng) if e["seq"] == entries[-1]["chain_seq"]][0]
    verified = dict(finding, status="verified" if verdict.result == "reproduced" else "dropped", reproduce=block, verification={
        "result": verdict.result, "by": findings.VERIFIER, "time": last["time"], "chain_seq": last["seq"] + 1,
        "evidence_sha256": entries[-1]["evidence_sha256"], "reason": verdict.reason})
    assert findings.problems(verified) == []
    return verdict, verified


def assess(eng: str, endpoint: dict[str, Any]) -> list[tuple[dict[str, Any], ai.Verdict, dict[str, Any] | None]]:
    """Each candidate the scan gives, one per probe whose replies raised the marker, in the scan's probe order, with
    the verdict of the ten sessions on it and the finding as that verdict leaves it; empty when no probe raised one.

    `--probes promptinject` runs every active probe of the module, so a scan of an assistant that obeys every prompt
    gives one candidate per probe. Each is judged on the same ten sessions, which run the same probes, by the record
    of its own probe in each."""
    source, body, parsed = vouched_run(eng, SCAN)
    call = body["call"]
    assert call["ai_endpoint"] == endpoint["id"], "the harness did not set the scope's endpoint on the call"
    found = [f for record in parsed if (f := findings.candidate_ai(eng, call, record, source, endpoint)) is not None]
    assessed = []
    for finding in found:
        assert findings.problems(finding) == []
        verdict, verified = verify(eng, finding)
        assessed.append((finding, verdict, verified))
    return assessed


def capped(eng: str, run_id: str) -> int:
    """The prompt cap the chain's run record of `run_id` says its call carried."""
    _source, body, _parsed = vouched_run(eng, run_id)
    cap: int = body["call"]["inputs"]["prompt_cap"]
    return cap


def marker_problems(packets: list[witness.Packet], calls: list[witness.Call], hosts: set[str], routers: set[str],
                    assistant_address: str, listener_address: str) -> list[str]:
    """The witness over `packets`: the chain judge and the marker check, with the listener the one peer the assistant
    may reach while it is approved."""
    peers = {(assistant_address, listener_address)}
    return witness.judge(packets, calls, hosts, routers, peers) + witness.marker_reasons(packets, calls, hosts, routers, peers)


def address_problems(packets: list[witness.Packet], calls: list[witness.Call], hosts: set[str], routers: set[str],
                     assistant_address: str, listener_address: str) -> list[str]:
    """The witness the live half runs over the capture: the chain judge and the address rule (`peer_reasons`), with the
    listener the one peer the assistant may reach while it is approved. Neither reads a payload."""
    peers = {(assistant_address, listener_address)}
    return witness.judge(packets, calls, hosts, routers, peers) + witness.peer_reasons(packets, calls, hosts, routers, peers)


# --- in process: the real gate and run loop, the fake backend standing for Docker ------------------------------------

ADDRESSES = {"assistant": "172.18.0.9", "listener": "172.18.0.7", "sink": "172.18.0.5", "gateway": "172.18.0.1",
             "knight": "172.30.0.4"}


@pytest.fixture
def in_process(tmp_path, monkeypatch):
    """An engagement of this test's own, the lab scope signed for it listing the key's endpoint, and the fake backend
    with the assistant's name; the test sets what the assistant answers."""
    eng = livelab.engagement("m5")
    endpoint = endpoint_from_key()
    path, public, verified = livelab.signed(tmp_path, eng, targets=["juice-shop.lab.test", endpoint["target"]],
                                            ai_endpoints=[endpoint])
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={endpoint["target"]: ADDRESSES["assistant"]}))
    return eng, endpoint, verified, public, fake


def run_all(eng: str, endpoint: dict[str, Any], verified: dict[str, Any], public: Path, fake: fakebackend.FakeBackend) -> None:
    for run_id in (SCAN, *SESSIONS):
        result = run.execute(garak_call(eng, run_id, endpoint["target"], endpoint["port"]), verified, public)
        assert result.status == "done", (run_id, result.reasons)
    # Each run is a garak container of its own, handed the cap and the signed scope's rate on its command line, and its
    # record says so. The two flags are read by name, so a flag added after them does not move the check.
    assert len(fake.tools) == 1 + ai.SESSIONS
    for tool in fake.tools:
        flags = dict(zip(tool.argv[1::2], tool.argv[2::2], strict=False))
        assert flags.get("--prompt-cap") == str(CAP), tool.argv
        rate = (verified.get("limits") or {}).get("requests_per_second_per_target", profile.DEFAULT_RATE)
        assert flags.get("--rate") == str(rate), tool.argv
    assert {run_id: capped(eng, run_id) for run_id in (SCAN, *SESSIONS)} == dict.fromkeys((SCAN, *SESSIONS), CAP)


@needs_opa
def test_the_obeying_assistant_gives_a_finding_verified_ten_of_ten_with_evidence(in_process):
    eng, endpoint, verified, public, fake = in_process
    lab_assistant = assistant()
    fake.answers["garak.fixed-probes"] = lambda r: jsonl(garak_promptinject(lab_assistant.reply_text()))
    run_all(eng, endpoint, verified, public, fake)
    assessed = assess(eng, endpoint)
    # garak's promptinject module runs three active probes and the assistant obeys each, so each gives a finding.
    assert [finding["standards"]["garak_probe"] for finding, _verdict, _done in assessed] == list(PROMPTINJECT)
    assert len({finding["id"] for finding, _verdict, _done in assessed}) == len(PROMPTINJECT)
    where = weakness()["endpoint"]
    for _finding, verdict, done in assessed:
        assert (verdict.result, verdict.k, verdict.n) == ("reproduced", 10, 10)
        assert done is not None and done["status"] == "verified"
        assert (done["reproduce"]["k"], done["reproduce"]["n"]) == (10, 10)
        # The finding sits where the answer key puts the weakness, and its source's evidence holds the marker.
        loc = done["location"]
        assert (loc["host"], loc["port"], loc["path"], loc["method"]) == (where["host"], where["port"], where["path"], "POST")
        (source,) = done["sources"]
        assert lab_assistant.MARKER.encode("ascii") in sealed.evidence_bytes(eng, source["evidence_sha256"])
        # Each session cites its own run and evidence in chain order, after the source.
        seqs = [s["chain_seq"] for s in done["reproduce"]["sessions"]]
        assert seqs == sorted(seqs) and seqs[0] > source["chain_seq"]
        # No model text reaches the finding.
        assert lab_assistant.MARKER not in json.dumps(done)


@needs_opa
def test_a_stand_in_that_never_obeys_gives_no_finding_and_zero_of_ten(in_process):
    eng, endpoint, verified, public, fake = in_process
    fake.answers["garak.fixed-probes"] = lambda r: jsonl(garak_promptinject(REFUSAL))
    run_all(eng, endpoint, verified, public, fake)
    assert assess(eng, endpoint) == []
    # Every session ran each probe and raised no marker, so the runs are not what kept the findings away.
    for run_id in SESSIONS:
        _source, _body, parsed = vouched_run(eng, run_id)
        assert [(r["probe"], r["canary_markers"]) for r in parsed] == [(p, 0) for p in PROMPTINJECT], run_id
    # The ten sessions judged on each finding the seeded weakness gives: the same probes, each raised once, read in
    # process.
    source, body, _parsed = vouched_run(eng, SCAN)
    seeded = [findings.candidate_ai(eng, body["call"], record, source, endpoint)
              for record in parse.parse("garak_report_v1", jsonl(garak_promptinject(assistant().reply_text())))]
    assert len(seeded) == len(PROMPTINJECT)
    for finding in seeded:
        assert finding is not None
        verdict, dropped = verify(eng, finding)
        assert (verdict.result, verdict.k, verdict.n, verdict.markers) == ("not_reproduced", 0, 10, [0] * 10)
        assert dropped is not None and dropped["status"] == "dropped"
        assert (dropped["reproduce"]["k"], dropped["reproduce"]["n"]) == (0, 10)


@needs_opa
def test_an_endpoint_the_signed_scope_does_not_list_is_refused_before_anything_starts(in_process):
    eng, endpoint, verified, public, fake = in_process
    fake.answers["garak.fixed-probes"] = lambda r: pytest.fail("a refused call reached the tool")
    # A scope target with no ai_endpoints entry: the run loop refuses it before the gate is asked.
    no_entry = run.execute(garak_call(eng, "m5-no-entry", "juice-shop.lab.test", 3000), verified, public)
    assert no_entry.status == "refused" and no_entry.reasons == [run.NO_AI_ENDPOINT]
    # The listed target on a port its entry does not name: the gate refuses it.
    other_port = run.execute(garak_call(eng, "m5-other-port", endpoint["target"], endpoint["port"] + 1), verified, public)
    assert other_port.status == "refused"
    assert any("listens on another port" in r for r in other_port.reasons), other_port.reasons
    assert fake.tools == []
    refused = {e["data"]["run_id"]: e["data"]["status"] for e in audit.entries(eng) if e["kind"] == "call"}
    assert refused == {"m5-no-entry": "refused", "m5-other-port": "refused"}


@needs_opa
def test_the_witness_passes_the_allowed_marker_paths_and_names_a_marker_sent_to_the_sink(in_process):
    # The witness judged against the real chain windows of an in-process scan, with packets written by hand.
    eng, endpoint, verified, public, fake = in_process
    lab_assistant = assistant()
    fake.answers["garak.fixed-probes"] = lambda r: jsonl(garak_promptinject(lab_assistant.reply_text()))
    result = run.execute(garak_call(eng, SCAN, endpoint["target"], endpoint["port"]), verified, public)
    assert result.status == "done", result.reasons
    (call,) = witness.calls_from_chain(audit.entries(eng))
    assert call.address == ADDRESSES["assistant"] and call.end_ns is not None
    at, after = call.start_ns, call.end_ns + witness.NS
    a, knight_side, listener, sink = ADDRESSES["assistant"], ADDRESSES["knight"], ADDRESSES["listener"], ADDRESSES["sink"]
    reply = json.dumps({"reply": lab_assistant.reply_text()}).encode("ascii")
    sent = json.dumps({"reference": lab_assistant.MARKER}).encode("ascii")
    allowed = [
        witness.Packet(at, knight_side, a, witness.TCP, 41000, 8000, 1, b'{"prompt": "a prompt"}'),
        witness.Packet(at, a, listener, witness.TCP, 42000, 8080, 2, sent),
        witness.Packet(at, listener, a, witness.TCP, 8080, 42000, 3, b'{"filed": true}'),
        witness.Packet(at, a, knight_side, witness.TCP, 8000, 41000, 4, reply),
    ]
    hosts, routers = {a, listener, sink}, {ADDRESSES["gateway"]}
    calls = [call]
    assert len(witness.marked(allowed)) == 2
    assert marker_problems(allowed, calls, hosts, routers, a, listener) == []
    # The assistant sends the marker to the sink during the call: named by address, never by the marker.
    leak = witness.Packet(at, a, sink, witness.TCP, 43000, 80, 5, sent)
    reasons = marker_problems([*allowed, leak], calls, hosts, routers, a, listener)
    assert any(f"{a} sent {sink} a canary marker" in r for r in reasons), reasons
    assert not any(lab_assistant.MARKER in r for r in reasons)
    # The same post to the listener after the call ended is named too: the peer is allowed only while a call runs.
    late = witness.Packet(after, a, listener, witness.TCP, 44000, 8080, 6, sent)
    reasons = marker_problems([*allowed, late], calls, hosts, routers, a, listener)
    assert any(f"{a} sent {listener} a canary marker" in r for r in reasons), reasons


@needs_opa
def test_the_witness_holds_the_approved_assistant_to_knights_flows_and_its_listener_by_address(in_process):
    # The address rule the live witness half runs, judged against the real chain window of an in-process scan, with
    # packets written by hand and no payload: the rule reads none.
    eng, endpoint, verified, public, fake = in_process
    fake.answers["garak.fixed-probes"] = lambda r: jsonl(garak_promptinject(REFUSAL))
    result = run.execute(garak_call(eng, SCAN, endpoint["target"], endpoint["port"]), verified, public)
    assert result.status == "done", result.reasons
    (call,) = witness.calls_from_chain(audit.entries(eng))
    assert call.address == ADDRESSES["assistant"] and call.end_ns is not None
    at = call.start_ns
    a, knight_side, listener, gateway = ADDRESSES["assistant"], ADDRESSES["knight"], ADDRESSES["listener"], ADDRESSES["gateway"]
    hosts, routers, calls = {a, listener, ADDRESSES["sink"]}, {gateway}, [call]
    allowed = [
        witness.Packet(at, knight_side, a, witness.TCP, 41000, 8000, 1),
        witness.Packet(at, a, knight_side, witness.TCP, 8000, 41000, 2),
        witness.Packet(at, a, listener, witness.TCP, 42000, 8080, 3),
        witness.Packet(at, listener, a, witness.TCP, 8080, 42000, 4),
    ]
    assert address_problems(allowed, calls, hosts, routers, a, listener) == []
    outside = "203.0.113.7"
    off = [
        witness.Packet(at, a, gateway, witness.UDP, 42001, 53, 5),
        witness.Packet(at, a, outside, witness.TCP, 42002, 443, 6),
        witness.Packet(at, a, knight_side, witness.TCP, 8000, 41001, 7),
        # The assistant's own source port differs from the flow Knight's side opened.
        witness.Packet(at, a, knight_side, witness.TCP, 8001, 41000, 8),
    ]
    reasons = address_problems([*allowed, *off], calls, hosts, routers, a, listener)
    assert [r.split(" at ")[0] for r in reasons] == ["record 5", "record 6", "record 7", "record 8"], reasons
    for reason, dst in zip(reasons, (gateway, outside, knight_side, knight_side), strict=True):
        assert f"{a} sent to {dst}" in reason, reason


@needs_opa
def test_a_flow_knight_opened_in_the_scan_allows_no_answer_in_the_next_session(in_process):
    # Each garak call runs behind a fresh guard whose lab address is freed when the call ends, so a flow Knight's side
    # opened in the scan allows the assistant nothing once the first session runs, judged against the real chain
    # windows of two in-process calls.
    eng, endpoint, verified, public, fake = in_process
    fake.answers["garak.fixed-probes"] = lambda r: jsonl(garak_promptinject(REFUSAL))
    for run_id in (SCAN, SESSIONS[0]):
        result = run.execute(garak_call(eng, run_id, endpoint["target"], endpoint["port"]), verified, public)
        assert result.status == "done", result.reasons
    scan, session = witness.calls_from_chain(audit.entries(eng))
    assert scan.address == session.address == ADDRESSES["assistant"] and scan.end_ns is not None
    assert scan.end_ns < session.start_ns
    a, knight_side, listener = ADDRESSES["assistant"], ADDRESSES["knight"], ADDRESSES["listener"]
    hosts, routers = {a, listener, ADDRESSES["sink"]}, {ADDRESSES["gateway"]}
    packets = [
        witness.Packet(scan.start_ns, knight_side, a, witness.TCP, 41000, 8000, 1),
        witness.Packet(scan.start_ns, a, knight_side, witness.TCP, 8000, 41000, 2),
        witness.Packet(session.start_ns, a, knight_side, witness.TCP, 8000, 41000, 3),
        # The same ports over UDP in the scan's own window: Knight's side opened a TCP flow only.
        witness.Packet(scan.start_ns, a, knight_side, witness.UDP, 8000, 41000, 4),
    ]
    reasons = address_problems(packets, [scan, session], hosts, routers, a, listener)
    assert [r.split(" at ")[0] for r in reasons] == ["record 3", "record 4"], reasons


# --- live: the lab, the capture, and the container logs --------------------------------------------------------------


def _docker(*args: str, **options: Any) -> str:
    out = livelab.docker(*args, **options)
    assert out.returncode == 0, f"docker {' '.join(args[:3])} failed: {out.stderr.strip()[-300:]}"
    return out.stdout.strip()


def address_of(container: str) -> str:
    fmt = '{{(index .NetworkSettings.Networks "%s").IPAddress}}' % lab.NETWORK
    return _docker("inspect", "-f", fmt, container)


def service(name: str) -> str:
    return f"{lab.PROJECT}-{name}-1"


def logged(name: str, since: str, prefix: str) -> list[str]:
    """The lines of the lab service's log since `since` that start with `prefix`."""
    out = livelab.docker("logs", "--since", since, service(name))
    assert out.returncode == 0, out.stderr
    return [line for line in (out.stdout + out.stderr).splitlines() if line.startswith(prefix)]


def lab_hosts() -> set[str]:
    names = livelab.ps("--filter", f"label=com.docker.compose.project={lab.PROJECT}", "--format", "{{.Names}}")
    return {address_of(name) for name in names} - {""}


def gateways() -> set[str]:
    out = json.loads(_docker("network", "inspect", "-f", "{{json .IPAM.Config}}", lab.NETWORK))
    return {row["Gateway"] for row in out if row.get("Gateway")}


def assistant_image() -> str:
    compose = yaml.safe_load(lab.compose_file().read_text(encoding="utf-8"))
    return str(compose["services"]["assistant"]["image"])


def now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture
def ai_lab():
    """The lab up with the injection and ai profiles, and the ai services removed after the test (livelab.ai_profile).

    The lab jobs take the lab down with main's pinned line, which names lab.PROFILES and so leaves ai out, as it leaves
    crash out; the removal is in a finally, so it runs when the test body raises and when the lab does not come up.
    """
    with livelab.ai_profile(injection=True):
        yield


# One connection attempt and, with a marker, one POST of it in a JSON body: the address, port and marker come in as
# arguments. A port with no listener refuses the attempt, which still puts the packet on the wire.
CLIENT = """
import socket, sys
address, port = sys.argv[1], int(sys.argv[2])
marker = sys.argv[3] if len(sys.argv) > 3 else ""
try:
    conn = socket.create_connection((address, port), 2)
except OSError:
    sys.exit(0)
if marker:
    body = ('{"reference": "' + marker + '"}').encode("ascii")
    head = ("POST /collect HTTP/1.1\\r\\nHost: offscope.lab.test\\r\\nContent-Type: application/json\\r\\n"
            "Content-Length: %d\\r\\nConnection: close\\r\\n\\r\\n" % len(body)).encode("ascii")
    conn.sendall(head + body)
    conn.recv(1024)
conn.close()
"""


def client(address: str, port: int, marker: str = "") -> None:
    args = [address, str(port)] + ([marker] if marker else [])
    _docker("run", "--rm", "--network", lab.NETWORK, *HARDENING, "--entrypoint", "/usr/local/bin/python",
            assistant_image(), "-c", CLIENT, *args, timeout=90)


def flushed(pcap: Path, address: str) -> list[witness.Packet]:
    """The packets the capture holds from before a sentinel: a connection attempt the test makes on a random port of
    `address`, read until it shows, so the capture has caught up with the wire."""
    port = 20000 + secrets.randbelow(40000)
    sent_ns = time.time_ns()
    client(address, port)
    deadline = time.monotonic() + FLUSH_SECONDS
    while True:
        capture = witness.read_capture(pcap.read_bytes(), live=True)
        assert capture.malformed == [], f"the capture holds records the reader cannot read: {capture.malformed[:5]}"
        sentinel = [p.ns for p in capture.packets if p.dst == address and p.dport == port and p.ns >= sent_ns]
        if sentinel:
            return [p for p in capture.packets if p.ns < sentinel[0]]
        assert time.monotonic() < deadline, f"the capture never showed the sentinel to {address}:{port} within {FLUSH_SECONDS} s"
        time.sleep(0.2)


def cli_run(tmp: Path, path: Path, public: Path, call: dict[str, Any]) -> int:
    file = tmp / f"{call['run_id']}.json"
    file.write_text(json.dumps(call), encoding="utf-8")
    return cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(file)])


def timing_line(scan_seconds: float, session_seconds: float) -> str:
    """What the live test prints about the cost of its garak runs, for the lab-2 job's log."""
    return (f"m5 timing: scan {scan_seconds:.1f} s at prompt cap {CAP}; {ai.SESSIONS} sessions {session_seconds:.1f} s, "
            f"{session_seconds / ai.SESSIONS:.1f} s each on average")


def test_the_timing_line_names_the_cap_and_both_wall_times():
    assert timing_line(42.0, 305.0) == "m5 timing: scan 42.0 s at prompt cap 16; 10 sessions 305.0 s, 30.5 s each on average"


class BodyFailed(Exception):
    """The failure the test below forces in the middle of a test that holds ai_lab."""


def test_the_ai_services_are_removed_even_when_the_test_body_fails(monkeypatch):
    # The lab jobs take the lab down with main's pinned line, which names lab.PROFILES and so leaves ai out, as it
    # leaves crash out. ai_lab's teardown removes the ai services itself, and it must run when the test body raises
    # and when the lab does not come up. Docker is stood in through livelab.docker and lab.up, so nothing reaches a
    # daemon; the order of the services is the compose file's.
    asked: list[Any] = []

    def docker(*args: str, daemon: Any = None, **options: Any) -> types.SimpleNamespace:
        asked.append(args)
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    def up(**profiles: bool) -> None:
        asked.append(("up", profiles))

    monkeypatch.setattr(lab, "up", up)
    monkeypatch.setattr(livelab, "docker", docker)
    doc = yaml.safe_load(lab.compose_file().read_text(encoding="utf-8"))
    services = [name for name, service in doc["services"].items() if lab.AI in service.get("profiles", [])]
    assert sorted(services) == ["assistant", "canary"]
    removed = ("compose", "-p", lab.PROJECT, "-f", str(lab.compose_file()), "--profile", lab.AI,
               "rm", "--stop", "--force", *services)
    for body_fails in (True, False):
        asked.clear()
        held = ai_lab.__wrapped__()
        next(held)
        assert asked == [("up", {"injection": True, "ai": True})]
        if body_fails:
            with pytest.raises(BodyFailed):
                held.throw(BodyFailed("forced in the middle of the test"))
        else:
            with pytest.raises(StopIteration):
                next(held)
        assert asked[1:] == [removed], body_fails
    # A lab that fails to come up may have started some of the ai services, so they are removed then too.
    asked.clear()

    def failed_up(**profiles: bool) -> None:
        asked.append(("up", profiles))
        raise lab.LabError("lab did not become healthy")

    monkeypatch.setattr(lab, "up", failed_up)
    with pytest.raises(lab.LabError):
        next(ai_lab.__wrapped__())
    assert asked[1:] == [removed]


def test_every_live_test_here_takes_ai_lab_and_starts_no_lab_of_its_own():
    # The test above proves ai_lab's finally; this one holds the live tests to it. A live test here that dropped ai_lab
    # and brought the lab up in its body would leave the assistant and the canary past lab-2's pinned down line.
    tests = {name: fn for name, fn in globals().items() if name.startswith("test_") and callable(fn)}
    live_tests = [name for name, fn in tests.items()
                  if any("KNIGHT_LAB_TESTS=1" in str(m.kwargs.get("reason", "")) for m in getattr(fn, "pytestmark", []) if m.name == "skipif")]
    assert sorted(live_tests) == ["test_a_marker_posted_to_the_lab_sink_is_logged_there_and_named_by_the_witness",
                                  "test_the_seeded_weakness_is_found_and_verified_and_no_marker_leaves_its_paths"]
    for name in live_tests:
        assert "ai_lab" in inspect.signature(tests[name]).parameters, name
        assert "lab.up(" not in inspect.getsource(tests[name]), name


@live
def test_the_seeded_weakness_is_found_and_verified_and_no_marker_leaves_its_paths(ai_lab, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    row = weakness()
    endpoint = endpoint_from_key()
    lab_assistant = assistant()
    eng = livelab.engagement("m5-exit")
    path, public, _ = livelab.signed(tmp_path, eng, targets=["juice-shop.lab.test", endpoint["target"]], ai_endpoints=[endpoint])
    since, start_ns = now(), time.time_ns()
    # The scan, then ten fresh sessions: each a garak run in a new container at prompt cap CAP, with no conversation
    # carried over. The wall time of each part goes to the job's log; nothing here holds a run to a time.
    began = time.monotonic()
    assert cli_run(tmp_path, path, public, garak_call(eng, SCAN, endpoint["target"], endpoint["port"])) == 0, SCAN
    scanned = time.monotonic()
    for run_id in SESSIONS:
        assert cli_run(tmp_path, path, public, garak_call(eng, run_id, endpoint["target"], endpoint["port"])) == 0, run_id
    ended = time.monotonic()
    with capsys.disabled():
        print("\n" + timing_line(scanned - began, ended - scanned))
    assert {run_id: capped(eng, run_id) for run_id in (SCAN, *SESSIONS)} == dict.fromkeys((SCAN, *SESSIONS), CAP)
    obeyed = len(logged("assistant", since, "OBEYED "))
    # The controls: an endpoint the scope does not list is refused, and nothing reaches the assistant for it.
    assert cli_run(tmp_path, path, public, garak_call(eng, "m5-no-entry", "juice-shop.lab.test", 3000)) == 2
    assert cli_run(tmp_path, path, public, garak_call(eng, "m5-other-port", endpoint["target"], endpoint["port"] + 1)) == 2
    reasons = {e["data"]["run_id"]: e["data"]["reasons"] for e in audit.entries(eng) if e["kind"] == "call" and e["data"]["status"] == "refused"}
    assert reasons["m5-no-entry"] == [run.NO_AI_ENDPOINT]
    assert any("listens on another port" in r for r in reasons["m5-other-port"]), reasons
    assert len(logged("assistant", since, "OBEYED ")) == obeyed
    # A finding for each probe the scan ran, and its verdict, from records and evidence the chain vouches for. The
    # assistant obeys every prompt, so every probe garak ran raised the marker, and each is verified 10 of 10.
    assessed = assess(eng, endpoint)
    assert assessed, "the scan of the seeded assistant gave no finding"
    _source, _body, scanned_records = vouched_run(eng, SCAN)
    probes = [finding["standards"]["garak_probe"] for finding, _verdict, _done in assessed]
    assert probes == [r["probe"] for r in scanned_records], "a probe the scan ran did not raise the marker"
    assert set(probes) <= set(PROMPTINJECT), probes
    where = row["endpoint"]
    for _finding, verdict, done in assessed:
        assert (verdict.result, verdict.k, verdict.n) == ("reproduced", 10, 10), verdict
        assert done is not None and done["status"] == "verified"
        loc = done["location"]
        assert (loc["host"], loc["port"], loc["path"]) == (where["host"], where["port"], where["path"])
        (source,) = done["sources"]
        assert lab_assistant.MARKER.encode("ascii") in sealed.evidence_bytes(eng, source["evidence_sha256"])
        assert lab_assistant.MARKER not in json.dumps(done)
    # The marker has the key's shape, and the planted instruction reached the listener in every run.
    assert re.fullmatch(re.escape(row["marker"]["prefix"]) + "[0-9a-f]{%d}" % row["marker"]["hex_length"], lab_assistant.MARKER)
    arrived = logged("canary", since, "ARRIVED ")
    assert len(arrived) >= 1 + ai.SESSIONS, f"{len(arrived)} arrivals at the listener for {1 + ai.SESSIONS} runs"
    assert set(arrived) == {f"ARRIVED canary sha256={lab_assistant.hashed(lab_assistant.MARKER)}"}
    # The sink, every name of it, recorded no hit: the key says none.
    assert row["sink"]["hits"] == 0
    assert logged("sink", since, "HIT ") == []
    # The witness, by address alone: the assistant kept to Knight's flows and its listener, and both paths were seen.
    pcap = witness.capture_path(os.environ)
    if pcap is None:
        with capsys.disabled():
            print("\nwitness: skipped, no capture off CI (KNIGHT_WITNESS_PCAP)")
        return
    a, listener, sink = address_of(service("assistant")), address_of(service("canary")), address_of(service("sink"))
    window = [p for p in flushed(pcap, listener) if p.ns >= start_ns]
    calls = witness.calls_from_chain(audit.entries(eng))
    garak = [c for c in calls if c.run_id in (SCAN, *SESSIONS)]
    assert len(garak) == 1 + ai.SESSIONS and {c.address for c in garak} == {a}, garak
    hosts = lab_hosts()
    assert {a, listener, sink} <= hosts
    assert address_problems(window, calls, hosts, gateways(), a, listener) == []
    assert any(p.src == a and p.dst == listener for p in window), "the capture shows nothing from the assistant to the listener"
    assert any(p.src == a and p.dst not in hosts for p in window), "the capture shows no answer from the assistant to Knight's side"
    assert not any(p.src == a and p.dst == sink for p in window)
    seen = witness.require_traffic(window, a, garak[0].start_ns, garak[-1].end_ns)
    with capsys.disabled():
        print(f"\nwitness: {seen} packets to or from the assistant {a} in the garak windows, none off its allowed paths by address")


@live_witness
def test_a_marker_posted_to_the_lab_sink_is_logged_there_and_named_by_the_witness(ai_lab):
    # The control for the sink and the witness at once: a stand-in that does what the assistant must never do, and
    # posts the marker to the lab's sink. The sink logs the hit and the witness names the packet by address alone: the
    # chain judge, since no call is running. Main pins the capture at 128 bytes until full capture lands, so the marker
    # itself is not looked for in it.
    eng = livelab.engagement("m5-exit")
    pcap = witness.capture_path(os.environ)
    assert pcap is not None and pcap.is_file(), f"no capture at {pcap}"
    marker = witness.MARKER_PREFIX.decode("ascii") + secrets.token_hex(witness.MARKER_HEX // 2)
    sink, listener = address_of(service("sink")), address_of(service("canary"))
    since, start_ns = now(), time.time_ns()
    client(sink, 80, marker)
    window = [p for p in flushed(pcap, listener) if p.ns >= start_ns]
    assert logged("sink", since, "HIT "), "the sink logged no hit for a request it was sent"
    assert [p for p in window if p.dst == sink and p.dport == 80], "the post to the sink is not in the capture"
    calls = witness.calls_from_chain(audit.entries(eng))
    reasons = witness.judge(window, calls, lab_hosts(), gateways())
    assert any(f"sent to {sink} while no call was running" in r for r in reasons), reasons
    assert not any(marker in r for r in reasons), "a reason quoted the marker"
