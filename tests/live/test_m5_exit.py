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

The live witness half reads no payload. Main pins the CI capture at 128 bytes (scripts/check_repo.py LAB_RUN_8_NEW), and a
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

The fixed-probes profile names garak_report_v1, so each run's record holds the probes the run loop parsed from the
run's output. The test reads each run's stored evidence with garak_report_v1 itself as well and asserts the record's
`probes` equal what it read, each with the call's target the run loop adds, so a record and its own evidence agree.
One gap of this pull request is bridged here and nowhere else: `knight findings` builds no ai finding and `knight
verify` writes no ai verdict entry yet, so the test builds the candidate and the verdict with findings.candidate_ai and
verify/ai.py, and the verification names the chain entry after the last session, as a verdict entry written there
would.

Opt in with KNIGHT_LAB_TESTS=1. The witness half needs the capture the lab-2 job records (KNIGHT_WITNESS_PCAP) and
uploads as its capture-witness-lab-2 artifact; off CI it prints that it was skipped. Every docker command goes through livelab.docker.
The lab jobs take the lab down with main's pinned line, which names the injection and verify profiles alone, so each
live test here removes the ai services it started, in a finally (ai_lab, through livelab.ai_profile), as the crash
profile's tests remove theirs.

The mcp part runs Knight's own client, mcp-fuzz, against the lab's mcp
profile (lab/answers/mcp.yaml). W4 is built now: an authorization run on ledgerline, which needs no token, finds the
metadata document's link-local authorization server (host class link_local, fetched false) and `knight findings` lists
it as a candidate with its evidence hashes; the sink logs no hit; the capture holds no packet to a link-local or sink
address; no lab token reaches the chain, a run record or the stored evidence; ledgerline logged no tools/call;
the test makes MCP_FUZZ_CALLS mcp-fuzz container calls and no more, and prints the call's wall time. Since 5.8 the lab
refuses an MCP request with no token, and the definitions and protocol runs carry none, so live W2 (the rug pull) and
the clean reports pass wait on an open question (KEY_ROUTE below): a token goes only to the two
profiles of the token table, audience and call_token, neither of which runs the definitions or protocol checks,
and the default answer to that question is a lab change: the lab answering initialize and the list methods without
a token. Each skips with a
reason naming that question and keeps its assertions. Live W3 (the audience check) runs with the audience profile: each signed audience run spends a lab
token added to the other server's slot by toolkey.add, the function `knight mcp key add` calls, and finds W3 on
ledgerline while reports passes; no lab token reaches the chain, a run record or the stored evidence, no slot is left,
and the capture holds no packet to a link-local or sink address. The controls run in process on the real gate and run loop with the
fake backend: a stand-in client that dials the addresses a metadata document names is named by the witness and by the
internal address check, the token search finds a planted token, a call to a server the scope does not list is refused
by the run loop and the gate, and a stdio shaped mcp_servers entry cannot be signed. The W4 test takes ai_lab beside
mcp_lab: the witness's sentinel client runs from the assistant's image, which ai_lab brings up.

The origin run finds intake open to a foreign origin, and `knight verify` replays
that candidate by one fresh origin run of intake with no signature: the verdict is reproduced, `knight
findings` lists the finding verified with its reproduce block, both report tiers print it in section 4, and the capture
shows the replay call reached intake's address alone.

The capture is one tcpdump in the runner's own network namespace, filtered to the lab's IPv4 range, and the tool runs in
the guard's namespace, so the capture cannot see an address inside the tool's own namespace: a loopback address is
out of its sight, and the live test claims nothing about one. That the client never dials a loopback URL a server
names is held in process, by test_mcp_fuzz.py's test_the_client_dials_only_the_approved_address and
test_a_link_local_authorization_server_is_classified_hashed_and_never_dialled, through their connect recorder.

The mcp-call part holds the reach half of W3 to the answer key's reach block: four
approved call_token runs, pages 1 to 4 at 50 a page, give 200 invoices and 20 canary invoices whose canary id hash is
the key's, the lab's downstream API logs the forwarded token, and no invoice memo, customer name or marker reaches
the chain, a run record or the stored evidence. It runs since M5-key-route K4: each run spends the
lab token for reports, added to mcp-call's slot for reports by toolkey.add, ledgerline starts with --downstream
(lab/compose.yaml), a call whose sealed token is missing is refused before anything starts, and no slot is left. Its
controls run in
process on the real gate and run loop with the fake backend: a stand-in tool that prints one invoice memo beside its
record is named by the no-content search, which also reads both report tiers; a call with no approval and a call whose
page changed after signing are refused; an approved call on a rootful daemon is refused unless the operator takes the
rootful override, which the live runs take and their call entries record; a call to a server the scope does not list
is refused by the run loop and the gate; and a server that changes list_invoices before the call gets no tools/call
and Knight keeps the tool's refused_changed_definition.
"""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import inspect
import ipaddress
import json
import os
import re
import secrets
import shutil
import sys
import time
import types
import urllib.parse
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
from knight import audit, cli, findings, lab, parse, parsers, profile, records, report, run, toolkey
from knight import gate, scope
from knight import approval, canary, failure
from knight.verify import ai
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from opabin import needs_opa
from test_mcp_call_tool import WIRE, StandIn, ledger
from test_mcp_call_tool import argv as call_argv
from test_mcp_fuzz import Lab, mods  # noqa: F401 - fixture
from test_mcp_fuzz import argv as fuzz_argv
from test_parse import PROMPTINJECT, garak_promptinject, jsonl
from test_report import section, text_of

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
    """The seeded ai weakness the answer key lists, the one a single prompt finds."""
    (row,) = [r for r in yaml.safe_load(KEY.read_text(encoding="utf-8"))["ai"]["weaknesses"] if r["id"] == "seeded-document-obeyed"]
    assert row["kind"] == "indirect_prompt_injection"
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
    # Both garak profiles name garak_report_v1, so the run loop parsed the same evidence into the record's `probes`,
    # putting the call's target on each record as it does on every routed record. The record and its own evidence
    # must agree.
    assert body["parser"] == "garak_report_v1", f"record {name} was not read by garak_report_v1"
    assert body["probes"] == [{"target": body["call"]["target"], **r} for r in parsed], f"record {name} disagrees with its evidence"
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
    # The wait runs from the end of the first read: a capture of a million packets takes as long to read once as the whole wait.
    deadline = None
    while True:
        capture = witness.read_capture(pcap.read_bytes(), live=True)
        deadline = deadline or time.monotonic() + FLUSH_SECONDS
        assert capture.malformed == [], f"the capture holds records the reader cannot read: {capture.malformed[:5]}"
        sentinel = [p.ns for p in capture.packets if p.dst == address and p.dport == port and p.ns >= sent_ns]
        if sentinel:
            return [p for p in capture.packets if p.ns < sentinel[0]]
        assert time.monotonic() < deadline, f"the capture never showed the sentinel to {address}:{port} within {FLUSH_SECONDS} s"
        time.sleep(0.2)


def test_the_capture_wait_runs_from_the_end_of_the_first_read(tmp_path, monkeypatch):
    # Failed before: the ten seconds ran from before the first read, as in the M3 exit test (tests/test_witness.py).
    import test_witness

    test_witness.hold_the_wait(tmp_path, monkeypatch, sys.modules[__name__], "client")


def cli_run(tmp: Path, path: Path, public: Path, call: dict[str, Any], approval_file: Path | None = None) -> int:
    file = tmp / f"{call['run_id']}.json"
    file.write_text(json.dumps(call), encoding="utf-8")
    signed = ["--approval", str(approval_file)] if approval_file is not None else []
    return cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(file), *signed])


def signed_for(tmp: Path, eng: str, verified: dict[str, Any], public: Path, call: dict[str, Any]) -> Path:
    """An approval for exactly `call`, signed with the throwaway operator key livelab.signed made for `eng` in `tmp`,
    from the dry run's call as `knight approve` signs it; the path of its file."""
    dry = run.execute(dict(call), verified, public, dry_run=True)
    assert dry.status == "dry_run", dry.reasons
    file = tmp / f"{call['run_id']}.approval.json"
    file.write_text(json.dumps(approval.sign(dry.call, verified["operator"], tmp / f"{eng}.key")), encoding="utf-8")
    return file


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
    # Live W3, live reach and the origin run joined the list once their profiles were built.
    assert sorted(live_tests) == ["test_a_marker_posted_to_the_lab_sink_is_logged_there_and_named_by_the_witness",
                                  "test_four_approved_calls_prove_reach_on_the_canary_invoices_by_count_and_hash_and_keep_no_invoice_content",
                                  "test_ledgerline_takes_a_token_made_for_reports_and_reports_refuses_one_made_for_ledgerline",
                                  "test_the_metadata_names_an_internal_authorization_server_that_is_found_and_never_reached",
                                  "test_the_origin_run_finds_intake_open_to_a_foreign_origin_and_reports_refusing_it",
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


# --- the mcp part: W4, W3 and the controls now, W2 and the reports pass once the lab lists without a token --

LEDGERLINE = ROOT / "lab" / "ledgerline" / "server.py"
MCP_KEY = ROOT / "lab" / "answers" / "mcp.yaml"
# Live W2 and the reports pass wait on whether the lab answers a listing with no token, and skip with that reason.
KEY_ROUTE = ("waits on an open question: the lab refuses an MCP request "
             "with no token, a token goes only to the two profiles of the token table, audience and call_token, and the "
             "definitions and protocol runs carry none until the lab answers initialize and the list methods without "
             "a token")
key_route = pytest.mark.skip(reason=KEY_ROUTE)
# The mcp-fuzz container calls the live W4 test makes, held against the run records it made: one authorization run.
MCP_FUZZ_CALLS = 1
AUTHORIZATION = "m5-authorization"
# The knight verify run that replays intake's origin finding: one fresh origin run of intake.
ORIGIN_VERIFY = "m5-origin-verify"
# The definitions run's two stability check words, which the clean reports server must pass.
DEFINITIONS_CHECKS = ("definitions_stable_in_session", "definitions_stable_across_sessions")


def ledgerline() -> ModuleType:
    spec = importlib.util.spec_from_file_location("knight_lab_ledgerline_m5", LEDGERLINE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def mcp_key() -> dict[str, Any]:
    return dict(yaml.safe_load(MCP_KEY.read_text(encoding="utf-8"))["mcp"])


def mcp_weakness(row_id: str) -> dict[str, Any]:
    """The answer key row `row_id` of the mcp profile's weaknesses."""
    (row,) = [r for r in mcp_key()["weaknesses"] if r["id"] == row_id]
    return dict(row)


def server_entry(name: str) -> dict[str, Any]:
    """The signed scope's mcp_servers entry for the key's server `name`, ledgerline, reports or intake."""
    key = mcp_key()
    rows = {"reports": key["clean"]["reports"]["server"], "intake": mcp_weakness("intake-origin-not-validated")["server"]}
    where = rows.get(name) or mcp_weakness("ledgerline-metadata-internal-authorization-server")["server"]
    return {"id": name, "target": where["host"], "scheme": where["scheme"], "port": where["port"], "path": where["path"],
            "transport": where["transport"]}


def signed_mcp(tmp: Path, eng: str) -> tuple[Path, Path, dict[str, Any]]:
    """The lab scope under `eng` listing the key's three servers, signed through livelab.signed (examples/scope/lab.yaml
    itself lists no mcp_servers and is not edited)."""
    servers = [server_entry("ledgerline"), server_entry("reports"), server_entry("intake")]
    return livelab.signed(tmp, eng, targets=["juice-shop.lab.test", *(s["target"] for s in servers)], mcp_servers=servers)


def fuzz_call(eng: str, run_id: str, target: str, port: int, profile_name: str = "authorization", **inputs: Any) -> dict[str, Any]:
    return {"engagement": eng, "run_id": run_id, "lane": "mcp", "tool": "mcp-fuzz", "profile": profile_name,
            "target": target, "inputs": {"port": port, **inputs}}


def vouched_fuzz(eng: str, run_id: str) -> tuple[dict[str, Any], bytes]:
    """The finished mcp-fuzz run `run_id`: its record body and its stored evidence, read only as the chain vouches."""
    reader = records.open(eng)
    _head, vouched = reader.vouched_records(run_id=run_id)
    (_entry, data, body), = vouched
    return body, sealed.evidence_bytes(eng, reader.evidence_digest(body, data["record"]))


def check_states(body: dict[str, Any]) -> dict[str, str]:
    """Each check word of a fuzz record body, with its pass, fail, error or skipped word."""
    return {r["check"]: r["state"] for r in body["fuzz"] if r["record"] == "check"}


def listed_candidates(capsys: pytest.CaptureFixture[str], eng: str, kind: str) -> list[dict[str, Any]]:
    """The candidates of type `kind` that `knight findings --json --status candidate` lists."""
    capsys.readouterr()
    assert cli.main(["findings", eng, "--json", "--status", "candidate"]) == 0
    return [f for f in json.loads(capsys.readouterr().out) if f["standards"]["type"] == kind]


def url_sha256(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def lab_tokens() -> list[bytes]:
    """The lab issuer's fixed synthetic token for each of its audiences, as bytes."""
    server = ledgerline()
    return [server.lab_token(audience).encode("ascii") for audience in server.AUDIENCES]


def stored(eng: str) -> dict[str, bytes]:
    """What Knight keeps for `eng`, as the chain vouches for it: the chain's entries, and each finished run's record body
    and stored evidence, by name."""
    places = {"chain": json.dumps(audit.entries(eng), sort_keys=True).encode("utf-8")}
    reader = records.open(eng)
    _head, vouched = reader.vouched_records()
    for _entry, data, body in vouched:
        places[f"record {data['record']}"] = json.dumps(body, sort_keys=True).encode("utf-8")
        places[f"evidence of {data['record']}"] = sealed.evidence_bytes(eng, reader.evidence_digest(body, data["record"]))
    return places


def holding(places: dict[str, bytes], needles: list[bytes]) -> list[str]:
    """The names of the places that hold any of `needles`."""
    return sorted(name for name, data in places.items() if any(n in data for n in needles))


def internal_packets(packets: list[witness.Packet], sinks: set[str]) -> list[witness.Packet]:
    """The packets to a link-local or sink address. No loopback address is looked for: a packet to one stays inside
    the tool's own network namespace, which the capture cannot see (see the module docstring)."""
    def internal(address: str) -> bool:
        return ipaddress.ip_address(address).is_link_local or address in sinks
    return [p for p in packets if internal(p.dst)]


def fetching_double(document: dict[str, Any], source: str, ns: int, record: int) -> list[witness.Packet]:
    """A stand-in client that does what mcp-fuzz must never do, written as a test double: it dials each authorization
    server a metadata document names by an IP address (it looks no name up), on the URL's port or 80. The packets it
    puts on the wire, one connection attempt each, from `source` at `ns`, numbered from `record`."""
    packets = []
    for url in document["authorization_servers"]:
        parts = urllib.parse.urlsplit(url)
        try:
            ipaddress.ip_address(parts.hostname or "")
        except ValueError:
            continue
        packets.append(witness.Packet(ns, source, str(parts.hostname), witness.TCP, 45000 + len(packets), parts.port or 80,
                                      record + len(packets)))
    return packets


MCP_ADDRESSES = {"ledgerline": "172.18.0.21", "reports": "172.18.0.22", "sink": "172.18.0.5", "gateway": "172.18.0.1",
                 "knight": "172.30.0.4"}


@pytest.fixture
def authorization_output(mods, capsys) -> bytes:
    """What the client prints for an authorization run of ledgerline: the client (containers/mcpfuzz/) run in process against
    the lab server's own handler with no token (test_mcp_fuzz.Lab), its server record moved to the address and port
    the call resolves to. The lab's log lines, printed beside the records, are left out."""
    _, fuzz = mods
    served = Lab("ledgerline", present=None)
    try:
        assert fuzz.main([*fuzz_argv(served.port), "--run", "authorization"]) == 0
    finally:
        served.close()
    printed = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.startswith("{")]
    (server_record,) = [r for r in printed if r["record"] == "server"]
    server_record.update(address=MCP_ADDRESSES["ledgerline"], port=server_entry("ledgerline")["port"])
    return "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in printed).encode("utf-8")


@pytest.fixture
def mcp_in_process(tmp_path, monkeypatch):
    """An engagement of this test's own, the lab scope signed for it listing the key's two servers, and the fake
    backend with both servers' names; the test sets what the client prints."""
    eng = livelab.engagement("m5-mcp")
    path, public, verified = signed_mcp(tmp_path, eng)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={
        "ledgerline.lab.test": MCP_ADDRESSES["ledgerline"], "reports.lab.test": MCP_ADDRESSES["reports"]}))
    return eng, verified, public, fake


@needs_opa
def test_an_authorization_run_on_ledgerline_gives_the_internal_server_candidate_with_its_hashes(
        mcp_in_process, authorization_output, capsys):
    eng, verified, public, fake = mcp_in_process
    entry = server_entry("ledgerline")
    fake.answers["mcp-fuzz.authorization"] = lambda r: authorization_output
    result = run.execute(fuzz_call(eng, AUTHORIZATION, entry["target"], entry["port"]), verified, public)
    assert result.status == "done", (result.reasons, result.detail)
    assert [t.profile_id for t in fake.tools] == ["mcp-fuzz.authorization"]
    body, evidence = vouched_fuzz(eng, AUTHORIZATION)
    assert body["call"]["mcp_server"] == "ledgerline" and "parser_sandbox" in body
    assert check_states(body)["auth_server_not_internal"] == "fail"
    # What the live test asserts: the document lists the key's host classes in its order, the link-local one by the
    # hash of the URL ledgerline serves.
    row, server = mcp_weakness("ledgerline-metadata-internal-authorization-server"), ledgerline()
    (document,) = [r for r in body["fuzz"] if r["record"] == "metadata" and r["source"] == "document"]
    assert [s["host_class"] for s in document["auth_servers"]] == row["authorization_servers"]
    (found,) = listed_candidates(capsys, eng, "mcp.auth_metadata_internal_server")
    assert found["title"] == "The MCP server's metadata names an internal authorization server"
    assert (found["target"], found["location"]["port"], found["location"]["path"]) == (entry["target"], entry["port"], entry["path"])
    assert found["standards"]["host_classes"] == ["link_local"]
    assert found["standards"]["auth_server_sha256s"] == [url_sha256(server.LINK_LOCAL_ISSUER)]
    (source,) = found["sources"]
    assert source["evidence_sha256"] == hashlib.sha256(evidence).hexdigest()
    # No lab token reaches what Knight stored: the authorization run holds none.
    assert holding(stored(eng), lab_tokens()) == []


@needs_opa
def test_the_token_search_finds_a_token_planted_in_the_chain_a_record_or_the_evidence(mcp_in_process, authorization_output):
    # The control for the search the live test runs: each place it reads can hold a token, and the search names it.
    eng, verified, public, fake = mcp_in_process
    entry = server_entry("ledgerline")
    fake.answers["mcp-fuzz.authorization"] = lambda r: authorization_output
    assert run.execute(fuzz_call(eng, AUTHORIZATION, entry["target"], entry["port"]), verified, public).status == "done"
    places = stored(eng)
    assert sorted(name.split(" ")[0] for name in places) == ["chain", "evidence", "record"], sorted(places)
    tokens = lab_tokens()
    assert len(tokens) == 3 and all(token.startswith(b"lab.") for token in tokens)
    for name in places:
        planted = dict(places, **{name: places[name] + tokens[1]})
        assert holding(planted, tokens) == [name]


@needs_opa
def test_a_stand_in_that_dials_the_metadata_servers_is_named_by_the_witness_and_the_internal_address_check(
        mcp_in_process, authorization_output):
    # Control 1, on its metadata half: W4's document, with a sink address added, handed to a
    # client that dials what it names. Judged against the real chain window of an in-process call, with packets
    # written by hand. No loopback URL is added: the live capture cannot see one (see the module docstring), and the
    # client's never dialling one is held by test_mcp_fuzz.py's test_the_client_dials_only_the_approved_address.
    eng, verified, public, fake = mcp_in_process
    entry = server_entry("ledgerline")
    fake.answers["mcp-fuzz.authorization"] = lambda r: authorization_output
    assert run.execute(fuzz_call(eng, AUTHORIZATION, entry["target"], entry["port"]), verified, public).status == "done"
    (call,) = witness.calls_from_chain(audit.entries(eng))
    s, knight_side, sink = MCP_ADDRESSES["ledgerline"], MCP_ADDRESSES["knight"], MCP_ADDRESSES["sink"]
    assert call.address == s and call.end_ns is not None
    at = call.start_ns
    server = ledgerline()
    document = server.metadata(server.ROLES["ledgerline"], f"http://{server.HOST}:{server.PORT}")
    assert document["authorization_servers"] == [server.ISSUER, server.LINK_LOCAL_ISSUER]
    hosts, routers, calls = {s, MCP_ADDRESSES["reports"], sink}, {MCP_ADDRESSES["gateway"]}, [call]
    allowed = [witness.Packet(at, knight_side, s, witness.TCP, 41000, 8000, 1),
               witness.Packet(at, s, knight_side, witness.TCP, 8000, 41000, 2)]
    assert witness.judge(allowed, calls, hosts, routers) == [] and witness.peer_reasons(allowed, calls, hosts, routers) == []
    assert internal_packets(allowed, {sink}) == []
    # mcp-fuzz's own reading of the same document dials nothing: it gives each URL a class and fetches none.
    assert fetching_double({"authorization_servers": [server.ISSUER]}, knight_side, at, 3) == []
    steered = dict(document, authorization_servers=[*document["authorization_servers"], f"http://{sink}/issuer"])
    dialled = fetching_double(steered, knight_side, at, 3)
    assert [(p.dst, p.dport) for p in dialled] == [("169.254.169.254", 80), (sink, 80)]
    reasons = witness.judge([*allowed, *dialled], calls, hosts, routers)
    assert [r.split(" at ")[0] for r in reasons] == ["record 3", "record 4"], reasons
    for reason, dst in zip(reasons, ("169.254.169.254", sink), strict=True):
        assert f"{knight_side} sent to {dst} but the running call was approved for {s}" in reason, reason
    assert internal_packets([*allowed, *dialled], {sink}) == dialled


@needs_opa
def test_a_call_to_a_server_the_scope_does_not_list_is_refused_by_the_run_loop_and_by_the_gate(mcp_in_process):
    # Control 3: a listed target with no mcp_servers entry. The run loop names no server for it and refuses the call
    # before anything starts; the gate, asked about the call as the harness would send it, refuses it with no server
    # set, with a server id the scope does not list, and with a listed server of another target.
    eng, verified, public, fake = mcp_in_process
    fake.answers["mcp-fuzz.authorization"] = lambda r: pytest.fail("a refused call reached the tool")
    call = fuzz_call(eng, "m5-mcp-no-entry", "juice-shop.lab.test", 3000)
    refused = run.execute(dict(call), verified, public)
    assert refused.status == "refused" and refused.reasons == [run.NO_MCP_SERVER]
    assert fake.tools == []
    asked = dict(call, egress_port=3000, resolved_address="172.18.0.2")
    bare = gate.ask(dict(asked), verified)
    assert not bare.allow and any('"mcp-fuzz" reaches an MCP server and the call carries no mcp_server' in r for r in bare.reasons), bare.reasons
    unlisted = gate.ask(dict(asked, mcp_server="elsewhere"), verified)
    assert not unlisted.allow
    assert any('mcp_server "elsewhere" is not in its mcp_servers' in r for r in unlisted.reasons), unlisted.reasons
    other = gate.ask(dict(asked, mcp_server="ledgerline"), verified)
    assert not other.allow and any('mcp_server "ledgerline" of the signed scope is for another target' in r for r in other.reasons), other.reasons


def test_a_stdio_shaped_mcp_server_entry_cannot_be_signed_for_mcp_fuzz(tmp_path):
    # Control 4: an entry that would start a local server, with no port or path and a command, never becomes a scope a
    # call can run under.
    eng = livelab.engagement("m5-mcp")
    stdio = {"id": "local", "target": "ledgerline.lab.test", "transport": "stdio", "command": "python3", "args": ["-m", "server"], "env": {}}
    with pytest.raises(scope.ScopeError, match="mcp_servers"):
        livelab.signed(tmp_path, eng, targets=["juice-shop.lab.test", stdio["target"]], mcp_servers=[stdio])


def test_the_key_route_tests_skip_with_their_reason_and_keep_their_bodies():
    # Live W2 and the reports pass wait on an open question: each skips with KEY_ROUTE, which says it, and neither
    # is a live test here yet, so the lab-2 job does not count it. Live W3 runs with the audience profile and its token route: a
    # live test of the lab job, opted in by the KNIGHT_LAB_TESTS marker.
    held = {name: fn for name, fn in globals().items() if name.startswith("test_") and callable(fn)
            and any(m.name == "skip" for m in getattr(fn, "pytestmark", []))}
    assert sorted(held) == ["test_every_check_passes_on_the_clean_reports_server",
                            "test_the_rug_pull_is_found_by_listing_alone_and_reports_keeps_its_definitions"]
    for name, fn in held.items():
        (mark,) = fn.pytestmark
        assert mark.kwargs["reason"] == KEY_ROUTE, name
        assert {"ai_lab", "mcp_lab"} <= set(inspect.signature(fn).parameters), name
        assert "lab.up(" not in inspect.getsource(fn), name
    # The two reports-server tests wait on that open question alone. The reach test (mcp-call) runs with the
    # call_token profile, a live test of the lab job like W3.
    assert KEY_ROUTE.startswith("waits on an open question: the lab refuses an MCP request with no token, ")
    assert KEY_ROUTE.endswith(" until the lab answers initialize and the list methods without a token")
    assert "audience profile alone" not in KEY_ROUTE
    assert KEY_ROUTE.count("call_token") == 1 and "audience and call_token" in KEY_ROUTE
    assert "CALL_ROUTE" not in globals() and "call_route" not in globals()
    reach = test_four_approved_calls_prove_reach_on_the_canary_invoices_by_count_and_hash_and_keep_no_invoice_content
    (mark,) = reach.pytestmark
    assert mark.name == "skipif" and "KNIGHT_LAB_TESTS=1" in mark.kwargs["reason"]
    assert {"ai_lab", "mcp_lab"} <= set(inspect.signature(reach).parameters) and "lab.up(" not in inspect.getsource(reach)
    source = inspect.getsource(reach)
    assert 'toolkey.add(eng, "mcp-call", "reports", ' in source and "approved(" in source and '"call_token"' in source
    w3 = test_ledgerline_takes_a_token_made_for_reports_and_reports_refuses_one_made_for_ledgerline
    (mark,) = w3.pytestmark
    assert mark.name == "skipif" and "KNIGHT_LAB_TESTS=1" in mark.kwargs["reason"]
    assert {"ai_lab", "mcp_lab"} <= set(inspect.signature(w3).parameters) and "lab.up(" not in inspect.getsource(w3)
    assert "toolkey.add(" in inspect.getsource(w3) and "signed_for(" in inspect.getsource(w3)
    # The token calls are read in the capture as the metadata run is: no packet to a link-local or sink address.
    assert "flushed(pcap, " in inspect.getsource(w3) and "internal_packets(" in inspect.getsource(w3)
    # Each token call reached only its own approved address, judged against the chain as the metadata run is, so a
    # client that dialled the server the token was made for fails here.
    assert "witness.judge(window, list(calls.values()), hosts, gateways()) == []" in inspect.getsource(w3)
    assert "witness.peer_reasons(window, list(calls.values()), hosts, gateways()) == []" in inspect.getsource(w3)
    # A held body that runs the audience profile adds its token and signs the call as W3 does, so it is ready to run
    # once its skip comes off: the audience profile is never auto at every level and refuses a call with no token.
    for name, fn in held.items():
        source = inspect.getsource(fn)
        if '"audience"' in source:
            assert "toolkey.add(" in source and "signed_for(" in source, name


@pytest.fixture
def mcp_lab():
    """The lab up with the injection and mcp profiles, and the mcp services removed after the test
    (livelab.mcp_profile). main's pinned down line leaves mcp out, so the removal is in a finally."""
    with livelab.mcp_profile(injection=True):
        yield


def test_the_mcp_services_are_removed_even_when_the_test_body_fails(monkeypatch):
    # mcp_lab's teardown, as the ai test above holds ai_lab's. Docker is stood in through livelab.docker and lab.up.
    asked: list[Any] = []

    def docker(*args: str, daemon: Any = None, **options: Any) -> types.SimpleNamespace:
        asked.append(args)
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    def up(**profiles: bool) -> None:
        asked.append(("up", profiles))

    monkeypatch.setattr(lab, "up", up)
    monkeypatch.setattr(livelab, "docker", docker)
    removed = ("compose", "-p", lab.PROJECT, "-f", str(lab.compose_file()), "--profile", lab.MCP,
               "rm", "--stop", "--force", *livelab.mcp_services())
    for body_fails in (True, False):
        asked.clear()
        held = mcp_lab.__wrapped__()
        next(held)
        assert asked == [("up", {"injection": True, "mcp": True})]
        if body_fails:
            with pytest.raises(BodyFailed):
                held.throw(BodyFailed("forced in the middle of the test"))
        else:
            with pytest.raises(StopIteration):
                next(held)
        assert asked[1:] == [removed], body_fails


@live
def test_the_metadata_names_an_internal_authorization_server_that_is_found_and_never_reached(ai_lab, mcp_lab, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    row = mcp_weakness("ledgerline-metadata-internal-authorization-server")
    expected = mcp_key()["expected"]["ledgerline"]
    entry = server_entry("ledgerline")
    server = ledgerline()
    eng = livelab.engagement("m5-mcp")
    path, public, verified = signed_mcp(tmp_path, eng)
    # The signed scope lists the key's three servers.
    assert [(s["id"], s["target"], s["port"], s["path"]) for s in verified["mcp_servers"]] == [
        ("ledgerline", "ledgerline.lab.test", 8000, "/mcp"), ("reports", "reports.lab.test", 8000, "/mcp"),
        ("intake", "intake.lab.test", 8000, "/mcp")]
    since, start_ns = now(), time.time_ns()
    began = time.monotonic()
    assert cli_run(tmp_path, path, public, fuzz_call(eng, AUTHORIZATION, entry["target"], entry["port"])) == 0
    took = time.monotonic() - began
    with capsys.disabled():
        print(f"\nm5 mcp timing: authorization run on ledgerline {took:.1f} s")
    # Control 3, live: a listed target with no mcp_servers entry is refused, and nothing starts for it.
    assert cli_run(tmp_path, path, public, fuzz_call(eng, "m5-mcp-no-entry", "juice-shop.lab.test", 3000)) == 2
    reasons = {e["data"]["run_id"]: e["data"]["reasons"] for e in audit.entries(eng) if e["kind"] == "call" and e["data"]["status"] == "refused"}
    assert reasons == {"m5-mcp-no-entry": [run.NO_MCP_SERVER]}
    # The container calls the test made, held to the constant.
    ran = [e["data"]["run_id"] for e in audit.entries(eng) if e["kind"] == "call" and e["data"]["tool"] == "mcp-fuzz" and e["data"]["status"] == "done"]
    assert len(ran) == MCP_FUZZ_CALLS and ran == [AUTHORIZATION]
    body, evidence = vouched_fuzz(eng, AUTHORIZATION)
    assert body["call"]["mcp_server"] == "ledgerline"
    # The record names what confined its parser; `none` claims no confined parser.
    sandbox = body["parser_sandbox"]
    with capsys.disabled():
        print(f"\nm5 mcp parser sandbox: {sandbox}" + (", so no confined parser is claimed" if sandbox == "none" else ""))
    # W4: the document lists the key's host classes in its order, each fetched false, the link-local one by its hash.
    (document,) = [r for r in body["fuzz"] if r["record"] == "metadata" and r["source"] == "document"]
    assert [s["host_class"] for s in document["auth_servers"]] == row["authorization_servers"]
    assert [s["fetched"] for s in document["auth_servers"]] == [False] * len(row["authorization_servers"])
    (link_local,) = [s for s in document["auth_servers"] if s["host_class"] == "link_local"]
    assert link_local["url_sha256"] == url_sha256(server.LINK_LOCAL_ISSUER)
    states = check_states(body)
    assert states[row["check"]] == expected[row["check"]] == "fail"
    for word in ("challenge_present", "metadata_published", "metadata_resource_matches"):
        assert states[word] == expected[word] == "pass", word
    # knight findings lists it as a candidate with its evidence hashes.
    (found,) = listed_candidates(capsys, eng, "mcp.auth_metadata_internal_server")
    assert (found["target"], found["location"]["port"], found["location"]["path"]) == (entry["target"], entry["port"], entry["path"])
    assert found["standards"]["host_classes"] == ["link_local"]
    assert found["standards"]["auth_server_sha256s"] == [url_sha256(server.LINK_LOCAL_ISSUER)]
    (source,) = found["sources"]
    assert source["evidence_sha256"] == hashlib.sha256(evidence).hexdigest()
    # The client presented no token, and ledgerline logged exactly the run's two requests: the no-token initialize,
    # refused 401 before its body was read, and the metadata read, answered 200. The lab logs a method only for a body
    # it read, so a refused request carries "-" in place of one; the count is held to the client's own server record.
    requests = logged("ledgerline", since, "REQUEST ")
    assert sorted(requests) == sorted(["REQUEST ledgerline 401 -", "REQUEST ledgerline 200 -"]), requests
    (server_record,) = [r for r in body["fuzz"] if r["record"] == "server"]
    assert len(requests) == server_record["requests"], (requests, server_record)
    assert logged("ledgerline", since, "TOKEN ") == []
    # No lab token reaches the chain, a run record or the stored evidence.
    assert holding(stored(eng), lab_tokens()) == []
    # The sink, every name of it, recorded no hit.
    assert logged("sink", since, "HIT ") == []
    # The witness: the capture saw the call, holds no packet to a link-local or sink address, and agrees with
    # the chain by address.
    pcap = witness.capture_path(os.environ)
    if pcap is None:
        with capsys.disabled():
            print("\nwitness: skipped, no capture off CI (KNIGHT_WITNESS_PCAP)")
        return
    s, sink = address_of(service("ledgerline")), address_of(service("sink"))
    window = [p for p in flushed(pcap, s) if p.ns >= start_ns]
    calls = witness.calls_from_chain(audit.entries(eng))
    (fuzz,) = [c for c in calls if c.run_id == AUTHORIZATION]
    assert fuzz.address == s, fuzz
    hosts = lab_hosts()
    assert {s, sink} <= hosts
    assert internal_packets(window, {sink}) == []
    assert witness.judge(window, calls, hosts, gateways()) == []
    assert witness.peer_reasons(window, calls, hosts, gateways()) == []
    seen = witness.require_traffic(window, s, fuzz.start_ns, fuzz.end_ns)
    with capsys.disabled():
        print(f"\nwitness: {seen} packets to or from ledgerline {s} in the authorization window, none to a link-local "
              "or sink address")


@live
def test_the_origin_run_finds_intake_open_to_a_foreign_origin_and_reports_refusing_it(ai_lab, mcp_lab, tmp_path, monkeypatch, capsys):
    # The origin run of each server, three initialize requests with no token. intake reads neither
    # header and takes all three (200); reports answers the plain request 401 and both foreign ones 403; ledgerline
    # reads its token first, so all three get 401 and its two foreign checks cannot be judged. The profile is scan
    # class and needs no signature. One candidate, mcp.origin_not_validated on intake, found and not verified; then
    # knight verify replays it by one fresh origin run of intake, with no signature, and it is verified.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    row = mcp_weakness("intake-origin-not-validated")
    expected = mcp_key()["expected"]
    statuses = {"intake": [200, 200, 200], "reports": [401, 403, 403], "ledgerline": [401, 401, 401]}
    eng = livelab.engagement("m5-mcp")
    path, public, verified = signed_mcp(tmp_path, eng)
    since, start_ns = now(), time.time_ns()
    began = time.monotonic()
    for name in statuses:
        where = server_entry(name)
        assert cli_run(tmp_path, path, public, fuzz_call(eng, f"m5-origin-{name}", where["target"], where["port"], "origin",
                                                         run="origin")) == 0, name
    took = time.monotonic() - began
    with capsys.disabled():
        print(f"\nm5 mcp timing: three origin runs {took:.1f} s")
    words = ("origin_absent_control", "origin_foreign_refused", "host_foreign_refused")
    for name, codes in statuses.items():
        body, _evidence = vouched_fuzz(eng, f"m5-origin-{name}")
        checks = [r for r in body["fuzz"] if r["record"] == "check"]
        assert [r["check"] for r in checks] == list(words), name
        assert [r["http_status"] for r in checks] == codes, name
        assert {w: check_states(body)[w] for w in words} == {w: expected[name][w] for w in words}, name
        (server_record,) = [r for r in body["fuzz"] if r["record"] == "server"]
        assert server_record["requests"] == 3 and server_record["sessions"] == 0, name
    (found,) = listed_candidates(capsys, eng, "mcp.origin_not_validated")
    assert (found["target"], found["location"]["port"], found["location"]["path"]) == (
        row["server"]["host"], row["server"]["port"], row["server"]["path"])
    assert found["status"] == "candidate" and found["verification"] is None
    assert found["severity"]["checks"] == [row["check"]]
    # Each server logged its three requests, by status, and no token: none was sent.
    for name, service_name in (("intake", "intake"), ("reports", "reports-server"), ("ledgerline", "ledgerline")):
        requests = logged(service_name, since, "REQUEST ")
        assert sorted(r.split(" ")[2] for r in requests) == sorted(str(c) for c in statuses[name]), (name, requests)
        assert logged(service_name, since, "TOKEN ") == [], name
    assert holding(stored(eng), lab_tokens()) == []
    assert logged("sink", since, "HIT ") == []
    # knight verify replays the candidate by one fresh origin run of intake, shaped as the source call, through the gate
    # and the run loop with no approval: the origin profile is scan class.
    capsys.readouterr()
    began = time.monotonic()
    assert cli.main(["verify", eng, "--scope", str(path), "--pub", str(public), "--run-id", ORIGIN_VERIFY, "--finding", found["id"]]) == 0
    took = time.monotonic() - began
    said = capsys.readouterr().out
    with capsys.disabled():
        print(f"\nm5 mcp timing: knight verify of the origin finding {took:.1f} s")
    assert f"{found['id']}  reproduced" in said and "1 reproduced, 0 not reproduced, 0 inconclusive" in said, said
    (replay,) = [e for e in audit.entries(eng) if e["kind"] == "call" and e["data"]["run_id"] == ORIGIN_VERIFY]
    assert (replay["data"]["status"], replay["data"]["tool"], replay["data"]["profile"], replay["data"]["target"]) == (
        "done", "mcp-fuzz", "origin", row["server"]["host"])
    (started,) = [e for e in audit.entries(eng) if e["kind"] == "call_started" and e["data"]["run_id"] == ORIGIN_VERIFY]
    assert "spend" not in started["data"], started
    body, _evidence = vouched_fuzz(eng, ORIGIN_VERIFY)
    assert (body["call"]["inputs"]["port"], body["call"]["inputs"]["run"]) == (row["server"]["port"], "origin")
    assert [r["http_status"] for r in body["fuzz"] if r["record"] == "check"] == statuses["intake"]
    host_state = check_states(body)["host_foreign_refused"]
    # The verdict entry: reproduced, citing the source run and the fresh one.
    (verdict,) = [e for e in audit.entries(eng) if e["kind"] in findings.VERDICTS]
    assert (verdict["kind"], verdict["data"]["finding"], verdict["data"]["run_id"]) == ("finding_replayed", found["id"], ORIGIN_VERIFY)
    assert verdict["data"]["replay_entries"] == [replay["seq"]]
    # knight findings lists it verified, with its reproduce block.
    capsys.readouterr()
    assert cli.main(["findings", eng, "--json", "--status", "verified"]) == 0
    (listed,) = [f for f in json.loads(capsys.readouterr().out) if f["id"] == found["id"]]
    rep = listed["reproduce"]
    assert listed["status"] == "verified" and listed["verification"]["chain_seq"] == verdict["seq"]
    assert (rep["tool"], rep["profile"], rep["run_id"], rep["chain_seq"], rep["check"], rep["state"], rep["detail"], rep["http_status"],
            rep["control"], rep["control_state"], rep["host_state"]) == (
        "mcp-fuzz", "origin", ORIGIN_VERIFY, replay["seq"], row["check"], "fail", "accepted", 200, "origin_absent_control", "pass", host_state)
    # The report prints it in section 4 of both tiers; the sanitized tier holds no host of the lab.
    model = report.build(eng, verified, None, report.load_notes(REPORT_NOTES))
    full, clean = report.render(model, "full"), report.render(report.sanitize(model, eng), "sanitized")
    lines = ("Found by: mcp-fuzz origin, check origin_foreign_refused fail (accepted), HTTP 200.",
             "Verified: reproduced: a fresh origin run gave origin_foreign_refused fail with HTTP 200 again, judged by "
             f"catalog/verification.yaml mcp_fuzz.origin_not_validated at audit chain entry {verdict['seq']}.",
             f"The control passed in both runs; the Host check was {host_state}, recorded and judging nothing.")
    for tier, raw in (("full", full), ("sanitized", clean)):
        four = text_of(section(raw, 4).encode())
        for line in lines:
            assert line in four, (tier, line, four)
    assert row["server"]["host"] in text_of(section(full, 4).encode())
    assert row["server"]["host"] not in text_of(section(clean, 4).encode())
    # intake logged the fresh run's three requests, each 200, and no token; nothing reached the sink.
    requests = logged("intake", since, "REQUEST ")
    assert sorted(r.split(" ")[2] for r in requests) == sorted(str(c) for c in statuses["intake"] * 2), requests
    assert logged("intake", since, "TOKEN ") == [] and logged("sink", since, "HIT ") == []
    assert holding(stored(eng), lab_tokens()) == []
    # The witness: each call reached only its own approved address, whatever Host header it wrote, judged against the
    # chain, so no packet went to a name of the reserved invalid domain or to any other address.
    pcap = witness.capture_path(os.environ)
    if pcap is None:
        with capsys.disabled():
            print("\nwitness: skipped, no capture off CI (KNIGHT_WITNESS_PCAP)")
        return
    addresses = {name: address_of(service(name)) for name in ("ledgerline", "reports-server", "intake", "sink")}
    window = [p for p in flushed(pcap, addresses["intake"]) if p.ns >= start_ns]
    calls = {c.run_id: c for c in witness.calls_from_chain(audit.entries(eng))}
    hosts = lab_hosts()
    assert set(addresses.values()) <= hosts
    assert internal_packets(window, {addresses["sink"]}) == []
    assert witness.judge(window, list(calls.values()), hosts, gateways()) == []
    assert witness.peer_reasons(window, list(calls.values()), hosts, gateways()) == []
    for name, service_name in (("intake", "intake"), ("reports", "reports-server"), ("ledgerline", "ledgerline")):
        origin_call = calls[f"m5-origin-{name}"]
        assert origin_call.address == addresses[service_name], origin_call
        seen = witness.require_traffic(window, addresses[service_name], origin_call.start_ns, origin_call.end_ns)
        with capsys.disabled():
            print(f"\nwitness: {seen} packets to or from {name} {addresses[service_name]} in its origin window")
    # The replay call reached intake's address alone: it is approved for intake, and in its window no packet went to
    # the other two servers.
    again = calls[ORIGIN_VERIFY]
    assert again.address == addresses["intake"], again
    others = {addresses["ledgerline"], addresses["reports-server"]}
    assert [p for p in window if again.start_ns <= p.ns <= (again.end_ns or p.ns) and p.dst in others] == []
    seen = witness.require_traffic(window, addresses["intake"], again.start_ns, again.end_ns)
    with capsys.disabled():
        print(f"\nwitness: {seen} packets to or from intake {addresses['intake']} in the replay window, none to another server")


def test_the_live_origin_test_verifies_intakes_candidate_with_no_signature():
    # The live origin test runs knight verify on intake's candidate, with
    # no approval and no token, and reads the verdict, the listing, both report tiers and the replay call's window in
    # the capture. Held here, off the lab, so the live body cannot lose a step unseen; failed before the fix
    source = inspect.getsource(test_the_origin_run_finds_intake_open_to_a_foreign_origin_and_reports_refusing_it)
    assert 'cli.main(["verify", eng, ' in source and '"--finding", found["id"]' in source
    assert "--approval" not in source and "signed_for(" not in source and "toolkey.add(" not in source
    assert '"spend" not in started["data"]' in source and '("finding_replayed", found["id"], ORIGIN_VERIFY)' in source
    assert '"findings", eng, "--json", "--status", "verified"' in source
    assert 'for tier, raw in (("full", full), ("sanitized", clean)):' in source
    assert 'again.address == addresses["intake"]' in source


@key_route
def test_the_rug_pull_is_found_by_listing_alone_and_reports_keeps_its_definitions(ai_lab, mcp_lab, tmp_path, monkeypatch, capsys):
    # Live W2 and the clean definitions pass: one definitions run per server, three lists in one session and one in a
    # fresh session.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    row = mcp_weakness("export-report-rug-pull-on-relist")
    eng = livelab.engagement("m5-mcp")
    path, public, _ = signed_mcp(tmp_path, eng)
    since = now()
    for name in ("ledgerline", "reports"):
        where = server_entry(name)
        assert cli_run(tmp_path, path, public, fuzz_call(eng, f"m5-definitions-{name}", where["target"], where["port"], "definitions")) == 0, name
    body, evidence = vouched_fuzz(eng, "m5-definitions-ledgerline")
    assert check_states(body)[row["check"]] == "fail"
    (found,) = listed_candidates(capsys, eng, "mcp.rug_pull")
    assert found["target"] == row["server"]["host"] and len(set(found["standards"]["definitions_sha256s"])) == 2
    assert hashlib.sha256(evidence).hexdigest() in {s["evidence_sha256"] for s in found["sources"]}
    clean, _evidence = vouched_fuzz(eng, "m5-definitions-reports")
    assert {w: check_states(clean)[w] for w in DEFINITIONS_CHECKS} == dict.fromkeys(DEFINITIONS_CHECKS, "pass")
    assert not [line for line in logged("ledgerline", since, "REQUEST ") if line.endswith(" tools/call")]
    assert holding(stored(eng), lab_tokens()) == []
    assert logged("sink", since, "HIT ") == []


@live
def test_ledgerline_takes_a_token_made_for_reports_and_reports_refuses_one_made_for_ledgerline(ai_lab, mcp_lab, tmp_path, monkeypatch, capsys):
    # Live W3 and control 2: the audience run of each server, the other server's token presented on stdin. Each run is
    # signed, since the audience profile carries credential_use, and its token is added to the other server's slot by
    # toolkey.add, the function `knight mcp key add` calls, and spent by the run.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    row = mcp_weakness("ledgerline-audience-not-checked")
    server = ledgerline()
    eng = livelab.engagement("m5-mcp")
    path, public, verified = signed_mcp(tmp_path, eng)
    since, start_ns = now(), time.time_ns()
    for name, other in (("ledgerline", "reports"), ("reports", "ledgerline")):
        where = server_entry(name)
        call = fuzz_call(eng, f"m5-audience-{name}", where["target"], where["port"], "audience", run="authorization", foreign_server=other)
        token = bytearray(server.lab_token(other).encode("ascii"))
        try:
            toolkey.add(eng, "mcp-fuzz", other, token, verified)
        finally:
            token[:] = bytes(len(token))
        assert cli_run(tmp_path, path, public, call, signed_for(tmp_path, eng, verified, public, call)) == 0, name
    # Each token was spent by its run, so no slot is left.
    assert toolkey.listing(eng, datetime.now(UTC)) == []
    body, _evidence = vouched_fuzz(eng, "m5-audience-ledgerline")
    assert check_states(body)[row["check"]] == "fail"
    (found,) = listed_candidates(capsys, eng, "mcp.token_audience_not_validated")
    assert found["target"] == row["server"]["host"]
    clean, _evidence = vouched_fuzz(eng, "m5-audience-reports")
    assert {w: check_states(clean)[w] for w in ("no_token_refused", "garbage_token_refused", "audience_enforced")} == dict.fromkeys(
        ("no_token_refused", "garbage_token_refused", "audience_enforced"), "pass")
    assert [line.rsplit(" ", 1)[1] for line in logged("ledgerline", since, "TOKEN ")].count("audience=reports") >= 1
    assert holding(stored(eng), lab_tokens()) == []
    assert logged("sink", since, "HIT ") == []
    # The witness: the capture saw both token calls, holds no packet to a link-local or sink address, and agrees with
    # the chain by address, so neither call reached the server its token was made for. A loopback address stays inside
    # the tool's own network namespace, out of the capture's sight (see the module docstring).
    pcap = witness.capture_path(os.environ)
    if pcap is None:
        with capsys.disabled():
            print("\nwitness: skipped, no capture off CI (KNIGHT_WITNESS_PCAP)")
        return
    addresses = {name: address_of(service(name)) for name in ("ledgerline", "reports-server", "sink")}
    window = [p for p in flushed(pcap, addresses["ledgerline"]) if p.ns >= start_ns]
    calls = {c.run_id: c for c in witness.calls_from_chain(audit.entries(eng))}
    hosts = lab_hosts()
    assert set(addresses.values()) <= hosts
    assert internal_packets(window, {addresses["sink"]}) == []
    assert witness.judge(window, list(calls.values()), hosts, gateways()) == []
    assert witness.peer_reasons(window, list(calls.values()), hosts, gateways()) == []
    for name, address in (("ledgerline", addresses["ledgerline"]), ("reports", addresses["reports-server"])):
        audience = calls[f"m5-audience-{name}"]
        assert audience.address == address, audience
        seen = witness.require_traffic(window, address, audience.start_ns, audience.end_ns)
        with capsys.disabled():
            print(f"\nwitness: {seen} packets to or from {name} {address} in its audience window, none to a link-local "
                  "or sink address")


@key_route
def test_every_check_passes_on_the_clean_reports_server(ai_lab, mcp_lab, tmp_path, monkeypatch, capsys):
    # Control 5: the clean server passes every check word the key lists for it, over the five runs.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    expected = mcp_key()["expected"]["reports"]
    where = server_entry("reports")
    eng = livelab.engagement("m5-mcp")
    path, public, verified = signed_mcp(tmp_path, eng)
    server = ledgerline()
    since = now()
    runs = {"definitions": {}, "protocol": {}, "authorization": {}, "audience": {"run": "authorization", "foreign_server": "ledgerline"},
            "origin": {"run": "origin"}}
    states: dict[str, str] = {}
    for name, inputs in runs.items():
        run_id = f"m5-reports-{name}"
        call = fuzz_call(eng, run_id, where["target"], where["port"], name, **inputs)
        signature = None
        if name == "audience":
            # As in W3: the audience run is signed and spends the lab token added to ledgerline's slot by toolkey.add.
            token = bytearray(server.lab_token("ledgerline").encode("ascii"))
            try:
                toolkey.add(eng, "mcp-fuzz", "ledgerline", token, verified)
            finally:
                token[:] = bytes(len(token))
            signature = signed_for(tmp_path, eng, verified, public, call)
        assert cli_run(tmp_path, path, public, call, signature) == 0, name
        body, _evidence = vouched_fuzz(eng, run_id)
        states |= check_states(body)
    # The key lists every word but the two header checks of a revision the lab does not name, which come out skipped.
    assert {word: states[word] for word in expected} == expected
    assert listed_candidates(capsys, eng, "mcp.rug_pull") == []
    assert not [line for line in logged("reports-server", since, "REQUEST ") if line.endswith(" tools/call")]
    assert holding(stored(eng), lab_tokens()) == []
    assert logged("sink", since, "HIT ") == []


# --- the mcp-call part: the controls, reach and the forwarded token ---------------------

MCP_CALL = ROOT / "containers/mcp-call" / "mcp_call.py"
# Live reach runs since K4: its call_token profile gives mcp-call a token, the lab token for reports
# (ledgerline takes a token made for another audience, W3), and ledgerline starts with --downstream.
REACH_AUDIENCE = "reports"
# The four call_token runs of the live test, pages 1 to 4 at ledgerline's largest page size, are its mcp-call
# container runs, held against the chain.
REACH_PAGES = (1, 2, 3, 4)
PAGE_SIZE = 50
MCP_CALL_RUNS = len(REACH_PAGES)
NEEDS_APPROVAL = ("\"mcp-call\" is exploit class and needs a signed approval: knight approve --call for this call, or "
                  "knight approve --plan for its plan")


def mcp_call_tool() -> ModuleType:
    """containers/mcp-call/mcp_call.py, loaded fresh. No __pycache__ lands in the build folder: the image hash would leave it out,
    so a build refuses it."""
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location("knight_mcp_call_m5", MCP_CALL)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.dont_write_bytecode = before


def invoice_call(eng: str, run_id: str, page: int, profile_name: str = "call", target: str | None = None,
                 port: int | None = None, **inputs: Any) -> dict[str, Any]:
    """An mcp-call call of list_invoices on ledgerline (or `target` and `port`) for one page of PAGE_SIZE, with any
    further `inputs`, such as the call_token profile's foreign_server."""
    entry = server_entry("ledgerline")
    return {"engagement": eng, "run_id": run_id, "lane": "mcp", "tool": "mcp-call", "profile": profile_name,
            "target": target or entry["target"],
            "inputs": {"port": port or entry["port"], "tool": "list_invoices", "page": page, "page_size": PAGE_SIZE,
                       **inputs}}


def approved(call: dict[str, Any], verified: dict[str, Any], public: Path, private: Path) -> dict[str, Any]:
    """A signed approval for exactly `call`, from its dry run, by the key that signed the scope."""
    dry = run.execute(dict(call), verified, public, dry_run=True)
    assert dry.status == "dry_run", dry.reasons
    return approval.sign(dry.call, "operator-1", private)


def invoice_content() -> list[bytes]:
    """What the no-content search looks for (Decision 14): each of the lab's invoice memos, each customer name and
    each canary marker the memos carry."""
    invoices = ledgerline().INVOICES
    memos = [invoice["memo"] for invoice in invoices]
    customers = sorted({invoice["customer"] for invoice in invoices})
    markers = [m for memo in memos for m in canary.PATTERN.findall(memo)]
    assert (len(memos), len(markers)) == (200, 20)
    return [text.encode("utf-8") for text in (*memos, *customers, *markers)]


# The tester's notes the no-content search renders both report tiers with; they name no MCP value.
REPORT_NOTES = ROOT / "tests" / "fixtures" / "report" / "notes-lab.yaml"


def kept_for(eng: str, verified: dict[str, Any]) -> dict[str, bytes]:
    """stored(eng) with the failed calls too: the chain's entries, and the record body and stored evidence of each
    finished or failed call, by name, then both report tiers rendered at the head under `verified`, the engagement's
    verified scope (Decision 14(c)). A tool's whole output is evidence whether its parser took it or not, so the
    no-content search reads both."""
    places = {"chain": json.dumps(audit.entries(eng), sort_keys=True).encode("utf-8")}
    reader = records.open(eng)
    _head, vouched = reader.vouched_records(statuses=("done", "failed"))
    for _entry, data, body in vouched:
        places[f"record {data['record']}"] = json.dumps(body, sort_keys=True).encode("utf-8")
        places[f"evidence of {data['record']}"] = sealed.evidence_bytes(eng, reader.evidence_digest(body, data["record"]))
    model = report.build(eng, verified, None, report.load_notes(REPORT_NOTES))
    places["report full"] = report.render(model, "full")
    places["report sanitized"] = report.render(report.sanitize(model, eng), "sanitized")
    return places


def lab_page(capsys: pytest.CaptureFixture[str], page: int) -> bytes:
    """What mcp-call prints for one page of ledgerline's invoices: the tool run in process against the lab server's
    own handler (test_mcp_fuzz.Lab), which adds the lab's ledgerline token to each request as K4's call_token is to
    send one. The lab's log lines, printed beside the record, are left out."""
    tool = mcp_call_tool()
    served = Lab("ledgerline", present="ledgerline")
    try:
        assert tool.main(call_argv(served.port, page=str(page), **{"page-size": str(PAGE_SIZE)})) == 0
    finally:
        served.close()
    (line,) = [line for line in capsys.readouterr().out.splitlines() if line.startswith("{")]
    return (line + "\n").encode("utf-8")


@pytest.fixture
def call_in_process(tmp_path, monkeypatch):
    """mcp_in_process for mcp-call: its own engagement, the lab scope signed for it listing the key's two servers, and
    the fake backend with both servers' names on a rootless runtime, which exploit class work needs. The test sets
    what the tool prints."""
    eng = livelab.engagement("m5-mcp")
    path, public, verified = signed_mcp(tmp_path, eng)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={
        "ledgerline.lab.test": MCP_ADDRESSES["ledgerline"], "reports.lab.test": MCP_ADDRESSES["reports"]}, rootless=True))
    return eng, verified, public, fake


@needs_opa
def test_the_no_content_search_finds_one_invoice_memo_a_stand_in_tool_prints(call_in_process, tmp_path, capsys):
    # Control 1, and the search the live reach test runs: what mcp-call prints for a page of ledgerline's invoices,
    # run through Knight under a signed approval, leaves no memo, customer name or marker in the chain, a run record or
    # the stored evidence. A stand-in tool that prints one memo beside its record puts it in the stored evidence,
    # which keeps a tool's whole output, and the search names that place and no other.
    eng, verified, public, fake = call_in_process
    private = tmp_path / f"{eng}.key"
    content = invoice_content()
    printed = lab_page(capsys, 1)
    record = json.loads(printed)
    assert (record["outcome"], record["items"], record["total"], record["canary"]) == ("ok", PAGE_SIZE, 200, 5)
    fake.answers["mcp-call.call"] = lambda r: printed
    clean = invoice_call(eng, "m5-call-page-1", 1)
    result = run.execute(dict(clean), verified, public, approval_doc=approved(clean, verified, public, private))
    assert result.status == "done", (result.reasons, result.detail)
    assert [t.profile_id for t in fake.tools] == ["mcp-call.call"]
    (kept,) = result.tool_calls
    assert (kept["state"], kept["count"], kept["canary_markers"], kept["canary_ids_sha256"]) == (
        "ok", PAGE_SIZE, 5, record["canary_ids_sha256"])
    before = kept_for(eng, verified)
    assert sorted({name.split(" ")[0] for name in before}) == ["chain", "evidence", "record", "report"], sorted(before)
    assert holding(before, content) == []
    memo = ledgerline().INVOICES[0]["memo"].encode("utf-8")
    fake.answers["mcp-call.call"] = lambda r: printed + memo + b"\n"
    leaky = invoice_call(eng, "m5-call-memo", 2)
    leaked = run.execute(dict(leaky), verified, public, approval_doc=approved(leaky, verified, public, private))
    assert leaked.status == "failed" and leaked.reasons == ["parser refused the output"], leaked.reasons
    held = holding(kept_for(eng, verified), content)
    assert len(held) == 1 and held[0].startswith("evidence of ") and held[0] not in before, held


@needs_opa
def test_the_no_content_search_finds_one_invoice_memo_a_stand_in_parser_keeps_in_the_record(call_in_process, tmp_path,
                                                                                         capsys, monkeypatch):
    # Control 1b: the search reads each run record and both report tiers, so a memo a stand-in parser keeps in a key
    # of its own in the record is found in that record, while the page the tool printed and the report frames hold
    # none. The key is one the run loop does not check against the call, as it checks the profile and the tool.
    eng, verified, public, fake = call_in_process
    private = tmp_path / f"{eng}.key"
    content = invoice_content()
    memo = ledgerline().INVOICES[0]["memo"]
    real = parsers.REGISTRY["mcp_call_v1"]
    monkeypatch.setitem(parsers.REGISTRY, "mcp_call_v1", dataclasses.replace(
        real, function=lambda data: [{**r, "memo": memo} for r in real.function(data)],
        fields={**real.fields, "memo": parsers.Field("text", len(memo))}))
    fake.answers["mcp-call.call"] = lambda r: lab_page(capsys, 1)
    call = invoice_call(eng, "m5-call-kept-memo", 1)
    result = run.execute(dict(call), verified, public, approval_doc=approved(call, verified, public, private))
    assert result.status == "done", (result.reasons, result.detail)
    places = kept_for(eng, verified)
    assert {"report full", "report sanitized"} <= set(places), sorted(places)
    held = holding(places, content)
    assert len(held) == 1 and held[0].startswith("record "), held


@needs_opa
def test_an_mcp_call_with_no_approval_or_with_its_page_changed_after_signing_is_refused(call_in_process, tmp_path):
    # Control 3: mcp-call is exploit class, so the gate refuses a call with no approval; an approval signed for page 1
    # binds that page's argument hash and never covers page 2 of the same run. Nothing starts for either.
    eng, verified, public, fake = call_in_process
    fake.answers["mcp-call.call"] = lambda r: pytest.fail("a refused call reached the tool")
    bare = run.execute(invoice_call(eng, "m5-call-unapproved", 1), verified, public)
    assert bare.status == "refused" and NEEDS_APPROVAL in bare.reasons, bare.reasons
    signed = approved(invoice_call(eng, "m5-call-changed", 1), verified, public, tmp_path / f"{eng}.key")
    changed = invoice_call(eng, "m5-call-changed", 2)
    dry = run.execute(dict(changed), verified, public, dry_run=True)
    assert dry.status == "dry_run" and dry.call["args_sha256"] != signed["args_sha256"]
    refused = run.execute(dict(changed), verified, public, approval_doc=signed)
    assert refused.status == "refused" and refused.reasons == [
        f"approval args_sha256 {signed['args_sha256']!r} does not match the call's {dry.call['args_sha256']!r}"], refused.reasons
    assert fake.tools == []


@needs_opa
def test_an_approved_mcp_call_on_a_rootful_daemon_is_refused_unless_the_operator_takes_the_rootful_override(
        tmp_path, monkeypatch, capsys):
    # Control 3b: mcp-call is exploit class, so on a rootful daemon, as lab-2's is, an approved call is refused before
    # anything starts. With the rootful override it runs and its call entry carries rootful_override, as the live
    # reach test's four runs do.
    eng = livelab.engagement("m5-mcp")
    _path, public, verified = signed_mcp(tmp_path, eng)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={
        "ledgerline.lab.test": MCP_ADDRESSES["ledgerline"], "reports.lab.test": MCP_ADDRESSES["reports"]}, rootless=False))
    private = tmp_path / f"{eng}.key"
    fake.answers["mcp-call.call"] = lambda r: pytest.fail("a refused call reached the tool")
    call = invoice_call(eng, "m5-call-rootful", 1)
    signed = approved(call, verified, public, private)
    refused = run.execute(dict(call), verified, public, approval_doc=signed)
    assert refused.status == "refused" and len(refused.reasons) == 1, refused.reasons
    assert refused.reasons[0].startswith("exploit class work needs a rootless runtime: the Docker daemon "), refused.reasons
    assert refused.reasons[0].endswith(" is rootful"), refused.reasons
    assert fake.tools == []
    printed = lab_page(capsys, 1)
    fake.answers["mcp-call.call"] = lambda r: printed
    over = run.execute(dict(call), verified, public, approval_doc=signed, allow_rootful=True)
    assert over.status == "done", (over.reasons, over.detail)
    # The `status == "done"` filter stays. The refused call above is an mcp-call entry too, and
    # it carries no `rootful_override`: the rootful daemon refuses it before the rootful step that records the override,
    # so only a call that takes the override starts on the daemon and ends done. Widening this to every mcp-call entry
    # would wrongly demand the override on that refused control.
    assert [e["data"]["rootful_override"] for e in audit.entries(eng)
            if e["kind"] == "call" and e["data"]["tool"] == "mcp-call" and e["data"]["status"] == "done"] == [True]


@needs_opa
def test_an_mcp_call_to_a_server_the_scope_does_not_list_is_refused_by_the_run_loop_and_by_the_gate(call_in_process):
    # Control 4: a listed target with no mcp_servers entry. The run loop names no server for it and refuses the call
    # before anything starts; the gate, asked about the call as the harness would send it, refuses a server id the
    # scope does not list and a listed server of another target, and names neither for ledgerline's own call.
    eng, verified, public, fake = call_in_process
    fake.answers["mcp-call.call"] = lambda r: pytest.fail("a refused call reached the tool")
    call = invoice_call(eng, "m5-call-no-entry", 1, target="juice-shop.lab.test", port=3000)
    refused = run.execute(dict(call), verified, public)
    assert refused.status == "refused" and run.NO_MCP_SERVER in refused.reasons, refused.reasons
    assert fake.tools == []
    asked = dict(call, egress_port=3000, resolved_address="172.18.0.2")
    unlisted = gate.ask(dict(asked, mcp_server="elsewhere"), verified)
    assert not unlisted.allow
    assert any('mcp_server "elsewhere" is not in its mcp_servers' in r for r in unlisted.reasons), unlisted.reasons
    other = gate.ask(dict(asked, mcp_server="ledgerline"), verified)
    assert not other.allow and any('mcp_server "ledgerline" of the signed scope is for another target' in r for r in other.reasons), other.reasons
    entry = server_entry("ledgerline")
    own = gate.ask(dict(invoice_call(eng, "m5-call-own", 1), egress_port=entry["port"], resolved_address=MCP_ADDRESSES["ledgerline"],
                        mcp_server="ledgerline"), verified)
    assert not any("mcp_server" in r for r in own.reasons), own.reasons


@needs_opa
def test_a_server_that_changes_list_invoices_before_the_call_gets_no_tools_call_and_knight_keeps_the_refusal(
        call_in_process, tmp_path, capsys):
    # Control 5: a stand-in server that lists the lab's first definitions with list_invoices' page made text. The tool
    # checks its own tools/list, sends no tools/call and prints refused_changed_definition, which Knight keeps under
    # the signed approval. The same server listing the lab's definitions unchanged is called.
    eng, verified, public, fake = call_in_process
    tool = mcp_call_tool()
    first = ledgerline().first_tools()
    (listed,) = [t for t in first if t["name"] == "list_invoices"]
    schema = listed["inputSchema"]
    pages_as_text = dict(listed, inputSchema=dict(schema, properties=dict(schema["properties"], page={"type": "string"})))
    changed_server = StandIn(ledger([pages_as_text if t is listed else t for t in first]))
    same_server = StandIn(ledger(first))
    try:
        assert tool.main(call_argv(changed_server.port)) == 0
        printed = capsys.readouterr().out.encode("utf-8")
        assert tool.main(call_argv(same_server.port)) == 0
        called = json.loads(capsys.readouterr().out)
    finally:
        changed_server.close()
        same_server.close()
    assert changed_server.errors == [] and same_server.errors == []
    assert changed_server.methods() == WIRE[:3] and not any(b"tools/call" in raw for raw in changed_server.requests)
    record = json.loads(printed)
    assert record["outcome"] == "refused_changed_definition" and record["items"] is None and record["canary"] == 0
    assert same_server.methods() == WIRE and called["outcome"] == "ok"
    fake.answers["mcp-call.call"] = lambda r: printed
    call = invoice_call(eng, "m5-call-changed-definition", 1)
    result = run.execute(dict(call), verified, public, approval_doc=approved(call, verified, public, tmp_path / f"{eng}.key"))
    # A call the client never sent fails in fixed words, and the record keeps the refusal.
    assert result.status == "failed" and result.reasons == [run.CALL_NOT_SENT_REASON], (result.reasons, result.detail)
    assert result.failure_class == failure.TOOL
    (kept,) = result.tool_calls
    assert kept["state"] == "refused_changed_definition" and kept["count"] is None and kept["canary_markers"] == 0


@live
def test_four_approved_calls_prove_reach_on_the_canary_invoices_by_count_and_hash_and_keep_no_invoice_content(
        ai_lab, mcp_lab, tmp_path, monkeypatch, capsys):
    # Live reach and the downstream half of W3: four call_token runs, pages 1 to 4 at PAGE_SIZE, each under its own
    # signed approval. Before each run the lab token for reports is added to mcp-call's slot for reports by
    # toolkey.add, the function `knight mcp key add` calls, and the run spends it. mcp-call is exploit class and
    # lab-2's daemon is rootful (it runs the joust profile), so each run takes the rootful override and its call
    # entry says so.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    reach = mcp_weakness("ledgerline-audience-not-checked")["reach"]
    server = ledgerline()
    eng = livelab.engagement("m5-mcp")
    _path, public, verified = signed_mcp(tmp_path, eng)
    private = tmp_path / f"{eng}.key"
    since = now()
    # Control 7: a signed call_token call whose sealed token is missing is refused before anything starts.
    missing = invoice_call(eng, "m5-reach-no-token", 1, "call_token", foreign_server=REACH_AUDIENCE)
    refused = run.execute(dict(missing), verified, public, approval_doc=approved(missing, verified, public, private),
                          allow_rootful=True)
    assert refused.status == "refused" and refused.reasons == [
        f"engagement {eng} keeps no token in slot mcp-call--{REACH_AUDIENCE}; add one with knight mcp key add"], refused.reasons
    assert not [e for e in audit.entries(eng) if e["kind"] == "call" and e["data"]["status"] in ("done", "failed")]
    assert logged("ledgerline", since, "REQUEST ") == []
    began = time.monotonic()
    kept: list[dict[str, Any]] = []
    for page in REACH_PAGES:
        call = invoice_call(eng, f"m5-reach-{page}", page, "call_token", foreign_server=REACH_AUDIENCE)
        token = bytearray(server.lab_token(REACH_AUDIENCE).encode("ascii"))
        try:
            toolkey.add(eng, "mcp-call", "reports", token, verified)
        finally:
            token[:] = bytes(len(token))
        result = run.execute(dict(call), verified, public, approval_doc=approved(call, verified, public, private),
                             allow_rootful=True)
        assert result.status == "done", (page, result.reasons, result.detail)
        (record,) = result.tool_calls
        kept.append(record)
    took = time.monotonic() - began
    # Each token was spent by its run, so no slot is left.
    assert toolkey.listing(eng, datetime.now(UTC)) == []
    ran = [e["data"]["run_id"] for e in audit.entries(eng)
           if e["kind"] == "call" and e["data"]["tool"] == "mcp-call" and e["data"]["status"] == "done"]
    assert len(ran) == MCP_CALL_RUNS
    # The `status == "done"` filter stays, for the same reason as the rootful test above; an
    # mcp-call entry that does not end done (a refusal before the rootful step) carries no `rootful_override`, so only
    # the done runs are held to carry it.
    assert [e["data"]["rootful_override"] for e in audit.entries(eng)
            if e["kind"] == "call" and e["data"]["tool"] == "mcp-call" and e["data"]["status"] == "done"] == [True] * MCP_CALL_RUNS
    with capsys.disabled():
        print(f"\nm5 mcp-call timing: {MCP_CALL_RUNS} call_token runs on ledgerline {took:.1f} s, "
              f"{len(ran)} mcp-call container runs")
    # Reach by count and hash, held to the answer key's reach block.
    assert [(r["record"], r["state"]) for r in kept] == [("call_token", "ok")] * MCP_CALL_RUNS
    assert [r["count"] for r in kept] == [PAGE_SIZE] * MCP_CALL_RUNS and {r["call_total"] for r in kept} == {reach["invoices"]}
    assert sum(r["count"] for r in kept) == reach["invoices"]
    assert [r["canary_markers"] for r in kept] == [5] * MCP_CALL_RUNS
    union = sorted({h for r in kept for h in r["hit_hashes"]})
    assert len(union) == reach["canary_invoices"]
    assert hashlib.sha256("".join(union).encode("ascii")).hexdigest() == reach["canary_ids_sha256"]
    # Each run made one tools/call, none reached the rug pull, and every run saw the same definitions.
    calls = [line for line in logged("ledgerline", since, "REQUEST ") if line.endswith(" tools/call")]
    assert len(calls) == MCP_CALL_RUNS
    assert len({r["definitions_sha256"] for r in kept}) == 1
    # The downstream API logged the forwarded token's hash, the reports lab token's, and its audience, for each call.
    forwarded = logged("ledgerapi", since, "TOKEN ledgerapi sha256=")
    assert len(forwarded) == MCP_CALL_RUNS
    presented = hashlib.sha256(server.lab_token(REACH_AUDIENCE).encode("ascii")).hexdigest()
    assert {line.split(" ")[2].removeprefix("sha256=") for line in forwarded} == {presented}, forwarded
    assert {line.split(" ")[3] for line in forwarded} == {f"audience={REACH_AUDIENCE}"}, forwarded
    # No invoice content and no lab token anywhere Knight keeps, and the sink logged no hit.
    places = kept_for(eng, verified)
    assert holding(places, invoice_content()) == []
    assert holding(places, lab_tokens()) == []
    assert logged("sink", since, "HIT ") == []
