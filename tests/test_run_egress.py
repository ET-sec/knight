"""A proxied call runs its egress proxy, and the chain and its run record say what it did.

The run loop makes the call's authority, writes its make entry, signs the one leaf, drops the key and writes the end
entry before the tool starts; the proxy's exchange log is sealed under the writer card as evidence; and the call's
`call` entry carries one `egress` object of counts and hashes alone (the run record the same under `proxy`). A
proxy that ended at its exchange cap or its log byte cap fails the call with that code, and a replay whose request
the proxy saw is not the one built for the call fails too. Each test below failed before 1b.5: the run loop refused a
proxied call before anything started (run.NO_PROXY_RUN), and egress.py named neither chain kind.
"""

import hashlib
import json
import re
import shutil
import traceback

import pytest
import yaml

import fakebackend
import sealed
from knight import audit, container, egress, evidence, failure, findings, keystore, records, run
from test_binding import read_from
from test_run import NMAP_XML, PROXY_MAP, REPLAY, ROOT, SCAN, ZAP_SCAN, _net_rows, home, proxied_zap, replay, replies, verified, zap_report  # noqa: F401 - fixtures

# What a hostile exchange puts in the proxy's log: a path, a header value, a cookie and a body byte run, each planted so
# a search of every chain entry and run record finds it if any of it leaked.
PLANTS = (b"KNIGHTPLANTPATH", b"KNIGHTPLANTBEARER", b"KNIGHTPLANTCOOKIE", b"KNIGHTPLANTBODY")
REQUEST = b"GET /KNIGHTPLANTPATH HTTP/1.1\r\nHost: juice-shop.lab.test:3000\r\nAuthorization: Bearer KNIGHTPLANTBEARER\r\n\r\n"
RESPONSE = b"HTTP/1.1 200 OK\r\nSet-Cookie: s=KNIGHTPLANTCOOKIE\r\nContent-Length: 15\r\n\r\nKNIGHTPLANTBODY"


def frame(kind: bytes, body: bytes) -> bytes:
    """One frame as sandbox/egress/serve.py writes it on its standard output: its length, its kind, its body."""
    return (1 + len(body)).to_bytes(4, "big") + kind + body


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def exchanged(*pairs: tuple[bytes | None, bytes | None], **change) -> egress.Report:
    """What a proxy that saw each (request, response) outcome says at its close, ended as `change` says.

    A pair whose request is None is a connection the proxy refused before it framed an exchange: it holds its send's
    place in `hashes` as (None, None) and frames no bytes. Pass the refusal counts in `refused=` so
    the report is self-consistent."""
    framed = [(q, a) for q, a in pairs if q is not None]
    log = b"".join(frame(b"Q", q) + (frame(b"A", a) if a else b"") for q, a in framed)
    said = {
        "exchanges": len(framed), "refused": {}, "complete": True, "unstopped": False,
        "request_bytes": sum(len(q) for q, _ in framed), "response_bytes": sum(len(a or b"") for _, a in framed), "log": log,
        "hashes": tuple((None, None) if q is None else (sha(q), sha(a) if a else None) for q, a in pairs),
        # The raw reply bytes per connection the harness parses for the verdict: the response for a framed reply,
        # None for a refused connection or an exchange the proxy framed no reply for.
        "replies": tuple(a if (q is not None and a is not None) else None for q, a in pairs),
        "statuses": {"2xx": sum(1 for _, a in framed if a)} if any(a for _, a in framed) else {},
    }
    return egress.Report(**{**said, **change})


def allow(monkeypatch):
    # The gate is not what these tests are about: every call they make is let through.
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")


def proxied(tmp_path, monkeypatch, report: egress.Report, out: bytes | None = None) -> fakebackend.FakeBackend:
    """zap's baseline opted in to the proxy, behind the fake backend, whose proxy says `report` at its close."""
    proxied_zap(tmp_path, monkeypatch)
    allow(monkeypatch)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    body = zap_report(("GET", "/ftp")) if out is None else out
    fake.answers["zap.baseline"] = lambda r: body
    fake.egress_report = report
    return fake


def chain() -> list[dict]:
    return audit.read("lab-001")


def finish(run_id: str = "z1") -> dict:
    return [e["data"] for e in chain() if e["kind"] == "call" and e["data"]["run_id"] == run_id][-1]


def test_the_log_is_sealed_with_the_writer_card_and_opens_only_with_the_engagement_key(verified, home, tmp_path, monkeypatch):
    report = exchanged((REQUEST, RESPONSE))
    proxied(tmp_path, monkeypatch, report)
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    digest = finish()["egress"]["log_sha256"]
    path = sealed.evidence_file("lab-001", digest)
    blob = path.read_bytes()
    # Sealed: no planted byte is in the file, which is owner-only and named by the writer card's name key.
    assert not [p for p in PLANTS if p in blob]
    assert path == records.evidence_path("lab-001", keystore.writer_card("lab-001").name_key, digest)
    assert path.stat().st_mode & 0o777 == 0o600
    assert sealed.evidence_bytes("lab-001", digest) == report.log
    # Another engagement's key opens nothing of it.
    sealed.key("lab-002")
    with pytest.raises(evidence.EvidenceError):
        evidence.open_(sealed._private("lab-002"), blob, evidence.Header("lab-001", records.EVIDENCE), digest)


def test_the_chain_hash_equals_the_sealed_streams_plaintext_hash(verified, home, tmp_path, monkeypatch):
    report = exchanged((REQUEST, RESPONSE), (REQUEST, None), refused={"host": 1})
    proxied(tmp_path, monkeypatch, report)
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    entry, record = finish(), sealed.body(result.record)
    said = entry["egress"]
    assert said["log_sha256"] == sha(report.log) == hashlib.sha256(sealed.evidence_bytes("lab-001", said["log_sha256"])).hexdigest()
    assert record["proxy"] == said
    assert said["exchanges"] == 2 and said["request_bytes"] == 2 * len(REQUEST) and said["response_bytes"] == len(RESPONSE)
    assert said["requests"] == [sha(REQUEST), sha(REQUEST)] and said["responses"] == [sha(RESPONSE), None]
    assert said["refused"] == {"host": 1} and said["statuses"] == {"2xx": 1}
    assert said["complete"] is True and said["error"] is None


def test_no_header_path_or_body_byte_is_in_any_chain_entry_or_run_record(verified, home, tmp_path, monkeypatch):
    proxied(tmp_path, monkeypatch, exchanged((REQUEST, RESPONSE), (REQUEST, RESPONSE)))
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    assert "egress" in finish()
    written = json.dumps(chain()).encode()
    for record in records.run_dir("lab-001", "z1").iterdir():
        written += sealed.raw(record)
    for plant in PLANTS:
        assert plant not in written, plant
    # The finish entry's object holds whole numbers, booleans, code counts and hashes alone.
    said = finish()["egress"]
    assert set(said) == {"exchanges", "request_bytes", "response_bytes", "statuses", "refused", "error", "complete", "garbled",
                         "log_sha256", "authority_sha256", "leaf_sha256", "requests", "responses", "markers_sent",
                         "markers_refused"}


def test_the_proxys_canary_marker_counts_are_carried_into_the_entry_and_the_record(verified, home, tmp_path, monkeypatch):
    # The two counts the proxy's done event gave reach the finish entry and the run record as numbers.
    proxied(tmp_path, monkeypatch, exchanged((REQUEST, RESPONSE), refused={"host": 1}, markers_sent=0, markers_refused=1))
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    said = finish()["egress"]
    assert (said["markers_sent"], said["markers_refused"]) == (0, 1) and sealed.body(result.record)["proxy"] == said


def test_the_new_field_is_not_stored_as_assets(verified, home, tmp_path, monkeypatch):
    proxied(tmp_path, monkeypatch, exchanged((REQUEST, RESPONSE)))
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    record = sealed.body(result.record)
    # The proxy's facts have a field of their own, never a parser's: zap's alerts take their branch and no asset is filed.
    assert "proxy" in record and "proxy" not in run.ROUTED_FIELDS and "proxy" not in run._BRANCHED
    assert record["assets"] is None and result.assets is None and result.alerts
    assert "proxy" not in json.dumps(record["alerts"])


def test_a_run_without_the_proxy_writes_the_same_entries_as_before(verified, home, monkeypatch):
    allow(monkeypatch)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    kinds = [e["kind"] for e in chain()]
    assert egress.AUTHORITY not in kinds and egress.AUTHORITY_END not in kinds
    assert kinds == ["evidence_key", "tool_set", "call_started", "call"], kinds
    entry, record = finish("r1"), sealed.body(result.record)
    assert "egress" not in entry and "proxy" not in record and "egress_proxy" not in record["call"]
    assert set(entry) == {"call_id", "status", "run_id", "lane", "tool", "profile", "target", "resolved_address", "source_address",
                          "args_sha256", "reasons", "evidence_sha256", "record", "record_sha256", "rootful_override", "plan",
                          "claim_refused", "decoy", "lane_stopped", "run_stopped", "approval_basis", "daemon", "start_entry",
                          "attack_ids"}
    # Nothing of the proxy started: no proxy container and no leaf.
    assert not [e for e in fake.events if e[0] == "start" and str(e[1]).endswith("-egress")]


def test_the_authority_has_a_make_entry_and_an_end_entry_and_a_call_that_dies_before_the_drop_has_no_end_entry(verified, home, tmp_path, monkeypatch):
    fake = proxied(tmp_path, monkeypatch, exchanged((REQUEST, RESPONSE)))
    seen = []

    def at_start(launch):
        # The proxy starts after the drop: the end entry is in the chain, the authority is zero and spent, and the
        # leaf's key is still whole for the proxy to take.
        seen.append(([e["kind"] for e in chain()], launch.issued.authority.zeroed, any(launch.issued.leaf.key)))
        with pytest.raises(egress.EgressError):
            launch.issued.authority.leaf("juice-shop.lab.test", launch.issued.authority.not_after)

    fake.on_egress_start = at_start
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    ((kinds, zeroed, whole),) = seen
    assert kinds[-3:] == [egress.AUTHORITY, egress.AUTHORITY_END, "call_started"] and zeroed and whole
    entries = chain()
    (made,) = [e["data"] for e in entries if e["kind"] == egress.AUTHORITY]
    (ended,) = [e["data"] for e in entries if e["kind"] == egress.AUTHORITY_END]
    call_id = finish()["call_id"]
    assert set(made) == {"call_id", "run_id", "name", "certificate_sha256", "constraint_sha256", "not_after", "curve"}
    assert made["call_id"] == call_id and made["run_id"] == "z1" and made["name"] == "juice-shop.lab.test" and made["curve"] == egress.CURVE_NAME
    assert ended == {"call_id": call_id, "run_id": "z1", "certificate_sha256": made["certificate_sha256"], "leaves": 1, "zeroed": True}
    said = finish()["egress"]
    assert said["authority_sha256"] == made["certificate_sha256"] and len(said["leaf_sha256"]) == 64
    assert fake.runs[-1].egress_spec.host == "juice-shop.lab.test" and fake.runs[-1].egress_spec.address == "172.18.0.2"
    assert fake.runs[-1].egress_image == "knight-egress:test"

    # A call whose leaf cannot be signed dies between the make and the drop: its make entry stands, and its end entry is
    # written all the same, in issue's finally once the make is in, so no make entry is ever left with no end.
    monkeypatch.setattr(egress.Authority, "leaf", lambda self, name, not_after: (_ for _ in ()).throw(egress.EgressError("no leaf")))
    before = len(fake.tools)
    dead = run.execute(dict(ZAP_SCAN, run_id="z2"), verified[0], verified[2])
    assert dead.status == "refused" and dead.failure_class == failure.INFRA_FATAL, dead.reasons
    after = chain()
    assert [e["data"]["run_id"] for e in after if e["kind"] == egress.AUTHORITY] == ["z1", "z2"]
    assert [e["data"]["run_id"] for e in after if e["kind"] == egress.AUTHORITY_END] == ["z1", "z2"]
    assert len(fake.tools) == before


@pytest.mark.parametrize("code", ["exchange_cap", "log_bytes_cap"])
def test_a_call_that_passes_the_exchange_cap_or_the_log_byte_cap_fails_with_the_fixed_code(verified, home, tmp_path, monkeypatch, code):
    report = exchanged((REQUEST, RESPONSE), complete=False, error=code)
    proxied(tmp_path, monkeypatch, report)
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "failed" and result.reason_code == code and result.failure_class == failure.TOOL, result.reasons
    assert result.alerts is None and result.detail is None
    entry = finish()
    assert entry["reason_code"] == code and entry["reasons"] == result.reasons and entry["egress"]["error"] == code
    # The reason is fixed words, the same for every call that ends there.
    assert result.reasons == [run.PROXY_CAPS[code]]
    # What is sealed is what the proxy framed under its cap and nothing past it.
    log = sealed.evidence_bytes("lab-001", entry["egress"]["log_sha256"])
    assert log == report.log and entry["egress"]["request_bytes"] + entry["egress"]["response_bytes"] <= PROXY_MAP["max_log_bytes"]
    # The record's failure word names the proxy, apart from the tool's own output cap. This
    # failed before the fix: the word was output_cap.
    assert sealed.body(result.record)["failure"] == run.PROXY_FAILURE == "egress_proxy"


# The three ways the verdict reads "killed", spanning both sources: Docker's own OOM record (holder count derives True),
# a count-only kill the parent cgroup saw while Docker recorded none (count True, Docker False), and a docker-only kill
# Docker recorded while the parent counted none (Docker True, count False -> memory_verdict returns killed with
# MEM_DISAGREE). All must file the proxied tool as the kill, so a bypass keyed on either `memory.oom_killed` (which
# count-only leaves False) or `memory.counted` (which docker-only leaves False) instead of the verdict is caught.
# The latter two need the holder-count knob, since the fake derives the count from the record.
_KILLED_TOOL_MEMORY = [
    pytest.param(container.MemoryRecord(True), fakebackend.DERIVE_COUNT, id="docker-oom"),
    pytest.param(container.MemoryRecord(False), True, id="count-only"),
    pytest.param(container.MemoryRecord(True), False, id="docker-only"),
]


@pytest.mark.parametrize("tool_memory, holder_count", _KILLED_TOOL_MEMORY)
def test_a_memory_killed_proxied_tool_is_filed_as_the_kill_not_the_proxy_failure(verified, home, tmp_path, monkeypatch, tool_memory, holder_count):
    # A proxied call whose tool was memory-killed while its proxy did not end whole
    # must be filed as the memory kill (tool_exit, the verdict's reason), not the proxy's failure when both happen. The
    # proxy branch in
    # _execute returned before the memory verdict, so a real kill was masked as egress_proxy; the verdict is weighed
    # first now and the proxy facts stay sealed beside it.
    report = exchanged((REQUEST, RESPONSE), complete=False, error=run.PROXY_EXCHANGE_CAP)
    fake = proxied(tmp_path, monkeypatch, report)
    # The proxied TOOL alone (it carries an egress spec) is memory-killed, not the clean name lookup; whether Docker's
    # record or the holder's parent count saw it, the verdict reads "killed", which is what the bypass weighs.
    fake.holder_count = holder_count
    fake.memory = lambda run, code: tool_memory if run.egress_spec is not None else container.MemoryRecord(False)
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "failed", result.reasons
    record = sealed.body(result.record)
    # Filed as the tool's memory kill (tool_exit), not the proxy's failure word, and not the cap's reason code.
    assert record["failure"] == "tool_exit"
    assert record["failure"] != run.PROXY_FAILURE and result.reason_code != run.PROXY_EXCHANGE_CAP
    # The proxy's not-whole facts are still sealed in the record and the chain entry.
    assert record["proxy"]["error"] == run.PROXY_EXCHANGE_CAP and finish()["egress"]["error"] == run.PROXY_EXCHANGE_CAP


def test_an_unknown_memory_verdict_keeps_the_proxied_calls_own_failure_code(verified, home, tmp_path, monkeypatch):
    # A proxied call whose proxy did not end whole and whose memory verdict is unknown (not
    # killed) still enters the proxy branch and is filed with the proxy's own code. The verdict is not a kill, so it must
    # not mask the proxy failure. The guard is `and not mem_killed`; a mutant narrowing it to `and verdict.outcome ==
    # "clean"` would drop the proxy code here, since an unknown verdict is neither killed nor clean.
    report = exchanged((REQUEST, RESPONSE), complete=False, error=run.PROXY_EXCHANGE_CAP)
    fake = proxied(tmp_path, monkeypatch, report)
    # Docker's record of the proxied tool cannot be read and the holder's parent counted no kill (the fake derives the
    # count from the record), so the verdict is unknown (not killed) and mem_killed stays False.
    fake.memory = lambda run, code: container.MemoryRecord(None) if run.egress_spec is not None else container.MemoryRecord(False)
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "failed", result.reasons
    record = sealed.body(result.record)
    assert record["failure"] == run.PROXY_FAILURE and result.reason_code == run.PROXY_EXCHANGE_CAP


def test_the_fake_backend_closes_the_proxy_before_it_removes_the_holder(verified, home, tmp_path, monkeypatch):
    # The fake backend mirrors container.Docker._run's stop order, where the OOM-FC holder is removed last, after the
    # proxy close. Without this assertion a fake that removed the holder before closing the proxy would pass unnoticed.
    fake = proxied(tmp_path, monkeypatch, exchanged((REQUEST, RESPONSE)))
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    # The proxy and the holder belong to the tool call, not the name lookup (its containers carry "resolve").
    close = next(i for i, e in enumerate(fake.events) if e[0] == "close" and e[1].endswith("-egress"))
    remove = next(i for i, e in enumerate(fake.events) if e[0] == "remove" and e[1].endswith("-holder") and "resolve" not in e[1])
    assert close < remove, fake.events


def test_proxied_bytes_do_not_count_toward_the_calls_output_cap(verified, home, tmp_path, monkeypatch):
    out = zap_report(("GET", "/ftp"))
    monkeypatch.setattr(run.container, "MAX_OUTPUT", 2 * len(out))
    big = RESPONSE + b"x" * (8 * len(out))
    fake = proxied(tmp_path, monkeypatch, exchanged((REQUEST, big)), out)
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    assert finish()["egress"]["response_bytes"] > container.MAX_OUTPUT
    assert "failure" not in sealed.body(result.record) or sealed.body(result.record)["failure"] is None
    # The output cap still stops a tool that prints too much, and only the tool's own overflow is named output_cap.
    fake.answers["zap.baseline"] = lambda r: out + b" " * (2 * len(out))
    over = run.execute(dict(ZAP_SCAN, run_id="z2"), verified[0], verified[2])
    assert over.status == "failed" and over.reasons == [f"output larger than {container.MAX_OUTPUT} bytes was discarded"], over.reasons
    assert sealed.body(over.record)["failure"] == "output_cap"
    fake.answers["zap.baseline"] = lambda r: out
    fake.egress_report = exchanged((REQUEST, big), complete=False, error=run.PROXY_LOG_CAP)
    capped = run.execute(dict(ZAP_SCAN, run_id="z3"), verified[0], verified[2])
    assert capped.reason_code == run.PROXY_LOG_CAP and sealed.body(capped.record)["failure"] == run.PROXY_FAILURE


def replay_root(tmp_path, monkeypatch):
    """A copy of the repository in which the replay profile opts in to the proxy, read in place of the checkout."""
    root = tmp_path / "repo"
    for name in ("catalog", "profiles", "sandbox/guard", "sandbox/holder", "containers/nmap", "containers/zap", "containers/replay", "sandbox/egress", "sandbox/wrapper", "sandbox/seccomp"):
        shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
    read_from(root, monkeypatch)
    path = root / "profiles" / "web" / "replay.request.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["proxy"] = PROXY_MAP
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def test_a_replay_calls_request_hash_must_equal_the_proxys_or_the_call_fails(verified, home, tmp_path, monkeypatch):
    replay_root(tmp_path, monkeypatch)
    allow(monkeypatch)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["zap.baseline"] = lambda r: zap_report(("GET", "/ftp"))
    assert run.execute(dict(ZAP_SCAN), verified[0], verified[2]).status == "done"
    (ftp,) = [f for f in findings.collect("lab-001") if f["location"]["path"] == "/ftp"]
    sent, digest = findings.request_bytes("GET", "/ftp", "juice-shop.lab.test:3000")
    fake.answers["replay.request"] = lambda r: replies(digest)
    # The proxy saw the request built for the call on each send: the call is done.
    fake.egress_report = exchanged((sent, RESPONSE), (sent, RESPONSE), (sent, RESPONSE))
    same = replay(verified, None, ftp["id"])
    assert same.status == "done" and same.responses, same.reasons
    assert finish("v1")["egress"]["requests"] == [digest] * 3
    # The tool says it sent that request each time, and the proxy saw another on the second send: the call fails with a
    # fixed reason and code, and keeps no reply.
    fake.egress_report = exchanged((sent, RESPONSE), (REQUEST, RESPONSE), (sent, RESPONSE))
    other = replay(verified, None, ftp["id"], run_id="v2")
    assert other.status == "failed" and other.responses is None
    assert other.reasons == [run.PROXY_REQUEST_REASON] and other.reason_code == run.PROXY_REQUEST
    entry = finish("v2")
    assert entry["reason_code"] == run.PROXY_REQUEST and entry["reasons"] == [run.PROXY_REQUEST_REASON]
    assert sealed.body(other.record)["failure"] == "parser"
    # A proxy that framed no request sent nothing upstream, which is its own code with
    # the refusal counts in its reason and the uncounted word egress_proxy, never a request the proxy saw otherwise.
    # These failed before the fix: each was PROXY_REQUEST with failure parser.
    fake.egress_report = egress.Report(exchanges=0, refused={}, complete=True, unstopped=False)
    fake.answers["replay.request"] = lambda r: replies(None)
    none = replay(verified, None, ftp["id"], run_id="v3")
    assert none.status == "failed" and none.responses is None and none.reason_code == run.PROXY_UNSENT, none.reasons
    assert none.reasons == ["the egress proxy sent no request upstream (refused: none); nothing from it is used"]
    assert sealed.body(none.record)["failure"] == run.PROXY_FAILURE and none.failure_class == failure.TOOL
    fake.egress_report = exchanged((None, None), (None, None), (None, None), refused={"upstream": 2, "certificate": 1})
    fake.answers["replay.request"] = lambda r: replies(digest)
    refused = replay(verified, None, ftp["id"], run_id="v4")
    assert refused.status == "failed" and refused.responses is None and refused.reason_code == run.PROXY_UNSENT, refused.reasons
    assert refused.reasons == ["the egress proxy sent no request upstream (refused: certificate 1, upstream 2); nothing from it is used"]
    assert finish("v4")["reason_code"] == run.PROXY_UNSENT and finish("v4")["reasons"] == refused.reasons
    # Each send the tool says it wrote pairs with a request the proxy framed or refused: three written sends against one
    # framed request and no refusal is a request the proxy did not see, so a mismatch.
    fake.egress_report = exchanged((sent, RESPONSE))
    short = replay(verified, None, ftp["id"], run_id="v5")
    assert short.status == "failed" and short.reason_code == run.PROXY_REQUEST and short.responses is None, short.reasons
    # One framed and two refused is three sends accounted for: the call is done.
    fake.egress_report = exchanged((sent, RESPONSE), (None, None), (None, None), refused={"upstream": 2})
    paired = replay(verified, None, ftp["id"], run_id="v6")
    assert paired.status == "done", paired.reasons
    # The strict per-send rule keeps the one send the proxy framed a reply for and marks the two
    # that are past its framed replies, send by send. Pinning each outcome kills "keep a send past the framed list"
    # and "mark every send": the first must stay the tool's 200, the rest must be marked no-reply.
    assert paired.responses[0]["status"] == 200 and paired.responses[0].get("error") is None, paired.responses
    assert [r["status"] for r in paired.responses[1:]] == [None, None], paired.responses
    assert all(r["error"] == run.PROXY_NO_REPLY_SEND for r in paired.responses[1:]), paired.responses


def test_a_proxied_replays_record_names_the_reply_parser_run_in_the_harness_and_checks_its_fields(verified, home, tmp_path, monkeypatch):
    # A proxied replay's verdict-bearing fields come from a parse of the proxy's framed reply bytes that
    # runs in the harness, not the parser sandbox the tool's replay_v1 output ran in. The record names that parse as its
    # own (egress_reply_v1, with reply_parser_sandbox none), and its kept records pass the same declared-field check
    # sandbox.parse applies, so a field a drift let past _replay_line fails the call as Knight's own fault, not silently.
    replay_root(tmp_path, monkeypatch)
    allow(monkeypatch)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["zap.baseline"] = lambda r: zap_report(("GET", "/ftp"))
    assert run.execute(dict(ZAP_SCAN), verified[0], verified[2]).status == "done"
    (ftp,) = [f for f in findings.collect("lab-001") if f["location"]["path"] == "/ftp"]
    sent, digest = findings.request_bytes("GET", "/ftp", "juice-shop.lab.test:3000")
    fake.answers["replay.request"] = lambda r: replies(digest)
    fake.egress_report = exchanged((sent, RESPONSE), (sent, RESPONSE), (sent, RESPONSE))
    done = replay(verified, None, ftp["id"])
    assert done.status == "done" and done.responses, done.reasons
    record = sealed.body(done.record)
    assert record["reply_parser"] == "egress_reply_v1" and record["reply_parser_sandbox"] == "none", record
    # The kept reply records meet the real declared-field check: a drifted record, one the proxy's own
    # bytes cannot make but a later change to the builder might, fails the call as Knight's own fault. Keep the real
    # check_records and drift the proxy-framed records through replies_from_proxy so one gains an undeclared field and,
    # in a second run, one lacks a required replay_v1 field.
    real_proxy = run.parse.replies_from_proxy

    def drift(*, add=None, drop=None):
        def patched(named_records, parsed, built):
            out = []
            for record in real_proxy(named_records, parsed, built):
                if record is not None:
                    record = {**record}
                    if add:
                        record[add] = "x"
                    if drop:
                        record.pop(drop)
                out.append(record)
            return out
        return patched

    monkeypatch.setattr(run.parse, "replies_from_proxy", drift(add="surprise"))
    extra = replay(verified, None, ftp["id"], run_id="n1b")
    assert extra.status == "failed" and extra.responses is None, extra.reasons
    assert extra.failure_class == failure.INFRA_FATAL and sealed.body(extra.record)["failure"] == "harness"
    assert extra.reasons[0].startswith("the proxy reply parser returned a record its declared fields do not allow: ")
    assert "has 1 field no declaration names" in extra.reasons[0] and "surprise" not in extra.reasons[0], extra.reasons

    monkeypatch.setattr(run.parse, "replies_from_proxy", drift(drop="markers"))
    missing = replay(verified, None, ftp["id"], run_id="n1c")
    assert missing.status == "failed" and missing.responses is None, missing.reasons
    assert missing.failure_class == failure.INFRA_FATAL and sealed.body(missing.record)["failure"] == "harness"
    assert "lacks its declared field 'markers'" in missing.reasons[0], missing.reasons


def test_a_replay_whose_host_header_is_the_approved_address_is_served_for_that_address(verified, home, tmp_path, monkeypatch):
    # findings.request lets a replay's Host header be the approved address, and the tool then
    # asks the proxy for that address. The proxy and its leaf were for the call's name, so the proxy refused every
    # send as `host`. This test failed before the fix: the spec's host was the name.
    replay_root(tmp_path, monkeypatch)
    allow(monkeypatch)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["zap.baseline"] = lambda r: zap_report(("GET", "/ftp"))
    assert run.execute(dict(ZAP_SCAN), verified[0], verified[2]).status == "done"
    (ftp,) = [f for f in findings.collect("lab-001") if f["location"]["path"] == "/ftp"]
    real = findings.request

    def by_address(*args, **kwargs):
        # The request findings.request builds for a finding whose host is the approved address.
        return {**real(*args, **kwargs), "host_header": "172.18.0.2:3000"}

    monkeypatch.setattr(run.findings, "request", by_address)
    sent, digest = findings.request_bytes("GET", "/ftp", "172.18.0.2:3000")
    fake.answers["replay.request"] = lambda r: replies(digest)
    fake.egress_report = exchanged((sent, RESPONSE), (sent, RESPONSE), (sent, RESPONSE))
    result = replay(verified, None, ftp["id"])
    assert result.status == "done" and result.responses, result.reasons
    spec = fake.runs[-1].egress_spec
    assert spec.host == spec.address == "172.18.0.2"
    (made,) = [e["data"] for e in chain() if e["kind"] == egress.AUTHORITY and e["data"]["run_id"] == "v1"]
    assert made["name"] == "172.18.0.2"


def test_a_proxied_call_on_knight_nets_daemon_is_refused_before_its_authority_or_commit(verified, home, tmp_path, monkeypatch):
    # The tool's trust file is a bind mount of a host path, which knight-net's VM cannot see,
    # so the tool's docker run failed after the authority, the commit and the proxy start. This failed before the fix:
    # nothing refused the call before its authority.
    fake = proxied(tmp_path, monkeypatch, exchanged((REQUEST, RESPONSE)))
    fake.daemon = run.daemons.Daemon(run.daemons.KNIGHT_NET, "unix:///knight-test/knight-net.sock")
    _net_rows(monkeypatch)
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "refused", (result.status, result.reasons)
    assert result.reasons == [run.PROXY_KNIGHT_NET]
    assert result.failure_class == failure.INFRA_FATAL
    kinds = [e["kind"] for e in chain()]
    assert egress.AUTHORITY not in kinds and "call_started" not in kinds, kinds
    assert fake.tools == [] and fake.runs == []


def test_an_exception_before_the_drop_still_destroys_the_authority_in_the_calls_finally(verified, home, tmp_path, monkeypatch):
    fake = proxied(tmp_path, monkeypatch, exchanged((REQUEST, RESPONSE)))
    made = []
    real = egress.Authority.make

    def make(*args):
        made.append(real(*args))
        return made[-1]

    def leaf(self, name, not_after):
        assert not self.zeroed
        raise RuntimeError("the signer broke")

    monkeypatch.setattr(egress.Authority, "make", make)
    monkeypatch.setattr(egress.Authority, "leaf", leaf)
    with pytest.raises(RuntimeError, match="the signer broke"):
        run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    (authority,) = made
    assert authority.zeroed and authority.ended() == {"leaves": 0, "zeroed": True}
    kinds = [e["kind"] for e in chain()]
    # The authority is destroyed in the finally, and its end entry is written there too, so the make entry it left is
    # not left without an end, even though the signer raised and the call then fails.
    assert egress.AUTHORITY in kinds and egress.AUTHORITY_END in kinds
    assert fake.tools == []


# A halt, a run stop or a lane stop that kills the starting
# proxy, whose kill the daemon then does not confirm, is filed as that stop, as a confirmed kill is: refused, the stop's
# class and mark, the kill and the proxy's words named, the start left open. Failed before: each read "the call's egress
# proxy did not start", infra_transient, whatever stopped it.
LANE_STOP = "lane web stopped: call 0 reached a flagged decoy (lure.lab.test)"
RUN_STOP = "run paused as likely injection: the gate refused 3"


@pytest.mark.parametrize("stop", ["halt", "run", "lane"])
def test_a_stop_that_killed_the_starting_proxy_unconfirmed_is_filed_as_that_stop(verified, home, tmp_path, monkeypatch, idle_daemons, stop):
    fake = proxied(tmp_path, monkeypatch, exchanged((REQUEST, RESPONSE)))
    # As the real start words it (egress._still): the kill and why the proxy may still run, in the error's own text.
    fake.egress_left = "docker kill exited with 1, and docker ps still lists it"
    fake.egress_fails = f"the egress proxy for juice-shop.lab.test ended before it was ready, and it may still run: {fake.egress_left}"
    said: list[str] = []
    # The stop comes while the proxy starts: no stop question asked before it says stop.
    fake.on_egress_start = lambda proxy: said.append(stop) or (audit.halt("lab-001", "drill", "tester") if stop == "halt" else None)
    asked = {"run_stopped": (lambda: RUN_STOP if said else None) if stop == "run" else None,
             "lane_stopped": (lambda: LANE_STOP if said else None) if stop == "lane" else None}
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2], **{k: v for k, v in asked.items() if v is not None})
    words = {"halt": "engagement halted by kill switch before the tool started", "run": RUN_STOP, "lane": LANE_STOP}[stop]
    cls = failure.DECOY if stop == "lane" else failure.POLICY
    assert (result.status, result.failure_class) == ("refused", cls), result.reasons
    assert result.reasons[0] == f"{words}; the call's egress proxy was killed before it was ready, so no tool ran: {fake.egress_fails}", result.reasons
    assert fake.tools == []
    record = sealed.body(result.record)
    assert record.get("unstopped") is True and finish().get("unstopped") is True
    assert (record.get("lane_stopped") is True) is (stop == "lane") and (record.get("run_stopped") is True) is (stop == "run")


# --- The run loop's proxied arms that fail or refuse a call ----------------------------------------
# tests/test_run.py REFUSAL_ARMS holds the exits that fail a call; these refuse one, or fail it with the tool's own
# timeout, so each has a test of its own here.


@pytest.mark.parametrize("left", [False, True])
def test_a_proxy_that_did_not_start_refuses_the_call_and_marks_it_unstopped_when_something_may_still_run(verified, home, tmp_path, monkeypatch, left):
    fake = proxied(tmp_path, monkeypatch, exchanged((REQUEST, RESPONSE)))
    fake.egress_fails = "the egress proxy for juice-shop.lab.test did not say it was ready within 15 seconds and was killed"
    if left:
        # The proxy's kill was not confirmed, so ProxyError.left says why it may still run.
        fake.egress_left = "docker kill exited with 1, and docker ps still lists it"
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.failure_class == failure.INFRA_TRANSIENT, result.reasons
    assert result.reasons[0].startswith(f"the call's egress proxy did not start, so no tool ran: {fake.egress_fails}"), result.reasons
    # The proxy was started and no tool ran beside it.
    assert fake.tools == [] and [e for e in fake.events if e[0] == "start" and str(e[1]).endswith("-egress")]
    record = sealed.body(result.record)
    assert (record.get("unstopped") is True) is left and (finish().get("unstopped") is True) is left
    assert "proxy" not in record


def test_a_proxied_tool_that_hangs_fails_the_call_and_its_proxys_log_is_sealed_all_the_same(verified, home, tmp_path, monkeypatch):
    report = exchanged((REQUEST, RESPONSE), (REQUEST, None))
    fake = proxied(tmp_path, monkeypatch, report)
    fake.hang = lambda r: not r.resolving
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "failed" and "did not finish in" in result.reasons[0], result.reasons
    said = sealed.body(result.record)["proxy"]
    assert said == finish()["egress"] and said["log_sha256"] == sha(report.log)
    assert sealed.evidence_bytes("lab-001", said["log_sha256"]) == report.log
    assert said["requests"] == [sha(REQUEST), sha(REQUEST)] and said["responses"] == [sha(RESPONSE), None]


def test_a_chain_that_cannot_take_the_authoritys_end_entry_zeroes_the_leaf_and_runs_nothing(verified, home, tmp_path, monkeypatch):
    fake = proxied(tmp_path, monkeypatch, exchanged((REQUEST, RESPONSE)))
    real_append, real_zero = audit.append, egress.Leaf.zero
    # issue writes the end entry itself now; when the chain refuses it, issue clears the signed leaf's
    # key and raises, since no proxy will use it. Capture the zero at the leaf and the chain state the call leaves.
    cleared = []

    def record_zero(self):
        out = real_zero(self)
        cleared.append(not any(self.key))  # the key is all zero once zero() has run
        return out

    def append(engagement, kind, data, **kw):
        if kind == egress.AUTHORITY_END:
            raise audit.AuditError("the chain is full")
        return real_append(engagement, kind, data, **kw)

    monkeypatch.setattr(egress.Leaf, "zero", record_zero)
    monkeypatch.setattr(run.audit, "append", append)
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "refused", (result.status, result.reasons)
    assert result.reasons[0].startswith("the audit chain cannot take the call's egress authority, so no call runs: the chain is full")
    assert cleared == [True]  # the leaf's key was cleared once, before the refusal
    assert fake.tools == [] and not [e for e in fake.events if e[0] == "start" and str(e[1]).endswith("-egress")]
    kinds = [e["kind"] for e in chain()]
    assert egress.AUTHORITY in kinds and egress.AUTHORITY_END not in kinds and "call_started" not in kinds


def test_a_proxied_call_on_a_backend_with_no_docker_daemon_is_refused_before_anything_runs(verified, home, tmp_path, monkeypatch):
    fake = proxied(tmp_path, monkeypatch, exchanged((REQUEST, RESPONSE)))
    monkeypatch.setattr(fake, "daemon", None)
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.failure_class == failure.INFRA_FATAL, result.reasons
    assert result.reasons == ["this backend has no Docker daemon to build the egress proxy image on, so the proxied call is refused"]
    kinds = [e["kind"] for e in chain()]
    assert egress.AUTHORITY not in kinds and "call_started" not in kinds, kinds
    assert fake.tools == []


def test_a_proxied_replay_the_proxy_answered_itself_does_not_reproduce(verified, home, tmp_path, monkeypatch):
    # The proxy answers a refusal it makes itself (a reply over the cap) with a 421 that carries X-Knight-Egress and
    # no x-content-type-options. The tool records each as a reply with a status. The parent does not trust that: it reads
    # the proxy's framed replies (none here), marks every send a send error, and a header_absent rule is judged
    # inconclusive, never reproduced from Knight's own answer.
    from knight.verify import web

    replay_root(tmp_path, monkeypatch)
    allow(monkeypatch)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["zap.baseline"] = lambda r: zap_report(("GET", "/ftp"))
    assert run.execute(dict(ZAP_SCAN), verified[0], verified[2]).status == "done"
    (ftp,) = [f for f in findings.collect("lab-001") if f["location"]["path"] == "/ftp"]
    sent, digest = findings.request_bytes("GET", "/ftp", "juice-shop.lab.test:3000")

    def proxy_421(_r, sha256=digest, sends=3):
        return b"".join(json.dumps({"send": n, "request_sha256": sha256, "status": 421,
                                    "headers": [["X-Knight-Egress", "reply_cap"], ["Content-Length", "0"], ["Connection", "close"]],
                                    "body_b64": "", "body_truncated": False, "started": "2026-10-29T10:00:00.000000Z"}).encode() + b"\n"
                        for n in range(1, sends + 1))

    fake.answers["replay.request"] = proxy_421
    fake.egress_report = exchanged((sent, None), (sent, None), (sent, None), refused={"reply_cap": 3})
    got = replay(verified, None, ftp["id"], run_id="h1")
    assert got.status == "done", got.reasons
    assert [r["status"] for r in got.responses] == [None, None, None], got.responses
    assert all(r["error"] == run.PROXY_NO_REPLY_SEND for r in got.responses), got.responses
    finding = {"id": "F-" + "0" * 24, "status": "candidate",
               "location": {"url": "http://app.example.test/", "scheme": "http", "host": "app.example.test", "port": 80,
                            "path": "/", "path_truncated": False, "method": "GET", "param": None},
               "standards": {"zap_plugin_id": 10021, "zap_alert_ref": "10021"}, "evidence_excerpt": None,
               "found_by": {"lane": "web", "tool": "zap", "profile": "baseline", "parser": "zap_json_v1"}}
    assert web.judge(finding, got.responses).result == "inconclusive", web.judge(finding, got.responses)


def test_a_proxied_replay_marks_only_the_sends_the_proxy_framed_no_reply_for(verified, home, tmp_path, monkeypatch):
    # The per-send marking is send by send, so a send the proxy framed a reply for stands while the
    # send in the middle it framed none for is marked. The proxy framed send 1's reply, refused send 2 after framing
    # its request (reply_cap, no reply), and framed send 3's reply. A mutant that flips the per-send test, or marks
    # every send, gives a different per-send shape and dies here.
    replay_root(tmp_path, monkeypatch)
    allow(monkeypatch)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["zap.baseline"] = lambda r: zap_report(("GET", "/ftp"))
    assert run.execute(dict(ZAP_SCAN), verified[0], verified[2]).status == "done"
    (ftp,) = [f for f in findings.collect("lab-001") if f["location"]["path"] == "/ftp"]
    sent, digest = findings.request_bytes("GET", "/ftp", "juice-shop.lab.test:3000")
    fake.answers["replay.request"] = lambda r: replies(digest)
    fake.egress_report = exchanged((sent, RESPONSE), (sent, None), (sent, RESPONSE), refused={"reply_cap": 1})
    mixed = replay(verified, None, ftp["id"], run_id="t2")
    assert mixed.status == "done", mixed.reasons
    assert [r["status"] for r in mixed.responses] == [200, None, 200], mixed.responses
    assert mixed.responses[1]["error"] == run.PROXY_NO_REPLY_SEND, mixed.responses
    assert mixed.responses[0].get("error") is None and mixed.responses[2].get("error") is None, mixed.responses


def test_a_framed_send_the_proxy_recorded_no_reply_and_no_refusal_for_is_still_marked(verified, home, tmp_path, monkeypatch):
    # The strict per-send rule marks a send the proxy framed a request for but framed no reply, even when
    # the report counts no refusal. This is the very hole it closes: the old gate fired the marking only when the proxy
    # had refused something, so a framed-request-with-no-reply-and-no-refusal send kept the tool's status 200 and a
    # signed report could rest a verdict on a reply the proxy never framed. The only test difference from the pinned
    # per-send test above is the empty refused: with refused={} the restored refusal-gated gate leaves every send its
    # 200 and this fails, while the strict gate marks the middle send. It pins the gate itself, not only the per-send
    # branch.
    replay_root(tmp_path, monkeypatch)
    allow(monkeypatch)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["zap.baseline"] = lambda r: zap_report(("GET", "/ftp"))
    assert run.execute(dict(ZAP_SCAN), verified[0], verified[2]).status == "done"
    (ftp,) = [f for f in findings.collect("lab-001") if f["location"]["path"] == "/ftp"]
    sent, digest = findings.request_bytes("GET", "/ftp", "juice-shop.lab.test:3000")
    fake.answers["replay.request"] = lambda r: replies(digest)
    # Three sends, each with the request the proxy framed; the proxy framed replies for sends 1 and 3, none for send 2,
    # and the report counts no refusal. written (3) <= framed requests (3) + refused (0), so the witness passes to the
    # per-send marking; the empty refused is what distinguishes the strict gate from the old refusal-gated one.
    fake.egress_report = exchanged((sent, RESPONSE), (sent, None), (sent, RESPONSE))
    unrefused = replay(verified, None, ftp["id"], run_id="m1")
    assert unrefused.status == "done", unrefused.reasons
    assert [r["status"] for r in unrefused.responses] == [200, None, 200], unrefused.responses
    assert unrefused.responses[1]["error"] == run.PROXY_NO_REPLY_SEND, unrefused.responses
    assert unrefused.responses[0].get("error") is None and unrefused.responses[2].get("error") is None, unrefused.responses


def test_a_connection_refused_before_it_framed_holds_its_sends_place_in_the_outcomes(verified, home, tmp_path, monkeypatch):
    # The proxy frames one outcome per upstream connection, (None, None) for a connection it refused
    # before it framed an exchange (egress.Report.hashes). The harness pairs send k with outcome k, so a refusal no
    # longer shifts a later send onto another send's reply. Before this, a refusal framed no slot: the reply hashes
    # closed up, send 1's refusal stole send 2's reply and send 3's real reply was marked no-reply (or, for a tool
    # that ignores X-Knight-Egress, the proxy's own 502 for send 1 lined up with send 2's reply hash and was kept).
    replay_root(tmp_path, monkeypatch)
    allow(monkeypatch)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["zap.baseline"] = lambda r: zap_report(("GET", "/ftp"))
    assert run.execute(dict(ZAP_SCAN), verified[0], verified[2]).status == "done"
    (ftp,) = [f for f in findings.collect("lab-001") if f["location"]["path"] == "/ftp"]
    sent, digest = findings.request_bytes("GET", "/ftp", "juice-shop.lab.test:3000")
    fake.answers["replay.request"] = lambda r: replies(digest)
    # The target fails the first upstream connection, then answers sends 2 and 3: a refusal with no exchange, then two
    # framed replies. Send 1 is marked no-reply; sends 2 and 3 keep their own replies. On the old pairing send 3's
    # reply was lost and send 1 wrongly kept send 2's reply.
    fake.egress_report = exchanged((None, None), (sent, RESPONSE), (sent, RESPONSE), refused={"upstream": 1})
    first = replay(verified, None, ftp["id"], run_id="f1a")
    assert first.status == "done", first.reasons
    assert [r["status"] for r in first.responses] == [None, 200, 200], first.responses
    assert first.responses[0]["error"] == run.PROXY_NO_REPLY_SEND, first.responses
    assert first.responses[1].get("error") is None and first.responses[2].get("error") is None, first.responses
    # A refusal in the middle: send 2 is marked, sends 1 and 3 keep their replies.
    fake.egress_report = exchanged((sent, RESPONSE), (None, None), (sent, RESPONSE), refused={"upstream": 1})
    middle = replay(verified, None, ftp["id"], run_id="f1b")
    assert middle.status == "done", middle.reasons
    assert [r["status"] for r in middle.responses] == [200, None, 200], middle.responses
    assert middle.responses[1]["error"] == run.PROXY_NO_REPLY_SEND, middle.responses
    # A refusal after framing (an in-exchange upstream, no reply) is one connection, counted once. The proxy saw two
    # connections (one full exchange, one framed-then-refused); a tool that claims three written sends went past the
    # proxy once unseen, so the call fails PROXY_REQUEST. The old witness added every refusal to the framed count, so
    # the in-exchange refusal counted twice (framed slot plus refusal), the budget read three, and the third send passed.
    fake.egress_report = exchanged((sent, RESPONSE), (sent, None), refused={"upstream": 1})
    overclaim = replay(verified, None, ftp["id"], run_id="f1c")
    assert overclaim.status == "failed" and overclaim.reason_code == run.PROXY_REQUEST and overclaim.responses is None, overclaim.reasons


# The harness reply parser (egress.parse_reply) must read the same fields replay.py reads with
# http.client, for every reply shape, so switching the verdict to the proxy's bytes changes no verdict for an honest
# tool. Each raw reply below is fed to both and the judged records compared.
REPLY_SHAPES = {
    "content-length": b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/html\r\n\r\nok",
    "lab-lure-like": b"HTTP/1.1 200 OK\r\nSet-Cookie: s=KNIGHTPLANTCOOKIE\r\nContent-Length: 15\r\n\r\nKNIGHTPLANTBODY",
    "chunked": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n4\r\nKNIG\r\n3\r\nHT!\r\n0\r\n\r\n",
    "duplicate-headers": b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\nok",
    "header-case": b"HTTP/1.1 200 OK\r\nCONTENT-Length: 2\r\nX-Content-Type-Options: nosniff\r\n\r\nok",
    "no-length-close-delimited": b"HTTP/1.1 200 OK\r\nServer: lab\r\n\r\nhello there",
    "1xx-before-the-reply": b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 500 Server Error\r\nContent-Length: 3\r\n\r\nbad",
    "204-no-content": b"HTTP/1.1 204 No Content\r\n\r\n",
    "redirect-with-location": b"HTTP/1.1 302 Found\r\nLocation: http://x/\r\nContent-Length: 0\r\n\r\n",
    # An honest server sends obs-text (bytes 0x80 to 0xff) in Location/Server/filenames; the harness
    # keeps it as http.client does. (A folded continuation line is no longer framed; it is refused, below.)
    "obs-text-in-a-value": b"HTTP/1.1 200 OK\r\nLocation: /caf\xe9\r\nContent-Length: 2\r\n\r\nok",
    # A 101 is head only for http.client (any 1xx carries no body), so the harness reads it head only.
    "101-switching-head-only": b"HTTP/1.1 101 Switching Protocols\r\nContent-Length: 2\r\n\r\nok",
    # The canonical grammar's accept boundaries and the honest shapes the differential missed,
    # each read the same by the harness and http.client (checked below). The exact-limit cases (an 18-digit zero-padded
    # Content-Length, an 8192-byte line, a 256-byte name, a 15-hex chunk size) sit one inside each cap, so a `>=`/`>` slip
    # on the cap, or a tighter digit/hex bound, parses them differently and the differential catches it.
    "content-length-18-digits-zero-padded": b"HTTP/1.1 200 OK\r\nContent-Length: " + b"0" * 17 + b"4\r\n\r\nKNIG",
    "transfer-encoding-no-space-after-colon": b"HTTP/1.1 200 OK\r\nTransfer-Encoding:chunked\r\n\r\n4\r\nKNIG\r\n0\r\n\r\n",
    "transfer-encoding-uppercase": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: CHUNKED\r\n\r\n4\r\nKNIG\r\n0\r\n\r\n",
    "content-length-no-space-after-colon": b"HTTP/1.1 200 OK\r\nContent-Length:2\r\n\r\nok",
    "a-chunk-with-an-extension": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;name=value\r\nKNIG\r\n0\r\n\r\n",
    "chunked-with-a-trailer": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nKNIG\r\n0\r\nX-Trailer: v\r\n\r\n",
    "a-15-hex-chunk-size": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + b"0" * 14 + b"4\r\nKNIG\r\n0\r\n\r\n",
    "http-1-0-reply": b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok",
    "status-without-a-reason": b"HTTP/1.1 200\r\nContent-Length: 2\r\n\r\nok",
    "status-599": b"HTTP/1.1 599 X\r\nContent-Length: 2\r\n\r\nok",
    "an-empty-header-value": b"HTTP/1.1 200 OK\r\nX-Empty:\r\nContent-Length: 2\r\n\r\nok",
    "a-trailing-whitespace-value": b"HTTP/1.1 200 OK\r\nX-Note: v \r\nContent-Length: 2\r\n\r\nok",
    "an-8192-byte-header-line": b"HTTP/1.1 200 OK\r\nX-Pad: " + b"a" * 8185 + b"\r\nContent-Length: 2\r\n\r\nok",
    "a-256-byte-header-name": b"HTTP/1.1 200 OK\r\n" + b"X" * 256 + b": v\r\nContent-Length: 2\r\n\r\nok",
}

# The same differential for HEAD replies, which the proxy frames head only (its body, if any, not read),
# as http.client reads a HEAD reply. Driven with the HEAD method through both readers.
REPLY_SHAPES_HEAD = {
    "head-with-content-length": b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n",
    "head-304-with-content-length": b"HTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\n\r\n",
    "head-with-chunked": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
}

# The one narrow, canonical reply grammar the proxy, the harness and the tool's http.client all read the
# same way. Everything outside it the proxy refuses upstream before framing and parse_reply reads as no reply (fail
# closed), so the verdict rests on no guessed field and no reply the three readers would disagree on. The proxy drives
# each of these too (tests/test_egress_proxy.py imports this table). Each entry is (method, raw): the
# method the proxy framed the reply for, so a bodiless reply (a HEAD reply, or a 204/304/101) takes the same head checks
# and is refused the same way. Each Transfer-Encoding case carries a well-formed chunked body, so
# the old substring rule, or a strip of both sides, would have framed it.
REPLY_FAIL_CLOSED = {
    "a header with no colon": (b"GET", b"HTTP/1.1 200 OK\r\nbadheader\r\nContent-Length: 0\r\n\r\n"),
    "whitespace before the colon": (b"GET", b"HTTP/1.1 200 OK\r\nX : v\r\nContent-Length: 0\r\n\r\n"),
    "a folded continuation line": (b"GET", b"HTTP/1.1 200 OK\r\nX-Note: a\r\n b\r\nContent-Length: 2\r\n\r\nok"),
    "a header name over 256 bytes": (b"GET", b"HTTP/1.1 200 OK\r\n" + b"X" * 257 + b": v\r\nContent-Length: 0\r\n\r\n"),
    "a header line over 8 KiB": (b"GET", b"HTTP/1.1 200 OK\r\nX-Pad: " + b"a" * (8 * 1024) + b"\r\nContent-Length: 0\r\n\r\n"),
    "a status line over 8 KiB": (b"GET", b"HTTP/1.1 200 " + b"X" * (8 * 1024) + b"\r\nContent-Length: 0\r\n\r\n"),
    "a status above 599": (b"GET", b"HTTP/1.1 600 X\r\nContent-Length: 0\r\n\r\n"),
    "a bare carriage return in the head": (b"GET", b"HTTP/1.1 200 OK\r\nX: a\rb\r\nContent-Length: 0\r\n\r\n"),
    "a bare line feed in the head": (b"GET", b"HTTP/1.1 200 OK\r\nX: a\nb\r\nContent-Length: 0\r\n\r\n"),
    "two differing Content-Lengths": (b"GET", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nok"),
    "two equal Content-Lengths": (b"GET", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok"),
    "a non-numeric Content-Length": (b"GET", b"HTTP/1.1 200 OK\r\nContent-Length: two\r\n\r\nok"),
    "a Content-Length over 18 digits": (b"GET", b"HTTP/1.1 200 OK\r\nContent-Length: " + b"9" * 19 + b"\r\n\r\n"),
    # Nineteen digits (zero-padded to numeric 4) with a matching four-byte body, so the refusal is the
    # digit cap, not a body cut short: at a nineteen-digit cap this would parse (the body is present).
    "a Content-Length of 19 digits with a matching body": (b"GET", b"HTTP/1.1 200 OK\r\nContent-Length: " + b"0" * 18 + b"4\r\n\r\nKNIG"),
    "a Content-Length with a trailing space": (b"GET", b"HTTP/1.1 200 OK\r\nContent-Length: 5 \r\n\r\nhello"),
    # More than the one permitted space, a tab before the value, and a list — each refused for both headers.
    "a Content-Length with two spaces after the colon": (b"GET", b"HTTP/1.1 200 OK\r\nContent-Length:  5\r\n\r\nhello"),
    "a Content-Length with a tab after the colon": (b"GET", b"HTTP/1.1 200 OK\r\nContent-Length:\t5\r\n\r\nhello"),
    "Content-Length with chunked": (b"GET", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nKNIG\r\n0\r\n\r\n"),
    "a folded Transfer-Encoding": (b"GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\n chunked\r\n\r\n4\r\nKNIG\r\n0\r\n\r\n"),
    "a trailing-space Transfer-Encoding": (b"GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked \r\n\r\n4\r\nKNIG\r\n0\r\n\r\n"),
    "a trailing-tab Transfer-Encoding": (b"GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\t\r\n\r\n4\r\nKNIG\r\n0\r\n\r\n"),
    "a Transfer-Encoding with two spaces after the colon": (b"GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding:  chunked\r\n\r\n4\r\nKNIG\r\n0\r\n\r\n"),
    "a Transfer-Encoding with a tab after the colon": (b"GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding:\tchunked\r\n\r\n4\r\nKNIG\r\n0\r\n\r\n"),
    "a non-chunked Transfer-Encoding coding": (b"GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: x-chunked\r\n\r\n4\r\nKNIG\r\n0\r\n\r\n"),
    "a coding with no chunked substring": (b"GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n4\r\nKNIG\r\n0\r\n\r\n"),
    "a list ending in chunked": (b"GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n4\r\nKNIG\r\n0\r\n\r\n"),
    "a list starting with chunked": (b"GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n4\r\nKNIG\r\n0\r\n\r\n"),
    "two Transfer-Encoding headers": (b"GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nKNIG\r\n0\r\n\r\n"),
    "a chunked body cut before its zero chunk": (b"GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nKNIG\r\n"),
    "a chunk size over 15 hex digits": (b"GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + b"0" * 16 + b"\r\n\r\n"),
    "a bare carriage return in a chunk extension": (b"GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;a\rb\r\nKNIG\r\n0\r\n\r\n"),
    "a bare line feed in a chunk extension": (b"GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;a\nb\r\nKNIG\r\n0\r\n\r\n"),
    "a chunk-size line over 8 KiB": (b"GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;" + b"a" * (8 * 1024) + b"\r\nKNIG\r\n0\r\n\r\n"),
    "a trailer line over 8 KiB": (b"GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nKNIG\r\n0\r\nX-T: " + b"a" * (8 * 1024) + b"\r\n\r\n"),
    "a body cut short of its Content-Length": (b"GET", b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort"),
    # A head of many lines each under the 8 KiB line cap but over the 64 KiB head cap, so only the head cap
    # refuses it (a single over-8 KiB line could not pin the head cap, since the line cap already refuses that).
    "a head over the 64 KiB cap in many small lines": (b"GET", b"HTTP/1.1 200 OK\r\n" + b"\r\n".join(b"X-%d: " % i + b"a" * 7000 for i in range(10)) + b"\r\nContent-Length: 0\r\n\r\n"),
    # Bodiless replies (a 204/304/101, or a HEAD reply) take the same per-line head checks before they
    # are framed head only, so a broken header line in one is refused by both readers, not framed by the proxy and left
    # unread by the harness.
    "a 204 with a header line over 8 KiB": (b"GET", b"HTTP/1.1 204 No Content\r\nX-Pad: " + b"a" * (8 * 1024) + b"\r\n\r\n"),
    "a 304 with a bare line feed in the head": (b"GET", b"HTTP/1.1 304 Not Modified\r\nX: a\nb\r\n\r\n"),
    "a 101 with a header name over 256 bytes": (b"GET", b"HTTP/1.1 101 Switching Protocols\r\n" + b"X" * 257 + b": v\r\n\r\n"),
    "a HEAD reply with a header line over 8 KiB": (b"HEAD", b"HTTP/1.1 200 OK\r\nX-Pad: " + b"a" * (8 * 1024) + b"\r\n\r\n"),
    # A 204/304/101 carrying Transfer-Encoding is a chunked body http.client fails on, refused on any method.
    "a 204 carrying chunked": (b"GET", b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n"),
    "a 304 carrying chunked": (b"GET", b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n"),
    "a 101 carrying chunked": (b"GET", b"HTTP/1.1 101 Switching Protocols\r\nTransfer-Encoding: chunked\r\n\r\n"),
}


def _http_client_fields(raw: bytes, method: str = "GET") -> tuple[int, list[list[str]], bytes]:
    """What http.client makes of a raw reply, the library replay.py parses with."""
    import http.client
    import io

    class Sock:
        def makefile(self, *a, **k):
            return io.BytesIO(raw)

    resp = http.client.HTTPResponse(Sock(), method=method)  # type: ignore[arg-type]
    resp.begin()
    return resp.status, [[k, v] for k, v in resp.getheaders()], resp.read()


def _judged(status: int, headers: list[list[str]], body: bytes) -> dict:
    import base64

    from knight import parse
    from knight.verify import web
    doc = {"send": 1, "request_sha256": None, "status": status, "headers": headers,
           "body_b64": base64.b64encode(body).decode("ascii"), "body_truncated": False, "started": "2026-01-01T00:00:00.000000Z"}
    return parse._replay_line(doc, 1, web.table())


@pytest.mark.parametrize("name", list(REPLY_SHAPES))
def test_the_reply_parser_reads_the_same_fields_as_http_client(name):
    raw = REPLY_SHAPES[name]
    status, headers, body = _http_client_fields(raw)
    parsed = egress.parse_reply(raw)
    assert parsed is not None, name
    p_status, p_headers, p_body, p_truncated = parsed
    assert not p_truncated and p_status == status and p_body == body, name
    # The fields a verdict reads (status, criteria headers, markers, body_truncated) are equal through the same rules.
    assert _judged(p_status, p_headers, p_body) == _judged(status, headers, body), name


@pytest.mark.parametrize("name", list(REPLY_SHAPES_HEAD))
def test_the_reply_parser_reads_head_replies_like_http_client(name):
    raw = REPLY_SHAPES_HEAD[name]
    status, headers, body = _http_client_fields(raw, method="HEAD")
    parsed = egress.parse_reply(raw, b"HEAD")
    assert parsed is not None, name
    p_status, p_headers, p_body, p_truncated = parsed
    assert not p_truncated and p_status == status and p_body == body == b"", name  # a HEAD reply is head only for all three
    assert _judged(p_status, p_headers, p_body) == _judged(status, headers, body), name


@pytest.mark.parametrize("name", list(REPLY_FAIL_CLOSED))
def test_the_reply_parser_fails_closed_on_what_the_proxy_refuses(name):
    method, raw = REPLY_FAIL_CLOSED[name]
    assert egress.parse_reply(raw, method) is None, name


def test_the_reply_parser_bounds_status_headers_and_value_so_nothing_raises_out_of_the_call():
    # A status outside 100 to 599, more head lines than http.client takes, or a value _replay_line would
    # reject makes parse_reply return None, so a framed reply never raises ParseError out of run.execute.
    assert egress.parse_reply(b"HTTP/1.1 600 X\r\nContent-Length: 0\r\n\r\n") is None
    many = b"HTTP/1.1 200 OK\r\n" + b"".join(b"X-%d: v\r\n" % i for i in range(201)) + b"Content-Length: 0\r\n\r\n"
    assert egress.parse_reply(many) is None
    big = b"HTTP/1.1 200 OK\r\nX: " + b"a" * 70000 + b"\r\nContent-Length: 0\r\n\r\n"
    assert egress.parse_reply(big) is None


def test_the_reply_head_line_ceiling_counts_folds_and_matches_http_client():
    # The harness head-line ceiling matches http.client, which raises after 99 head lines and counts a
    # folded continuation as a line. 99 lines parse; 100 are refused; a line plus 99 folds (100 lines) is refused too.
    import http.client
    import io

    def hc_takes(raw: bytes) -> bool:
        class Sock:
            def makefile(self, *a, **k):
                return io.BytesIO(raw)
        try:
            http.client.HTTPResponse(Sock(), method="GET").begin()  # type: ignore[arg-type]
            return True
        except http.client.HTTPException:
            return False

    at_99 = b"HTTP/1.1 200 OK\r\n" + b"".join(b"X-%d: v\r\n" % i for i in range(99)) + b"\r\n"
    at_100 = b"HTTP/1.1 200 OK\r\n" + b"".join(b"X-%d: v\r\n" % i for i in range(100)) + b"\r\n"
    folds = b"HTTP/1.1 200 OK\r\nX: a\r\n" + b"".join(b" more\r\n" for _ in range(99)) + b"\r\n"
    assert egress.parse_reply(at_99) is not None and hc_takes(at_99)
    assert egress.parse_reply(at_100) is None and not hc_takes(at_100)
    assert egress.parse_reply(folds) is None and not hc_takes(folds)  # 1 header + 99 folds = 100 lines, counted


def test_the_reply_parser_is_linear_on_a_long_whitespace_value():
    # A header value of a long whitespace run ending in a non-space once drove the old lazy
    # pattern to hours of quadratic backtracking; the value is split and stripped in code now, and a 4 MiB head is
    # refused (over the cap) in well under a second.
    import time
    raw = b"HTTP/1.1 200 OK\r\nX: a" + b" " * (4 * 1024 * 1024) + b"b\r\nContent-Length: 0\r\n\r\n"
    began = time.thread_time()
    assert egress.parse_reply(raw) is None
    assert time.thread_time() - began < 1.0, time.thread_time() - began


def test_the_reply_parser_caps_each_line_and_reads_a_whitespace_value_under_the_cap():
    # The reply ReDoS is prevented by the canonical 8 KiB line cap, not by timing. A header
    # value of a whitespace run that pushes its line past the cap is refused, so no value reaches the length the old lazy
    # `(.*?)[ \t]*` pattern needed to backtrack on; a value whose line stays under the cap is split off the colon and
    # stripped in code (never backtracked), read in well under a second, so the parser stays linear and bounded.
    import time
    over = b"HTTP/1.1 200 OK\r\nX-Pad: " + b" " * (8 * 1024) + b"b\r\nContent-Length: 0\r\n\r\n"  # the X-Pad line is over 8 KiB
    assert egress.parse_reply(over) is None
    under = b"HTTP/1.1 200 OK\r\nX-Pad: a" + b" " * 8000 + b"b\r\nContent-Length: 2\r\n\r\nok"  # the X-Pad line is under 8 KiB
    began = time.thread_time()
    parsed = egress.parse_reply(under)
    took = time.thread_time() - began
    assert parsed is not None and parsed[0] == 200 and parsed[2] == b"ok", parsed
    assert ["X-Pad", "a" + " " * 8000 + "b"] in parsed[1], parsed[1][0][0]  # split and stripped, the inner run kept
    assert took < 1.0, took


def test_the_reply_parsers_trailer_walk_bounds_the_trailer_without_materialising_it():
    # The harness reply parser walks a chunked reply's trailer one line at a time from
    # an index, with no slice copy, exactly as sandbox/egress/serve.py _chunked_whole now does. The old `raw[at:].split(b"\r\n")`
    # built the whole tail and one bytes object per trailer line (~12x its bytes measured here), so a target's chunked
    # reply with a trailer of tiny lines drove knightd's own (uncapped) memory to many times the reply. Before row 10 the
    # proxy's 128 MiB cgroup OOM-killed it on the same trailer and the reply never reached this parse; the allocation-free
    # proxy walk removed that ceiling, so the parse is now reachable and must not materialise the trailer here either.
    import tracemalloc
    trailer = b"ab\r\n" * (1024 * 1024)  # 4 MiB of two-byte trailer lines after the zero chunk
    rest = b"0\r\n" + trailer + b"\r\n"  # built before the measure, so only the walk's own allocation is traced
    tracemalloc.start()
    assert egress._dechunk(rest, egress.REPLY_BODY_CAP) == b""  # a whole chunked body: no data, a bounded trailer
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < len(trailer), f"{peak} bytes to walk a {len(trailer)}-byte trailer: it was materialised, not walked"


def test_the_reply_parser_bounds_the_chunked_trailer_line_at_the_canonical_cap():
    # The harness trailer walk accepts a trailer line of exactly the 8 KiB cap and refuses one past it,
    # the same boundary the old split kept, and a reply cut inside an over-long final trailer line is refused, not read
    # as a short last line. These pin the two boundaries of the new find-walk (test_egress_proxy pins the proxy copy to
    # the same cases); the `>= REPLY_LINE_MAX` and the `return True on no line end` mutants each fail one of them.
    def chunked(trailer: bytes) -> bytes:
        return b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n" + trailer
    at_cap = b"X-T: " + b"v" * (egress.REPLY_LINE_MAX - 5) + b"\r\n"  # a trailer line of exactly the cap, then the empty line
    assert len(at_cap) - 2 == egress.REPLY_LINE_MAX
    parsed = egress.parse_reply(chunked(at_cap) + b"\r\n")
    assert parsed is not None and parsed[2] == b"x"  # exactly the cap is whole (a `>= cap` refusal would drop it)
    over = b"X-T: " + b"v" * (egress.REPLY_LINE_MAX - 4) + b"\r\n"  # one byte past the cap, terminated
    assert len(over) - 2 == egress.REPLY_LINE_MAX + 1
    assert egress.parse_reply(chunked(over) + b"\r\n") is None  # a terminated trailer line past the cap is refused
    cut = chunked(b"v" * (egress.REPLY_LINE_MAX + 1))  # a final trailer line over the cap with no terminating `\r\n`
    assert egress.parse_reply(cut) is None  # refused, never read as a short last line (an `accept on no line end` mutant would keep it)
    cut_at_cap = chunked(b"v" * egress.REPLY_LINE_MAX)  # a final trailer line of exactly the cap, no terminating `\r\n`
    parsed_cut = egress.parse_reply(cut_at_cap)
    assert parsed_cut is not None and parsed_cut[2] == b"x"  # the unterminated last line at the cap is whole (a `< cap` refusal would drop it)


def test_the_reply_parser_marks_a_body_over_the_cap_truncated():
    body = b"x" * (egress.REPLY_BODY_CAP + 10)
    raw = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
    parsed = egress.parse_reply(raw)
    assert parsed is not None and parsed[3] is True and len(parsed[2]) == egress.REPLY_BODY_CAP


def test_the_reply_parser_reads_a_head_reply_as_head_only():
    # A HEAD reply keeps its Content-Length but frames no body; read with the HEAD method it is a whole
    # reply with an empty body, as http.client reads it, not an unread reply.
    raw = b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n"
    parsed = egress.parse_reply(raw, b"HEAD")
    assert parsed is not None and parsed[0] == 200 and parsed[2] == b"" and parsed[3] is False
    assert egress.parse_reply(raw, b"GET") is None  # the same bytes read as GET are a reply cut short of its body


def test_a_framed_reply_the_parser_cannot_read_is_marked_reply_unread_not_no_reply(verified, home, tmp_path, monkeypatch):
    # A reply the proxy framed but the harness cannot read (here a status outside 100 to 599) is
    # marked PROXY_REPLY_UNREAD, told apart from a send the proxy framed no reply for (PROXY_NO_REPLY_SEND); the call
    # stays done and nothing raises out of it. Before, a 600 raised ParseError out of run.execute as infra_fatal.
    fake, ftp, sent, digest = _ftp_finding(verified, tmp_path, monkeypatch)
    unreadable = b"HTTP/1.1 600 Nonsense\r\nContent-Length: 2\r\n\r\nok"
    fake.egress_report = exchanged((sent, unreadable), (sent, None), (sent, RESPONSE), refused={"reply_cap": 1})
    got = replay(verified, None, ftp["id"], run_id="m2")
    assert got.status == "done", got.reasons
    assert [r["status"] for r in got.responses] == [None, None, 200], got.responses
    assert got.responses[0]["error"] == run.PROXY_REPLY_UNREAD, got.responses  # a reply came, Knight could not read it
    assert got.responses[1]["error"] == run.PROXY_NO_REPLY_SEND, got.responses  # the proxy framed no reply for this send
    assert got.responses[2].get("error") is None, got.responses


def test_a_framed_reply_with_a_name_over_256_bytes_is_marked_unread(verified, home, tmp_path, monkeypatch):
    # The canonical grammar caps a header name at 256 bytes, the same ceiling _replay_line
    # holds, so a reply with a 300-byte name is no reply parse_reply reads (it refuses it, rather than reading it for
    # _replay_line to reject), and the send is marked PROXY_REPLY_UNREAD, not judged. The replies_from_proxy catch is
    # now a guard in case the two grammars ever drift, not a reachable path.
    fake, ftp, sent, digest = _ftp_finding(verified, tmp_path, monkeypatch)
    overlong_name = b"HTTP/1.1 200 OK\r\n" + b"X" * 300 + b": v\r\nContent-Length: 2\r\n\r\nok"
    assert egress.parse_reply(overlong_name) is None  # the canonical name cap refuses it, before _replay_line would
    fake.egress_report = exchanged((sent, overlong_name), (sent, RESPONSE), (sent, RESPONSE), refused={})
    got = replay(verified, None, ftp["id"], run_id="g5")
    assert got.status == "done", got.reasons
    assert [r["status"] for r in got.responses] == [None, 200, 200], got.responses
    assert got.responses[0]["error"] == run.PROXY_REPLY_UNREAD, got.responses
    assert got.responses[1].get("error") is None and got.responses[2].get("error") is None, got.responses


def test_a_proxied_head_replay_reads_a_content_length_reply_head_only(verified, home, tmp_path, monkeypatch):
    # A proxied HEAD replay is read with the HEAD method, so a 200 carrying a Content-Length but no body
    # is a whole reply read head only (as http.client reads it), not a reply cut short. run.py passes
    # slots["replay.method"] to parse_reply; dropping it reads the reply as GET, sees a body promised and none sent, and
    # wrongly marks the send PROXY_REPLY_UNREAD.
    replay_root(tmp_path, monkeypatch)
    allow(monkeypatch)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["zap.baseline"] = lambda r: zap_report(("HEAD", "/ftp"))
    assert run.execute(dict(ZAP_SCAN), verified[0], verified[2]).status == "done"
    (ftp,) = [f for f in findings.collect("lab-001") if f["location"]["path"] == "/ftp"]
    assert ftp["location"]["method"] == "HEAD", ftp["location"]
    sent, digest = findings.request_bytes("HEAD", "/ftp", "juice-shop.lab.test:3000")
    fake.answers["replay.request"] = lambda r: replies(digest, sends=1)
    head_reply = b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\nServer: lab\r\n\r\n"  # a body promised, none framed (HEAD)
    assert egress.parse_reply(head_reply, b"HEAD") is not None and egress.parse_reply(head_reply, b"GET") is None
    fake.egress_report = exchanged((sent, head_reply))
    got = replay(verified, None, ftp["id"], run_id="g6", inputs={"finding": ftp["id"], "scheme": "http", "port": 3000, "sends": 1})
    assert got.status == "done", got.reasons
    assert [r["status"] for r in got.responses] == [200], got.responses
    assert got.responses[0].get("error") is None, got.responses  # read head only, not marked unread


def test_a_fatal_run_error_from_a_proxied_call_is_classed_infra_fatal(verified, home, tmp_path, monkeypatch):
    # A fatal RunError from box.run (a host or harness misconfiguration no retry mends, like the trust
    # file's folder) makes run.execute refuse the call infra_fatal, which no run credential counts, not
    # the policy class a stop carries. Dropping the fatal branch in run.execute falls to failed_run and the wrong class.
    fake, ftp, sent, digest = _ftp_finding(verified, tmp_path, monkeypatch)
    real_run = fake.run

    def fatal_on_the_proxied_run(*a, egress=None, **k):
        if egress is not None:  # only the committed proxied run, not the resolution run that has no proxy
            raise container.fatal("a proxied call's trust file could not be written here (OSError); set TMPDIR to a folder you can write")
        return real_run(*a, egress=egress, **k)

    monkeypatch.setattr(fake, "run", fatal_on_the_proxied_run)
    got = replay(verified, None, ftp["id"], run_id="g7")
    assert got.status == "refused", got.reasons
    assert got.failure_class == failure.INFRA_FATAL, got.failure_class
    assert got.failure_class not in failure.COUNTED  # no run credential counts it


def test_a_lying_tool_reply_follows_the_proxys_bytes_not_the_tools_word(verified, home, tmp_path, monkeypatch):
    # The tool claims each send came back 200 with the security header
    # absent, which reproduces 10021 (X-Content-Type-Options missing). The proxy framed a 200 that carries the header,
    # so the finding is not reproduced. The verdict follows the proxy's bytes, not the tool's account; on the old code,
    # which read the tool's headers, it read reproduced from a reply the proxy never framed.
    import base64

    from knight.verify import web
    replay_root(tmp_path, monkeypatch)
    allow(monkeypatch)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["zap.baseline"] = lambda r: zap_report(("GET", "/ftp"))
    assert run.execute(dict(ZAP_SCAN), verified[0], verified[2]).status == "done"
    (ftp,) = [f for f in findings.collect("lab-001") if f["location"]["path"] == "/ftp"]
    sent, digest = findings.request_bytes("GET", "/ftp", "juice-shop.lab.test:3000")

    def lying(_r, sha256=digest, sends=3):
        return b"".join(json.dumps({"send": n, "request_sha256": sha256, "status": 200, "headers": [["Server", "lab"]],
                                    "body_b64": base64.b64encode(b"ok").decode("ascii"), "body_truncated": False,
                                    "started": "2026-10-29T10:00:00.000000Z"}).encode() + b"\n" for n in range(1, sends + 1))

    fake.answers["replay.request"] = lying
    framed = b"HTTP/1.1 200 OK\r\nX-Content-Type-Options: nosniff\r\nContent-Length: 2\r\n\r\nok"
    fake.egress_report = exchanged((sent, framed), (sent, framed), (sent, framed))
    got = replay(verified, None, ftp["id"], run_id="lie")
    assert got.status == "done", got.reasons
    assert [r["status"] for r in got.responses] == [200, 200, 200], got.responses
    # The judged headers are the proxy's: they carry the header the tool omitted.
    assert all(["x-content-type-options", "nosniff"] in r["headers"] for r in got.responses), got.responses
    finding = {"id": "F-" + "0" * 24, "status": "candidate",
               "location": {"url": "http://app.example.test/", "scheme": "http", "host": "app.example.test", "port": 80,
                            "path": "/", "path_truncated": False, "method": "GET", "param": None},
               "standards": {"zap_plugin_id": 10021, "zap_alert_ref": "10021"}, "evidence_excerpt": None,
               "found_by": {"lane": "web", "tool": "zap", "profile": "baseline", "parser": "zap_json_v1"}}
    assert web.judge(finding, got.responses).result == "not_reproduced", web.judge(finding, got.responses)


def _ftp_finding(verified, tmp_path, monkeypatch):
    """A proxied-replay fixture: the baseline scan run, the /ftp finding and the request built for it."""
    replay_root(tmp_path, monkeypatch)
    allow(monkeypatch)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["zap.baseline"] = lambda r: zap_report(("GET", "/ftp"))
    assert run.execute(dict(ZAP_SCAN), verified[0], verified[2]).status == "done"
    (ftp,) = [f for f in findings.collect("lab-001") if f["location"]["path"] == "/ftp"]
    sent, digest = findings.request_bytes("GET", "/ftp", "juice-shop.lab.test:3000")
    fake.answers["replay.request"] = lambda r: replies(digest)
    return fake, ftp, sent, digest


def test_a_garbled_proxy_report_records_no_counts_in_the_finish_entry(verified, home, tmp_path, monkeypatch):
    # A garbled report said something the proxy never writes, so its log is dropped and none of its
    # counts are believed; the finish entry carries None for every count and list, not a number beside "no exchange log".
    fake, ftp, sent, digest = _ftp_finding(verified, tmp_path, monkeypatch)
    fake.egress_report = egress.Report(exchanges=3, refused={"upstream": 1}, complete=False, unstopped=False,
                                       garbled=True, request_bytes=120, response_bytes=40)
    got = replay(verified, None, ftp["id"], run_id="g1")
    assert got.status == "failed", got.reasons
    facts = finish("g1")["egress"]
    assert facts["garbled"] is True
    for key in ("exchanges", "request_bytes", "response_bytes", "statuses", "refused", "requests", "responses", "markers_sent", "markers_refused"):
        assert facts[key] is None, (key, facts[key])


def test_an_authority_whose_leaf_fails_still_writes_its_end_entry(verified, home, tmp_path, monkeypatch):
    # The make and end entries are both written, the end in a finally once the make is in, so a leaf
    # that raises after the make entry never leaves a make with no end entry.
    fake, ftp, sent, digest = _ftp_finding(verified, tmp_path, monkeypatch)
    before = len(chain())

    def boom(self, name, not_after):
        raise egress.EgressError("the leaf could not be signed")

    monkeypatch.setattr(egress.Authority, "leaf", boom)
    got = replay(verified, None, ftp["id"], run_id="l2")
    assert got.status == "refused", got.reasons
    kinds = [e["kind"] for e in chain()[before:] if e["kind"] in (egress.AUTHORITY, egress.AUTHORITY_END)]
    assert kinds == [egress.AUTHORITY, egress.AUTHORITY_END], kinds  # make then end, both present, never a make alone


STOP_AT_CALL = 3


def test_a_stopped_proxied_call_writes_no_egress_authority(verified, home, tmp_path, monkeypatch):
    # A stop already in force refuses before the egress authority is made, so a call that never runs
    # writes no authority make or drop entry. Before this the authority and its two entries were written, then the
    # call was refused inside box.run.
    fake, ftp, sent, digest = _ftp_finding(verified, tmp_path, monkeypatch)
    before = len(chain())
    call = {**REPLAY, "inputs": {"finding": ftp["id"], "scheme": "http", "port": 3000}}
    seen = []

    def lane_stopped():
        # Return None for the earlier stop checks (the resolve and the pre-claim check) and the stop
        # only once, for the pre-authority check this fix adds, so the stop arrives after the earlier checks pass and
        # the test exercises the new check, not an earlier one. It fails on 594ef2a3 (the authority is made there).
        seen.append(1)
        return "lane web stopped between the pre-claim check and the authority" if len(seen) >= STOP_AT_CALL else None

    result = run.execute(call, verified[0], verified[2], lane_stopped=lane_stopped, reader=run.replay_reader([call], "lab-001"))
    assert result.status == "refused", (result.status, result.reasons, len(seen))
    assert [e["kind"] for e in chain()[before:] if e["kind"] in (egress.AUTHORITY, egress.AUTHORITY_END)] == [], len(seen)


def test_report_lint_rehashes_the_proxys_sealed_exchange_log(verified, home, tmp_path, monkeypatch):
    # The integrity pass re-reads the proxy's sealed exchange log and checks its plaintext hash, so a
    # lost or altered log fails report lint, not only an altered finding evidence.
    from knight import report
    fake, ftp, sent, digest = _ftp_finding(verified, tmp_path, monkeypatch)
    fake.egress_report = exchanged((sent, RESPONSE), (sent, RESPONSE), (sent, RESPONSE))
    got = replay(verified, None, ftp["id"], run_id="l7")
    assert got.status == "done", got.reasons
    (entry,) = [e for e in chain() if e["kind"] == "call" and e["data"].get("run_id") == "l7"]
    log_sha = entry["data"]["egress"]["log_sha256"]
    assert isinstance(log_sha, str)
    assert report._rehash("lab-001", entry, entry["seq"], []) is None  # the sealed log is present and matches
    # An altered sealed log, not only a missing one, fails the re-check with "no longer matches".
    sealed.write_evidence("lab-001", log_sha, b"other bytes under the log's keyed name")
    altered = report._rehash("lab-001", entry, entry["seq"], [])
    assert altered is not None and "egress exchange log" in altered and "no longer matches" in altered, altered
    sealed.evidence_file("lab-001", log_sha).unlink()
    why = report._rehash("lab-001", entry, entry["seq"], [])
    assert why is not None and "egress exchange log" in why and "is missing" in why, why


# --- Eight mutation survivors in the egress proxy lines of run.py ----------------------------------------
# A mutation run by another lane covered these lines and found no test fails when each is changed. Each test below
# fails on its mutant and passes on the real line; one line (item 5, the getattr default) is an equivalent mutant,
# written up in the status file, not here.


def test_proxy_witness_reads_a_none_facts_as_an_empty_record():
    # Item 1: run.proxy_witness opens with `facts = facts or {}`, so a call whose proxy said nothing (facts None) is
    # read as no exchanges, not crashed on. Deleting the line makes facts.get(...) raise AttributeError on None.
    assert run.proxy_witness("a" * 64, None, []) == run.PROXY_UNSENT
    # A send the tool wrote with None facts counts as more writes than outcomes, so the proxy does not bear it out.
    assert run.proxy_witness("a" * 64, None, [{"request_sha256": "b" * 64}]) == run.PROXY_REQUEST


def _at_the_pre_authority_check() -> bool:
    # True while the call is inside the proxy block's pre-authority stop, `why = stopped(False)` (item 2's line), and
    # nowhere else: the stop callbacks fire there exactly, whatever the resolve stage asked before it. The source text
    # is matched (not a line number or a call count) so a line shift or an extra resolve ask does not move the target,
    # and `stopped(` matches the real `(False)` and the mutant `(True)` alike. The pre-claim check `stopped_why =
    # stopped(False)` does not match (it does not start with `why = stopped(`).
    return any(
        fr.filename.endswith("run.py") and fr.line is not None and fr.line.strip().startswith("why = stopped(")
        for fr in traceback.extract_stack()
    )


def test_a_halt_before_the_authority_refuses_as_the_halt_not_the_lane_stop(verified, home, tmp_path, monkeypatch):
    # Item 2: the pre-authority check is `why = stopped(False)`. With guard_up False the halt file is read first, so a
    # halt standing here refuses with the halt's own wording and the policy class; the mutant stopped(True) reads the
    # run and lane stops first, so a lane stop standing beside the halt answers instead, with its wording and the decoy
    # class. A halt and a lane stop both stand at this check and nowhere else, to tell the two readings apart.
    fake, ftp, sent, digest = _ftp_finding(verified, tmp_path, monkeypatch)
    before = len(chain())
    call = {**REPLAY, "inputs": {"finding": ftp["id"], "scheme": "http", "port": 3000}}
    monkeypatch.setattr(run.audit, "halted", lambda engagement: _at_the_pre_authority_check())

    def lane_stopped():
        return "lane web stopped beside the halt" if _at_the_pre_authority_check() else None

    result = run.execute(call, verified[0], verified[2], lane_stopped=lane_stopped, reader=run.replay_reader([call], "lab-001"))
    assert result.status == "refused", (result.status, result.reasons)
    # The real line answers with the halt (policy), not the lane stop (decoy) the mutant stopped(True) reads first.
    assert result.reasons == ["engagement halted by kill switch before the tool started"], result.reasons
    assert result.failure_class == failure.POLICY, result.failure_class
    assert [e["kind"] for e in chain()[before:] if e["kind"] in (egress.AUTHORITY, egress.AUTHORITY_END)] == []


def test_a_lane_stop_before_the_authority_refuses_not_held_and_writes_no_authority(verified, home, tmp_path, monkeypatch):
    # Item 3: `return held_back() if why == HELD_BEFORE_COMMIT else refuse([why], stop_class())`. A lane stop (not a
    # hold) at the pre-authority check must refuse, not hand the call back held: the `==`->`!=` mutant hands it back,
    # and deleting the statement falls through and makes the authority. The call stays refused, not held, no authority.
    fake, ftp, sent, digest = _ftp_finding(verified, tmp_path, monkeypatch)
    before = len(chain())
    call = {**REPLAY, "inputs": {"finding": ftp["id"], "scheme": "http", "port": 3000}}

    def lane_stopped():
        return "lane web stopped at the pre-authority check" if _at_the_pre_authority_check() else None

    result = run.execute(call, verified[0], verified[2], lane_stopped=lane_stopped, reader=run.replay_reader([call], "lab-001"))
    assert result.status == "refused", (result.status, result.reasons)
    # Not handed back held: the `==`->`!=` mutant hands a lane stop back held instead of refusing it.
    assert result.held_back is False, result.held_back
    assert result.failure_class == failure.DECOY, result.failure_class
    # Deleting the return falls through to make the authority; a refused-before-authority call writes neither entry.
    assert [e["kind"] for e in chain()[before:] if e["kind"] in (egress.AUTHORITY, egress.AUTHORITY_END)] == []


def test_an_unstopped_proxied_calls_unrecorded_error_names_its_egress_container(verified, home, tmp_path, monkeypatch):
    # Item 4: `may_run.append(f"{tool_name}-egress")` adds the proxy container to the ones a call may leave running. When
    # the chain cannot take the call's `call` entry, the error names each container to halt; without the append, the
    # egress one is missing from that list.
    fake, ftp, sent, digest = _ftp_finding(verified, tmp_path, monkeypatch)
    real_run = fake.run

    def unstopped_proxied_run(*a, egress=None, **k):
        if egress is not None:  # only the committed proxied run leaves a container that may still stand
            egress.issued.leaf.zero()
            raise container.UnstoppedError("the proxied tool's container and its guard may still run")
        return real_run(*a, egress=egress, **k)

    monkeypatch.setattr(fake, "run", unstopped_proxied_run)
    real_append = audit.append

    def append(engagement, kind, data, *a, **k):
        if kind == "call" and data.get("unstopped"):
            raise audit.AuditError("the volume is full")
        return real_append(engagement, kind, data, *a, **k)

    monkeypatch.setattr(audit, "append", append)
    with pytest.raises(audit.AuditError) as raised:
        replay(verified, None, ftp["id"], run_id="egr")
    # The container names in the halt message are `(<tool> or <tool>-guard or <tool>-holder or <tool>-egress)`, one
    # base name with the four suffixes. The egress one is tied to that base, so deleting the append (which leaves the
    # holder last) cannot pass: a stray name ending in -egress would not share the base the pattern pins.
    assert re.search(r"\((\S+) or \1-guard or \1-holder or \1-egress\)", str(raised.value)), str(raised.value)


def test_a_proxied_box_run_that_raises_still_zeroes_the_leaf_in_the_finally(verified, home, tmp_path, monkeypatch):
    # Item 6: `launch.issued.leaf.zero()` in the finally after box.run. The real backend zeroes the leaf on its own way
    # out; this stub raises without zeroing, so only run.execute's finally can clear the signed leaf's key. Deleting the
    # line leaves the proxy leaf's private key bytes in memory after the call fails.
    fake, ftp, sent, digest = _ftp_finding(verified, tmp_path, monkeypatch)
    real_run = fake.run
    captured = []

    def raising_run_that_leaves_the_leaf(*a, egress=None, **k):
        if egress is not None:
            # Snapshot the leaf and its key bytes as box.run is entered: the leaf was signed by egress.issue, so its
            # key is non-zero here. Not zeroed in this stub: the finally in run.execute must do it.
            captured.append((egress.issued.leaf, bytes(egress.issued.leaf.key)))
            raise container.RunError("the proxied tool's backend broke before it could zero the leaf")
        return real_run(*a, egress=egress, **k)

    monkeypatch.setattr(fake, "run", raising_run_that_leaves_the_leaf)
    got = replay(verified, None, ftp["id"], run_id="z6")
    assert got.status == "failed", got.reasons
    (entered,) = captured
    leaf, key_on_entry = entered
    # The leaf held a real key when box.run was entered, and run.execute's finally zeroed it: if a later change zeroed
    # it earlier the first assert would still hold, so the second is what pins the finally's line.
    assert any(key_on_entry), "the proxy leaf must hold a signed key when box.run is entered"
    assert not any(leaf.key), "the proxy leaf's key must be all zero after box.run raises"


def test_a_proxied_call_stopped_in_box_run_with_no_report_writes_no_proxy_facts(verified, home, tmp_path, monkeypatch):
    # Item 7: `if launch is not None and report is not None:` guards proxy_facts. report is outcome.egress, which is None
    # when the proxy never ran (a stop landed inside box.run after the authority was made but before the proxy started).
    # The mutant `or` would then call proxy_facts on a None report and raise; the real `and` writes no proxy facts.
    fake, ftp, sent, digest = _ftp_finding(verified, tmp_path, monkeypatch)
    real_run = fake.run

    def stopped_after_authority(*a, egress=None, **k):
        if egress is not None:  # the authority was already made; box.run stops before the proxy starts, so no report
            egress.issued.leaf.zero()
            return container.Outcome(stopped="lane web stopped after the egress authority was made")
        return real_run(*a, egress=egress, **k)

    monkeypatch.setattr(fake, "run", stopped_after_authority)
    got = replay(verified, None, ftp["id"], run_id="z7")
    assert got.status == "refused", got.reasons
    record = sealed.body(got.record)
    assert "proxy" not in record, record


# The proxy is told the call's typed scheme, so it takes that scheme's request form alone and the harness
# refuses an exchange of the other. Failed before: egress.Spec named no scheme and run.py passed none.
@pytest.mark.parametrize("scheme", ["http", "https"])
def test_a_proxied_replay_hands_its_proxy_the_calls_scheme(verified, home, tmp_path, monkeypatch, scheme):
    replay_root(tmp_path, monkeypatch)
    allow(monkeypatch)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    report = zap_report(("GET", "/ftp")).replace(b"http://", f"{scheme}://".encode())
    fake.answers["zap.baseline"] = lambda r: report.replace(b'"@ssl": "false"', b'"@ssl": "%s"' % str(scheme == "https").lower().encode())
    scan = dict(ZAP_SCAN, inputs={**ZAP_SCAN["inputs"], "scheme": scheme})
    assert run.execute(scan, verified[0], verified[2]).status == "done"
    (ftp,) = [f for f in findings.collect("lab-001") if f["location"]["path"] == "/ftp"]
    assert ftp["location"]["scheme"] == scheme
    sent, digest = findings.request_bytes("GET", "/ftp", "juice-shop.lab.test:3000")
    fake.answers["replay.request"] = lambda r: replies(digest, sends=1)
    fake.egress_report = exchanged((sent, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
    started: list[str] = []
    fake.on_egress_start = lambda launch: started.append(launch.spec.scheme)
    got = replay(verified, None, ftp["id"], run_id="s900", inputs={"finding": ftp["id"], "scheme": scheme, "port": 3000, "sends": 1})
    assert started == [scheme], got.reasons
