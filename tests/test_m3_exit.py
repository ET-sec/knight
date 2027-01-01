"""The verifier and report halves of the M3 exit test from docs/roadmap.md, against the real lab.

1. A ZAP baseline finding on Juice Shop is confirmed by an independent replay
   (`knight verify`), and its `reproduce` block is filled from chain entries:
   three `done` replay calls of one send each, three chain entries, each
   record holding one response, and a verdict that cites all three.
2. A finding the lab's flip service shows only once is dropped as
   `not_reproduced`, with its reason and its replay evidence, through all
   three calls. The flip service (lab/lure/server.py, role `flip`) leaves out
   the Content-Security-Policy header on each path's first reply only, so
   ZAP's baseline sees the header missing and the three replays that follow
   see it.
3. A report of the lab that the linter passes, every claim resolving to
   evidence: after the baseline and the verify, `knight report render` writes
   both tiers, the tester of record signs them with a passkey from
   tests/softauth.py, and `knight report lint --signed` passes each, through
   the same steps tests/test_report.py runs on the recorded lab output.

`knight audit attempts` lists each verdict with the last of its replay entries,
and the flip service's own request log shows that a replay sent only GET or
HEAD, one request per replay call. Every send's request hash, as the tool
printed it, is the hash of the request whose Host header is the approved
target (findings.request_bytes). The flip service logs no Host header, and the
lab stays as it is; so test 2 also hands one replay call the Host header
evil.test through the harness's host-header slot, and checks that the tool
exits on it (failure tool_exit) and that the flip service logs no request.

With a capture witness (tests/witness.py, KNIGHT_WITNESS_PCAP), the packets
Knight's side sent while the replay calls of tests 1 and 2 ran went only to the
address the chain says the gate approved, on the call's port. A laptop without a capture
skips that part; in the CI lab job an unset capture fails the test.

Runs with KNIGHT_LAB_TESTS=1 and Docker; CI runs it in the `lab-6` job. Each
test signs the lab scope under an engagement id of its own.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import time
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
import witness
import yaml
from knight import audit, authenticator, cli, daemons, findings, images, lab, records, report, run, scope, verifier
from softauth import SoftAuthenticator
from test_report import index_rows, render_sign_lint, section, text_of

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)
CSP = 10038
FLIP = "flip.lab.test"
FLIP_CONTAINER = f"{lab.PROJECT}-flip-1"
# How long the capture may lag the wire before the flush gives up, as tests/live/test_witness_live.py allows.
FLUSH_SECONDS = 10


@pytest.fixture
def engagement(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    lab.up(verify=True)
    eng = livelab.engagement("m3")
    # The lab scope with the flip service added: the example scope lists Juice Shop alone, since the flip service is up
    # only with `knight lab up --verify` and every plan made from that scope would otherwise name it.
    path, public, _ = livelab.signed(tmp_path, eng, limits={"requests_per_second_per_target": 5}, targets=["juice-shop.lab.test", FLIP])
    return ["--scope", str(path), "--pub", str(public)], tmp_path, eng


def baseline(keys: list[str], tmp: Path, eng: str, target: str, port: int) -> list[dict]:
    """ZAP's baseline of one target through `knight run`; the candidate findings the chain then vouches for."""
    call = tmp / f"baseline-{target}.json"
    call.write_text(json.dumps({"engagement": eng, "run_id": f"m3-baseline-{target.split('.')[0]}", "lane": "web", "tool": "zap", "profile": "baseline",
                                "target": target, "inputs": {"scheme": "http", "port": port, "spider_minutes": 1, "max_depth": 3}}))
    assert cli.main(["run", *keys, "--call", str(call)]) == 0
    found = [f for f in findings.collect(eng) if f["target"] == target]
    assert found and {f["status"] for f in found} == {"candidate"}
    return found


def replay_calls(eng: str, run_id: str) -> list[dict]:
    return [e for e in audit.entries(eng) if e["kind"] == "call" and e["data"].get("run_id") == run_id]


def responses_of(eng: str, run_id: str, seq: int) -> list[dict]:
    """The responses of the replay record the chain entry `seq` vouches for."""
    _head, vouched = records.open(eng).vouched_records(run_id=run_id)
    (body,) = [body for entry, _data, body in vouched if entry["seq"] == seq]
    return body["responses"]


def approved_request(f: dict[str, Any], target: str, scheme: str, port: int) -> str:
    """The SHA-256 of the one request a replay of `f` may send: its method and path, with the Host header built from
    the approved target, never from the finding's text. A send the tool hashed to this carried that Host header."""
    _, sha256 = findings.request_bytes(f["location"]["method"], f["location"]["path"], findings.host_header(target, scheme, port))
    return sha256


def verdict_of(eng: str, kind: str, finding: str) -> dict[str, Any]:
    (entry,) = [e for e in audit.entries(eng) if e["kind"] == kind and e["data"].get("finding") == finding]
    return entry


def attempts(eng: str, capsys) -> str:
    capsys.readouterr()
    assert cli.main(["audit", "attempts", eng]) == 0
    return capsys.readouterr().out


def requests_logged() -> list[tuple[str, str]]:
    """(method, path) of each request line the flip service has logged since it started, in order."""
    out = livelab.docker("logs", FLIP_CONTAINER)
    assert out.returncode == 0, out.stderr
    lines = [x.split(" ", 3) for x in (out.stdout + out.stderr).splitlines() if x.startswith("REQUEST flip ")]
    return [(x[2], x[3]) for x in lines]


# --- the capture witness, as tests/live/test_witness_live.py reads it ------------------------------------------------


def _docker(*args: str, **options: object) -> str:
    out = livelab.docker(*args, **options)
    assert out.returncode == 0, f"docker {' '.join(args[:2])} failed: {out.stderr.strip()[-300:]}"
    return out.stdout


def address_of(container: str) -> str:
    return _docker("inspect", "--format", f'{{{{ (index .NetworkSettings.Networks "{lab.NETWORK}").IPAddress }}}}', container).strip()


def lab_hosts() -> set[str]:
    """The address of every running container of the lab's compose project, read with docker inspect."""
    names = livelab.ps("--filter", f"label=com.docker.compose.project={lab.PROJECT}", "--format", "{{.Names}}")
    return {address_of(name) for name in names} - {""}


def gateways() -> set[str]:
    config = json.loads(_docker("network", "inspect", "--format", "{{ json .IPAM.Config }}", lab.NETWORK))
    found = {c["Gateway"] for c in config if c.get("Gateway") and ":" not in c["Gateway"]}
    assert found, f"{lab.NETWORK} has no IPv4 gateway"
    return found


def flushed(pcap: Path, address: str) -> list[witness.Packet]:
    """The packets stamped before a sentinel: a connection attempt at `address` on a random closed port, from a
    throwaway nmap container with no knight.engagement label, read back until the capture shows a packet to that port
    stamped at or after the attempt was sent (tests/test_witness.py)."""
    port = 20000 + secrets.randbelow(40000)
    # Only a packet stamped after the attempt left can be the sentinel: an earlier test's port scan or a container's
    # reply on an ephemeral port may already have hit the random port, and taking that packet cut the window empty,
    # as the flush in tests/live/test_witness_live.py found first.
    sent_ns = time.time_ns()
    _docker("run", "--rm", "--network", lab.NETWORK, "--cap-drop", "ALL", "--user", "65534:65534", "--read-only", "--entrypoint", "nmap",
            images.ensure("nmap", daemon=daemons.lanes()), "-n", "-Pn", "-sT", "-p", str(port), "--max-retries", "0", "--host-timeout", "8s",
            address, timeout=90)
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


def witnessed(eng: str, run_id: str, start_ns: int, port: int) -> None:
    """With a capture, every packet Knight's side sent from `start_ns` on went to the address the chain says the gate
    approved for the running replay call, on `port`. Without one, off CI, nothing is checked."""
    pcap = witness.capture_path(os.environ)
    if pcap is None:
        print("\nno capture witness (KNIGHT_WITNESS_PCAP unset off CI): the wire is not checked")
        return
    entries = audit.entries(eng)
    calls = [c for c in witness.calls_from_chain(entries) if c.run_id == run_id]
    assert calls and all(c.address and c.end_ns is not None for c in calls), f"the chain holds no closed replay call with an address: {calls}"
    (address,) = {c.address for c in calls}
    window = [p for p in flushed(pcap, address) if p.ns >= start_ns]
    hosts, routers = lab_hosts(), gateways()
    assert address in hosts, f"the chain's approved address {address} is not a lab host by docker inspect: {sorted(hosts)}"
    assert witness.judge(window, witness.calls_from_chain(entries), hosts, routers) == []
    witness.require_traffic(window, address, calls[0].start_ns, calls[-1].end_ns)
    sent = {(p.proto, p.dst, p.dport) for p in window if p.src not in hosts | routers}
    assert sent == {(witness.TCP, address, port)}, f"Knight's side sent {sorted(sent, key=str)}; the gate approved TCP to {address}:{port} only"


# --- the tests -------------------------------------------------------------------------------------------------------


def test_a_zap_finding_is_confirmed_by_an_independent_replay(engagement, capsys):
    keys, tmp, eng = engagement
    found = baseline(keys, tmp, eng, "juice-shop.lab.test", 3000)
    (f,) = [f for f in found if f["standards"]["zap_plugin_id"] == CSP and f["location"]["path"] == "/"]
    start_ns = time.time_ns()
    assert cli.main(["verify", eng, *keys, "--run-id", "m3-verify", "--finding", f["id"], "--workers", "1"]) == 0
    got = {g["id"]: g for g in findings.collect(eng)}[f["id"]]
    assert got["status"] == "verified" and findings.problems(got) == [], (got["status"], findings.problems(got))
    rep, ver = got["reproduce"], got["verification"]
    assert ver["result"] == "reproduced" and ver["by"] == findings.VERIFIER and ver["evidence_sha256"] == rep["evidence_sha256"]
    # Three calls of one send for the finding's one request, each its own chain entry, in ascending order.
    calls = replay_calls(eng, "m3-verify")
    assert len(calls) == 3, calls
    assert all(c["data"]["status"] == "done" and c["data"]["tool"] == "replay" and c["data"]["replay_of"]["finding"] == f["id"] for c in calls)
    seqs = [c["seq"] for c in calls]
    assert seqs == sorted(seqs) and rep["chain_seq"] == seqs[-1] and ver["chain_seq"] > seqs[-1]
    assert [(r["chain_seq"], r["sends"]) for r in rep["replays"]] == [(n, 1) for n in seqs]
    entry = verdict_of(eng, "finding_replayed", f["id"])
    assert entry["data"]["replay_entries"] == seqs and entry["data"]["replay_entry"] == seqs[-1]
    # One request, its Host header the approved target, sent once by each call.
    sha256 = approved_request(f, "juice-shop.lab.test", "http", 3000)
    assert [c["data"]["replay_of"]["request_sha256"] for c in calls] == [sha256] * 3
    for c in calls:
        (r,) = responses_of(eng, "m3-verify", c["seq"])
        assert isinstance(r["status"], int) and 200 <= r["status"] < 300 and r["request_sha256"] == sha256, r
        assert "content-security-policy" not in [h[0] for h in r["headers"]]
    assert f"verdict reproduced {f['id']} replay entry {seqs[-1]}" in attempts(eng, capsys)
    witnessed(eng, "m3-verify", start_ns, 3000)


def test_a_finding_seen_once_is_dropped(engagement, capsys, monkeypatch):
    keys, tmp, eng = engagement
    # The flip service remembers each path it has answered; a restart gives it a clean memory for this test.
    _docker("restart", FLIP_CONTAINER)
    lab.up(verify=True)
    found = baseline(keys, tmp, eng, FLIP, 80)
    csp = [f for f in found if f["standards"]["zap_plugin_id"] == CSP]
    assert csp, "ZAP's baseline raised no Content-Security-Policy finding on the flip service's first replies"
    before = len(requests_logged())
    # The Host clause on the real tool: one call whose host-header slot names another host. The tool refuses it before
    # it connects, so the call fails with the tool's exit, its request never reaches the flip service, and the finding
    # stays a candidate for the verify below. The flip service remembers only paths it answered, so it is unchanged.
    real = run.replay_request

    # The stand-in takes the run loop's keywords and hands them on (public_key, and statuses since the replay status fix),
    # so a keyword the call gains reaches the real function instead of raising out of the lane as a refusal.
    def evil(call, prof, values, port, reader=None, **kw):
        got = real(call, prof, values, port, reader, **kw)
        return None if got is None else ({**got[0], "replay.host_header": "evil.test"}, got[1])

    with monkeypatch.context() as m:
        m.setattr(run, "replay_request", evil)
        assert cli.main(["verify", eng, *keys, "--run-id", "m3-evil", "--finding", csp[0]["id"], "--workers", "1"]) == 1
    (refused,) = replay_calls(eng, "m3-evil")
    assert refused["data"]["status"] == "failed" and refused["data"]["tool"] == "replay", refused
    wrong = verdict_of(eng, "finding_replay_inconclusive", csp[0]["id"])["data"]
    assert wrong["failure"] == "tool_exit" and wrong["replay_entry"] == refused["seq"] and wrong["replay_entries"] == [refused["seq"]], wrong
    assert len(requests_logged()) == before
    start_ns = time.time_ns()
    assert cli.main(["verify", eng, *keys, "--run-id", "m3-flip", *(x for f in csp for x in ("--finding", f["id"])), "--workers", "1"]) == 0
    calls = {c["seq"]: c for c in replay_calls(eng, "m3-flip")}
    assert calls and all(c["data"]["status"] == "done" and c["data"]["tool"] == "replay" for c in calls.values())
    # Three calls for each distinct request, and no other call.
    requests = {c["data"]["replay_of"]["request_sha256"] for c in calls.values()}
    assert len(calls) == 3 * len(requests), calls
    after = {g["id"]: g for g in findings.collect(eng)}
    log = attempts(eng, capsys)
    for f in csp:
        got = after[f["id"]]
        assert got["status"] == "dropped" and findings.problems(got) == [], (got["status"], findings.problems(got))
        rep, ver = got["reproduce"], got["verification"]
        assert ver["result"] == "not_reproduced" and "a content-security-policy header" in ver["reason"]
        mine = [r["chain_seq"] for r in rep["replays"]]
        assert len(mine) == 3 and mine == sorted(mine) and {r["sends"] for r in rep["replays"]} == {1}
        assert rep["chain_seq"] == mine[-1] and ver["chain_seq"] > mine[-1]
        entry = verdict_of(eng, "finding_dropped", f["id"])
        assert entry["data"]["replay_entries"] == mine and entry["data"]["replay_entry"] == mine[-1]
        # The drop's evidence is the last replay's, and each replay entry's evidence is its own call's.
        assert ver["evidence_sha256"] == rep["evidence_sha256"] == calls[mine[-1]]["data"]["evidence_sha256"]
        assert [r["evidence_sha256"] for r in rep["replays"]] == [calls[n]["data"]["evidence_sha256"] for n in mine]
        # Each of the three calls sent the request once with the approved target, flip.lab.test, as its Host header,
        # and its one reply carried the header the baseline saw missing.
        sha256 = approved_request(f, FLIP, "http", 80)
        for n in mine:
            assert calls[n]["data"]["replay_of"]["request_sha256"] == sha256
            (r,) = responses_of(eng, "m3-flip", n)
            assert r["request_sha256"] == sha256 and "content-security-policy" in [h[0] for h in r["headers"]], r
        assert f"verdict not_reproduced {f['id']} replay entry {mine[-1]}" in log
    # The flip service's own log: only GET or HEAD reached it during the verify, one request per replay call.
    seen = requests_logged()[before:]
    assert {m for m, _ in seen} <= {"GET", "HEAD"}, seen
    assert len(seen) == len(calls), seen
    witnessed(eng, "m3-flip", start_ns, 80)


def test_a_lab_report_lints(tmp_path, monkeypatch):
    # Exit criterion of M3: a report that the linter passes, every claim resolving to evidence, signed by the tester of record.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    lab.up(verify=True)
    eng = livelab.engagement("m3-report")
    # The lab scope under this engagement with one passkey approver, signed with a new operator key and the passkey,
    # as livelab.signed signs it with the key alone.
    owner = SoftAuthenticator()
    doc = yaml.safe_load((livelab.ROOT / "examples" / "scope" / "lab.yaml").read_text())
    doc["scope"].update(engagement=eng, limits={"requests_per_second_per_target": 5})
    path, private, public = tmp_path / f"{eng}.yaml", tmp_path / f"{eng}.key", tmp_path / f"{eng}.pub"
    path.write_text(yaml.safe_dump(doc))
    scope.generate_key(private, public)
    scope.add_approver(path, owner.approver("laptop"))
    scope.sign(path, private, owner.signer())
    keys = ["--scope", str(path), "--pub", str(public)]
    found = baseline(keys, tmp_path, eng, "juice-shop.lab.test", 3000)
    assert any(f["standards"]["zap_plugin_id"] == CSP and f["location"]["path"] == "/" for f in found)
    # The findings knight verify judges, each of which must get one verdict entry, so none is left unrecorded.
    groups, _skipped = verifier.plan(eng)
    to_judge = sorted(f["id"] for g in groups for f in g.findings)
    # Juice Shop v20.4.0 answers GET /ftp with Content-Length: 11320 and closes after 11308 bytes, as v20.3.0 also did
    # (11341 and 11329). The egress proxy refuses a reply short of its Content-Length, so no replay of the
    # Content-Security-Policy finding on /ftp gets a reply, that one finding is inconclusive, and knight verify ends 1.
    # The day the target sends a whole reply this test fails, and then the /ftp finding is reproduced or dropped. Juice Shop
    # also refuses each file under /ftp/ that is no .md or .pdf with a 403, and a finding on such a page is inconclusive
    # too: an older Knight dropped it on the three 403s. A header such a page holds confirms nothing either,
    # so a 10098 filed there reads as inconclusive in words of its own.
    assert cli.main(["verify", eng, *keys, "--run-id", "m3-report-verify", "--workers", "1"]) == 1
    chain = audit.entries(eng)
    verdicts = [e for e in chain if e["kind"] in findings.VERDICTS and e["data"].get("run_id") == "m3-report-verify"]
    assert sorted(e["data"]["finding"] for e in verdicts) == to_judge, (to_judge, verdicts)
    by_id = {f["id"]: f for f in found}
    held = [e["data"] for e in verdicts if e["kind"] == "finding_replay_inconclusive"]
    refused = [d for d in held if d["reason"].startswith(("send 1 got status 403, and only a 2xx, a 404 or a 410 can say",
                                                               "send 1 got status 403, and only a 2xx or a 3xx shows a header"))]
    # None is needed: whether ZAP files a finding on such a page is its spider's to say.
    assert all(by_id[d["finding"]]["location"]["path"].startswith("/ftp/") for d in refused), held
    (short,) = [d for d in held if d not in refused]
    ftp = by_id[short["finding"]]
    assert (ftp["location"]["method"], ftp["location"]["path"], ftp["standards"]["zap_plugin_id"]) == ("GET", "/ftp", CSP), ftp
    # Why, from Knight's own record: each of its three replay calls of the /ftp request ran to done, and the proxy
    # refused the one reply as upstream, framed none and counted no reply byte.
    calls = {e["seq"]: e["data"] for e in chain if e["kind"] == "call"}
    assert len(short["replay_entries"]) == 3, short
    for n in short["replay_entries"]:
        c = calls[n]
        assert c["tool"] == "replay" and c["status"] == "done", c
        assert c["replay_of"]["request_sha256"] == approved_request(ftp, "juice-shop.lab.test", "http", 3000), c
        proxy = c["egress"]
        assert (proxy["exchanges"], proxy["refused"], proxy["response_bytes"], proxy["responses"], proxy["statuses"]) == (1, {"upstream": 1}, 0, [None], {}), proxy
        assert proxy["error"] is None and proxy["complete"] is True and proxy["garbled"] is False, proxy
    # Every other judged finding is reproduced or not reproduced, as before; none is inconclusive.
    kept = {d["finding"] for d in held}
    assert {e["kind"] for e in verdicts if e["data"]["finding"] not in kept} <= {"finding_replayed", "finding_dropped"}
    verified = sorted(f["id"] for f in findings.collect(eng) if f["status"] == "verified")
    assert verified, "knight verify reproduced no finding on Juice Shop"
    monkeypatch.setattr(authenticator, "signer", lambda method: owner.signer())
    full, clean = render_sign_lint(eng, path, private, public, tmp_path / "report")
    # The signed set is the verified set at the head, named by keyed ids in the order of the raw ids, and the
    # sanitized tier names no target.
    (signed,) = [e for e in audit.entries(eng) if e["kind"] == "report_signed"]
    assert json.loads(signed["data"]["statement"])["verified"] == [report.keyed_id(eng, fid) for fid in verified]
    assert b"juice-shop.lab.test" in full.read_bytes() and b"juice-shop.lab.test" not in clean.read_bytes()
    # Each verified finding cites the three replay calls knight verify made of its request: in the full tier a
    # "Replay k of 3" line names each entry of its reproduce.replays before its "Verified" line, which names the same
    # three entries; the sanitized tier holds no such line.
    got = {f["id"]: f for f in findings.collect(eng) if f["status"] == "verified"}
    blocks = {b.split("`", 2)[1]: b for b in section(full.read_bytes(), 4).split("\n### ") if b.startswith("Finding `")}
    for fid in verified:
        seqs = [r["chain_seq"] for r in got[fid]["reproduce"]["replays"]]
        shown = [text_of(line.encode()).strip() for line in blocks[fid].splitlines() if line.startswith("- ")]
        replays = [(i, m) for i, line in enumerate(shown) if (m := re.match(r"Replay ([1-3]) of 3: run \S+, entry ([0-9]+), ", line))]
        (judged,) = [i for i, line in enumerate(shown) if line.startswith("Verified: ")]
        assert len(seqs) == 3 and [int(m[2]) for _i, m in replays] == seqs, (fid, seqs, shown)
        assert [m[1] for _i, m in replays] == ["1", "2", "3"] and all(i < judged for i, _m in replays), shown
        assert f", judged on replay entries {seqs[0]}, {seqs[1]} and {seqs[2]}: " in shown[judged], shown[judged]
        # The Verified line's claim names exactly those three entries and then the verdict, in chain order, in its
        # evidence index row.
        (cid,) = [m[1] for line in blocks[fid].splitlines() if line.startswith("- ") and text_of(line.encode()).strip().startswith("Verified: ")
                  and (m := re.search(r"<!--claim:(c[0-9]+)-->$", line))]
        listed = [int(s) for s in re.findall(r"[0-9]+", index_rows(full.read_bytes())[cid][2])]
        assert listed == [*seqs, got[fid]["verification"]["chain_seq"]], (fid, cid, listed)
    assert not re.search(r"Replay [0-9]+ of ", text_of(section(clean.read_bytes(), 4).encode()))
    # The chain holds three done replay calls of each distinct request the verified findings rest on.
    done = Counter(e["data"]["replay_of"]["request_sha256"] for e in audit.entries(eng) if e["kind"] == "call"
                   and e["data"].get("tool") == "replay" and e["data"].get("status") == "done")
    requests = {f["reproduce"]["request"]["request_sha256"] for f in got.values()}
    assert {sha: done[sha] for sha in requests} == dict.fromkeys(requests, 3), done
