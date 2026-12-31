"""The capture judge (verify/capture.py): whether one fresh capture of a segment shows a capture finding again, and the
capture part of the criteria table it is judged by.

Zeek reads a stored recording, so reading the same file twice always agrees and shows
nothing of the network. knight verify makes one fresh, signed capture of the same segment and one fresh Zeek parse of it,
and the judge reads the rows parse.zeek_v1 keeps of that parse: Zeek's own typed fields, never a user name, a password
or a hash. Every test here was red before: there was no module knight.verify.capture there, so the file does not
import, and catalog/verification.yaml has no capture part, which web.table_problems refuses besides.
"""

from __future__ import annotations

import copy
import inspect
import itertools
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from knight import audit, ci, cli, findings, parse, records, report, run, verifier
from knight.verify import VerifyError, capture, mcp, scout, web
from test_findings import CAPTURE_TARGET, VERIFIER, captured, capture_by_kind, capture_raw, parsed, recorded
from test_run import home  # noqa: F401 - fixture

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "tests" / "fixtures" / "zeek" / "core.jsonl"
# The hash of the table's capture part and version alone. A change to any number or word the judge or the row decides by
# moves it; the hash every capture verdict states covers the reasons and the judge's own number too.
CAPTURE_TABLE_SHA256 = "f7666e3bb08bb35ebf3d69036a7f696c5edf64044655660232ea243968728d0a"
# The length of the capture a finding came from, in the capture profile's stop_after word. The fresh capture is as long
# as that one (the table's rule `window: as the source`); this is the source's length in these tests, never the table's.
WINDOW = "duration:300"
# The servers of the core fixture: an http login, an ftp login and a TLS 1.0 session.
HTTP_SERVER, FTP_SERVER, TLS_SERVER = ("198.51.100.20", 80), ("198.51.100.21", 21), ("198.51.100.30", 443)


def rows() -> list[dict]:
    """The records parse.zeek_v1 keeps of the core fixture's Zeek rows."""
    return parse.zeek_v1(CORE.read_bytes())


def finding(kind: str = "plaintext_login", server: tuple[str, int] = HTTP_SERVER, service: str = "http") -> dict:
    """The fields of a capture finding the judge reads: its type, its service and its server's address and port."""
    standards = {"type": capture.TYPES[kind], "service": service}
    return {"standards": standards, "location": {"host": server[0], "port": server[1]}}


def judge(f: dict, window_said, traffic, ours=(), source: str | None = WINDOW) -> capture.Verdict:
    """capture.judge on a fresh capture of `window_said`, the capture the finding came from being of `source`."""
    return capture.judge(f, window_said, traffic, ours, source_window=source)


def test_a_fresh_capture_that_shows_the_login_again_reproduces():
    """Failed before: knight.verify.capture does not exist. A login record of the service, sent by the client
    side to the finding's server address and port, in a fresh parse of a fresh recording as long as the source's, is the
    finding shown again."""
    for kind, server, service in (("plaintext_login", HTTP_SERVER, "http"), ("plaintext_login", FTP_SERVER, "ftp"), ("weak_tls", TLS_SERVER, "ssl")):
        v = judge(finding(kind, server, service), WINDOW, rows())
        assert (v.result, v.answered, v.reason) == ("reproduced", True, capture.REPRODUCED[kind]), kind
        assert v.criteria_sha256 == capture.table().sha256


def test_no_packet_to_or_from_the_server_is_silence_and_inconclusive():
    """Failed before: no judge. Zero packets to or from the server's address and port is silence, never an
    absence: a capture that heard nothing of the server says nothing either way."""
    quiet = [r for r in rows() if HTTP_SERVER[0] not in (r["orig_address"], r["resp_address"])]
    v = judge(finding(), WINDOW, quiet)
    assert (v.result, v.answered, v.reason) == ("inconclusive", False, capture.SILENCE)
    assert judge(finding(), WINDOW, []).reason == capture.SILENCE


def test_a_fresh_window_with_packets_to_the_server_and_no_login_is_inconclusive_and_never_anything_else():
    """Failed before: no judge. The fresh recording holds packets to the server's address and
    port, the conn and http rows, and no login row: nobody may have logged in while the sensor listened, so the absent
    login is never a drop, and the verdict's reason says so in fixed words."""
    no_login = [r for r in rows() if r["kind"] != "login"]
    assert any((r["resp_address"], r["resp_port"]) == HTTP_SERVER for r in no_login)
    v = judge(finding(), WINDOW, no_login)
    assert (v.result, v.answered, v.reason) == ("inconclusive", True, capture.NO_LOGIN)
    assert "never a drop" in capture.NO_LOGIN and "nobody may have logged in" in capture.NO_LOGIN
    # The same window judged with every row in every order and any subset of them as Knight's own never says otherwise.
    for ours in ((), (0,), (0, 3), tuple(range(len(no_login)))):
        assert judge(finding(), WINDOW, no_login, ours).result == "inconclusive"
        assert judge(finding(), WINDOW, list(reversed(no_login)), ours).result == "inconclusive"


@pytest.mark.parametrize("elsewhere", ["::ffff:198.51.100.20", "198.51.100.99", "2001:db8::20"],
                         ids=["the same address mapped into IPv6", "another IPv4 address", "an IPv6 address"])
def test_the_login_shown_only_at_another_address_or_family_is_inconclusive(elsewhere):
    """Failed before: no judge. A fresh look is at the same address, in the same family, as the
    finding's server. A fresh window whose login row names another address, or the finding's own IPv4 address mapped into
    IPv6, is inconclusive: never reproduced, and never a drop."""
    moved = [dict(r, resp_address=elsewhere) if r["kind"] == "login" and r["resp_port"] == 80 else r for r in rows()]
    v = judge(finding(), WINDOW, moved)
    assert (v.result, v.reason) == ("inconclusive", capture.OTHER_ADDRESS)
    # With every packet of the server moved, the login elsewhere is still not the finding's.
    gone = [dict(r, resp_address=elsewhere) if (r["resp_address"], r["resp_port"]) == HTTP_SERVER else r for r in rows()]
    assert judge(finding(), WINDOW, gone).result == "inconclusive"


def test_a_row_that_is_knights_own_never_shows_the_finding():
    """Failed before: no judge. A login from a Knight container's address, or inside one of the engagement's own
    calls to the server, is no candidate (findings' row says which rows are Knight's own); such a row shows the server
    answered and never shows the finding."""
    held = rows()
    (login,) = [n for n, r in enumerate(held) if r["kind"] == "login" and r["resp_port"] == 80]
    v = judge(finding(), WINDOW, held, ours={login})
    assert (v.result, v.answered, v.reason) == ("inconclusive", True, capture.NO_LOGIN)


def test_a_weak_tls_finding_on_a_server_that_agreed_tls_1_3_is_recorded_not_tested_and_why():
    """Failed before: no judge. docs/tools/capture.md, the TLS 1.3 paragraph: a passive sensor cannot see whether a
    server that agreed TLS 1.3 would agree a weaker version, so the verdict says not tested and names the scout lane's own
    connection as the test. It is inconclusive, never a drop."""
    upgraded = [dict(r, tls_version="TLSv13", cipher="TLS_AES_128_GCM_SHA256") if r["kind"] == "ssl" else r for r in rows()]
    v = judge(finding("weak_tls", TLS_SERVER, "ssl"), WINDOW, upgraded)
    assert (v.result, v.answered, v.reason) == ("inconclusive", True, capture.TLS13_NOT_TESTED)
    assert v.reason.startswith("not tested:") and "scout lane connection" in v.reason
    # A TLS 1.2 session with a strong cipher is no weak session, and the verdict says the finding was not shown.
    strong = [dict(r, tls_version="TLSv12", cipher="TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256") if r["kind"] == "ssl" else r for r in rows()]
    assert judge(finding("weak_tls", TLS_SERVER, "ssl"), WINDOW, strong).reason == capture.NOT_SEEN


@pytest.mark.parametrize(("version", "cipher", "weak"), [
    ("SSLv3", "TLS_RSA_WITH_AES_128_CBC_SHA", True), ("TLSv10", None, True), ("TLSv11", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", True),
    ("TLSv12", "TLS_RSA_WITH_RC4_128_SHA", True), ("TLSv12", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", True), ("TLSv12", "TLS_DH_anon_WITH_AES_128_CBC_SHA", True),
    ("TLSv12", "TLS_RSA_WITH_NULL_SHA256", True), ("TLSv12", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", False), ("TLSv13", "TLS_RSA_WITH_RC4_128_SHA", False),
    ("DTLSv10", "TLS_RSA_WITH_NULL_SHA", False), (None, "TLS_RSA_WITH_RC4_128_SHA", False), ("TLSv12", "TLS_RSA_WITH_RC4ISH_128_SHA", False)])
def test_a_weak_session_is_read_by_the_tables_closed_lists_alone(version, cipher, weak):
    """Failed before: no judge. A version on the table's weak list, or a word of the cipher's name between
    underscores on its weak cipher words; never TLS 1.3, never a Datagram TLS (DTLS) session, and never a part of a word."""
    assert capture.weak(version, cipher) is weak


def test_a_fresh_capture_of_another_length_a_parse_that_did_not_finish_and_rows_out_of_shape_are_inconclusive():
    """Failed before: no judge. Zeek's exit 40 or 41, a refused parse and a failed capture leave no rows (None). A
    fresh capture of another length than the source's judges nothing."""
    assert judge(finding(), "duration:60", rows()).reason == capture.OTHER_WINDOW
    assert judge(finding(), None, rows()).reason == capture.OTHER_WINDOW
    # A source of no length the profile names judges nothing either.
    for source in (None, "duration:0", "300", "duration:300 ", 300):
        assert judge(finding(), WINDOW, rows(), source=source).reason == capture.OTHER_WINDOW  # type: ignore[arg-type]
    assert judge(finding(), WINDOW, None).reason == capture.NO_PARSE
    for bad in ("rows", {"kind": "login"}, [1, 2], b"x"):
        assert judge(finding(), WINDOW, bad).reason == capture.UNREAD  # type: ignore[arg-type]
    for broken in ({"type": "capture.cross_boundary", "service": "http"}, {"type": "capture.plaintext_login", "service": "ssl"},
                   {"type": "scout.exposed_agent_platform", "service": "http"}):
        assert judge({**finding(), "standards": broken}, WINDOW, rows()).reason == capture.NO_KIND
    assert judge({**finding(), "location": {"host": "juice-shop.lab.test", "port": 80}}, WINDOW, rows()).reason == capture.NO_KIND


def test_the_judge_never_says_not_reproduced():
    """Failed before: no judge. Capture has no not_reproduced: absence in a window proves nothing, so
    a person closes a capture finding. No input of any shape gives another word than reproduced or inconclusive, and the
    judge's own code holds no other word."""
    held = rows()
    kinds = (finding(), finding("plaintext_login", FTP_SERVER, "ftp"), finding("weak_tls", TLS_SERVER, "ssl"), {})
    subsets = [held[:n] for n in range(len(held) + 1)] + [None, [], [dict(r, resp_port=1) for r in held]]
    for f, window_said, traffic, ours, source in itertools.product(kinds, (WINDOW, "duration:60"), subsets, ((), (4,), (4, 6, 8)), (WINDOW, None)):
        assert judge(f, window_said, traffic, ours, source).result in ("reproduced", "inconclusive")
    source = inspect.getsource(capture.judge)
    assert '"not_reproduced"' not in source and "'not_reproduced'" not in source
    assert all("not_reproduced" not in reason for reason in capture.REASONS)


def test_the_table_hash_covers_every_number_and_word_the_judge_decides_by():
    """Failed before: the table has no capture part. The part is held whole to RULE, so the rule for the fresh
    capture's length (as long as the source, in words, no number), the count of fresh captures (1),
    the clock margin, the severity and CWE of each kind, the services and the TLS versions are
    each covered by the hash every verdict states; a part that changes any of them,
    a number of seconds for the length among them, is refused when loaded, and its hash would be another."""
    doc = yaml.safe_load((ROOT / capture.TABLE_PATH).read_text(encoding="utf-8"))
    body = doc["verification"]
    assert body["capture"] == capture.RULE and capture.table_problems(doc) == []
    assert web.table_sha256({"verification": {"version": body["version"], "capture": body["capture"]}}) == CAPTURE_TABLE_SHA256
    held = {"version": body["version"], "capture": body["capture"], "reasons": [*capture.REASONS, *capture.ROW_REASONS], "judge": capture.JUDGE, "retired": []}
    assert capture.table().sha256 == web.table_sha256({"verification": held})
    assert (capture.table().rows["fresh_captures"], capture.FRESH_CAPTURES, capture.window()) == (1, 1, "as the source")
    assert {kind: capture.severity(kind) for kind in capture.KINDS} == {"plaintext_login": "high", "weak_tls": "medium", "cross_boundary": "info"}
    # The services, the TLS versions, the CWE of each built kind and the clock margin are the table's too.
    assert {kind: capture.cwe(kind) for kind in capture.BUILT} == {"plaintext_login": 319, "weak_tls": 326}
    assert capture.SERVICES == {"plaintext_login": ("ftp", "http"), "weak_tls": ("ssl",)} and capture.TLS_VERSIONS[-1] == capture.TLS13
    assert capture.table().rows["clock_margin_seconds"] == capture.CLOCK_MARGIN_SECONDS == 5
    # The table names no number of seconds; every length the capture profile takes is one the judge may hold a source to.
    assert "duration" not in str(body["capture"])
    tshark = yaml.safe_load((ROOT / "profiles" / "capture" / "tshark.yaml").read_text(encoding="utf-8"))
    assert all(capture.LENGTH.fullmatch(word) for word in tshark["inputs"]["stop_after"]["values"])
    words = capture.table_problems({"verification": {"version": 1}})
    for edit in (lambda p: p.update(fresh_captures=3), lambda p: p.update(window="duration:300"), lambda p: p.update(window="duration:60"),
                 lambda p: p["severity"].update(weak_tls="high"), lambda p: p.update(clock_margin_seconds=120), lambda p: p["cwe"].update(weak_tls=327),
                 lambda p: p["services"]["plaintext_login"].append("telnet"), lambda p: p["tls_versions"].append("DTLSv12"),
                 lambda p: p["severity"].pop("cross_boundary"), lambda p: p["weak_versions"].append("TLSv12"),
                 lambda p: p["weak_cipher_words"].remove("RC4"), lambda p: p.update(extra=1)):
        bad = copy.deepcopy(doc)
        edit(bad["verification"]["capture"])
        assert capture.table_problems(bad) == words
        moved = web.table_sha256({"verification": {"version": 1, "capture": bad["verification"]["capture"]}})
        assert moved != CAPTURE_TABLE_SHA256
    # The part moves no other lane's hash, and the web check takes it.
    assert capture.table().sha256 not in (web.table().sha256, scout.table().sha256, mcp.table().sha256)
    assert web.table_problems(doc, web.table().kinds) == []


def test_a_table_whose_capture_part_is_wrong_is_refused_when_loaded(tmp_path):
    """Failed before: no module to load it. A part that names a number of seconds for the fresh capture is refused."""
    doc = yaml.safe_load((ROOT / capture.TABLE_PATH).read_text(encoding="utf-8"))
    doc["verification"]["capture"]["window"] = "duration:300"
    (tmp_path / "catalog").mkdir()
    (tmp_path / capture.TABLE_PATH).write_text(yaml.safe_dump(doc), encoding="utf-8")
    with pytest.raises(VerifyError, match="verification.capture holds fresh_captures 1"):
        capture.load(tmp_path)


@pytest.mark.parametrize("source", ["duration:60", "duration:600"])
def test_the_fresh_capture_is_held_to_the_source_captures_length_and_another_length_is_inconclusive(source):
    """Failed before: no judge. The fresh capture runs as long
    as the capture the finding came from, not a length of the table's: a fresh capture of the source's 60 or 600 seconds
    judges the finding, and one of any other length, the 300 seconds the table once named among them, is inconclusive."""
    for kind, server, service in (("plaintext_login", HTTP_SERVER, "http"), ("weak_tls", TLS_SERVER, "ssl")):
        assert judge(finding(kind, server, service), source, rows(), source=source).result == "reproduced"
        for other in ("duration:60", "duration:300", "duration:600", "duration:1800"):
            if other != source:
                v = judge(finding(kind, server, service), other, rows(), source=source)
                assert (v.result, v.reason) == ("inconclusive", capture.OTHER_WINDOW), other


@pytest.mark.parametrize("ended", ["size", "early"])
def test_a_fresh_capture_that_stopped_before_its_length_says_so(ended):
    """Failed before: no judge. A fresh capture that reached its size stop or ended early heard less
    than the source's window: when it does not show the finding, the reason says which stop ended it, never the words of
    a whole window, and the verdict stays inconclusive. One that does show it still reproduces it."""
    no_login = [r for r in rows() if r["kind"] != "login"]
    v = capture.judge(finding(), WINDOW, no_login, source_window=WINDOW, ended=ended)
    assert (v.result, v.reason) == ("inconclusive", capture.CUT_SHORT[ended])
    assert capture.judge(finding(), WINDOW, [], source_window=WINDOW, ended=ended).reason == capture.CUT_SHORT[ended]
    assert capture.judge(finding(), WINDOW, rows(), source_window=WINDOW, ended=ended).result == "reproduced"
    assert capture.judge(finding(), WINDOW, no_login, source_window=WINDOW, ended="duration").reason == capture.NO_LOGIN



def one_sided(rows_in: list[dict]) -> list[dict]:
    """The core rows with every answer of the servers taken away: no conn row's responder sent payload, no ftp row holds a
    reply code, no http row a status code. What is left is the client side's bytes alone, as one host on the segment can
    send them to any address with no server behind it."""
    out = []
    for r in rows_in:
        if r["kind"] == "conn":
            r = dict(r, resp_bytes=0, conn_state="S0")
        elif r["kind"] == "ftp":
            r = dict(r, reply_code=None)
        elif r["kind"] == "http":
            r = dict(r, status_code=None)
        out.append(r)
    return out


@pytest.mark.parametrize(("server", "service"), [(HTTP_SERVER, "http"), (FTP_SERVER, "ftp")])
def test_a_login_the_server_never_answered_on_does_not_reproduce(server, service):
    """A login counts only where the server answered on that connection. Failed before: the judge read the client side's
    bytes alone, so one host on the segment that sent a user name
    and a password to the server's address again made the fresh look say reproduced. Now a login with no answer from the
    server on its connection (no payload from the responder, no ftp reply code, no http status code) is inconclusive in
    its own words, and the same login with the server's answer still reproduces."""
    f = finding("plaintext_login", server, service)
    v = capture.judge(f, WINDOW, one_sided(rows()), source_window=WINDOW)
    assert (v.result, v.reason) == ("inconclusive", capture.UNANSWERED)
    assert capture.judge(f, WINDOW, rows(), source_window=WINDOW).result == "reproduced"
    # One answer is enough: the ftp reply code alone, or the conn row's payload alone, on the login's own connection.
    if service == "ftp":
        answered_rows = [dict(r, reply_code=226) if r["kind"] == "ftp" else r for r in one_sided(rows())]
    else:
        answered_rows = [dict(r, resp_bytes=1380) if r["kind"] == "conn" and r["resp_port"] == 80 else r for r in one_sided(rows())]
    assert capture.judge(f, WINDOW, answered_rows, source_window=WINDOW).result == "reproduced"
    # An answer on another connection to the same server does not count for this login.
    other_uid = [dict(r, uid="CzzzzzzzzzzzzzzzZ") if r["kind"] in ("conn", "ftp", "http") else r for r in rows()]
    assert capture.judge(f, WINDOW, other_uid, source_window=WINDOW).reason == capture.UNANSWERED



def test_a_reason_that_leaves_a_capture_finding_to_a_person_says_that_a_rejection_is_for_good():
    """Failed before: the reasons that leave a capture finding open said "a person closes the finding" and nothing of
    what a rejection
    does. A verdict's drop would come back with the next match; a person's rejection does not, and capture has no drop.
    Each such reason now carries the owner's sentence, and stays within the 512 characters a verification reason holds."""
    for reason in (capture.NO_LOGIN, capture.NOT_SEEN):
        assert "a person closes it" not in reason and "a person closes the finding" not in reason
        assert "no later call brings back a finding a person rejected" in reason and reason.endswith(capture.REJECT_FOR_GOOD)
        assert len(reason) <= 512
    assert capture.REJECT_FOR_GOOD == ("It may stay open; look again before you reject it, since no later call brings back a finding a "
                                       "person rejected.")


# --- knight verify's fresh capture, on the chain -------------------------------------------------------------------
# knight verify makes one signed capture of the segment and one zeek parse of its recording (findings.Verifying steps and
# follow), judges every finding of the recorded target on the two together, and appends one verdict entry for each that
# names both calls in replay_entries and the finding's sources in source_entries. The reader judges each verdict again
# from the two records. The calls are written here as the run loop writes them, and the group is judged by
# verifier._judge_group, the step knight verify takes once its calls are done. Each test was red before: there
# is no capture row, no capture judge and no Verifying part with steps, follow or signs.

ENGAGEMENT = "lab-001"
LOGIN_HTTP = ("capture.plaintext_login", "198.51.100.20", 80)
LOGIN_FTP = ("capture.plaintext_login", "198.51.100.21", 21)
WEAK = ("capture.weak_tls", "198.51.100.30", 443)


def first_look():
    """The capture and parse the findings come from, and the three candidates they give, by kind and server."""
    zeek = recorded("c1")
    found = capture_by_kind()
    assert sorted(found) == sorted([LOGIN_HTTP, LOGIN_FTP, WEAK])
    return zeek, found


def group_of(found):
    """The one group knight verify makes of a target's capture findings."""
    (group,), skipped = verifier.plan(ENGAGEMENT)
    assert skipped == [] and [f["id"] for f in group.findings] == sorted(f["id"] for f in found.values())
    return group


def fresh(run_id="v1", **parse_kw):
    """A fresh capture of the segment and the parse of its recording, written as knight verify's run makes them."""
    cap, cap_res = captured(run_id)
    zeek, zeek_res = parsed(cap, run_id, **parse_kw)
    return cap, zeek, [cap_res, zeek_res]


def judged(group, results, run_id="v1"):
    """verifier._judge_group on the run's calls, as knight verify reads them back once they are done."""
    by_record = verifier._calls(ENGAGEMENT, run_id)
    _head, vouched = records.open(ENGAGEMENT).vouched_records(statuses=("done", "failed"), run_id=run_id)
    bodies = {data["record"]: body for _entry, data, body in vouched}
    return {o.finding: o for o in verifier._judge_group(ENGAGEMENT, group, results, by_record, bodies)}


def verdicts():
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] in findings.VERDICTS]


def test_the_group_is_one_signed_capture_then_a_parse_the_capture_fills_in(home):
    """Failed before: no capture row. One group per recorded target: a capture on the sensor and at the keep word
    of the capture the newest source parsed, and as long as it, then a zeek parse whose recording knight verify
    fills in from the capture's result. Only the capture is signed, so without approvals the group is skipped in its
    own words, and with the capture's approval alone it runs."""
    first_look()
    group = group_of(capture_by_kind())
    capture_call, parse_call = group.calls(ENGAGEMENT, "v1")
    assert (capture_call["lane"], capture_call["tool"], capture_call["profile"], capture_call["target"]) == ("capture", "tshark", None, CAPTURE_TARGET)
    assert capture_call["inputs"] == {"sensor": "sensor-a", "keep": "full", "stop_after": WINDOW}
    # The group's key holds the source capture's sensor, keep word and length.
    assert group.key == ("tcp", 0, "OTHER", f"/sensor-a/full/{WINDOW}", CAPTURE_TARGET)
    assert (parse_call["lane"], parse_call["tool"], parse_call["profile"], parse_call["inputs"]["mode"]) == ("capture", "zeek", None, "rows")
    # Both calls go over the family of the target the finding was recorded for (Verifying.family, shared code).
    assert capture_call["address_family"] == parse_call["address_family"] == 4
    assert findings.LANES["capture"].verify.family({"target": "2001:db8::10"}) == 6
    part = findings.LANES["capture"].verify
    assert part.calls == 2 and part.signs == (1,) and capture.FRESH_CAPTURES == 1
    done = run.Result("done", capture_call, evidence_sha256="e" * 64)
    assert part.follow(parse_call, done)["inputs"] == {"mode": "rows", "capture": "e" * 64}
    assert group.signed_only and group.signs == (1,)
    skipped: list = []
    assert verifier._signed([group], skipped, None) == []
    assert {why for _f, why in skipped} == {f"found by zeek/None, whose fresh look records the segment in a capture call, so it {verifier.NEEDS_CAPTURE_APPROVAL}"}
    assert {why.code for _f, why in skipped} == {verifier.SKIP_NEEDS_APPROVAL}


def test_signing_only_the_capture_call_lets_the_group_run(home, tmp_path):
    """Failed before: no capture row. The approvals folder holds the capture's file alone; the parse carries none."""
    first_look()
    group = group_of(capture_by_kind())
    folder = tmp_path / "approvals"
    folder.mkdir()
    (folder / f"{group.findings[0]['id']}-1.json").write_text('{"stand_in": "the capture call\'s signed approval"}', encoding="utf-8")
    (kept,) = verifier._signed([group], [], folder)
    capture_call, parse_call = kept.calls(ENGAGEMENT, "v1")
    assert capture_call["approval"] == {"stand_in": "the capture call's signed approval"} and "approval" not in parse_call


def test_a_fresh_capture_that_shows_each_finding_again_verifies_it_and_the_verdict_names_both_calls(home):
    """Failed before: no capture row. Reproduced: the fresh parse shows each kind at its server again. Each verdict
    cites the capture and the parse in replay_entries and the parse in replay_entry, names the finding's sources, states
    the capture part's hash, and moves the finding to verified with a reproduce block the reader builds the same."""
    zeek, found = first_look()
    group = group_of(found)
    cap, parse_entry, results = fresh()
    outcomes = judged(group, results)
    assert {o.result for o in outcomes.values()} == {"reproduced"}
    for f in found.values():
        (v,) = [e for e in verdicts() if e["data"]["finding"] == f["id"]]
        d = v["data"]
        assert v["kind"] == "finding_replayed" and d["by"] == VERIFIER
        assert (d["replay_entry"], d["replay_entries"], d["source_entries"]) == (parse_entry["seq"], [cap["seq"], parse_entry["seq"]], [zeek["seq"]])
        assert (d["answered"], d["table_sha256"], d["run_id"], d["evidence_sha256"]) == (True, capture.table().sha256, "v1", parse_entry["data"]["evidence_sha256"])
    after = capture_by_kind()
    for key, f in after.items():
        assert (f["status"], f["verification"]["result"]) == ("verified", "reproduced"), key
        assert f["reproduce"] == findings.reproduce_capture(f, capture.Verdict("reproduced", True, capture.table().sha256, capture.REPRODUCED[key[0].split(".")[1]]),
                                                            {"run_id": "v1", "chain_seq": parse_entry["seq"], "evidence_sha256": parse_entry["data"]["evidence_sha256"],
                                                             "capture_entry": cap["seq"], "capture_evidence_sha256": cap["data"]["evidence_sha256"]})
        # The fresh parse reports the finding too, and is a source of its own; it holds no verdict back.
        assert [s["chain_seq"] for s in f["sources"]] == [zeek["seq"], parse_entry["seq"]]
        assert findings.problems(f) == []


def test_a_fresh_capture_that_heard_nothing_of_the_servers_leaves_each_finding_a_candidate(home):
    """Failed before: no capture row. Silence: the fresh recording holds no packet to or from any finding's server,
    so each verdict is inconclusive, and nothing is ever dropped (no finding_dropped entry is written)."""
    _zeek, found = first_look()
    group = group_of(found)
    quiet = [r for r in parse.zeek_v1(capture_raw()) if r["kind"] == "dns"]
    _cap, _parse, results = fresh(rows=quiet)
    outcomes = judged(group, results)
    assert {(o.result, o.reason) for o in outcomes.values()} == {("inconclusive", capture.SILENCE)}
    assert {e["kind"] for e in verdicts()} == {"finding_replay_inconclusive"}
    assert {f["status"] for f in capture_by_kind().values()} == {"candidate"}


def test_a_fresh_window_with_packets_and_no_login_is_inconclusive_on_the_chain(home):
    """Failed before: no capture row. The fresh recording holds the servers' packets and no login:
    nobody may have logged in, so the login findings stay candidates with the judge's words, never dropped."""
    _zeek, found = first_look()
    group = group_of(found)
    _cap, _parse, results = fresh(rows=[r for r in parse.zeek_v1(capture_raw()) if r["kind"] != "login"])
    outcomes = judged(group, results)
    for key in (LOGIN_HTTP, LOGIN_FTP):
        assert (outcomes[found[key]["id"]].result, outcomes[found[key]["id"]].reason) == ("inconclusive", capture.NO_LOGIN)
    assert outcomes[found[WEAK]["id"]].result == "reproduced"
    assert "finding_dropped" not in {e["kind"] for e in verdicts()}


def test_a_failed_capture_leaves_each_finding_a_candidate_with_why(home):
    """Failed before: no capture row. A capture that failed made no recording, so no parse is made and each
    verdict is inconclusive, naming the capture call; the reader moves nothing on it."""
    _zeek, found = first_look()
    group = group_of(found)
    cap, cap_res = captured("v1", status="failed")
    outcomes = judged(group, [cap_res, None])
    assert {o.result for o in outcomes.values()} == {"inconclusive"}
    assert all(o.reason.startswith("the fresh capture call was failed") for o in outcomes.values())
    assert {tuple(e["data"]["replay_entries"]) for e in verdicts()} == {(cap["seq"],)}
    assert {f["status"] for f in capture_by_kind().values()} == {"candidate"}


@pytest.mark.parametrize("code", [40, 41])
def test_zeeks_exit_40_or_41_on_the_fresh_recording_is_inconclusive(home, code):
    """Failed before: no capture row. Zeek's own exits end the parse before a row is kept: the recording held more
    than zeek_v1 reads (40), or a connection inside a tunnel was seen (41). The parse failed, so nothing is judged."""
    _zeek, found = first_look()
    group = group_of(found)
    cap, cap_res = captured("v1")
    said = f"tool exited with {code} ({run.READ_EXITS[code]})"
    parse_entry, parse_res = parsed(cap, "v1", status="failed", reasons=[said])
    outcomes = judged(group, [cap_res, parse_res])
    assert {o.result for o in outcomes.values()} == {"inconclusive"}
    assert all(o.reason.startswith("the fresh parse call was failed") and said in o.reason for o in outcomes.values())
    assert {tuple(e["data"]["replay_entries"]) for e in verdicts()} == {(cap["seq"], parse_entry["seq"])}
    assert {f["status"] for f in capture_by_kind().values()} == {"candidate"}


def test_a_weak_tls_finding_on_a_server_that_now_agrees_tls_1_3_is_recorded_not_tested_and_why(home):
    """Failed before: no capture row. docs/tools/capture.md, the TLS 1.3 paragraph: the verdict entry records the
    finding as not tested, and why, and it stays a candidate."""
    _zeek, found = first_look()
    group = group_of(found)
    rows = [dict(r, tls_version="TLSv13", cipher="TLS_AES_128_GCM_SHA256") if r["kind"] == "ssl" else r for r in parse.zeek_v1(capture_raw())]
    _cap, _parse, results = fresh(rows=rows)
    outcomes = judged(group, results)
    weak = outcomes[found[WEAK]["id"]]
    assert (weak.result, weak.reason) == ("inconclusive", capture.TLS13_NOT_TESTED) and weak.reason.startswith("not tested:")
    (v,) = [e for e in verdicts() if e["data"]["finding"] == found[WEAK]["id"]]
    assert v["data"]["reason"] == capture.TLS13_NOT_TESTED
    assert capture_by_kind()[WEAK]["status"] == "candidate"


def test_a_forged_capture_verdict_stops_the_listing_and_a_drop_is_refused(home):
    """Failed before: no capture row. A finding_replayed entry that states a reproduced verdict on a fresh capture
    that heard nothing does not hold when the reader judges it again; and any finding_dropped entry for a capture
    finding is refused, since capture has no not_reproduced."""
    zeek, found = first_look()
    f = found[LOGIN_HTTP]
    cap, parse_entry, _results = fresh(rows=[r for r in parse.zeek_v1(capture_raw()) if r["kind"] == "dns"])
    d = parse_entry["data"]
    data = {"finding": f["id"], "replay_entry": parse_entry["seq"], "run_id": d["run_id"], "record": d["record"], "record_sha256": d["record_sha256"],
            "evidence_sha256": d["evidence_sha256"], "source_entries": [zeek["seq"]], "answered": True, "result": "reproduced",
            "reason": capture.REPRODUCED["plaintext_login"], "table_sha256": capture.table().sha256, "by": dict(VERIFIER),
            "replay_entries": [cap["seq"], parse_entry["seq"]]}
    v = audit.append(ENGAGEMENT, "finding_replayed", data)
    with pytest.raises(findings.FindingError, match="does not hold when its fresh capture is judged again") as caught:
        findings.collect(ENGAGEMENT)
    assert str(caught.value).startswith(f"audit entry {v['seq']}, a finding_replayed verdict for finding {f['id']},")


def test_a_capture_drop_written_by_hand_is_refused(home):
    """Failed before: no capture row. Capture has no not_reproduced, so the reader refuses a drop."""
    zeek, found = first_look()
    f = found[LOGIN_FTP]
    cap, parse_entry, _results = fresh(rows=[r for r in parse.zeek_v1(capture_raw()) if r["kind"] != "login"])
    d = parse_entry["data"]
    audit.append(ENGAGEMENT, "finding_dropped", {
        "finding": f["id"], "replay_entry": parse_entry["seq"], "run_id": d["run_id"], "record": d["record"], "record_sha256": d["record_sha256"],
        "evidence_sha256": d["evidence_sha256"], "source_entries": [zeek["seq"]], "answered": True, "result": "not_reproduced",
        "reason": capture.NO_LOGIN, "table_sha256": capture.table().sha256, "by": dict(VERIFIER), "replay_entries": [cap["seq"], parse_entry["seq"]]})
    with pytest.raises(findings.FindingError, match="capture has no not_reproduced"):
        findings.collect(ENGAGEMENT)


def test_a_report_between_the_fresh_look_and_the_verdict_holds_the_verdict_back(home):
    """The shape's trap. Failed before: no capture row. The fresh parse reports the finding too and is never counted
    as newer; another parse that reports it after the fresh look and before the verdict is, so knight verify writes no
    verdict, and a verdict written past it anyway moves nothing when it is read."""
    zeek, found = first_look()
    group = group_of(found)
    cap, parse_entry, results = fresh()
    other = recorded("x1")
    outcomes = judged(group, results)
    assert {o.result for o in outcomes.values()} == {"unrecorded"}
    assert all(f"reported again by audit entry {other['seq']}" in o.reason for o in outcomes.values())
    f = found[LOGIN_HTTP]
    d = parse_entry["data"]
    audit.append(ENGAGEMENT, "finding_replayed", {
        "finding": f["id"], "replay_entry": parse_entry["seq"], "run_id": d["run_id"], "record": d["record"], "record_sha256": d["record_sha256"],
        "evidence_sha256": d["evidence_sha256"], "source_entries": [zeek["seq"]], "answered": True, "result": "reproduced",
        "reason": capture.REPRODUCED["plaintext_login"], "table_sha256": capture.table().sha256, "by": dict(VERIFIER),
        "replay_entries": [cap["seq"], parse_entry["seq"]]})
    got = capture_by_kind()[LOGIN_HTTP]
    assert (got["status"], got["reproduce"], got["verification"]) == ("candidate", {}, None)


def test_a_fresh_look_made_for_another_target_or_family_judges_nothing(home):
    """Failed before: no capture row. A capture and parse made for another target than the
    finding's, here an IPv6 address on the segment, are not the finding's calls: knight verify writes no verdict on them,
    and the row's second look says why in fixed words. knight verify itself never makes such calls: a group's calls take
    the target and family its finding was recorded for (Verifying.family)."""
    _zeek, found = first_look()
    group = group_of(found)
    cap, cap_res = captured("v1", target="2001:db8::10")
    parse_entry, parse_res = parsed(cap, "v1", target="2001:db8::10")
    outcomes = judged(group, [cap_res, parse_res])
    assert {o.result for o in outcomes.values()} == {"unrecorded"} and not verdicts()
    reader = records.open(ENGAGEMENT)
    entries = audit.entries(ENGAGEMENT)
    source = reader.read_record(entries[[e["seq"] for e in entries].index(_zeek["seq"]) - 1]["data"])["call"]["inputs"]
    got = findings._capture_second_look(found[LOGIN_HTTP], reader.read_record(cap["data"]), reader.read_record(parse_entry["data"]), entries,
                                        parse_entry["seq"], cap, source)
    assert (got.result, got.reason) == ("inconclusive", findings.CAPTURE_OTHER_SEGMENT)


def test_a_verified_capture_finding_is_never_retested(home):
    """Failed before: no capture row. knight verify --retest replays web findings alone; a capture finding is
    closed by a person, never by a retest."""
    _zeek, found = first_look()
    group = group_of(found)
    _cap, _parse, results = fresh()
    judged(group, results)
    f = capture_by_kind()[LOGIN_HTTP]
    assert f["status"] == "verified"
    with pytest.raises(verifier.VerifierError, match="only web findings are retested"):
        verifier.plan_retest(ENGAGEMENT, [f["id"]], {})


@pytest.mark.parametrize("source", ["duration:60", "duration:600"])
def test_the_fresh_capture_runs_as_long_as_the_source_capture(home, source):
    """Failed before: no capture row. A finding whose source
    capture ran 60 or 600 seconds gets a fresh capture call of the same length, read from the source call's recorded
    inputs, never a length of the table's; a fresh capture of that length judges it."""
    cap, _ = captured("c1", stop_after=source)
    parsed(cap, "c1")
    found = capture_by_kind()
    group = group_of(found)
    capture_call, _parse_call = group.calls(ENGAGEMENT, "v1")
    assert capture_call["inputs"]["stop_after"] == source
    fresh_cap, fresh_cap_res = captured("v1", stop_after=source)
    _fresh_parse, fresh_parse_res = parsed(fresh_cap, "v1")
    outcomes = judged(group, [fresh_cap_res, fresh_parse_res])
    assert {o.result for o in outcomes.values()} == {"reproduced"}


def test_a_fresh_capture_of_another_length_than_the_source_is_inconclusive_on_the_chain(home):
    """Failed before: no capture row. The source capture ran 300 seconds and the fresh one
    600: each verdict is inconclusive in the judge's words, and the reader, judging it again, agrees and moves nothing."""
    _zeek, found = first_look()
    group = group_of(found)
    cap, cap_res = captured("v1", stop_after="duration:600")
    _parse, parse_res = parsed(cap, "v1")
    outcomes = judged(group, [cap_res, parse_res])
    assert {(o.result, o.reason) for o in outcomes.values()} == {("inconclusive", capture.OTHER_WINDOW)}
    assert {e["kind"] for e in verdicts()} == {"finding_replay_inconclusive"}
    assert {f["status"] for f in capture_by_kind().values()} == {"candidate"}



def test_findings_from_two_keep_words_or_sensors_are_two_groups_and_a_fresh_look_at_another_is_inconclusive(home):
    """Failed before: no capture row. The http login was last recorded at `full`, the ftp login at
    `first_128_bytes` on another sensor: two groups, each captured again on its own source's sensor and keep word, so
    neither is judged on a wire its source did not record. A fresh capture at another keep word than the source's is
    inconclusive in its own sentence, never "nobody may have logged in"."""
    recorded("c1", keep="full")
    recorded("c2", keep="first_128_bytes", sensor="sensor-b", rows=[r for r in parse.zeek_v1(capture_raw()) if r["resp_port"] == 21])
    found = capture_by_kind()
    groups, skipped = verifier.plan(ENGAGEMENT)
    assert skipped == []
    keys = {g.key[3]: sorted(f["id"] for f in g.findings) for g in groups}
    assert keys == {f"/sensor-a/full/{WINDOW}": sorted([found[LOGIN_HTTP]["id"], found[WEAK]["id"]]),
                    f"/sensor-b/first_128_bytes/{WINDOW}": [found[LOGIN_FTP]["id"]]}
    (full,) = [g for g in groups if g.key[3].startswith("/sensor-a/")]
    assert full.calls(ENGAGEMENT, "v1")[0]["inputs"] == {"sensor": "sensor-a", "keep": "full", "stop_after": WINDOW}
    cap, cap_res = captured("v1", keep="first_128_bytes")
    _parse, parse_res = parsed(cap, "v1")
    outcomes = judged(full, [cap_res, parse_res])
    assert {(o.result, o.reason) for o in outcomes.values()} == {("inconclusive", findings.CAPTURE_OTHER_SENSOR)}
    assert {e["kind"] for e in verdicts()} == {"finding_replay_inconclusive"}


def test_a_fresh_capture_whose_sensor_clock_differs_from_knights_judges_nothing(home):
    """Failed before: no capture row. The fresh capture's record holds packet times 120 seconds off
    its call by Knight's clock: Knight's own rows cannot be told apart in it, so each verdict is inconclusive, and the
    reader, judging it again, agrees."""
    _zeek, found = first_look()
    group = group_of(found)
    cap, cap_res = captured("v1", clock=-120)
    _parse, parse_res = parsed(cap, "v1")
    outcomes = judged(group, [cap_res, parse_res])
    assert {(o.result, o.reason) for o in outcomes.values()} == {("inconclusive", findings.CAPTURE_FRESH_CLOCK)}
    assert {f["status"] for f in capture_by_kind().values()} == {"candidate"}


def test_a_fresh_capture_that_reached_its_size_stop_says_so_on_the_chain(home):
    """Failed before: no capture row. The fresh capture's record says it ended at its size stop, and
    its recording holds no login: the login findings' verdicts say which stop ended it, and the weak session it did show
    is reproduced all the same."""
    _zeek, found = first_look()
    group = group_of(found)
    cap, cap_res = captured("v1", ended="size")
    _parse, parse_res = parsed(cap, "v1", rows=[r for r in parse.zeek_v1(capture_raw()) if r["kind"] != "login"])
    outcomes = judged(group, [cap_res, parse_res])
    for key in (LOGIN_HTTP, LOGIN_FTP):
        assert (outcomes[found[key]["id"]].result, outcomes[found[key]["id"]].reason) == ("inconclusive", capture.CUT_SHORT["size"])
    assert outcomes[found[WEAK]["id"]].result == "reproduced"


def test_a_parse_of_the_source_recording_read_again_verifies_nothing(home):
    """The row's questions. Failed before: no capture row. A verdict that cites the source's own capture
    and a new parse of that same recording reads the same file twice, which always agrees: the reader judges it again,
    and the finding it would leave breaks its own rule (the capture must come after the last source), so the listing
    stops rather than show a verified finding."""
    zeek, found = first_look()
    f = found[LOGIN_HTTP]
    entries = audit.entries(ENGAGEMENT)
    source_cap = entries[[e["seq"] for e in entries].index(zeek["seq"]) - 1]
    assert (source_cap["data"]["lane"], source_cap["data"]["tool"]) == ("capture", "tshark")
    again, _res = parsed(source_cap, "v1")
    d = again["data"]
    audit.append(ENGAGEMENT, "finding_replayed", {
        "finding": f["id"], "replay_entry": again["seq"], "run_id": d["run_id"], "record": d["record"], "record_sha256": d["record_sha256"],
        "evidence_sha256": d["evidence_sha256"], "source_entries": [zeek["seq"]], "answered": True, "result": "reproduced",
        "reason": capture.REPRODUCED["plaintext_login"], "table_sha256": capture.table().sha256, "by": dict(VERIFIER),
        "replay_entries": [source_cap["seq"], again["seq"]]})
    with pytest.raises(findings.FindingError, match="capture_entry"):
        findings.collect(ENGAGEMENT)


def test_the_pages_say_what_a_capture_finding_is_and_what_it_cannot_tell_apart():
    """Failed before: capture.md had no word of
    a capture finding, and docs/engineering/known-gaps.md none of what a
    recording cannot tell apart: a box that ends TLS in front of the application, a client's login during one of our
    calls, and a server outside the client's scope."""
    page = (ROOT / "docs" / "tools" / "capture.md").read_text(encoding="utf-8")
    findings_part = page.split("## Findings", 1)[1].split("\n## ", 1)[0]
    for words in ("CWE-319", "CWE-326", "never that a service is exposed", "never `not_reproduced`", "as long as the capture the finding came from",
                  "more than 5 seconds", "flags as a decoy"):
        assert words in findings_part, words
    limits = (ROOT / "docs/engineering/known-gaps.md").read_text(encoding="utf-8")
    for head in ("| A capture finding names the end that answered, which may be a box in between |",
                 "| A login during one of Knight's own calls is set aside as Knight's own |",
                 "| A capture finding may name a server outside the client's scope |"):
        assert head in limits, head
    assert f"`clock_margin_seconds`, {capture.CLOCK_MARGIN_SECONDS}" in limits
    # The pages say what a login rests on, what is not set aside, and that no set-aside is silent.
    for head in ("| A login may be bytes one host made to look like one |",
                 "| The machine Knight runs on is set aside only by the addresses its capture record names |"):
        assert head in limits, head
    # The rule, counted aloud, a stand-in until the wrapper probe.
    (machine,) = [line for line in limits.splitlines() if line.startswith("| The machine Knight runs on is set aside only")]
    assert "counted aloud" in machine and "not yet read from the wrapper" in machine and "Open: the probe of what the wrapper can read" in machine
    # While the list is the stand-in, each finding says so on its line (findings.CAPTURE_SENSOR_UNKNOWN).
    assert "each such finding says on its line, in `knight findings` and the report, that the machine's own addresses were not known" in machine
    assert "printed nowhere" in findings_part
    assert "`knight ci` refuses a scan that holds one, so none is left out in silence" in limits
    assert "only where the server answered on that connection" in findings_part and "the machine Knight runs on" in findings_part


def test_the_pages_that_leave_a_capture_finding_to_a_person_say_that_a_rejection_is_for_good():
    """Failed before:
    capture.md and findings.CAPTURE_NO_DROP said "a person closes a capture finding", and no known-gaps.md row said what a
    rejection does. The page and the drop refusal carry the owner's sentence whole. The row carries it with a full stop
    for the semicolon, since a row is written in plain words, and so do the two rows that leave a reading to a person."""
    page = (ROOT / "docs" / "tools" / "capture.md").read_text(encoding="utf-8")
    findings_part = page.split("## Findings", 1)[1].split("\n## ", 1)[0]
    for text in (findings_part, findings.CAPTURE_NO_DROP):
        assert "a person closes a capture finding" not in text and "a person closes it" not in text
        assert capture.REJECT_FOR_GOOD in text
    limits = (ROOT / "docs/engineering/known-gaps.md").read_text(encoding="utf-8")
    heads = ("| A capture finding is never dropped by a verdict |", "| A login may be bytes one host made to look like one |",
             "| A capture finding may name a server outside the client's scope |")
    for head in heads:
        (row,) = [line for line in limits.splitlines() if line.startswith(head)]
        assert "a person closes it" not in row and "no later call brings back a finding a person rejected" in row, head
        assert not re.search(r";| -- | - |\u2013|\u2014", row), head
    (row,) = [line for line in limits.splitlines() if line.startswith(heads[0])]
    assert "It may stay open. Look again before you reject it, since no later call brings back a finding a person rejected" in row



def test_a_quiet_fresh_capture_does_not_turn_knights_own_login_into_a_reproduced_one(home, monkeypatch):
    """Failed before: no capture row; and on the first code the fresh capture
    reproduced the login. The fresh capture runs from 10:10:00 to 10:15:00 by Knight's clock, its sensor writes its
    first and last packet at 10:10:20 and 10:10:22, and one of our own scans of 198.51.100.20 runs from 10:11:00 to
    10:12:00. The login at 10:10:22 may be that scan's, as far as the recording bounds the sensor's clock, so it is
    Knight's own: the http login stays inconclusive, while the ftp login and the weak session, no call's of ours, are
    reproduced."""
    clock = ["2030-01-01T09:59:00.000000Z"]
    monkeypatch.setattr(audit, "_now", lambda: clock[0])
    clock[0] = "2030-01-01T10:00:00.000000Z"
    _zeek, found = first_look()
    group = group_of(found)
    clock[0] = "2030-01-01T10:10:00.000000Z"
    started = audit.append(ENGAGEMENT, "call_started", {"call_id": "v1-capture", "run_id": "v1", "lane": "capture", "tool": "tshark", "plan": None,
                                                        "daemon": None, "target": CAPTURE_TARGET, "address": CAPTURE_TARGET})
    clock[0] = "2030-01-01T10:11:00.000000Z"
    audit.append(ENGAGEMENT, "call_started", {"call_id": "k1", "run_id": "k1", "lane": "web", "tool": "zap", "plan": None, "daemon": None,
                                              "target": "198.51.100.20", "address": "198.51.100.20", "deadline": "2030-01-01T10:12:00Z"})
    clock[0] = "2030-01-01T10:15:00.000000Z"
    ev = run.store_evidence(ENGAGEMENT, b"a quiet fresh recording")
    call = {"engagement": ENGAGEMENT, "run_id": "v1", "lane": "capture", "tool": "tshark", "profile": None, "target": CAPTURE_TARGET,
            "inputs": {"sensor": "sensor-a", "keep": "full", "stop_after": WINDOW}, "resolved_address": CAPTURE_TARGET}
    kept = [{"link_type": 1, "snaplen": 262144, "packets": 40, "captured_bytes": 4000, "wire_bytes": 4000, "cut_packets": 0, "dropped": 0,
             "first_seen": "2030-01-01T10:10:20Z", "last_seen": "2030-01-01T10:10:22Z", "capture_sha256": ev}]
    cap_res = run.Result("done", call, evidence_sha256=ev, captures=kept)
    cap_res.record = run.write_record(cap_res, {"capture": {"sensor": "sensor-a", "keep": "full", "guarded": False, "ended": "duration", "tested": True},
                                                "start_entry": started["seq"]})
    cap = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"][-1]
    clock[0] = "2030-01-01T10:15:10.000000Z"
    _parse, parse_res = parsed(cap, "v1", rows=[dict(r, seen="2030-01-01T10:10:22Z") for r in parse.zeek_v1(capture_raw())])
    outcomes = judged(group, [cap_res, parse_res])
    assert (outcomes[found[LOGIN_HTTP]["id"]].result, outcomes[found[LOGIN_HTTP]["id"]].reason) == ("inconclusive", capture.NO_LOGIN)
    assert outcomes[found[LOGIN_FTP]["id"]].result == outcomes[found[WEAK]["id"]].result == "reproduced"



def test_a_fresh_look_whose_logins_no_server_answered_on_verifies_none(home):
    """On the fresh look. Failed before: a host on the segment that sent the same
    user name and password again during the fresh capture, with no server answering, made each login finding verified.
    Now each login's verdict is inconclusive in the judge's words, and the weak session, a server's own answer, is
    reproduced."""
    _zeek, found = first_look()
    group = group_of(found)
    cap, cap_res = captured("v1")
    _parse, parse_res = parsed(cap, "v1", rows=one_sided(parse.zeek_v1(capture_raw())))
    outcomes = judged(group, [cap_res, parse_res])
    for key in (LOGIN_HTTP, LOGIN_FTP):
        assert (outcomes[found[key]["id"]].result, outcomes[found[key]["id"]].reason) == ("inconclusive", capture.UNANSWERED)
    assert outcomes[found[WEAK]["id"]].result == "reproduced"
    assert {f["status"] for k, f in capture_by_kind().items() if k != WEAK} == {"candidate"}



def test_a_fresh_capture_sets_aside_the_logins_on_its_own_sensors_addresses(home):
    """On the fresh look. Failed before: the fresh capture's record named no sensor
    address, so a login from the machine Knight runs on, which the core rows' client stands for here, verified the
    finding. Now the fresh capture's record names it, and the logins with an end there are Knight's own: each login
    finding stays a candidate, and the judge says no login was seen."""
    _zeek, found = first_look()
    group = group_of(found)
    cap, cap_res = captured("v1", sensor_addresses=["192.0.2.10"])
    _parse, parse_res = parsed(cap, "v1")
    outcomes = judged(group, [cap_res, parse_res])
    for key in (LOGIN_HTTP, LOGIN_FTP):
        assert (outcomes[found[key]["id"]].result, outcomes[found[key]["id"]].reason) == ("inconclusive", capture.NO_LOGIN)



def test_the_judge_asks_each_login_at_the_server_alone_and_never_searches_another_list():
    """Failed before: `any(row in shown for row in here)` compared
    every login at the server the recording shows no answer to with every answered login elsewhere, a square any host on
    the segment can write. Each row at the server is now asked of login_answered alone, so no row is compared with
    another, and the verdict is the same."""

    class Counted(dict):
        compared = 0

        def __eq__(self, other):
            Counted.compared += 1
            return dict.__eq__(self, other)

        __hash__ = None

    base = rows()
    (login,) = [r for r in base if r["kind"] == "login" and r["resp_address"] == HTTP_SERVER[0]]
    lonely = [Counted(login, uid=f"Cq{n}", orig_port=40000 + n) for n in range(40)]
    # Forty answered http logins at another server on the same port: each its own connection with a status code.
    other = "198.51.100.99"
    answered = [Counted(login, uid=f"Ca{n}", resp_address=other, orig_port=41000 + n) for n in range(40)]
    statuses = [Counted({"kind": "http", "uid": f"Ca{n}", "resp_address": other, "resp_port": HTTP_SERVER[1], "status_code": 200})
                for n in range(40)]
    rest = [Counted(r) for r in base if r["kind"] != "login" or r["resp_address"] != HTTP_SERVER[0]]
    v = capture.judge(finding("plaintext_login", HTTP_SERVER, "http"), WINDOW, [*rest, *statuses, *answered, *lonely], source_window=WINDOW)
    assert (v.result, v.reason) == ("inconclusive", capture.UNANSWERED)
    assert Counted.compared == 0

def test_the_table_hash_covers_every_reason_the_judge_gives_and_its_own_number(monkeypatch):
    # Piece 4. Failed before: a word of a reason could change under an unmoved hash, and each older verdict read as forged.
    asked = [getattr(capture, name, None) for name in re.findall(r"\b[A-Z][A-Z0-9_]+\b", inspect.getsource(capture.judge)) if name != "RULE"]
    words = {text for held in asked for text in (held.values() if isinstance(held, dict) else [held]) if isinstance(text, str) and " " in text}
    assert words and words <= set(capture.REASONS)
    before = capture.table().sha256
    for name, value in (("REASONS", (*capture.REASONS[:-1], capture.REASONS[-1] + ".")), ("JUDGE", capture.JUDGE + 1), ("ROW_REASONS", capture.ROW_REASONS[:-1])):
        with monkeypatch.context() as patch:
            patch.setattr(capture, name, value)
            capture.table.cache_clear()
            assert capture.table().sha256 != before, name
        capture.table.cache_clear()
    assert capture.table().sha256 == before
    assert findings.CAPTURE_ROW_REASONS == capture.ROW_REASONS


# Piece 4: the judge's answers over fixed cases, by its number. Whoever changes an answer adds a row under the next number
# and raises JUDGE; a row that stands is never edited, since verdicts under its hash are in chains already.
def judged_cases():
    quiet = [r for r in rows() if r["kind"] != "login"]
    return {"a login again": (finding(), WINDOW, rows()), "a weak session again": (finding("weak_tls", TLS_SERVER, "ssl"), WINDOW, rows()),
            "another length": (finding(), "duration:60", rows()), "no parse": (finding(), WINDOW, None), "no list": (finding(), WINDOW, "rows"),
            "silence": (finding(), WINDOW, []), "no login": (finding(), WINDOW, quiet), "no kind": ({"standards": {}, "location": {}}, WINDOW, rows())}


ANSWERED = {1: {"a login again": ("reproduced", True, capture.REPRODUCED["plaintext_login"]), "a weak session again": ("reproduced", True, capture.REPRODUCED["weak_tls"]),
                "another length": ("inconclusive", None, capture.OTHER_WINDOW), "no parse": ("inconclusive", None, capture.NO_PARSE),
                "no list": ("inconclusive", None, capture.UNREAD), "silence": ("inconclusive", False, capture.SILENCE),
                "no login": ("inconclusive", True, capture.NO_LOGIN), "no kind": ("inconclusive", None, capture.NO_KIND)}}


def test_the_judges_answers_are_the_ones_its_number_stands_for():
    got = {name: judge(*case) for name, case in judged_cases().items()}
    assert {name: (v.result, v.answered, v.reason) for name, v in got.items()} == ANSWERED[capture.JUDGE]


def test_a_verdict_another_table_made_moves_nothing_says_so_and_the_finding_is_judged_anew(home, monkeypatch):
    """Failed before: one changed row, and the listing stopped, with every other command of the engagement."""
    from knight import report

    _zeek, found = first_look()
    group = group_of(found)
    _cap, _parse, results = fresh()
    judged(group, results)
    assert {f["status"] for f in capture_by_kind().values()} == {"verified"}
    today = capture.table()
    monkeypatch.setattr(capture, "table", lambda: today._replace(sha256="e" * 64))
    got, life = capture_by_kind(), findings.lifecycle(ENGAGEMENT)
    assert {(f["status"], str(f["reproduce"]), f["verification"]) for f in got.values()} == {("candidate", "{}", None)}
    for f in got.values():
        named = life[f["id"]]
        seq = findings.old_table(f, named)
        assert seq == [e for e in named if e["kind"] in findings.VERDICTS][-1]["seq"] and findings.old_verified(f, named)
        assert report._capture_why_candidate(f, named, "any")[0] == f"{findings.OLD_TABLE.format(seq=seq)}; {findings.VERIFY_AGAIN}."
    group = group_of(got)
    _cap, _parse, results = fresh("v2")
    judged(group, results, "v2")
    assert {(f["status"], f["reproduce"]["criteria_sha256"]) for f in capture_by_kind().values()} == {("verified", "e" * 64)}


def test_another_table_excuses_no_wrong_call(home):
    """Whatever table a verdict names, the calls it cites must be the finding's own."""
    zeek, found = first_look()
    cap, parse_entry, _results = fresh()
    d = parse_entry["data"]
    audit.append(ENGAGEMENT, "finding_replayed", {
        "finding": found[LOGIN_HTTP]["id"], "replay_entry": parse_entry["seq"], "run_id": d["run_id"], "record": d["record"], "record_sha256": "0" * 64,
        "evidence_sha256": d["evidence_sha256"], "source_entries": [zeek["seq"]], "answered": True, "result": "reproduced",
        "reason": capture.REPRODUCED["plaintext_login"], "table_sha256": "0" * 64, "by": dict(VERIFIER), "replay_entries": [cap["seq"], parse_entry["seq"]]})
    with pytest.raises(findings.FindingError, match="names a record_sha256 that does not match"):
        findings.collect(ENGAGEMENT)


# --- A TLS word today's rules no longer call weak stays known ------------------------------------------------

# Every word that was ever on the table's two weak lists, and every service and version a finding was ever read in. A new one is added and none
# is ever taken out: a finding made by it would leave the listing and every report without a word. capture.RETIRED names one no longer weak.
SHIPPED = {"weak_versions": ["SSLv2", "SSLv3", "TLSv10", "TLSv11"], "weak_cipher_words": ["3DES", "DES", "DES40", "EXPORT", "EXPORT1024", "IDEA", "NULL", "RC2", "RC4", "anon"],
           "tls_versions": ["SSLv2", "SSLv3", "TLSv10", "TLSv11", "TLSv12", "TLSv13"], "services": {"plaintext_login": ["ftp", "http"], "weak_tls": ["ssl"]}}


def test_every_weak_word_ever_shipped_is_still_known():
    assert {key: capture.RULE[key] for key in SHIPPED} == SHIPPED
    assert capture.RETIRED <= {*SHIPPED["weak_versions"], *SHIPPED["weak_cipher_words"]}


@pytest.fixture
def retire(monkeypatch):
    """Called with words of the two weak lists, it retires them, as an update of Knight would."""
    with monkeypatch.context() as patch:
        def change(*words):
            patch.setattr(capture, "RETIRED", frozenset(words))
            capture.table.cache_clear()
        yield change
    capture.table.cache_clear()


ALL_WEAK = (*SHIPPED["weak_versions"], *SHIPPED["weak_cipher_words"])


def rejection(fid):
    """A rejection of finding `fid` as findings.reject writes it; the tests say whose signature holds."""
    said = {"engagement": ENGAGEMENT, "reject": "finding", "finding": fid, "reason": "mended", "operator": "operator-1"}
    return audit.append(ENGAGEMENT, findings.REJECTED, {"finding": fid, "reason": "mended", "statement": json.dumps(said), "signature": "00", "signer": {"kind": "file"}})


def highest():
    return ci.highest(SimpleNamespace(engagement=ENGAGEMENT, head={"seq": audit.entries(ENGAGEMENT)[-1]["seq"]}, renderer="any", public_key=None))


def test_a_verified_weak_session_whose_words_are_retired_stays_listed_and_a_person_closes_it(home, monkeypatch, capsys, retire):
    """Failed before: with the words off the list the finding was not made, a report was silent about it, and nobody could close it."""
    _zeek, found = first_look()
    group = group_of(found)
    _cap, _parse, results = fresh()
    judged(group, results)
    retire(*ALL_WEAK)
    weak = capture_by_kind()[WEAK]
    assert (weak["status"], findings.problems(weak)) == ("candidate", [])
    assert report.unprinted(ENGAGEMENT, report.RENDERER) is None
    assert weak["id"] in {f["id"] for f in findings.collect(ENGAGEMENT, without=report.left_out(report.RENDERER))}
    said = findings.outdated(weak, findings.lifecycle(ENGAGEMENT)[weak["id"]])
    assert said is not None and said.startswith("the verdict at audit chain entry") and findings.RETIRED["capture"] in said and findings.VERIFY_AGAIN not in said
    assert cli.main(["findings", ENGAGEMENT]) == 0
    assert f"finding {weak['id']}: {said}" in capsys.readouterr().err
    # knight verify makes no call for it, and one for the two logins.
    (group,), skipped = verifier.plan(ENGAGEMENT)
    assert weak["id"] not in {f["id"] for f in group.findings} and len(group.findings) == 2 and findings.RETIRED["capture"] in str(skipped)
    with pytest.raises(ci.CiError, match="3 findings verified by another table of rules than today's are candidates again"):
        highest()
    monkeypatch.setattr(findings, "_operator_signed", lambda *_args: lambda entry: True)
    rejection(weak["id"])
    assert capture_by_kind()[WEAK]["status"] == "dropped"
    with pytest.raises(ci.CiError, match="2 findings verified by another table"):
        highest()


def test_a_retired_candidate_nobody_judged_is_still_listed_and_says_so(home, capsys, retire):
    _zeek, found = first_look()
    retire(*ALL_WEAK)
    weak = capture_by_kind()[WEAK]
    assert weak["id"] == found[WEAK]["id"] and findings.outdated(weak, []) == findings.retired(weak)
    why, cited = report._capture_why_candidate(weak, [], "any")
    assert findings.RETIRED["capture"] in why and cited == [] and why.endswith("a person rejected.")
    assert cli.main(["findings", ENGAGEMENT]) == 0
    assert f"finding {weak['id']}: {findings.RETIRED['capture']}" in capsys.readouterr().err


def test_a_retired_word_is_weak_for_the_reader_alone_and_verifies_nothing(retire):
    f = finding("weak_tls", TLS_SERVER, "ssl")
    assert judge(f, WINDOW, rows()).result == "reproduced"
    before = capture.table().sha256
    retire(*ALL_WEAK)
    assert not capture.weak("TLSv10", None) and capture.weak("TLSv10", None, ever=True) and capture.retired("TLSv10", None)
    assert not capture.weak("TLSv12", "TLS_RSA_WITH_RC4_128_SHA") and capture.retired("TLSv12", "TLS_RSA_WITH_RC4_128_SHA")
    # What no version of the rules called weak is not weak now.
    for version, cipher in (("TLSv12", "TLS_AES_128_GCM_SHA256"), ("TLSv13", "TLS_RSA_WITH_RC4_128_SHA"), (None, None)):
        assert not capture.weak(version, cipher, ever=True) and not capture.retired(version, cipher)
    v = judge(f, WINDOW, rows())
    assert (v.result, v.reason) == ("inconclusive", capture.NOT_SEEN) and capture.table().sha256 != before


def sessions(*said):
    """The core fixture's rows with its one TLS session replaced by one session for each version and cipher given."""
    held = parse.zeek_v1(capture_raw())
    (tls,) = [r for r in held if r["kind"] == "ssl" and (r["resp_address"], r["resp_port"]) == TLS_SERVER]
    return [r for r in held if r is not tls] + [{**tls, "tls_version": version, "cipher": cipher} for version, cipher in said]


@pytest.mark.parametrize("apart", [False, True], ids=["one recording", "two recordings"])
def test_a_session_weak_today_is_never_hidden_behind_one_only_older_rules_called_weak(home, retire, apart):
    retired, weak = ("TLSv10", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"), ("TLSv11", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA")
    retire("TLSv10")
    if apart:
        recorded("c1", rows=sessions(retired))
        assert findings.retired(capture_by_kind()[WEAK]) is not None
        recorded("c2", rows=sessions(weak))
    else:
        recorded("c1", rows=sessions(retired, weak))
    f = capture_by_kind()[WEAK]
    assert (f["standards"]["tls_version"], findings.retired(f), findings.problems(f)) == ("TLSv11", None, [])
    assert findings.LANES["capture"].replayable(f) is None
